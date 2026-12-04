package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/spf13/viper"
)

// Installation key file (#575). An installation prepared by `talon init
// --gateway` keeps its three keys in an owner-only file next to its
// talon.config.yaml, and the config names that file:
//
//	credentials_file: talon.env
//
// Every talon command that reads this config file then loads the keys from
// the file, so nothing has to be sourced into a shell:
//
//   - Only the config file names it, as a bare file name in the config
//     file's own directory: no path, no environment variable, no search of
//     other directories. A config without the key, or with an empty value,
//     names no key file and behaves exactly as before.
//   - The file is data, never shell: '#' comment lines, blank lines and
//     NAME=value lines setting exactly TALON_SECRETS_KEY, TALON_SIGNING_KEY
//     and TALON_ADMIN_KEY once each. Anything else is an error.
//   - The key file is opened without following a symbolic link and must be a
//     regular file of the current user that others cannot access at all; the
//     config file that names it is checked the same way (others may read it,
//     not change it) on a second open after viper read it.
//   - Keys are never switched silently: a variable already set (non-empty)
//     in the environment must equal the file's value, the config must not
//     also set secrets_key or signing_key, and a named file that is missing
//     or unusable stops every command. Talon never falls back to generated
//     keys for it.
//   - Values are never printed.
//
// The keys are placed in the process environment, where every existing
// reader (viper's TALON_* binding, TALON_ADMIN_KEY readers) finds them.

// KeyCredentialsFile is the talon.config.yaml key naming the installation's
// key file.
const KeyCredentialsFile = "credentials_file"

// credentialNames are the variables a key file sets, in file order.
var credentialNames = [...]string{"TALON_SECRETS_KEY", "TALON_SIGNING_KEY", "TALON_ADMIN_KEY"}

// CredentialNames returns the variables a key file sets, in file order.
func CredentialNames() []string { return append([]string(nil), credentialNames[:]...) }

const (
	maxCredentialsFileBytes = 64 << 10
	maxConfigFileBytes      = 4 << 20
	// minAdminKeyLen: the admin key guards every administrative route; init
	// generates 64 hexadecimal characters.
	minAdminKeyLen = 32
)

var (
	// credentialsErr is why the key file the config names cannot be used;
	// nil when it was loaded or the config names none.
	credentialsErr error
	// credentialsPath is the key file that was loaded ("" when none).
	credentialsPath string
)

// LoadCredentialsFile loads the key file the config file names, if any, into
// the process environment. The CLI calls it once, after the config file was
// read (RecordFileRead); Load refuses to proceed after a failure.
func LoadCredentialsFile() {
	credentialsErr, credentialsPath = nil, ""
	cfgPath := viper.ConfigFileUsed()
	if fileErr != nil || cfgPath == "" || !viper.InConfig(KeyCredentialsFile) {
		return
	}
	path, err := namedCredentialsFile(cfgPath)
	var values map[string]string
	if err == nil {
		values, err = ReadCredentialsFile(path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			err = fmt.Errorf("the key file %s named by %s does not exist. Restore it from your secret manager (mode 0600); Talon does not fall back to generated keys", path, cfgPath)
		case errors.Is(err, fs.ErrPermission):
			err = fmt.Errorf("the key file %s named by %s cannot be used: %w. A service manager that injects the keys needs a config that names no key file; otherwise run talon as the file's owner", path, cfgPath, err)
		case err != nil:
			err = fmt.Errorf("the key file %s named by %s cannot be used: %w", path, cfgPath, err)
		}
	}
	if err == nil {
		err = applyCredentials(path, values)
	}
	if err != nil {
		credentialsErr = err
		return
	}
	credentialsPath = path
}

// CredentialsError is why the key file the config names cannot be used, or
// nil.
func CredentialsError() error { return credentialsErr }

// CredentialsFile is the key file whose keys this process loaded, "" when
// the config names none (or it could not be used).
func CredentialsFile() string { return credentialsPath }

// namedCredentialsFile checks the config file that names a key file and
// returns the key file's path.
func namedCredentialsFile(cfgPath string) (string, error) {
	if _, err := readTrustedFile(cfgPath, 0o022, maxConfigFileBytes); err != nil {
		return "", fmt.Errorf("%s names a key file, so it must be a file only you can change: %w", cfgPath, err)
	}
	if os.Getenv("TALON_CREDENTIALS_FILE") != "" {
		return "", fmt.Errorf("TALON_CREDENTIALS_FILE is set: the key file is named only by %s (unset it)", cfgPath)
	}
	name, _ := viper.Get(KeyCredentialsFile).(string)
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`+"\x00") {
		return "", fmt.Errorf("%s: %s must be the bare name of a file next to it (for example talon.env), not a path", cfgPath, KeyCredentialsFile)
	}
	for _, key := range []string{KeySecretsKey, KeySigningKey} {
		if viper.InConfig(key) {
			return "", fmt.Errorf("%s sets %s and names a key file: keep the keys in one place (remove %s from the config)", cfgPath, key, key)
		}
	}
	return filepath.Join(filepath.Dir(cfgPath), name), nil
}

// ReadCredentialsFile reads and parses a key file with the checks
// LoadCredentialsFile applies: not a symbolic link, a regular file owned by
// the current user, no access for others, exactly the three keys.
func ReadCredentialsFile(path string) (map[string]string, error) {
	raw, err := readTrustedFile(path, 0o077, maxCredentialsFileBytes)
	if err != nil {
		return nil, err
	}
	return parseCredentials(raw)
}

// parseCredentials parses a key file as data. A value is the key itself:
// letters, digits and "+/=_.-" only. Errors name the line and the variable,
// never anything else of the line.
func parseCredentials(raw []byte) (map[string]string, error) {
	if !utf8.Valid(raw) {
		return nil, errors.New("not a text file")
	}
	allowed := map[string]bool{}
	for _, n := range credentialNames {
		allowed[n] = true
	}
	values := map[string]string{}
	for i, line := range strings.Split(string(raw), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		switch {
		case !ok || !allowed[name]:
			return nil, fmt.Errorf("line %d is not NAME=value for one of %s (no export, quotes, spaces or other variables)", i+1, strings.Join(credentialNames[:], ", "))
		case values[name] != "":
			return nil, fmt.Errorf("line %d sets %s a second time", i+1, name)
		case value == "" || strings.Trim(value, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=_.-") != "":
			return nil, fmt.Errorf("line %d: the value of %s is empty or has characters a key does not have (letters, digits and +/=_.- only)", i+1, name)
		}
		values[name] = value
	}
	return values, validateCredentials(values)
}

// validateCredentials requires the three keys, each usable.
func validateCredentials(values map[string]string) error {
	var missing []string
	for _, n := range credentialNames {
		if values[n] == "" {
			missing = append(missing, n)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("it does not set %s", strings.Join(missing, ", "))
	}
	if err := validateSecretsKey(values["TALON_SECRETS_KEY"]); err != nil {
		return fmt.Errorf("TALON_SECRETS_KEY: %w", err)
	}
	if err := validateSigningKey(values["TALON_SIGNING_KEY"]); err != nil {
		return fmt.Errorf("TALON_SIGNING_KEY: %w", err)
	}
	if n := len(values["TALON_ADMIN_KEY"]); n < minAdminKeyLen {
		return fmt.Errorf("TALON_ADMIN_KEY has %d characters, fewer than %d", n, minAdminKeyLen)
	}
	return nil
}

// applyCredentials puts the file's keys into the process environment. A
// variable already set (non-empty) must hold the same value: Talon never
// chooses between two keys. Nothing is set unless every variable agrees.
func applyCredentials(path string, values map[string]string) error {
	var differ []string
	for _, n := range credentialNames {
		if env := os.Getenv(n); env != "" && env != values[n] {
			differ = append(differ, n)
		}
	}
	if len(differ) > 0 {
		return fmt.Errorf("%s set in the environment differs from %s. Talon never chooses between two keys: unset it (env -u %s) or make it equal", strings.Join(differ, ", "), path, differ[0])
	}
	for _, n := range credentialNames {
		if os.Getenv(n) == "" {
			if err := os.Setenv(n, values[n]); err != nil {
				return err
			}
		}
	}
	return nil
}
