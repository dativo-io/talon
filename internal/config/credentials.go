package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/spf13/viper"
	"gopkg.in/yaml.v3"
)

// Installation credentials file (#575). An installation prepared by
// `talon init --gateway` keeps its three keys in an owner-only file next to
// its talon.config.yaml, and the config names that file:
//
//	credentials_file: talon.env
//
// Every talon command that reads this config file then loads the keys from
// the file, so nothing has to be sourced into a shell. The mechanism is
// deliberately narrow:
//
//   - Only a config file names a credentials file, as a bare file name in
//     that config file's own directory: no path, no environment variable,
//     no search of other directories. A config without the key behaves
//     exactly as before.
//   - The file is data, never shell: NAME=value lines for exactly
//     TALON_SECRETS_KEY, TALON_SIGNING_KEY and TALON_ADMIN_KEY (all three),
//     '#' comment lines and blank lines. Anything else — another name, a
//     duplicate, export, quotes, $, backticks, spaces — is an error.
//   - Both files must be trusted: the config file and the credentials file
//     are opened without following a symbolic link, must be regular files
//     owned by the current user, the config file must not be writable by
//     others and the credentials file not accessible to them at all.
//   - Keys are never switched silently. A variable already set (non-empty)
//     in the environment must equal the file's value; a difference is an
//     error that names the variable. The config file must not also set
//     secrets_key or signing_key. A named file that is missing or unusable
//     is an error: Talon never falls back to generated keys for it.
//   - Values are never printed.
//
// The loaded keys are placed in the process environment, where every
// existing reader (viper's TALON_* binding, TALON_ADMIN_KEY readers) finds
// them, as `set -a; . ./talon.env` did.

// KeyCredentialsFile is the talon.config.yaml key naming the installation's
// credentials file.
const KeyCredentialsFile = "credentials_file"

// credentialNames are the variables a credentials file sets, in file order.
var credentialNames = [...]string{"TALON_SECRETS_KEY", "TALON_SIGNING_KEY", "TALON_ADMIN_KEY"}

// CredentialNames returns the variables a credentials file sets, in file
// order.
func CredentialNames() []string { return append([]string(nil), credentialNames[:]...) }

const (
	maxCredentialsFileBytes = 64 << 10
	maxConfigFileBytes      = 4 << 20
	// minAdminKeyLen: the admin key is the operator credential of every
	// administrative route; init generates 64 hexadecimal characters.
	minAdminKeyLen = 32
)

var (
	// credentialsErr is why the credentials file the config names cannot be
	// used; nil when it was loaded or the config names none.
	credentialsErr error
	// credentialsPath is the credentials file that was loaded ("" when none).
	credentialsPath string
)

// LoadCredentialsFile loads the credentials file the config file names, if
// it names one, into the process environment. The CLI calls it once, after
// the config file was read (RecordFileRead). Its outcome is reported by
// CredentialsError, and Load refuses to proceed after a failure.
func LoadCredentialsFile() {
	credentialsErr, credentialsPath = nil, ""
	cfgPath := viper.ConfigFileUsed()
	if fileErr != nil || cfgPath == "" || !viper.InConfig(KeyCredentialsFile) {
		return
	}
	path, values, err := readNamedCredentials(cfgPath)
	if err == nil {
		err = applyCredentials(path, values)
	}
	if err != nil {
		credentialsErr = err
		return
	}
	credentialsPath = path
}

// CredentialsError is why the credentials file the config names cannot be
// used, or nil.
func CredentialsError() error { return credentialsErr }

// CredentialsFile is the credentials file whose keys this process loaded,
// "" when the config names none (or it could not be used).
func CredentialsFile() string { return credentialsPath }

// readNamedCredentials re-reads the config file through a trusted open,
// takes the credentials file name from those bytes, and reads that file.
func readNamedCredentials(cfgPath string) (path string, values map[string]string, err error) {
	raw, err := readTrustedFile(cfgPath, 0o022, maxConfigFileBytes)
	if err != nil {
		return "", nil, fmt.Errorf("%s names a credentials file, so it must be a file only you can change: %w", cfgPath, err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return "", nil, fmt.Errorf("%s: %w", cfgPath, err)
	}
	value, present := doc[KeyCredentialsFile]
	if !present {
		return "", nil, fmt.Errorf("%s changed while it was read: run the command again", cfgPath)
	}
	name, ok := value.(string)
	if !ok || !validCredentialsFileName(name) {
		return "", nil, fmt.Errorf("%s: %s must be the bare name of a file next to it (for example talon.env), not a path", cfgPath, KeyCredentialsFile)
	}
	for _, key := range []string{KeySecretsKey, KeySigningKey} {
		if _, set := doc[key]; set {
			return "", nil, fmt.Errorf("%s sets %s and names a credentials file: keep the keys in one place (remove %s from the config)", cfgPath, key, key)
		}
	}
	path = filepath.Join(filepath.Dir(cfgPath), name)
	values, err = ReadCredentialsFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return path, nil, fmt.Errorf("the credentials file %s named by %s does not exist. Restore it from your secret manager (mode 0600); Talon does not fall back to generated keys", path, cfgPath)
	}
	if err != nil {
		return path, nil, fmt.Errorf("the credentials file %s named by %s cannot be used: %w", path, cfgPath, err)
	}
	return path, values, nil
}

func validCredentialsFileName(name string) bool {
	return name != "" && name != "." && name != ".." && filepath.Base(name) == name &&
		!strings.ContainsAny(name, `/\`+"\x00")
}

// ParseCredentials parses a credentials file as data: '#' comment lines,
// blank lines and NAME=value lines setting each of TALON_SECRETS_KEY,
// TALON_SIGNING_KEY and TALON_ADMIN_KEY exactly once. A value is the key
// itself: letters, digits and "+/=_.-" only. Errors name the line and the
// variable, never a value.
func ParseCredentials(raw []byte) (map[string]string, error) {
	if !utf8.Valid(raw) {
		return nil, errors.New("not a text file")
	}
	values := map[string]string{}
	for i, line := range strings.Split(string(raw), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if err := parseCredentialLine(i+1, line, values); err != nil {
			return nil, err
		}
	}
	if err := validateCredentials(values); err != nil {
		return nil, err
	}
	return values, nil
}

// parseCredentialLine adds one NAME=value line to values.
func parseCredentialLine(n int, line string, values map[string]string) error {
	name, value, ok := strings.Cut(line, "=")
	allowed := false
	for _, c := range credentialNames {
		allowed = allowed || name == c
	}
	switch {
	case !ok || !credentialNameChars(name):
		return fmt.Errorf("line %d is not NAME=value (no export, quotes or spaces)", n)
	case !allowed:
		return fmt.Errorf("line %d sets %s: a credentials file sets only %s", n, name, strings.Join(credentialNames[:], ", "))
	case values[name] != "":
		return fmt.Errorf("line %d sets %s a second time", n, name)
	case value == "" || !credentialValueChars(value):
		return fmt.Errorf("line %d: the value of %s is empty or has characters a key does not have (letters, digits and +/=_.- only)", n, name)
	}
	values[name] = value
	return nil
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

func credentialNameChars(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '_' {
			return false
		}
	}
	return true
}

func credentialValueChars(s string) bool {
	for _, r := range s {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && !strings.ContainsRune("+/=_.-", r) {
			return false
		}
	}
	return true
}

// applyCredentials puts the file's keys into the process environment. A
// variable already set (non-empty) must hold the same value: Talon never
// chooses between two different keys. Nothing is set unless every variable
// agrees.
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

// ReadCredentialsFile reads and parses a credentials file with the checks
// LoadCredentialsFile applies: not a symbolic link, a regular file owned by
// the current user, no access for others, exactly the three keys.
func ReadCredentialsFile(path string) (map[string]string, error) {
	raw, err := readTrustedFile(path, 0o077, maxCredentialsFileBytes)
	if err != nil {
		return nil, err
	}
	return ParseCredentials(raw)
}
