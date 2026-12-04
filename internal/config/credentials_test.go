//go:build unix

package config

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The installation credentials file (#575): loaded only when the config file
// names it, as data, with every check; never a silent switch of keys.

var (
	testSecretsKey = strings.Repeat("a1", 32)
	testSigningKey = strings.Repeat("b2", 32)
	testAdminKey   = strings.Repeat("c3", 32)
)

func credentialsBody() string {
	return "# keys\n\nTALON_SECRETS_KEY=" + testSecretsKey + "\nTALON_SIGNING_KEY=" + testSigningKey + "\nTALON_ADMIN_KEY=" + testAdminKey + "\n"
}

// credentialsInstallation writes a config file naming talon.env and the
// credentials file, both owner-only, and returns the directory.
func credentialsInstallation(t *testing.T, config, credentials string) string {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "talon.config.yaml"), []byte(config), 0o600))
	if credentials != "" {
		require.NoError(t, os.WriteFile(filepath.Join(dir, "talon.env"), []byte(credentials), 0o600))
	}
	return dir
}

// loadWithConfig reads the config file the way the CLI does and loads the
// credentials it names; the returned Load error is what every command sees.
func loadWithConfig(t *testing.T, path string) (*Config, error) {
	t.Helper()
	resetViper(t)
	t.Setenv("TALON_ADMIN_KEY", "") // the loader sets it with os.Setenv: restore after the test
	t.Setenv("TALON_DATA_DIR", t.TempDir())
	t.Cleanup(func() { RecordFileRead(nil); credentialsErr, credentialsPath = nil, "" })
	viper.SetConfigFile(path)
	RecordFileRead(viper.ReadInConfig())
	LoadCredentialsFile()
	return Load()
}

const namingConfig = "credentials_file: talon.env\nagents_dir: ./agents\n"

func TestLoadCredentialsFile_LoadsTheNamedFile(t *testing.T) {
	dir := credentialsInstallation(t, namingConfig, credentialsBody())
	cfg, err := loadWithConfig(t, filepath.Join(dir, "talon.config.yaml"))
	require.NoError(t, err)
	assert.Equal(t, testSecretsKey, cfg.SecretsKey)
	assert.Equal(t, testSigningKey, cfg.SigningKey)
	assert.False(t, cfg.UsingDefaultKeys(), "the file's keys, never generated ones")
	assert.Equal(t, testAdminKey, os.Getenv("TALON_ADMIN_KEY"), "every TALON_ADMIN_KEY reader sees the file's admin key")
	assert.Equal(t, filepath.Join(dir, "talon.env"), CredentialsFile())
}

// A config that names no credentials file behaves exactly as before: keys
// from the environment, or generated defaults with the usual warning.
func TestLoadCredentialsFile_ConfigWithoutTheKeyIsUnchanged(t *testing.T) {
	dir := credentialsInstallation(t, "agents_dir: ./agents\n", credentialsBody())
	cfg, err := loadWithConfig(t, filepath.Join(dir, "talon.config.yaml"))
	require.NoError(t, err)
	assert.True(t, cfg.UsingDefaultKeys(), "talon.env next to it is not read unless the config names it")
	assert.Empty(t, os.Getenv("TALON_ADMIN_KEY"))
	assert.Empty(t, CredentialsFile())
}

// An empty credentials_file names no key file (D7): unchanged too.
func TestLoadCredentialsFile_EmptyValueNamesNoKeyFile(t *testing.T) {
	dir := credentialsInstallation(t, "credentials_file:\n", credentialsBody())
	cfg, err := loadWithConfig(t, filepath.Join(dir, "talon.config.yaml"))
	require.NoError(t, err)
	assert.True(t, cfg.UsingDefaultKeys())
	assert.Empty(t, CredentialsFile())
}

// A service-managed deployment (systemd EnvironmentFile, a secret manager)
// injects the three keys and its config names no key file: commands work
// on the injected keys and read no key file, even an unreadable one.
func TestLoadCredentialsFile_ServiceManagedKeysInTheEnvironment(t *testing.T) {
	dir := credentialsInstallation(t, "agents_dir: ./agents\n", credentialsBody())
	require.NoError(t, os.Chmod(filepath.Join(dir, "talon.env"), 0o000))
	resetViper(t)
	t.Setenv("TALON_SECRETS_KEY", testSecretsKey)
	t.Setenv("TALON_SIGNING_KEY", testSigningKey)
	t.Setenv("TALON_ADMIN_KEY", testAdminKey)
	cfg, err := loadWithConfigKeepingEnv(t, filepath.Join(dir, "talon.config.yaml"))
	require.NoError(t, err)
	assert.False(t, cfg.UsingDefaultKeys())
	assert.Equal(t, testSecretsKey, cfg.SecretsKey)
	assert.Empty(t, CredentialsFile(), "no key file was read")
}

// Keys injected by a service manager do not stand in for a key file the
// config names but the service user cannot read: refused, saying how to
// configure a service-managed deployment.
func TestLoadCredentialsFile_InjectedKeysWithAnUnreadableKeyFileAreRefused(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a file of mode 000")
	}
	dir := credentialsInstallation(t, namingConfig, credentialsBody())
	require.NoError(t, os.Chmod(filepath.Join(dir, "talon.env"), 0o000))
	resetViper(t)
	t.Setenv("TALON_SECRETS_KEY", testSecretsKey)
	t.Setenv("TALON_SIGNING_KEY", testSigningKey)
	t.Setenv("TALON_ADMIN_KEY", testAdminKey)
	_, err := loadWithConfigKeepingEnv(t, filepath.Join(dir, "talon.config.yaml"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "permission denied")
	assert.Contains(t, err.Error(), "A service manager that injects the keys needs a config that names no key file; otherwise run talon as the file's owner")
}

// Only the config file names the key file.
func TestLoadCredentialsFile_NoEnvironmentVariableNamesTheFile(t *testing.T) {
	dir := credentialsInstallation(t, namingConfig, credentialsBody())
	t.Setenv("TALON_CREDENTIALS_FILE", "other.env")
	_, err := loadWithConfig(t, filepath.Join(dir, "talon.config.yaml"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "TALON_CREDENTIALS_FILE is set: the key file is named only by")
}

// The environment and the file must agree: a different value is refused
// and names the variable, never a value, and nothing is set from the file.
func TestLoadCredentialsFile_EnvironmentPrecedence(t *testing.T) {
	dir := credentialsInstallation(t, namingConfig, credentialsBody())
	cfgPath := filepath.Join(dir, "talon.config.yaml")

	t.Run("equal values are accepted", func(t *testing.T) {
		resetViper(t)
		t.Setenv("TALON_ADMIN_KEY", "")
		t.Setenv("TALON_SECRETS_KEY", testSecretsKey)
		_, err := loadWithConfigKeepingEnv(t, cfgPath)
		require.NoError(t, err)
	})
	t.Run("a different value is refused, by name", func(t *testing.T) {
		resetViper(t)
		t.Setenv("TALON_ADMIN_KEY", "")
		other := strings.Repeat("d4", 32)
		t.Setenv("TALON_SIGNING_KEY", other)
		_, err := loadWithConfigKeepingEnv(t, cfgPath)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "TALON_SIGNING_KEY set in the environment differs from")
		assert.Contains(t, err.Error(), "never chooses between two keys")
		for _, v := range []string{other, testSigningKey, testSecretsKey, testAdminKey} {
			assert.NotContains(t, err.Error(), v, "no key value is printed")
		}
		assert.Equal(t, other, os.Getenv("TALON_SIGNING_KEY"), "the environment is not overwritten")
		assert.Empty(t, os.Getenv("TALON_SECRETS_KEY"), "nothing is taken from the file when a variable differs")
		assert.Empty(t, os.Getenv("TALON_ADMIN_KEY"))
	})
	t.Run("an empty variable counts as unset", func(t *testing.T) {
		resetViper(t)
		t.Setenv("TALON_ADMIN_KEY", "")
		t.Setenv("TALON_ADMIN_KEY", "")
		_, err := loadWithConfigKeepingEnv(t, cfgPath)
		require.NoError(t, err)
		assert.Equal(t, testAdminKey, os.Getenv("TALON_ADMIN_KEY"))
	})
}

// loadWithConfigKeepingEnv is loadWithConfig for a test that set some of the
// key variables itself (resetViper already registered their restoration).
func loadWithConfigKeepingEnv(t *testing.T, path string) (*Config, error) {
	t.Helper()
	t.Setenv("TALON_DATA_DIR", t.TempDir())
	t.Cleanup(func() { RecordFileRead(nil); credentialsErr, credentialsPath = nil, "" })
	viper.SetConfigFile(path)
	RecordFileRead(viper.ReadInConfig())
	LoadCredentialsFile()
	return Load()
}

// Every unusable credentials file stops Load with the cause, and no key is
// taken from anywhere else (no generated fallback).
func TestLoadCredentialsFile_UnusableFilesFailClearly(t *testing.T) {
	for _, tc := range []struct {
		name    string
		config  string
		prepare func(t *testing.T, dir string)
		want    string
	}{
		{name: "missing", config: namingConfig, want: "does not exist. Restore it from your secret manager"},
		{name: "readable by others", config: namingConfig, prepare: func(t *testing.T, dir string) {
			writeEnv(t, dir, credentialsBody(), 0o644)
		}, want: "has mode 0644: other users may read or change it (chmod 0600"},
		{name: "readable by the group", config: namingConfig, prepare: func(t *testing.T, dir string) {
			writeEnv(t, dir, credentialsBody(), 0o640)
		}, want: "has mode 0640"},
		{name: "a symbolic link", config: namingConfig, prepare: func(t *testing.T, dir string) {
			target := filepath.Join(t.TempDir(), "elsewhere.env")
			require.NoError(t, os.WriteFile(target, []byte(credentialsBody()), 0o600))
			require.NoError(t, os.Symlink(target, filepath.Join(dir, "talon.env")))
		}, want: "is a symbolic link; it is not followed"},
		{name: "a FIFO (never blocks)", config: namingConfig, prepare: func(t *testing.T, dir string) {
			require.NoError(t, syscall.Mkfifo(filepath.Join(dir, "talon.env"), 0o600))
		}, want: "is not a regular file"},
		{name: "a path instead of a name", config: "credentials_file: ../talon.env\n", prepare: func(t *testing.T, dir string) {
			writeEnv(t, dir, credentialsBody(), 0o600)
		}, want: "must be the bare name of a file next to it"},
		{name: "an absolute path", config: "credentials_file: /etc/passwd\n", want: "must be the bare name of a file next to it"},
		{name: "not a string", config: "credentials_file: [talon.env]\n", want: "must be the bare name"},
		{name: "keys in the config too", config: namingConfig + "secrets_key: " + strings.Repeat("e5", 32) + "\n", prepare: func(t *testing.T, dir string) {
			writeEnv(t, dir, credentialsBody(), 0o600)
		}, want: "sets secrets_key and names a key file"},
		{name: "malformed", config: namingConfig, prepare: func(t *testing.T, dir string) {
			writeEnv(t, dir, "TALON_SECRETS_KEY="+testSecretsKey+"\n", 0o600)
		}, want: "it does not set TALON_SIGNING_KEY, TALON_ADMIN_KEY"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := credentialsInstallation(t, tc.config, "")
			if tc.prepare != nil {
				tc.prepare(t, dir)
			}
			_, err := loadWithConfig(t, filepath.Join(dir, "talon.config.yaml"))
			require.Error(t, err)
			assert.Contains(t, err.Error(), "installation credentials:")
			assert.Contains(t, err.Error(), tc.want)
			assert.NotContains(t, err.Error(), testSecretsKey)
			assert.NotContains(t, err.Error(), testAdminKey)
			assert.Empty(t, os.Getenv("TALON_ADMIN_KEY"), "no key was taken from the file")
			assert.Empty(t, CredentialsFile())
		})
	}
}

// The config file that names a credentials file must be the user's own and
// not writable by others, and is not read through a symbolic link.
func TestLoadCredentialsFile_TheNamingConfigMustBeTrusted(t *testing.T) {
	t.Run("writable by the group", func(t *testing.T) {
		dir := credentialsInstallation(t, namingConfig, credentialsBody())
		cfgPath := filepath.Join(dir, "talon.config.yaml")
		require.NoError(t, os.Chmod(cfgPath, 0o664))
		_, err := loadWithConfig(t, cfgPath)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "must be a file only you can change")
		assert.Contains(t, err.Error(), "has mode 0664: other users may change it (chmod 0644")
	})
	t.Run("a symbolic link", func(t *testing.T) {
		dir := credentialsInstallation(t, namingConfig, credentialsBody())
		link := filepath.Join(dir, "linked.yaml")
		require.NoError(t, os.Symlink(filepath.Join(dir, "talon.config.yaml"), link))
		_, err := loadWithConfig(t, link)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "is a symbolic link")
	})
	t.Run("readable by others is fine (it holds no key)", func(t *testing.T) {
		dir := credentialsInstallation(t, namingConfig, credentialsBody())
		cfgPath := filepath.Join(dir, "talon.config.yaml")
		require.NoError(t, os.Chmod(cfgPath, 0o644))
		_, err := loadWithConfig(t, cfgPath)
		require.NoError(t, err)
	})
}

func writeEnv(t *testing.T, dir, body string, mode os.FileMode) {
	t.Helper()
	p := filepath.Join(dir, "talon.env")
	require.NoError(t, os.WriteFile(p, []byte(body), 0o600))
	require.NoError(t, os.Chmod(p, mode))
}

// The file is data: shell syntax is rejected, never run, and an error never
// echoes a value.
func TestParseCredentials_RejectsAnythingButTheThreeKeys(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "executed")
	valid := "TALON_SECRETS_KEY=" + testSecretsKey + "\nTALON_SIGNING_KEY=" + testSigningKey + "\n"
	for _, tc := range []struct{ name, body, want string }{
		{"export", valid + "export TALON_ADMIN_KEY=" + testAdminKey + "\n", "line 3 is not NAME=value"},
		{"quotes", valid + `TALON_ADMIN_KEY="` + testAdminKey + "\"\n", "line 3: the value of TALON_ADMIN_KEY"},
		{"command substitution", valid + "TALON_ADMIN_KEY=$(touch " + marker + ")" + testAdminKey + "\n", "the value of TALON_ADMIN_KEY"},
		{"backticks", valid + "TALON_ADMIN_KEY=`touch " + marker + "`" + testAdminKey + "\n", "the value of TALON_ADMIN_KEY"},
		{"a second command", valid + "TALON_ADMIN_KEY=" + testAdminKey + "; touch " + marker + "\n", "the value of TALON_ADMIN_KEY"},
		{"variable expansion", valid + "TALON_ADMIN_KEY=${HOME}" + testAdminKey + "\n", "the value of TALON_ADMIN_KEY"},
		{"leading space", valid + " TALON_ADMIN_KEY=" + testAdminKey + "\n", "line 3 is not NAME=value"},
		{"carriage return", valid + "TALON_ADMIN_KEY=" + testAdminKey + "\r\n", "the value of TALON_ADMIN_KEY"},
		{"another variable", valid + "TALON_ADMIN_KEY=" + testAdminKey + "\nOPENAI_API_KEY=sk-provider-0123456789\n", "line 4 is not NAME=value for one of TALON_SECRETS_KEY, TALON_SIGNING_KEY, TALON_ADMIN_KEY"},
		{"a non-Talon variable that changes behaviour", valid + "TALON_ADMIN_KEY=" + testAdminKey + "\nLD_PRELOAD=/tmp/x.so\n", "line 4 is not NAME=value for one of"},
		{"a duplicate", valid + "TALON_ADMIN_KEY=" + testAdminKey + "\nTALON_ADMIN_KEY=" + strings.Repeat("f", 64) + "\n", "line 4 sets TALON_ADMIN_KEY a second time"},
		{"a line without =", valid + testAdminKey + "\n", "line 3 is not NAME=value"},
		{"a missing key", valid, "it does not set TALON_ADMIN_KEY"},
		{"an empty value", "TALON_SECRETS_KEY=\n", "the value of TALON_SECRETS_KEY is empty"},
		{"a secrets key of the wrong length", "TALON_SECRETS_KEY=abcd\nTALON_SIGNING_KEY=" + testSigningKey + "\nTALON_ADMIN_KEY=" + testAdminKey + "\n", "TALON_SECRETS_KEY: secrets_key must be exactly 32 bytes or 64 hex characters"},
		{"a short signing key", "TALON_SECRETS_KEY=" + testSecretsKey + "\nTALON_SIGNING_KEY=short\nTALON_ADMIN_KEY=" + testAdminKey + "\n", "TALON_SIGNING_KEY: signing_key must be at least 32 bytes"},
		{"a short admin key", valid + "TALON_ADMIN_KEY=admin\n", "TALON_ADMIN_KEY has 5 characters, fewer than 32"},
		{"not text", valid + "TALON_ADMIN_KEY=\xff\xfe" + testAdminKey + "\n", "not a text file"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseCredentials([]byte(tc.body))
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
			for _, v := range []string{testSecretsKey, testSigningKey, testAdminKey, "sk-provider-0123456789"} {
				assert.NotContains(t, err.Error(), v, "an error never echoes a value")
			}
		})
	}
	_, err := os.Stat(marker)
	require.True(t, os.IsNotExist(err), "nothing in a credentials file is ever executed")

	values, err := parseCredentials([]byte(credentialsBody()))
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"TALON_SECRETS_KEY": testSecretsKey, "TALON_SIGNING_KEY": testSigningKey, "TALON_ADMIN_KEY": testAdminKey}, values)
}

func TestServeHost_FromTheConfigFile(t *testing.T) {
	for config, want := range map[string]string{
		"agents_dir: ./agents\n":      "",
		"serve:\n  host: 127.0.0.1\n": "127.0.0.1",
	} {
		resetViper(t)
		p := filepath.Join(t.TempDir(), "talon.config.yaml")
		require.NoError(t, os.WriteFile(p, []byte(config), 0o600))
		viper.SetConfigFile(p)
		require.NoError(t, viper.ReadInConfig())
		assert.Equal(t, want, ServeHost())
	}
}
