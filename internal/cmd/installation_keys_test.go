package cmd

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/config"
)

// readConfigLikeTheCLI reads the config file and the credentials file it
// names the way every talon command does (initConfig), as a new process:
// no key variable is inherited.
func readConfigLikeTheCLI(t *testing.T, path string) {
	t.Helper()
	for _, name := range config.CredentialNames() {
		t.Setenv(name, "")
	}
	viper.SetConfigFile(path)
	config.RecordFileRead(viper.ReadInConfig())
	config.LoadCredentialsFile()
	t.Cleanup(func() {
		viper.Reset()
		viper.SetEnvPrefix("TALON")
		viper.AutomaticEnv()
		viper.SetDefault(config.KeyDefaultPolicy, config.DefaultPolicy)
		viper.SetDefault(config.KeyAgentsReloadEvery, config.DefaultAgentsReloadInterval)
		viper.SetDefault(config.KeyOrphanRetentionDays, config.DefaultOrphanRetentionDays)
		viper.SetDefault(config.KeyMaxAttachmentMB, config.DefaultMaxAttachMB)
		viper.SetDefault(config.KeyOllamaBaseURL, config.DefaultOllamaURL)
		_ = viper.BindPFlag("log_level", rootCmd.PersistentFlags().Lookup("log-level"))
		_ = viper.BindPFlag("log_format", rootCmd.PersistentFlags().Lookup("log-format"))
		config.RecordFileRead(nil)
		config.LoadCredentialsFile() // no config file now: clears the recorded outcome
	})
}

// secureInstallation is an installation made by `talon init --gateway`,
// used without sourcing anything, with one registered use case: its vault
// and evidence exist, under the keys of its talon.env.
func secureInstallation(t *testing.T) (dir string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("credentials files are loaded on Linux and macOS")
	}
	dir, dataDir := gatewayInitDirs(t)
	_, err := initGatewayIn(dir, dataDir)
	require.NoError(t, err)
	prevWd, err := os.Getwd()
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.Chdir(prevWd) })
	require.NoError(t, os.Chdir(dir))
	t.Setenv("TALON_DATA_DIR", dataDir)
	t.Setenv("TALON_GATEWAY_CONFIG", "")
	t.Setenv("TALON_AGENTS_DIR", "")
	readConfigLikeTheCLI(t, filepath.Join(dir, gatewayInitConfigFile))
	cfg, err := config.Load()
	require.NoError(t, err)
	require.False(t, cfg.UsingDefaultKeys(), "the keys come from talon.env, nothing was sourced")
	resetAgentsAddFlags(t)
	agentsAddNoCompanyPolicy = false
	require.NoError(t, runAgentsAdd(context.Background(), io.Discard, cfg, "app1"))
	return dir
}

// replaceKey rewrites one key of talon.env (as a wrongly restored or
// another installation's file would) and reads the installation again.
func replaceKey(t *testing.T, dir, name string) *config.Config {
	t.Helper()
	path := filepath.Join(dir, gatewayInitEnvFile)
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	var lines []string
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, name+"=") {
			line = name + "=" + strings.Repeat("7", 64)
		}
		lines = append(lines, line)
	}
	require.NoError(t, os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0o600))
	readConfigLikeTheCLI(t, filepath.Join(dir, gatewayInitConfigFile))
	cfg, err := config.Load()
	require.NoError(t, err, "the replaced file is well-formed: only its key is foreign")
	return cfg
}

// A secure installation never writes a secret or signs evidence under keys
// that do not open its existing vault or verify its newest evidence record
// (today a mismatched key adds entries under a second key silently).
func TestCheckInstallationKeys_ForeignKeysStopWritesClearly(t *testing.T) {
	t.Run("a vault key that decrypts none of the vault", func(t *testing.T) {
		dir := secureInstallation(t)
		cfg := replaceKey(t, dir, "TALON_SECRETS_KEY")
		err := checkInstallationKeys(context.Background(), cfg)
		require.Error(t, err)
		require.Contains(t, err.Error(), "TALON_SECRETS_KEY from "+filepath.Join(dir, gatewayInitEnvFile)+" decrypts none of the")
		require.Contains(t, err.Error(), "Nothing was written")

		before := treeState(t, filepath.Join(dir, gatewayInitAgentsDir))
		vaultBefore, err := os.ReadFile(cfg.SecretsDBPath())
		require.NoError(t, err)
		err = runAgentsAdd(context.Background(), io.Discard, cfg, "app2")
		require.Error(t, err)
		require.Contains(t, err.Error(), "decrypts none of the")
		require.Equal(t, before, treeState(t, filepath.Join(dir, gatewayInitAgentsDir)), "no agent file was written")
		vaultAfter, err := os.ReadFile(cfg.SecretsDBPath())
		require.NoError(t, err)
		require.Equal(t, vaultBefore, vaultAfter, "no secret was added under the second key")
	})
	t.Run("a signing key that does not verify the newest evidence", func(t *testing.T) {
		dir := secureInstallation(t)
		cfg := replaceKey(t, dir, "TALON_SIGNING_KEY")
		err := checkInstallationKeys(context.Background(), cfg)
		require.Error(t, err)
		require.Contains(t, err.Error(), "TALON_SIGNING_KEY from "+filepath.Join(dir, gatewayInitEnvFile)+" does not verify the newest evidence record")
		err = runAgentsAdd(context.Background(), io.Discard, cfg, "app2")
		require.Error(t, err)
		require.Contains(t, err.Error(), "does not verify the newest evidence record")
		_, statErr := os.Stat(filepath.Join(dir, gatewayInitAgentsDir, "app2"))
		require.True(t, os.IsNotExist(statErr), "nothing was registered under the second key")
	})
	t.Run("the installation's own keys pass", func(t *testing.T) {
		secureInstallation(t)
		cfg, err := config.Load()
		require.NoError(t, err)
		require.NoError(t, checkInstallationKeys(context.Background(), cfg))
	})
}

// Installations configured otherwise are not checked here: unchanged.
func TestCheckInstallationKeys_LegacyInstallationsUnchanged(t *testing.T) {
	dir := secureInstallation(t)
	// The same installation, its config no longer naming talon.env, keys
	// from the environment as before #575, one of them foreign.
	cfgPath := filepath.Join(dir, gatewayInitConfigFile)
	raw, err := os.ReadFile(cfgPath)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(cfgPath, []byte(strings.Replace(string(raw), "credentials_file: talon.env\n", "", 1)), 0o600))
	readConfigLikeTheCLI(t, cfgPath)
	require.Empty(t, config.CredentialsFile())
	t.Setenv("TALON_SECRETS_KEY", strings.Repeat("7", 64))
	t.Setenv("TALON_SIGNING_KEY", strings.Repeat("8", 64))
	cfg, err := config.Load()
	require.NoError(t, err)
	require.NoError(t, checkInstallationKeys(context.Background(), cfg))
}

// A program talon starts (the browser opener) gets no installation key.
func TestEnvironWithoutInstallationKeys(t *testing.T) {
	t.Setenv("TALON_ADMIN_KEY", strings.Repeat("a", 64))
	t.Setenv("TALON_SECRETS_KEY", strings.Repeat("b", 64))
	t.Setenv("TALON_SIGNING_KEY", strings.Repeat("c", 64))
	t.Setenv("TALON_DATA_DIR", "/kept")
	env := strings.Join(environWithoutInstallationKeys(), "\n")
	require.NotContains(t, env, "TALON_ADMIN_KEY=")
	require.NotContains(t, env, "TALON_SECRETS_KEY=")
	require.NotContains(t, env, "TALON_SIGNING_KEY=")
	require.Contains(t, env, "TALON_DATA_DIR=/kept")
}
