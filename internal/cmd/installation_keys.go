package cmd

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/secrets"
)

// openVault opens the vault for a command that may write or delete in it:
// `talon secrets set`, `delete`, `rotate` (openSecretsStore) and the key
// write of `talon agents add` (#575). In an installation whose config names
// its key file, a TALON_SECRETS_KEY that decrypts none of the vault's
// existing entries is refused: another installation's data directory or a
// replaced key file must not get secrets written or deleted under a second
// key. Installations configured otherwise are unchanged; talon doctor
// (secrets_key_decrypts_vault) reports such a key for every installation.
func openVault(ctx context.Context, cfg *config.Config) (*secrets.SecretStore, error) {
	if err := checkVaultKey(ctx, cfg); err != nil {
		return nil, err
	}
	return secrets.NewSecretStore(cfg.SecretsDBPath(), cfg.SecretsKey)
}

// checkVaultKey refuses a key from the installation's key file that
// decrypts none of an existing vault's secrets. It only reads the vault.
func checkVaultKey(ctx context.Context, cfg *config.Config) error {
	if source := config.CredentialsFile(); source != "" {
		if _, err := os.Stat(cfg.SecretsDBPath()); err == nil {
			rep, err := secrets.VerifyFile(ctx, cfg.SecretsDBPath(), cfg.SecretsKey)
			if err != nil {
				return fmt.Errorf("checking that TALON_SECRETS_KEY from %s opens the vault %s: %w", source, cfg.SecretsDBPath(), err)
			}
			if rep.Entries > 0 && len(rep.Undecryptable) == rep.Entries {
				return fmt.Errorf("TALON_SECRETS_KEY from %s decrypts none of the %d secret(s) in %s: it is not the key that vault was created with (another installation's data directory, or a replaced key file). Nothing was written. Restore the original key, or use this installation's own data directory", source, rep.Entries, cfg.SecretsDBPath())
			}
		}
	}
	return nil
}

// environWithoutInstallationKeys is the environment for a program talon
// starts (the browser opener): the installation keys stay in this process,
// whether they came from the environment or from the key file.
func environWithoutInstallationKeys() []string {
	drop := map[string]bool{}
	for _, name := range config.CredentialNames() {
		drop[name] = true
	}
	var env []string
	for _, kv := range os.Environ() {
		if name, _, _ := strings.Cut(kv, "="); !drop[name] {
			env = append(env, kv)
		}
	}
	return env
}
