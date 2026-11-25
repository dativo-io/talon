package cmd

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/secrets"
)

// checkInstallationKeys refuses keys that are not this installation's
// before a command writes with them (#575). It applies to an installation
// whose config names its credentials file (`talon init --gateway`): there
// the secrets key must decrypt the existing vault (at least one entry, when
// it has entries) and the signing key must verify the newest evidence
// record. A vault or evidence written under another key — another
// installation's data directory, a replaced or wrongly restored key file —
// then stops `talon serve`, `talon agents add` and `talon secrets set`
// instead of silently adding secrets or evidence under a second key.
// Installations configured otherwise are not checked here (unchanged);
// `talon doctor` reports a vault key that does not decrypt for every one.
func checkInstallationKeys(ctx context.Context, cfg *config.Config) error {
	source := config.CredentialsFile()
	if source == "" {
		return nil
	}
	if _, err := os.Stat(cfg.SecretsDBPath()); err == nil {
		rep, err := secrets.VerifyFile(ctx, cfg.SecretsDBPath(), cfg.SecretsKey)
		if err != nil {
			return fmt.Errorf("checking that TALON_SECRETS_KEY from %s opens the vault %s: %w", source, cfg.SecretsDBPath(), err)
		}
		if rep.Entries > 0 && len(rep.Undecryptable) == rep.Entries {
			return fmt.Errorf("TALON_SECRETS_KEY from %s decrypts none of the %d secret(s) in %s: it is not the key that vault was created with (another installation's data directory, or a replaced key file). Nothing was written. Restore the original key, or use this installation's own data directory; Talon does not write under a second key", source, rep.Entries, cfg.SecretsDBPath())
		}
	}
	if _, err := os.Stat(cfg.EvidenceDBPath()); err == nil {
		store, err := evidence.OpenReadOnly(cfg.EvidenceDBPath(), cfg.SigningKey)
		if err != nil {
			if strings.Contains(strings.ToLower(err.Error()), "no such table") {
				return nil // a store being created: no record was ever signed in it
			}
			return fmt.Errorf("checking that TALON_SIGNING_KEY from %s verifies the evidence in %s: %w", source, cfg.EvidenceDBPath(), err)
		}
		defer store.Close()
		newest, err := store.List(ctx, "", "", time.Time{}, time.Time{}, 1)
		if err != nil {
			return fmt.Errorf("checking that TALON_SIGNING_KEY from %s verifies the evidence in %s: %w", source, cfg.EvidenceDBPath(), err)
		}
		if len(newest) == 1 && !store.VerifyRecord(&newest[0]) {
			return fmt.Errorf("TALON_SIGNING_KEY from %s does not verify the newest evidence record (%s) in %s: it is not the key this installation signs with (another installation's data directory, or a replaced key file). Nothing was written. Restore the original key, or use this installation's own data directory; Talon does not sign under a second key", source, newest[0].ID, cfg.EvidenceDBPath())
		}
	}
	return nil
}

// environWithoutInstallationKeys is the environment for a program talon
// starts (the browser opener): the installation keys stay in this process,
// whether they came from the environment or from the credentials file.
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
