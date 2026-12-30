package doctor

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unicode"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/agentcatalog"
	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/gateway"
	"github.com/dativo-io/talon/internal/secrets"
)

// Onboarding failure modes (#575), each reported accurately, read-only and
// without a secret value in any message.

const (
	keySupport = "tk-support-0123456789abcdef"
	keyHR      = "tk-hr-0123456789abcdef"
)

// onboardingFleet is two use cases under agents_dir, as `talon agents add`
// writes them (tenant default, one key binding each).
func onboardingFleet(t *testing.T) (cfg *config.Config, agentsDir string) {
	t.Helper()
	dataDir := t.TempDir()
	agentsDir = filepath.Join(dataDir, "agents")
	t.Setenv("TALON_DATA_DIR", dataDir)
	t.Setenv("TALON_AGENTS_DIR", agentsDir)
	t.Setenv("TALON_SECRETS_KEY", strings.Repeat("s", 32))
	for _, a := range []struct{ dir, name, secret string }{{"customer-support", "customer-support", "customer-support-talon-key"}, {"hr-copilot", "hr-copilot", "hr-copilot-talon-key"}} {
		d := filepath.Join(agentsDir, a.dir)
		require.NoError(t, os.MkdirAll(d, 0o755))
		y := "agent:\n  name: " + a.name + "\n  version: \"1.0.0\"\n  key:\n    secret_name: " + a.secret + "\npolicies:\n  cost_limits: {}\n"
		require.NoError(t, os.WriteFile(filepath.Join(d, "agent.talon.yaml"), []byte(y), 0o600))
	}
	cfg, err := config.Load()
	require.NoError(t, err)
	return cfg, agentsDir
}

func storeSecret(t *testing.T, cfg *config.Config, name, value string, acl secrets.ACL) {
	t.Helper()
	store, err := secrets.NewSecretStore(cfg.SecretsDBPath(), cfg.SecretsKey)
	require.NoError(t, err)
	defer store.Close()
	require.NoError(t, store.Set(context.Background(), name, []byte(value), acl))
}

// fleet is what Run loads once and hands to every check of the use cases.
func fleet(t *testing.T, cfg *config.Config) []agentcatalog.CatalogAgent {
	t.Helper()
	agents, err := useCases(context.Background(), cfg)
	require.NoError(t, err)
	return agents
}

func byName(results []CheckResult) map[string]CheckResult {
	m := map[string]CheckResult{}
	for _, r := range results {
		m[r.Name] = r
	}
	return m
}

func assertNoSecretValue(t *testing.T, results []CheckResult, values ...string) {
	t.Helper()
	for _, r := range results {
		for _, v := range values {
			assert.NotContains(t, r.Message+r.Fix, v, "%s printed a secret value", r.Name)
		}
	}
}

// vaultFingerprint is the vault's bytes plus its access-log row count: a
// read-only check changes neither.
func vaultFingerprint(t *testing.T, cfg *config.Config) string {
	t.Helper()
	b, err := os.ReadFile(cfg.SecretsDBPath())
	require.NoError(t, err)
	db, err := sql.Open("sqlite3", "file:"+cfg.SecretsDBPath()+"?mode=ro")
	require.NoError(t, err)
	defer db.Close()
	var n, counted int
	require.NoError(t, db.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM secret_access_log`).Scan(&n))
	require.NoError(t, db.QueryRowContext(context.Background(), `SELECT COALESCE(SUM(access_count),0) FROM secrets`).Scan(&counted))
	sum := sha256.Sum256(b)
	return fmt.Sprintf("%s log=%d counted=%d", hex.EncodeToString(sum[:]), n, counted)
}

func TestConfigLoadFailure_FixMatchesTheCause(t *testing.T) {
	perm := configLoadFailure(fmt.Errorf("open talon.config.yaml: %w", fs.ErrPermission))
	assert.Equal(t, "fail", perm.Status)
	assert.Contains(t, perm.Fix, "readable")
	assert.NotContains(t, perm.Fix, "YAML")

	parse := configLoadFailure(viper.ConfigParseError{})
	assert.Contains(t, parse.Fix, "YAML")

	missing := configLoadFailure(fmt.Errorf("open x.yaml: %w", fs.ErrNotExist))
	assert.Contains(t, missing.Fix, "--config")
}

// An existing config file that cannot be used is the ONE reported cause: no
// cascade of checks judging the configless defaults instead (the false
// "no LLM provider configured", "agent.talon.yaml not found").
func TestRun_UnusableConfigIsTheOneCause(t *testing.T) {
	t.Setenv("TALON_DATA_DIR", t.TempDir())
	config.RecordFileRead(fmt.Errorf("open talon.config.yaml: %w", fs.ErrPermission))
	t.Cleanup(func() { config.RecordFileRead(nil) })

	report := Run(context.Background(), Options{GatewayConfigPath: "talon.config.yaml", SkipUpstream: true})
	assert.Equal(t, "fail", report.Status)
	got := byName(report.Checks)
	require.Contains(t, got, "config_load")
	assert.Contains(t, got["config_load"].Message, "permission denied")
	for _, absent := range []string{"llm_keys", "policy_valid", "gateway_config_valid", "gateway_agent_identity"} {
		assert.NotContains(t, got, absent, "a check judging defaults must not run while the config file cannot be read")
	}
}

func TestCheckVaultKey_ProvesTheKeyDecryptsTheVault(t *testing.T) {
	cfg, _ := onboardingFleet(t)
	assert.Equal(t, "pass", checkVaultKey(context.Background(), cfg).Status, "no vault yet")

	storeSecret(t, cfg, "customer-support-talon-key", keySupport, secrets.ACL{})
	storeSecret(t, cfg, "hr-copilot-talon-key", keyHR, secrets.ACL{})
	ok := checkVaultKey(context.Background(), cfg)
	assert.Equal(t, "pass", ok.Status)
	assert.Contains(t, ok.Message, "all 2")

	before := vaultFingerprint(t, cfg)
	wrong := *cfg
	wrong.SecretsKey = strings.Repeat("w", 32)
	bad := checkVaultKey(context.Background(), &wrong)
	assert.Equal(t, "fail", bad.Status)
	assert.Contains(t, bad.Message, "decrypts none of the 2")
	assert.Contains(t, bad.Fix, "Restore")
	assert.Contains(t, bad.Fix, "do not re-set")
	assert.Equal(t, before, vaultFingerprint(t, cfg), "verification reads only")
}

// With two use cases each gets its own verdict: a problem with one never
// hides the other, and each cause has its own fix — never a re-set for a
// secret that exists but does not decrypt.
func TestCheckUseCaseKeys_OneVerdictPerUseCase(t *testing.T) {
	t.Run("both resolve", func(t *testing.T) {
		cfg, _ := onboardingFleet(t)
		storeSecret(t, cfg, "customer-support-talon-key", keySupport, secrets.ACL{})
		storeSecret(t, cfg, "hr-copilot-talon-key", keyHR, secrets.ACL{})
		before := vaultFingerprint(t, cfg)
		res := checkUseCaseKeys(context.Background(), cfg, fleet(t, cfg))
		got := byName(res)
		assert.Equal(t, "pass", got["use_case_key:customer-support"].Status)
		assert.Equal(t, "pass", got["use_case_key:hr-copilot"].Status)
		assertNoSecretValue(t, res, keySupport, keyHR)
		assert.Equal(t, before, vaultFingerprint(t, cfg), "no access-log row, no counter, no byte changed")
	})
	t.Run("the second key is missing", func(t *testing.T) {
		cfg, _ := onboardingFleet(t)
		storeSecret(t, cfg, "customer-support-talon-key", keySupport, secrets.ACL{})
		got := byName(checkUseCaseKeys(context.Background(), cfg, fleet(t, cfg)))
		assert.Equal(t, "pass", got["use_case_key:customer-support"].Status)
		hr := got["use_case_key:hr-copilot"]
		assert.Equal(t, "fail", hr.Status)
		assert.Contains(t, hr.Message, "not in the vault")
		assert.Contains(t, hr.Fix, "talon secrets set hr-copilot-talon-key --tenant default --agent hr-copilot")
	})
	t.Run("ACL scoped to another use case", func(t *testing.T) {
		cfg, _ := onboardingFleet(t)
		storeSecret(t, cfg, "customer-support-talon-key", keySupport, secrets.ACL{})
		storeSecret(t, cfg, "hr-copilot-talon-key", keyHR, secrets.ACL{Agents: []string{"customer-support"}})
		hr := byName(checkUseCaseKeys(context.Background(), cfg, fleet(t, cfg)))["use_case_key:hr-copilot"]
		assert.Equal(t, "fail", hr.Status)
		assert.Contains(t, hr.Message, "ACL")
		assert.Contains(t, hr.Fix, "Review the stored secret ACL")
		assert.Contains(t, hr.Fix, "do not re-set")
		assert.NotContains(t, hr.Fix, "talon secrets set", "an ACL denial must not lead to a destructive secret overwrite")
	})
	t.Run("secrets key changed", func(t *testing.T) {
		cfg, _ := onboardingFleet(t)
		storeSecret(t, cfg, "customer-support-talon-key", keySupport, secrets.ACL{})
		storeSecret(t, cfg, "hr-copilot-talon-key", keyHR, secrets.ACL{})
		wrong := *cfg
		wrong.SecretsKey = strings.Repeat("w", 32)
		res := checkUseCaseKeys(context.Background(), &wrong, fleet(t, cfg))
		for _, name := range []string{"use_case_key:customer-support", "use_case_key:hr-copilot"} {
			r := byName(res)[name]
			assert.Equal(t, "fail", r.Status, name)
			assert.Contains(t, r.Message, "cannot be decrypted")
			assert.Contains(t, r.Fix, "do not re-set")
		}
		assertNoSecretValue(t, res, keySupport, keyHR)
	})
	t.Run("a whitespace-only key is empty, as the runtime reads it", func(t *testing.T) {
		cfg, _ := onboardingFleet(t)
		storeSecret(t, cfg, "customer-support-talon-key", keySupport, secrets.ACL{})
		storeSecret(t, cfg, "hr-copilot-talon-key", "  \n", secrets.ACL{})
		hr := byName(checkUseCaseKeys(context.Background(), cfg, fleet(t, cfg)))["use_case_key:hr-copilot"]
		assert.Equal(t, "fail", hr.Status, hr.Message)
		assert.Contains(t, hr.Message, "empty")
		_, _, err := GatewayIdentityPreflight(context.Background())
		assert.ErrorContains(t, err, "empty value", "the identity dry-run talon serve runs refuses the same key")
	})
	t.Run("no vault at all is reported, and not created", func(t *testing.T) {
		cfg, _ := onboardingFleet(t)
		res := checkUseCaseKeys(context.Background(), cfg, fleet(t, cfg))
		assert.Equal(t, "fail", byName(res)["use_case_key:hr-copilot"].Status)
		_, err := os.Stat(cfg.SecretsDBPath())
		assert.True(t, errors.Is(err, os.ErrNotExist), "doctor never creates a vault")
	})
}

// The identity dry-run reads keys through the read-only vault: running the
// whole doctor leaves the vault byte-identical and logs no access.
func TestRun_LeavesTheVaultUntouched(t *testing.T) {
	cfg, _ := onboardingFleet(t)
	storeSecret(t, cfg, "customer-support-talon-key", keySupport, secrets.ACL{})
	storeSecret(t, cfg, "hr-copilot-talon-key", keyHR, secrets.ACL{})
	storeSecret(t, cfg, "openai-api-key", "sk-provider-0123456789", secrets.ACL{})
	gw := filepath.Join(t.TempDir(), "talon.config.yaml")
	require.NoError(t, os.WriteFile(gw, []byte("gateway:\n  enabled: true\n  providers:\n    openai:\n      enabled: true\n      secret_name: \"openai-api-key\"\n      base_url: \"http://127.0.0.1:9\"\n"), 0o600))
	before := vaultFingerprint(t, cfg)
	report := Run(context.Background(), Options{GatewayConfigPath: gw, SkipUpstream: true})
	got := byName(report.Checks)
	assert.Equal(t, "pass", got["use_case_key:hr-copilot"].Status)
	assert.Equal(t, "pass", got["gateway_secrets_openai"].Status, got["gateway_secrets_openai"].Message)
	assert.Equal(t, "pass", got["gateway_agent_identity"].Status, got["gateway_agent_identity"].Message)
	assert.Equal(t, before, vaultFingerprint(t, cfg))
	_, _, err := GatewayIdentityPreflight(context.Background())
	require.NoError(t, err)
	assert.Equal(t, before, vaultFingerprint(t, cfg), "the identity dry-run is read-only too")
	assertNoSecretValue(t, report.Checks, keySupport, keyHR, "sk-provider-0123456789")
}

// The gateway reads a provider key as the requesting use case (its tenant
// and name, ACL-checked on every request). Doctor reads it the same way,
// once per use case, and names the ones that cannot (review of #592, defect
// 5: it read the key as tenant "default", agent "*", an identity no request
// has, so a key scoped to every use case failed and a key scoped to one
// named nobody).
func TestCheckGatewaySecrets_ReadsTheKeyAsEachUseCase(t *testing.T) {
	gw := &gateway.GatewayConfig{Providers: map[string]gateway.ProviderConfig{"openai": {Enabled: true, SecretName: "openai-api-key"}}}
	var many []agentcatalog.CatalogAgent
	for i := 1; i <= 8; i++ {
		many = append(many, agentcatalog.CatalogAgent{Name: fmt.Sprintf("uc-%d", i)})
	}
	for name, c := range map[string]struct {
		acl             secrets.ACL
		agents          []agentcatalog.CatalogAgent // nil: the two registered use cases
		status          string
		names, unnamed  []string
		noUseCaseLoaded bool
	}{
		"scoped to every use case":             {acl: secrets.ACL{Tenants: []string{"default"}, Agents: []string{"customer-support", "hr-copilot"}}, status: "pass"},
		"unscoped":                             {status: "pass"},
		"scoped to one use case":               {acl: secrets.ACL{Agents: []string{"customer-support"}}, status: "fail", names: []string{"1 of 2", "hr-copilot"}, unnamed: []string{"customer-support"}},
		"more use cases than one line names":   {acl: secrets.ACL{Agents: []string{"uc-1"}}, agents: many, status: "fail", names: []string{"7 of 8", "uc-2", "uc-6"}, unnamed: []string{"uc-1", "uc-7", "uc-8"}},
		"no use case loaded: nothing reads it": {status: "warn", names: []string{"not checked"}, noUseCaseLoaded: true},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, _ := onboardingFleet(t)
			storeSecret(t, cfg, "openai-api-key", "sk-provider-0123456789", c.acl)
			agents := c.agents
			if agents == nil && !c.noUseCaseLoaded {
				agents = fleet(t, cfg)
			}
			res := checkGatewaySecrets(context.Background(), gw, agents)
			require.Len(t, res, 1)
			assert.Equal(t, c.status, res[0].Status, res[0].Message)
			for _, n := range c.names {
				assert.Contains(t, res[0].Message, n)
			}
			for _, n := range c.unnamed {
				assert.NotContains(t, res[0].Message, n)
			}
			assert.NotContains(t, res[0].Message, `agent "*"`, "no request has that identity")
			assert.NotContains(t, res[0].Fix, "talon secrets set", "the key exists: setting it again replaces it and its ACL")
			assertNoSecretValue(t, res, "sk-provider-0123456789")
		})
	}
}

// retentionFleet is the fleet of #764: three tenants and two entries of one
// provider. acme may use only anthropic-zdr, globex only anthropic-30d,
// initech both.
func retentionFleet(t *testing.T) (*config.Config, *gateway.GatewayConfig, []agentcatalog.CatalogAgent) {
	t.Helper()
	dataDir := t.TempDir()
	agentsDir := filepath.Join(dataDir, "agents")
	t.Setenv("TALON_DATA_DIR", dataDir)
	t.Setenv("TALON_AGENTS_DIR", agentsDir)
	t.Setenv("TALON_SECRETS_KEY", strings.Repeat("s", 32))
	for tenant, providers := range map[string]string{"acme": "[anthropic-zdr]", "globex": "[anthropic-30d]", "initech": "[anthropic-zdr, anthropic-30d]"} {
		name := "contract-review-" + tenant
		d := filepath.Join(agentsDir, name)
		require.NoError(t, os.MkdirAll(d, 0o755))
		y := "agent:\n  name: " + name + "\n  version: \"1.0.0\"\n  tenant_id: " + tenant + "\n  key:\n    secret_name: " + name + "-key\npolicies:\n  cost_limits: {}\n  allowed_providers: " + providers + "\n"
		require.NoError(t, os.WriteFile(filepath.Join(d, "agent.talon.yaml"), []byte(y), 0o600))
	}
	cfg, err := config.Load()
	require.NoError(t, err)
	gw := &gateway.GatewayConfig{Providers: map[string]gateway.ProviderConfig{
		"anthropic-zdr": {Enabled: true, APIFamily: "anthropic", SecretName: "anthropic-zdr-key"},
		"anthropic-30d": {Enabled: true, APIFamily: "anthropic", SecretName: "anthropic-30d-key"},
	}}
	return cfg, gw, fleet(t, cfg)
}

// A provider key is read by the use cases that may send the provider a
// request, and by no other: a use case whose effective policy refuses the
// provider is refused before the key is read. Doctor counted every use case,
// so a key limited to the right ones failed, and the advice was to correct
// the ACL: to open the key to a use case that must not use it (#764). The
// limit is what stops a request when one line of a use case file is wrong.
func TestCheckGatewaySecrets_CountsOnlyUseCasesThatMayUseTheProvider(t *testing.T) {
	const value = "sk-provider-0123456789"
	for name, c := range map[string]struct {
		zdr, thirtyD   *secrets.ACL // nil: the key is not stored
		org            []string     // constraints.allowed_providers
		status         map[string]string
		names, unnamed map[string][]string
	}{
		"each key limited to the tenants that may use its entry": {
			zdr: &secrets.ACL{Tenants: []string{"acme", "initech"}}, thirtyD: &secrets.ACL{Tenants: []string{"globex", "initech"}},
			status:  map[string]string{"anthropic-zdr": "pass", "anthropic-30d": "pass"},
			names:   map[string][]string{"anthropic-30d": {"every use case that may use it (2)"}, "anthropic-zdr": {"every use case that may use it (2)"}},
			unnamed: map[string][]string{"anthropic-30d": {"contract-review-acme"}, "anthropic-zdr": {"contract-review-globex"}},
		},
		"limited by use case name, not by tenant": {
			zdr: &secrets.ACL{Agents: []string{"contract-review-acme", "contract-review-initech"}}, thirtyD: &secrets.ACL{Agents: []string{"contract-review-globex", "contract-review-initech"}},
			status: map[string]string{"anthropic-zdr": "pass", "anthropic-30d": "pass"},
		},
		"a use case that may use the entry cannot read its key": {
			zdr: &secrets.ACL{Tenants: []string{"acme", "initech"}}, thirtyD: &secrets.ACL{Tenants: []string{"globex"}},
			status:  map[string]string{"anthropic-zdr": "pass", "anthropic-30d": "fail"},
			names:   map[string][]string{"anthropic-30d": {"1 of 2", "contract-review-initech", "that may use this provider"}},
			unnamed: map[string][]string{"anthropic-30d": {"contract-review-acme", "contract-review-globex"}},
		},
		"no use case that may use the entry can read its key": {
			zdr: &secrets.ACL{Tenants: []string{"acme", "initech"}}, thirtyD: &secrets.ACL{Tenants: []string{"acme"}},
			status:  map[string]string{"anthropic-zdr": "pass", "anthropic-30d": "fail"},
			names:   map[string][]string{"anthropic-30d": {"2 of 2", "contract-review-globex", "contract-review-initech"}},
			unnamed: map[string][]string{"anthropic-30d": {"contract-review-acme"}},
		},
		"a key open to every tenant: the use case that may not use the entry can read it": {
			zdr: &secrets.ACL{Tenants: []string{"acme", "initech"}}, thirtyD: &secrets.ACL{},
			status: map[string]string{"anthropic-zdr": "pass", "anthropic-30d": "pass"},
			names:  map[string][]string{"anthropic-30d": {"every use case that may use it (2)", "1 use case that may not use this provider can read it too: contract-review-acme"}},
		},
		"the company allows one entry: nobody may use the other": {
			zdr: &secrets.ACL{Tenants: []string{"acme", "initech"}}, thirtyD: &secrets.ACL{Tenants: []string{"globex"}}, org: []string{"anthropic-zdr"},
			status: map[string]string{"anthropic-zdr": "pass", "anthropic-30d": "pass"},
			names:  map[string][]string{"anthropic-30d": {"no loaded use case may use this provider"}},
		},
		"a key that is not stored fails whoever may use the entry": {
			zdr: &secrets.ACL{Tenants: []string{"acme", "initech"}}, org: []string{"anthropic-zdr"},
			status: map[string]string{"anthropic-zdr": "pass", "anthropic-30d": "fail"},
			names:  map[string][]string{"anthropic-30d": {"not in the vault"}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, gw, agents := retentionFleet(t)
			require.Len(t, agents, 3)
			gw.OrganizationPolicy.Constraints.AllowedProviders = c.org
			if c.zdr != nil {
				storeSecret(t, cfg, "anthropic-zdr-key", value, *c.zdr)
			}
			if c.thirtyD != nil {
				storeSecret(t, cfg, "anthropic-30d-key", value, *c.thirtyD)
			}
			res := byName(checkGatewaySecrets(context.Background(), gw, agents))
			require.Len(t, res, 2)
			for provider, want := range c.status {
				r := res["gateway_secrets_"+provider]
				assert.Equal(t, want, r.Status, r.Message)
				for _, n := range c.names[provider] {
					assert.Contains(t, r.Message, n)
				}
				for _, n := range c.unnamed[provider] {
					assert.NotContains(t, r.Message+r.Fix, n, "a use case that may not use %s is no part of its finding", provider)
				}
				if want == "pass" {
					assert.Empty(t, r.Fix, "a key limited to the use cases that need it needs no change")
				}
				// Whatever the outcome, the advice never is to open the key.
				for _, wider := range []string{"every tenant", "all tenants", "every use case can", "remove the ACL", "without --tenant"} {
					assert.NotContains(t, r.Fix, wider)
				}
			}
			assertNoSecretValue(t, checkGatewaySecrets(context.Background(), gw, agents), value)
		})
	}
}

// treeSnapshot records every entry under root: path, type, mode, size and
// content digest (symlink targets for links). Doctor changes no stored data:
// it creates no directory or store, changes no stored record, secret or
// schema, and prints no key or secret value. Beside an existing evidence
// store in WAL mode, SQLite itself may leave an `evidence.db-shm` index file
// and an empty `evidence.db-wal`; they hold no stored data, and the stores'
// own files are byte-identical afterwards. Those two are the only entries
// left out; every other file is compared byte for byte.
func treeSnapshot(t *testing.T, root string) map[string]string {
	t.Helper()
	snap := map[string]string{}
	err := filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		switch {
		case fi.Mode()&os.ModeSymlink != 0:
			target, _ := os.Readlink(p)
			snap[rel] = "link->" + target
		case fi.IsDir():
			snap[rel] = "dir " + fi.Mode().String()
		default:
			if fi.Name() == "evidence.db-shm" || (fi.Name() == "evidence.db-wal" && fi.Size() == 0) {
				return nil
			}
			b, rerr := os.ReadFile(p)
			if rerr != nil {
				return rerr
			}
			sum := sha256.Sum256(b)
			snap[rel] = fmt.Sprintf("file %s %d %s", fi.Mode(), fi.Size(), hex.EncodeToString(sum[:8]))
		}
		return nil
	})
	require.NoError(t, err)
	return snap
}

// PR #592 review, finding 1: the old writability probe wrote a fixed-name
// file in the data directory — overwriting and deleting an existing one,
// and following a symlink to overwrite its target. Doctor now asks access(2)
// and writes nothing: both stay exactly as they were.
func TestRun_NeverTouchesAnExistingProbeNameOrItsSymlinkTarget(t *testing.T) {
	cfg, _ := onboardingFleet(t)
	require.NoError(t, os.MkdirAll(cfg.DataDir, 0o700))
	outside := filepath.Join(t.TempDir(), "precious.txt")
	require.NoError(t, os.WriteFile(outside, []byte("operator data"), 0o600))
	for _, name := range []string{".doctor-space-test", ".doctor-cache-write-test"} {
		require.NoError(t, os.WriteFile(filepath.Join(cfg.DataDir, name), []byte("keep me"), 0o600))
	}
	require.NoError(t, os.Symlink(outside, filepath.Join(cfg.DataDir, ".doctor-write-test")))
	enableCache(t)

	before := treeSnapshot(t, cfg.DataDir)
	report := Run(context.Background(), Options{SkipUpstream: true})
	got := byName(report.Checks)
	assert.Equal(t, "pass", got["data_dir_writable"].Status, got["data_dir_writable"].Message)
	assert.Equal(t, before, treeSnapshot(t, cfg.DataDir), "no entry of the data directory changed")
	b, err := os.ReadFile(outside)
	require.NoError(t, err)
	assert.Equal(t, "operator data", string(b), "a symlink's target is never written")
}

// enableCache turns the cache on through configuration (the nested
// cache.* keys have no environment-variable form), so the cache check runs.
func enableCache(t *testing.T) {
	t.Helper()
	viper.Set("cache", map[string]any{"enabled": true, "default_ttl": 3600, "similarity_threshold": 0.92, "max_entries_per_tenant": 10000})
	t.Cleanup(func() { viper.Set("cache", nil) })
}

// PR #592 review, finding 2: a doctor run on a FRESH installation creates
// nothing — no data directory, no evidence store, no vault, no cache
// directory — whether the data directory is missing or was created empty by
// the operator, and still reports what talon will create and whether it can.
func TestRun_FreshInstallationStaysEmpty(t *testing.T) {
	for name, precreate := range map[string]bool{"data directory missing": false, "data directory created empty": true} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			dataDir := filepath.Join(root, "data")
			if precreate {
				require.NoError(t, os.MkdirAll(dataDir, 0o700))
			}
			t.Setenv("TALON_DATA_DIR", dataDir)
			t.Setenv("TALON_AGENTS_DIR", "")
			t.Setenv("TALON_SECRETS_KEY", strings.Repeat("s", 32))
			enableCache(t)
			prev, _ := os.Getwd()
			require.NoError(t, os.Chdir(root))
			t.Cleanup(func() { _ = os.Chdir(prev) })

			before := treeSnapshot(t, root)
			report := Run(context.Background(), Options{SkipUpstream: true})
			assert.Equal(t, before, treeSnapshot(t, root), "doctor created something on a fresh installation")
			got := byName(report.Checks)
			assert.Equal(t, "pass", got["data_dir_writable"].Status, got["data_dir_writable"].Message)
			assert.Equal(t, "pass", got["evidence_db"].Status, got["evidence_db"].Message)
			assert.Equal(t, "pass", got["cache"].Status, got["cache"].Message)
			if !precreate {
				assert.Contains(t, got["data_dir_writable"].Message, "does not exist yet")
				assert.Contains(t, got["cache"].Message, "does not exist yet")
			}
		})
	}
}

// PR #592 review, finding 2: on an EXISTING installation (vault, evidence
// store, two use cases) every doctor path — config, use cases, system
// statistics, cache — leaves the whole tree byte-identical.
func TestRun_ExistingInstallationUnchanged(t *testing.T) {
	cfg, _ := onboardingFleet(t)
	storeSecret(t, cfg, "customer-support-talon-key", keySupport, secrets.ACL{})
	storeSecret(t, cfg, "hr-copilot-talon-key", keyHR, secrets.ACL{})
	ev, err := evidence.NewStore(cfg.EvidenceDBPath(), cfg.SigningKey)
	require.NoError(t, err)
	require.NoError(t, ev.Store(context.Background(), &evidence.Evidence{ID: "ev-1", CorrelationID: "c-1", TenantID: "default", AgentID: "customer-support", Timestamp: time.Now().UTC(), InvocationType: "gateway", PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow"}}))
	require.NoError(t, ev.Close())
	enableCache(t)
	// The store file read-only, as for an operator without write access:
	// a read-only open still reads it, a read-write open (which could
	// migrate it) cannot.
	require.NoError(t, os.Chmod(cfg.EvidenceDBPath(), 0o400))

	before := treeSnapshot(t, cfg.DataDir)
	report := Run(context.Background(), Options{SkipUpstream: true})
	assert.Equal(t, before, treeSnapshot(t, cfg.DataDir), "doctor changed the installation")
	got := byName(report.Checks)
	assert.Equal(t, "pass", got["evidence_stats"].Status, got["evidence_stats"].Message)
	assert.Contains(t, got["evidence_stats"].Message, "1 records")
	assert.Equal(t, "pass", got["disk_space"].Status, got["disk_space"].Message)
}

// PR #592 review, finding 2 (migration): an evidence store with an OLDER
// schema — the original evidence table, before the migrations that added
// columns — is read for statistics and never migrated: a read-write open
// would add the columns and change the file.
func TestRun_NeverMigratesAnOlderEvidenceStore(t *testing.T) {
	cfg, _ := onboardingFleet(t)
	require.NoError(t, os.MkdirAll(cfg.DataDir, 0o700))
	db, err := sql.Open("sqlite3", "file:"+cfg.EvidenceDBPath())
	require.NoError(t, err)
	_, err = db.ExecContext(context.Background(), `CREATE TABLE evidence (
		id TEXT PRIMARY KEY, correlation_id TEXT NOT NULL, timestamp TIMESTAMP NOT NULL,
		tenant_id TEXT NOT NULL, agent_id TEXT NOT NULL, invocation_type TEXT NOT NULL,
		evidence_json TEXT NOT NULL, signature TEXT NOT NULL);
		INSERT INTO evidence VALUES ('ev-old', 'c-old', '2026-01-01T00:00:00Z', 'default', 'legacy', 'gateway', '{}', 'sig');`)
	require.NoError(t, err)
	require.NoError(t, db.Close())

	before := treeSnapshot(t, cfg.DataDir)
	report := Run(context.Background(), Options{SkipUpstream: true})
	assert.Equal(t, before, treeSnapshot(t, cfg.DataDir), "doctor migrated or otherwise changed an older evidence store")
	got := byName(report.Checks)
	assert.Equal(t, "pass", got["evidence_stats"].Status, got["evidence_stats"].Message)
	assert.Contains(t, got["evidence_stats"].Message, "1 records")
}

// Provider upstream checks never print a configured URL beyond scheme and
// host: its userinfo or query can carry a credential (the Console shows
// configured URLs as scheme://host too). Failures
// are typed (refused, timeout, DNS), never the HTTP client's error text,
// which embeds the URL.
func TestCheckUpstream_NeverPrintsCredentialBearingURLParts(t *testing.T) {
	const pw, token = "s3cret-pw-0193", "leak-me-token-7731"
	allText := func(rs []CheckResult) string {
		var b strings.Builder
		for _, r := range rs {
			b.WriteString(r.Message + " | " + r.Fix + "\n")
		}
		return b.String()
	}
	t.Run("connection refused", func(t *testing.T) {
		ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
		require.NoError(t, err)
		addr := ln.Addr().String()
		require.NoError(t, ln.Close()) // nothing listens there now
		res := checkUpstream(context.Background(), "openai", "http://user:"+pw+"@"+addr+"/v1?api_key="+token)
		text := allText(res)
		assert.NotContains(t, text, pw)
		assert.NotContains(t, text, token)
		assert.Contains(t, text, "connection refused")
		assert.Contains(t, text, "http://"+addr, "scheme and host identify the endpoint")
	})
	t.Run("reachable", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
		defer srv.Close()
		res := checkUpstream(context.Background(), "openai", strings.Replace(srv.URL, "http://", "http://user:"+pw+"@", 1)+"/?token="+token)
		text := allText(res)
		assert.NotContains(t, text, pw)
		assert.NotContains(t, text, token)
		assert.Equal(t, "pass", byName(res)["gateway_upstream_openai"].Status)
	})
	t.Run("invalid URL", func(t *testing.T) {
		res := checkUpstream(context.Background(), "openai", "http://user:"+pw+"@bad host/?k="+token)
		text := allText(res)
		assert.NotContains(t, text, pw)
		assert.NotContains(t, text, token)
		assert.Equal(t, "fail", res[0].Status)
	})
}

// transportProblem names a transport failure by type only; an unknown error's
// text (which may embed a URL with a credential) is never echoed.
func TestTransportProblem_TypedOnly(t *testing.T) {
	const secret = "leak-7799"
	refused := &url.Error{Op: "Post", URL: "http://u:" + secret + "@h/x", Err: &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}}
	for _, c := range []struct {
		err  error
		want string
	}{
		{refused, "transport error: connection refused"},
		{&url.Error{Op: "Get", URL: "http://h/?k=" + secret, Err: &net.DNSError{Err: "no such host", Name: "h", IsNotFound: true}}, "transport error: DNS lookup failed"},
		{fmt.Errorf("wrapped: %w", context.DeadlineExceeded), "transport error: timeout"},
		{&url.Error{Op: "Get", URL: "http://h/?k=" + secret, Err: timeoutErr{}}, "transport error: timeout"},
		{errors.New("tls: handshake failure at http://u:" + secret + "@h"), "transport error (check address, TLS, DNS and egress)"},
	} {
		got := transportProblem(c.err)
		assert.Equal(t, c.want, got)
		assert.NotContains(t, got, secret)
	}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

// Review finding (#592, 2026-11-23): a remediation command must never turn a
// configured value into shell syntax. agent.key.secret_name and a provider's
// secret_name accept any non-empty string, so every interpolated value is
// rendered by shellWord. Proof by a real POSIX shell: the word parses back to
// exactly the value, and the canary commands inside the value never run.
var adversarialNames = []string{
	"plain-name_1.2",
	"two words",
	"x; touch pwned",
	"$(touch pwned)",
	"`touch pwned`",
	"x && touch pwned || touch pwned",
	"x | touch pwned > pwned",
	"it's",
	`back\slash "dq" $HOME *`,
	"ключ",
	"-leading-dash",
}

func shellOrSkip(t *testing.T) string {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no POSIX sh on PATH")
	}
	return sh
}

func TestShellWord_ParsesBackToTheValueAndRunsNothing(t *testing.T) {
	sh := shellOrSkip(t)
	for _, v := range adversarialNames {
		dir := t.TempDir()
		w, ok := shellWord(v)
		require.True(t, ok, "%q", v)
		cmd := exec.CommandContext(t.Context(), sh, "-c", "printf '%s' "+w)
		cmd.Dir = dir
		out, err := cmd.Output()
		require.NoError(t, err, "%q -> %s", v, w)
		assert.Equal(t, v, string(out), "the shell reads back exactly the value")
		assert.NoFileExists(t, filepath.Join(dir, "pwned"), "nothing in %q ran", v)
	}
	w, _ := shellWord("plain-name_1.2")
	assert.Equal(t, "plain-name_1.2", w, "an ordinary name stays readable")
	w, _ = shellWord("")
	assert.Equal(t, "''", w)
	// A value with a control or format character (an escape sequence, a
	// newline, a bidi override, a tab) is never rendered: raw, it would also
	// reach the terminal.
	for _, v := range []string{"a\nb", "\x1b[31mred", "x\u202ey", "tab\there"} {
		_, ok := shellWord(v)
		assert.False(t, ok, "%q", v)
	}
}

// The doctor's own fix text, end to end: the generated `talon secrets set`
// command is run by sh with `talon` replaced by a function printing its
// argv. The secret name is exactly one argument; the canaries never run.
func TestCheckUseCaseKeys_FixCommandsKeepSecretNameOneShellWord(t *testing.T) {
	sh := shellOrSkip(t)
	argv := func(t *testing.T, fix string) []string {
		t.Helper()
		i := strings.Index(fix, "printf '%s'")
		require.GreaterOrEqual(t, i, 0, "a runnable command: %s", fix)
		dir := t.TempDir()
		cmd := exec.CommandContext(t.Context(), sh, "-c", `talon() { for a; do printf '%s\n' "[$a]"; done; }; `+fix[i:])
		cmd.Dir = dir
		out, err := cmd.Output()
		require.NoError(t, err, fix)
		assert.NoFileExists(t, filepath.Join(dir, "pwned"), "nothing in the secret name ran: %s", fix)
		var args []string
		for _, l := range strings.Split(strings.TrimSuffix(string(out), "\n"), "\n") {
			args = append(args, strings.TrimSuffix(strings.TrimPrefix(l, "["), "]"))
		}
		return args
	}
	t.Run("a name with an escape sequence gets no command at all", func(t *testing.T) {
		cfg, agentsDir := onboardingFleet(t)
		p := filepath.Join(agentsDir, "hr-copilot", "agent.talon.yaml")
		require.NoError(t, os.WriteFile(p, []byte("agent:\n  name: hr-copilot\n  version: \"1.0.0\"\n  key:\n    secret_name: \"key\\x1b[31mred\"\npolicies:\n  cost_limits: {}\n"), 0o600))
		got := byName(checkUseCaseKeys(context.Background(), cfg, fleet(t, cfg)))["use_case_key:hr-copilot"]
		require.Equal(t, "fail", got.Status, got.Message)
		assert.Equal(t, unprintableNameFix, got.Fix)
		assert.NotContains(t, got.Message+got.Fix, "\x1b", "no raw escape byte reaches the terminal")
		assert.Contains(t, got.Message, `\x1b[31mred`, "the message shows the name escaped")
	})
	for _, name := range adversarialNames {
		if strings.HasPrefix(name, "-") {
			continue // a flag to the CLI, not a shell problem
		}
		t.Run(name, func(t *testing.T) {
			cfg, agentsDir := onboardingFleet(t)
			p := filepath.Join(agentsDir, "hr-copilot", "agent.talon.yaml")
			yamlName := "'" + strings.ReplaceAll(name, "'", "''") + "'"
			require.NoError(t, os.WriteFile(p, []byte("agent:\n  name: hr-copilot\n  version: \"1.0.0\"\n  key:\n    secret_name: "+yamlName+"\npolicies:\n  cost_limits: {}\n"), 0o600))
			storeSecret(t, cfg, "customer-support-talon-key", keySupport, secrets.ACL{})

			missing := byName(checkUseCaseKeys(context.Background(), cfg, fleet(t, cfg)))["use_case_key:hr-copilot"]
			require.Equal(t, "fail", missing.Status, missing.Message)
			assert.Equal(t, []string{"secrets", "set", name, "--tenant", "default", "--agent", "hr-copilot"}, argv(t, missing.Fix))

			storeSecret(t, cfg, name, "", secrets.ACL{})
			empty := byName(checkUseCaseKeys(context.Background(), cfg, fleet(t, cfg)))["use_case_key:hr-copilot"]
			require.Equal(t, "fail", empty.Status, empty.Message)
			require.Contains(t, empty.Message, "empty")
			assert.Equal(t, []string{"secrets", "set", name, "--tenant", "default", "--agent", "hr-copilot"}, argv(t, empty.Fix))
		})
	}
}

// The two older fixes that print a secret name use the same rendering.
func TestGatewayFixes_QuoteTheSecretName(t *testing.T) {
	const name = "openai key; touch pwned"
	cfg, _ := onboardingFleet(t)
	res := checkGatewaySecrets(context.Background(), &gateway.GatewayConfig{Providers: map[string]gateway.ProviderConfig{
		"openai": {Enabled: true, SecretName: name},
	}}, fleet(t, cfg))
	require.Len(t, res, 1)
	w, _ := shellWord(name)
	assert.Contains(t, res[0].Fix, "talon secrets set "+w)
	assert.NotContains(t, res[0].Fix, "set "+name)
}

// One cause, one fix, in the WHOLE report (review of #592, defects 1 and 2).
// Every line of a doctor run, not one check's lines, is held to three rules:
// no line advises `talon secrets set` for a secret that exists (ACL-denied
// or undecryptable: setting it again replaces it); a command stores only the
// secret that is missing, its name one shell word and the value on stdin;
// no control or format character of a configured name reaches the terminal.
func TestRun_WholeReport_OneCauseOneFix(t *testing.T) {
	const metachar = "k; touch pwned $(id) `id` && x"
	const control = "esc\x1b[31mRED\x1b[0m\nnewline"
	otherKey := func(cfg *config.Config) *config.Config {
		c := *cfg
		c.SecretsKey = strings.Repeat("w", 32)
		return &c
	}
	keyName := func(t *testing.T, agentsDir, yamlScalar string) {
		t.Helper()
		y := "agent:\n  name: hr-copilot\n  version: \"1.0.0\"\n  key:\n    secret_name: " + yamlScalar + "\npolicies:\n  cost_limits: {}\n"
		require.NoError(t, os.WriteFile(filepath.Join(agentsDir, "hr-copilot", "agent.talon.yaml"), []byte(y), 0o600))
	}
	for name, c := range map[string]struct {
		setup   func(t *testing.T, cfg *config.Config, agentsDir string)
		missing string   // the one secret that is not stored: the only name a command may store
		oneFix  []string // checks that report the same entry: one wording
	}{
		"ACL-denied key, fleet under agents_dir": {setup: func(t *testing.T, cfg *config.Config, _ string) {
			storeSecret(t, cfg, "hr-copilot-talon-key", keyHR, secrets.ACL{Agents: []string{"customer-support"}})
		}},
		"ACL-denied key, single agent.talon.yaml": {setup: func(t *testing.T, cfg *config.Config, agentsDir string) {
			storeSecret(t, cfg, "hr-copilot-talon-key", keyHR, secrets.ACL{Agents: []string{"customer-support"}})
			b, err := os.ReadFile(filepath.Join(agentsDir, "hr-copilot", "agent.talon.yaml"))
			require.NoError(t, err)
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, "agent.talon.yaml"), b, 0o600))
			t.Setenv("TALON_AGENTS_DIR", "")
			t.Chdir(dir)
		}},
		"undecryptable vault (another TALON_SECRETS_KEY)": {setup: func(t *testing.T, _ *config.Config, _ string) {
			t.Setenv("TALON_SECRETS_KEY", strings.Repeat("w", 32))
		}, oneFix: []string{"secrets_key_decrypts_vault", "use_case_key:customer-support", "use_case_key:hr-copilot", "gateway_secrets_openai"}},
		"one undecryptable entry": {setup: func(t *testing.T, cfg *config.Config, _ string) {
			storeSecret(t, otherKey(cfg), "hr-copilot-talon-key", keyHR, secrets.ACL{})
		}, oneFix: []string{"secrets_key_decrypts_vault", "use_case_key:hr-copilot"}},
		"name with shell metacharacters, not stored": {setup: func(t *testing.T, _ *config.Config, agentsDir string) {
			keyName(t, agentsDir, "'"+metachar+"'")
		}, missing: metachar},
		"name with shell metacharacters, its key is the admin key": {setup: func(t *testing.T, cfg *config.Config, agentsDir string) {
			keyName(t, agentsDir, "'"+metachar+"'")
			storeSecret(t, cfg, metachar, keyHR, secrets.ACL{})
			t.Setenv("TALON_ADMIN_KEY", keyHR)
		}},
		"name with ESC and a newline, undecryptable": {setup: func(t *testing.T, cfg *config.Config, agentsDir string) {
			keyName(t, agentsDir, `"esc\x1b[31mRED\x1b[0m\nnewline"`)
			storeSecret(t, otherKey(cfg), control, keyHR, secrets.ACL{})
		}, oneFix: []string{"secrets_key_decrypts_vault", "use_case_key:hr-copilot"}},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, agentsDir := onboardingFleet(t)
			storeSecret(t, cfg, "customer-support-talon-key", keySupport, secrets.ACL{})
			storeSecret(t, cfg, "hr-copilot-talon-key", keyHR, secrets.ACL{})
			storeSecret(t, cfg, "openai-api-key", "sk-provider-0123456789", secrets.ACL{})
			gw := filepath.Join(t.TempDir(), "talon.config.yaml")
			require.NoError(t, os.WriteFile(gw, []byte("gateway:\n  enabled: true\n  providers:\n    openai:\n      enabled: true\n      secret_name: \"openai-api-key\"\n      base_url: \"http://127.0.0.1:9\"\n"), 0o600))
			c.setup(t, cfg, agentsDir)

			report := Run(context.Background(), Options{GatewayConfigPath: gw, SkipUpstream: true})
			got := byName(report.Checks)
			require.Equal(t, "fail", got["gateway_agent_identity"].Status, got["gateway_agent_identity"].Message)
			assert.Contains(t, got["gateway_agent_identity"].Fix, "use_case_key", "the key's fix is stated once, on its own line")
			word, _ := shellWord(c.missing)
			for _, r := range report.Checks {
				text := r.Name + ": " + r.Message + " → " + r.Fix
				assert.Negative(t, strings.IndexFunc(text, func(r rune) bool { return !unicode.IsGraphic(r) }), "a control or format character is printed raw: %q", text)
				parts := strings.Split(text, "talon secrets set")
				for i, after := range parts[1:] {
					require.NotEmpty(t, c.missing, "talon secrets set is advised although every secret exists: %s", text)
					assert.True(t, strings.HasSuffix(parts[i], `" | `), "the value comes from stdin, never an argument: %s", text)
					assert.True(t, strings.HasPrefix(after, " "+word+" "), "the name is one shell word: %s", text)
				}
			}
			for _, n := range c.oneFix {
				assert.Equal(t, got[c.oneFix[0]].Fix, got[n].Fix, "%s and %s report the same entry: one fix", c.oneFix[0], n)
			}
			assertNoSecretValue(t, report.Checks, keySupport, keyHR, "sk-provider-0123456789")
		})
	}
}

// The owner's decision on #592: doctor makes no network call to an action
// source. It keeps the configuration validation talon serve applies before it
// contacts one — the strict loader (through the fleet load), the static
// source rules and the credential reference — so a configuration serve
// refuses to start on is still reported. Whether the source answers is
// established by talon serve at startup, not by doctor.
func TestRun_ValidatesActionSourceConfigWithoutContactingTheSource(t *testing.T) {
	var hits atomic.Int32
	source := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer source.Close()
	provider := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer provider.Close()
	const pw, line = "src-pw-55412", "action_source:customer-support/crm"
	for name, c := range map[string]struct {
		source string       // actions.sources, as YAML
		acl    *secrets.ACL // store the source credential crm-mcp-token under this ACL
		check  string       // the check that reports it
		status string
		want   []string // in the check's message or fix
	}{
		"valid and reachable: not contacted": {"crm: {type: mcp, url: \"" + source.URL + "\"}", nil, line, "pass", []string{"not contacted"}},
		"credential resolves":                {"crm: {type: mcp, url: \"" + source.URL + "\", auth: {secret_name: crm-mcp-token}}", &secrets.ACL{}, line, "pass", nil},
		"malformed URL":                      {"crm: {type: mcp, url: \"not a url\"}", nil, line, "fail", []string{"url must be an absolute http(s) URL", "talon serve will not start"}},
		"plaintext http to another host":     {"crm: {type: mcp, url: \"http://crm.example.com/mcp\"}", nil, line, "fail", []string{"only for loopback"}},
		"URL with embedded credentials":      {"crm: {type: mcp, url: \"https://user:" + pw + "@crm.example.com/mcp\"}", nil, line, "fail", []string{"must not embed credentials"}},
		"timeout above the maximum":          {"crm: {type: mcp, url: \"" + source.URL + "\", timeout: 5m}", nil, line, "fail", []string{"exceeds the maximum"}},
		"credential not stored":              {"crm: {type: mcp, url: \"" + source.URL + "\", auth: {secret_name: crm-mcp-token}}", nil, line, "fail", []string{"not stored", "talon secrets set crm-mcp-token --tenant default --agent customer-support"}},
		"credential ACL-denied":              {"crm: {type: mcp, url: \"" + source.URL + "\", auth: {secret_name: crm-mcp-token}}", &secrets.ACL{Agents: []string{"hr-copilot"}}, line, "fail", []string{"ACL does not allow", "do not re-set"}},
		"unknown field (strict loader)":      {"crm: {type: mcp, url: \"" + source.URL + "\", retries: 3}", nil, "gateway_agent_identity", "fail", []string{"agents_dir preflight", "actions.sources.crm", "retries"}},
		"duplicate source (strict loader)":   {"crm: {type: mcp, url: \"" + source.URL + "\"}\n    crm: {type: mcp, url: \"" + source.URL + "\"}", nil, "gateway_agent_identity", "fail", []string{"agents_dir preflight", "already defined"}},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, agentsDir := onboardingFleet(t)
			p := filepath.Join(agentsDir, "customer-support", "agent.talon.yaml")
			b, err := os.ReadFile(p)
			require.NoError(t, err)
			y := string(b) + "actions:\n  sources:\n    " + c.source + "\n  definitions:\n    lookup_ticket:\n      source: crm\n      upstream_name: ticket.lookup\n      read_only: true\n      review: {fields: [ticket_id]}\n"
			require.NoError(t, os.WriteFile(p, []byte(y), 0o600))
			if c.acl != nil {
				storeSecret(t, cfg, "crm-mcp-token", "crm-token-0123456789abcdef", *c.acl)
			}
			gw := filepath.Join(t.TempDir(), "talon.config.yaml")
			require.NoError(t, os.WriteFile(gw, []byte("gateway:\n  enabled: true\n  providers:\n    openai:\n      enabled: true\n      secret_name: \"openai-api-key\"\n      base_url: \""+provider.URL+"\"\n"), 0o600))

			before := hits.Load()
			report := Run(context.Background(), Options{GatewayConfigPath: gw}) // upstream checks on: the provider is contacted, a source never
			assert.Equal(t, before, hits.Load(), "doctor contacted the action source")
			got := byName(report.Checks)[c.check]
			require.Equal(t, c.status, got.Status, "%+v", report.Checks)
			for _, w := range c.want {
				assert.Contains(t, got.Message+" → "+got.Fix, w)
			}
			if c.check != line {
				assert.Contains(t, byName(report.Checks)["triggers_serveable"].Message, "does not scan cleanly", "the fleet load reports the file")
				assert.NotContains(t, byName(report.Checks), line, "no source line for a file that does not load")
			}
			assertNoSecretValue(t, report.Checks, pw, "crm-token-0123456789abcdef", source.URL)
		})
	}
}
