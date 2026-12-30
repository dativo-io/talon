package doctor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/agentcatalog"
	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/gateway"
	"github.com/dativo-io/talon/internal/secrets"
)

// retentionInstallation writes a gateway config with two workspaces of one
// provider and the given constraints, and the use cases with the given
// policies, and returns what doctor reads of them.
func retentionInstallation(t *testing.T, constraints string, useCases map[string]string) (*gateway.GatewayConfig, []agentcatalog.CatalogAgent) {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "talon.config.yaml")
	require.NoError(t, os.WriteFile(cfgPath, []byte(`gateway:
  enabled: true
  providers:
    anthropic-zdr:
      enabled: true
      api_family: anthropic
      base_url: "https://api.anthropic.com"
      secret_name: "anthropic-zdr-key"
      provider_retention_days: 0
    anthropic-30d:
      enabled: true
      api_family: anthropic
      base_url: "https://api.anthropic.com"
      secret_name: "anthropic-30d-key"
      provider_retention_days: 30
    anthropic-plain:
      enabled: true
      api_family: anthropic
      base_url: "https://api.anthropic.com"
      secret_name: "anthropic-plain-key"
  organization_policy:
    constraints:
`+constraints), 0o600))
	gw, err := gateway.LoadGatewayConfig(cfgPath)
	require.NoError(t, err)
	agentsDir := filepath.Join(dir, "agents")
	for name, policies := range useCases {
		require.NoError(t, os.MkdirAll(filepath.Join(agentsDir, name), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(agentsDir, name, "agent.talon.yaml"), []byte(
			"agent:\n  name: "+name+"\n  version: \"1.0.0\"\n  key:\n    secret_name: "+name+"-key\npolicies:\n  cost_limits: {daily: 25}\n"+policies), 0o600))
	}
	if len(useCases) == 0 {
		return gw, nil
	}
	scan, err := agentcatalog.DiscoverAgents(context.Background(), agentsDir)
	require.NoError(t, err)
	return gw, scan.Agents
}

// TestCheckRetention (#766): doctor names each use case whose retention
// limit leaves it no provider entry, with what the entries declare and what
// to change, and stays silent for an installation that sets no limit.
func TestCheckRetention(t *testing.T) {
	const noLimit = "      max_data_tier: 2\n"
	const companyZero = "      egress:\n        max_provider_retention_days: 0\n"

	t.Run("no limit, no result", func(t *testing.T) {
		gw, agents := retentionInstallation(t, noLimit, map[string]string{"support": "", "legal": "  allowed_providers: [anthropic-30d]\n"})
		assert.Empty(t, checkRetention(gw, "talon.config.yaml", agents))
	})

	t.Run("every limited use case has an entry", func(t *testing.T) {
		gw, agents := retentionInstallation(t, companyZero, map[string]string{"support": "", "legal": "  allowed_providers: [anthropic-zdr]\n"})
		got := checkRetention(gw, "talon.config.yaml", agents)
		require.Len(t, got, 1)
		assert.Equal(t, "pass", got[0].Status)
		assert.Equal(t, "gateway_retention", got[0].Name)
		assert.Contains(t, got[0].Message, "2 use case(s) under a retention limit")
		assert.Contains(t, got[0].Message, "Talon does not verify a provider's retention")
	})

	t.Run("the company's limit leaves one use case no entry", func(t *testing.T) {
		gw, agents := retentionInstallation(t, companyZero, map[string]string{
			"support": "",
			"legal":   "  allowed_providers: [anthropic-30d, anthropic-plain]\n",
		})
		got := checkRetention(gw, "talon.config.yaml", agents)
		require.Len(t, got, 1, "the use case with an eligible entry is not named")
		assert.Equal(t, "fail", got[0].Status)
		assert.Equal(t, "gateway", got[0].Category)
		assert.Equal(t, "Use case legal: every gateway request is refused (egress_provider_retention_disallowed): the retention limit is 0 days (gateway.organization_policy.constraints.egress.max_provider_retention_days) and no provider entry it may use is declared within it: anthropic-30d declares 30 days; anthropic-plain declares none", got[0].Message)
		assert.Equal(t, "For an entry whose provider account keeps data no longer than 0 days, set gateway.providers.<name>.provider_retention_days in talon.config.yaml (and allow the entry for the use case), or change the limit. Talon records what you declare and does not check it with the provider", got[0].Fix)
	})

	t.Run("a use case's own limit", func(t *testing.T) {
		gw, agents := retentionInstallation(t, noLimit, map[string]string{
			"support": "",
			"legal":   "  allowed_providers: [anthropic-30d]\n  egress:\n    max_provider_retention_days: 7\n",
		})
		got := checkRetention(gw, "talon.config.yaml", agents)
		require.Len(t, got, 1)
		assert.Equal(t, "fail", got[0].Status)
		assert.Contains(t, got[0].Message, "Use case legal: ")
		assert.Contains(t, got[0].Message, "the retention limit is 7 days (policies.egress.max_provider_retention_days of the use case)")
	})

	t.Run("the stricter of the two limits is the one named", func(t *testing.T) {
		gw, agents := retentionInstallation(t, "      egress:\n        max_provider_retention_days: 30\n", map[string]string{
			"legal": "  allowed_providers: [anthropic-30d]\n  egress:\n    max_provider_retention_days: 0\n",
		})
		got := checkRetention(gw, "talon.config.yaml", agents)
		require.Len(t, got, 1)
		assert.Contains(t, got[0].Message, "the retention limit is 0 days (policies.egress.max_provider_retention_days of the use case)")
	})

	t.Run("no use case loaded", func(t *testing.T) {
		gw, _ := retentionInstallation(t, companyZero, nil)
		assert.Empty(t, checkRetention(gw, "talon.config.yaml", nil))
	})

	// The company's list and a use case's own can have no enabled entry in
	// common. The limit then refuses nothing of that use case, and the use
	// case can reach nothing: it is neither a failure of the limit nor one
	// of the use cases that "can each use a provider entry" (#766 review).
	const (
		companyZDROnly = "      allowed_providers: [anthropic-zdr]\n" + companyZero
		elsewhere      = "  allowed_providers: [anthropic-30d]\n"
		claim          = "can each use a provider entry"
		blame          = "every gateway request is refused (egress_provider_retention_disallowed)"
	)
	t.Run("a single use case that the provider lists leave no entry", func(t *testing.T) {
		gw, agents := retentionInstallation(t, companyZDROnly, map[string]string{"legal": elsewhere})
		got := checkRetention(gw, "talon.config.yaml", agents)
		require.Len(t, got, 1)
		assert.Equal(t, "pass", got[0].Status, "the limit refuses nothing: %s", got[0].Message)
		assert.Empty(t, got[0].Fix)
		assert.NotContains(t, got[0].Message, claim, "no entry is reachable")
		assert.NotContains(t, got[0].Message, blame, "the limit is not what stops it")
		assert.Equal(t, "The retention limit refuses no provider entry and has nothing to decide for the 1 use case(s) under it: the provider lists (allowed_providers of the company and of the use case) leave each no enabled provider entry to ask: legal", got[0].Message)
	})
	t.Run("a fleet: one use case with an entry, two without", func(t *testing.T) {
		gw, agents := retentionInstallation(t, companyZDROnly, map[string]string{"support": "", "legal": elsewhere, "audit": "  allowed_providers: [anthropic-plain]\n"})
		got := checkRetention(gw, "talon.config.yaml", agents)
		require.Len(t, got, 1)
		assert.Equal(t, "pass", got[0].Status)
		assert.Contains(t, got[0].Message, "1 use case(s) under a retention limit "+claim, "only the use case that has an entry is counted")
		assert.Contains(t, got[0].Message, "2 more under a limit are not counted")
		assert.Contains(t, got[0].Message, "no enabled provider entry to ask, which the limit does not decide: audit, legal")
		assert.NotContains(t, got[0].Message, blame)
	})
	t.Run("a fleet: one use case the limit blocks, one without an entry", func(t *testing.T) {
		gw, agents := retentionInstallation(t, "      allowed_providers: [anthropic-zdr, anthropic-30d]\n"+companyZero, map[string]string{
			"legal":   elsewhere,                                  // on both lists, declared 30 days: the limit's finding
			"audit":   "  allowed_providers: [anthropic-plain]\n", // on the company's list: nowhere
			"support": "",
		})
		got := checkRetention(gw, "talon.config.yaml", agents)
		require.Len(t, got, 1, "one finding, for the use case the limit blocks")
		assert.Equal(t, "fail", got[0].Status)
		assert.Contains(t, got[0].Message, "Use case legal: "+blame)
		assert.NotContains(t, got[0].Message, "audit", "a use case without an entry is not the limit's finding")
	})
	t.Run("an entry that is switched off is no entry", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "talon.config.yaml")
		require.NoError(t, os.WriteFile(cfgPath, []byte("gateway:\n  enabled: true\n  providers:\n    anthropic-zdr:\n      enabled: false\n      provider_retention_days: 0\n    anthropic-30d:\n      enabled: true\n      api_family: anthropic\n      base_url: \"https://api.anthropic.com\"\n      secret_name: \"anthropic-30d-key\"\n      provider_retention_days: 30\n  organization_policy:\n    constraints:\n"+companyZero), 0o600))
		gw, err := gateway.LoadGatewayConfig(cfgPath)
		require.NoError(t, err)
		_, agents := retentionInstallation(t, companyZero, map[string]string{"legal": "  allowed_providers: [anthropic-zdr]\n"})
		got := checkRetention(gw, "talon.config.yaml", agents)
		require.Len(t, got, 1)
		assert.Equal(t, "pass", got[0].Status)
		assert.NotContains(t, got[0].Message, claim)
		assert.Contains(t, got[0].Message, "no enabled provider entry to ask: legal")
	})
}

// retentionVault is retentionInstallation with a vault: the provider keys are
// stored with the given ACLs, under the secret names of the gateway file. A
// key that is not in keys is not stored.
func retentionVault(t *testing.T, constraints string, useCases map[string]string, keys map[string]secrets.ACL) (*gateway.GatewayConfig, []agentcatalog.CatalogAgent) {
	t.Helper()
	t.Setenv("TALON_DATA_DIR", t.TempDir())
	t.Setenv("TALON_SECRETS_KEY", strings.Repeat("s", 32))
	cfg, err := config.Load()
	require.NoError(t, err)
	for name, acl := range keys {
		storeSecret(t, cfg, name, retentionKeyValue, acl)
	}
	return retentionInstallation(t, constraints, useCases)
}

const retentionKeyValue = "sk-provider-0123456789"

// A provider key is needed by the use cases that may be sent to its entry.
// Under a retention limit that is fewer than the provider lists name: an
// entry the limit refuses is refused before its key is read, exactly as an
// entry off the lists is (#764). Doctor counted the lists alone, so a key
// kept from a use case that the limit holds off the entry failed, and the
// advice was to let that use case read it (#766 review).
func TestCheckGatewaySecrets_ARetentionLimitDecidesWhoMayUseAnEntry(t *testing.T) {
	const (
		noLimit   = "      max_data_tier: 2\n"
		company30 = "      egress:\n        max_provider_retention_days: 30\n"
		both      = "  allowed_providers: [anthropic-zdr, anthropic-30d]\n"
	)
	legal := secrets.ACL{Agents: []string{"legal"}}
	archive := secrets.ACL{Agents: []string{"archive"}}
	nobody := secrets.ACL{Agents: []string{"not-a-use-case"}}
	open := secrets.ACL{}
	ownLimit := func(days string) string { return both + "  egress:\n    max_provider_retention_days: " + days + "\n" }

	for name, c := range map[string]struct {
		constraints string
		useCases    map[string]string
		keys        map[string]secrets.ACL
		status      map[string]string
		says, quiet map[string][]string
	}{
		"both entries on its lists, its limit is 0 days, only the 0-day key is its to read": {
			constraints: noLimit,
			useCases:    map[string]string{"legal": ownLimit("0"), "archive": "  allowed_providers: [anthropic-30d]\n"},
			keys:        map[string]secrets.ACL{"anthropic-zdr-key": legal, "anthropic-30d-key": archive, "anthropic-plain-key": nobody},
			status:      map[string]string{"anthropic-zdr": "pass", "anthropic-30d": "pass", "anthropic-plain": "pass"},
			says:        map[string][]string{"anthropic-zdr": {"every use case that may use it (1)"}, "anthropic-30d": {"every use case that may use it (1)"}},
			quiet:       map[string][]string{"anthropic-30d": {"legal"}},
		},
		"alone in the fleet: nobody has to read the 30-day key": {
			constraints: noLimit,
			useCases:    map[string]string{"legal": ownLimit("0")},
			keys:        map[string]secrets.ACL{"anthropic-zdr-key": legal, "anthropic-30d-key": nobody, "anthropic-plain-key": nobody},
			status:      map[string]string{"anthropic-zdr": "pass", "anthropic-30d": "pass"},
			says:        map[string][]string{"anthropic-30d": {"no loaded use case may use this provider"}},
		},
		"an entry that declares nothing, under the company's limit": {
			constraints: company30,
			useCases:    map[string]string{"legal": "  allowed_providers: [anthropic-zdr, anthropic-plain]\n", "archive": "  allowed_providers: [anthropic-30d]\n"},
			keys:        map[string]secrets.ACL{"anthropic-zdr-key": legal, "anthropic-30d-key": archive, "anthropic-plain-key": nobody},
			status:      map[string]string{"anthropic-zdr": "pass", "anthropic-30d": "pass", "anthropic-plain": "pass"},
			says:        map[string][]string{"anthropic-plain": {"no loaded use case may use this provider"}},
			quiet:       map[string][]string{"anthropic-plain": {"legal"}},
		},
		"its limit raised to 30 days: the 30-day entry is its again, and the key it cannot read fails": {
			constraints: noLimit,
			useCases:    map[string]string{"legal": ownLimit("30"), "archive": "  allowed_providers: [anthropic-30d]\n"},
			keys:        map[string]secrets.ACL{"anthropic-zdr-key": legal, "anthropic-30d-key": archive, "anthropic-plain-key": nobody},
			status:      map[string]string{"anthropic-zdr": "pass", "anthropic-30d": "fail"},
			says:        map[string][]string{"anthropic-30d": {"1 of 2 use case(s) that may use this provider: legal"}},
			quiet:       map[string][]string{"anthropic-30d": {"archive"}},
		},
		"the company's limit raised to 30 days does the same": {
			constraints: company30,
			useCases:    map[string]string{"legal": both},
			keys:        map[string]secrets.ACL{"anthropic-zdr-key": legal, "anthropic-30d-key": nobody, "anthropic-plain-key": nobody},
			status:      map[string]string{"anthropic-zdr": "pass", "anthropic-30d": "fail"},
			says:        map[string][]string{"anthropic-30d": {"1 of 1 use case(s) that may use this provider: legal"}},
		},
		"no limit: every entry on its lists is its, as before": {
			constraints: noLimit,
			useCases:    map[string]string{"legal": both},
			keys:        map[string]secrets.ACL{"anthropic-zdr-key": legal, "anthropic-30d-key": nobody, "anthropic-plain-key": nobody},
			status:      map[string]string{"anthropic-zdr": "pass", "anthropic-30d": "fail"},
			says:        map[string][]string{"anthropic-30d": {"1 of 1 use case(s) that may use this provider: legal"}},
		},
		"a key of a refused entry that it can read is stated, not failed": {
			constraints: noLimit,
			useCases:    map[string]string{"legal": ownLimit("0")},
			keys:        map[string]secrets.ACL{"anthropic-zdr-key": legal, "anthropic-30d-key": open, "anthropic-plain-key": nobody},
			status:      map[string]string{"anthropic-30d": "pass"},
			says:        map[string][]string{"anthropic-30d": {"no loaded use case may use this provider", "1 use case that may not use this provider can read it too: legal"}},
		},
		"a key that is not stored fails, whatever the limit refuses": {
			constraints: noLimit,
			useCases:    map[string]string{"legal": ownLimit("0")},
			keys:        map[string]secrets.ACL{"anthropic-zdr-key": legal, "anthropic-plain-key": nobody},
			status:      map[string]string{"anthropic-zdr": "pass", "anthropic-30d": "fail"},
			says:        map[string][]string{"anthropic-30d": {"not in the vault"}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			gw, agents := retentionVault(t, c.constraints, c.useCases, c.keys)
			res := byName(checkGatewaySecrets(context.Background(), gw, agents))
			require.Len(t, res, 3)
			for provider, want := range c.status {
				r := res["gateway_secrets_"+provider]
				assert.Equal(t, want, r.Status, "%s: %s", provider, r.Message)
				for _, text := range c.says[provider] {
					assert.Contains(t, r.Message, text, provider)
				}
				for _, text := range c.quiet[provider] {
					assert.NotContains(t, r.Message+r.Fix, text, "%s: a use case that is no part of this finding is named", provider)
				}
				if want == "pass" {
					assert.Empty(t, r.Fix, "%s: a key kept to the use cases that are sent to its entry needs no change", provider)
				}
				// Whatever the outcome, the advice never is to open the key.
				for _, wider := range []string{"every tenant", "all tenants", "every use case can", "remove the ACL", "without --tenant", "without --agent"} {
					assert.NotContains(t, r.Fix, wider, provider)
				}
			}
			assertNoSecretValue(t, checkGatewaySecrets(context.Background(), gw, agents), retentionKeyValue)
		})
	}
}

// A vault that cannot be read is the finding for every entry, also for one
// that no use case may be sent to: the limit does not hide it.
func TestProviderKeyAccess_AVaultErrorIsNotHiddenByTheLimit(t *testing.T) {
	gw, agents := retentionInstallation(t, "      max_data_tier: 2\n", map[string]string{
		"legal": "  allowed_providers: [anthropic-zdr, anthropic-30d]\n  egress:\n    max_provider_retention_days: 0\n",
	})
	require.Len(t, agents, 1)
	unreadable := errors.New("vault: cipher: message authentication failed")
	read := func(*agentcatalog.CatalogAgent) error { return unreadable }

	refused := providerKeyAccess(gw, "anthropic-30d", agents, read)
	assert.Zero(t, refused.eligible, "the limit holds the use case off the 30-day entry")
	assert.ErrorIs(t, refused.problem, unreadable)
	assert.Equal(t, "fail", providerKeyResult("anthropic-30d", "anthropic-30d-key", len(agents), refused).Status)

	eligible := providerKeyAccess(gw, "anthropic-zdr", agents, read)
	assert.ErrorIs(t, eligible.problem, unreadable)

	// And the two entries are told apart by the limit, not by the lists.
	denied := func(*agentcatalog.CatalogAgent) error { return secrets.ErrSecretAccessDenied }
	assert.Empty(t, providerKeyAccess(gw, "anthropic-30d", agents, denied).denied, "a key the use case is never sent to is not one it is missing")
	assert.Equal(t, []string{"legal"}, providerKeyAccess(gw, "anthropic-zdr", agents, denied).denied)
}
