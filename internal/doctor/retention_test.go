package doctor

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/agentcatalog"
	"github.com/dativo-io/talon/internal/gateway"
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
}
