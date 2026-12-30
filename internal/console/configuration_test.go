package console

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/evidence"
)

// configService is the fixture service with every configuration source set,
// and with secrets planted wherever a config file
// could carry one.
func configService(t *testing.T) (*Service, *fixture) {
	t.Helper()
	f := seed(t)
	gw := `gateway:
  enabled: true
  providers:
    openai:
      enabled: true
      base_url: "https://user:SUPERSECRET-BASEURL@api.openai.com/v1?api_key=SUPERSECRET-QUERY"
      secret_name: openai-api-key
      allowed_models: ["gpt-4o-mini"]
      fallback:
        - provider: azure-openai
          model: gpt-4o-mini
    azure-openai:
      enabled: true
      api_family: openai
      base_url: "https://example.openai.azure.com"
      secret_name: azure-openai-key
  organization_policy:
    defaults:
      pii_action: redact
      daily_cost: 100
      retry:
        max_attempts: 3
    constraints:
      forbidden_tools: ["admin_*"]
      max_monthly_cost: 500
      action_approvals:
        rules:
          payouts: {actions: ["create_payout"], approver_groups: [finance]}
        argument_rules:
          refund-too-large: {actions: [create_refund_request], argument: amount, type: decimal, operator: gt, value: "500.00", effect: deny}
          prod-deploy: {actions: ["deploy_*"], argument: environment, type: string, operator: eq, value: production, effect: require_approval, approver_groups: [release-managers]}
    log_prompts: true
    cost_webhook_url: "https://hooks.example/T0K3N-SUPERSECRET-WEBHOOK"
`
	require.NoError(t, os.WriteFile(filepath.Join(f.dir, "talon.config.yaml"), []byte(gw), 0o600))
	svc := f.service(t)
	svc.cfg.ConfigSources = ConfigSources{AgentsDir: filepath.Join(f.dir, "agents"), GatewayConfig: filepath.Join(f.dir, "talon.config.yaml")}
	return svc, f
}

func TestConfiguration_SemanticSummaryFromTheFiles(t *testing.T) {
	svc, _ := configService(t)
	c := svc.Configuration(context.Background(), "")

	org := c.Organization
	require.Equal(t, StateOK, org.Availability.State, org.Availability.Error)
	assert.Equal(t, "redact", org.PIIAction)
	assert.InDelta(t, 100, org.DailyCost, 1e-9)
	assert.InDelta(t, 500, org.MaxMonthlyCost, 1e-9)
	assert.Equal(t, []string{"admin_*"}, org.ForbiddenTools)
	// Company action rules as the one compiler normalizes them: the
	// name-based rule first, then the argument rules with their condition.
	require.Empty(t, org.ActionRulesError)
	require.Len(t, org.ActionRules, 3)
	assert.Equal(t, CompanyActionRule{ID: "company:payouts", Actions: []string{"create_payout"}, Effect: "require_approval", ApproverGroups: []string{"finance"}}, org.ActionRules[0])
	assert.Equal(t, CompanyActionRule{ID: "company:prod-deploy", Actions: []string{"deploy_*"}, Condition: `environment eq "production"`, Type: "string", Effect: "require_approval", ApproverGroups: []string{"release-managers"}}, org.ActionRules[1])
	assert.Equal(t, CompanyActionRule{ID: "company:refund-too-large", Actions: []string{"create_refund_request"}, Condition: "amount gt 500", Type: "decimal", Effect: "deny"}, org.ActionRules[2])
	require.NotNil(t, org.Retry)
	assert.Equal(t, 3, org.Retry.MaxAttempts)
	// #765: the file sets log_prompts: true, and no prompt text is in gateway
	// evidence whatever it says. The view names the key as one without effect
	// and does not repeat its value as if it were what Talon does.
	require.NotNil(t, org.Unenforced)
	assert.Equal(t, []string{"gateway.organization_policy.log_prompts"}, org.Unenforced.Keys)
	assert.Contains(t, org.Unenforced.Instead, "gateway evidence holds no prompt or response text")
	assert.Contains(t, org.Unenforced.Instead, "the optional semantic cache (cache.enabled) can store response text")
	assert.Equal(t, SemanticCacheOff, org.SemanticCache, "the fixture has no cache block: off is the default")
	asJSON, err := json.Marshal(org)
	require.NoError(t, err)
	assert.NotContains(t, string(asJSON), `"log_prompts"`)
	assert.NotContains(t, string(asJSON), `"log_responses"`)
	assert.True(t, org.CostWebhook, "the webhook is reported as configured, never shown")
	require.Len(t, org.Providers, 2)
	assert.Equal(t, "azure-openai", org.Providers[0].Name, "providers sorted by name")
	p := org.Providers[1]
	assert.Equal(t, "https://api.openai.com", p.Endpoint, "scheme and host only")
	assert.Equal(t, "openai-api-key", p.SecretName, "a vault reference name is shown")
	assert.Equal(t, []string{"azure-openai/gpt-4o-mini"}, p.Fallback)

	require.Equal(t, StateOK, c.UseCases.Availability.State)
	names := []string{}
	for _, u := range c.UseCases.Items {
		names = append(names, u.Name)
	}
	assert.Equal(t, []string{"hr-analytics-assistant", "scratch"}, names, "sorted, one entry per agent file")
	assert.InDelta(t, 10, c.UseCases.Items[0].CostDaily, 1e-9)
	assert.NotEmpty(t, c.UseCases.Items[0].SourcePath)

	assert.Contains(t, c.EffectivePolicy.Note, "talon agents show <name> --effective", "provenance comes from the canonical resolver per use case (#305), not from a merge on this page")
	assert.Equal(t, StateUnknown, c.ActiveGeneration.State, "file contents are not proof of the running generation (#538)")

	scoped := svc.Configuration(context.Background(), "acme")
	assert.Equal(t, StateEmpty, scoped.UseCases.Availability.State, "no agent file declares tenant acme")

	// An agent file without tenant_id is tenant "default", as in the fleet
	// projection: the default-tenant view lists it (#533 PR 1 regression).
	def := svc.Configuration(context.Background(), "default")
	require.NotEmpty(t, def.UseCases.Items, "files without tenant_id belong to tenant default")
	for _, u := range def.UseCases.Items {
		assert.Equal(t, "default", u.TenantID)
	}
}

// TestConfiguration_ProviderRetention (#766): the page states what each
// provider entry is declared to keep, with a declared 0 apart from no
// declaration, the limits of the company and of a use case, and the use case
// whose limit leaves it no entry.
func TestConfiguration_ProviderRetention(t *testing.T) {
	svc, f := configService(t)
	plain := svc.Configuration(context.Background(), "")
	assert.Nil(t, plain.Organization.MaxProviderRetentionDays, "no limit configured")
	for _, p := range plain.Organization.Providers {
		assert.Nil(t, p.RetentionDays, "%s declares nothing", p.Name)
	}
	for _, u := range plain.UseCases.Items {
		assert.Nil(t, u.MaxProviderRetentionDays)
		assert.Empty(t, u.RetentionProblem)
	}
	raw, err := json.Marshal(plain)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "retention_problem")
	assert.NotContains(t, string(raw), "provider_retention_days", "an installation that sets none of the keys gets the page it had")

	require.NoError(t, os.WriteFile(filepath.Join(f.dir, "talon.config.yaml"), []byte(`gateway:
  enabled: true
  providers:
    anthropic-zdr:
      enabled: true
      api_family: anthropic
      base_url: "https://api.anthropic.com"
      secret_name: anthropic-zdr-key
      provider_retention_days: 0
    anthropic-30d:
      enabled: true
      api_family: anthropic
      base_url: "https://api.anthropic.com"
      secret_name: anthropic-30d-key
      provider_retention_days: 30
    openai:
      enabled: true
      base_url: "https://api.openai.com"
      secret_name: openai-api-key
  organization_policy:
    constraints:
      egress:
        max_provider_retention_days: 30
`), 0o600))
	scratch := filepath.Join(f.dir, "agents", "scratch", "agent.talon.yaml")
	body, err := os.ReadFile(scratch)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(scratch, append(body, []byte("  allowed_providers: [anthropic-30d, openai]\n  egress:\n    max_provider_retention_days: 0\n")...), 0o600))

	c := svc.Configuration(context.Background(), "")
	require.Equal(t, StateOK, c.Organization.Availability.State, c.Organization.Availability.Error)
	require.NotNil(t, c.Organization.MaxProviderRetentionDays)
	assert.Equal(t, 30, *c.Organization.MaxProviderRetentionDays)
	declared := map[string]*int{}
	for _, p := range c.Organization.Providers {
		declared[p.Name] = p.RetentionDays
	}
	require.NotNil(t, declared["anthropic-zdr"], "a declared 0 is a declaration")
	assert.Equal(t, 0, *declared["anthropic-zdr"])
	require.NotNil(t, declared["anthropic-30d"])
	assert.Equal(t, 30, *declared["anthropic-30d"])
	assert.Nil(t, declared["openai"], "no declaration is not 0 days")

	require.Empty(t, c.Issues)
	byName := map[string]UseCaseConfig{}
	for _, u := range c.UseCases.Items {
		byName[u.Name] = u
	}
	ok := byName["hr-analytics-assistant"]
	assert.Nil(t, ok.MaxProviderRetentionDays, "it sets no limit of its own")
	assert.Empty(t, ok.RetentionProblem, "the company's 30 days leave it two entries")
	blocked := byName["scratch"]
	require.NotNil(t, blocked.MaxProviderRetentionDays)
	assert.Equal(t, 0, *blocked.MaxProviderRetentionDays)
	assert.Equal(t, "every gateway request is refused (egress_provider_retention_disallowed): the retention limit is 0 days (policies.egress.max_provider_retention_days of the use case) and no provider entry it may use is declared within it: anthropic-30d declares 30 days; openai declares none", blocked.RetentionProblem)
	assert.Contains(t, blocked.RetentionFix, "provider_retention_days")

	raw, err = json.Marshal(c)
	require.NoError(t, err)
	assert.Contains(t, string(raw), `"provider_retention_days":0`, "0 days is sent as 0, not left out")
}

// TestConfiguration_NeverLeaksSecretValues: credentials planted in URLs and
// webhook settings must not appear anywhere in the serialized DTO.
// A gateway config that sets no key without effect names none (#765).
func TestConfiguration_NamesNoIneffectiveSettingWhenNoneIsSet(t *testing.T) {
	svc, f := configService(t)
	path := filepath.Join(f.dir, "talon.config.yaml")
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Contains(t, string(raw), "    log_prompts: true\n")
	require.NoError(t, os.WriteFile(path, []byte(strings.Replace(string(raw), "    log_prompts: true\n", "", 1)), 0o600))

	org := svc.Configuration(context.Background(), "").Organization
	require.Equal(t, StateOK, org.Availability.State, org.Availability.Error)
	assert.Nil(t, org.Unenforced)
	asJSON, err := json.Marshal(org)
	require.NoError(t, err)
	assert.NotContains(t, string(asJSON), "unenforced_settings")
}

// The semantic cache keeps response text in cache.db whatever the evidence
// holds (#765 review), so the view says what the cache block of the same file
// sets: on, off (the default, also without the block), or unknown when the
// block reads as neither. It is never guessed and never taken from the
// console process's own configuration.
func TestConfiguration_SemanticCacheIsWhatTheFileSets(t *testing.T) {
	for _, tc := range []struct{ name, block, want string }{
		{"no block", "", SemanticCacheOff},
		{"enabled true", "cache:\n  enabled: true\n", SemanticCacheOn},
		{"enabled false", "cache:\n  enabled: false\n", SemanticCacheOff},
		{"block without enabled", "cache:\n  default_ttl: 600\n", SemanticCacheOff},
		{"empty block", "cache:\n", SemanticCacheOff},
		{"enabled is no boolean", "cache:\n  enabled: maybe\n", SemanticCacheUnknown},
		{"block is no mapping", "cache: on\n", SemanticCacheUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, f := configService(t)
			path := filepath.Join(f.dir, "talon.config.yaml")
			raw, err := os.ReadFile(path)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(path, append(raw, []byte("\n"+tc.block)...), 0o600))

			org := svc.Configuration(context.Background(), "").Organization
			require.Equal(t, StateOK, org.Availability.State, org.Availability.Error)
			assert.Equal(t, tc.want, org.SemanticCache)
			asJSON, err := json.Marshal(org)
			require.NoError(t, err)
			assert.Contains(t, string(asJSON), `"semantic_cache":"`+tc.want+`"`)
		})
	}

	t.Run("a file that is not read says nothing about the cache", func(t *testing.T) {
		svc, f := configService(t)
		require.NoError(t, os.Remove(filepath.Join(f.dir, "talon.config.yaml")))
		org := svc.Configuration(context.Background(), "").Organization
		require.NotEqual(t, StateOK, org.Availability.State)
		assert.Empty(t, org.SemanticCache)
	})
}

func TestConfiguration_NeverLeaksSecretValues(t *testing.T) {
	svc, _ := configService(t)
	raw, err := json.Marshal(svc.Configuration(context.Background(), ""))
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "SUPERSECRET")
	assert.NotContains(t, string(raw), "api_key=")
	assert.NotContains(t, string(raw), "hooks.example")
}

func TestConfiguration_MissingAndInvalidSources(t *testing.T) {
	f := seed(t)
	svc := f.service(t)
	c := svc.Configuration(context.Background(), "")
	assert.Equal(t, StateUnknown, c.Organization.Availability.State, "no sources configured: unknown, not empty")
	assert.Equal(t, StateUnknown, c.UseCases.Availability.State)

	bad := filepath.Join(f.dir, "bad.yaml")
	require.NoError(t, os.WriteFile(bad, []byte("gateway: [not a map"), 0o600))
	svc.cfg.ConfigSources = ConfigSources{GatewayConfig: bad, AgentsDir: filepath.Join(f.dir, "agents")}
	c = svc.Configuration(context.Background(), "")
	assert.Equal(t, StateUnavailable, c.Organization.Availability.State)
	assert.NotEmpty(t, c.Organization.Availability.Error)

	leaky := filepath.Join(f.dir, "leaky.yaml")
	require.NoError(t, os.WriteFile(leaky, []byte("gateway:\n  enabled: true\n  providers:\n    openai:\n      enabled: true\n      base_url: \"https://u:SUPERSECRET-ERR@api.openai.com\"\n      secret_name: k\n      fallback:\n        - provider: nowhere\n"), 0o600))
	svc.cfg.ConfigSources.GatewayConfig = leaky
	c = svc.Configuration(context.Background(), "")
	assert.Equal(t, StateUnavailable, c.Organization.Availability.State)
	assert.NotContains(t, c.Organization.Availability.Error, "SUPERSECRET", "a load error never echoes credentials")

	svc.cfg.ConfigSources.GatewayConfig = filepath.Join(f.dir, "absent.yaml")
	c = svc.Configuration(context.Background(), "")
	assert.Equal(t, StateEmpty, c.Organization.Availability.State, "no gateway file: agent-only installation")
}

func TestSearch_BoundedExactLookups(t *testing.T) {
	f := seed(t)
	svc := f.service(t)
	ctx := context.Background()

	r, err := svc.Search(ctx, "", "hr-")
	require.NoError(t, err)
	require.Len(t, r.UseCases, 1)
	assert.Equal(t, "hr-analytics-assistant", r.UseCases[0].Name)
	assert.Equal(t, []string{"explanation_code"}, r.Unsupported)

	r, err = svc.Search(ctx, "", "e_export")
	require.NoError(t, err)
	require.Len(t, r.Evidence, 1)
	assert.Equal(t, "e_export", r.Evidence[0].ID)
	require.NotNil(t, r.Evidence[0].Outcome)
	assert.Equal(t, "not_dispatched", r.Evidence[0].Outcome.Dispatch)

	r, err = svc.Search(ctx, "", "corr_e_llm")
	require.NoError(t, err)
	require.Len(t, r.Evidence, 1, "exact correlation id")
	assert.Equal(t, "e_llm", r.Evidence[0].ID)

	r, err = svc.Search(ctx, "", "hr-demo-s1")
	require.NoError(t, err)
	require.Len(t, r.Sessions, 1)
	assert.Equal(t, 3, r.Sessions[0].RecordCount)
	assert.False(t, r.Sessions[0].Managed, "evidence-observed only: no session-store row")

	r, err = svc.Search(ctx, "", "e_acme")
	require.NoError(t, err)
	assert.Empty(t, r.Evidence, "another tenant's record is not found from the default scope")
	assert.Equal(t, StateEmpty, r.Availability.State)
	r, err = svc.Search(ctx, "acme", "e_acme")
	require.NoError(t, err)
	assert.Len(t, r.Evidence, 1)

	_, err = svc.Search(ctx, "", "  ")
	assert.ErrorIs(t, err, ErrInvalidArgument)
	_, err = svc.Search(ctx, "", string(make([]byte, MaxSearchQuery+1)))
	assert.ErrorIs(t, err, ErrInvalidArgument)
}

// TestSearch_TenantFilterBeforeLimit (#553 review): 11 records of tenant
// "default" share a correlation id with one record of tenant "acme"; the acme
// search must find acme's record even though the default tenant's records
// fill the first page of the id.
func TestSearch_TenantFilterBeforeLimit(t *testing.T) {
	f := seed(t)
	ctx := context.Background()
	for i := 0; i < 11; i++ {
		require.NoError(t, f.writer.Store(ctx, &evidence.Evidence{
			ID: fmt.Sprintf("shared-%02d", i), CorrelationID: "corr-shared", TenantID: "default", AgentID: "scratch",
			Timestamp: f.now.Add(-time.Duration(40-i) * time.Minute), InvocationType: "gateway",
			PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow"},
		}))
	}
	require.NoError(t, f.writer.Store(ctx, &evidence.Evidence{
		ID: "shared-acme", CorrelationID: "corr-shared", TenantID: "acme", AgentID: "hr-analytics-assistant",
		Timestamp: f.now.Add(-time.Minute), InvocationType: "gateway",
		PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow"},
	}))
	svc := f.service(t)
	r, err := svc.Search(ctx, "acme", "corr-shared")
	require.NoError(t, err)
	require.Len(t, r.Evidence, 1)
	assert.Equal(t, "shared-acme", r.Evidence[0].ID)
	r, err = svc.Search(ctx, "default", "corr-shared")
	require.NoError(t, err)
	assert.Len(t, r.Evidence, maxSearchResults, "bounded")
	for _, e := range r.Evidence {
		assert.Equal(t, "default", e.TenantID)
	}
}

// TestSearch_OneScopeForEveryResultType (#553 review 2): with no tenant the
// search covers the default tenant for use cases as well as for sessions and
// evidence; a use case of tenant acme appears only in an acme search.
func TestSearch_OneScopeForEveryResultType(t *testing.T) {
	f := seed(t)
	d := filepath.Join(f.dir, "agents", "hr-acme-copilot")
	require.NoError(t, os.MkdirAll(d, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(d, "agent.talon.yaml"), []byte("agent:\n  name: hr-acme-copilot\n  version: \"1.0.0\"\n  tenant_id: acme\npolicies:\n  cost_limits:\n    monthly: 10\n"), 0o600))
	svc := f.service(t)
	ctx := context.Background()

	r, err := svc.Search(ctx, "", "hr-")
	require.NoError(t, err)
	assert.Equal(t, ScopeTenant, r.Meta.TenantScope)
	assert.Equal(t, "default", r.Meta.TenantID)
	for _, u := range r.UseCases {
		assert.Equal(t, "default", u.TenantID, "use cases are searched in the reported scope, like sessions and evidence")
	}
	names := []string{}
	for _, u := range r.UseCases {
		names = append(names, u.Name)
	}
	assert.Equal(t, []string{"hr-analytics-assistant"}, names)

	r, err = svc.Search(ctx, "acme", "hr-")
	require.NoError(t, err)
	require.Len(t, r.UseCases, 1)
	assert.Equal(t, "hr-acme-copilot", r.UseCases[0].Name)
	assert.Equal(t, "acme", r.Meta.TenantID)
}
