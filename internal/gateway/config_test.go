package gateway

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "gateway.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadGatewayConfig(t *testing.T) {
	path := writeConfig(t, `
gateway:
  enabled: true
  listen_prefix: "/v1/proxy"
  providers:
    openai:
      enabled: true
      secret_name: "openai-api-key"
      base_url: "https://api.openai.com"
    ollama:
      enabled: true
      base_url: "http://localhost:11434"
  organization_policy:
    defaults:
      pii_action: warn
      daily_cost: 100
`)
	cfg, err := LoadGatewayConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Enabled {
		t.Error("expected enabled true")
	}
	if cfg.ListenPrefix != "/v1/proxy" {
		t.Errorf("listen_prefix = %q", cfg.ListenPrefix)
	}
	if cfg.OrganizationPolicy.Defaults.PIIAction != "warn" || cfg.OrganizationPolicy.Defaults.DailyCost != 100 {
		t.Errorf("organization_policy = %+v", cfg.OrganizationPolicy)
	}
	prov, ok := cfg.Provider("openai")
	if !ok || !prov.Enabled || prov.BaseURL != "https://api.openai.com" {
		t.Errorf("openai provider = %+v", prov)
	}
}

// Legacy caller-model keys must fail validation with an explicit
// breaking-change error — yaml.v3 would otherwise silently drop them and the
// config would run ungoverned (#266).
func TestLoadGatewayConfigRejectsLegacyKeys(t *testing.T) {
	base := `
gateway:
  enabled: true
  providers:
    ollama:
      enabled: true
      base_url: "http://localhost:11434"
`
	cases := []struct {
		name    string
		snippet string
		wantKey string
		wantRef string // the issue the migration error must cite
	}{
		{"callers", `
  callers:
    - name: legacy
      tenant_key: "talon-gw-abc"
`, `"callers"`, "#266"},
		{"default_policy", `
  default_policy:
    default_pii_action: warn
`, `"default_policy"`, "#266"},
		{"trusted_proxy_cidrs", `
  trusted_proxy_cidrs: ["10.0.0.0/8"]
`, `"trusted_proxy_cidrs"`, "#266"},
		{"require_caller_id", `
  organization_policy:
    require_caller_id: false
`, `"organization_policy.require_caller_id"`, "#266"},
		{"per_caller_requests_per_min", `
  rate_limits:
    per_caller_requests_per_min: 60
`, `"rate_limits.per_caller_requests_per_min"`, "#266"},
		// The legacy dashboards' never-wired listener key (#533): a specific
		// migration error, not the generic unknown-field failure.
		{"dashboard_listen", `
  dashboard_listen: "127.0.0.1:9090"
`, `"gateway.dashboard_listen"`, "#533"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConfig(t, base+tc.snippet)
			_, err := LoadGatewayConfig(path)
			if err == nil {
				t.Fatalf("expected legacy key %s to fail validation", tc.wantKey)
			}
			if !strings.Contains(err.Error(), tc.wantKey) || !strings.Contains(err.Error(), tc.wantRef) {
				t.Errorf("error should name the removed key and the breaking change, got: %v", err)
			}
			if strings.Contains(err.Error(), "unknown keys are rejected") {
				t.Errorf("removed key must get its migration error, not the generic unknown-field failure: %v", err)
			}
		})
	}
}

// Pre-split flat organization_policy keys must fail load with a migration
// error naming the new defaults/constraints location — strict decoding would
// reject them anyway, but with a generic unknown-field message (#287).
func TestLoadGatewayConfigRejectsPreSplitOrgKeys(t *testing.T) {
	base := `
gateway:
  enabled: true
  providers:
    ollama:
      enabled: true
      base_url: "http://localhost:11434"
`
	cases := []struct {
		name     string
		snippet  string
		wantKey  string
		wantHint string
	}{
		{"default_pii_action", "  organization_policy:\n    default_pii_action: warn\n", `"organization_policy.default_pii_action"`, "defaults.pii_action"},
		{"max_daily_cost", "  organization_policy:\n    max_daily_cost: 100\n", `"organization_policy.max_daily_cost"`, "defaults.daily_cost"},
		{"max_monthly_cost", "  organization_policy:\n    max_monthly_cost: 500\n", `"organization_policy.max_monthly_cost"`, "constraints.max_monthly_cost"},
		{"allowed_models", "  organization_policy:\n    allowed_models: [\"gpt-4o\"]\n", `"organization_policy.allowed_models"`, "constraints.allowed_models"},
		{"forbidden_tools", "  organization_policy:\n    forbidden_tools: [\"delete_*\"]\n", `"organization_policy.forbidden_tools"`, "constraints.forbidden_tools"},
		{"tool_policy_action", "  organization_policy:\n    tool_policy_action: block\n", `"organization_policy.tool_policy_action"`, "defaults.tool_policy_action"},
		{"egress", "  organization_policy:\n    egress:\n      default_action: allow\n", `"organization_policy.egress"`, "constraints.egress"},
		{"attachment_policy", "  organization_policy:\n    attachment_policy:\n      action: warn\n", `"organization_policy.attachment_policy"`, "defaults.attachment_policy"},
		{"max_data_tier", "  organization_policy:\n    max_data_tier: 1\n", `"organization_policy.max_data_tier"`, "constraints.max_data_tier"},
		{"allowed_providers", "  organization_policy:\n    allowed_providers: [\"ollama\"]\n", `"organization_policy.allowed_providers"`, "constraints.allowed_providers"},
		{"response_pii_action", "  organization_policy:\n    response_pii_action: redact\n", `"organization_policy.response_pii_action"`, "defaults.response_pii_action"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConfig(t, base+tc.snippet)
			_, err := LoadGatewayConfig(path)
			if err == nil {
				t.Fatalf("expected pre-split key %s to fail load", tc.wantKey)
			}
			msg := err.Error()
			if !strings.Contains(msg, tc.wantKey) || !strings.Contains(msg, tc.wantHint) || !strings.Contains(msg, "#287") {
				t.Errorf("error should name the removed key, its new location, and #287, got: %v", err)
			}
		})
	}
	// Operational scalars did NOT move — they must still load at the top
	// level. log_prompts has no effect (#765) and keeps loading as written.
	path := writeConfig(t, base+"  organization_policy:\n    log_prompts: true\n    scan_tool_content: off\n")
	cfg, err := LoadGatewayConfig(path)
	if err != nil {
		t.Fatalf("top-level operational keys must still load: %v", err)
	}
	if !cfg.OrganizationPolicy.LogPrompts || cfg.OrganizationPolicy.ScanToolContent != ScanToolContentOff {
		t.Errorf("operational keys mis-parsed: %+v", cfg.OrganizationPolicy)
	}
}

// Org budget bounds are validated as a set (#287): defaults must fit under
// the org's own ceilings, and nothing may be negative.
func TestValidateBudgetBounds(t *testing.T) {
	base := `
gateway:
  enabled: true
  providers:
    ollama:
      enabled: true
      base_url: "http://localhost:11434"
  organization_policy:
`
	t.Run("default above ceiling rejected", func(t *testing.T) {
		path := writeConfig(t, base+"    defaults:\n      daily_cost: 100\n    constraints:\n      max_daily_cost: 50\n")
		_, err := LoadGatewayConfig(path)
		if err == nil || !strings.Contains(err.Error(), "exceeds organization_policy.constraints.max_daily_cost") {
			t.Fatalf("want default-above-ceiling error, got: %v", err)
		}
	})
	t.Run("negative ceiling rejected", func(t *testing.T) {
		path := writeConfig(t, base+"    constraints:\n      max_monthly_cost: -1\n")
		_, err := LoadGatewayConfig(path)
		if err == nil || !strings.Contains(err.Error(), "must not be negative") {
			t.Fatalf("want negative-ceiling error, got: %v", err)
		}
	})
	t.Run("consistent bounds accepted", func(t *testing.T) {
		path := writeConfig(t, base+"    defaults:\n      daily_cost: 10\n      monthly_cost: 100\n    constraints:\n      max_daily_cost: 50\n      max_monthly_cost: 500\n")
		cfg, err := LoadGatewayConfig(path)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.OrganizationPolicy.Constraints.MaxDailyCost != 50 || cfg.OrganizationPolicy.Defaults.DailyCost != 10 {
			t.Errorf("bounds mis-parsed: %+v", cfg.OrganizationPolicy)
		}
	})
	// The implicit baseline (100/2000 when unset) is ceiling-aware: an
	// operator setting only constraints.max_daily_cost must not trip
	// validation over a built-in default they never wrote — the implicit
	// baseline clamps to the ceiling instead (#287).
	t.Run("implicit default clamps to explicit ceiling", func(t *testing.T) {
		path := writeConfig(t, base+"    constraints:\n      max_daily_cost: 20\n")
		cfg, err := LoadGatewayConfig(path)
		if err != nil {
			t.Fatalf("ceiling-only config must load: %v", err)
		}
		if cfg.OrganizationPolicy.Defaults.DailyCost != 20 {
			t.Errorf("implicit daily baseline = %v, want clamped to ceiling 20", cfg.OrganizationPolicy.Defaults.DailyCost)
		}
	})
}

// A misconfigured org cost webhook must fail at LOAD (#144): silently
// dropping every cost event at delivery time would be an invisible outage of
// the notification contract.
func TestValidateCostWebhookURL(t *testing.T) {
	base := `
gateway:
  enabled: true
  providers:
    ollama:
      enabled: true
      base_url: "http://localhost:11434"
  organization_policy:
`
	t.Run("https accepted", func(t *testing.T) {
		path := writeConfig(t, base+"    cost_webhook_url: https://hooks.example.com/talon\n")
		cfg, err := LoadGatewayConfig(path)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.OrganizationPolicy.CostWebhookURL != "https://hooks.example.com/talon" {
			t.Errorf("cost_webhook_url mis-parsed: %+v", cfg.OrganizationPolicy.CostWebhookURL)
		}
	})
	t.Run("http loopback accepted", func(t *testing.T) {
		path := writeConfig(t, base+"    cost_webhook_url: http://127.0.0.1:9000/hook\n")
		if _, err := LoadGatewayConfig(path); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("http non-loopback rejected", func(t *testing.T) {
		path := writeConfig(t, base+"    cost_webhook_url: http://internal.corp/hook\n")
		_, err := LoadGatewayConfig(path)
		if err == nil || !strings.Contains(err.Error(), "cost_webhook_url") {
			t.Fatalf("want cost_webhook_url error, got: %v", err)
		}
	})
	t.Run("unset accepted", func(t *testing.T) {
		path := writeConfig(t, base+"    defaults:\n      daily_cost: 10\n")
		if _, err := LoadGatewayConfig(path); err != nil {
			t.Fatal(err)
		}
	})
}

// Org allowed_providers entries must name configured providers (#284):
// matching is exact and case-sensitive, so a typo would silently deny every
// request at runtime instead of failing at load.
func TestValidateOrgAllowedProvidersAgainstConfigured(t *testing.T) {
	base := `
gateway:
  enabled: true
  providers:
    openai:
      enabled: true
      secret_name: "openai-api-key"
      base_url: "https://api.openai.com"
    ollama:
      enabled: true
      base_url: "http://localhost:11434"
  organization_policy:
    constraints:
`
	t.Run("case typo rejected at load", func(t *testing.T) {
		path := writeConfig(t, base+"      allowed_providers: [\"OpenAI\"]\n")
		_, err := LoadGatewayConfig(path)
		if err == nil || !strings.Contains(err.Error(), `"OpenAI" does not match any configured provider`) {
			t.Fatalf("want configured-provider mismatch error, got: %v", err)
		}
		if !strings.Contains(err.Error(), "ollama, openai") {
			t.Errorf("error should list configured providers sorted, got: %v", err)
		}
	})
	t.Run("unknown name rejected at load", func(t *testing.T) {
		path := writeConfig(t, base+"      allowed_providers: [\"mistral-eu\"]\n")
		_, err := LoadGatewayConfig(path)
		if err == nil || !strings.Contains(err.Error(), "#284") {
			t.Fatalf("want mismatch error referencing #284, got: %v", err)
		}
	})
	t.Run("configured names accepted", func(t *testing.T) {
		path := writeConfig(t, base+"      allowed_providers: [\"openai\", \"ollama\"]\n")
		if _, err := LoadGatewayConfig(path); err != nil {
			t.Fatalf("configured provider names must validate: %v", err)
		}
	})
	t.Run("empty list stays unrestricted", func(t *testing.T) {
		path := writeConfig(t, base+"      allowed_providers: []\n")
		if _, err := LoadGatewayConfig(path); err != nil {
			t.Fatalf("empty list must load: %v", err)
		}
	})
}

// An enabled provider without an address can serve nothing: every request
// failed when it was sent. talon init leaves the address empty where only the
// operator knows it, for example for Azure OpenAI (#762).
func TestValidate_AnEnabledProviderNeedsAnAddress(t *testing.T) {
	const file = `
gateway:
  enabled: true
  providers:
    openai:
      enabled: true
      secret_name: "openai-api-key"
      base_url: "https://api.openai.com"
    %s:
      enabled: %v
      secret_name: "its-key"
      base_url: %q
`
	for _, name := range []string{"openai-eu", "azure-openai", "bedrock", "mistral", "generic-openai"} {
		for _, address := range []string{"", " "} {
			_, err := LoadGatewayConfig(writeConfig(t, fmt.Sprintf(file, name, true, address)))
			if want := fmt.Sprintf("gateway provider %q: base_url is required", name); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%s with address %q: got %v, want %q", name, address, err, want)
			}
		}
		if _, err := LoadGatewayConfig(writeConfig(t, fmt.Sprintf(file, name, false, ""))); err != nil {
			t.Errorf("%s disabled: %v", name, err)
		}
		if _, err := LoadGatewayConfig(writeConfig(t, fmt.Sprintf(file, name, true, "https://models.example.com"))); err != nil {
			t.Errorf("%s with an address: %v", name, err)
		}
	}
}

func TestParseTimeouts(t *testing.T) {
	cfg := &GatewayConfig{
		Timeouts: TimeoutsConfig{
			ConnectTimeout:        "5s",
			RequestTimeout:        "30s",
			ResponseHeaderTimeout: "25s",
			StreamIdleTimeout:     "60s",
		},
	}
	pt, err := cfg.ParseTimeouts()
	if err != nil {
		t.Fatal(err)
	}
	if pt.ConnectTimeout != 5*time.Second || pt.RequestTimeout != 30*time.Second || pt.StreamIdleTimeout != 60*time.Second {
		t.Errorf("ParseTimeouts = %+v", pt)
	}
	if pt.ResponseHeaderTimeout != 25*time.Second {
		t.Errorf("ResponseHeaderTimeout = %v, want 25s", pt.ResponseHeaderTimeout)
	}
}

// Unset response_header_timeout must fall back to request_timeout — the header
// wait must never be cut shorter than the operator's request budget (#230).
func TestParseTimeouts_ResponseHeaderDefaultsToRequestTimeout(t *testing.T) {
	cfg := &GatewayConfig{
		Timeouts: TimeoutsConfig{
			ConnectTimeout:    "10s",
			RequestTimeout:    "120s",
			StreamIdleTimeout: "60s",
		},
	}
	pt, err := cfg.ParseTimeouts()
	if err != nil {
		t.Fatal(err)
	}
	if pt.ResponseHeaderTimeout != 120*time.Second {
		t.Errorf("ResponseHeaderTimeout = %v, want request_timeout (120s)", pt.ResponseHeaderTimeout)
	}
}

func TestParseTimeouts_Invalid(t *testing.T) {
	cfg := &GatewayConfig{Timeouts: TimeoutsConfig{ConnectTimeout: "invalid"}}
	_, err := cfg.ParseTimeouts()
	if err == nil {
		t.Error("expected error for invalid duration")
	}
}

func TestParseTimeouts_InvalidResponseHeader(t *testing.T) {
	cfg := &GatewayConfig{Timeouts: TimeoutsConfig{
		ConnectTimeout:        "10s",
		RequestTimeout:        "120s",
		ResponseHeaderTimeout: "bogus",
		StreamIdleTimeout:     "60s",
	}}
	_, err := cfg.ParseTimeouts()
	if err == nil {
		t.Error("expected error for invalid response_header_timeout")
	}
}

// Tenant scoping derives from the identity registry — agents declare tenants,
// the config does not (#266).
func TestRegistryMetricsTenantScope(t *testing.T) {
	t.Run("single_tenant", func(t *testing.T) {
		reg := testRegistry(
			testIdentity("a", "demo", "k1", nil),
			testIdentity("b", "demo", "k2", nil),
		)
		if got := reg.MetricsTenantScope(); got != "demo" {
			t.Fatalf("MetricsTenantScope() = %q, want demo", got)
		}
	})
	t.Run("multi_tenant", func(t *testing.T) {
		reg := testRegistry(
			testIdentity("a", "demo", "k1", nil),
			testIdentity("b", "prod", "k2", nil),
		)
		if got := reg.MetricsTenantScope(); got != "" {
			t.Fatalf("MetricsTenantScope() = %q, want empty for multi-tenant", got)
		}
	})
}

// Company argument rules (#205) load from the gateway config, with or
// without approval rules; an empty action_approvals block, an operand of the
// wrong YAML type and an unknown field are load errors.
func TestLoadGatewayConfig_CompanyArgumentRules(t *testing.T) {
	write := func(t *testing.T, approvals string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "talon.config.yaml")
		body := "gateway:\n  enabled: true\n  providers:\n    openai:\n      enabled: true\n      secret_name: openai-api-key\n      base_url: \"https://api.openai.com\"\n  organization_policy:\n    constraints:\n      action_approvals:\n" + approvals
		require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
		return path
	}
	rules := func(decimalValue string) string {
		return "        argument_rules:\n" +
			"          refund-needs-approval: {actions: [create_refund_request], argument: amount, type: decimal, operator: gt, value: " + decimalValue + ", effect: require_approval, approver_groups: [support-leads]}\n" +
			"          mass-delete-denied: {actions: [delete_records], argument: count, type: integer, operator: gte, value: 1000, effect: deny}\n" +
			"          prod-deploy-needs-approval: {actions: [deploy_service], argument: environment, type: string, operator: eq, value: production, effect: require_approval, approver_groups: [support-leads]}\n" +
			"          real-delete-needs-approval: {actions: [delete_records], argument: dry_run, type: boolean, operator: eq, value: false, effect: require_approval, approver_groups: [support-leads]}\n"
	}

	cfg, err := LoadGatewayConfig(write(t, rules(`"50.00"`)))
	require.NoError(t, err, "argument_rules without rules is a valid company policy")
	cp := cfg.OrganizationPolicy.CompanyActionPolicy("test")
	require.NotNil(t, cp)
	require.Len(t, cp.ArgumentRules, 4)
	require.NotEmpty(t, cp.Digest())
	require.Equal(t, 1000, cp.ArgumentRules["mass-delete-denied"].Value, "an integer operand stays an integer")
	require.Equal(t, false, cp.ArgumentRules["real-delete-needs-approval"].Value)
	require.Equal(t, "50.00", cp.ArgumentRules["refund-needs-approval"].Value, "a decimal operand is a string, never a float")

	_, err = LoadGatewayConfig(write(t, "        {}\n"))
	require.ErrorContains(t, err, "rules or argument_rules are required")

	_, err = LoadGatewayConfig(write(t, rules("50.00")))
	require.ErrorContains(t, err, "quoted decimal string", "an unquoted decimal would be read as a float and is refused")

	_, err = LoadGatewayConfig(write(t, "        amount_limits:\n          x: {actions: [a]}\n"))
	require.Error(t, err, "the unreleased amount_limits form is not accepted")
}
