package cmd

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/gateway"
	"github.com/dativo-io/talon/internal/modelgov"
	"github.com/dativo-io/talon/internal/policy"
)

func gatewayWith(t *testing.T, providers map[string]gateway.ProviderConfig) *gateway.GatewayConfig {
	t.Helper()
	cfg := &gateway.GatewayConfig{Enabled: true, ListenPrefix: "/v1/proxy", Providers: providers}
	require.NoError(t, cfg.ApplyDefaults())
	return cfg
}

func nativeConfig(entries map[string]config.LLMProviderConfig) *config.Config {
	return &config.Config{OllamaBaseURL: "http://localhost:11434", LLM: &config.LLMConfig{Providers: entries}}
}

func openAIEntry(baseURL string) config.LLMProviderConfig {
	return config.LLMProviderConfig{Type: "openai", Enabled: true, Config: map[string]interface{}{"base_url": baseURL}}
}

// A native run names providers by type; policy rules name configured entries
// (#432). The entry behind a type is the one of the same configured name in
// gateway.providers: the name binds the two sections. The model, the vendor
// and the API family, which several entries share, bind nothing.
func TestNativeDestinations_BindsByConfiguredName(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "")
	t.Setenv("OPENAI_BASE_URL", "")
	const hostA, hostB = "https://a.example.test/v1", "https://b.example.test/v1"
	twoAccounts := gatewayWith(t, map[string]gateway.ProviderConfig{
		"openai":     {Enabled: true, SecretName: "k", BaseURL: hostA},
		"eu-account": {Enabled: true, SecretName: "k", BaseURL: hostB, Region: "eu", BlockedModels: []string{"gpt-4o-mini"}},
	})

	t.Run("the entry of the same name", func(t *testing.T) {
		cfg := nativeConfig(map[string]config.LLMProviderConfig{"openai": openAIEntry(hostA)})
		got := nativeDestinations(cfg, buildProviders(cfg), twoAccounts)["openai"]
		assert.Equal(t, modelgov.Entry{Name: "openai", Region: "US"}, got, "the gateway entry's name and region")
	})

	t.Run("an entry of the same vendor under another name", func(t *testing.T) {
		cfg := nativeConfig(map[string]config.LLMProviderConfig{"eu-account": openAIEntry(hostB)})
		got := nativeDestinations(cfg, buildProviders(cfg), twoAccounts)["openai"]
		assert.Equal(t, "eu-account", got.Name, "the type is openai, the destination is the entry the configuration names")
		assert.Equal(t, "EU", got.Region)
		assert.Equal(t, []string{"gpt-4o-mini"}, got.BlockedModels, "the entry's own lists come with it")
		assert.Empty(t, got.Unresolved)
	})

	t.Run("one name, two addresses", func(t *testing.T) {
		cfg := nativeConfig(map[string]config.LLMProviderConfig{"openai": openAIEntry(hostB)})
		got := nativeDestinations(cfg, buildProviders(cfg), twoAccounts)["openai"]
		require.NotEmpty(t, got.Unresolved, "the name does not say which destination a rule means")
		for _, part := range []string{"llm.providers.openai", "gateway.providers.openai", "a.example.test", "b.example.test"} {
			assert.Contains(t, got.Unresolved, part)
		}
	})

	t.Run("the address of the environment", func(t *testing.T) {
		t.Setenv("OPENAI_API_KEY", "test-key")
		t.Setenv("OPENAI_BASE_URL", hostB)
		cfg := &config.Config{}
		got := nativeDestinations(cfg, buildProviders(cfg), twoAccounts)["openai"]
		require.NotEmpty(t, got.Unresolved)
		assert.Contains(t, got.Unresolved, "the environment of native runs")
	})

	t.Run("an entry only native runs have", func(t *testing.T) {
		cfg := nativeConfig(map[string]config.LLMProviderConfig{"my-openai": openAIEntry(hostB)})
		got := nativeDestinations(cfg, buildProviders(cfg), twoAccounts)["openai"]
		assert.Equal(t, modelgov.Entry{Name: "my-openai", Region: "US"}, got, "its own name and the region its provider states")
	})

	t.Run("an installation without a gateway config", func(t *testing.T) {
		cfg := nativeConfig(map[string]config.LLMProviderConfig{"openai": openAIEntry(hostA), "ollama": {Type: "ollama", Enabled: true}})
		got := nativeDestinations(cfg, buildProviders(cfg), nil)
		assert.Equal(t, modelgov.Entry{Name: "openai", Region: "US"}, got["openai"])
		assert.Equal(t, modelgov.Entry{Name: "ollama", Region: "LOCAL"}, got["ollama"])
	})
}

// `talon run` and `talon plan` compose the decision serve composes, from the
// gateway config serve would read: the company's layer binds them. A config
// that is present and invalid is an error and never "no company policy".
func TestCLIModelGovernance_ReadsTheCompanyLayer(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "")
	t.Setenv("OPENAI_BASE_URL", "")
	ctx := context.Background()
	cfg := nativeConfig(map[string]config.LLMProviderConfig{"openai": openAIEntry("https://a.example.test/v1")})
	providers := buildProviders(cfg)
	path := filepath.Join(t.TempDir(), "talon.config.yaml")
	t.Setenv("TALON_GATEWAY_CONFIG", path)
	decide := func(t *testing.T) modelgov.Decision {
		t.Helper()
		models, err := cliModelGovernance(ctx, cfg, providers)
		require.NoError(t, err)
		dec, err := models.Decide(ctx, modelgov.Query{
			Policy: models.PolicyFor(modelgov.Layer{}), Destination: models.NativeEntry("openai").For("gpt-4o"), Tier: 1,
		})
		require.NoError(t, err)
		return dec
	}

	t.Run("no gateway config", func(t *testing.T) {
		assert.True(t, decide(t).Allowed, "an installation without company rules works as before")
	})

	t.Run("the company's rules", func(t *testing.T) {
		require.NoError(t, os.WriteFile(path, []byte(`
gateway:
  enabled: true
  providers:
    openai: {enabled: true, secret_name: openai-api-key, base_url: "https://a.example.test/v1"}
    ollama: {enabled: true, base_url: "http://localhost:11434"}
  organization_policy:
    constraints:
      egress:
        rules:
          - tier: 1
            allowed_providers: [ollama]
`), 0o600))
		dec := decide(t)
		require.False(t, dec.Allowed)
		assert.Contains(t, dec.Message, modelgov.EgressReasonTierDestination)
		require.NotNil(t, dec.Egress)
		assert.Equal(t, "organization", dec.Egress.Source)
	})

	t.Run("a config that does not load", func(t *testing.T) {
		require.NoError(t, os.WriteFile(path, []byte("gateway:\n  organization_policy:\n    constraints:\n      egress:\n        default_action: sometimes\n"), 0o600))
		_, err := cliModelGovernance(ctx, cfg, providers)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "present but invalid")
	})
}

// useCaseFile writes a use case whose three tiers go to model, with further
// keys under policies, and loads it.
func useCaseFile(t *testing.T, model, policies string) (pol *policy.Policy, path string) {
	t.Helper()
	dir := t.TempDir()
	path = filepath.Join(dir, "agent.talon.yaml")
	tier := "{primary: " + model + "}"
	require.NoError(t, os.WriteFile(path, []byte("agent:\n  name: support\n  version: \"1.0.0\"\npolicies:\n"+
		"  cost_limits: {per_request: 10, daily: 100, monthly: 1000}\n"+
		"  model_routing: {tier_0: "+tier+", tier_1: "+tier+", tier_2: "+tier+"}\n"+policies), 0o600))
	pol, err := policy.LoadPolicy(context.Background(), filepath.Base(path), false, dir)
	require.NoError(t, err)
	return pol, path
}

// validate and init say which data tiers no native run can be sent for, with
// the correction, before a run is refused (#432). The check asks the
// selection a run makes; these are the configurations it must name, and the
// ones it must leave alone.
func TestDestinationChecker_NamesTheTiersNoRunIsSentFor(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "")
	t.Setenv("OPENAI_BASE_URL", "")
	ctx := context.Background()
	const host = "https://a.example.test/v1"
	native := func(mode string) *config.Config {
		cfg := nativeConfig(map[string]config.LLMProviderConfig{"openai": openAIEntry(host), "ollama": {Type: "ollama", Enabled: true}})
		if mode != "" {
			cfg.LLM.Routing = &config.LLMRoutingConfig{DataSovereigntyMode: mode}
		}
		return cfg
	}
	company := func(constraints gateway.OrgConstraints) *gateway.GatewayConfig {
		gw := gatewayWith(t, map[string]gateway.ProviderConfig{"openai": {Enabled: true, SecretName: "k", BaseURL: host}})
		gw.OrganizationPolicy.Constraints = constraints
		return gw
	}

	for _, tt := range []struct {
		name            string
		cfg             *config.Config
		gw              *gateway.GatewayConfig
		model, policies string
		want            []string // one per problem: what its text must name
		fix             string
	}{
		{name: "no mode and no rule", cfg: native(""), model: "gpt-4o"},
		{name: "a local model under a mode", cfg: native(config.DataSovereigntyGlobal), model: "llama3.2"},
		{
			name: "confidential data under a sovereignty mode", cfg: native(config.DataSovereigntyGlobal), model: "gpt-4o",
			want: []string{"tier 2 data"}, fix: "policies.model_routing.tier_2 to a model of a local provider",
		},
		{
			name: "a model the company blocks", cfg: native(""), model: "gpt-4o",
			gw:   company(gateway.OrgConstraints{BlockedModels: []string{"gpt-4o"}}),
			want: []string{"tier 0 data", "tier 1 data", "tier 2 data"}, fix: "gateway.organization_policy.constraints in talon.config.yaml",
		},
		{
			name: "an egress rule of the use case for one tier", cfg: native(""), model: "gpt-4o",
			policies: "  egress:\n    rules:\n      - tier: 1\n        allowed_providers: [ollama]\n",
			want:     []string{"tier 1 data"}, fix: "policies.egress in this file",
		},
		{
			name: "one name with two addresses and a rule that needs the entry",
			cfg:  nativeConfig(map[string]config.LLMProviderConfig{"openai": openAIEntry("https://b.example.test/v1")}),
			gw:   company(gateway.OrgConstraints{AllowedProviders: []string{"openai"}}), model: "gpt-4o",
			want: []string{"tier 0 data", "tier 1 data", "tier 2 data"}, fix: "llm.providers.openai and gateway.providers.openai the same address",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pol, path := useCaseFile(t, tt.model, tt.policies)
			checker, err := newDestinationChecker(ctx, tt.cfg, tt.gw, "talon.config.yaml")
			require.NoError(t, err)
			problems := checker.problems(ctx, pol, path)
			require.Len(t, problems, len(tt.want), "%+v", problems)
			for i, want := range tt.want {
				assert.Contains(t, problems[i].What, "talon run refuses every run with "+want)
				assert.Contains(t, problems[i].Fix, tt.fix)
			}
		})
	}

	t.Run("without an operator configuration nothing is claimed", func(t *testing.T) {
		checker, err := newDestinationChecker(ctx, nil, nil, "")
		require.NoError(t, err)
		pol, path := useCaseFile(t, "gpt-4o", "")
		assert.Empty(t, checker.problems(ctx, pol, path))
	})
}
