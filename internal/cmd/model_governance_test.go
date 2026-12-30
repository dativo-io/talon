package cmd

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/gateway"
	"github.com/dativo-io/talon/internal/llm"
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

	// OpenAI's jurisdiction is that of api.openai.com. An entry of that type
	// at another address has no region until a gateway entry of its name and
	// address states one (#432 review).
	t.Run("an entry only native runs have", func(t *testing.T) {
		cfg := nativeConfig(map[string]config.LLMProviderConfig{"my-openai": openAIEntry(hostB)})
		got := nativeDestinations(cfg, buildProviders(cfg), twoAccounts)["openai"]
		assert.Equal(t, modelgov.Entry{Name: "my-openai", Region: "unknown"}, got, "its own name, and no region the type would lend it")
	})

	t.Run("an installation without a gateway config", func(t *testing.T) {
		cfg := nativeConfig(map[string]config.LLMProviderConfig{"openai": openAIEntry(hostA), "ollama": {Type: "ollama", Enabled: true}})
		got := nativeDestinations(cfg, buildProviders(cfg), nil)
		assert.Equal(t, modelgov.Entry{Name: "openai", Region: "unknown"}, got["openai"], "an address of its own")
		assert.Equal(t, modelgov.Entry{Name: "ollama", Region: "LOCAL"}, got["ollama"])

		own := nativeConfig(map[string]config.LLMProviderConfig{"openai": {Type: "openai", Enabled: true}})
		assert.Equal(t, modelgov.Entry{Name: "openai", Region: "US"}, nativeDestinations(own, buildProviders(own), nil)["openai"], "the vendor's own address")
	})
}

// The jurisdiction a provider type registers describes the vendor's own
// service. It is the region of a native entry only at that address (#432
// review): Mistral's EU does not follow a Mistral entry to another base_url,
// where a rule that keeps a tier in the EU would be satisfied by the type
// alone. A local provider stays local wherever it listens, and a provider
// whose settings give its region or jurisdiction keeps what they say.
func TestNativeDestinations_ATypesRegionHoldsOnlyAtTheVendorsAddress(t *testing.T) {
	for _, name := range []string{"OPENAI_API_KEY", "OPENAI_BASE_URL", "ANTHROPIC_API_KEY", "MISTRAL_API_KEY", "COHERE_API_KEY", "DASHSCOPE_API_KEY", "AZURE_OPENAI_KEY"} {
		t.Setenv(name, "")
	}
	entry := func(providerType string, settings map[string]interface{}) config.LLMProviderConfig {
		return config.LLMProviderConfig{Type: providerType, Enabled: true, Config: settings}
	}
	region := func(t *testing.T, e config.LLMProviderConfig) (got, stated string) {
		t.Helper()
		cfg := nativeConfig(map[string]config.LLMProviderConfig{"entry": e})
		providers := buildProviders(cfg)
		require.NotNil(t, providers[e.Type], "the fixture's provider must be built")
		return nativeDestinations(cfg, providers, nil)[e.Type].Region, modelgov.NormalizeRegion(providers[e.Type].Metadata().Jurisdiction)
	}

	// The vendor's own service: its jurisdiction, at its address only.
	for providerType, vendorsOther := range map[string]string{
		"openai":    "https://llm-proxy.example.test/v1",
		"anthropic": "https://llm-proxy.example.test",
		"mistral":   "https://api.us.mistral.ai", // a regional address of the same vendor
		"cohere":    "https://llm-proxy.example.test",
		"qwen":      "https://dashscope-intl.aliyuncs.com",
	} {
		t.Run(providerType, func(t *testing.T) {
			got, stated := region(t, entry(providerType, nil))
			assert.Equal(t, stated, got, "at the vendor's own address")
			assert.NotEqual(t, "unknown", got)
			assert.Equal(t, modelgov.NormalizeRegion(llm.JurisdictionForProvider(providerType)), got)

			got, _ = region(t, entry(providerType, map[string]interface{}{"base_url": vendorsOther}))
			assert.Equal(t, "unknown", got, "at %s", vendorsOther)
		})
	}

	t.Run("ollama stays local wherever it listens", func(t *testing.T) {
		got, _ := region(t, entry("ollama", map[string]interface{}{"base_url": "http://models.internal.test:11434"}))
		assert.Equal(t, "LOCAL", got)
	})

	// Their settings say where they process data; no vendor address decides.
	for name, e := range map[string]config.LLMProviderConfig{
		"azure-openai in an EU region":          entry("azure-openai", map[string]interface{}{"resource_name": "acme-eu", "region": "westeurope"}),
		"azure-openai in a US region":           entry("azure-openai", map[string]interface{}{"resource_name": "acme-us", "region": "eastus"}),
		"azure-openai at a base_url of its own": entry("azure-openai", map[string]interface{}{"base_url": "https://acme-eu.openai.azure.com", "region": "westeurope"}),
		"vertex in an EU region":                entry("vertex", map[string]interface{}{"project": "acme", "region": "europe-west4"}),
		"bedrock in an EU region":               entry("bedrock", map[string]interface{}{"region": "eu-central-1"}),
		"bedrock in a US region":                entry("bedrock", map[string]interface{}{"region": "us-east-1"}),
		"generic-openai with a jurisdiction":    entry("generic-openai", map[string]interface{}{"base_url": "https://llm.example.test", "jurisdiction": "EU"}),
		"generic-openai without a jurisdiction": entry("generic-openai", map[string]interface{}{"base_url": "https://llm.example.test"}),
	} {
		t.Run(name, func(t *testing.T) {
			got, stated := region(t, e)
			assert.Equal(t, stated, got, "the region or jurisdiction of the entry's own settings")
		})
	}
}

// The region of a gateway entry is the operator's statement about one address.
// A native entry of the same name takes it only when the address the provider
// really sends to, with its defaults and derivations, lies under that address
// (#432 review). Otherwise which destination a rule means is not established:
// the entry keeps the region its own provider states and is unresolved.
func TestNativeDestinations_TakesTheRegionOnlyOfTheAddressItSendsTo(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "")
	t.Setenv("OPENAI_BASE_URL", "")
	entry := func(providerType string, settings map[string]interface{}) config.LLMProviderConfig {
		return config.LLMProviderConfig{Type: providerType, Enabled: true, Config: settings}
	}
	tests := []struct {
		name       string
		id         string
		native     config.LLMProviderConfig
		gateway    gateway.ProviderConfig
		wantRegion string
		unresolved []string // what the reason names; nil when the entry is established
	}{
		{
			name: "the provider's default address is not the gateway entry's", id: "openai",
			native:     entry("openai", nil),
			gateway:    gateway.ProviderConfig{Enabled: true, SecretName: "k", BaseURL: "https://eu-proxy.example.test", Region: "eu"},
			wantRegion: "US", unresolved: []string{"https://api.openai.com/v1", "https://eu-proxy.example.test"},
		},
		{
			name: "the provider's default address is the gateway entry's", id: "openai",
			native:     entry("openai", nil),
			gateway:    gateway.ProviderConfig{Enabled: true, SecretName: "k", BaseURL: "https://api.openai.com", Region: "us"},
			wantRegion: "US",
		},
		{
			name: "an Azure resource that is not the gateway entry's", id: "azure-openai",
			native:     entry("azure-openai", map[string]interface{}{"resource_name": "acme-us", "region": "eastus"}),
			gateway:    gateway.ProviderConfig{Enabled: true, SecretName: "k", BaseURL: "https://acme-eu.openai.azure.com", Region: "eu"},
			wantRegion: "US", unresolved: []string{"https://acme-us.openai.azure.com/openai/v1", "https://acme-eu.openai.azure.com"},
		},
		{
			name: "the Azure resource of the gateway entry", id: "azure-openai",
			native:     entry("azure-openai", map[string]interface{}{"resource_name": "acme-eu", "region": "westeurope"}),
			gateway:    gateway.ProviderConfig{Enabled: true, SecretName: "k", BaseURL: "https://acme-eu.openai.azure.com", Region: "eu"},
			wantRegion: "EU",
		},
		{
			name: "another workspace of one host", id: "generic-openai",
			native:     entry("generic-openai", map[string]interface{}{"base_url": "https://llm.example.test/us-workspace", "jurisdiction": "US"}),
			gateway:    gateway.ProviderConfig{Enabled: true, SecretName: "k", BaseURL: "https://llm.example.test/eu-workspace", Region: "eu"},
			wantRegion: "US", unresolved: []string{"https://llm.example.test/us-workspace/v1", "https://llm.example.test/eu-workspace"},
		},
		{
			name: "the workspace of the gateway entry", id: "generic-openai",
			native:     entry("generic-openai", map[string]interface{}{"base_url": "https://llm.example.test/eu-workspace/v1", "jurisdiction": "US"}),
			gateway:    gateway.ProviderConfig{Enabled: true, SecretName: "k", BaseURL: "https://llm.example.test/eu-workspace", Region: "eu"},
			wantRegion: "EU",
		},
		{
			name: "a workspace whose name only starts like the gateway entry's", id: "generic-openai",
			native:     entry("generic-openai", map[string]interface{}{"base_url": "https://llm.example.test/eu-workspace-2", "jurisdiction": "US"}),
			gateway:    gateway.ProviderConfig{Enabled: true, SecretName: "k", BaseURL: "https://llm.example.test/eu-workspace", Region: "eu"},
			wantRegion: "US", unresolved: []string{"eu-workspace-2"},
		},
		{
			name: "another port of one host", id: "ollama",
			native:     entry("ollama", map[string]interface{}{"base_url": "http://models.internal.test:11434"}),
			gateway:    gateway.ProviderConfig{Enabled: true, BaseURL: "http://models.internal.test:8000", Region: "eu"},
			wantRegion: "LOCAL", unresolved: []string{"models.internal.test:11434", "models.internal.test:8000"},
		},
		{
			name: "an alias under its configured name", id: "openai-eu",
			native:     entry("openai", map[string]interface{}{"base_url": "https://eu.api.example.test/v1"}),
			gateway:    gateway.ProviderConfig{Enabled: true, SecretName: "k", BaseURL: "https://eu.api.example.test", Region: "eu"},
			wantRegion: "EU",
		},
		{
			name: "a provider that cannot state its address", id: "bedrock",
			native:     entry("bedrock", map[string]interface{}{"region": "us-east-1"}),
			gateway:    gateway.ProviderConfig{Enabled: true, SecretName: "k", BaseURL: "https://bedrock-proxy.example.test", Region: "eu"},
			wantRegion: "US", unresolved: []string{"llm.providers.bedrock", "https://bedrock-proxy.example.test"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := nativeConfig(map[string]config.LLMProviderConfig{tt.id: tt.native})
			gw := gatewayWith(t, map[string]gateway.ProviderConfig{tt.id: tt.gateway})
			got := nativeDestinations(cfg, buildProviders(cfg), gw)[tt.native.Type]
			assert.Equal(t, tt.id, got.Name)
			assert.Equal(t, tt.wantRegion, got.Region, "the gateway entry's region only for the address it is stated for")
			if tt.unresolved == nil {
				assert.Empty(t, got.Unresolved)
				return
			}
			require.NotEmpty(t, got.Unresolved, "two destinations under one name")
			for _, part := range tt.unresolved {
				assert.Contains(t, got.Unresolved, part)
			}
		})
	}
}

// An entry whose destination is not established is refused as soon as a rule
// tells destinations apart, and only then: an installation without such a
// rule runs as before.
func TestNativeDestinations_UnverifiedAddressIsRefusedOnlyUnderARule(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "")
	t.Setenv("OPENAI_BASE_URL", "")
	ctx := context.Background()
	cfg := nativeConfig(map[string]config.LLMProviderConfig{"openai": {Type: "openai", Enabled: true}})
	euProxy := map[string]gateway.ProviderConfig{"openai": {Enabled: true, SecretName: "k", BaseURL: "https://eu-proxy.example.test", Region: "eu"}}
	tierOne := gateway.TierLevel(1)
	decide := func(t *testing.T, gw *gateway.GatewayConfig) modelgov.Decision {
		t.Helper()
		models, err := newModelGovernance(ctx, cfg, buildProviders(cfg), gw, "talon.config.yaml")
		require.NoError(t, err)
		dec, err := models.Decide(ctx, modelgov.Query{
			Policy: models.PolicyFor(modelgov.Layer{}), Destination: models.NativeEntry("openai").For("gpt-4o"), Tier: 1,
		})
		require.NoError(t, err)
		return dec
	}

	t.Run("personal data may reach only the EU", func(t *testing.T) {
		gw := gatewayWith(t, euProxy)
		gw.OrganizationPolicy.Constraints.Egress = &gateway.EgressPolicyConfig{
			DefaultAction: "deny", Rules: []gateway.EgressRule{{Tier: &tierOne, AllowedRegions: []string{"EU"}}},
		}
		require.NoError(t, gw.ApplyDefaults())
		dec := decide(t, gw)
		require.False(t, dec.Allowed, "the EU region belongs to the gateway entry's address, and the native run sends to api.openai.com")
		assert.NotEmpty(t, dec.Unresolved)
		assert.Contains(t, dec.Message, "provider_not_allowed")
	})

	t.Run("no rule about destinations", func(t *testing.T) {
		assert.True(t, decide(t, gatewayWith(t, euProxy)).Allowed)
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
		models, _, err := cliModelGovernance(ctx, cfg, providers)
		require.NoError(t, err)
		dec, err := models.Decide(ctx, modelgov.Query{
			Policy: models.PolicyFor(modelgov.Layer{}), Destination: models.NativeEntry("openai").For("gpt-4o"), Tier: 1,
		})
		require.NoError(t, err)
		return dec
	}

	t.Run("no gateway config", func(t *testing.T) {
		assert.True(t, decide(t).Allowed, "an installation without company rules works as before")
		_, company, err := cliModelGovernance(ctx, cfg, providers)
		require.NoError(t, err)
		assert.Equal(t, "none, no file at "+path, company.String(), "what a dry run says of the company rules")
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
		_, company, err := cliModelGovernance(ctx, cfg, providers)
		require.NoError(t, err)
		assert.Equal(t, "read from "+path, company.String(), "what a dry run says of the company rules")
	})

	t.Run("a config that does not load", func(t *testing.T) {
		require.NoError(t, os.WriteFile(path, []byte("gateway:\n  organization_policy:\n    constraints:\n      egress:\n        default_action: sometimes\n"), 0o600))
		_, _, err := cliModelGovernance(ctx, cfg, providers)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "present but invalid")
	})
}

func tierLevel(n int) *gateway.TierLevel {
	t := gateway.TierLevel(n)
	return &t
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
			// Missing, not refused: nothing says that a run is refused, as a
			// dry run prints UNRESOLVED for it.
			name: "a model no configured provider serves, under a sovereignty mode", cfg: native(config.DataSovereigntyGlobal), model: "claude-sonnet-4-5",
		},
		{
			name: "a provider the sovereignty mode rules out", cfg: native(config.DataSovereigntyEUStrict), model: "gpt-4o",
			want: []string{"tier 0 data", "tier 1 data", "tier 2 data"}, fix: "sovereignty mode",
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
			// A cap refuses the data whatever the destination: the correction
			// names the cap, not another route. Tier 0 is at the cap.
			name: "a tier cap of the company", cfg: native(""), model: "gpt-4o",
			gw:   company(gateway.OrgConstraints{MaxDataTier: tierLevel(0)}),
			want: []string{"tier 1 data", "tier 2 data"}, fix: "gateway.organization_policy.constraints.max_data_tier in talon.config.yaml",
		},
		{
			name: "a tier cap of the use case", cfg: native(""), model: "gpt-4o",
			policies: "  data_classification:\n    max_data_tier: 1\n",
			want:     []string{"tier 2 data"}, fix: "policies.data_classification.max_data_tier in this file",
		},
		{
			// A retention limit (#766) is put to what a gateway entry
			// declares, and a native entry declares nothing: no other route
			// helps, so the correction names the gateway and the limit.
			name: "a retention limit of the use case", cfg: native(""), model: "gpt-4o",
			policies: "  egress:\n    max_provider_retention_days: 30\n",
			want:     []string{"tier 0 data", "tier 1 data", "tier 2 data"}, fix: "the use case's limit is policies.egress.max_provider_retention_days in this file",
		},
		{
			// Also when a gateway entry of the same name and address declares
			// a period: the two may be different accounts of the provider.
			name: "a retention limit of the company, and a gateway entry of the same name that declares 0 days", cfg: native(""), model: "gpt-4o",
			gw: func() *gateway.GatewayConfig {
				gw := company(gateway.OrgConstraints{Egress: &gateway.EgressPolicyConfig{MaxProviderRetentionDays: new(int)}})
				p := gw.Providers["openai"]
				p.ProviderRetentionDays = new(int)
				gw.Providers["openai"] = p
				return gw
			}(),
			want: []string{"tier 0 data", "tier 1 data", "tier 2 data"}, fix: "the company's limit is gateway.organization_policy.constraints.egress.max_provider_retention_days in talon.config.yaml",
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

// One function chooses the entry behind a provider type, and both the
// provider a run is sent to and the destination rules judge come from it
// (#432 review): with two entries of one type, the provider is built from the
// entry the destination names. Under eu_strict the entry outside the EU is
// passed over wherever it stands; when the mode admits no entry of the type,
// the first excluded one is named and never sent to.
func TestNativeChoices_TheProviderAndItsDestinationAreOneEntry(t *testing.T) {
	t.Setenv("AZURE_OPENAI_KEY", "")
	azure := func(resource, region string) config.LLMProviderConfig {
		return config.LLMProviderConfig{Type: "azure-openai", Enabled: true, Config: map[string]interface{}{"resource_name": resource, "region": region}}
	}
	us, eu, usWest := azure("acme-us", "eastus"), azure("acme-eu", "westeurope"), azure("acme-us-west", "westus")
	for _, tt := range []struct {
		name, mode   string
		entries      map[string]config.LLMProviderConfig
		entry        string // the one both must use
		resource     string // of its address
		region       string
		excludedOnly bool // no entry of the type is admitted
	}{
		{name: "no mode: the first by id", mode: config.DataSovereigntyGlobal, entries: map[string]config.LLMProviderConfig{"a-us": us, "b-eu": eu}, entry: "a-us", resource: "acme-us", region: "US"},
		{name: "eu_strict passes over the excluded entry before it", mode: config.DataSovereigntyEUStrict, entries: map[string]config.LLMProviderConfig{"a-us": us, "b-eu": eu}, entry: "b-eu", resource: "acme-eu", region: "EU"},
		{name: "eu_strict passes over the excluded entry after it", mode: config.DataSovereigntyEUStrict, entries: map[string]config.LLMProviderConfig{"a-eu": eu, "b-us": us}, entry: "a-eu", resource: "acme-eu", region: "EU"},
		{name: "eu_strict admits none: the first excluded entry", mode: config.DataSovereigntyEUStrict, entries: map[string]config.LLMProviderConfig{"a-us": us, "b-us-west": usWest}, entry: "a-us", excludedOnly: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := nativeConfig(tt.entries)
			cfg.Sovereignty = &config.SovereigntyConfig{SovereigntyMode: tt.mode}

			choices, named, mode := nativeChoices(cfg)
			require.True(t, named)
			assert.Equal(t, tt.mode, mode)
			require.Len(t, choices, 2, "every entry is listed")
			var chosen []string
			for _, c := range choices {
				if c.chosen {
					chosen = append(chosen, c.id)
					assert.Equal(t, tt.excludedOnly, c.excluded)
				}
			}
			require.Equal(t, []string{tt.entry}, chosen, "one entry for the type")

			providers := buildProviders(cfg)
			require.Len(t, providers, 1)
			destination := nativeDestinations(cfg, providers, nil)["azure-openai"]
			assert.Equal(t, tt.entry, destination.Name, "the destination rules judge")

			if tt.excludedOnly {
				excluded, ok := providers["azure-openai"].(llm.Excluded)
				require.True(t, ok, "configured, and never sent to")
				assert.Contains(t, excluded.Reason, tt.entry, "the refusal names the entry the destination names")
				assert.NotContains(t, excluded.Reason, "b-us-west")
				return
			}
			assert.Contains(t, nativeEndpoint(providers["azure-openai"]), tt.resource, "the provider a run is sent to")
			assert.Equal(t, tt.region, destination.Region)
		})
	}
}

// validate says when the retention limit in force for a use case leaves it no
// provider entry of the gateway (#766), with what the entries declare and
// what to change, and says nothing when it has one or no limit is set.
func TestWarnRetention(t *testing.T) {
	zero := 0
	thirty := 30
	gw := gatewayWith(t, map[string]gateway.ProviderConfig{
		"anthropic-zdr": {Enabled: true, SecretName: "a", BaseURL: "https://api.anthropic.com", APIFamily: "anthropic", ProviderRetentionDays: &zero},
		"anthropic-30d": {Enabled: true, SecretName: "b", BaseURL: "https://api.anthropic.com", APIFamily: "anthropic", ProviderRetentionDays: &thirty},
	})
	warning := func(gw *gateway.GatewayConfig, policies string) string {
		pol, path := useCaseFile(t, "gpt-4o", policies)
		var out strings.Builder
		warnRetention(&out, filepath.Base(path), gw, "talon.config.yaml", pol)
		return out.String()
	}

	assert.Empty(t, warning(gw, ""), "no limit")
	assert.Empty(t, warning(gw, "  egress:\n    max_provider_retention_days: 0\n"), "the 0-day workspace is within the limit")
	assert.Empty(t, warning(nil, "  egress:\n    max_provider_retention_days: 0\n"), "no gateway configuration: no entries to judge")

	blocked := warning(gw, "  allowed_providers: [anthropic-30d]\n  egress:\n    max_provider_retention_days: 0\n")
	assert.Equal(t, "⚠ agent.talon.yaml: every gateway request is refused (egress_provider_retention_disallowed): the retention limit is 0 days (policies.egress.max_provider_retention_days of the use case) and no provider entry it may use is declared within it: anthropic-30d declares 30 days\n"+
		"    → For an entry whose provider account keeps data no longer than 0 days, set gateway.providers.<name>.provider_retention_days in talon.config.yaml (and allow the entry for the use case), or change the limit. Talon records what you declare and does not check it with the provider\n", blocked)

	gw.OrganizationPolicy.Constraints.Egress = &gateway.EgressPolicyConfig{MaxProviderRetentionDays: &zero}
	company := warning(gw, "  allowed_providers: [anthropic-30d]\n")
	assert.Contains(t, company, "the retention limit is 0 days (gateway.organization_policy.constraints.egress.max_provider_retention_days)")
}
