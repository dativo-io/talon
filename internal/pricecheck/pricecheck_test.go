package pricecheck

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/dativo-io/talon/internal/gateway"
	"github.com/dativo-io/talon/internal/llm"
	"github.com/dativo-io/talon/internal/policy"
	"github.com/dativo-io/talon/internal/pricing"
	"github.com/dativo-io/talon/internal/testutil"
)

// prices is a small list, so that a test says what is priced instead of relying
// on the shipped catalogue. openai-eu prices one model of the two openai does; gpt-4.1-mini is in the
// shipped one and not here.
const prices = `
version: "1"
revision: "test-1"
providers:
  openai: {models: {gpt-4o-mini: {input_per_1m: 0.15, output_per_1m: 0.60}, gpt-4o: {input_per_1m: 2.5, output_per_1m: 10}}}
  openai-eu: {models: {gpt-4o: {input_per_1m: 2.75, output_per_1m: 11}}}
  anthropic: {models: {claude-sonnet-5-6: {input_per_1m: 2, output_per_1m: 10}}}
  ollama: {models: {}}
`

func table(t *testing.T, yml string) *pricing.PricingTable {
	t.Helper()
	path := t.TempDir() + "/models.yaml"
	require.NoError(t, writeFile(path, yml))
	tbl, err := pricing.Load(path)
	require.NoError(t, err)
	return tbl
}

// check runs the check over a gateway block and use-case policies written as
// an operator writes them. useCases maps a name to the `policies:` block.
func check(t *testing.T, gatewayYAML string, useCases map[string]string) *Report {
	t.Helper()
	return checkWith(t, prices, gatewayYAML, useCases)
}

func checkWith(t *testing.T, prices, gatewayYAML string, useCases map[string]string) *Report {
	t.Helper()
	return Check(inputWith(t, prices, gatewayYAML, useCases))
}

// inputWith is the installation of checkWith. Without prices it has no file.
func inputWith(t *testing.T, prices, gatewayYAML string, useCases map[string]string) Input {
	t.Helper()
	in := Input{Prices: pricing.Embedded(), File: "pricing/models.yaml"}
	if prices != "" {
		in.Prices = table(t, prices)
	}
	if gatewayYAML != "" {
		path := t.TempDir() + "/talon.config.yaml"
		require.NoError(t, writeFile(path, gatewayYAML))
		gw, err := gateway.LoadGatewayConfig(path)
		require.NoError(t, err)
		in.Gateway = gw
	}
	for _, name := range sorted(useCases) {
		pol := &policy.Policy{Agent: policy.AgentConfig{Name: name}}
		require.NoError(t, yaml.Unmarshal([]byte(useCases[name]), &pol.Policies))
		in.UseCases = append(in.UseCases, UseCase{Name: name, Path: "agents/" + name + "/agent.talon.yaml", Policy: pol})
	}
	return in
}

const twoProviders = `
gateway:
  enabled: true
  providers:
    openai: {enabled: true, secret_name: openai-api-key, base_url: "https://api.openai.com"}
    anthropic: {enabled: true, secret_name: anthropic-api-key, base_url: "https://api.anthropic.com"}
`

// openaiFallsBackTo is twoProviders with a second OpenAI endpoint that openai
// falls back to. settings are further settings of openai.
func openaiFallsBackTo(target, settings string) string {
	return strings.Replace(twoProviders, `"https://api.openai.com"}`, `"https://api.openai.com", `+settings+`fallback: [`+target+`]}
    openai-eu: {enabled: true, secret_name: eu, base_url: "https://eu.example.com"}`, 1)
}

func names(r *Report) []string {
	out := []string{}
	for i := range r.Missing {
		out = append(out, string(r.Missing[i].Route)+" "+r.Missing[i].Name())
	}
	return out
}

// TestCheck_FindsEveryPlaceAModelCanBeConfigured: each setting that names a
// model without a price is found and named.
func TestCheck_FindsEveryPlaceAModelCanBeConfigured(t *testing.T) {
	for name, tc := range map[string]struct {
		gateway  string
		useCases map[string]string
		want     string
		in       string
	}{
		"provider list": {
			gateway: strings.Replace(twoProviders, `"https://api.openai.com"}`, `"https://api.openai.com", allowed_models: [gpt-4o-mini, gpt-9]}`, 1),
			want:    "gateway gpt-9 (openai)", in: "gateway.providers.openai.allowed_models",
		},
		"company list": {
			gateway: twoProviders + "  organization_policy: {constraints: {allowed_models: [gpt-4o-mini, gpt-9]}}\n",
			want:    "gateway gpt-9 (openai)", in: "gateway.organization_policy.constraints.allowed_models",
		},
		"use case list": {
			gateway: twoProviders, useCases: map[string]string{"support": "models: {allowed: [claude-9, claude-sonnet-5-6]}"},
			want: "gateway claude-9 (anthropic)", in: "agents/support/agent.talon.yaml policies.models.allowed",
		},
		"fallback target": {
			gateway: strings.Replace(twoProviders, `"https://api.openai.com"}`, `"https://api.openai.com", fallback: [{provider: openai-eu, model: gpt-9}]}
    openai-eu: {enabled: true, secret_name: eu, base_url: "https://eu.example.com"}`, 1),
			want: "gateway gpt-9 (openai-eu)", in: "gateway.providers.openai.fallback",
		},
		"fallback provider without a price for the requested model": {
			gateway: strings.Replace(twoProviders, `"https://api.openai.com"}`, `"https://api.openai.com", allowed_models: [gpt-4o-mini, gpt-4o], fallback: [{provider: openai-eu}]}
    openai-eu: {enabled: true, secret_name: eu, base_url: "https://eu.example.com"}`, 1),
			want: "gateway gpt-4o-mini (openai-eu)", in: "gateway.providers.openai.fallback",
		},
		"provider the list does not know": {
			gateway: twoProviders + "    our-proxy: {enabled: true, secret_name: p, base_url: \"https://proxy.example.com\", allowed_models: [gpt-4o-mini, gpt-4o]}\n",
			want:    "gateway provider our-proxy", in: "gateway.providers.our-proxy",
		},
		"unlisted provider without a model list": {
			gateway: twoProviders + "    our-proxy: {enabled: true, secret_name: p, base_url: \"https://proxy.example.com\"}\n",
			want:    "gateway provider our-proxy", in: "gateway.providers.our-proxy",
		},
		"native routing": {
			useCases: map[string]string{"batch": "model_routing: {tier_0: {primary: gpt-9}}"},
			want:     "native gpt-9 (openai)", in: "agents/batch/agent.talon.yaml policies.model_routing.tier_0.primary",
		},
		"native fallback chain": {
			useCases: map[string]string{"batch": "model_routing: {tier_1: {primary: gpt-4o-mini, fallback_chain: [claude-9]}}"},
			want:     "native claude-9 (anthropic)", in: "agents/batch/agent.talon.yaml policies.model_routing.tier_1.fallback_chain",
		},
		"native model under budget pressure": {
			useCases: map[string]string{"batch": "model_routing: {tier_0: {primary: gpt-4o-mini}}\ncost_limits: {daily: 5, degradation: {enabled: true, threshold_percent: 80, fallback_model: gpt-9}}"},
			want:     "native gpt-9 (openai)", in: "agents/batch/agent.talon.yaml policies.cost_limits.degradation.fallback_model",
		},
		"native bedrock tier": {
			useCases: map[string]string{"batch": "model_routing: {tier_2: {primary: anthropic.claude-9, bedrock_only: true}}"},
			want:     "native anthropic.claude-9 (bedrock)", in: "agents/batch/agent.talon.yaml policies.model_routing.tier_2.primary",
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := check(t, tc.gateway, tc.useCases)
			assert.Equal(t, []string{tc.want}, names(r))
			assert.Equal(t, []string{tc.in}, r.Missing[0].ConfiguredIn)
			assert.False(t, r.Clean())
		})
	}
}

// TestCheck_NoFalseWarnings: a warning about a model nobody can call, or one
// that has a price where it is served, teaches people to ignore warnings.
func TestCheck_NoFalseWarnings(t *testing.T) {
	for name, tc := range map[string]struct {
		gateway  string
		useCases map[string]string
	}{
		"no list at all": {gateway: twoProviders},
		"each provider prices its own models": {
			gateway: twoProviders + "  organization_policy: {constraints: {allowed_models: [gpt-4o-mini, claude-sonnet-5-6]}}\n",
		},
		"blocked by the company": {
			gateway: twoProviders + "  organization_policy: {constraints: {allowed_models: [gpt-4o-mini, gpt-9], blocked_models: [gpt-9]}}\n",
		},
		"not in the company list": {
			gateway:  twoProviders + "  organization_policy: {constraints: {allowed_models: [gpt-4o-mini]}}\n",
			useCases: map[string]string{"support": "models: {allowed: [gpt-4o-mini, gpt-9]}"},
		},
		"unlisted provider no use case may reach": {
			gateway: twoProviders + "    our-proxy: {enabled: true, secret_name: p, base_url: \"https://proxy.example.com\"}\n  organization_policy: {constraints: {allowed_providers: [openai, anthropic]}}\n",
		},
		"provider switched off": {
			gateway: strings.Replace(twoProviders, `openai: {enabled: true, `, `openai: {enabled: false, allowed_models: [gpt-9], `, 1),
		},
		"dated ID of a priced model": {
			gateway: twoProviders + "  organization_policy: {constraints: {allowed_models: [gpt-4o-mini-2024-07-18]}}\n",
		},
		"self-hosted provider": {
			gateway: twoProviders + "    ollama: {enabled: true, base_url: \"http://localhost:11434\", allowed_models: [anything-local]}\n",
		},
		"native model the router refuses anyway": {
			useCases: map[string]string{"batch": "model_routing: {tier_0: {primary: made-up-model}}"},
		},
		// The company list names the models of both providers. A request for a
		// Claude model never reaches openai, so it never fails over from there.
		"fallback of a provider that does not offer the model": {
			gateway: openaiFallsBackTo("{provider: openai-eu}", "") + "  organization_policy: {constraints: {allowed_models: [gpt-4o, claude-sonnet-5-6]}}\n",
		},
		"fallback of a provider whose every model is blocked": {
			gateway: openaiFallsBackTo("{provider: openai-eu, model: gpt-9}", "allowed_models: [gpt-4o], blocked_models: [gpt-4o], "),
		},
		"empty name in a list": {
			gateway: twoProviders + "  organization_policy: {constraints: {allowed_models: [\"\", gpt-4o, claude-sonnet-5-6]}}\n",
		},
		"budget fallback without a daily budget": {
			useCases: map[string]string{"batch": "model_routing: {tier_0: {primary: gpt-4o-mini}}\ncost_limits: {monthly: 50, degradation: {enabled: true, threshold_percent: 80, fallback_model: gpt-9}}"},
		},
		"budget fallback of a use case talon run cannot run": {
			useCases: map[string]string{"batch": "cost_limits: {daily: 5, degradation: {enabled: true, threshold_percent: 80, fallback_model: gpt-9}}"},
		},
		"budget fallback that Bedrock-only tiers refuse": {
			useCases: map[string]string{"batch": "model_routing: {tier_2: {primary: made-up.model, bedrock_only: true}}\ncost_limits: {daily: 5, degradation: {enabled: true, threshold_percent: 80, fallback_model: gpt-9}}"},
		},
		"degradation switched off": {
			useCases: map[string]string{"batch": "cost_limits: {degradation: {enabled: false, fallback_model: gpt-9}}"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := check(t, tc.gateway, tc.useCases)
			assert.Empty(t, names(r))
			assert.True(t, r.Clean())
		})
	}
}

// TestCheck_AFallbackIsReportedWithItsProvider: a model that has no price at
// the provider or at its fallback needs both, so both are named at once. The
// second would otherwise only show after the first is corrected.
func TestCheck_AFallbackIsReportedWithItsProvider(t *testing.T) {
	r := check(t, openaiFallsBackTo("{provider: openai-eu}", "allowed_models: [gpt-4o, gpt-9], "), nil)
	assert.Equal(t, []string{"gateway gpt-9 (openai, openai-eu)"}, names(r))
}

// TestCheck_OneModelOneWarning: a model several settings and use cases name is
// one finding that lists all of them.
func TestCheck_OneModelOneWarning(t *testing.T) {
	r := check(t,
		strings.Replace(twoProviders, `"https://api.openai.com"}`, `"https://api.openai.com", allowed_models: [gpt-4o-mini, gpt-9]}`, 1),
		map[string]string{"support": "models: {allowed: [gpt-9]}", "batch": "models: {allowed: [gpt-9]}", "sales": "models: {allowed: [gpt-4o-mini]}"})
	require.Len(t, r.Missing, 1)
	m := r.Missing[0]
	assert.Equal(t, []string{"batch", "support"}, m.UseCases)
	assert.Equal(t, []string{
		"gateway.providers.openai.allowed_models",
		"agents/batch/agent.talon.yaml policies.models.allowed",
		"agents/support/agent.talon.yaml policies.models.allowed",
	}, m.ConfiguredIn)
	assert.Equal(t, 2, r.Checked)
	assert.Equal(t, []OpenProvider{{Provider: "anthropic", Priced: 1}}, r.Open, "nothing limits the models of the other provider")
	assert.Equal(t, "every configured model has a price (2 checked); anthropic: 1 model has a price, and a request for any other is refused (no model list is configured)", r.Summary())
}

// TestCheck_ABrokenEntryIsCorrectedNotAdded: an entry that states no price is
// the operator's to correct. This Talon has a price for the model, but no
// command replaces an entry, so the message does not name one.
func TestCheck_ABrokenEntryIsCorrectedNotAdded(t *testing.T) {
	r := checkWith(t, "providers: {openai: {models: {gpt-4o: {input: 2.5}, gpt-4o-mini: {input_per_1m: 0.15, output_per_1m: 0.6}}}}",
		strings.Replace(twoProviders, `"https://api.openai.com"}`, `"https://api.openai.com", allowed_models: [gpt-4o, gpt-4.1]}`, 1), nil)
	fixes := map[string]string{}
	for _, m := range r.Missing {
		fixes[m.Name()] = r.Fix(m)
	}
	assert.Equal(t, map[string]string{
		"gpt-4o (openai)":    "Correct providers.openai.models.gpt-4o in pricing/models.yaml, which states no price, give `revision` a new name and restart talon serve",
		"gpt-4.1 (openai)":   "This Talon has a price for it that pricing/models.yaml lacks: run `talon costs pricing update`, then restart talon serve",
		"provider anthropic": "This Talon has prices for it that pricing/models.yaml lacks: run `talon costs pricing update`, then restart talon serve",
	}, fixes)

	// The provider's entry itself is broken: the command leaves it alone too.
	r = checkWith(t, "providers: {openai: {gpt-4o: {input_per_1m: 2.5, output_per_1m: 10}}, anthropic: {models: {}}}", twoProviders, nil)
	require.Len(t, r.Missing, 1)
	assert.Equal(t, "Correct providers.openai in pricing/models.yaml, which states no price, give `revision` a new name and restart talon serve", r.Fix(r.Missing[0]))
}

// TestCheck_NativeModelsAtTheProviderTheRouterTakes: which provider gets a run
// depends on llm.providers (#762), and the check asks for its price there. By the
// name alone a Mistral model was Ollama's, which is free, and a Gemini, Cohere or
// Qwen model nobody's: neither was reported.
func TestCheck_NativeModelsAtTheProviderTheRouterTakes(t *testing.T) {
	for provider, model := range map[string]string{
		"anthropic": "claude-99", "azure-openai": "gpt-99", "bedrock": "anthropic.claude-99", "cohere": "command-99",
		"generic-openai": "my-model", "mistral": "mistral-99-latest", "openai": "gpt-99", "qwen": "qwen-99", "vertex": "gemini-99",
	} {
		t.Run(provider, func(t *testing.T) {
			in := inputWith(t, "", "", map[string]string{"batch": "{cost_limits: {daily: 5, degradation: {enabled: true, threshold_percent: 80, fallback_model: " + model + "}}, model_routing: {tier_0: {primary: " + model + "}}}"})
			in.Native = func(p string) bool { return p == provider }
			r := Check(in)
			assert.Equal(t, []string{"native " + model + " (" + provider + ")"}, names(r))
			require.Len(t, r.Missing, 1)
			assert.Equal(t, []string{"agents/batch/agent.talon.yaml policies.model_routing.tier_0.primary", "agents/batch/agent.talon.yaml policies.cost_limits.degradation.fallback_model"}, r.Missing[0].ConfiguredIn)

			router := llm.NewRouter(in.UseCases[0].Policy.Policies.ModelRouting, map[string]llm.Provider{provider: &testutil.MockProvider{ProviderName: provider}}, nil)
			got, _, _, err := router.Route(t.Context(), 0, nil)
			require.NoError(t, err)
			assert.Equal(t, provider, got.Name(), "the router sends the run there")
		})
	}

	in := inputWith(t, "", "", map[string]string{"batch": "model_routing: {tier_0: {primary: mistral-small}}"})
	in.Native = func(p string) bool { return p == "mistral" || p == "ollama" }
	assert.Empty(t, Check(in).Missing, "Ollama serves this one, for nothing")
}

// TestText_SaysWhatHappensAndWhatToDo pins the wording every surface prints.
func TestText_SaysWhatHappensAndWhatToDo(t *testing.T) {
	r := check(t,
		strings.Replace(twoProviders, `"https://api.openai.com"}`, `"https://api.openai.com", allowed_models: [gpt-4.1-mini, gpt-9]}`, 1),
		map[string]string{"batch": "model_routing: {tier_0: {primary: gpt-9}}"})
	require.Len(t, r.Missing, 3)
	shipped, unknown, native := r.Missing[0], r.Missing[1], r.Missing[2]

	assert.Equal(t, "gpt-4.1-mini (openai) has no price: the gateway refuses every request for it (pricing_unavailable). Configured in gateway.providers.openai.allowed_models", shipped.Message())
	assert.Equal(t, "This Talon has a price for it that pricing/models.yaml lacks: run `talon costs pricing update`, then restart talon serve", r.Fix(shipped))

	assert.Equal(t, "Add gpt-9 under providers.openai.models in pricing/models.yaml, give `revision` a new name and restart talon serve", r.Fix(unknown))

	assert.Equal(t, "gpt-9 (openai) has no price: talon run refuses it under a spending cap (pricing_unavailable). Configured in agents/batch/agent.talon.yaml policies.model_routing.tier_0.primary", native.Message())

	provider := Missing{Providers: []string{"our-proxy"}, Route: RouteGateway, ConfiguredIn: []string{"gateway.providers.our-proxy"}, Remedies: []pricing.Remedy{{Kind: pricing.RemedyAdd, Provider: "our-proxy"}}}
	assert.Equal(t, "provider our-proxy has no model with a price: the gateway refuses every request to it (pricing_unavailable). Configured in gateway.providers.our-proxy", provider.Message())
	assert.Equal(t, "List its models under providers.our-proxy in pricing/models.yaml (or write `inherit: <provider>` for an endpoint priced like another one, `models: {}` for a self-hosted one), give `revision` a new name and restart talon serve", r.Fix(provider))

	// No price file yet: the first step is to get one.
	builtIn := *r
	builtIn.Prices = pricing.EmbeddedProvenance()
	assert.Equal(t, "Write the price list with `talon costs pricing update`, add gpt-9 under providers.openai.models in pricing/models.yaml, give `revision` a new name and restart talon serve", builtIn.Fix(unknown))
	builtIn.Prices.FallbackReason = "invalid"
	assert.Equal(t, "Correct pricing/models.yaml, which Talon cannot use, add gpt-9 under providers.openai.models, give `revision` a new name and restart talon serve", builtIn.Fix(unknown))
}

// TestFix_EveryProviderKeepsItsRemedy: the update prices a model at one of two
// endpoints that need it. Naming the command alone would leave the other one
// refused, after a restart that changed nothing for it.
func TestFix_EveryProviderKeepsItsRemedy(t *testing.T) {
	const gateway = `gateway:
  enabled: true
  providers:
    openai: {enabled: true, secret_name: k, base_url: "https://api.openai.com", allowed_models: [gpt-4.1]}
    our-proxy: {enabled: true, secret_name: k, base_url: "https://proxy.example", allowed_models: [gpt-4.1]}
`
	r := checkWith(t, "providers: {openai: {models: {gpt-4o: {input_per_1m: 2, output_per_1m: 8}}}, our-proxy: {models: {gpt-4o: {input_per_1m: 2, output_per_1m: 8}}}}", gateway, nil)
	require.Len(t, r.Missing, 1)
	assert.Equal(t, []string{"openai", "our-proxy"}, r.Missing[0].Providers)
	assert.Equal(t, "Run `talon costs pricing update` for gpt-4.1 (openai), add gpt-4.1 under providers.our-proxy.models in pricing/models.yaml, give `revision` a new name and restart talon serve", r.Fix(r.Missing...))

	// The same list in EUR: the command adds nothing to it.
	r = checkWith(t, "{currency: EUR, providers: {openai: {models: {gpt-4o: {input_per_1m: 2, output_per_1m: 8}}}, our-proxy: {models: {gpt-4.1: {input_per_1m: 2, output_per_1m: 8}}}}}", gateway, nil)
	require.Len(t, r.Missing, 1)
	assert.Equal(t, "Add gpt-4.1 under providers.openai.models in pricing/models.yaml, give `revision` a new name and restart talon serve", r.Fix(r.Missing...))
}

// Two arrangements with one provider, such as zero data retention for one client
// and thirty days for another, are two workspaces there: two keys, so two routes.
const twoWorkspaces = `gateway:
  enabled: true
  providers:
    anthropic-zdr: {enabled: true, api_family: anthropic, secret_name: zdr-key, base_url: "https://api.anthropic.com", allowed_models: [claude-opus-5-5]}
    anthropic-30d: {enabled: true, api_family: anthropic, secret_name: 30d-key, base_url: "https://api.anthropic.com", allowed_models: [claude-opus-5-5, claude-opus-5-6]}
`

// TestCheck_TwoWorkspacesOfOneProvider (#760): neither route has a price under
// its own name. Both lines to add are named, and they are all that is missing.
func TestCheck_TwoWorkspacesOfOneProvider(t *testing.T) {
	const prices = `providers:
  anthropic:
    models:
      claude-opus-5-5: { input_per_1m: 5, output_per_1m: 25 }
      claude-opus-5-6: { input_per_1m: 5, output_per_1m: 25 }
`
	r := checkWith(t, prices, twoWorkspaces, nil)
	require.Len(t, r.Missing, 2)
	assert.Equal(t, "Add `anthropic-30d: { inherit: anthropic }` and `anthropic-zdr: { inherit: anthropic }` under providers in pricing/models.yaml, give `revision` a new name and restart talon serve", r.Fix(r.Missing...))

	r = checkWith(t, prices+"  anthropic-zdr: { inherit: anthropic }\n  anthropic-30d: { inherit: anthropic }\n", twoWorkspaces, nil)
	assert.Empty(t, r.Missing)
	assert.Equal(t, 2, r.Checked)

	// Without a file the list to add them to comes first.
	r = checkWith(t, "", twoWorkspaces, nil)
	assert.Equal(t, "Write the price list with `talon costs pricing update`, add `anthropic-30d: { inherit: anthropic }` and `anthropic-zdr: { inherit: anthropic }` under providers in pricing/models.yaml, give `revision` a new name and restart talon serve", r.Fix(r.Missing...))
}

// TestInput_Blocks: the rules of all three layers, for the use case that asks.
func TestInput_Blocks(t *testing.T) {
	in := inputWith(t, "", `gateway:
  enabled: true
  organization_policy: {constraints: {blocked_models: [gpt-9]}}
  providers:
    openai: {enabled: true, secret_name: k, base_url: "https://api.openai.com"}
    limited: {enabled: true, secret_name: k, base_url: "https://api.openai.com", allowed_models: [gpt-4o]}
    off: {enabled: false, secret_name: k, base_url: "https://api.openai.com", allowed_models: [gpt-4o]}
`, map[string]string{"support": "models: {allowed: [gpt-4o]}", "batch": "{}"})
	for _, tc := range []struct {
		useCase, provider, model string
		blocked                  bool
	}{
		{"support", "openai", "gpt-4o", false},
		{"support", "openai", "gpt-4.1", true}, // its own list
		{"batch", "openai", "gpt-4.1", false},
		{"batch", "openai", "gpt-9", true}, // the company
		{"batch", "limited", "gpt-4.1", true},
		{"unknown", "limited", "gpt-4o", false},
		{"batch", "off", "gpt-4.1", false}, // nothing is known about these two
		{"batch", "removed", "gpt-4.1", false},
	} {
		assert.Equal(t, tc.blocked, in.Blocks(tc.useCase, tc.provider, tc.model), "%+v", tc)
	}
	in.Gateway = nil
	assert.False(t, in.Blocks("batch", "openai", "gpt-9"))
}
