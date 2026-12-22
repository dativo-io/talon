package cmd

import (
	"bytes"
	"maps"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/policy"
)

func configNaming(types ...string) *config.Config {
	named := map[string]config.LLMProviderConfig{}
	for _, t := range types {
		named[t] = config.LLMProviderConfig{Type: t, Enabled: true}
	}
	return &config.Config{OllamaBaseURL: "http://localhost:11434", LLM: &config.LLMConfig{Providers: named}}
}

// A native run finds the provider by the model's name (#762). When
// llm.providers names providers, no other one may get the request.
func TestBuildProviders_OnlyThoseTheConfigurationNames(t *testing.T) {
	disabled := configNaming("openai")
	disabled.LLM.Providers["openai"] = config.LLMProviderConfig{Type: "openai"}
	byID := configNaming()
	byID.LLM.Providers["anthropic"] = config.LLMProviderConfig{Enabled: true}

	for _, tt := range []struct {
		name    string
		cfg     *config.Config
		baseURL string
		want    []string
	}{
		{name: "no llm section", cfg: &config.Config{OllamaBaseURL: "http://localhost:11434"}, want: []string{"anthropic", "bedrock", "ollama", "openai"}},
		{name: "llm section without providers", cfg: configNaming(), want: []string{"anthropic", "bedrock", "ollama", "openai"}},
		{name: "openai", cfg: configNaming("openai"), want: []string{"openai"}},
		{name: "two providers", cfg: configNaming("openai", "bedrock"), want: []string{"bedrock", "openai"}},
		{name: "the id is the type", cfg: byID, want: []string{"anthropic"}},
		{name: "a disabled provider is not used", cfg: disabled},
		{name: "azure is not openai", cfg: configNaming("azure-openai")},
		{name: "azure is not openai, whatever OPENAI_BASE_URL says", cfg: configNaming("azure-openai"), baseURL: "http://127.0.0.1:1"},
		{name: "mistral is not ollama", cfg: configNaming("mistral")},
		{name: "an openai-compatible endpoint is not openai", cfg: configNaming("generic-openai")},
		{name: "an openai-compatible endpoint at OPENAI_BASE_URL", cfg: configNaming("generic-openai"), baseURL: "http://127.0.0.1:1", want: []string{"openai"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("OPENAI_API_KEY", "sk-test123")
			t.Setenv("ANTHROPIC_API_KEY", "ant-test123")
			t.Setenv("AWS_REGION", "eu-west-1")
			t.Setenv("OPENAI_BASE_URL", tt.baseURL)
			assert.ElementsMatch(t, tt.want, slices.Collect(maps.Keys(buildProviders(tt.cfg))))
		})
	}
}

func TestWarnNativeModels(t *testing.T) {
	t.Setenv("OPENAI_BASE_URL", "")
	routing := func(tiers ...*policy.TierConfig) *policy.Policy {
		tiers = append(tiers, nil, nil, nil)
		return &policy.Policy{Policies: policy.PoliciesConfig{ModelRouting: &policy.ModelRoutingConfig{Tier0: tiers[0], Tier1: tiers[1], Tier2: tiers[2]}}}
	}
	gpt := routing(&policy.TierConfig{Primary: "gpt-4o-mini"}, &policy.TierConfig{Primary: "gpt-4o", Fallback: "gpt-4o-mini"})
	degraded := routing(&policy.TierConfig{Primary: "gpt-4o"})
	degraded.Policies.CostLimits = &policy.CostLimitsConfig{Degradation: &policy.DegradationConfig{Enabled: true, FallbackModel: "claude-haiku-5-5"}}

	for _, tt := range []struct {
		name string
		cfg  *config.Config
		pol  *policy.Policy
		want string
	}{
		{name: "no llm section", cfg: &config.Config{}, pol: gpt},
		{name: "the named provider sells them", cfg: configNaming("openai"), pol: gpt},
		{name: "no routing", cfg: configNaming("openai"), pol: &policy.Policy{}},
		{
			name: "azure", cfg: configNaming("azure-openai"), pol: gpt,
			want: "⚠ a.yaml: talon run refuses gpt-4o-mini, gpt-4o: by name they belong to openai, and llm.providers in talon.config.yaml does not enable it\n" +
				"    → talon run cannot call azure-openai yet: send its requests through the LLM gateway, or enable openai under llm.providers\n",
		},
		{
			name: "no provider has this name", cfg: configNaming("vertex"), pol: routing(&policy.TierConfig{Primary: "gemini-3.8-flash"}),
			want: "⚠ a.yaml: talon run refuses gemini-3.8-flash: it knows no provider for a model of this name\n" +
				"    → talon run cannot call vertex yet: send its requests through the LLM gateway, or use a model of openai, anthropic, ollama or bedrock\n",
		},
		{
			name: "a second provider in the agent's fallback", cfg: configNaming("openai"), pol: routing(&policy.TierConfig{Primary: "gpt-4o", FallbackChain: []string{"claude-sonnet-5-6"}}),
			want: "⚠ a.yaml: talon run refuses claude-sonnet-5-6: by name it belongs to anthropic, and llm.providers in talon.config.yaml does not enable it\n" +
				"    → Enable anthropic under llm.providers, or change the model\n",
		},
		{
			name: "bedrock_only decides the provider", cfg: configNaming("anthropic"), pol: routing(nil, nil, &policy.TierConfig{Primary: "claude-sonnet-5-6", BedrockOnly: true}),
			want: "⚠ a.yaml: talon run refuses claude-sonnet-5-6: by name it belongs to bedrock, and llm.providers in talon.config.yaml does not enable it\n" +
				"    → Enable bedrock under llm.providers, or change the model\n",
		},
		{
			name: "the model of the cost degradation", cfg: configNaming("openai"), pol: degraded,
			want: "⚠ a.yaml: talon run refuses claude-haiku-5-5: by name it belongs to anthropic, and llm.providers in talon.config.yaml does not enable it\n" +
				"    → Enable anthropic under llm.providers, or change the model\n",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			warnNativeModels(&out, "a.yaml", tt.cfg, tt.pol)
			assert.Equal(t, tt.want, out.String())
		})
	}
}
