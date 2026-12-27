package cmd

import (
	"bytes"
	"cmp"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/llm"
	"github.com/dativo-io/talon/internal/llm/testutil"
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
		{name: "azure is not openai", cfg: configNaming("azure-openai"), want: []string{"azure-openai"}},
		{name: "azure is not openai, whatever OPENAI_BASE_URL says", cfg: configNaming("azure-openai"), baseURL: "http://127.0.0.1:1", want: []string{"azure-openai"}},
		{name: "mistral is not ollama", cfg: configNaming("mistral"), want: []string{"mistral"}},
		{name: "an openai-compatible endpoint is not openai", cfg: configNaming("generic-openai"), want: []string{"generic-openai"}},
		{name: "an openai-compatible endpoint at OPENAI_BASE_URL", cfg: configNaming("generic-openai"), baseURL: "http://127.0.0.1:1", want: []string{"generic-openai"}},
		{name: "a type nobody knows", cfg: configNaming("custom", "openai"), want: []string{"openai"}},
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

// configWith is a configuration with one enabled provider and its settings.
func configWith(providerType string, settings map[string]any) *config.Config {
	cfg := configNaming(providerType)
	cfg.LLM.Providers[providerType] = config.LLMProviderConfig{Type: providerType, Enabled: true, Config: settings}
	return cfg
}

// The request a provider sends must follow its entry, and the environment only
// for what the entry leaves out (#762).
func TestBuildProviders_Settings(t *testing.T) {
	openAIAndOther := configWith("generic-openai", map[string]any{"base_url": "https://llm.example/v1"})
	openAIAndOther.LLM.Providers["openai"] = config.LLMProviderConfig{Type: "openai", Enabled: true}

	for _, tt := range []struct {
		name     string
		cfg      *config.Config
		env      map[string]string
		provider string // "" for the only one
		url, key string
		err      string // instead of a request
	}{
		{
			name: "azure", cfg: configWith("azure-openai", map[string]any{"resource_name": "res", "region": "westeurope", "key_env": "AZURE_OPENAI_KEY"}),
			url: "https://res.openai.azure.com/openai/v1/chat/completions", key: "azure-key",
		},
		{
			name: "azure without key_env", cfg: configWith("azure-openai", map[string]any{"resource_name": "res"}),
			url: "https://res.openai.azure.com/openai/v1/chat/completions", key: "azure-key",
		},
		{
			name: "another key_env", cfg: configWith("mistral", map[string]any{"key_env": "MY_KEY"}), env: map[string]string{"MY_KEY": "my-key"},
			url: "https://api.mistral.ai/v1/chat/completions", key: "my-key",
		},
		{
			name: "a key in the file is not read", cfg: configWith("mistral", map[string]any{"api_key": "in-the-file"}),
			err: "mistral has no API key: store it with talon secrets set mistral-api-key, or set MISTRAL_API_KEY",
		},
		{
			name: "openai at OPENAI_BASE_URL", cfg: configNaming("openai"), env: map[string]string{"OPENAI_BASE_URL": "https://proxy.example"},
			url: "https://proxy.example/v1/chat/completions", key: "openai-key",
		},
		{
			name: "the entry's address comes first", cfg: configWith("openai", map[string]any{"base_url": "https://llm.example"}), env: map[string]string{"OPENAI_BASE_URL": "https://proxy.example"},
			url: "https://llm.example/v1/chat/completions", key: "openai-key",
		},
		{
			name: "an openai-compatible endpoint from the environment", cfg: configNaming("generic-openai"), env: map[string]string{"OPENAI_BASE_URL": "https://proxy.example"},
			url: "https://proxy.example/v1/chat/completions", key: "openai-key",
		},
		{
			name: "an empty address in the file", cfg: configWith("generic-openai", map[string]any{"base_url": ""}), env: map[string]string{"OPENAI_BASE_URL": "https://proxy.example"},
			url: "https://proxy.example/v1/chat/completions", key: "openai-key",
		},
		{
			name: "an openai-compatible endpoint with key_env", cfg: configWith("generic-openai", map[string]any{"base_url": "https://llm.example", "key_env": "MY_KEY"}), env: map[string]string{"MY_KEY": "my-key"},
			url: "https://llm.example/v1/chat/completions", key: "my-key",
		},
		{ // as talon init wrote it up to v1.18.5
			name: "another vendor's endpoint does not get openai's key, although key_env names it",
			cfg:  configWith("generic-openai", map[string]any{"base_url": "https://llm.example", "key_env": "OPENAI_API_KEY"}),
			url:  "https://llm.example/v1/chat/completions",
		},
		{
			name: "openai's key goes to OPENAI_BASE_URL when key_env names it",
			cfg:  configWith("generic-openai", map[string]any{"key_env": "OPENAI_API_KEY"}), env: map[string]string{"OPENAI_BASE_URL": "https://proxy.example"},
			url: "https://proxy.example/v1/chat/completions", key: "openai-key",
		},
		{
			name: "another vendor's endpoint does not get openai's key", cfg: openAIAndOther, provider: "generic-openai",
			url: "https://llm.example/v1/chat/completions",
		},
		{
			name: "ollama at its own address", cfg: configWith("ollama", map[string]any{"base_url": "http://gpu:11434"}),
			url: "http://gpu:11434/api/chat",
		},
		{name: "ollama at ollama_base_url", cfg: configNaming("ollama"), url: "http://localhost:11434/api/chat"},
		{
			name: "a provider that is not set up yet", cfg: configNaming("azure-openai"),
			err: "azure-openai has no resource_name: set it to the name of your Azure OpenAI resource, or set base_url to its address",
		},
		{
			name: "settings that cannot be read", cfg: configWith("azure-openai", map[string]any{"resource_name": []string{"a", "b"}}),
			err: "azure-openai config: ",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for name, value := range map[string]string{
				"OPENAI_API_KEY": "openai-key", "AZURE_OPENAI_KEY": "azure-key", "MISTRAL_API_KEY": "", "OPENAI_BASE_URL": "", "AWS_REGION": "",
			} {
				t.Setenv(name, value)
			}
			for name, value := range tt.env {
				t.Setenv(name, value)
			}
			providers := buildProviders(tt.cfg)
			provider := cmp.Or(tt.provider, slices.Collect(maps.Keys(providers))[0])
			sent := &testutil.Recorder{Answer: testutil.ChatAnswer}
			_, err := providers[provider].WithHTTPClient(sent.Client()).Generate(t.Context(), testutil.Prompt("m"))
			if tt.err != "" {
				require.ErrorContains(t, err, tt.err)
				assert.Nil(t, sent.Request)
				return
			}
			require.NotNil(t, sent.Request, "%v", err)
			assert.Equal(t, tt.url, sent.Request.URL.String())
			assert.Equal(t, tt.key, cmp.Or(sent.Request.Header.Get("api-key"), strings.TrimPrefix(sent.Request.Header.Get("Authorization"), "Bearer ")))
		})
	}
}

// Under eu_strict an entry outside the EU stays in the list for one purpose: a
// refusal can name it. An entry of the same type inside the EU is used, whatever
// the order of the ids.
func TestBuildProviders_ExcludedEntry(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "sk-test123")
	azure := func(region string) config.LLMProviderConfig {
		return config.LLMProviderConfig{Type: "azure-openai", Enabled: true, Config: map[string]any{"resource_name": "res", "region": region}}
	}
	for name, tt := range map[string]struct {
		entries map[string]config.LLMProviderConfig
		region  string // of the provider that is used; empty: none is
	}{
		"only one outside the EU": {entries: map[string]config.LLMProviderConfig{"azure": azure("eastus")}},
		"the one in the EU first": {entries: map[string]config.LLMProviderConfig{"a": azure("westeurope"), "b": azure("eastus")}, region: "westeurope"},
		"the one in the EU last":  {entries: map[string]config.LLMProviderConfig{"a": azure("eastus"), "b": azure("westeurope")}, region: "westeurope"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := &config.Config{LLM: &config.LLMConfig{Providers: tt.entries}, Sovereignty: &config.SovereigntyConfig{SovereigntyMode: config.DataSovereigntyEUStrict}}
			providers := buildProviders(cfg)
			require.Len(t, providers, 1)
			if tt.region != "" {
				assert.Equal(t, tt.region, providers["azure-openai"].(llm.RegionalProvider).Region(""))
				return
			}
			x, ok := providers["azure-openai"].(llm.Excluded)
			require.True(t, ok, "%T", providers["azure-openai"])
			assert.Contains(t, x.Reason, `region "eastus"`)
		})
	}
}

func TestBuildProviders_Region(t *testing.T) {
	t.Setenv("AWS_REGION", "eu-central-1")
	t.Setenv("GOOGLE_CLOUD_PROJECT", "my-project")
	for _, tt := range []struct{ provider, configured, want string }{
		{"bedrock", "", "eu-central-1"},
		{"bedrock", "us-east-1", "us-east-1"},
		{"azure-openai", "swedencentral", "swedencentral"},
		{"vertex", "", "europe-west1"},
		{"vertex", "us-central1", "us-central1"},
	} {
		cfg := configWith(tt.provider, map[string]any{"region": tt.configured, "resource_name": "res"})
		p := buildProviders(cfg)[tt.provider]
		assert.Equal(t, tt.want, p.(llm.RegionalProvider).Region(""), "%s %q", tt.provider, tt.configured)
		if tt.provider == "vertex" {
			assert.NoError(t, p.ValidateConfig(), "the project comes from GOOGLE_CLOUD_PROJECT")
		}
	}
}

func TestWarnNativeModels(t *testing.T) {
	for _, name := range []string{"OPENAI_BASE_URL", "GOOGLE_CLOUD_PROJECT", "AZURE_OPENAI_KEY"} {
		t.Setenv(name, "")
	}
	twoAzures := &config.Config{LLM: &config.LLMConfig{Providers: map[string]config.LLMProviderConfig{
		"azure-fr": {Type: "azure-openai", Enabled: true, Config: map[string]any{"resource_name": "fr"}},
		"azure-de": {Type: "azure-openai", Enabled: true, Config: map[string]any{"resource_name": "de"}},
	}}}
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
			name: "azure without its address", cfg: configNaming("azure-openai"), pol: gpt,
			want: "⚠ a.yaml: talon run cannot call azure-openai: llm.providers.azure-openai.config in talon.config.yaml has no resource_name\n" +
				"    → Set it to the name of your Azure OpenAI resource, or set base_url to its address\n",
		},
		{name: "a key may be in the vault", cfg: configWith("azure-openai", map[string]any{"resource_name": "res"}), pol: gpt},
		{
			name: "vertex without a project", cfg: configNaming("vertex"), pol: routing(&policy.TierConfig{Primary: "gemini-3.8-flash"}),
			want: "⚠ a.yaml: talon run cannot call vertex: llm.providers.vertex.config in talon.config.yaml has no project\n" +
				"    → Set it to the ID of your Google Cloud project, or set GOOGLE_CLOUD_PROJECT\n",
		},
		{
			name: "a setting that cannot be right", cfg: configWith("vertex", map[string]any{"project": "p", "region": "eu west"}), pol: routing(&policy.TierConfig{Primary: "gemini-3.8-flash"}),
			want: "⚠ a.yaml: talon run cannot call vertex: vertex: \"eu west\" is not a region: use one such as europe-west1\n" +
				"    → Correct llm.providers.vertex in talon.config.yaml\n",
		},
		{
			name: "openai's key named for another address", pol: gpt,
			cfg: configWith("generic-openai", map[string]any{"base_url": "https://llm.example", "key_env": "OPENAI_API_KEY"}),
			want: "⚠ a.yaml: talon run does not send OPENAI_API_KEY to the base_url of llm.providers.generic-openai: it may be OpenAI's own key\n" +
				"    → Remove key_env there, and store the endpoint's key with talon secrets set generic-openai-key, or name another variable\n",
		},
		{name: "another variable named", cfg: configWith("generic-openai", map[string]any{"base_url": "https://llm.example", "key_env": "MY_KEY"}), pol: gpt},
		{
			name: "no provider has this name", cfg: configNaming("openai"), pol: routing(&policy.TierConfig{Primary: "my-model"}),
			want: "⚠ a.yaml: talon run refuses my-model: it knows no provider for a model of this name\n" +
				"    → Change the model, or enable generic-openai under llm.providers with the endpoint that serves it\n",
		},
		{
			name: "two entries of a type", cfg: twoAzures, pol: gpt,
			want: "⚠ a.yaml: talon run uses azure-de for azure-openai models and not azure-fr: a native run has one entry for each type\n" +
				"    → Disable the entries under llm.providers that you do not need\n",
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
