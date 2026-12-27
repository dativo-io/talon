package pricing

import (
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoad_ValidFile(t *testing.T) {
	table, err := Load("../../pricing/models.yaml")
	require.NoError(t, err)
	require.NotNil(t, table)
	assert.Equal(t, "1", table.Version)
	require.Contains(t, table.Providers, "openai")
	openai := table.Providers["openai"]
	require.Contains(t, openai.Models, "gpt-4o")
	gpt4o := openai.Models["gpt-4o"]
	assert.Equal(t, 2.50, gpt4o.InputPer1M)
	assert.Equal(t, 10.00, gpt4o.OutputPer1M)

	cost, known := table.Estimate("openai", "gpt-4o", 1_000_000, 500_000)
	assert.True(t, known)
	assert.InDelta(t, 2.50+5.00, cost, 0.001)
}

func TestLoad_Inherit(t *testing.T) {
	table, err := Load("../../pricing/models.yaml")
	require.NoError(t, err)
	require.Contains(t, table.Providers, "azure-openai")
	azure := table.Providers["azure-openai"]
	assert.Empty(t, azure.Inherit, "inherit should be resolved")
	require.Contains(t, azure.Models, "gpt-4o", "azure-openai should inherit openai models")
	assert.Equal(t, 2.50, azure.Models["gpt-4o"].InputPer1M)

	cost, known := table.Estimate("azure-openai", "gpt-4o-mini", 1000, 1000)
	assert.True(t, known)
	assert.InDelta(t, (0.15+0.60)/1000, cost, 0.0001)
}

func TestLoad_MissingFile(t *testing.T) {
	_, err := Load("/nonexistent/pricing/models.yaml")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "reading pricing file")

	// When file is missing, LoadOrDefault falls back to embedded default (so cost estimation still works)
	table := LoadOrDefault("/nonexistent/pricing/models.yaml")
	require.NotNil(t, table)
	require.NotNil(t, table.Providers)
	assert.NotEmpty(t, table.Providers, "embedded default should contain providers")
	require.Contains(t, table.Providers, "openai")
	cost, known := table.Estimate("openai", "gpt-4o", 1000, 1000)
	assert.True(t, known, "embedded default should provide openai/gpt-4o pricing")
	assert.InDelta(t, (2.50+10.00)/1000, cost, 0.0001)
}

func TestLoadOrDefault_EmbeddedDefaultParses(t *testing.T) {
	// When file is missing, embedded default must provide usable pricing so cost estimation works out of the box
	table := LoadOrDefault("/nonexistent/pricing/models.yaml")
	require.NotNil(t, table)
	cost, known := table.Estimate("anthropic", "claude-sonnet-4-6", 1_000_000, 0)
	assert.True(t, known)
	assert.InDelta(t, 3.00, cost, 0.001)
}

func TestLoad_MalformedYAML(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.yaml")
	require.NoError(t, os.WriteFile(path, []byte("invalid: [[["), 0o644))
	_, err := Load(path)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "parsing pricing YAML")
}

func TestLoad_NegativePrice(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "neg.yaml")
	content := `
version: "1"
providers:
  openai:
    models:
      gpt-4o:
        input_per_1m: -1.0
        output_per_1m: 10.0
`
	require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
	_, err := Load(path)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "negative price")
}

func TestEstimate_KnownModel(t *testing.T) {
	table, err := Load("../../pricing/models.yaml")
	require.NoError(t, err)
	cost, known := table.Estimate("anthropic", "claude-sonnet-4-6", 2_000_000, 500_000)
	assert.True(t, known)
	// 2*3 + 0.5*15 = 6 + 7.5 = 13.5
	assert.InDelta(t, 13.5, cost, 0.001)
}

func TestEstimate_UnknownModel(t *testing.T) {
	table, err := Load("../../pricing/models.yaml")
	require.NoError(t, err)
	cost, known := table.Estimate("openai", "nonexistent-model-xyz", 1000, 1000)
	assert.False(t, known)
	assert.Equal(t, 0.0, cost)
}

func TestEstimate_APIModelIDSuffixNormalization(t *testing.T) {
	table, err := Load("../../pricing/models.yaml")
	require.NoError(t, err)
	// API-returned model IDs like gpt-4o-2024-08-06 should match pricing key gpt-4o
	exact, knownExact := table.Estimate("openai", "gpt-4o", 1_000_000, 500_000)
	normalized, knownNorm := table.Estimate("openai", "gpt-4o-2024-08-06", 1_000_000, 500_000)
	assert.True(t, knownExact)
	assert.True(t, knownNorm, "gpt-4o-2024-08-06 should match gpt-4o via suffix strip")
	assert.InDelta(t, exact, normalized, 0.001)

	for id, want := range map[string][]string{
		"claude-haiku-4-5-20251001":                   {"claude-haiku-4-5"},
		"claude-haiku-4-5@20251001":                   {"claude-haiku-4-5"},
		"anthropic.claude-haiku-4-5-20251001-v1:0":    {"anthropic.claude-haiku-4-5-20251001", "anthropic.claude-haiku-4-5"},
		"claude-3-5-sonnet-20241022-v2":               {"claude-3-5-sonnet-20241022", "claude-3-5-sonnet"},
		"gpt-4o":                                      nil,
		"command-r-plus-08-2024":                      nil, // month-year is part of the name
		"text-embedding-3-small":                      nil,
		"-2024-08-06":                                 nil, // nothing is left of it
		"model-19991231":                              nil,
		"gpt-4o-2024-08-06-2024-08-06-2024-08-06-end": nil,
	} {
		assert.Equal(t, want, baseModels(id), id)
	}
}

func TestEstimate_UnknownProvider(t *testing.T) {
	table, err := Load("../../pricing/models.yaml")
	require.NoError(t, err)
	cost, known := table.Estimate("unknown-provider", "gpt-4o", 1000, 1000)
	assert.False(t, known)
	assert.Equal(t, 0.0, cost)
}

func TestEstimate_OllamaZeroCost(t *testing.T) {
	table, err := Load("../../pricing/models.yaml")
	require.NoError(t, err)
	// Ollama has models: {} so any model lookup is unknown... Actually the prompt says
	// "Ollama models return 0.0 and known=true (free, not unknown)". So for ollama we need
	// to treat empty models as "known with zero cost". Let me re-read the prompt.
	// "TestEstimate_OllamaZeroCost — Ollama models return 0.0 and known=true (free, not unknown)."
	// So when provider is ollama and we look up a model, we should return (0, true)? But our
	// table has ollama: models: {}. So Estimate("ollama", "llama3", ...) would not find "llama3"
	// in models and return (0, false). So to get known=true we need either to have a wildcard
	// or to treat "provider exists with empty models" as "any model is free". The prompt says
	// "Ollama models return 0.0 and known=true". So for provider ollama, we should return
	// (0, true) for any model. That means we need special case: if provider exists and has
	// models: {} (empty map), then treat any model as known with cost 0.
	// I'll add that to the Estimate logic.
	cost, known := table.Estimate("ollama", "llama3", 1000, 1000)
	// With empty models, we currently return (0, false). Prompt wants (0, true).
	// So: if provider exists and Models is empty, return (0, true).
	assert.True(t, known, "ollama with empty models should be known (free)")
	assert.Equal(t, 0.0, cost)
}

func TestModelCount(t *testing.T) {
	table, err := Load("../../pricing/models.yaml")
	require.NoError(t, err)
	assert.Greater(t, table.ModelCount("openai"), 0)
	assert.Greater(t, table.ModelCount("anthropic"), 0)
	assert.Equal(t, 0, table.ModelCount("ollama"), "ollama has models: {}")
	assert.Equal(t, 0, table.ModelCount("nonexistent-provider"))
}

func TestEstimate_ZeroTokens(t *testing.T) {
	table, err := Load("../../pricing/models.yaml")
	require.NoError(t, err)
	cost, known := table.Estimate("openai", "gpt-4o", 0, 0)
	assert.True(t, known)
	assert.Equal(t, 0.0, cost)
}

func TestEstimate_ExactOneMillionTokens(t *testing.T) {
	table, err := Load("../../pricing/models.yaml")
	require.NoError(t, err)
	// 1M input at 2.50/1M + 1M output at 10.00/1M = 2.50 + 10.00 = 12.50
	cost, known := table.Estimate("openai", "gpt-4o", 1_000_000, 1_000_000)
	assert.True(t, known)
	assert.InDelta(t, 12.50, cost, 0.001)
}

func TestEstimateCached_AnthropicExplicitRates(t *testing.T) {
	table, err := Load("../../pricing/models.yaml")
	require.NoError(t, err)
	// claude-sonnet-4-6: input 3.00, output 15.00, cache_read 0.3, cache_write 3.75 per 1M.
	// 1M input + 1M cacheRead + 1M cacheWrite + 1M output.
	cost, known, fallback := table.EstimateCached("anthropic", "claude-sonnet-4-6", 1_000_000, 1_000_000, 1_000_000, 1_000_000)
	require.True(t, known)
	assert.False(t, fallback, "explicit cache rates present → no fallback")
	assert.InDelta(t, 3.00+0.3+3.75+15.00, cost, 0.001)
}

func TestEstimateCached_OpenAIReadDiscountNoWrite(t *testing.T) {
	table, err := Load("../../pricing/models.yaml")
	require.NoError(t, err)
	// gpt-5.5 at its highest prompt-length tier: input 10.00, output 45.00,
	// cache_read 1.00, no cache_write.
	cost, known, fallback := table.EstimateCached("openai", "gpt-5.5", 1_000_000, 1_000_000, 0, 1_000_000)
	require.True(t, known)
	assert.False(t, fallback)
	assert.InDelta(t, 10.00+1.00+45.00, cost, 0.001)
}

// TestCatalogue_PromptLengthTieredModelsCarryTheirHighestTier (#584, #760):
// every shipped model the provider prices by prompt length is listed at the
// rates above the limit and says that those rates are an upper estimate. The
// rows are the provider's published rates up to the limit: input, output,
// cached input, standard and extended cache write (0: none published).
func TestCatalogue_PromptLengthTieredModelsCarryTheirHighestTier(t *testing.T) {
	type tier struct{ input, output, read, write, extended float64 }
	// OpenAI, above 272,000 input tokens: 2x every input rate, 1.5x output.
	openai := map[string]tier{
		"gpt-6.3-astra": {8, 40, 0.40, 10, 20},
		"gpt-6.2-astra": {8, 40, 0.40, 10, 20},
		"gpt-6-astra":   {10, 50, 1, 12.5, 25},
		"gpt-6.2-sol":   {2, 10, 0.10, 2.5, 5},
		"gpt-6.1-sol":   {2, 10, 0.10, 2.5, 5},
		"gpt-6-sol":     {2, 10, 0.20, 2.5, 5},
		"gpt-6.1-terra": {1, 5, 0.05, 1.25, 2.5},
		"gpt-6-luna":    {0.10, 0.50, 0.01, 0.125, 0.25},
		"gpt-5.6-sol":   {5, 30, 0.50, 6.25, 12.5},
		"gpt-5.6-terra": {2, 12, 0.20, 2.5, 5},
		"gpt-5.6-luna":  {0.20, 1.20, 0.02, 0.25, 0.50},
		"gpt-5.5":       {5, 30, 0.50, 0, 0},
		"gpt-5.5-pro":   {30, 180, 0, 0, 0},
		"gpt-5.4":       {2.5, 15, 0.25, 0, 0},
		"gpt-5.4-pro":   {30, 180, 0, 0, 0},
	}
	want := map[string]map[string]ModelPricing{
		"openai": {},
		// Above 100,000 input tokens: 5x every rate.
		"anthropic": {"claude-haiku-5-5": {InputPer1M: 0.50, OutputPer1M: 2.50, CacheReadPer1M: 0.05, CacheWritePer1M: 0.625, CacheWriteExtendedPer1M: 1, HighestPromptTier: true}},
		// Above 200,000 input tokens: 2x input and cached input, 1.5x output.
		"vertex": {
			"gemini-3.1-pro-preview": {InputPer1M: 4, OutputPer1M: 18, CacheReadPer1M: 0.40, HighestPromptTier: true},
			"gemini-2.5-pro":         {InputPer1M: 2.5, OutputPer1M: 15, CacheReadPer1M: 0.25, HighestPromptTier: true},
		},
	}
	times := func(factor, rate float64) float64 { return math.Round(factor*rate*1e4) / 1e4 }
	for model, r := range openai {
		want["openai"][model] = ModelPricing{
			InputPer1M: 2 * r.input, OutputPer1M: times(1.5, r.output), CacheReadPer1M: 2 * r.read,
			CacheWritePer1M: 2 * r.write, CacheWriteExtendedPer1M: 2 * r.extended, HighestPromptTier: true,
		}
	}
	// These inherit the entries, statement included.
	want["azure-openai"], want["openai-batch"] = want["openai"], want["openai"]
	for _, path := range []string{"../../pricing/models.yaml", "/nonexistent/embedded"} {
		flagged := map[string]map[string]ModelPricing{}
		for provider, pp := range LoadOrDefault(path).Providers {
			for model, m := range pp.Models {
				if m.HighestPromptTier {
					if flagged[provider] == nil {
						flagged[provider] = map[string]ModelPricing{}
					}
					flagged[provider][model] = m
				}
			}
		}
		assert.Equal(t, want, flagged, path)
	}
}

// TestCatalogue_PricesTheCurrentModels (#760): an application that asks for a
// model the providers offer today is not refused on a default installation,
// under the plain ID or a dated one.
func TestCatalogue_PricesTheCurrentModels(t *testing.T) {
	table := mustLoadDefault(t)
	for provider, models := range map[string][]string{
		"openai": {
			"gpt-6.3-astra", "gpt-6.2-sol", "gpt-6.1-terra", "gpt-6-luna", "gpt-5.6-sol", "gpt-5.6-terra", "gpt-5.6-luna",
			"gpt-5.2", "gpt-5.1", "gpt-4.1", "gpt-4.1-mini", "gpt-4.1-mini-2025-04-14", "gpt-4o-mini-2024-07-18",
			"text-embedding-3-small", "text-embedding-3-large", "text-embedding-ada-002",
		},
		"azure-openai": {"gpt-6.2-sol", "gpt-4.1-mini"},
		"anthropic": {
			"claude-fable-5-2", "claude-opus-5-6", "claude-sonnet-5-6", "claude-haiku-5-5", "claude-opus-5-5", "claude-sonnet-5-5",
			"claude-haiku-4-5", "claude-haiku-4-5-20251001", "claude-haiku-4-5@20251001", "claude-sonnet-4-6", "claude-opus-4-5-20251101",
		},
		"mistral": {"mistral-large-latest", "mistral-small-latest", "mistral-large-4", "mistral-5-flash", "ministral-8b-latest", "mistral-embed"},
		"cohere":  {"command-a-03-2025", "command-r7b-12-2024", "command-r-plus-08-2024"},
		"vertex":  {"gemini-4-argon", "gemini-4-neon", "gemini-4-hydrogen", "gemini-4-carbon", "gemini-3.8-flash", "gemini-2.5-pro", "gemini-2.5-flash"},
	} {
		for _, model := range models {
			cost, known := table.Estimate(provider, model, 1000, 1000)
			assert.True(t, known, provider+"/"+model)
			assert.Positive(t, cost, provider+"/"+model)
		}
	}
	assert.Empty(t, table.Problems(), "every shipped entry states its prices")
}

// TestCatalogue_LeavesOutWhatIsShutDown (#760): a request for a model its
// provider no longer serves cannot succeed, so the list does not suggest it can.
func TestCatalogue_LeavesOutWhatIsShutDown(t *testing.T) {
	table := mustLoadDefault(t)
	for provider, models := range map[string][]string{
		"openai":    {"gpt-4-turbo", "o1", "o1-mini", "o3-mini"},
		"anthropic": {"claude-sonnet-4-5", "claude-sonnet-4-20250514", "claude-opus-4-20250514", "claude-haiku-3-5"},
		"vertex":    {"gemini-2.0-flash", "gemini-2.0-flash-lite", "gemini-1.5-pro", "gemini-1.5-flash"},
	} {
		for _, model := range models {
			_, known, _ := table.Rates(provider, model)
			assert.False(t, known, provider+"/"+model)
		}
	}
}

// TestCatalogue_AnOldNameHasThePriceOfItsModel (#760): cohere's command-r and
// command-r-plus are the models of spring 2024, which cost more than the
// 08-2024 models of the same name.
func TestCatalogue_AnOldNameHasThePriceOfItsModel(t *testing.T) {
	table := mustLoadDefault(t)
	for model, want := range map[string][2]float64{
		"command-r": {0.50, 1.50}, "command-r-08-2024": {0.15, 0.60},
		"command-r-plus": {3.00, 15.00}, "command-r-plus-08-2024": {2.50, 10.00},
	} {
		rates, known, _ := table.Rates("cohere", model)
		require.True(t, known, model)
		assert.Equal(t, want, [2]float64{rates.InputPer1M, rates.OutputPer1M}, model)
	}
}

func TestEstimateCached_FallbackToInputRate(t *testing.T) {
	// A model with only input/output rates → cache tokens priced at input rate,
	// fallback flagged (fail-conservative: never below the input rate).
	table, err := loadFromData([]byte(`version: "1"
providers:
  openai:
    models:
      cheap:
        input_per_1m: 10.0
        output_per_1m: 20.0`))
	require.NoError(t, err)
	cost, known, fallback := table.EstimateCached("openai", "cheap", 0, 1_000_000, 0, 0)
	require.True(t, known)
	assert.True(t, fallback, "absent cache rate → fallback to input rate")
	assert.InDelta(t, 10.0, cost, 0.001, "cache read priced at input rate, not lower")
}

func TestEstimateCached_UnknownModel(t *testing.T) {
	table, err := Load("../../pricing/models.yaml")
	require.NoError(t, err)
	cost, known, fallback := table.EstimateCached("openai", "no-such-model", 100, 100, 0, 100)
	assert.False(t, known)
	assert.False(t, fallback)
	assert.Equal(t, 0.0, cost)
}

// Currency (#216): the table declares the ISO-4217 unit of its prices; every
// cost Talon computes and displays uses it. Default is USD — the unit the
// shipped tables were always denominated in.
func TestCurrency_DefaultAndDeclared(t *testing.T) {
	// Shipped tables declare USD explicitly.
	table, err := Load("../../pricing/models.yaml")
	require.NoError(t, err)
	assert.Equal(t, "USD", table.CurrencyCode())

	// Absent currency → USD (pre-field tables were USD).
	legacy, err := loadFromData([]byte("version: \"1\"\nproviders: {}\n"))
	require.NoError(t, err)
	assert.Equal(t, "USD", legacy.CurrencyCode())

	// Declared currency is normalized (trimmed, uppercased).
	eur, err := loadFromData([]byte("version: \"1\"\ncurrency: \" eur \"\nproviders: {}\n"))
	require.NoError(t, err)
	assert.Equal(t, "EUR", eur.CurrencyCode())

	// Nil table is safe and defaults.
	var nilTable *PricingTable
	assert.Equal(t, "USD", nilTable.CurrencyCode())
}

func TestCurrency_InvalidCodeRejected(t *testing.T) {
	for _, bad := range []string{"EURO", "E", "12A", "US-D"} {
		_, err := loadFromData([]byte("version: \"1\"\ncurrency: \"" + bad + "\"\nproviders: {}\n"))
		require.Error(t, err, "currency %q must be rejected", bad)
		assert.Contains(t, err.Error(), "invalid currency")
	}
}

func TestFormatAmount(t *testing.T) {
	assert.Equal(t, "$1.23", FormatAmount("USD", "1.23"))
	assert.Equal(t, "$1.23", FormatAmount("", "1.23"), "empty code renders as USD (pre-field records)")
	assert.Equal(t, "€1.23", FormatAmount("EUR", "1.23"))
	assert.Equal(t, "CHF 1.23", FormatAmount("CHF", "1.23"))
	assert.Equal(t, "€0.42", FormatAmount("eur", "0.42"), "case-insensitive")
}

// TestResolve_ZeroCostVersusUnknown pins the table's two explicit shapes
// against "unknown": `models: {}` (and an `inherit` of it) is a declared
// zero cost, a provider absent from the table is unknown — the gateway
// denies the latter under a spending cap. `generic-openai` is deliberately
// NOT a free provider any more: a commercial OpenAI-compatible endpoint must
// be populated or inherit a catalog entry.
func TestResolve_ZeroCostVersusUnknown(t *testing.T) {
	for name, table := range map[string]*PricingTable{"repo": mustLoad(t, "../../pricing/models.yaml"), "embedded": mustLoadDefault(t)} {
		t.Run(name, func(t *testing.T) {
			cost, known, _ := table.EstimateCached("ollama", "llama3.2:1b", 500, 0, 0, 500)
			assert.True(t, known)
			assert.Zero(t, cost)
			cost, known, _ = table.EstimateCached("local-llama", "llama3.2:1b", 500, 0, 0, 500)
			assert.True(t, known, "the product demo's local provider inherits ollama's declared zero cost")
			assert.Zero(t, cost)
			_, known, _ = table.EstimateCached("generic-openai", "gpt-4o-mini", 500, 0, 0, 500)
			assert.False(t, known, "a commercial endpoint is never free by default")
			_, known, _ = table.EstimateCached("openshell-mock", "gpt-4o-mini", 500, 0, 0, 500)
			assert.False(t, known, "a provider absent from the table is unknown (talon openshell prepare adds it)")
			_, known, _ = table.EstimateCached("openai", "gpt-4o-mini", 500, 0, 0, 500)
			assert.True(t, known)
		})
	}
}

func mustLoad(t *testing.T, path string) *PricingTable {
	t.Helper()
	table, err := Load(path)
	require.NoError(t, err)
	return table
}

func mustLoadDefault(t *testing.T) *PricingTable {
	t.Helper()
	table, err := loadFromData(DefaultModelsYAML())
	require.NoError(t, err)
	return table
}
