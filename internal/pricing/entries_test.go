package pricing

import (
	"reflect"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestEntries_AnUnstatedPriceIsUnknownNeverFree (#760): a price file that
// loses its prices to a mistake must not turn a paid provider into a free one.
// Before, the first four cases let every request through at cost 0.
func TestEntries_AnUnstatedPriceIsUnknownNeverFree(t *testing.T) {
	for name, tc := range map[string]struct {
		openai  string // the provider's entry, under `openai:`
		problem string
	}{
		"models key missing":        {"{gpt-4o: {input_per_1m: 2.5, output_per_1m: 10}}", "providers.openai has no `models:` key: its models have no price. Put gpt-4o under `models:`"},
		"models key misspelled":     {"{model: {gpt-4o: {input_per_1m: 2.5, output_per_1m: 10}}}", "providers.openai has no `models:` key: its models have no price. Put model under `models:`"},
		"fields misspelled":         {"{models: {gpt-4o: {input: 2.5, output: 10}}}", "providers.openai.models.gpt-4o states no price (unknown: input, output): write input_per_1m and output_per_1m"},
		"every model commented out": {"{models: }", "providers.openai has an empty `models:` key: its models have no price. List them, or write `models: {}` if every model is free"},
		"empty model entry":         {"{models: {gpt-4o: {}}}", "providers.openai.models.gpt-4o states no price: write input_per_1m and output_per_1m"},
		"null model entry":          {"{models: {gpt-4o: }}", "providers.openai.models.gpt-4o states no price: write input_per_1m and output_per_1m"},
		"null provider entry":       {"", "providers.openai has no `models:` key: its models have no price. List them, or write `models: {}` if every model is free"},
	} {
		t.Run(name, func(t *testing.T) {
			table, err := loadFromData([]byte("version: \"1\"\nproviders:\n  openai: " + tc.openai + "\n  ollama: {models: {}}\n"))
			require.NoError(t, err)
			for _, model := range []string{"gpt-4o", "a-model-the-file-never-names"} {
				cost, known := table.Estimate("openai", model, 1000, 1000)
				assert.False(t, known, model)
				assert.Zero(t, cost)
			}
			require.Len(t, table.Problems(), 1)
			assert.Equal(t, tc.problem, table.Problems()[0].String())
			assert.True(t, table.Problems()[0].Unpriced)

			_, known := table.Estimate("ollama", "llama3.2", 1000, 1000)
			assert.True(t, known, "a declared free provider is not affected")
		})
	}
}

// TestEntries_WhatIsStatedKeepsWorking: the documented shapes raise no
// problem, and an entry with one price is used as written and reported.
func TestEntries_WhatIsStatedKeepsWorking(t *testing.T) {
	table, err := loadFromData([]byte(`
version: "1"
shared: &rates {input_per_1m: 2.0, output_per_1m: 4.0}
providers:
  openai:
    models:
      priced: {input_per_1m: 1.0, output_per_1m: 2.0}
      free: {input_per_1m: 0, output_per_1m: 0}
      anchored: *rates
      merged: {<<: *rates, output_per_1m: 6.0}
      input-only: {input_per_1m: 0.02}
      output-only: {output_per_1m: 3.0}
      annotated: {input_per_1m: 1.0, output_per_1m: 2.0, note: "agreed in May"}
  local: {models: {}}
  proxy: {inherit: openai}
`))
	require.NoError(t, err)
	for model, want := range map[string]float64{"priced": 3, "free": 0, "anchored": 6, "merged": 8, "input-only": 0.02, "output-only": 3, "annotated": 3} {
		for _, provider := range []string{"openai", "proxy"} {
			cost, known := table.Estimate(provider, model, 1_000_000, 1_000_000)
			assert.True(t, known, provider+"/"+model)
			assert.InDelta(t, want, cost, 1e-12, provider+"/"+model)
		}
	}
	_, known := table.Estimate("local", "anything", 1, 1)
	assert.True(t, known)

	var got []string
	for _, p := range table.Problems() {
		assert.False(t, p.Unpriced, p.String())
		got = append(got, p.String())
	}
	assert.Equal(t, []string{
		"providers.openai.models.annotated has keys Talon does not read (unknown: note)",
		"providers.openai.models.input-only has no output_per_1m: output tokens are counted at 0. Write output_per_1m: 0 if the provider does not charge for them",
		"providers.openai.models.output-only has no input_per_1m: input tokens are counted at 0",
	}, got)
}

// TestEntries_OneBadEntryDoesNotChangeTheOthers: only the entry that states no
// price is left out, and an alias of a provider left out has no price either.
func TestEntries_OneBadEntryDoesNotChangeTheOthers(t *testing.T) {
	table, err := loadFromData([]byte(`
version: "1"
providers:
  openai:
    models:
      gpt-4o: {input_per_1m: 2.5, output_per_1m: 10}
      gpt-4.1: {input: 2, output: 8}
  anthropic:
    claude-opus-5-6: {input_per_1m: 4, output_per_1m: 20}
  anthropic-eu: {inherit: anthropic}
`))
	require.NoError(t, err)
	_, known := table.Estimate("openai", "gpt-4o", 1, 1)
	assert.True(t, known)
	for _, pair := range [][2]string{{"openai", "gpt-4.1"}, {"anthropic", "claude-opus-5-6"}, {"anthropic-eu", "claude-opus-5-6"}} {
		_, known := table.Estimate(pair[0], pair[1], 1, 1)
		assert.False(t, known, strings.Join(pair[:], "/"))
	}
	require.Len(t, table.Problems(), 3)
	assert.Equal(t, "providers.anthropic-eu inherits from anthropic, which states no price: it has no price either", table.Problems()[2].String())

	_, err = loadFromData([]byte("version: \"1\"\nproviders:\n  proxy: {inherit: opnai}\n"))
	require.Error(t, err, "an alias of a provider the file never names is still an error")

	empty, err := loadFromData([]byte("version: \"1\"\nprovider:\n  openai: {models: {}}\n"))
	require.NoError(t, err)
	require.Len(t, empty.Problems(), 1)
	assert.Equal(t, "the file lists no providers: no model has a price", empty.Problems()[0].String())
}

// TestEntryKeys_MatchTheDecodedFields: a field added to an entry must be a key
// the check knows, or every file that uses it would be reported.
func TestEntryKeys_MatchTheDecodedFields(t *testing.T) {
	keysOf := func(v any) map[string]bool {
		out := map[string]bool{}
		typ := reflect.TypeOf(v)
		for i := range typ.NumField() {
			out[strings.Split(typ.Field(i).Tag.Get("yaml"), ",")[0]] = true
		}
		return out
	}
	assert.Equal(t, keysOf(ModelPricing{}), modelKeys)
	assert.Equal(t, keysOf(ProviderPricing{}), providerKeys)
}
