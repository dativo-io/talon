package pricing

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"reflect"
	"slices"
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
		"prices left empty":         {"{models: {gpt-4o: {input_per_1m: , output_per_1m: }}}", "providers.openai.models.gpt-4o states no price: write input_per_1m and output_per_1m"},
		"inherit left empty":        {"{inherit: }", "providers.openai has an empty `inherit:`: its models have no price. Name the provider it is priced like"},
		"inherit from itself":       {"{inherit: openai}", "providers.openai inherits from itself: its models have no price"},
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
      input-left-empty: {input_per_1m: , output_per_1m: 3.0}
      annotated: {input_per_1m: 1.0, output_per_1m: 2.0, note: "agreed in May"}
  local: {models: {}}
  proxy: {inherit: openai}
`))
	require.NoError(t, err)
	for model, want := range map[string]float64{"priced": 3, "free": 0, "anchored": 6, "merged": 8, "input-only": 0.02, "output-only": 3, "input-left-empty": 3, "annotated": 3} {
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
		"providers.openai.models.input-left-empty has no input_per_1m: input tokens are counted at 0",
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
  anthropic-us: {inherit: anthropic, models: {claude-opus-5-6: {input_per_1m: 4.4, output_per_1m: 22}}}
`))
	require.NoError(t, err)
	_, known := table.Estimate("openai", "gpt-4o", 1, 1)
	assert.True(t, known)
	for _, pair := range [][2]string{{"openai", "gpt-4.1"}, {"anthropic", "claude-opus-5-6"}, {"anthropic-eu", "claude-opus-5-6"}} {
		_, known := table.Estimate(pair[0], pair[1], 1, 1)
		assert.False(t, known, strings.Join(pair[:], "/"))
	}
	cost, known := table.Estimate("anthropic-us", "claude-opus-5-6", 1_000_000, 0)
	assert.True(t, known, "a price the alias states itself does not depend on the entry it inherits from")
	assert.InDelta(t, 4.4, cost, 1e-12)
	require.Len(t, table.Problems(), 4)
	assert.Equal(t, "providers.anthropic-eu inherits from anthropic, which states no price: its models have no price", table.Problems()[2].String())

	_, err = loadFromData([]byte("version: \"1\"\nproviders:\n  proxy: {inherit: opnai}\n"))
	require.Error(t, err, "an alias of a provider the file never names is still an error")

	empty, err := loadFromData([]byte("version: \"1\"\nprovider:\n  openai: {models: {}}\n"))
	require.NoError(t, err)
	require.Len(t, empty.Problems(), 1)
	assert.Equal(t, "the file lists no providers: no model has a price", empty.Problems()[0].String())
}

// TestEntries_AnAliasOfAnAliasIsNeverFree: aliases are one step deep. An
// endpoint that inherits from an alias takes over no model, and an entry
// without models means free: every request to it was allowed at cost 0.
func TestEntries_AnAliasOfAnAliasIsNeverFree(t *testing.T) {
	table, err := loadFromData([]byte(`
version: "1"
providers:
  openai: {models: {gpt-4o: {input_per_1m: 2.5, output_per_1m: 10}}}
  azure-openai: {inherit: openai}
  azure-eu: {inherit: azure-openai}
  azure-us: {inherit: azure-openai, models: {our-model: {input_per_1m: 1, output_per_1m: 2}}}
`))
	require.NoError(t, err)
	for _, model := range []string{"gpt-4o", "a-model-the-file-never-names"} {
		_, known := table.Estimate("azure-eu", model, 1000, 1000)
		assert.False(t, known, model)
	}
	cost, known := table.Estimate("azure-us", "our-model", 1_000_000, 1_000_000)
	assert.True(t, known, "a price the entry states itself is kept")
	assert.InDelta(t, 3, cost, 1e-12)
	_, known = table.Estimate("azure-us", "gpt-4o", 1, 1)
	assert.False(t, known)

	var got []string
	for _, p := range table.Problems() {
		got = append(got, p.String())
	}
	assert.Equal(t, []string{
		"providers.azure-eu inherits from azure-openai, which itself inherits from openai: its models have no price. Write `inherit: openai`",
		"providers.azure-us inherits from azure-openai, which itself inherits from openai: only the models listed by name have a price. Write `inherit: openai`",
	}, got)
	require.Len(t, table.Problems(), 2)
	assert.True(t, table.Problems()[0].Unpriced)
	assert.False(t, table.Problems()[1].Unpriced, "the entry is used for the models it lists")
}

// TestEntries_AliasesDoNotDependOnNames: b inherits from m, m from z, and z
// states no price. The file was refused, and the same file with p for b was
// not, because b was judged before m was left out and p after. A refused file
// is replaced by the built-in list, which can allow models this one does not.
func TestEntries_AliasesDoNotDependOnNames(t *testing.T) {
	for _, name := range []string{"b", "p"} {
		table, err := Parse([]byte("version: \"1\"\nproviders:\n  " + name + ": {inherit: m, models: {own: {input_per_1m: 1, output_per_1m: 2}}}\n  m: {inherit: z}\n  z: {}\n"))
		require.NoError(t, err, name)
		cost, known := table.Estimate(name, "own", 1_000_000, 1_000_000)
		assert.True(t, known, name)
		assert.InDelta(t, 3, cost, 1e-12)
		for _, provider := range []string{name, "m", "z"} {
			_, known := table.Estimate(provider, "another", 1, 1)
			assert.False(t, known, provider)
		}
		var got []string
		for _, p := range table.Problems() {
			got = append(got, p.String())
		}
		assert.ElementsMatch(t, []string{
			"providers.z has no `models:` key: its models have no price. List them, or write `models: {}` if every model is free",
			"providers.m inherits from z, which states no price: its models have no price",
			"providers." + name + " inherits from m, which itself inherits from z: only the models listed by name have a price",
		}, got)
	}
}

// TestEntries_NoNamingChangesTheList is the same for every file with three
// entries: whatever each one inherits from and lists, all six ways to name them
// give the same prices and the same problems, and the file loads.
func TestEntries_NoNamingChangesTheList(t *testing.T) {
	namings := [][3]string{
		{"first", "second", "third"},
		{"first", "third", "second"},
		{"second", "first", "third"},
		{"second", "third", "first"},
		{"third", "first", "second"},
		{"third", "second", "first"},
	}
	// An entry has no models, `models: {}` or one of its own, and inherits from
	// nobody (3) or one of the three. The three kinds of models need no other
	// order than this one: the namings give the rest.
	for _, lists := range []string{"000", "001", "002", "011", "012", "022", "111", "112", "122", "222"} {
		for parents := range 4 * 4 * 4 {
			from := [3]int{parents % 4, parents / 4 % 4, parents / 16}
			var want string
			for i, names := range namings {
				file := "version: \"1\"\nproviders:\n"
				for e, name := range names {
					var keys []string
					if from[e] < 3 {
						keys = append(keys, "inherit: "+names[from[e]])
					}
					switch lists[e] {
					case '1':
						keys = append(keys, "models: {}")
					case '2':
						keys = append(keys, fmt.Sprintf("models: {own-%d: {input_per_1m: %d, output_per_1m: 1}}", e, e+1))
					}
					file += "  " + name + ": {" + strings.Join(keys, ", ") + "}\n"
				}
				table, err := Parse([]byte(file))
				require.NoError(t, err, file)
				var lines []string
				for e, name := range names {
					for _, model := range []string{"own-0", "own-1", "own-2", "unlisted"} {
						cost, known := table.Estimate(name, model, 1_000_000, 0)
						lines = append(lines, fmt.Sprintf("#%d %s %v %v", e, model, cost, known))
					}
				}
				roles := strings.NewReplacer(names[0], "#0", names[1], "#1", names[2], "#2")
				for _, p := range table.Problems() {
					lines = append(lines, roles.Replace(p.String()))
				}
				slices.Sort(lines)
				if i == 0 {
					want = strings.Join(lines, "\n")
				}
				require.Equal(t, want, strings.Join(lines, "\n"), file)
			}
		}
	}
}

// TestEntries_HowAModelIsNamedDoesNotHideAMistake: a model ID that YAML reads
// as a number is checked like any other, and so are the models beside it.
func TestEntries_HowAModelIsNamedDoesNotHideAMistake(t *testing.T) {
	table, err := loadFromData([]byte("version: \"1\"\nproviders:\n  own: {models: {4.10: {input: 1}, 7: {input_per_1m: 1, output_per_1m: 1}, gpt-4o: {input: 2.5}}}\n"))
	require.NoError(t, err)
	for model, want := range map[string]bool{"4.10": false, "gpt-4o": false, "7": true} {
		_, known := table.Estimate("own", model, 1000, 1000)
		assert.Equal(t, want, known, model)
	}
	assert.Len(t, table.Problems(), 2)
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
	assert.Equal(t, keysOf(PromptTier{}), tierKeys)
}

// malformedOverrides has two entries that state no price for a name that a
// lookup could price from elsewhere: a dated ID whose model has a price, and a
// model of an alias whose parent has one.
const malformedOverrides = `
version: "1"
providers:
  openai:
    models:
      gpt-4o: {input_per_1m: 2.5, output_per_1m: 10}
      gpt-4o-2024-08-06: {input: 3, output: 12}
      gpt-4.1: {input_per_1m: 2, output_per_1m: 8}
      zero: {input_per_1m: 0, output_per_1m: 0}
      one-rate: {input_per_1m: 1}
  eu:
    inherit: openai
    models:
      gpt-4o: {input: 4, output: 16}
      gpt-4.1: {input_per_1m: 3, output_per_1m: 9}
  us: {inherit: openai}
  dated: {inherit: openai, models: {gpt-4o-2024-08-06: {input_per_1m: 5, output_per_1m: 5}}}
  lab: {models: {}}
  lab-eu: {inherit: lab, models: {paid: {input: 1}}}
  only: {inherit: single, models: {m: {input: 1}}}
  single: {models: {m: {input_per_1m: 1, output_per_1m: 1}}}
`

// TestEntries_AMalformedOverrideIsUnknown: an entry that states no price is not
// priced by the entry it was written to override. The operator said this name
// costs something else, and Talon does not know what.
func TestEntries_AMalformedOverrideIsUnknown(t *testing.T) {
	table, err := Parse([]byte(malformedOverrides))
	require.NoError(t, err)
	for _, tc := range []struct {
		provider, model string
		known           bool
		cost            float64 // of a million input and a million output tokens
	}{
		{"openai", "gpt-4o-2024-08-06", false, 0},
		{"openai", "gpt-4o-2024-08-06-v1:0", false, 0}, // its base is the malformed entry
		{"openai", "gpt-4o", true, 12.5},
		{"openai", "gpt-4o-2024-11-20", true, 12.5}, // absent, so priced by its model
		{"openai", "gpt-4.1", true, 10},
		{"openai", "zero", true, 0},
		{"openai", "one-rate", true, 1},
		{"eu", "gpt-4o", false, 0},
		{"eu", "gpt-4o-2024-11-20", false, 0},
		{"eu", "gpt-4o-2024-08-06", false, 0},
		{"eu", "gpt-4.1", true, 12},
		{"eu", "zero", true, 0},
		{"us", "gpt-4o", true, 12.5},
		{"us", "gpt-4o-2024-08-06", false, 0}, // what the parent does not know, its alias does not either
		{"dated", "gpt-4o-2024-08-06", true, 10},
		{"lab", "anything", true, 0},
		{"lab-eu", "anything", true, 0},
		{"lab-eu", "paid", false, 0},
		{"only", "m", false, 0},
		{"only", "a-model-the-file-never-names", false, 0}, // no model left is not free
	} {
		name := tc.provider + "/" + tc.model
		_, known, _ := table.Rates(tc.provider, tc.model)
		assert.Equal(t, tc.known, known, "Rates %s", name)
		cost, known := table.Estimate(tc.provider, tc.model, 1_000_000, 1_000_000)
		assert.Equal(t, tc.known, known, "Estimate %s", name)
		assert.InDelta(t, tc.cost, cost, 1e-12, name)
	}
}

// TestDigest_AMalformedOverrideIsPartOfTheIdentity: a table that refuses a
// model is not the table that prices it. A malformed entry that changes no
// price does not change the digest, and neither does the format of a table
// without one.
func TestDigest_AMalformedOverrideIsPartOfTheIdentity(t *testing.T) {
	digest := func(models string) string {
		table, err := Parse([]byte("version: \"1\"\nproviders:\n  openai: {models: {gpt-4o: {input_per_1m: 2.5, output_per_1m: 10}}}\n  eu: {inherit: openai" + models + "}\n"))
		require.NoError(t, err)
		return table.Provenance().Digest
	}
	plain := digest("")
	assert.NotEqual(t, plain, digest(", models: {gpt-4o: {input: 4}}"), "the alias no longer has a price for gpt-4o")
	assert.NotEqual(t, plain, digest(", models: {gpt-4o-2024-08-06: {input: 4}}"), "the dated ID no longer has the price of its model")
	assert.NotEqual(t, digest(", models: {gpt-4o: {input: 4}}"), digest(", models: {gpt-4o-2024-08-06: {input: 4}}"))
	assert.Equal(t, plain, digest(", models: {gpt-9: {input: 4}}"), "gpt-9 has no price with or without this entry")
	assert.Equal(t, digest(", models: {gpt-4o: {input: 4}}"), digest(", models: {gpt-4o: {input: 5, output: 1}}"), "what a malformed entry says does not matter")
	// The v1 form of a table without such an entry, computed by hand.
	assert.Equal(t, sha256Of(`{"scheme":"talon.pricing.digest/v1","currency":"USD","providers":{"eu":{"zero_cost":false,"models":{"gpt-4o":{"input_per_1m":2.5,"output_per_1m":10,"cache_read_per_1m":0,"cache_write_per_1m":0}}},"openai":{"zero_cost":false,"models":{"gpt-4o":{"input_per_1m":2.5,"output_per_1m":10,"cache_read_per_1m":0,"cache_write_per_1m":0}}}}}`), plain)
}

func sha256Of(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "sha256:" + hex.EncodeToString(sum[:])
}
