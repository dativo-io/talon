package pricing

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func remedyOf(t *testing.T, list, provider, model string) Remedy {
	t.Helper()
	table, err := Parse([]byte(list))
	require.NoError(t, err)
	_, known, _ := table.Rates(provider, model)
	require.False(t, known, "%s/%s has a price", provider, model)
	return table.Remedy(provider, model)
}

// TestRemedy_NamesTheUpdateOnlyWhereItHelps: this Talon ships a price for
// gpt-4.1 of openai. Whether the update gives one to a list depends on the list.
func TestRemedy_NamesTheUpdateOnlyWhereItHelps(t *testing.T) {
	const gpt4o = "gpt-4o: {input_per_1m: 2, output_per_1m: 8}"
	for name, tc := range map[string]struct {
		list, provider, model string
		want                  Remedy
	}{
		"a missing entry":                      {"providers: {openai: {models: {" + gpt4o + "}}}", "openai", "gpt-4.1", Remedy{RemedyUpdate, "openai", "gpt-4.1"}},
		"a missing provider":                   {"providers: {openai: {models: {" + gpt4o + "}}}", "anthropic", "", Remedy{RemedyUpdate, "anthropic", ""}},
		"its dated ID":                         {"providers: {openai: {models: {" + gpt4o + "}}}", "openai", "gpt-4.1-2025-04-14", Remedy{RemedyUpdate, "openai", "gpt-4.1-2025-04-14"}},
		"through an alias":                     {"providers: {openai: {models: {" + gpt4o + "}}, eu: {inherit: openai}}", "eu", "gpt-4.1", Remedy{RemedyUpdate, "eu", "gpt-4.1"}},
		"a misspelled entry":                   {"providers: {openai: {models: {gpt-4.1: {input: 2}, " + gpt4o + "}}}", "openai", "gpt-4.1", Remedy{RemedyCorrect, "openai", "gpt-4.1"}},
		"a misspelled entry, by its dated ID":  {"providers: {openai: {models: {gpt-4.1: {input: 2}, " + gpt4o + "}}}", "openai", "gpt-4.1-2025-04-14", Remedy{RemedyCorrect, "openai", "gpt-4.1"}},
		"a misspelled entry of the parent":     {"providers: {openai: {models: {gpt-4.1: {input: 2}, " + gpt4o + "}}, eu: {inherit: openai}}", "eu", "gpt-4.1", Remedy{RemedyCorrect, "openai", "gpt-4.1"}},
		"a provider entry without models":      {"providers: {openai: {" + gpt4o + "}, lab: {models: {}}}", "openai", "", Remedy{RemedyCorrect, "openai", ""}},
		"an alias of such an entry":            {"providers: {openai: {" + gpt4o + "}, eu: {inherit: openai}}", "eu", "gpt-4.1", Remedy{RemedyCorrect, "openai", ""}},
		"an alias of an alias":                 {"providers: {openai: {models: {" + gpt4o + "}}, a: {inherit: openai}, b: {inherit: a}}", "b", "", Remedy{RemedyCorrect, "b", ""}},
		"another currency":                     {"currency: EUR\nproviders: {openai: {models: {" + gpt4o + "}}}", "openai", "gpt-4.1", Remedy{RemedyAdd, "openai", "gpt-4.1"}},
		"a revision the update refuses":        {"revision: \"two words\"\nproviders: {openai: {models: {" + gpt4o + "}}}", "openai", "gpt-4.1", Remedy{RemedyAdd, "openai", "gpt-4.1"}},
		"priced like an operator's own entry":  {"providers: {openai: {inherit: acme}, acme: {models: {" + gpt4o + "}}}", "openai", "gpt-4.1", Remedy{RemedyAdd, "openai", "gpt-4.1"}},
		"a provider this Talon does not know":  {"providers: {openai: {models: {" + gpt4o + "}}, ours: {models: {" + gpt4o + "}}}", "ours", "gpt-4.1", Remedy{RemedyAdd, "ours", "gpt-4.1"}},
		"a model this Talon does not know":     {"providers: {openai: {models: {" + gpt4o + "}}}", "openai", "gpt-9", Remedy{RemedyAdd, "openai", "gpt-9"}},
		"a request that names no model at all": {"providers: {openai: {models: {" + gpt4o + "}}}", "openai", "", Remedy{RemedyAdd, "openai", ""}},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, remedyOf(t, tc.list, tc.provider, tc.model))
		})
	}
	assert.Equal(t, Remedy{RemedyAdd, "openai", "gpt-9"}, Embedded().Remedy("openai", "gpt-9"), "the update adds nothing to the built-in list")
	assert.Equal(t, Remedy{RemedyAdd, "openai", "gpt-9"}, (*PricingTable)(nil).Remedy("openai", "gpt-9"))
}

// TestUpdatePlan_IsWorkedOutOnce: a refused request asks for a remedy. It must
// not merge two lists each time.
func TestUpdatePlan_IsWorkedOutOnce(t *testing.T) {
	table, err := Parse([]byte("providers: {openai: {models: {gpt-4o: {input_per_1m: 2, output_per_1m: 8}}}}"))
	require.NoError(t, err)
	assert.Same(t, table.UpdatePlan(), table.UpdatePlan())
	table.Remedy("openai", "gpt-4.1")
	assert.LessOrEqual(t, testing.AllocsPerRun(100, func() { table.Remedy("openai", "gpt-4.1") }), 8.0)
}
