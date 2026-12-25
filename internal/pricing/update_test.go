package pricing

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func remedy(kind RemedyKind, provider, model string) Remedy {
	return Remedy{Kind: kind, Provider: provider, Model: model}
}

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
		"a missing entry":                      {"providers: {openai: {models: {" + gpt4o + "}}}", "openai", "gpt-4.1", remedy(RemedyUpdate, "openai", "gpt-4.1")},
		"a missing provider":                   {"providers: {openai: {models: {" + gpt4o + "}}}", "anthropic", "", remedy(RemedyUpdate, "anthropic", "")},
		"its dated ID":                         {"providers: {openai: {models: {" + gpt4o + "}}}", "openai", "gpt-4.1-2025-04-14", remedy(RemedyUpdate, "openai", "gpt-4.1-2025-04-14")},
		"through an alias":                     {"providers: {openai: {models: {" + gpt4o + "}}, eu: {inherit: openai}}", "eu", "gpt-4.1", remedy(RemedyUpdate, "eu", "gpt-4.1")},
		"a misspelled entry":                   {"providers: {openai: {models: {gpt-4.1: {input: 2}, " + gpt4o + "}}}", "openai", "gpt-4.1", remedy(RemedyCorrect, "openai", "gpt-4.1")},
		"a misspelled entry, by its dated ID":  {"providers: {openai: {models: {gpt-4.1: {input: 2}, " + gpt4o + "}}}", "openai", "gpt-4.1-2025-04-14", remedy(RemedyCorrect, "openai", "gpt-4.1")},
		"a misspelled entry of the parent":     {"providers: {openai: {models: {gpt-4.1: {input: 2}, " + gpt4o + "}}, eu: {inherit: openai}}", "eu", "gpt-4.1", remedy(RemedyCorrect, "openai", "gpt-4.1")},
		"a provider entry without models":      {"providers: {openai: {" + gpt4o + "}, lab: {models: {}}}", "openai", "", remedy(RemedyCorrect, "openai", "")},
		"an alias of such an entry":            {"providers: {openai: {" + gpt4o + "}, eu: {inherit: openai}}", "eu", "gpt-4.1", remedy(RemedyCorrect, "openai", "")},
		"an alias of an alias":                 {"providers: {openai: {models: {" + gpt4o + "}}, a: {inherit: openai}, b: {inherit: a}}", "b", "", remedy(RemedyCorrect, "b", "")},
		"another currency":                     {"currency: EUR\nproviders: {openai: {models: {" + gpt4o + "}}}", "openai", "gpt-4.1", remedy(RemedyAdd, "openai", "gpt-4.1")},
		"a revision the update refuses":        {"revision: \"two words\"\nproviders: {openai: {models: {" + gpt4o + "}}}", "openai", "gpt-4.1", remedy(RemedyAdd, "openai", "gpt-4.1")},
		"priced like an operator's own entry":  {"providers: {openai: {inherit: acme}, acme: {models: {" + gpt4o + "}}}", "openai", "gpt-4.1", remedy(RemedyAdd, "openai", "gpt-4.1")},
		"a provider this Talon does not know":  {"providers: {openai: {models: {" + gpt4o + "}}, ours: {models: {" + gpt4o + "}}}", "ours", "gpt-4.1", remedy(RemedyAdd, "ours", "gpt-4.1")},
		"a model this Talon does not know":     {"providers: {openai: {models: {" + gpt4o + "}}}", "openai", "gpt-9", remedy(RemedyAdd, "openai", "gpt-9")},
		"a request that names no model at all": {"providers: {openai: {models: {" + gpt4o + "}}}", "openai", "", remedy(RemedyAdd, "openai", "")},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, remedyOf(t, tc.list, tc.provider, tc.model))
		})
	}
	assert.Equal(t, remedy(RemedyAdd, "openai", "gpt-9"), Embedded().Remedy("openai", "gpt-9"), "the update adds nothing to the built-in list")
	assert.Equal(t, remedy(RemedyAdd, "openai", "gpt-9"), (*PricingTable)(nil).Remedy("openai", "gpt-9"))
}

// TestRemedyAt_TheProviderUnderAnotherName (#760): an endpoint at the address of
// a listed provider needs one line. Everywhere else the prices are not known to
// be the same, and nobody is told that they are.
func TestRemedyAt_TheProviderUnderAnotherName(t *testing.T) {
	const (
		own  = "https://api.anthropic.com"
		list = "providers: {anthropic: {models: {claude-opus-5-5: {input_per_1m: 5, output_per_1m: 25}}}"
	)
	for name, tc := range map[string]struct{ list, provider, address, model, inherit string }{
		"a second workspace":                    {list + "}", "anthropic-zdr", own, "", "anthropic"},
		"written with a port and a path":        {list + "}", "anthropic-zdr", "https://API.anthropic.com:443/v1", "", "anthropic"},
		"a model the provider has":              {list + "}", "anthropic-zdr", own, "claude-opus-5-5", "anthropic"},
		"a model it lacks as well":              {list + "}", "anthropic-zdr", own, "claude-next", ""},
		"a proxy":                               {list + "}", "anthropic-zdr", "https://llm.example.com/api.anthropic.com", "", ""},
		"an address that only looks like it":    {list + "}", "anthropic-zdr", "https://api.anthropic.com.example.com", "", ""},
		"a regional address":                    {"providers: {openai: {models: {gpt-4o: {input_per_1m: 2, output_per_1m: 8}}}}", "openai-eu", "https://eu.api.openai.com", "", ""},
		"an endpoint of the operator's own":     {"providers: {openai: {models: {gpt-4o: {input_per_1m: 2, output_per_1m: 8}}}}", "generic-openai", "https://api.openai.com", "", ""},
		"no address":                            {list + "}", "anthropic-zdr", "", "", ""},
		"not an address":                        {list + "}", "anthropic-zdr", "http://a b", "", ""},
		"a list without the provider":           {"providers: {lab: {models: {}}}", "anthropic-zdr", own, "", ""},
		"a list that prices it like another":    {"providers: {acme: {models: {claude-opus-5-5: {input_per_1m: 5, output_per_1m: 25}}}, anthropic: {inherit: acme}}", "anthropic-zdr", own, "", ""},
		"a list in which it is free":            {"providers: {anthropic: {models: {}}}", "anthropic-zdr", own, "", ""},
		"an entry of its own without the model": {list + ", anthropic-zdr: {models: {claude-haiku-5-5: {input_per_1m: 1, output_per_1m: 5}}}}", "anthropic-zdr", own, "claude-opus-5-5", ""},
	} {
		t.Run(name, func(t *testing.T) {
			table, err := Parse([]byte(tc.list))
			require.NoError(t, err)
			got := table.RemedyAt(tc.provider, tc.address, tc.model)
			assert.Equal(t, tc.inherit, got.Inherit)
			got.Inherit = ""
			assert.Equal(t, table.Remedy(tc.provider, tc.model), got)
			if tc.inherit == "" {
				return
			}
			// The line does what it is named for.
			fixed, err := Parse([]byte(tc.list[:len(tc.list)-1] + ", " + tc.provider + ": { inherit: " + tc.inherit + " }}"))
			require.NoError(t, err)
			_, known, _ := fixed.Rates(tc.provider, "claude-opus-5-5")
			assert.True(t, known)
		})
	}
	for host, provider := range vendorHosts {
		assert.NotEmpty(t, Embedded().written.stated[provider].Models, "%s: the built-in list has no prices for it", host)
		assert.Empty(t, Embedded().written.entries[provider].inherit, "%s: an entry that inherits cannot be inherited", host)
	}
	assert.Equal(t, remedy(RemedyAdd, "a", ""), (*PricingTable)(nil).RemedyAt("a", own, ""))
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
