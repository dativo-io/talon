package economics

import (
	"sort"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestVocabulary_YAMLAndGoAreTheSameVocabulary (#583, D25): economics.yaml is
// the meaning and goTerms its typed Go form; a term added, renamed or removed
// in one but not the other fails here.
func TestVocabulary_YAMLAndGoAreTheSameVocabulary(t *testing.T) {
	spec, err := LoadSpec()
	require.NoError(t, err)
	assert.Equal(t, "talon.economics", spec.Vocabulary)
	assert.Equal(t, VocabularyVersion, spec.Version)

	yamlSets := map[string]TermSet{}
	for name, set := range spec.Dimensions {
		yamlSets[name] = set
	}
	for name, set := range spec.Codes {
		_, dup := yamlSets[name]
		require.False(t, dup, "%s is both a dimension and a code list", name)
		yamlSets[name] = set
	}
	goSets := goTerms()
	assert.ElementsMatch(t, keys(goSets), keysOf(yamlSets), "dimensions and code lists")
	for name, values := range goSets {
		set, ok := yamlSets[name]
		if !ok {
			continue
		}
		assert.ElementsMatch(t, values, keysOfTerms(set.Values), "values of %s", name)
		assert.NotEmpty(t, set.Description, "%s needs a description", name)
		for v, term := range set.Values {
			assert.NotEmpty(t, term.Description, "%s.%s needs a description", name, v)
		}
	}
	for name, set := range spec.Dimensions {
		assert.Contains(t, []string{"record", "figure", "unit", "comparison"}, set.Scope, "scope of %s", name)
	}
}

// TestVocabulary_TermsTalonNeverDerivesAreMarked: invoice-confirmed cost and
// provider-billed amounts are defined so a report can name them, but Talon
// derives neither (D30); subscription, infrastructure, hypothetical and
// off-path costs are never recorded by Talon.
func TestVocabulary_TermsTalonNeverDerivesAreMarked(t *testing.T) {
	spec, err := LoadSpec()
	require.NoError(t, err)
	notEmitted := map[string]bool{}
	for name, set := range spec.Dimensions {
		for v, term := range set.Values {
			if !term.IsEmitted() {
				notEmitted[name+"."+v] = true
			}
		}
	}
	assert.Equal(t, map[string]bool{
		"cost_source.invoice_confirmed":             true,
		"amount_basis.provider_billed":              true,
		"cost_category.subscription":                true,
		"cost_category.infrastructure":              true,
		"cost_category.hypothetical_api_equivalent": true,
		"cost_category.off_path":                    true,
	}, notEmitted)
}

func keys(m map[string][]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func keysOf(m map[string]TermSet) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func keysOfTerms(m map[string]Term) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// TestTerms_IsTheVocabularyOrder: renderers read a dimension's values from
// the vocabulary, every value included.
func TestTerms_IsTheVocabularyOrder(t *testing.T) {
	assert.Equal(t, strs(SettlementSettled, SettlementPending, SettlementAdjustment, SettlementNotApplicable), Terms("settlement"))
	assert.Nil(t, Terms("no_such_dimension"))
	got := Terms("settlement")
	got[0] = "mutated"
	assert.Equal(t, string(SettlementSettled), Terms("settlement")[0], "a copy, not the vocabulary itself")
}
