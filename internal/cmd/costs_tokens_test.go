package cmd

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/dativo-io/talon/internal/costs"
	"github.com/dativo-io/talon/internal/economics"
	"github.com/dativo-io/talon/internal/evidence"
)

// The token line names the extended-retention part of cache writes when
// there is one, as a part of the write count and not beside it (#584).
func TestPrintTokens_ExtendedRetentionCacheWrites(t *testing.T) {
	var out bytes.Buffer
	printTokens(&out, &evidence.TokenTotals{Input: 1000, CacheRead: 4000, CacheWrite: 7000, CacheWriteExtended: 2000, Output: 20, RecordsWithUsage: 1})
	assert.Contains(t, out.String(), "cache read 4000 · cache write 7000 (2000 extended retention) · output 20")

	out.Reset()
	printTokens(&out, &evidence.TokenTotals{Input: 1000, CacheWrite: 7000, Output: 20, RecordsWithUsage: 1})
	assert.Contains(t, out.String(), "cache write 7000 · output 20")
	assert.NotContains(t, out.String(), "extended")
}

// The period report prints the input cost at recorded rates, the price-list
// estimate for the same tokens uncached and their difference, with the
// coverage; an unavailable figure names its reason and a negative
// difference keeps its sign (#584).
func TestPrintCacheEconomics(t *testing.T) {
	v := func(f float64) *float64 { return &f }
	var out bytes.Buffer
	printCacheEconomics(&out, &costs.CacheEconomics{
		InputCost:                 costs.Ratio{Value: v(3.75), Currency: "USD"},
		InputCostUncachedEstimate: costs.Ratio{Value: v(3), Currency: "USD"},
		DifferenceEstimate:        costs.Ratio{Value: v(-0.75), Currency: "USD"},
		EffectiveInputPer1M:       costs.Ratio{Value: v(3.75), Currency: "USD"},
		Coverage:                  costs.CacheCoverage{RecordsWithUsage: 3, RecordsIncluded: 2, RatesNotRecorded: 1},
	}, nil)
	assert.Contains(t, out.String(), "Input cost at recorded rates: $3.750000 (2 of 3 records with usage in input cost; 1 left out, no recorded rates)")
	assert.Contains(t, out.String(), "Same tokens uncached, estimated at recorded prices: $3.000000 · difference: -$0.750000 · effective input per 1M tokens: $3.750000")
	assert.NotContains(t, out.String(), "sav")

	out.Reset()
	printCacheEconomics(&out, &costs.CacheEconomics{
		InputCost:                 costs.Ratio{Value: v(3), Currency: "USD"},
		InputCostUncachedEstimate: costs.Ratio{Unavailable: []economics.Unavailable{economics.UnavailableCacheCountsUnknown}},
		DifferenceEstimate:        costs.Ratio{Unavailable: []economics.Unavailable{economics.UnavailableCacheCountsUnknown}},
		EffectiveInputPer1M:       costs.Ratio{Unavailable: []economics.Unavailable{economics.UnavailableCacheCountsUnknown}},
		Coverage:                  costs.CacheCoverage{RecordsWithUsage: 1, RecordsIncluded: 1, CacheCountUnknown: 1},
	}, nil)
	assert.Contains(t, out.String(), "(1 of 1 records with usage in input cost; 1 without a complete cache count)")
	assert.Contains(t, out.String(), "estimated at recorded prices: n/a (cache_counts_unknown) · difference: n/a (cache_counts_unknown)")

	// A late reconciliation: left out and named, the figures unavailable.
	out.Reset()
	printCacheEconomics(&out, &costs.CacheEconomics{
		InputCost: costs.Ratio{Unavailable: []economics.Unavailable{economics.UnavailableZeroDenominator}},
		Coverage:  costs.CacheCoverage{RecordsWithUsage: 1, SettlementAdjustment: 1},
	}, nil)
	assert.Contains(t, out.String(), "(0 of 1 records with usage in input cost; 1 left out, settlement adjustment of an earlier estimate)")

	// Two models with the same input cost: one call of ten behind the
	// first, ten of ten behind the second. The lines must not read alike.
	out.Reset()
	model := func(name string, cov costs.CacheCoverage) costs.ModelCacheEconomics {
		return costs.ModelCacheEconomics{Provider: "openai", Model: name, CacheEconomics: costs.CacheEconomics{
			InputCost: costs.Ratio{Value: v(3), Currency: "USD"}, DifferenceEstimate: costs.Ratio{Value: v(-0.5), Currency: "USD"}, Coverage: cov,
		}}
	}
	printCacheEconomics(&out, &costs.CacheEconomics{
		InputCost: costs.Ratio{Value: v(6), Currency: "USD"},
		Coverage:  costs.CacheCoverage{RecordsWithUsage: 20, RecordsIncluded: 11, RatesNotRecorded: 6, CacheWriteEstimated: 3, CacheAtInputRate: 1, PromptTierEstimated: 2},
	}, []costs.ModelCacheEconomics{
		model("full", costs.CacheCoverage{RecordsWithUsage: 10, RecordsIncluded: 10}),
		model("thin", costs.CacheCoverage{RecordsWithUsage: 10, RecordsIncluded: 1, RatesNotRecorded: 6, CacheWriteEstimated: 3}),
	})
	assert.Contains(t, out.String(), "(11 of 20 records with usage in input cost; 6 left out, no recorded rates; 3 left out, cache-write amount estimated; 1 with cache tokens priced at the input rate; 2 at highest-tier rates, an upper estimate)")
	assert.Contains(t, out.String(), "openai/full: input cost $3.000000 · difference: -$0.500000 (10 of 10 records with usage in input cost)")
	assert.Contains(t, out.String(), "openai/thin: input cost $3.000000 · difference: -$0.500000 (1 of 10 records with usage in input cost; 6 left out, no recorded rates; 3 left out, cache-write amount estimated)")

	out.Reset()
	printCacheEconomics(&out, &costs.CacheEconomics{}, nil)
	assert.Empty(t, out.String(), "no usage: nothing to print")
}
