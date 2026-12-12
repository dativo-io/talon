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
	})
	assert.Contains(t, out.String(), "Input cost at recorded rates: $3.750000 (2 of 3 records with usage)")
	assert.Contains(t, out.String(), "Same tokens uncached, estimated at recorded prices: $3.000000 · difference: -$0.750000 · effective input per 1M tokens: $3.750000")
	assert.NotContains(t, out.String(), "sav")

	out.Reset()
	printCacheEconomics(&out, &costs.CacheEconomics{
		InputCost:                 costs.Ratio{Value: v(3), Currency: "USD"},
		InputCostUncachedEstimate: costs.Ratio{Unavailable: []economics.Unavailable{economics.UnavailableCacheCountsUnknown}},
		DifferenceEstimate:        costs.Ratio{Unavailable: []economics.Unavailable{economics.UnavailableCacheCountsUnknown}},
		EffectiveInputPer1M:       costs.Ratio{Unavailable: []economics.Unavailable{economics.UnavailableCacheCountsUnknown}},
		Coverage:                  costs.CacheCoverage{RecordsWithUsage: 1, RecordsIncluded: 1, CacheCountUnknown: 1},
	})
	assert.Contains(t, out.String(), "estimated at recorded prices: n/a (cache_counts_unknown) · difference: n/a (cache_counts_unknown)")

	out.Reset()
	printCacheEconomics(&out, &costs.CacheEconomics{})
	assert.Empty(t, out.String(), "no usage: nothing to print")
}
