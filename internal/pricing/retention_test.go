package pricing

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Cache writes are priced by retention class (#584 G3): the standard part at
// the write rate, the extended part at the extended rate. An amount that
// could not be priced that way is marked an estimate and is never below what
// the standard rate gives.
func TestPrice_CacheWriteRetentionClasses(t *testing.T) {
	const m = 1_000_000
	full := ModelPricing{InputPer1M: 3, OutputPer1M: 15, CacheReadPer1M: 0.3, CacheWritePer1M: 3.75, CacheWriteExtendedPer1M: 6}
	noExtended := ModelPricing{InputPer1M: 3, OutputPer1M: 15, CacheReadPer1M: 0.3, CacheWritePer1M: 3.75}
	noCacheRates := ModelPricing{InputPer1M: 3, OutputPer1M: 15}
	noReadRate := ModelPricing{InputPer1M: 3, OutputPer1M: 15, CacheWritePer1M: 3.75, CacheWriteExtendedPer1M: 6}

	for _, tc := range []struct {
		name          string
		rates         ModelPricing
		tokens        Tokens
		want          float64
		cacheFallback bool
		writeEstimate bool
	}{
		{"standard and extended, both rates", full, Tokens{Input: m, CacheRead: m, CacheWrite: 3 * m, CacheWriteExtended: m, Output: m}, 3 + 0.3 + 2*3.75 + 6 + 15, false, false},
		{"standard only", full, Tokens{CacheWrite: m}, 3.75, false, false},
		{"extended only", full, Tokens{CacheWrite: m, CacheWriteExtended: m}, 6, false, false},
		{"no writes: an extended count is ignored", full, Tokens{Input: m, CacheWriteExtended: m}, 3, false, false},
		{"extended without an extended rate: standard rate, estimate", noExtended, Tokens{CacheWrite: 3 * m, CacheWriteExtended: m}, 3 * 3.75, false, true},
		{"unknown class with an extended rate: the higher rate, estimate", full, Tokens{CacheWrite: m, WriteClassUnknown: true}, 6, false, true},
		{"unknown class without an extended rate: standard rate, estimate", noExtended, Tokens{CacheWrite: m, WriteClassUnknown: true}, 3.75, false, true},
		{"no cache rates at all: input rate, as before", noCacheRates, Tokens{CacheWrite: m, CacheWriteExtended: m}, 3, true, true},
		// Both at once: the read at the input rate (3) and the write of an
		// unknown class at the highest write rate (6) are 9, not 3 + 3.75.
		{"a read without a read rate and a write of an unknown class: both qualifications", noReadRate, Tokens{CacheRead: m, CacheWrite: m, WriteClassUnknown: true}, 9, true, true},
		{"unknown class without writes is exact", full, Tokens{Input: m, WriteClassUnknown: true}, 3, false, false},
	} {
		got, cacheFallback, writeEstimate := tc.rates.Price(tc.tokens)
		assert.InDelta(t, tc.want, got, 1e-9, tc.name)
		assert.Equal(t, tc.cacheFallback, cacheFallback, tc.name)
		assert.Equal(t, tc.writeEstimate, writeEstimate, tc.name)
		before, _ := tc.rates.Cost(tc.tokens.Input, tc.tokens.CacheRead, tc.tokens.CacheWrite, tc.tokens.Output)
		assert.GreaterOrEqual(t, got, before-1e-9, "%s: never below the amount without retention classes", tc.name)
	}

	// An extended rate below the standard one never lowers a write of
	// unknown class.
	odd := ModelPricing{InputPer1M: 3, CacheWritePer1M: 3.75, CacheWriteExtendedPer1M: 1}
	got, _, estimate := odd.Price(Tokens{CacheWrite: m, WriteClassUnknown: true})
	assert.InDelta(t, 3.75, got, 1e-9)
	assert.True(t, estimate)
}

// Cost is Price without retention classes: the four-category amounts of
// every caller that existed before stay what they were.
func TestCost_IsPriceWithoutRetentionClasses(t *testing.T) {
	m := ModelPricing{InputPer1M: 2.5, OutputPer1M: 10, CacheReadPer1M: 1.25, CacheWritePer1M: 3, CacheWriteExtendedPer1M: 9}
	cost, fallback := m.Cost(1234, 500, 77, 321)
	price, priceFallback, estimate := m.Price(Tokens{Input: 1234, CacheRead: 500, CacheWrite: 77, Output: 321})
	assert.Equal(t, cost, price)
	assert.Equal(t, fallback, priceFallback)
	assert.False(t, estimate)
	assert.InDelta(t, (1234*2.5+500*1.25+77*3+321*10)/1e6, cost, 1e-15)
}

// The extended rate is a price like the others: validated, part of the
// digest when declared, and absent from the digest when not, so a table
// written before the rate existed keeps its pricing identity.
func TestExtendedWriteRate_ValidationAndDigest(t *testing.T) {
	err := validateProviderPricing("p", ProviderPricing{Models: map[string]ModelPricing{"m": {InputPer1M: 1, CacheWriteExtendedPer1M: -1}}})
	require.ErrorContains(t, err, "cache_write_extended_per_1m")

	without, err := json.Marshal(digestModel{Input: 3, Output: 15, CacheRead: 0.3, CacheWrite: 3.75})
	require.NoError(t, err)
	assert.JSONEq(t, `{"input_per_1m":3,"output_per_1m":15,"cache_read_per_1m":0.3,"cache_write_per_1m":3.75}`, string(without))

	base := map[string]ProviderPricing{"p": {Models: map[string]ModelPricing{"m": {InputPer1M: 3, OutputPer1M: 15, CacheReadPer1M: 0.3, CacheWritePer1M: 3.75}}}}
	extended := map[string]ProviderPricing{"p": {Models: map[string]ModelPricing{"m": {InputPer1M: 3, OutputPer1M: 15, CacheReadPer1M: 0.3, CacheWritePer1M: 3.75, CacheWriteExtendedPer1M: 6}}}}
	d1, err := semanticDigest("USD", resolvedList{providers: base})
	require.NoError(t, err)
	d2, err := semanticDigest("USD", resolvedList{providers: extended})
	require.NoError(t, err)
	assert.NotEqual(t, d1, d2, "declaring the rate is a pricing change")
}
