package costs

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/economics"
	"github.com/dativo-io/talon/internal/evidence"
)

// TestPeriodReport_CacheEconomics (#584): the input side of the recorded
// cost against the same tokens at the recorded fresh-input rate. Every
// expected amount is computed by hand from the fixture's tokens and rates
// (per 1M tokens: input 3, output 15, cache read 0.30, cache write 3.75,
// extended cache write 6).
func TestPeriodReport_CacheEconomics(t *testing.T) {
	cached := &evidence.PricingRates{InputPer1M: 3, OutputPer1M: 15, CacheReadPer1M: 0.3, CacheWritePer1M: 3.75, CacheWriteExtendedPer1M: 6}
	noCacheRates := &evidence.PricingRates{InputPer1M: 3, OutputPer1M: 15}
	at := utc(3, 10, 9)
	rec := func(id, agent string, r periodRecord) periodRecord {
		r.id, r.agent, r.at, r.model, r.provider = id, agent, at, "claude", "anthropic"
		if r.rates == nil && r.basis != "legacy" {
			r.rates = cached
		}
		if r.basis == "legacy" {
			r.basis = ""
		}
		return r
	}
	figures := func(t *testing.T, agent string, recs ...periodRecord) (CacheEconomics, *PeriodReport) {
		t.Helper()
		rep := buildPeriod(t, seedPeriodFixture(t, recs...), PeriodQuery{AgentID: agent})
		return rep.Current.CacheEconomics, rep
	}
	unavailable := func(t *testing.T, r Ratio, why ...economics.Unavailable) {
		t.Helper()
		assert.Nil(t, r.Value)
		assert.Equal(t, why, r.Unavailable)
	}

	t.Run("reads repay the writes", func(t *testing.T) {
		// 1M fresh, 10M read, 2M written of which 1M extended, 1M output.
		// input cost  3 + 10×0.30 + 1×3.75 + 1×6 = 15.75; output 15.
		// uncached    13M × 3 = 39; difference 23.25; effective 15.75 / 13.
		ce, rep := figures(t, "reads", rec("ce_a1", "reads", periodRecord{in: million, cr: 10 * million, cw: 2 * million, cwe: million, out: million, rep: true, cost: 30.75}))
		assertValue(t, 15.75, ce.InputCost.Value, "input cost")
		assert.Equal(t, "USD", ce.InputCost.Currency)
		assertValue(t, 39, ce.InputCostUncachedEstimate.Value, "the same tokens uncached")
		assertValue(t, 23.25, ce.DifferenceEstimate.Value, "difference")
		assertValue(t, 15.75/13, ce.EffectiveInputPer1M.Value, "effective input rate")
		assert.Equal(t, CacheCoverage{RecordsWithUsage: 1, RecordsIncluded: 1}, ce.Coverage)

		// Reconciliation: the input cost and the output at its recorded rate
		// are the recorded cost of the included records.
		assertAmounts(t, usd(*ce.InputCost.Value+1*15), rep.Current.Receipt.Amounts, "input cost plus output cost is the recorded cost")

		// The same figures for the one model of the scope.
		require.Len(t, rep.Current.CacheEconomicsByModel, 1)
		assert.Equal(t, ModelCacheEconomics{Provider: "anthropic", Model: "claude", CacheEconomics: ce}, rep.Current.CacheEconomicsByModel[0])
	})

	t.Run("writes that were never read cost more: a negative difference is shown", func(t *testing.T) {
		// 1M written at the standard rate and nothing read: 3.75 against 3.
		ce, _ := figures(t, "oneshot", rec("ce_b1", "oneshot", periodRecord{cw: million, out: million, rep: true, cost: 18.75}))
		assertValue(t, 3.75, ce.InputCost.Value, "input cost")
		assertValue(t, 3, ce.InputCostUncachedEstimate.Value, "uncached")
		assertValue(t, -0.75, ce.DifferenceEstimate.Value, "caching cost more here")
		assertValue(t, 3.75, ce.EffectiveInputPer1M.Value, "above the input rate")
	})

	t.Run("a reported zero is a known count", func(t *testing.T) {
		ce, _ := figures(t, "zero", rec("ce_c1", "zero", periodRecord{in: million, out: million, rep: true, cost: 18}))
		assertValue(t, 3, ce.InputCost.Value, "input cost")
		assertValue(t, 3, ce.InputCostUncachedEstimate.Value, "nothing cached: the same amount")
		assertValue(t, 0, ce.DifferenceEstimate.Value, "a measured zero")
	})

	t.Run("a missing cache count is not a zero", func(t *testing.T) {
		ce, _ := figures(t, "missing", rec("ce_c2", "missing", periodRecord{in: million, out: million, cost: 18}))
		assertValue(t, 3, ce.InputCost.Value, "the input cost stays available")
		unavailable(t, ce.InputCostUncachedEstimate, economics.UnavailableCacheCountsUnknown)
		unavailable(t, ce.DifferenceEstimate, economics.UnavailableCacheCountsUnknown)
		unavailable(t, ce.EffectiveInputPer1M, economics.UnavailableCacheCountsUnknown)
		assert.Equal(t, CacheCoverage{RecordsWithUsage: 1, RecordsIncluded: 1, CacheCountUnknown: 1}, ce.Coverage)
	})

	t.Run("cache tokens priced at the input rate are no basis for an estimate", func(t *testing.T) {
		// No cache rate was recorded: 1M read at the input rate, 3 + 3 = 6.
		ce, _ := figures(t, "fallback", rec("ce_d1", "fallback", periodRecord{in: million, cr: million, out: million, rep: true, rates: noCacheRates, basis: economics.BasisCacheFallback, cost: 21}))
		assertValue(t, 6, ce.InputCost.Value, "as recorded")
		unavailable(t, ce.InputCostUncachedEstimate, economics.UnavailableRatesInsufficient)
		unavailable(t, ce.DifferenceEstimate, economics.UnavailableRatesInsufficient)
		assertValue(t, 3, ce.EffectiveInputPer1M.Value, "6 over 2M tokens")
		assert.Equal(t, 1, ce.Coverage.CacheAtInputRate)
	})

	t.Run("records without rates or with a write estimate are left out, and counted", func(t *testing.T) {
		ce, rep := figures(t, "partial",
			rec("ce_e1", "partial", periodRecord{in: million, cr: million, out: million, rep: true, cost: 18.3}),
			rec("ce_e2", "partial", periodRecord{in: million, out: million, basis: "legacy", cost: 18}),
			rec("ce_e3", "partial", periodRecord{in: million, cw: million, out: million, basis: economics.BasisCacheWriteEstimate, cost: 24}),
		)
		assertValue(t, 3.3, ce.InputCost.Value, "the one record priced from recorded rates")
		assertValue(t, 6, ce.InputCostUncachedEstimate.Value, "2M tokens at the input rate")
		assertValue(t, 2.7, ce.DifferenceEstimate.Value, "difference")
		assert.Equal(t, CacheCoverage{RecordsWithUsage: 3, RecordsIncluded: 1, RatesNotRecorded: 1, CacheWriteEstimated: 1}, ce.Coverage)
		assertAmounts(t, usd(60.3), rep.Current.Receipt.Amounts, "the excluded records keep their amounts in the spend")
	})

	t.Run("no record with recorded rates", func(t *testing.T) {
		ce, _ := figures(t, "old", rec("ce_f1", "old", periodRecord{in: million, out: million, basis: "legacy", cost: 18}))
		for _, r := range []Ratio{ce.InputCost, ce.InputCostUncachedEstimate, ce.DifferenceEstimate, ce.EffectiveInputPer1M} {
			unavailable(t, r, economics.UnavailableRatesInsufficient)
		}
	})

	t.Run("currencies are never combined", func(t *testing.T) {
		ce, _ := figures(t, "fx",
			rec("ce_g1", "fx", periodRecord{in: million, out: million, rep: true, cost: 18}),
			rec("ce_g2", "fx", periodRecord{in: million, out: million, rep: true, cost: 18, currency: "EUR"}),
		)
		for _, r := range []Ratio{ce.InputCost, ce.InputCostUncachedEstimate, ce.DifferenceEstimate, ce.EffectiveInputPer1M} {
			unavailable(t, r, economics.UnavailableNoSingleCurrency)
		}
	})

	t.Run("no usage", func(t *testing.T) {
		ce, _ := figures(t, "idle", rec("ce_h1", "idle", periodRecord{cost: 0.5, basis: economics.BasisEstimateNoUsage}))
		unavailable(t, ce.InputCost, economics.UnavailableZeroDenominator)
		assert.Equal(t, CacheCoverage{}, ce.Coverage)
	})
}
