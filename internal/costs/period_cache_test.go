package costs

import (
	"fmt"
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
		r.id, r.agent, r.provider = id, agent, "anthropic"
		if r.at.IsZero() {
			r.at = at
		}
		if r.model == "" {
			r.model = "claude"
		}
		if r.rates == nil && r.basis != "legacy" && r.basis != economics.BasisDefaultEstimate {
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
		// Cache-read share: 10M read of 1M fresh + 10M read + 2M written.
		// The extended million is a part of the 2M written, counted once,
		// and the writes are input tokens: never 10/11.
		assertValue(t, 10.0/13, rep.Current.CacheReadShare.Value, "cache-read share of all input tokens")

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
		// 6 over 2M tokens is 3, the input rate: derived from a fallback
		// price it would read as a cache that achieved nothing.
		unavailable(t, ce.EffectiveInputPer1M, economics.UnavailableRatesInsufficient)
		assert.Equal(t, CacheCoverage{RecordsWithUsage: 1, RecordsIncluded: 1, CacheAtInputRate: 1}, ce.Coverage)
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

	t.Run("coverage is stated per model", func(t *testing.T) {
		// Two models with ten calls each. One has recorded rates on a single
		// call; both have an input cost, and only the coverage tells them
		// apart.
		recs := []periodRecord{rec("ce_m0", "cover", periodRecord{model: "thin", in: million, out: million, rep: true, cost: 18})}
		for i := 1; i < 10; i++ {
			recs = append(recs, rec(fmt.Sprintf("ce_m%d", i), "cover", periodRecord{model: "thin", in: million, out: million, basis: "legacy", cost: 18}))
		}
		for i := 0; i < 10; i++ {
			recs = append(recs, rec(fmt.Sprintf("ce_n%d", i), "cover", periodRecord{model: "full", in: million, out: million, rep: true, cost: 18}))
		}
		ce, rep := figures(t, "cover", recs...)
		assert.Equal(t, CacheCoverage{RecordsWithUsage: 20, RecordsIncluded: 11, RatesNotRecorded: 9}, ce.Coverage)
		assertValue(t, 33, ce.InputCost.Value, "eleven included calls of 1M tokens at 3")
		byModel := rep.Current.CacheEconomicsByModel
		require.Len(t, byModel, 2)
		assert.Equal(t, "full", byModel[0].Model)
		assert.Equal(t, CacheCoverage{RecordsWithUsage: 10, RecordsIncluded: 10}, byModel[0].Coverage)
		assertValue(t, 30, byModel[0].InputCost.Value, "full")
		assert.Equal(t, "thin", byModel[1].Model)
		assert.Equal(t, CacheCoverage{RecordsWithUsage: 10, RecordsIncluded: 1, RatesNotRecorded: 9}, byModel[1].Coverage)
		assertValue(t, 3, byModel[1].InputCost.Value, "thin: one call of ten")
	})

	t.Run("a delegated request settled in a later period", func(t *testing.T) {
		// Decided on 5 March (previous period) without usage; settled on
		// 10 March with 1M fresh, 2M read, 1M output:
		// input cost 3 + 2×0.30 = 3.60, output 15, recorded 18.60;
		// uncached 3M × 3 = 9; difference 5.40; effective 3.60 / 3.
		ce, rep := figures(t, "late",
			rec("ce_l1", "late", periodRecord{at: utc(3, 5, 10), basis: economics.BasisAwaitingSettlement, corr: "corr_late"}),
			rec("ce_l1_s", "late", periodRecord{typ: evidence.InvocationTypeSettlement, corr: "corr_late", in: million, cr: 2 * million, out: million, rep: true, cost: 18.6}),
		)
		assert.Equal(t, 1, rep.Current.Settlement.CarriedIn)
		assertValue(t, 3.6, ce.InputCost.Value, "the usage is in the period of the settlement record, as its amount is")
		assertValue(t, 9, ce.InputCostUncachedEstimate.Value, "uncached")
		assertValue(t, 5.4, ce.DifferenceEstimate.Value, "difference")
		assertValue(t, 1.2, ce.EffectiveInputPer1M.Value, "effective")
		assert.Equal(t, CacheCoverage{RecordsWithUsage: 1, RecordsIncluded: 1}, ce.Coverage)
		assertAmounts(t, usd(*ce.InputCost.Value+15), rep.Current.Receipt.Amounts, "input cost plus output cost is the recorded cost")
		// The period of the decision holds neither the usage nor the amount.
		assert.Equal(t, CacheCoverage{}, rep.Previous.CacheEconomics.Coverage)
		unavailable(t, rep.Previous.CacheEconomics.InputCost, economics.UnavailableZeroDenominator)
		assert.Empty(t, rep.Previous.Receipt.Amounts)
	})

	t.Run("a delegated request not settled yet", func(t *testing.T) {
		ce, rep := figures(t, "pending", rec("ce_p1", "pending", periodRecord{basis: economics.BasisAwaitingSettlement, corr: "corr_pending"}))
		assert.Equal(t, 1, rep.Current.Settlement.Pending)
		assert.Equal(t, CacheCoverage{}, ce.Coverage, "no usage is known before settlement")
		unavailable(t, ce.InputCost, economics.UnavailableZeroDenominator)
		assert.Equal(t, 1, gapCodes(t, rep.Current.Receipt)[economics.IncompletePendingSettlement])
	})

	t.Run("each record at the rates recorded with it", func(t *testing.T) {
		// The same model before and after a price change, 1M fresh and 1M
		// read each: 3 + 0.30 and 6 + 0.60 = 9.90; uncached 2M×3 + 2M×6 =
		// 18; difference 8.10; effective 9.90 / 4.
		raised := &evidence.PricingRates{InputPer1M: 6, OutputPer1M: 30, CacheReadPer1M: 0.6, CacheWritePer1M: 7.5}
		ce, rep := figures(t, "reprice",
			rec("ce_r1", "reprice", periodRecord{in: million, cr: million, rep: true, cost: 3.3}),
			rec("ce_r2", "reprice", periodRecord{in: million, cr: million, rep: true, rates: raised, cost: 6.6}),
		)
		assertValue(t, 9.9, ce.InputCost.Value, "input cost")
		assertValue(t, 18, ce.InputCostUncachedEstimate.Value, "uncached, never 4M at one rate")
		assertValue(t, 8.1, ce.DifferenceEstimate.Value, "difference")
		assertValue(t, 2.475, ce.EffectiveInputPer1M.Value, "effective")
		assertAmounts(t, usd(*ce.InputCost.Value), rep.Current.Receipt.Amounts, "no output: the input cost is the recorded cost")
	})

	t.Run("usage without a price is left out, and the receipt says so", func(t *testing.T) {
		ce, rep := figures(t, "unpriced",
			rec("ce_u1", "unpriced", periodRecord{in: million, out: million, rep: true, cost: 18}),
			rec("ce_u2", "unpriced", periodRecord{in: million, out: million, rep: true, basis: economics.BasisDefaultEstimate}),
		)
		assertValue(t, 3, ce.InputCost.Value, "the priced call")
		assert.Equal(t, CacheCoverage{RecordsWithUsage: 2, RecordsIncluded: 1, RatesNotRecorded: 1}, ce.Coverage)
		assert.Equal(t, 1, gapCodes(t, rep.Current.Receipt)[economics.IncompleteUnpricedUsage])
	})

	t.Run("a cache fallback together with a write estimate", func(t *testing.T) {
		// No read rate, retention class unknown: 1M read at 3 and 1M written
		// at the extended 6 were recorded as 9. Neither part is its tokens
		// at a recorded cache rate, so nothing is derived from the record.
		noRead := &evidence.PricingRates{InputPer1M: 3, OutputPer1M: 15, CacheWritePer1M: 3.75, CacheWriteExtendedPer1M: 6}
		ce, rep := figures(t, "both", rec("ce_x1", "both", periodRecord{cr: million, cw: million, rates: noRead, basis: economics.BasisCacheFallbackWriteEstimate, cost: 9}))
		assert.Equal(t, CacheCoverage{RecordsWithUsage: 1, CacheWriteEstimated: 1}, ce.Coverage)
		for _, r := range []Ratio{ce.InputCost, ce.InputCostUncachedEstimate, ce.DifferenceEstimate, ce.EffectiveInputPer1M} {
			unavailable(t, r, economics.UnavailableRatesInsufficient)
		}
		assertAmounts(t, usd(9), rep.Current.Receipt.Amounts, "the recorded amount stays in the spend")
		assert.Equal(t, 1, gapCodes(t, rep.Current.Receipt)[economics.IncompleteCacheWriteEstimate])
	})

	t.Run("a charge without usable usage is not an input cost", func(t *testing.T) {
		// The provider's usage was missing or invalid: the estimate was
		// booked (0.50) and no token count. The figures cover the one call
		// with usage; the spend holds both.
		ce, rep := figures(t, "nousage",
			rec("ce_y1", "nousage", periodRecord{in: million, out: million, rep: true, cost: 18}),
			rec("ce_y2", "nousage", periodRecord{cost: 0.5, basis: economics.BasisEstimateNoUsage}),
		)
		assertValue(t, 3, ce.InputCost.Value, "input cost")
		assert.Equal(t, CacheCoverage{RecordsWithUsage: 1, RecordsIncluded: 1}, ce.Coverage)
		assertAmounts(t, usd(*ce.InputCost.Value+15+0.5), rep.Current.Receipt.Amounts, "input, output and the booked estimate are the recorded cost")
		assert.Equal(t, 1, rep.Current.Receipt.Tokens.RecordsCostWithoutUsage)
	})

	t.Run("rates of the highest prompt tier are an upper estimate", func(t *testing.T) {
		// 1M fresh at 10 and 1M read at 1: 11 against 20 uncached. All of
		// it at the model's highest tier, and counted as such.
		tiered := &evidence.PricingRates{InputPer1M: 10, OutputPer1M: 45, CacheReadPer1M: 1, HighestPromptTier: true}
		ce, rep := figures(t, "tier", rec("ce_t1", "tier", periodRecord{in: million, cr: million, rep: true, rates: tiered, cost: 11}))
		assertValue(t, 11, ce.InputCost.Value, "input cost")
		assertValue(t, 9, ce.DifferenceEstimate.Value, "difference")
		assert.Equal(t, CacheCoverage{RecordsWithUsage: 1, RecordsIncluded: 1, PromptTierEstimated: 1}, ce.Coverage)
		assert.Equal(t, 1, gapCodes(t, rep.Current.Receipt)[economics.IncompletePromptTierEstimate])
	})

	t.Run("no usage", func(t *testing.T) {
		ce, _ := figures(t, "idle", rec("ce_h1", "idle", periodRecord{cost: 0.5, basis: economics.BasisEstimateNoUsage}))
		unavailable(t, ce.InputCost, economics.UnavailableZeroDenominator)
		assert.Equal(t, CacheCoverage{}, ce.Coverage)
	})
}
