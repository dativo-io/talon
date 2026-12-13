package costs

import (
	"sort"

	"github.com/dativo-io/talon/internal/economics"
	"github.com/dativo-io/talon/internal/evidence"
)

// CacheEconomics is the input side of a scope's recorded cost (#584): what
// its input tokens cost at the rates recorded with them, and what the same
// tokens would have cost at the recorded fresh-input rate. The second is a
// price-list estimate, not a measured baseline, and the difference is not a
// saving: it is negative when cache writes cost more than the reads
// returned. Every figure is a sum of tokens × recorded rate over the
// included records; no record is repriced and no rate is reconstructed.
type CacheEconomics struct {
	// InputCost: fresh, cache-read and cache-write tokens at their recorded
	// rates, over the included records.
	InputCost Ratio `json:"input_cost"`
	// InputCostUncachedEstimate: the same tokens at the recorded fresh-input
	// rate. Absent unless every included record has a known cache count and
	// none had its cache tokens priced at the input rate.
	InputCostUncachedEstimate Ratio `json:"input_cost_uncached_estimate"`
	// DifferenceEstimate: the estimate minus InputCost. May be negative.
	DifferenceEstimate Ratio `json:"difference_estimate"`
	// EffectiveInputPer1M: InputCost per million input tokens of any kind.
	// Absent when a cache count is unknown, and when cache tokens were
	// priced at the input rate: that amount is a recorded fallback, and a
	// rate derived from it would read as what caching achieved.
	EffectiveInputPer1M Ratio         `json:"effective_input_per_1m"`
	Coverage            CacheCoverage `json:"coverage"`
}

// ModelCacheEconomics is CacheEconomics of one provider and model.
type ModelCacheEconomics struct {
	Provider string `json:"provider"`
	Model    string `json:"model"`
	CacheEconomics
}

// CacheCoverage says which records the figures were computed over. Excluded
// records keep their recorded amounts in the scope's spend.
type CacheCoverage struct {
	// RecordsWithUsage is the receipt's tokens.records_with_usage.
	RecordsWithUsage int `json:"records_with_usage"`
	RecordsIncluded  int `json:"records_included"`
	// Excluded: no rates recorded with the record, or a cache-write amount
	// that is an estimate and so is not its tokens at the recorded rates.
	RatesNotRecorded    int `json:"records_rates_not_recorded"`
	CacheWriteEstimated int `json:"records_cache_write_estimated"`
	// Excluded: settlement adjustments (late reconciliations). Their amount
	// is the increment over an estimate booked earlier, which can be zero,
	// while their usage describes the whole execution: their tokens at the
	// recorded rates are not an amount of the period, and pricing them here
	// would present the whole execution's input cost as period spend.
	SettlementAdjustment int `json:"records_settlement_adjustment"`
	// Included, but they make the uncached estimate and the effective rate
	// unavailable.
	CacheCountUnknown int `json:"records_cache_count_unknown"`
	CacheAtInputRate  int `json:"records_cache_at_input_rate"`
	// Included at rates recorded as the model's highest prompt-length tier:
	// every amount they enter is an upper estimate (#584, D88).
	PromptTierEstimated int `json:"records_prompt_tier_estimated"`
}

// cacheAcc accumulates the cache economics of one scope or one model.
type cacheAcc struct {
	cov                 CacheCoverage
	currencies          map[string]bool
	inputCost, uncached float64
	inputTokens         int64
}

func (a *cacheAcc) add(g *evidence.EconomicsGroup) {
	if !g.HasUsage {
		return
	}
	a.cov.RecordsWithUsage += g.Records
	switch {
	case g.PricingBasis == economics.BasisLateReconciliation:
		a.cov.SettlementAdjustment += g.Records
		return
	case g.Rates == economics.RatesNotRecorded:
		a.cov.RatesNotRecorded += g.Records
		return
	case economics.CacheWriteEstimated(g.PricingBasis):
		a.cov.CacheWriteEstimated += g.Records
		return
	}
	a.cov.RecordsIncluded += g.Records
	if a.currencies == nil {
		a.currencies = map[string]bool{}
	}
	a.currencies[g.Currency] = true
	all := g.Input + g.CacheRead + g.CacheWrite
	a.inputTokens += all
	a.inputCost += atRates(g.AppliedRates, mixOf(g.Input, g.CacheRead, g.CacheWrite, g.CacheWriteExtended, 0))
	a.uncached += atRates(evidence.PricingRates{InputPer1M: g.AppliedRates.InputPer1M}, mixOf(all, 0, 0, 0, 0))
	if !g.HasCacheCount {
		a.cov.CacheCountUnknown += g.Records
	}
	if economics.CacheAtInputRate(g.PricingBasis) {
		a.cov.CacheAtInputRate += g.Records
	}
	if g.HighestPromptTier {
		a.cov.PromptTierEstimated += g.Records
	}
}

func (a *cacheAcc) result() CacheEconomics {
	out := CacheEconomics{Coverage: a.cov}
	var base []economics.Unavailable
	currency := ""
	switch {
	case a.cov.RecordsWithUsage == 0,
		a.cov.RecordsIncluded == 0 && a.cov.RatesNotRecorded+a.cov.CacheWriteEstimated == 0:
		// No record to compute over: none with usage, or only settlement
		// adjustments, whose amounts are not their tokens' cost.
		base = append(base, economics.UnavailableZeroDenominator)
	case a.cov.RecordsIncluded == 0:
		base = append(base, economics.UnavailableRatesInsufficient)
	case len(a.currencies) != 1 || a.currencies[""]:
		base = append(base, economics.UnavailableNoSingleCurrency)
	default:
		for c := range a.currencies {
			currency = c
		}
	}
	estimate := append([]economics.Unavailable{}, base...)
	effective := append([]economics.Unavailable{}, base...)
	if len(base) == 0 {
		if a.cov.CacheCountUnknown > 0 {
			estimate = append(estimate, economics.UnavailableCacheCountsUnknown)
			effective = append(effective, economics.UnavailableCacheCountsUnknown)
		}
		if a.cov.CacheAtInputRate > 0 {
			estimate = append(estimate, economics.UnavailableRatesInsufficient)
			effective = append(effective, economics.UnavailableRatesInsufficient)
		}
		if a.inputTokens == 0 {
			effective = append(effective, economics.UnavailableZeroDenominator)
		}
	}
	amount := func(why []economics.Unavailable, v float64) Ratio {
		if len(why) > 0 {
			return Ratio{Unavailable: why}
		}
		return Ratio{Value: ptr(v), Currency: currency}
	}
	out.InputCost = amount(base, a.inputCost)
	out.InputCostUncachedEstimate = amount(estimate, a.uncached)
	out.DifferenceEstimate = amount(estimate, a.uncached-a.inputCost)
	if len(effective) > 0 {
		out.EffectiveInputPer1M = Ratio{Unavailable: effective}
	} else {
		out.EffectiveInputPer1M = Ratio{Value: ptr(a.inputCost / float64(a.inputTokens) * 1_000_000), Currency: currency}
	}
	return out
}

// cacheEconomics computes the figures of a scope and of each of its models
// from the groups the receipt was assembled from.
func cacheEconomics(groups []evidence.EconomicsGroup) (scope CacheEconomics, byModel []ModelCacheEconomics) {
	var all cacheAcc
	models := map[[2]string]*cacheAcc{}
	for i := range groups {
		g := &groups[i]
		all.add(g)
		key := [2]string{g.Provider, g.Model}
		if models[key] == nil {
			models[key] = &cacheAcc{}
		}
		models[key].add(g)
	}
	byModel = []ModelCacheEconomics{}
	for key, m := range models {
		if m.cov.RecordsWithUsage > 0 {
			byModel = append(byModel, ModelCacheEconomics{Provider: key[0], Model: key[1], CacheEconomics: m.result()})
		}
	}
	sort.Slice(byModel, func(i, j int) bool {
		if byModel[i].Provider != byModel[j].Provider {
			return byModel[i].Provider < byModel[j].Provider
		}
		return byModel[i].Model < byModel[j].Model
	})
	return all.result(), byModel
}
