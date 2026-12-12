package economics

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestClassify_IndependentDimensions (#583, D25/D28): each recorded shape
// lands in exactly one value per dimension, and the dimensions do not encode
// each other.
func TestClassify_IndependentDimensions(t *testing.T) {
	req := Facts{Kind: KindModelRequest, Allowed: true}
	with := func(f Facts, mut func(*Facts)) Facts { mut(&f); return f }
	for name, tc := range map[string]struct {
		f    Facts
		want Classification
	}{
		"priced from reported usage": {
			with(req, func(f *Facts) { f.PricingBasis, f.PricingKnown, f.HasUsage, f.Charged = BasisTable, true, true, true }),
			Classification{SourceCalculatedFromUsage, PricingPriced, SettlementSettled, OutcomeAnswered, SequenceInitial},
		},
		"cache tokens at the input rate": {
			with(req, func(f *Facts) {
				f.PricingBasis, f.PricingKnown, f.HasUsage, f.Charged = BasisCacheFallback, true, true, true
			}),
			Classification{SourceCalculatedFromUsage, PricingCacheAtInputRate, SettlementSettled, OutcomeAnswered, SequenceInitial},
		},
		"cache writes priced as an estimate": {
			with(req, func(f *Facts) {
				f.PricingBasis, f.PricingKnown, f.HasUsage, f.Charged = BasisCacheWriteEstimate, true, true, true
			}),
			Classification{SourceCalculatedFromUsage, PricingCacheWriteEstimate, SettlementSettled, OutcomeAnswered, SequenceInitial},
		},
		"cache tokens at the input rate and cache writes priced as an estimate": {
			with(req, func(f *Facts) {
				f.PricingBasis, f.PricingKnown, f.HasUsage, f.Charged = BasisCacheFallbackWriteEstimate, true, true, true
			}),
			Classification{SourceCalculatedFromUsage, PricingCacheWriteEstimate, SettlementSettled, OutcomeAnswered, SequenceInitial},
		},
		"explicit zero-cost provider": {
			with(req, func(f *Facts) { f.PricingBasis, f.PricingKnown, f.HasUsage = BasisTable, true, true }),
			Classification{SourceCalculatedFromUsage, PricingExplicitZeroCost, SettlementSettled, OutcomeAnswered, SequenceInitial},
		},
		"unknown model answered": {
			with(req, func(f *Facts) { f.PricingBasis, f.HasUsage, f.Charged = BasisDefaultEstimate, true, true }),
			Classification{SourceUnpriced, PricingUnpriced, SettlementSettled, OutcomeAnswered, SequenceInitial},
		},
		"unknown model refused before dispatch (pricing_unavailable)": {
			with(req, func(f *Facts) { f.Allowed, f.PricingBasis = false, BasisDefaultEstimate }),
			Classification{SourceNoCharge, PricingUnpriced, SettlementNotApplicable, OutcomeRefused, SequenceInitial},
		},
		"failed provider attempt booked at its estimate": {
			Facts{Kind: KindProviderAttempt, Allowed: true, Charged: true},
			Classification{SourceEstimated, PricingNotRecorded, SettlementSettled, OutcomeFailed, SequenceInitial},
		},
		"failed provider attempt never dispatched": {
			Facts{Kind: KindProviderAttempt, Allowed: true},
			Classification{SourceNoCharge, PricingNotRecorded, SettlementNotApplicable, OutcomeFailed, SequenceInitial},
		},
		"declared retry priced from usage": {
			with(req, func(f *Facts) {
				f.DeclaredRetry, f.PricingBasis, f.PricingKnown, f.HasUsage, f.Charged = true, BasisTable, true, true, true
			}),
			Classification{SourceCalculatedFromUsage, PricingPriced, SettlementSettled, OutcomeAnswered, SequenceDeclaredRetry},
		},
		"delegated decision awaiting settlement": {
			with(req, func(f *Facts) { f.PricingBasis = BasisAwaitingSettlement }),
			Classification{SourceNoCharge, PricingNotApplicable, SettlementPending, OutcomeDelegated, SequenceInitial},
		},
		"settlement without usage books the estimate": {
			with(req, func(f *Facts) { f.PricingBasis, f.Charged = BasisEstimateNoUsage, true }),
			Classification{SourceEstimated, PricingNotRecorded, SettlementSettled, OutcomeAnswered, SequenceInitial},
		},
		"settlement never observed books the estimate": {
			with(req, func(f *Facts) { f.PricingBasis, f.Charged, f.Status = BasisEstimateUnsettled, true, statusUnknown }),
			Classification{SourceEstimated, PricingNotRecorded, SettlementSettled, OutcomeNotObserved, SequenceInitial},
		},
		"late reconciliation of a priced model": {
			with(req, func(f *Facts) {
				f.PricingBasis, f.PricingKnown, f.HasUsage, f.Charged, f.Rates = BasisLateReconciliation, true, true, true, RatesNonZero
			}),
			Classification{SourceCalculatedFromUsage, PricingPriced, SettlementAdjustment, OutcomeAnswered, SequenceInitial},
		},
		"zero late reconciliation is a zero adjustment, not free inference": {
			with(req, func(f *Facts) {
				f.PricingBasis, f.PricingKnown, f.HasUsage, f.Rates = BasisLateReconciliation, true, true, RatesNonZero
			}),
			Classification{SourceCalculatedFromUsage, PricingPriced, SettlementAdjustment, OutcomeAnswered, SequenceInitial},
		},
		"zero late reconciliation without recorded rates is still not free": {
			with(req, func(f *Facts) { f.PricingBasis, f.PricingKnown, f.HasUsage = BasisLateReconciliation, true, true }),
			Classification{SourceCalculatedFromUsage, PricingPriced, SettlementAdjustment, OutcomeAnswered, SequenceInitial},
		},
		"late reconciliation of an unknown model": {
			with(req, func(f *Facts) { f.PricingBasis, f.HasUsage, f.Charged = BasisLateReconciliation, true, true }),
			Classification{SourceUnpriced, PricingUnpriced, SettlementAdjustment, OutcomeAnswered, SequenceInitial},
		},
		"free inference with zero rates recorded": {
			with(req, func(f *Facts) {
				f.PricingBasis, f.PricingKnown, f.HasUsage, f.Rates = BasisTable, true, true, RatesZero
			}),
			Classification{SourceCalculatedFromUsage, PricingExplicitZeroCost, SettlementSettled, OutcomeAnswered, SequenceInitial},
		},
		"zero amount at non-zero rates is not free": {
			with(req, func(f *Facts) {
				f.PricingBasis, f.PricingKnown, f.HasUsage, f.Rates = BasisTable, true, true, RatesNonZero
			}),
			Classification{SourceCalculatedFromUsage, PricingPriced, SettlementSettled, OutcomeAnswered, SequenceInitial},
		},
		"usage observed, admission pricing unrecoverable": {
			with(req, func(f *Facts) { f.PricingBasis, f.HasUsage, f.Charged = BasisPricingUnrecovered, true, true }),
			Classification{SourceEstimated, PricingNotRecorded, SettlementSettled, OutcomeAnswered, SequenceInitial},
		},
		"served from cache": {
			with(req, func(f *Facts) { f.CacheHit = true }),
			Classification{SourceNoCharge, PricingNotApplicable, SettlementNotApplicable, OutcomeServedFromCache, SequenceInitial},
		},
		"refused after the provider answered keeps the charge": {
			with(req, func(f *Facts) {
				f.Allowed, f.PricingBasis, f.PricingKnown, f.HasUsage, f.Charged = false, BasisTable, true, true, true
			}),
			Classification{SourceCalculatedFromUsage, PricingPriced, SettlementSettled, OutcomeRefused, SequenceInitial},
		},
		"provider error recorded on the request without pricing": {
			with(req, func(f *Facts) { f.Status = statusFailed }),
			Classification{SourceNoCharge, PricingUnpriced, SettlementNotApplicable, OutcomeFailed, SequenceInitial},
		},
		"record before pricing provenance with usage": {
			with(req, func(f *Facts) { f.HasUsage, f.Charged = true, true }),
			Classification{SourceUnpriced, PricingUnpriced, SettlementSettled, OutcomeAnswered, SequenceInitial},
		},
		"tool call with a cost": {
			Facts{Kind: KindToolCall, Allowed: true, Charged: true},
			Classification{SourceEstimated, PricingNotRecorded, SettlementSettled, OutcomeNotApplicable, SequenceInitial},
		},
	} {
		assert.Equal(t, tc.want, Classify(tc.f), name)
	}
}

// TestClassify_PricingKnownFalseIsNotUnpricedByItself: the v1.18 unpriced
// count read pricing_known alone; estimates, failed attempts, pending
// decisions and cache answers all carry it false and are not unpriced calls.
func TestClassify_PricingKnownFalseIsNotUnpricedByItself(t *testing.T) {
	call := Facts{Kind: KindModelRequest, HasModel: true, Allowed: true}
	with := func(mut func(*Facts)) Facts { f := call; mut(&f); return f }
	for name, f := range map[string]Facts{
		"pending decision":   with(func(f *Facts) { f.PricingBasis = BasisAwaitingSettlement }),
		"estimate no usage":  with(func(f *Facts) { f.PricingBasis, f.Charged = BasisEstimateNoUsage, true }),
		"estimate unsettled": with(func(f *Facts) { f.PricingBasis, f.Charged = BasisEstimateUnsettled, true }),
		"pricing unrecoverable": with(func(f *Facts) {
			f.PricingBasis, f.Charged, f.HasUsage = BasisPricingUnrecovered, true, true
		}),
		"failed attempt": with(func(f *Facts) { f.Kind, f.Charged = KindProviderAttempt, true }),
		"cache answer":   with(func(f *Facts) { f.CacheHit = true }),
		"refused":        with(func(f *Facts) { f.Allowed, f.PricingBasis = false, BasisDefaultEstimate }),
		"tool call":      with(func(f *Facts) { f.Kind, f.HasModel = KindToolCall, false }),
	} {
		assert.False(t, f.PricingKnown, name)
		assert.False(t, IsUnpricedModelCall(f), name)
	}
	for name, f := range map[string]Facts{
		"unknown model answered":       with(func(f *Facts) { f.PricingBasis, f.HasUsage, f.Charged = BasisDefaultEstimate, true, true }),
		"no basis, nothing recorded":   call,
		"late reconciliation, unknown": with(func(f *Facts) { f.PricingBasis, f.HasUsage, f.Charged = BasisLateReconciliation, true, true }),
	} {
		assert.True(t, IsUnpricedModelCall(f), name)
	}
}

// TestClassify_EveryValueIsDefined: whatever the facts, every dimension's
// value is a term of the vocabulary.
func TestClassify_EveryValueIsDefined(t *testing.T) {
	defined := goTerms()
	in := func(dim, v string) bool {
		for _, d := range defined[dim] {
			if d == v {
				return true
			}
		}
		return false
	}
	bases := append([]string{"", "something_new"}, defined["recorded_pricing_basis"]...)
	for _, kind := range []RecordKind{KindModelRequest, KindProviderAttempt, KindToolCall, KindOther} {
		for _, basis := range bases {
			for _, status := range []string{"", statusFailed, statusUnknown} {
				for bits := 0; bits < 32; bits++ {
					f := Facts{
						Kind: kind, PricingBasis: basis, Status: status,
						Allowed: bits&1 != 0, CacheHit: bits&2 != 0, PricingKnown: bits&4 != 0, HasUsage: bits&8 != 0, Charged: bits&16 != 0,
					}
					c := Classify(f)
					assert.True(t, in("cost_source", string(c.Source)), "%+v", f)
					assert.True(t, in("pricing", string(c.Pricing)), "%+v", f)
					assert.True(t, in("settlement", string(c.Settlement)), "%+v", f)
					assert.True(t, in("attempt_outcome", string(c.Outcome)), "%+v", f)
					assert.NotEqual(t, SourceInvoiceConfirmed, c.Source, "never emitted (D30)")
					if f.Charged && c.Source == SourceNoCharge {
						assert.True(t, f.CacheHit || f.PricingBasis == BasisAwaitingSettlement, "a charged record is no_charge only when the ledger says so: %+v", f)
					}
				}
			}
		}
	}
}
