package economics

// Facts are the recorded fields one classification reads, for one record or
// a group of records identical in all of them.
type Facts struct {
	Kind          RecordKind
	HasModel      bool // execution.model_used is set
	Allowed       bool // policy_decision.allowed
	CacheHit      bool
	DeclaredRetry bool   // retry_attempt present (client-asserted)
	Status        string // evidence status; "failed" and "unknown" matter here
	PricingBasis  string // execution.pricing_basis, "" when absent
	PricingKnown  bool   // execution.pricing_known
	HasUsage      bool   // any provider-reported token count > 0
	Charged       bool   // execution.cost != 0
	Rates         RatesState
}

// RatesState says what execution.pricing_rates records.
type RatesState int

// Rates states.
const (
	// RatesNotRecorded: no applied rates (records before #583, estimates).
	RatesNotRecorded RatesState = iota
	// RatesZero: every applied rate is zero, a provider declared free.
	RatesZero
	// RatesNonZero: at least one applied rate is above zero.
	RatesNonZero
)

// Classification places one record in every record dimension of the
// vocabulary. The dimensions are independent: a failed provider attempt is
// estimated, not_recorded for pricing and settled at once.
type Classification struct {
	Source     CostSource      `json:"cost_source"`
	Pricing    Pricing         `json:"pricing"`
	Settlement Settlement      `json:"settlement"`
	Outcome    AttemptOutcome  `json:"attempt_outcome"`
	Sequence   AttemptSequence `json:"attempt_sequence"`
}

// Evidence statuses this classifier reads (evidence.StatusFailed,
// evidence.StatusUnknown; the evidence package proves they agree).
const (
	statusFailed  = "failed"
	statusUnknown = "unknown"
)

// Classify is THE financial classification of recorded evidence. Every
// projection that splits amounts by source, pricing, settlement or outcome
// calls it; the evidence store's SQL predicates are derived from the same
// rules and tested against it.
func Classify(f Facts) Classification {
	return Classification{
		Source:     sourceOf(f),
		Pricing:    pricingOf(f),
		Settlement: settlementOf(f),
		Outcome:    outcomeOf(f),
		Sequence:   sequenceOf(f),
	}
}

// sourceOf: the recorded pricing basis decides first. pricing_known is false
// on booked estimates and failed attempts too, so it alone never means
// unpriced (the v1.18 unpriced_records count read it alone).
func sourceOf(f Facts) CostSource {
	switch {
	case f.CacheHit, f.PricingBasis == BasisAwaitingSettlement, !f.Charged && !f.HasUsage:
		// Nothing charged and nothing consumed. A refusal of an unknown model
		// keeps default_estimate but spent nothing: not unpriced usage.
		return SourceNoCharge
	case f.PricingBasis == BasisDefaultEstimate:
		return SourceUnpriced
	case isEstimateBasis(f.PricingBasis):
		return SourceEstimated
	case f.Kind == KindProviderAttempt && f.Charged:
		return SourceEstimated
	case f.PricingKnown && f.HasUsage:
		return SourceCalculatedFromUsage
	case !f.HasUsage:
		return SourceEstimated
	default:
		// Usage reported without a known price and no basis that explains
		// an amount (records before #196, a late reconciliation of an
		// unknown model): not a price of those tokens.
		return SourceUnpriced
	}
}

// IsUnpricedModelCall reports whether a record is an allowed model call no
// pricing-table price applied to, so amounts over its scope may understate
// spend. It is the predicate behind a receipt's and a period report's
// unpriced_usage reason. Pending decisions, booked estimates,
// failed attempts and cache answers are not unpriced calls, although all of
// them record pricing_known false.
func IsUnpricedModelCall(f Facts) bool {
	return f.Kind == KindModelRequest && f.Allowed && f.HasModel && pricingOf(f) == PricingUnpriced
}

// CostUnknown reports whether a cost of zero stands for a model call that ran
// and had no price, rather than for one that cost nothing. currency is the one
// of the record: a run that never reached a priced step records none.
func CostUnknown(f Facts, currency string) bool {
	return !f.Charged && f.Status != statusFailed && IsUnpricedModelCall(f) && (f.HasUsage || currency != "")
}

func pricingOf(f Facts) Pricing {
	switch {
	case f.CacheHit, f.PricingBasis == BasisAwaitingSettlement:
		return PricingNotApplicable
	case f.PricingBasis == BasisDefaultEstimate:
		return PricingUnpriced
	case CacheWriteEstimated(f.PricingBasis):
		// An estimated amount is the stronger statement about a price; a
		// record that also priced cache tokens at the input rate says so in
		// its recorded basis.
		return PricingCacheWriteEstimate
	case f.PricingBasis == BasisCacheFallback:
		return PricingCacheAtInputRate
	case f.PricingKnown && f.HasUsage && !f.Charged && f.PricingBasis != BasisLateReconciliation && f.Rates != RatesNonZero:
		// Free inference: zero rates recorded, or (before rates were
		// recorded) a known price that charged nothing for real usage. A
		// late reconciliation charging nothing is a zero adjustment of a
		// booked estimate, priced at real rates: never "free".
		return PricingExplicitZeroCost
	case f.PricingKnown:
		return PricingPriced
	case isEstimateBasis(f.PricingBasis), f.Kind != KindModelRequest:
		// A booked estimate, a failed attempt or a non-model record does not
		// record whether a table price applied.
		return PricingNotRecorded
	default:
		// pricing_known false with no basis that explains it: no table price
		// applied (an unknown model, or a record before #196).
		return PricingUnpriced
	}
}

func settlementOf(f Facts) Settlement {
	switch {
	case f.PricingBasis == BasisAwaitingSettlement:
		return SettlementPending
	case f.PricingBasis == BasisLateReconciliation:
		return SettlementAdjustment
	case sourceOf(f) == SourceNoCharge:
		return SettlementNotApplicable
	default:
		return SettlementSettled
	}
}

func outcomeOf(f Facts) AttemptOutcome {
	switch {
	case f.Kind == KindToolCall, f.Kind == KindOther:
		return OutcomeNotApplicable
	case f.Kind == KindProviderAttempt:
		return OutcomeFailed
	case f.CacheHit:
		return OutcomeServedFromCache
	case !f.Allowed:
		return OutcomeRefused
	case f.PricingBasis == BasisAwaitingSettlement:
		return OutcomeDelegated
	case f.PricingBasis == BasisEstimateUnsettled, f.Status == statusUnknown:
		return OutcomeNotObserved
	case f.Status == statusFailed:
		return OutcomeFailed
	default:
		return OutcomeAnswered
	}
}

// isEstimateBasis: a recorded basis under which the amount is a booked
// estimate, whatever pricing_known says.
// CacheAtInputRate reports whether a recorded basis says cache tokens were
// priced at the input rate because the pricing declared no cache rate.
func CacheAtInputRate(basis string) bool {
	return basis == BasisCacheFallback || basis == BasisCacheFallbackWriteEstimate
}

// CacheWriteEstimated reports whether a recorded basis says the cache-write
// amount is an estimate: the recorded cost is then not its tokens at the
// recorded rates.
func CacheWriteEstimated(basis string) bool {
	return basis == BasisCacheWriteEstimate || basis == BasisCacheFallbackWriteEstimate
}

func isEstimateBasis(basis string) bool {
	return basis == BasisEstimateNoUsage || basis == BasisEstimateUnsettled || basis == BasisPricingUnrecovered
}

// ProvenanceOf states which pricing identity a record's amount is bound to,
// from its recorded execution.pricing_revision and pricing_digest.
func ProvenanceOf(revision, digest string) PricingProvenance {
	switch {
	case digest == "":
		return ProvenanceUnknown
	case revision == "":
		return ProvenanceDigestOnly
	default:
		return ProvenanceRevisionRecorded
	}
}

func sequenceOf(f Facts) AttemptSequence {
	if f.DeclaredRetry {
		return SequenceDeclaredRetry
	}
	return SequenceInitial
}
