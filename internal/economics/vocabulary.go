// Package economics holds Talon's financial semantic vocabulary (#583, D25)
// and the one classifier that applies it to recorded evidence.
//
// economics.yaml is the developer-maintained meaning of every term; this
// file is its typed Go form, and vocabulary_test.go fails when the two
// disagree. Every projection that names a cost source, a pricing state, a
// settlement state, an attempt outcome or a completeness reason uses these
// types, so CLI, Console and later reports cannot drift apart. The package
// is a leaf: it imports no Talon package, so the evidence store can derive
// its SQL from the same rules.
package economics

import (
	_ "embed"
	"fmt"

	"gopkg.in/yaml.v3"
)

//go:embed economics.yaml
var vocabularyYAML []byte

// VocabularyVersion is economics.yaml's `version`.
const VocabularyVersion = 1

// RecordKind is what one evidence record is, for accounting.
type RecordKind string

// Record kinds.
const (
	KindModelRequest    RecordKind = "model_request"
	KindProviderAttempt RecordKind = "provider_attempt"
	KindToolCall        RecordKind = "tool_call"
	KindOther           RecordKind = "other"
)

// CostSource is how a recorded amount was derived.
type CostSource string

// Cost sources.
const (
	SourceCalculatedFromUsage CostSource = "calculated_from_reported_usage"
	SourceEstimated           CostSource = "estimated_without_usage"
	SourceInvoiceConfirmed    CostSource = "invoice_confirmed" // defined, never emitted (D30)
	SourceNoCharge            CostSource = "no_charge"
	SourceUnpriced            CostSource = "unpriced"
)

// Pricing is whether a price applied to a record.
type Pricing string

// Pricing states.
const (
	PricingPriced           Pricing = "priced"
	PricingCacheAtInputRate Pricing = "priced_cache_at_input_rate"
	// PricingCacheWriteEstimate: priced, but the cache-write amount is an
	// estimate (recorded basis cache_write_retention_estimate, #584).
	PricingCacheWriteEstimate Pricing = "priced_cache_write_estimate"
	PricingExplicitZeroCost   Pricing = "explicit_zero_cost"
	PricingUnpriced           Pricing = "unpriced"
	PricingNotRecorded        Pricing = "not_recorded"
	PricingNotApplicable      Pricing = "not_applicable"
)

// Settlement is whether a record's amount is final.
type Settlement string

// Settlement states.
const (
	SettlementSettled       Settlement = "settled"
	SettlementPending       Settlement = "pending"
	SettlementAdjustment    Settlement = "adjustment"
	SettlementNotApplicable Settlement = "not_applicable"
)

// AttemptOutcome is what happened to the attempt a record describes.
type AttemptOutcome string

// Attempt outcomes.
const (
	OutcomeAnswered        AttemptOutcome = "answered"
	OutcomeFailed          AttemptOutcome = "failed"
	OutcomeRefused         AttemptOutcome = "refused"
	OutcomeServedFromCache AttemptOutcome = "served_from_cache"
	OutcomeDelegated       AttemptOutcome = "delegated"
	OutcomeNotObserved     AttemptOutcome = "not_observed"
	OutcomeNotApplicable   AttemptOutcome = "not_applicable"
)

// AttemptSequence is whether the caller declared an attempt a retry.
type AttemptSequence string

// Attempt sequences.
const (
	SequenceInitial       AttemptSequence = "initial"
	SequenceDeclaredRetry AttemptSequence = "declared_retry"
)

// Recorded pricing bases: the raw values of execution.pricing_basis. The
// gateway writes these constants; nothing else may define them.
const (
	BasisTable         = "table"
	BasisCacheFallback = "cache_fallback_input_rate"
	// BasisCacheWriteEstimate: priced from the table, but the cache-write
	// amount is an estimate (#584): extended-retention writes at the
	// standard write rate because no extended rate is declared, or writes
	// of an unknown retention class at the highest write rate declared.
	BasisCacheWriteEstimate = "cache_write_retention_estimate"
	// BasisCacheFallbackWriteEstimate: both of the above on one record
	// (#584). Neither outranks the other: a reader that needs one of the
	// two facts asks CacheAtInputRate or CacheWriteEstimated.
	BasisCacheFallbackWriteEstimate = "cache_fallback_and_write_retention_estimate"
	BasisDefaultEstimate            = "default_estimate"
	BasisAwaitingSettlement         = "awaiting_settlement"
	BasisEstimateNoUsage            = "estimate_no_usage"
	BasisEstimateUnsettled          = "estimate_unsettled"
	BasisLateReconciliation         = "late_reconciliation"
	BasisPricingUnrecovered         = "estimate_pricing_unrecoverable"
)

// PricingProvenance is which pricing identity a recorded amount is bound to.
type PricingProvenance string

// Pricing provenance states.
const (
	ProvenanceRevisionRecorded PricingProvenance = "revision_recorded"
	ProvenanceDigestOnly       PricingProvenance = "digest_only"
	ProvenanceUnknown          PricingProvenance = "unknown"
)

// AmountBasis is who stands behind an amount.
type AmountBasis string

// Amount bases.
const (
	AmountTalonCalculated AmountBasis = "talon_calculated"
	AmountProviderBilled  AmountBasis = "provider_billed" // defined, never emitted (D30)
)

// CostCategory is a kind of cost never added to another.
type CostCategory string

// Cost categories. Talon records only CategoryMeteredInference.
const (
	CategoryMeteredInference CostCategory = "metered_inference"
	CategorySubscription     CostCategory = "subscription"
	CategoryInfrastructure   CostCategory = "infrastructure"
	CategoryHypotheticalAPI  CostCategory = "hypothetical_api_equivalent"
	CategoryOffPath          CostCategory = "off_path"
)

// Acceptance is the independent verdict on one economic unit.
type Acceptance string

// Acceptance verdicts.
const (
	AcceptanceAccepted Acceptance = "accepted"
	AcceptanceRejected Acceptance = "rejected"
	AcceptanceUnknown  Acceptance = "unknown"
)

// EconomicUnit is what a cost is divided by.
type EconomicUnit string

// Economic units.
const (
	UnitSession            EconomicUnit = "session"
	UnitApplicationDefined EconomicUnit = "application_defined"
)

// ComparisonClass is what kind of comparison two receipts make.
type ComparisonClass string

// Comparison classes.
const (
	ComparisonObserved   ComparisonClass = "observed_difference"
	ComparisonMatched    ComparisonClass = "matched_workload"
	ComparisonControlled ComparisonClass = "controlled_experiment"
)

// Comparability is whether a comparison's difference is meaningful.
type Comparability string

// Comparability states.
const (
	Comparable    Comparability = "comparable"
	NotComparable Comparability = "not_comparable"
)

// Completeness is why a receipt is not a complete priced measurement.
type Completeness string

// Completeness codes.
const (
	IncompleteNoRecords          Completeness = "no_records"
	IncompleteUnpricedUsage      Completeness = "unpriced_usage"
	IncompleteEstimatedAmounts   Completeness = "estimated_amounts"
	IncompleteCacheCounts        Completeness = "cache_counts_unknown"
	IncompleteCacheWriteEstimate Completeness = "cache_write_estimated"
	// IncompletePromptTierEstimate: records priced at the highest
	// prompt-length tier of their model (#584): an upper estimate.
	IncompletePromptTierEstimate   Completeness = "prompt_tier_estimated"
	IncompleteForeignCurrency      Completeness = "foreign_currency"
	IncompleteCurrencyNotRecorded  Completeness = "currency_not_recorded"
	IncompleteRevisionUnknown      Completeness = "pricing_revision_unknown"
	IncompleteRevisionNotDeclared  Completeness = "pricing_revision_not_declared"
	IncompletePendingSettlement    Completeness = "pending_settlement"
	IncompleteInvoiceNotReconciled Completeness = "provider_invoice_not_reconciled"
)

// NotComparableReason is why two receipts cannot be compared.
type NotComparableReason string

// Not-comparable reasons.
const (
	ReasonEmptySide            NotComparableReason = "empty_side"
	ReasonCurrencyMismatch     NotComparableReason = "currency_mismatch"
	ReasonUnpricedUsage        NotComparableReason = "unpriced_usage"
	ReasonEstimatedAmounts     NotComparableReason = "estimated_amounts"
	ReasonIncompleteUsage      NotComparableReason = "incomplete_usage"
	ReasonRevisionUnknown      NotComparableReason = "pricing_revision_unknown"
	ReasonPendingSettlement    NotComparableReason = "pending_settlement"
	ReasonUndeclaredDifference NotComparableReason = "undeclared_difference"
	ReasonCohortMismatch       NotComparableReason = "cohort_mismatch"
	ReasonCriteriaMismatch     NotComparableReason = "criteria_mismatch"
	ReasonZeroBaseline         NotComparableReason = "zero_baseline"
	ReasonQualityNotMeasured   NotComparableReason = "quality_not_measured"
	ReasonUnequalPeriodLength  NotComparableReason = "unequal_period_length"
	ReasonSettlementCrosses    NotComparableReason = "settlement_crosses_period"
	ReasonConsumerUnidentified NotComparableReason = "consumer_unidentified"
)

// Unavailable is why a derived figure of a period report is absent.
type Unavailable string

// Unavailable reasons.
const (
	UnavailableZeroDenominator      Unavailable = "zero_denominator"
	UnavailableNoSingleCurrency     Unavailable = "no_single_currency"
	UnavailableUnpricedUsage        Unavailable = "unpriced_usage"
	UnavailableNoIdentifiedSessions Unavailable = "no_identified_sessions"
	UnavailableNonPositiveAmount    Unavailable = "non_positive_amount"
	UnavailableNotComparable        Unavailable = "periods_not_comparable"
	UnavailableNoBaselineRequests   Unavailable = "no_baseline_requests"
	UnavailableCacheCountsUnknown   Unavailable = "cache_counts_unknown"
	UnavailableRatesInsufficient    Unavailable = "recorded_rates_insufficient"
	UnavailableSettlementCrosses    Unavailable = "settlement_crosses_period"
)

// Spec is economics.yaml, parsed.
type Spec struct {
	Vocabulary string             `yaml:"vocabulary"`
	Version    int                `yaml:"version"`
	Dimensions map[string]TermSet `yaml:"dimensions"`
	Codes      map[string]TermSet `yaml:"codes"`
}

// TermSet is one dimension or code list of the vocabulary.
type TermSet struct {
	Scope       string          `yaml:"scope,omitempty"`
	Description string          `yaml:"description"`
	Values      map[string]Term `yaml:"values"`
}

// Term is one defined value.
type Term struct {
	Description string `yaml:"description"`
	// Emitted is false for a term Talon defines but never derives today.
	Emitted *bool `yaml:"emitted,omitempty"`
}

// IsEmitted reports whether Talon derives the term (default true).
func (t Term) IsEmitted() bool { return t.Emitted == nil || *t.Emitted }

// LoadSpec parses the embedded vocabulary.
func LoadSpec() (*Spec, error) {
	var s Spec
	if err := yaml.Unmarshal(vocabularyYAML, &s); err != nil {
		return nil, fmt.Errorf("parsing economics vocabulary: %w", err)
	}
	return &s, nil
}

// Terms returns the values of one dimension or code list in the
// vocabulary's order (nil for an unknown name), so a renderer lists every
// value without keeping its own copy of the vocabulary.
func Terms(name string) []string {
	return append([]string(nil), goTerms()[name]...)
}

// goTerms is the typed Go form of every dimension and code list, keyed as
// in economics.yaml; vocabulary_test.go proves the two identical.
func goTerms() map[string][]string {
	return map[string][]string{
		"record_kind":            strs(KindModelRequest, KindProviderAttempt, KindToolCall, KindOther),
		"cost_source":            strs(SourceCalculatedFromUsage, SourceEstimated, SourceInvoiceConfirmed, SourceNoCharge, SourceUnpriced),
		"pricing":                strs(PricingPriced, PricingCacheAtInputRate, PricingCacheWriteEstimate, PricingExplicitZeroCost, PricingUnpriced, PricingNotRecorded, PricingNotApplicable),
		"settlement":             strs(SettlementSettled, SettlementPending, SettlementAdjustment, SettlementNotApplicable),
		"attempt_outcome":        strs(OutcomeAnswered, OutcomeFailed, OutcomeRefused, OutcomeServedFromCache, OutcomeDelegated, OutcomeNotObserved, OutcomeNotApplicable),
		"attempt_sequence":       strs(SequenceInitial, SequenceDeclaredRetry),
		"recorded_pricing_basis": {BasisTable, BasisCacheFallback, BasisCacheWriteEstimate, BasisCacheFallbackWriteEstimate, BasisDefaultEstimate, BasisAwaitingSettlement, BasisEstimateNoUsage, BasisEstimateUnsettled, BasisLateReconciliation, BasisPricingUnrecovered},
		"pricing_provenance":     strs(ProvenanceRevisionRecorded, ProvenanceDigestOnly, ProvenanceUnknown),
		"amount_basis":           strs(AmountTalonCalculated, AmountProviderBilled),
		"cost_category":          strs(CategoryMeteredInference, CategorySubscription, CategoryInfrastructure, CategoryHypotheticalAPI, CategoryOffPath),
		"outcome_acceptance":     strs(AcceptanceAccepted, AcceptanceRejected, AcceptanceUnknown),
		"economic_unit":          strs(UnitSession, UnitApplicationDefined),
		"comparison_class":       strs(ComparisonObserved, ComparisonMatched, ComparisonControlled),
		"comparability":          strs(Comparable, NotComparable),
		"completeness": strs(IncompleteNoRecords, IncompleteUnpricedUsage, IncompleteEstimatedAmounts, IncompleteCacheCounts, IncompleteCacheWriteEstimate, IncompletePromptTierEstimate,
			IncompleteForeignCurrency, IncompleteCurrencyNotRecorded, IncompleteRevisionUnknown, IncompleteRevisionNotDeclared, IncompletePendingSettlement, IncompleteInvoiceNotReconciled),
		"not_comparable": strs(ReasonEmptySide, ReasonCurrencyMismatch, ReasonUnpricedUsage, ReasonEstimatedAmounts, ReasonIncompleteUsage,
			ReasonRevisionUnknown, ReasonPendingSettlement, ReasonUndeclaredDifference, ReasonCohortMismatch, ReasonCriteriaMismatch,
			ReasonZeroBaseline, ReasonQualityNotMeasured, ReasonUnequalPeriodLength, ReasonSettlementCrosses, ReasonConsumerUnidentified),
		"unavailable": strs(UnavailableZeroDenominator, UnavailableNoSingleCurrency, UnavailableUnpricedUsage, UnavailableNoIdentifiedSessions,
			UnavailableNonPositiveAmount, UnavailableNotComparable, UnavailableNoBaselineRequests, UnavailableCacheCountsUnknown, UnavailableRatesInsufficient, UnavailableSettlementCrosses),
	}
}

func strs[T ~string](vs ...T) []string {
	out := make([]string, len(vs))
	for i, v := range vs {
		out[i] = string(v)
	}
	return out
}
