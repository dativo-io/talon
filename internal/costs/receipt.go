package costs

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/dativo-io/talon/internal/economics"
	"github.com/dativo-io/talon/internal/evidence"
)

// A workload cost receipt (#583) describes what Talon recorded for one AI use
// case over an exact window, optionally one session: the cost it booked and
// where each amount came from, the provider-reported tokens, how the records
// split into requests, retries, refusals and failed provider attempts, and
// what is unknown. It reads the same ledger as the cost report: the amounts
// are execution.cost, summed once per record (a late reconciliation records
// only the difference to its booked estimate, a decision awaiting settlement
// records zero), so every breakdown adds up to the same total and nothing is
// counted twice.
//
// Every amount is Talon-calculated: a pricing-table price of provider-reported
// tokens, or an estimate Talon booked. None is a provider invoice, a
// subscription fee, a hosting cost or a hypothetical API-equivalent price,
// and traffic that did not pass through Talon is not in it.

// ReceiptVersion is the version of the Receipt shape. A consumer that reads
// a higher version than it knows must not assume the meaning of new fields.
const ReceiptVersion = 1

// MaxReceiptWindow bounds the window of one receipt.
const MaxReceiptWindow = 31 * 24 * time.Hour

// Completeness detail prefixes.
const (
	detailUnpriced   = "allowed model calls no pricing-table price applied to"
	detailEstimated  = "records booked as an estimate"
	detailCache      = "records with usage but no complete cache count"
	detailCurrencies = "records in another currency"
	detailPending    = "delegated decisions without a settlement record"
)

// ReceiptScope is what a receipt describes.
type ReceiptScope struct {
	TenantID  string    `json:"tenant_id"`
	AgentID   string    `json:"agent_id"`
	SessionID string    `json:"session_id,omitempty"`
	From      time.Time `json:"from"`
	To        time.Time `json:"to"` // exclusive
}

// Receipt is the `talon costs receipt --json` contract. Its terms are the
// financial vocabulary's (internal/economics/economics.yaml).
type Receipt struct {
	ReceiptVersion int          `json:"receipt_version"`
	Scope          ReceiptScope `json:"scope"`
	// GeneratedAt is a conservative read-time marker (UTC), taken just before
	// the read snapshot opens: every record committed before it is in the
	// receipt, and records committed shortly after may be too. It is not a
	// transactional watermark. Records carry no commit time, so a record
	// timestamped before GeneratedAt can still be absent when it committed
	// after the snapshot (a write in flight, a late reconciliation, a record
	// held through a store outage). Use it to order reads and to tell a
	// provisional window, not to prove completeness. Every figure comes from
	// one snapshot.
	GeneratedAt time.Time `json:"generated_at"`
	// Currency is the active pricing table's unit. Records stamped with
	// another currency are never added to it, and records without a
	// recorded currency are never counted in it (UnknownCurrency).
	Currency string `json:"currency"`
	// AmountBasis is always talon_calculated and CostCategory always
	// metered_inference: see the package comment.
	AmountBasis  economics.AmountBasis  `json:"amount_basis"`
	CostCategory economics.CostCategory `json:"cost_category"`
	// Total is the recorded cost in Currency. Absent when records carry
	// another currency (Amounts holds each unit's sum, never combined) and
	// when every charged amount is of unknown currency (never a known 0).
	Total   *float64           `json:"total,omitempty"`
	Amounts map[string]float64 `json:"amounts"`
	Records int                `json:"records"`
	// UnknownCurrency is the charged records whose currency was never
	// recorded (written before every path stamped one) and their amount, a
	// number without a known unit: never added to Amounts or Total.
	UnknownCurrency *UnknownCurrency `json:"unknown_currency,omitempty"`

	// One breakdown per independent dimension of economics.Classify. Each
	// partitions the records, so each adds up to Amounts; they are views of
	// the same records and are never added to one another.
	BySource     map[economics.CostSource]Figures      `json:"by_source"`
	ByPricing    map[economics.Pricing]Figures         `json:"by_pricing"`
	BySettlement map[economics.Settlement]Figures      `json:"by_settlement"`
	ByOutcome    map[economics.AttemptOutcome]Figures  `json:"by_outcome"`
	BySequence   map[economics.AttemptSequence]Figures `json:"by_sequence"`
	// ByPricingBasis counts records per recorded execution.pricing_basis
	// ("" = none recorded), the raw provenance behind the classification.
	ByPricingBasis map[string]int `json:"by_pricing_basis"`

	// Pricing lists every pricing identity the records were calculated
	// with (#583): revision, semantic digest and provenance, ordered by
	// revision then digest. Records written before pricing provenance form
	// one entry with provenance "unknown"; they are never repriced.
	Pricing []PricingFigures `json:"pricing"`

	// Tokens is the provider-reported usage, as the cost report's tokens.
	Tokens evidence.TokenTotals `json:"tokens"`
	// Models lists every (provider, model) with a record, ordered by
	// provider, then model.
	Models []ModelFigures `json:"models"`
	// Latency is the recorded duration of the attempts the provider answered
	// with usage that carry a duration, as Talon measured it at its
	// boundary; absent when there is none.
	Latency *Latency `json:"latency,omitempty"`

	// Completeness lists the reasons the receipt is not a complete priced
	// measurement, with a plain explanation each. Empty only when there is
	// nothing to qualify, which a receipt with records never is (invoice
	// reconciliation is deferred, D30).
	Completeness []Gap `json:"completeness"`
}

// UnknownCurrency is a count of charged records without a recorded
// currency and the sum of their amounts, unit unknown.
type UnknownCurrency struct {
	Records int     `json:"records"`
	Amount  float64 `json:"amount"`
}

// Figures is a count of records and their amount per currency. Amounts of
// records without a recorded currency are listed apart, never in Amounts.
type Figures struct {
	Records               int                `json:"records"`
	Amounts               map[string]float64 `json:"amounts,omitempty"`
	UnknownCurrencyAmount float64            `json:"unknown_currency_amount,omitempty"`
}

// PricingFigures is one pricing identity of a receipt.
type PricingFigures struct {
	Revision   string                      `json:"revision,omitempty"`
	Digest     string                      `json:"digest,omitempty"`
	Provenance economics.PricingProvenance `json:"provenance"`
	Records    int                         `json:"records"`
	Amounts    map[string]float64          `json:"amounts,omitempty"`
	// UnknownCurrencyAmount: see Figures.
	UnknownCurrencyAmount float64 `json:"unknown_currency_amount,omitempty"`
}

// ModelFigures is one (provider, model) of a receipt.
type ModelFigures struct {
	Provider string             `json:"provider"`
	Model    string             `json:"model"`
	Records  int                `json:"records"`
	Amounts  map[string]float64 `json:"amounts,omitempty"`
	// UnknownCurrencyAmount: see Figures.
	UnknownCurrencyAmount float64              `json:"unknown_currency_amount,omitempty"`
	Tokens                evidence.TokenTotals `json:"tokens"`
}

// Latency is the recorded duration over a set of records, in milliseconds.
type Latency struct {
	Records int     `json:"records"`
	MeanMS  float64 `json:"mean_ms"`
	MinMS   int64   `json:"min_ms"`
	MaxMS   int64   `json:"max_ms"`
}

// Gap is one reason a receipt is incomplete.
type Gap struct {
	Code    economics.Completeness `json:"code"`
	Records int                    `json:"records,omitempty"`
	Detail  string                 `json:"detail"`
}

// ReceiptSource is the evidence read behind a receipt: one snapshot of its
// groups and unresolved settlements. *evidence.Store satisfies it.
type ReceiptSource interface {
	CostReceiptSnapshot(ctx context.Context, scope evidence.ReceiptScope) (*evidence.ReceiptSnapshot, error)
}

// BuildReceipt produces the receipt of scope. currency is the active pricing
// table's ISO-4217 code. The tenant defaults to "default"; the use case and
// a window of at most MaxReceiptWindow are required.
func BuildReceipt(ctx context.Context, src ReceiptSource, scope ReceiptScope, currency string) (*Receipt, error) {
	if scope.TenantID == "" {
		scope.TenantID = "default"
	}
	scope.From, scope.To = scope.From.UTC(), scope.To.UTC()
	switch {
	case scope.AgentID == "":
		return nil, fmt.Errorf("a cost receipt describes one AI use case: name it")
	case scope.From.IsZero() || scope.To.IsZero():
		return nil, fmt.Errorf("a cost receipt needs both window ends")
	case !scope.From.Before(scope.To):
		return nil, fmt.Errorf("the receipt window must start before it ends")
	case scope.To.Sub(scope.From) > MaxReceiptWindow:
		return nil, fmt.Errorf("the receipt window is longer than %d days", int(MaxReceiptWindow/(24*time.Hour)))
	}
	es := evidence.ReceiptScope{TenantID: scope.TenantID, AgentID: scope.AgentID, SessionID: scope.SessionID, From: scope.From, To: scope.To}
	generatedAt := time.Now().UTC() // before the snapshot opens: a lower bound of what it holds
	snap, err := src.CostReceiptSnapshot(ctx, es)
	if err != nil {
		return nil, err
	}
	r := assembleReceipt(scope, currency, snap.Groups, snap.Unresolved)
	r.GeneratedAt = generatedAt
	return r, nil
}

func assembleReceipt(scope ReceiptScope, currency string, groups []evidence.ReceiptGroup, unresolved int) *Receipt {
	r := &Receipt{
		ReceiptVersion: ReceiptVersion,
		Scope:          scope,
		Currency:       currency,
		AmountBasis:    economics.AmountTalonCalculated,
		CostCategory:   economics.CategoryMeteredInference,
		Amounts:        map[string]float64{},
		BySource:       map[economics.CostSource]Figures{},
		ByPricing:      map[economics.Pricing]Figures{},
		BySettlement:   map[economics.Settlement]Figures{},
		ByOutcome:      map[economics.AttemptOutcome]Figures{},
		BySequence:     map[economics.AttemptSequence]Figures{},
		ByPricingBasis: map[string]int{},
	}
	models := map[[2]string]*ModelFigures{}
	identities := map[[2]string]*PricingFigures{}
	var lat latencyAcc
	gaps := gapCounts{pending: unresolved}
	for i := range groups {
		g := &groups[i]
		// A record without a recorded currency is never attributed one: not
		// the active table's, not USD. Its amount is listed apart.
		cur := g.Currency
		if g.Cost != 0 && cur == "" {
			gaps.unstamped += g.Records
			gaps.unknownAmount += g.Cost
		}
		if g.Cost != 0 && cur != "" && cur != currency {
			gaps.foreign += g.Records
		}
		facts := g.Facts()
		c := economics.Classify(facts)
		r.Records += g.Records
		addAmount(&r.Amounts, nil, cur, g.Cost)
		r.ByPricingBasis[g.PricingBasis] += g.Records
		addFigures(r.BySource, c.Source, g.Records, cur, g.Cost)
		addFigures(r.ByPricing, c.Pricing, g.Records, cur, g.Cost)
		addFigures(r.BySettlement, c.Settlement, g.Records, cur, g.Cost)
		addFigures(r.ByOutcome, c.Outcome, g.Records, cur, g.Cost)
		addFigures(r.BySequence, c.Sequence, g.Records, cur, g.Cost)
		gaps.add(g, facts, c)
		addTokens(&r.Tokens, g)
		addModel(models, g, cur)
		addIdentity(identities, g, cur)
		if g.HasUsage && c.Outcome == economics.OutcomeAnswered {
			lat.add(g)
		}
	}
	// Total is the known-currency total. It is absent when there is no
	// single currency to total, and when the only charged amounts have no
	// recorded currency: an unknown-only expenditure is not a known zero.
	if gaps.foreign == 0 && !(gaps.unstamped > 0 && r.Amounts[currency] == 0) {
		total := r.Amounts[currency]
		r.Total = &total
	}
	r.Latency = lat.result()
	r.Models = sortedModels(models)
	r.Pricing = sortedIdentities(identities)
	if gaps.unstamped > 0 {
		r.UnknownCurrency = &UnknownCurrency{Records: gaps.unstamped, Amount: gaps.unknownAmount}
	}
	r.Completeness = gaps.list(r)
	return r
}

// gapCounts counts the records behind each completeness reason.
type gapCounts struct {
	unpriced, estimated, writeEstimate, promptTier, pending, foreign, unstamped, revisionUnknown, revisionUndeclared int
	unknownAmount                                                                                                    float64
}

func (n *gapCounts) add(g *evidence.ReceiptGroup, f economics.Facts, c economics.Classification) {
	if economics.IsUnpricedModelCall(f) {
		n.unpriced += g.Records
	}
	if c.Source == economics.SourceEstimated {
		n.estimated += g.Records
	}
	if c.Pricing == economics.PricingCacheWriteEstimate {
		n.writeEstimate += g.Records
	}
	if g.HighestPromptTier && g.Cost != 0 {
		n.promptTier += g.Records
	}
	// Pricing identity matters for a record that carries or consumed
	// something: an amount, usage, or a price lookup that could be wrong.
	if c.Source != economics.SourceNoCharge {
		switch economics.ProvenanceOf(g.PricingRevision, g.PricingDigest) {
		case economics.ProvenanceUnknown:
			n.revisionUnknown += g.Records
		case economics.ProvenanceDigestOnly:
			n.revisionUndeclared += g.Records
		}
	}
}

func (n *gapCounts) list(r *Receipt) []Gap {
	out := []Gap{}
	if r.Records == 0 {
		scope := "this use case"
		if r.Scope.AgentID == "" {
			scope = "this scope" // a period report over a tenant or the installation (#645)
		}
		return append(out, Gap{Code: economics.IncompleteNoRecords, Detail: "Talon recorded no model traffic for " + scope + " in this window; that says nothing about usage outside Talon's route"})
	}
	if n.unpriced > 0 {
		out = append(out, Gap{Code: economics.IncompleteUnpricedUsage, Records: n.unpriced, Detail: detailUnpriced + ": real spend is higher by an unknown amount"})
	}
	if n.estimated > 0 {
		out = append(out, Gap{Code: economics.IncompleteEstimatedAmounts, Records: n.estimated, Detail: detailEstimated + ": no provider-reported usage, so the amount is Talon's estimate"})
	}
	if n.writeEstimate > 0 {
		out = append(out, Gap{Code: economics.IncompleteCacheWriteEstimate, Records: n.writeEstimate, Detail: "records whose cache-write amount is an estimate: extended-retention writes without an extended rate in the pricing table, or writes the provider reported without their retention class"})
	}
	if n.promptTier > 0 {
		out = append(out, Gap{Code: economics.IncompletePromptTierEstimate, Records: n.promptTier, Detail: "records priced at the highest prompt-length tier of their model: the provider charges less for a shorter prompt, so an amount computed from reported usage is an upper estimate, not the provider's charge"})
	}
	if c := r.Tokens.RecordsWithoutCacheCount; c > 0 {
		out = append(out, Gap{Code: economics.IncompleteCacheCounts, Records: c, Detail: detailCache + ": the provider reported zero cache tokens or no cache telemetry (the record does not say which), or cache counts that are not a complete report"})
	}
	if n.foreign > 0 {
		out = append(out, Gap{Code: economics.IncompleteForeignCurrency, Records: n.foreign, Detail: detailCurrencies + " than " + r.Currency + ": amounts are listed per currency and never added"})
	}
	if n.unstamped > 0 {
		out = append(out, Gap{Code: economics.IncompleteCurrencyNotRecorded, Records: n.unstamped, Detail: "charged records without a recorded currency: their amount is listed apart with an unknown unit (unknown_currency) and is in no total"})
	}
	if n.pending > 0 {
		out = append(out, Gap{Code: economics.IncompletePendingSettlement, Records: n.pending, Detail: detailPending + " before the end of the window: their cost is not in this receipt"})
	}
	if n.revisionUnknown > 0 {
		out = append(out, Gap{Code: economics.IncompleteRevisionUnknown, Records: n.revisionUnknown, Detail: "records written before pricing provenance do not say which prices calculated them; they are kept as recorded, never repriced"})
	}
	if n.revisionUndeclared > 0 {
		out = append(out, Gap{Code: economics.IncompleteRevisionNotDeclared, Records: n.revisionUndeclared, Detail: "records priced from a pricing file that declares no revision: only the pricing digest identifies the prices"})
	}
	return append(out,
		Gap{Code: economics.IncompleteInvoiceNotReconciled, Detail: "amounts are Talon-calculated from the pricing table, not reconciled with a provider invoice (deferred)"},
	)
}

// addAmount adds a non-zero amount to m under cur; a zero amount leaves no
// key, so an uncharged figure carries no amount rather than a 0. An amount
// without a recorded currency (cur "") goes to unknown, never into m; with
// a nil unknown it is dropped from m only (the receipt keeps its own).
func addAmount(m *map[string]float64, unknown *float64, cur string, amount float64) {
	if amount == 0 {
		return
	}
	if cur == "" {
		if unknown != nil {
			*unknown += amount
		}
		return
	}
	if *m == nil {
		*m = map[string]float64{}
	}
	(*m)[cur] += amount
}

func addModel(models map[[2]string]*ModelFigures, g *evidence.ReceiptGroup, cur string) {
	key := [2]string{g.Provider, g.Model}
	m := models[key]
	if m == nil {
		m = &ModelFigures{Provider: g.Provider, Model: g.Model}
		models[key] = m
	}
	m.Records += g.Records
	addAmount(&m.Amounts, &m.UnknownCurrencyAmount, cur, g.Cost)
	addTokens(&m.Tokens, g)
}

func addIdentity(ids map[[2]string]*PricingFigures, g *evidence.ReceiptGroup, cur string) {
	key := [2]string{g.PricingRevision, g.PricingDigest}
	p := ids[key]
	if p == nil {
		p = &PricingFigures{Revision: g.PricingRevision, Digest: g.PricingDigest, Provenance: economics.ProvenanceOf(g.PricingRevision, g.PricingDigest)}
		ids[key] = p
	}
	p.Records += g.Records
	addAmount(&p.Amounts, &p.UnknownCurrencyAmount, cur, g.Cost)
}

func sortedIdentities(ids map[[2]string]*PricingFigures) []PricingFigures {
	out := make([]PricingFigures, 0, len(ids))
	for _, p := range ids {
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Revision != out[j].Revision {
			return out[i].Revision < out[j].Revision
		}
		return out[i].Digest < out[j].Digest
	})
	return out
}

func sortedModels(models map[[2]string]*ModelFigures) []ModelFigures {
	out := make([]ModelFigures, 0, len(models))
	for _, m := range models {
		out = append(out, *m)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Provider != out[j].Provider {
			return out[i].Provider < out[j].Provider
		}
		return out[i].Model < out[j].Model
	})
	return out
}

// latencyAcc folds the timed records of groups into one Latency.
type latencyAcc struct {
	lat Latency
	sum int64
}

func (a *latencyAcc) add(g *evidence.ReceiptGroup) {
	if g.Timed == 0 {
		return
	}
	if a.lat.Records == 0 || g.MinMS < a.lat.MinMS {
		a.lat.MinMS = g.MinMS
	}
	if g.MaxMS > a.lat.MaxMS {
		a.lat.MaxMS = g.MaxMS
	}
	a.lat.Records += g.Timed
	a.sum += g.DurationMS
}

func (a *latencyAcc) result() *Latency {
	if a.lat.Records == 0 {
		return nil
	}
	out := a.lat
	out.MeanMS = float64(a.sum) / float64(out.Records)
	return &out
}

func addFigures[K comparable](m map[K]Figures, k K, records int, cur string, amount float64) {
	f := m[k]
	f.Records += records
	addAmount(&f.Amounts, &f.UnknownCurrencyAmount, cur, amount)
	m[k] = f
}

// addTokens adds a group's usage with the cost report's TokenTotals rules:
// RecordsWithoutCacheCount are records with usage but no complete cache count, and
// RecordsCostWithoutUsage records with a cost but no usage.
func addTokens(t *evidence.TokenTotals, g *evidence.ReceiptGroup) {
	t.Input += g.Input
	t.Output += g.Output
	t.CacheRead += g.CacheRead
	t.CacheWrite += g.CacheWrite
	t.CacheWriteExtended += g.CacheWriteExtended
	switch {
	case g.HasUsage:
		t.RecordsWithUsage += g.Records
		if !g.HasCacheCount {
			t.RecordsWithoutCacheCount += g.Records
		}
	case g.Cost != 0:
		t.RecordsCostWithoutUsage += g.Records
	}
}
