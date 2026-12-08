package costs

import (
	"context"
	"fmt"
	"sort"
	"time"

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

// CostSource says how a recorded amount was derived. See classifySource.
type CostSource string

// Cost sources, from the most to the least direct.
const (
	// SourceReportedUsage: the provider reported the tokens and Talon priced
	// them at the pricing table's rates, cache categories at their own rates.
	SourceReportedUsage CostSource = "reported_usage_table_rates"
	// SourceCacheAtInputRate: as above, but the table has no cache rates for
	// the model, so cache tokens were priced at the input rate (never lower
	// than the provider's cache price).
	SourceCacheAtInputRate CostSource = "reported_usage_cache_at_input_rate"
	// SourceZeroCostProvider: reported usage on a provider the table declares
	// free (`models: {}`, a self-hosted model): zero by configuration.
	SourceZeroCostProvider CostSource = "zero_cost_provider"
	// SourceEstimate: no provider-reported usage; Talon booked its pre-request
	// estimate (a failed provider attempt the provider may have processed, a
	// response without usage, or one never observed).
	SourceEstimate CostSource = "estimate_without_usage"
	// SourceUnpriced: the model or provider is not in the pricing table. The
	// amount is zero or a flat placeholder, not a price: real spend is unknown.
	SourceUnpriced CostSource = "unpriced"
	// SourceNoCharge: nothing was charged on this record: refused before
	// dispatch, answered from Talon's cache, settled on a separate record, a
	// tool call, or never dispatched.
	SourceNoCharge CostSource = "no_charge"
)

// AttemptRole is what one record was within the workload. The roles are
// exclusive (see roleOf), so their amounts add up to the receipt total.
type AttemptRole string

// Attempt roles.
const (
	// RoleRequest: a model request, as the caller sent it.
	RoleRequest AttemptRole = "request"
	// RoleRetry: a request the caller declared a retry (X-Talon-Retry-Attempt;
	// client-asserted). Its cost is its own; the earlier attempt keeps its own.
	RoleRetry AttemptRole = "retry"
	// RoleRefused: a request Talon refused. Usually not dispatched and zero;
	// one refused after the provider answered (output scanning) carries the
	// provider's charge.
	RoleRefused AttemptRole = "refused"
	// RoleFailedProviderAttempt: a provider attempt that failed inside one
	// request (failover); it carries its estimate when the provider may have
	// processed it. The request's final record is counted separately.
	RoleFailedProviderAttempt AttemptRole = "failed_provider_attempt"
	// RoleAwaitingSettlement: a delegated decision whose cost is carried by
	// its settlement record (which is a request record of its own).
	RoleAwaitingSettlement AttemptRole = "awaiting_settlement"
	// RoleCacheHit: answered from Talon's semantic cache; no provider call.
	RoleCacheHit AttemptRole = "cache_hit"
	// RoleToolCall: an intercepted MCP tool call, not a model request.
	RoleToolCall AttemptRole = "tool_call"
	// RoleOther: another record type that carries a cost.
	RoleOther AttemptRole = "other"
)

// Unknowns: machine codes for what keeps the receipt from being a complete
// priced measurement. Each one is a reason, not a warning to hide.
const (
	UnknownNoRecords         = "no_records"
	UnknownUnpricedUsage     = "unpriced_usage"
	UnknownEstimatedAmounts  = "estimated_amounts"
	UnknownCacheCounts       = "cache_counts_unknown"
	UnknownForeignCurrency   = "foreign_currency"
	UnknownPricingVersion    = "pricing_version_not_recorded"
	UnknownProviderInvoice   = "provider_invoice_not_reconciled"
	unknownRecordsUnpriced   = "records priced as unknown"
	unknownRecordsEstimated  = "records booked as an estimate"
	unknownRecordsCache      = "records with usage but no cache count"
	unknownRecordsCurrencies = "records in another currency"
)

// ReceiptScope is what a receipt describes.
type ReceiptScope struct {
	TenantID  string    `json:"tenant_id"`
	AgentID   string    `json:"agent_id"`
	SessionID string    `json:"session_id,omitempty"`
	From      time.Time `json:"from"`
	To        time.Time `json:"to"` // exclusive
}

// Receipt is the `talon costs receipt --json` contract.
type Receipt struct {
	ReceiptVersion int          `json:"receipt_version"`
	Scope          ReceiptScope `json:"scope"`
	// Currency is the active pricing table's unit. Records stamped with
	// another currency are never added to it; records written before the
	// currency field count as this unit, as in the cost report.
	Currency string `json:"currency"`
	// AmountBasis is always "talon_calculated": see the package comment.
	AmountBasis string `json:"amount_basis"`
	// Total is the recorded cost in Currency. Absent when records carry
	// another currency: then Amounts holds each unit's sum, never combined.
	Total   *float64           `json:"total,omitempty"`
	Amounts map[string]float64 `json:"amounts"`
	Records int                `json:"records"`

	// BySource splits the records and their amounts by how each amount was
	// derived; ByRole by what each record was. Both add up to Amounts.
	BySource map[CostSource]Figures  `json:"by_source"`
	ByRole   map[AttemptRole]Figures `json:"by_role"`
	// ByPricingBasis counts records per recorded execution.pricing_basis
	// ("" = none recorded), the raw provenance behind BySource.
	ByPricingBasis map[string]int `json:"by_pricing_basis"`

	// Tokens is the provider-reported usage, as the cost report's tokens.
	Tokens evidence.TokenTotals `json:"tokens"`
	// Models lists every (provider, model) with a record, ordered by
	// provider, then model.
	Models []ModelFigures `json:"models"`
	// Latency is the recorded duration of the requests the provider answered
	// with usage (requests and retries) that carry a duration, as Talon
	// measured it at its boundary; absent when there is none.
	Latency *Latency `json:"latency,omitempty"`

	// Unknowns lists the reasons the receipt is not a complete priced
	// measurement (Unknown* codes), with a plain explanation each.
	Unknowns []Unknown `json:"unknowns"`
}

// Figures is a count of records and their amount per currency.
type Figures struct {
	Records int                `json:"records"`
	Amounts map[string]float64 `json:"amounts,omitempty"`
}

// ModelFigures is one (provider, model) of a receipt.
type ModelFigures struct {
	Provider string               `json:"provider"`
	Model    string               `json:"model"`
	Records  int                  `json:"records"`
	Amounts  map[string]float64   `json:"amounts,omitempty"`
	Tokens   evidence.TokenTotals `json:"tokens"`
}

// Latency is the recorded duration over a set of records, in milliseconds.
type Latency struct {
	Records int     `json:"records"`
	MeanMS  float64 `json:"mean_ms"`
	MinMS   int64   `json:"min_ms"`
	MaxMS   int64   `json:"max_ms"`
}

// Unknown is one reason a receipt is incomplete.
type Unknown struct {
	Code    string `json:"code"`
	Records int    `json:"records,omitempty"`
	Detail  string `json:"detail"`
}

// ReceiptSource is the evidence read behind a receipt. *evidence.Store
// satisfies it.
type ReceiptSource interface {
	CostReceiptGroups(ctx context.Context, scope evidence.ReceiptScope) ([]evidence.ReceiptGroup, error)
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
	groups, err := src.CostReceiptGroups(ctx, evidence.ReceiptScope{
		TenantID: scope.TenantID, AgentID: scope.AgentID, SessionID: scope.SessionID, From: scope.From, To: scope.To,
	})
	if err != nil {
		return nil, err
	}
	return assembleReceipt(scope, currency, groups), nil
}

func assembleReceipt(scope ReceiptScope, currency string, groups []evidence.ReceiptGroup) *Receipt {
	r := &Receipt{
		ReceiptVersion: ReceiptVersion,
		Scope:          scope,
		Currency:       currency,
		AmountBasis:    "talon_calculated",
		Amounts:        map[string]float64{},
		BySource:       map[CostSource]Figures{},
		ByRole:         map[AttemptRole]Figures{},
		ByPricingBasis: map[string]int{},
	}
	models := map[[2]string]*ModelFigures{}
	var lat latencyAcc
	foreign := 0
	for i := range groups {
		g := &groups[i]
		cur := g.Currency
		if cur == "" {
			cur = currency
		}
		if g.Cost != 0 && cur != currency {
			foreign += g.Records
		}
		r.Records += g.Records
		addAmount(&r.Amounts, cur, g.Cost)
		r.ByPricingBasis[g.PricingBasis] += g.Records
		addFigures(r.BySource, classifySource(g), g.Records, cur, g.Cost)
		role := roleOf(g)
		addFigures(r.ByRole, role, g.Records, cur, g.Cost)
		addTokens(&r.Tokens, g)
		addModel(models, g, cur)
		if g.HasUsage && (role == RoleRequest || role == RoleRetry) {
			lat.add(g)
		}
	}
	if foreign == 0 {
		total := r.Amounts[currency]
		r.Total = &total
	}
	r.Latency = lat.result()
	r.Models = sortedModels(models)
	r.Unknowns = receiptUnknowns(r, foreign)
	return r
}

// addAmount adds a non-zero amount to m under cur; a zero amount leaves no
// key, so an uncharged figure carries no amount rather than a 0.
func addAmount(m *map[string]float64, cur string, amount float64) {
	if amount == 0 {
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
	addAmount(&m.Amounts, cur, g.Cost)
	addTokens(&m.Tokens, g)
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
	addAmount(&f.Amounts, cur, amount)
	m[k] = f
}

// addTokens adds a group's usage with the cost report's TokenTotals rules:
// RecordsWithoutCacheCount are records with usage but no cache count, and
// RecordsCostWithoutUsage records with a cost but no usage.
func addTokens(t *evidence.TokenTotals, g *evidence.ReceiptGroup) {
	t.Input += g.Input
	t.Output += g.Output
	t.CacheRead += g.CacheRead
	t.CacheWrite += g.CacheWrite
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

// classifySource derives how a group's amount was obtained. The recorded
// pricing basis decides first: pricing_known is false on estimates and
// failed attempts too, so it alone does not mean "unpriced".
func classifySource(g *evidence.ReceiptGroup) CostSource {
	switch {
	case g.CacheHit, g.PricingBasis == "awaiting_settlement", g.Cost == 0 && !g.HasUsage:
		// Nothing was charged and nothing was consumed: a refusal before
		// dispatch keeps its pricing basis (default_estimate for an unknown
		// model) but spent nothing, so it is not unpriced usage.
		return SourceNoCharge
	case g.PricingBasis == "default_estimate":
		return SourceUnpriced
	case g.PricingBasis == "estimate_no_usage", g.PricingBasis == "estimate_unsettled":
		return SourceEstimate
	case evidence.RecordClassOf(g.InvocationType) == evidence.ClassProviderAttempt && g.Cost != 0:
		return SourceEstimate
	case g.PricingBasis == "cache_fallback_input_rate":
		return SourceCacheAtInputRate
	case g.PricingKnown && g.HasUsage && g.Cost == 0:
		return SourceZeroCostProvider
	case g.PricingKnown && g.HasUsage:
		return SourceReportedUsage
	case !g.HasUsage:
		return SourceEstimate
	default:
		// Usage reported without a known price (and no basis that explains
		// an amount): whatever is recorded is not a price of those tokens.
		return SourceUnpriced
	}
}

// roleOf is the exclusive role of a group's records.
func roleOf(g *evidence.ReceiptGroup) AttemptRole {
	class := evidence.RecordClassOf(g.InvocationType)
	switch {
	case g.CacheHit:
		return RoleCacheHit
	case class == evidence.ClassProviderAttempt:
		return RoleFailedProviderAttempt
	case class != evidence.ClassRequest:
		return RoleOther
	case evidence.IsToolActionType(g.InvocationType):
		return RoleToolCall
	case g.PricingBasis == "awaiting_settlement":
		return RoleAwaitingSettlement
	case !g.Allowed:
		return RoleRefused
	case g.Retry:
		return RoleRetry
	default:
		return RoleRequest
	}
}

func receiptUnknowns(r *Receipt, foreign int) []Unknown {
	out := []Unknown{}
	if r.Records == 0 {
		out = append(out, Unknown{Code: UnknownNoRecords, Detail: "Talon recorded no model traffic for this use case in this window; that says nothing about usage outside Talon's route"})
	}
	if n := r.BySource[SourceUnpriced].Records; n > 0 {
		out = append(out, Unknown{Code: UnknownUnpricedUsage, Records: n, Detail: unknownRecordsUnpriced + ": the model or provider is not in the pricing table, so real spend is higher by an unknown amount"})
	}
	if n := r.BySource[SourceEstimate].Records; n > 0 {
		out = append(out, Unknown{Code: UnknownEstimatedAmounts, Records: n, Detail: unknownRecordsEstimated + ": no provider-reported usage, so the amount is Talon's pre-request estimate"})
	}
	if n := r.Tokens.RecordsWithoutCacheCount; n > 0 {
		out = append(out, Unknown{Code: UnknownCacheCounts, Records: n, Detail: unknownRecordsCache + ": the provider reported zero cache tokens or no cache telemetry; the record does not say which"})
	}
	if foreign > 0 {
		out = append(out, Unknown{Code: UnknownForeignCurrency, Records: foreign, Detail: unknownRecordsCurrencies + " than " + r.Currency + ": amounts are listed per currency and never added"})
	}
	if r.Records > 0 {
		out = append(out,
			Unknown{Code: UnknownPricingVersion, Detail: "records do not identify the pricing-table revision that priced them; amounts priced before a price change are not distinguishable"},
			Unknown{Code: UnknownProviderInvoice, Detail: "amounts are Talon-calculated from the pricing table, not reconciled with the provider's invoice"},
		)
	}
	return out
}
