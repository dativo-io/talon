package costs

import (
	"context"
	"fmt"
	"math"
	"regexp"
	"slices"
	"sort"
	"time"

	"github.com/dativo-io/talon/internal/economics"
	"github.com/dativo-io/talon/internal/evidence"
)

// The period report (#645) is the one projection behind the economics views
// of the CLI and the Operations Console: what Talon recorded for a use case,
// a tenant or the installation over a period, the same figures for the
// previous period of equal elapsed length, and how the two differ.
//
// It is built from the receipt read (#583) and the signed consumer facts
// (#644), inside one read snapshot. It classifies nothing itself:
// economics.Classify decides what a record is. A figure that cannot be
// derived is absent with a reason from the financial vocabulary, never zero,
// and amounts in different currencies are listed side by side, never added
// or converted. Every amount is Talon-calculated; none is a provider
// invoice, and usage that did not pass through Talon is not in it.

// PeriodReportVersion is the version of the PeriodReport shape. Version 1
// was the fixed-window cost report.
const PeriodReportVersion = 2

// Dimension names what a period report's breakdown ranks.
type Dimension string

// Dimensions. The consumer dimensions and the application team describe
// one tenant: a principal, a department and a team are names inside it.
const (
	DimensionApplication        Dimension = "application"
	DimensionModel              Dimension = "model"
	DimensionProvider           Dimension = "provider"
	DimensionConsumerDepartment Dimension = "consumer_department"
	DimensionConsumerTeam       Dimension = "consumer_team"
	DimensionConsumer           Dimension = "consumer"
	// DimensionApplicationTeam is the team configured on the AI use case:
	// who owns the application, not who consumed through it.
	DimensionApplicationTeam Dimension = "application_team"
)

// Dimensions lists the supported dimensions.
func Dimensions() []Dimension {
	return []Dimension{
		DimensionApplication, DimensionModel, DimensionProvider,
		DimensionConsumerDepartment, DimensionConsumerTeam, DimensionApplicationTeam, DimensionConsumer,
	}
}

func (d Dimension) needsOneTenant() bool {
	switch d {
	case DimensionConsumerDepartment, DimensionConsumerTeam, DimensionConsumer, DimensionApplicationTeam:
		return true
	}
	return false
}

// PeriodQuery asks for one period report.
type PeriodQuery struct {
	// TenantID defaults to "default"; AllTenants reads every tenant instead
	// and takes no tenant or use case.
	TenantID   string
	AllTenants bool
	AgentID    string
	// Preset defaults to DefaultPreset.
	Preset Preset
	// Dimension defaults to DimensionApplication.
	Dimension Dimension
	// AsOf is the read time the preset is resolved at; zero means now.
	AsOf time.Time
	// Budgets, when set, resolves the effective caps of a tenant or one of
	// its use cases (PeriodReport.Budgets). The installation has none.
	Budgets BudgetResolver
	// SessionList adds the identified sessions of the period, most recently
	// active first (SessionEconomics.List): one more read over the period.
	SessionList bool
	// Currency is the recorded currency the breakdown is ranked and shared
	// in; empty means the report's. Nothing is converted: rows without an
	// amount in it follow those with one, unranked.
	Currency string
	// View limits the report to the sections one reader shows, and its
	// reads to what they need. Empty is the whole report.
	View View
}

// View is a part of the period report. The sections outside a view are not
// read and hold no measurement; the report names its view.
type View string

// Views.
const (
	// ViewSummary: the figures of both periods, their change, the trends and
	// the active-people windows.
	ViewSummary View = "summary"
	// ViewSessions: the period's session economics and identified sessions.
	ViewSessions View = "sessions"
)

// PeriodScope is what a period report describes.
type PeriodScope struct {
	// TenantScope is TenantScopeTenant or TenantScopeAllTenants.
	TenantScope string `json:"tenant_scope"`
	TenantID    string `json:"tenant_id,omitempty"`
	AgentID     string `json:"agent_id,omitempty"`
}

// Amount is recorded cost per recorded currency. Amounts of different
// currencies are never added; an amount without a recorded currency is
// listed apart with no unit and is in no other figure.
type Amount struct {
	Amounts         map[string]float64 `json:"amounts"`
	UnknownCurrency *UnknownCurrency   `json:"unknown_currency,omitempty"`
}

// Ratio is a derived figure: a value, or the reasons it is absent.
type Ratio struct {
	Value *float64 `json:"value,omitempty"`
	// Currency is set on a monetary ratio.
	Currency    string                  `json:"currency,omitempty"`
	Unavailable []economics.Unavailable `json:"unavailable,omitempty"`
}

// Change is a current figure against the previous period's: an observed
// difference, not a saving and not a cause. Absolute is current − previous;
// Relative is defined for a positive baseline only. Reasons says why a
// value is absent.
type Change struct {
	Absolute *float64                        `json:"absolute,omitempty"`
	Relative *float64                        `json:"relative,omitempty"`
	Reasons  []economics.NotComparableReason `json:"reasons,omitempty"`
}

// SettlementFigures says how many records settlement separates from their
// request at the ends of a period. Amounts stay in the period of the record
// that carries them and requests in the period of their decision; nothing
// is moved between periods.
type SettlementFigures struct {
	// Pending: delegated decisions of the period without a settlement record
	// before its end. Their cost is not in the period yet.
	Pending int `json:"pending"`
	// CarriedIn: settlement records of the period whose request was decided
	// before it started, and their amount, which the period holds.
	CarriedIn       int    `json:"carried_in"`
	CarriedInAmount Amount `json:"carried_in_amount"`
}

// PeriodFigures is what Talon recorded in one period.
type PeriodFigures struct {
	// Receipt holds the canonical facts of the scope and period: amounts per
	// currency, tokens, models, pricing identities, attempt outcomes and
	// sequences, and completeness. For one use case it is that use case's
	// `talon costs receipt` of the same window.
	Receipt *Receipt `json:"receipt"`
	// ModelRequests counts the model requests Talon admitted, including
	// those answered from its cache. A refused request, a provider
	// sub-attempt and a settlement record of a request already counted are
	// not requests.
	ModelRequests   int `json:"model_requests"`
	RefusedRequests int `json:"refused_requests"`
	// RequestCost is the recorded cost of model requests with their
	// failed-attempt, retry, settlement and reconciliation charges, each
	// once; OtherCost is the cost recorded on tool, action and other
	// records. Together they are the receipt's amounts.
	RequestCost Amount `json:"request_cost"`
	OtherCost   Amount `json:"other_cost"`
	// CostPerRequest is RequestCost over ModelRequests when both describe
	// the same requests. It is absent, never approximated, when settlement
	// crossed an end of the period (Settlement).
	CostPerRequest Ratio `json:"cost_per_request"`
	// CacheReadShare is cache-read tokens over all input tokens (fresh
	// input, cache reads and cache writes; extended writes are a part of
	// the writes and counted once), a measured token fact. No amount is
	// derived from it.
	CacheReadShare Ratio `json:"cache_read_share"`
	// CacheEconomics: the input cost at recorded rates against the same
	// tokens at the recorded fresh-input rate (#584).
	// CacheEconomicsByModel: the same figures for each provider and model
	// with reported usage, ordered by provider and model.
	CacheEconomics        CacheEconomics        `json:"cache_economics"`
	CacheEconomicsByModel []ModelCacheEconomics `json:"cache_economics_by_model"`
	Settlement            SettlementFigures     `json:"settlement"`
	// ActiveConsumers counts the distinct authenticated consumers with a
	// governed request of their own in the period.
	ActiveConsumers evidence.ActiveConsumers `json:"active_consumers"`
}

// PeriodChange compares the current period with the previous one.
type PeriodChange struct {
	// Spend is the change per recorded currency.
	Spend          map[string]Change `json:"spend"`
	ModelRequests  Change            `json:"model_requests"`
	CostPerRequest Change            `json:"cost_per_request"`
	ActiveHumans   Change            `json:"active_humans"`
	// PricingIdentity says whether both periods were calculated with the
	// same prices: PricingSame, PricingDifferent or PricingUnknown. Nothing
	// is repriced.
	PricingIdentity string `json:"pricing_identity"`
}

// Pricing identity of two periods.
const (
	PricingSame      = "same"
	PricingDifferent = "different"
	PricingUnknown   = "unknown"
)

// TokenCounts are the provider-reported token categories. CacheWriteExtended
// is the part of CacheWrite in the provider's extended retention class.
type TokenCounts struct {
	Input              int64 `json:"input"`
	Output             int64 `json:"output"`
	CacheRead          int64 `json:"cache_read"`
	CacheWrite         int64 `json:"cache_write"`
	CacheWriteExtended int64 `json:"cache_write_extended"`
}

// TrendBucket is one bucket of a period's trend. The amounts, requests and
// tokens of the buckets add up to the period's; the active consumers do
// not, because a consumer is counted in every bucket they were active in.
type TrendBucket struct {
	Start                 time.Time          `json:"start"`
	Amounts               map[string]float64 `json:"amounts"`
	UnknownCurrencyAmount float64            `json:"unknown_currency_amount,omitempty"`
	ModelRequests         int                `json:"model_requests"`
	Tokens                TokenCounts        `json:"tokens"`
	ActiveHumans          int                `json:"active_humans"`
	ActiveServices        int                `json:"active_services"`
	// ConsumersUnidentified marks a bucket with governed requests none of
	// which identifies its consumer: its counts are not measured zeros.
	ConsumersUnidentified bool `json:"consumers_unidentified,omitempty"`
	// Provisional marks the bucket the read time falls in.
	Provisional bool `json:"provisional,omitempty"`
}

// BreakdownRow is one value of the breakdown's dimension.
type BreakdownRow struct {
	// Key is the dimension's value: a use case, model, provider, department,
	// team or principal id. "" is a recorded absence (no department, no
	// team on the use case).
	Key      string `json:"key"`
	TenantID string `json:"tenant_id,omitempty"`
	// PrincipalType is set in the consumer dimension: human or service.
	PrincipalType string `json:"principal_type,omitempty"`
	// UnknownConsumer marks, in the consumer dimensions, the records no
	// consumer was established for: a shared use-case key, a path that
	// establishes none, records older than the attribution. It is never
	// folded into a principal, a department or a team.
	UnknownConsumer bool   `json:"unknown_consumer,omitempty"`
	Spend           Amount `json:"spend"`
	// Share is the row's part of the period's amount in the breakdown's
	// currency. Absent when the period has none in it, and on every row
	// when an adjustment makes a row negative: the rows would then add up
	// to more than the whole.
	Share          *float64 `json:"share,omitempty"`
	ModelRequests  int      `json:"model_requests"`
	CostPerRequest Ratio    `json:"cost_per_request"`
	// ActiveHumans is set where the dimension can count people. The rows do
	// not add up: a person is counted in every row they were active in.
	// ConsumersUnidentified marks a row with governed requests none of which
	// identifies its consumer: its count is not a measured zero.
	ActiveHumans          *int              `json:"active_humans,omitempty"`
	ConsumersUnidentified bool              `json:"consumers_unidentified,omitempty"`
	PreviousSpend         Amount            `json:"previous_spend"`
	PreviousModelRequests int               `json:"previous_model_requests"`
	SpendChange           map[string]Change `json:"spend_change"`
}

// PeriodBreakdown ranks the period by one dimension. The rows partition
// the period's records: their amounts and requests add up to the period's.
type PeriodBreakdown struct {
	Dimension Dimension `json:"dimension"`
	// Currency is the recorded currency the rows are ranked and shared in.
	Currency string         `json:"currency"`
	Rows     []BreakdownRow `json:"rows"`
}

// SessionCohort is a set of records and their amount.
type SessionCohort struct {
	Records int    `json:"records"`
	Spend   Amount `json:"spend"`
}

// UngroupedActivity is the recorded cost outside identified sessions, with
// its diagnostic parts, which add up to it.
type UngroupedActivity struct {
	SessionCohort
	// RequestOnly: records without a session, including the per-request id.
	RequestOnly SessionCohort `json:"request_only"`
	// ExternalCorrelation: action and MCP records that name an id they were
	// never verified against. They are not members and never become ones.
	ExternalCorrelation SessionCohort `json:"external_correlation"`
	// AmbiguousIdentifier: member records of an identifier whose records
	// disagree on the owner. It is not counted as a session and not divided
	// into several.
	AmbiguousIdentifier SessionCohort `json:"ambiguous_identifier"`
}

// SessionEconomics is the period's cost by session identification (D43–D54,
// D63). Identified and Ungrouped add up to the period's amounts.
type SessionEconomics struct {
	// Sessions counts the identified sessions with a member record in the
	// period. Zero means no session id is in use in scope; the ratios are
	// then absent, not zero.
	Sessions             int               `json:"sessions"`
	AmbiguousIdentifiers int               `json:"ambiguous_identifiers,omitempty"`
	Identified           SessionCohort     `json:"identified"`
	Ungrouped            UngroupedActivity `json:"ungrouped"`
	// CostPerSession is Identified's amount over Sessions: the same records
	// on both sides, in the period only (a session that started earlier has
	// a higher lifetime cost). Absent while the amount is incomplete:
	// unpriced usage in a session, or a request not settled yet.
	CostPerSession Ratio `json:"cost_per_session"`
	// Coverage is Identified's part of the period's amount. Absent when an
	// adjustment makes either part negative: no share above 100% is shown.
	Coverage Ratio `json:"coverage"`
	// List holds the identified sessions, most recently active first, at
	// most evidence.MaxPeriodSessions of the Sessions counted; present only
	// when the query asked for it. Its figures are of the period.
	List []SessionRow `json:"list,omitempty"`
}

// SessionRow is one identified session as its member records of the period
// describe it (D54: in-period figures; a session that began earlier says so).
type SessionRow struct {
	TenantID  string `json:"tenant_id"`
	AgentID   string `json:"agent_id"`
	SessionID string `json:"session_id"`
	// OwnerPrincipalID is the consumer principal the member records name.
	// Absent means the owner is unknown: a shared key, a verified workload,
	// or records older than consumer attribution. It is who consumed, as
	// recorded at the time, not the current mapping.
	OwnerPrincipalID string `json:"owner_principal_id,omitempty"`
	OwnerType        string `json:"owner_type,omitempty"`
	// Requests counts the session's requests in the period (not provider
	// attempts, not settlements); Denied those Talon refused, Failed the
	// allowed ones that recorded an error.
	Requests int    `json:"requests"`
	Denied   int    `json:"denied"`
	Failed   int    `json:"failed"`
	Spend    Amount `json:"spend"`
	// FirstActivity and LastActivity are the first and last member record
	// of the period.
	FirstActivity time.Time `json:"first_activity"`
	LastActivity  time.Time `json:"last_activity"`
	// BeganEarlier reports member records before the period: the figures
	// here are a part of the session's life.
	BeganEarlier bool `json:"began_earlier,omitempty"`
}

// ActiveWindow is the active consumers of one window ending at the read time.
type ActiveWindow struct {
	Window string    `json:"window"` // "1d", "7d" or "30d"
	From   time.Time `json:"from"`
	To     time.Time `json:"to"`
	evidence.ActiveConsumers
}

// ConsumerTypeFigures is the period's activity of one kind of consumer.
type ConsumerTypeFigures struct {
	// Type is human, service or unknown (no consumer established).
	Type          string `json:"type"`
	Records       int    `json:"records"`
	ModelRequests int    `json:"model_requests"`
	Spend         Amount `json:"spend"`
}

// Consumer types of ConsumerTypeFigures.
const (
	ConsumerTypeHuman   = "human"
	ConsumerTypeService = "service"
	ConsumerTypeUnknown = "unknown"
)

// ConsumerEconomics is who consumed in the period, from the consumer
// recorded on each record at the time (#644). The current principal mapping
// is not read: a retired principal stays in the periods it was active in.
// Authenticated activity through an assigned credential is not proof of a
// person's physical presence, and no share of a workforce is derived.
type ConsumerEconomics struct {
	// ActiveWindows are the daily, 7-day and 30-day distinct counts, each
	// with its own bounds. They are three windows, not sums of one another.
	ActiveWindows []ActiveWindow        `json:"active_windows"`
	ByType        []ConsumerTypeFigures `json:"by_type"`
	// AttributionCoverage is the part of the period's amount recorded with
	// a consumer, absent like SessionEconomics.Coverage.
	AttributionCoverage Ratio `json:"attribution_coverage"`
}

// PeriodReport is the `talon costs --period ... --json` contract and the
// Console's economics read.
type PeriodReport struct {
	ReportVersion int `json:"report_version"`
	// View is set when the report holds a part only (PeriodQuery.View).
	View           View           `json:"view,omitempty"`
	Scope          PeriodScope    `json:"scope"`
	Period         PeriodBounds   `json:"period"`
	PreviousPeriod PreviousBounds `json:"previous_period"`
	// GeneratedAt is a conservative read-time marker, as on a receipt.
	GeneratedAt time.Time `json:"generated_at"`
	// Currency is the active pricing table's unit: the currency shares,
	// rankings and drivers are computed in.
	Currency      string            `json:"currency"`
	Current       PeriodFigures     `json:"current"`
	Previous      PeriodFigures     `json:"previous"`
	Change        PeriodChange      `json:"change"`
	Trend         []TrendBucket     `json:"trend"`
	PreviousTrend []TrendBucket     `json:"previous_trend"`
	Breakdown     PeriodBreakdown   `json:"breakdown"`
	Sessions      SessionEconomics  `json:"sessions"`
	Consumers     ConsumerEconomics `json:"consumers"`
	Drivers       Drivers           `json:"drivers"`
	// BudgetDenials counts the requests a spending cap denied before
	// dispatch in the current period. They were not sent and cost nothing;
	// no saving is derived from them.
	BudgetDenials *BudgetDenials `json:"budget_denials"`
	// Budgets is the scope's spend against its effective caps, when the
	// read was given a cap resolver and describes one tenant.
	Budgets *PeriodBudgets `json:"budgets,omitempty"`
}

// PeriodBudgets is spend against the effective daily and monthly caps. A cap
// is enforced over its own window, the UTC day and the calendar month,
// whatever period the report describes. A nil usage means no cap is known
// for the scope.
type PeriodBudgets struct {
	DayStart   time.Time    `json:"day_start"`
	MonthStart time.Time    `json:"month_start"`
	Daily      *BudgetUsage `json:"daily,omitempty"`
	Monthly    *BudgetUsage `json:"monthly,omitempty"`
	// Unavailable: the spend of a window is not one amount in the report's
	// currency, so no utilization is derived from it.
	Unavailable []economics.Unavailable `json:"unavailable,omitempty"`
}

// EconomicsSource is the evidence read behind a period report: one snapshot
// for every figure. *evidence.Store satisfies it.
type EconomicsSource interface {
	ReadEconomics(ctx context.Context, read func(*evidence.EconomicsRead) error) error
}

// Validate reports whether q names a supported period, dimension and scope,
// without reading anything: what a caller turns into a usage error.
func (q PeriodQuery) Validate() error {
	if _, err := periodScope(&q); err != nil {
		return err
	}
	_, _, err := ResolvePeriod(q.Preset, time.Unix(0, 0))
	return err
}

// BuildPeriodReport produces the period report of q. currency is the active
// pricing table's ISO-4217 code.
func BuildPeriodReport(ctx context.Context, src EconomicsSource, q PeriodQuery, currency string) (*PeriodReport, error) {
	scope, err := periodScope(&q)
	if err != nil {
		return nil, err
	}
	generatedAt := time.Now().UTC() // before the snapshot opens, as on a receipt
	asOf := q.AsOf
	if asOf.IsZero() {
		asOf = generatedAt
	}
	period, previous, err := ResolvePeriod(q.Preset, asOf)
	if err != nil {
		return nil, err
	}
	rep := &PeriodReport{
		ReportVersion: PeriodReportVersion, View: q.View, Scope: scope, Period: period, PreviousPeriod: previous,
		GeneratedAt: generatedAt, Currency: currency,
	}
	b := periodBuilder{
		rep: rep, view: q.View, readAt: asOf.UTC(), dimension: q.Dimension, rankCurrency: q.Currency, tenant: q.TenantID, agent: q.AgentID,
		withBudgets: q.Budgets != nil && !q.AllTenants && q.View == "", withSessionList: q.SessionList && q.View != ViewSummary,
	}
	if b.rankCurrency == "" {
		b.rankCurrency = currency
	}
	if err := src.ReadEconomics(ctx, func(r *evidence.EconomicsRead) error { return b.read(ctx, r) }); err != nil {
		return nil, err
	}
	b.assemble()
	if err := b.budgets(ctx, q.Budgets); err != nil {
		return nil, err
	}
	return rep, nil
}

// budgets resolves the caps against the day's and the month's recorded
// spend. Caps are read from the running configuration, outside the snapshot.
func (b *periodBuilder) budgets(ctx context.Context, resolver BudgetResolver) error {
	if !b.withBudgets {
		return nil
	}
	out := &PeriodBudgets{DayStart: b.capWindows[0].From, MonthStart: b.capWindows[1].From}
	b.rep.Budgets = out
	var used [2]float64
	for i, amounts := range b.capAmounts {
		var m money
		for cur, a := range amounts {
			m.add(cur, a.Records, a.Amount)
		}
		cur, v, ok := m.single(b.rep.Currency)
		if !ok || cur != b.rep.Currency {
			out.Unavailable = []economics.Unavailable{economics.UnavailableNoSingleCurrency}
			return nil
		}
		used[i] = v
	}
	daily, monthly, err := resolver.Resolve(ctx, b.tenant, b.agent, used[0], used[1])
	if err != nil {
		return err
	}
	out.Daily, out.Monthly = daily, monthly
	return nil
}

func periodScope(q *PeriodQuery) (PeriodScope, error) {
	if q.Preset == "" {
		q.Preset = DefaultPreset
	}
	if q.Dimension == "" {
		q.Dimension = DimensionApplication
	}
	switch {
	case !slices.Contains(Dimensions(), q.Dimension):
		return PeriodScope{}, fmt.Errorf("unknown dimension %q", string(q.Dimension))
	case !slices.Contains([]View{"", ViewSummary, ViewSessions}, q.View):
		return PeriodScope{}, fmt.Errorf("unknown view %q: use summary or sessions", string(q.View))
	case q.Currency != "" && !currencyCode.MatchString(q.Currency):
		return PeriodScope{}, fmt.Errorf("currency %q is not a three-letter code as recorded, for example EUR", q.Currency)
	case q.AllTenants && (q.TenantID != "" || q.AgentID != ""):
		return PeriodScope{}, fmt.Errorf("every tenant is one scope: it takes no tenant or AI use case")
	case q.AllTenants && q.Dimension.needsOneTenant():
		return PeriodScope{}, fmt.Errorf("the %s dimension needs one tenant: its names are scoped to a tenant", string(q.Dimension))
	case q.AllTenants:
		return PeriodScope{TenantScope: TenantScopeAllTenants}, nil
	}
	if q.TenantID == "" {
		q.TenantID = "default"
	}
	return PeriodScope{TenantScope: TenantScopeTenant, TenantID: q.TenantID, AgentID: q.AgentID}, nil
}

var currencyCode = regexp.MustCompile(`^[A-Z]{3}$`)

// periodBuilder holds what one snapshot read, until the report is
// assembled from it.
type periodBuilder struct {
	rep  *PeriodReport
	view View
	// readAt is the read time, UTC: its day and month are the windows of
	// the caps and of the active-consumer counts.
	readAt    time.Time
	dimension Dimension
	// rankCurrency is the currency the breakdown is ranked and shared in.
	rankCurrency  string
	tenant, agent string

	// Groups by bucket and applied rates (totals, trend, drivers); split is
	// the current period by the breakdown's dimension, session grouping and
	// consumer type; prevRows the previous one by the dimension.
	cur, prev, split, prevRows []evidence.EconomicsGroup
	curBoundary, prevBoundary  evidence.SettlementBoundary
	// crossed: settlement crossed an end of the current, the previous period.
	crossed               [2]bool
	sessions              evidence.IdentifiedSessions
	sessionList           []evidence.PeriodSession
	active                []evidence.ActiveConsumers // period, previous, 1d, 7d, 30d
	windows               []evidence.TimeWindow
	curActive, prevActive map[time.Time]evidence.ActiveConsumers
	rowActive             map[string]evidence.ActiveConsumers
	denials               map[evidence.UseCaseKey]map[string]evidence.DenialCount

	// The UTC day and the calendar month of the read time, and the recorded
	// amounts in them: what a cap is compared with.
	withBudgets bool
	// withSessionList reads the period's identified sessions.
	withSessionList bool
	capWindows      [2]evidence.TimeWindow
	capAmounts      [2]map[string]evidence.CurrencyAmount
}

func (b *periodBuilder) scope(from, to time.Time) evidence.EconomicsScope {
	return evidence.EconomicsScope{TenantID: b.tenant, AgentID: b.agent, From: from, To: to}
}

// read performs every read of the report inside the snapshot.
func (b *periodBuilder) read(ctx context.Context, r *evidence.EconomicsRead) error {
	p, pp := b.rep.Period, b.rep.PreviousPeriod
	cur, prev := b.scope(p.From, p.To), b.scope(pp.From, pp.To)
	bucket := p.bucketSize()
	// The daily, 7-day and 30-day windows end at the read time, like the
	// presets they are named after. The day is the read's, not the period
	// end's: a read in the last second of a day ends at the next midnight.
	day := time.Date(b.readAt.Year(), b.readAt.Month(), b.readAt.Day(), 0, 0, 0, 0, time.UTC)
	end := p.To
	if !day.Before(end) { // a read at midnight: the day that just began
		end = day.Add(time.Second)
	}
	b.windows = []evidence.TimeWindow{
		{From: p.From, To: p.To},
		{From: pp.From, To: pp.To},
		{From: day, To: end},
		{From: day.AddDate(0, 0, -6), To: end},
		{From: day.AddDate(0, 0, -29), To: end},
	}
	groups := func(dst *[]evidence.EconomicsGroup, scope evidence.EconomicsScope, keys evidence.EconomicsKeys) func() error {
		return func() (err error) {
			*dst, err = r.Groups(ctx, scope, keys)
			return err
		}
	}
	// Every read parses each record of its window once, so the current
	// period is read twice, not once per figure: by bucket and rates, and by
	// the breakdown's dimension with the session and consumer-type keys. A
	// view reads only what its sections are made of.
	figures, split, full := b.view != ViewSessions, b.view != ViewSummary, b.view == ""
	dimension, ownKeys := dimensionKeys(b.dimension)
	// Every view qualifies its figures by the current period's settlement.
	steps := []func() error{func() (err error) { b.curBoundary, err = r.SettlementBoundary(ctx, cur); return err }}
	if figures {
		byBucket := evidence.EconomicsKeys{Bucket: bucket, Rates: true}
		steps = append(steps,
			groups(&b.cur, cur, byBucket),
			groups(&b.prev, prev, byBucket),
			func() (err error) { b.prevBoundary, err = r.SettlementBoundary(ctx, prev); return err },
			func() (err error) {
				b.active, err = r.ActiveConsumers(ctx, b.tenant, b.agent, b.windows...)
				return err
			},
			func() (err error) { b.curActive, err = r.ActiveConsumersByBucket(ctx, cur, bucket); return err },
			func() (err error) { b.prevActive, err = r.ActiveConsumersByBucket(ctx, prev, bucket); return err },
		)
	}
	if split {
		keys := evidence.EconomicsKeys{SessionGroup: true}
		if full {
			keys = dimension
			keys.SessionGroup, keys.ConsumerType = true, true
		}
		steps = append(steps,
			groups(&b.split, cur, keys),
			func() (err error) { b.sessions, err = r.IdentifiedSessions(ctx, cur); return err },
		)
	}
	if full {
		steps = append(steps, func() (err error) { b.denials, err = r.BudgetDenialsByUseCase(ctx, cur); return err })
		if ownKeys {
			steps = append(steps, groups(&b.prevRows, prev, dimension))
		}
		if key, ok := dimensionActivityKey(b.dimension); ok {
			steps = append(steps, func() (err error) { b.rowActive, err = r.ActiveConsumersBy(ctx, cur, key); return err })
		}
	}
	if b.withSessionList {
		steps = append(steps, func() (err error) {
			b.sessionList, _, err = r.PeriodSessions(ctx, cur, evidence.MaxPeriodSessions)
			return err
		})
	}
	if b.withBudgets {
		month := time.Date(day.Year(), day.Month(), 1, 0, 0, 0, 0, time.UTC)
		b.capWindows = [2]evidence.TimeWindow{{From: day, To: end}, {From: month, To: end}}
		for i := range b.capWindows {
			steps = append(steps, func() (err error) {
				b.capAmounts[i], err = r.Amounts(ctx, b.scope(b.capWindows[i].From, b.capWindows[i].To))
				return err
			})
		}
	}
	for _, step := range steps {
		if err := step(); err != nil {
			return err
		}
	}
	if full && !ownKeys {
		b.prevRows = b.prev // model and provider are keys of every read
	}
	return nil
}

// dimensionKeys are the grouping keys of a dimension's read. own is false
// for the dimensions every read already groups by.
func dimensionKeys(d Dimension) (keys evidence.EconomicsKeys, own bool) {
	switch d {
	case DimensionApplication:
		return evidence.EconomicsKeys{UseCase: true}, true
	case DimensionConsumerDepartment:
		return evidence.EconomicsKeys{ConsumerType: true, ConsumerDepartment: true}, true
	case DimensionConsumerTeam:
		return evidence.EconomicsKeys{ConsumerType: true, ConsumerTeam: true}, true
	case DimensionConsumer:
		return evidence.EconomicsKeys{Consumer: true}, true
	case DimensionApplicationTeam:
		return evidence.EconomicsKeys{ApplicationTeam: true}, true
	}
	return keys, false
}

func dimensionActivityKey(d Dimension) (evidence.ConsumerActivityKey, bool) {
	switch d {
	case DimensionApplication:
		return evidence.ActivityByUseCase, true
	case DimensionConsumerDepartment:
		return evidence.ActivityByDepartment, true
	case DimensionConsumerTeam:
		return evidence.ActivityByTeam, true
	case DimensionApplicationTeam:
		return evidence.ActivityByApplicationTeam, true
	}
	return "", false
}

// money accumulates amounts per recorded currency.
type money struct {
	amounts        map[string]float64
	unknown        float64
	unknownRecords int
}

func (m *money) add(cur string, records int, amount float64) {
	if amount == 0 {
		return
	}
	if cur == "" {
		m.unknown += amount
		m.unknownRecords += records
		return
	}
	if m.amounts == nil {
		m.amounts = map[string]float64{}
	}
	m.amounts[cur] += amount
}

// sub removes records and their amount: what add put in.
func (m *money) sub(cur string, records int, amount float64) {
	if cur == "" {
		m.unknown -= amount
		m.unknownRecords -= records
		return
	}
	if m.amounts[cur] -= amount; math.Abs(m.amounts[cur]) < 1e-12 {
		delete(m.amounts, cur)
	}
}

func (m *money) addAll(o *money) {
	for cur, v := range o.amounts {
		m.add(cur, 0, v)
	}
	m.unknown += o.unknown
	m.unknownRecords += o.unknownRecords
}

func (m *money) amount() Amount {
	out := Amount{Amounts: map[string]float64{}}
	for cur, v := range m.amounts {
		out.Amounts[cur] = v
	}
	if m.unknownRecords > 0 {
		out.UnknownCurrency = &UnknownCurrency{Records: m.unknownRecords, Amount: m.unknown}
	}
	return out
}

// single returns the amount when it is in exactly one known currency (the
// fallback when nothing was charged: a measured zero).
func (m *money) single(fallback string) (currency string, value float64, ok bool) {
	if m.unknownRecords > 0 || len(m.amounts) > 1 {
		return "", 0, false
	}
	for cur, v := range m.amounts {
		return cur, v, true
	}
	return fallback, 0, true
}

// cohort accumulates the figures of a set of groups.
type cohort struct {
	records, modelRequests, refused, unpriced int
	spend, requestCost, otherCost             money
	tokens                                    TokenCounts
}

func (c *cohort) add(g *evidence.ReceiptGroup) {
	facts := g.Facts()
	c.records += g.Records
	c.spend.add(g.Currency, g.Records, g.Cost)
	c.tokens.Input += g.Input
	c.tokens.Output += g.Output
	c.tokens.CacheRead += g.CacheRead
	c.tokens.CacheWrite += g.CacheWrite
	c.tokens.CacheWriteExtended += g.CacheWriteExtended
	requestCost, admitted, refused := requestClass(g, facts.Kind)
	c.modelRequests += admitted
	c.refused += refused
	if requestCost {
		c.requestCost.add(g.Currency, g.Records, g.Cost)
	} else {
		c.otherCost.add(g.Currency, g.Records, g.Cost)
	}
	if economics.IsUnpricedModelCall(facts) {
		c.unpriced += g.Records
	}
}

func cohortOf(groups []evidence.EconomicsGroup) cohort {
	var c cohort
	for i := range groups {
		c.add(&groups[i].ReceiptGroup)
	}
	return c
}

func ptr[T any](v T) *T { return &v }

// crossesPeriod reports whether settlement crossed an end of a window: a
// request of the window whose cost is not in it yet, or an amount in it
// that settles a request decided before it.
func crossesPeriod(b evidence.SettlementBoundary) bool {
	carried := 0
	for _, a := range b.CarriedIn {
		carried += a.Records
	}
	return b.Pending > 0 || carried > 0
}

// costPerRequest is the cohort's request cost over its admitted model
// requests: the same scope, period, currency and requests on both sides.
// crossed says settlement crossed an end of the cohort's period: the cost
// and the requests are then not the same requests, and no ratio is derived
// from them.
func (c *cohort) costPerRequest(fallback string, crossed bool) Ratio {
	var why []economics.Unavailable
	if c.modelRequests == 0 {
		why = append(why, economics.UnavailableZeroDenominator)
	}
	if crossed {
		why = append(why, economics.UnavailableSettlementCrosses)
	}
	cur, amount, ok := c.requestCost.single(fallback)
	if !ok {
		why = append(why, economics.UnavailableNoSingleCurrency)
	}
	if c.unpriced > 0 {
		why = append(why, economics.UnavailableUnpricedUsage)
	}
	if len(why) > 0 {
		return Ratio{Unavailable: why}
	}
	return Ratio{Value: ptr(amount / float64(c.modelRequests)), Currency: cur}
}

// peopleChange compares the active people of two periods. A period with
// requests none of which identifies its consumer has no count of people.
func peopleChange(cur, prev evidence.ActiveConsumers, equalLength bool) Change {
	for _, a := range [2]evidence.ActiveConsumers{cur, prev} {
		if equalLength && a.Unmeasured() {
			return Change{Reasons: []economics.NotComparableReason{economics.ReasonConsumerUnidentified}}
		}
	}
	return countChange(cur.Humans, prev.Humans, equalLength)
}

func countChange(cur, prev int, equalLength bool) Change {
	if !equalLength {
		return Change{Reasons: []economics.NotComparableReason{economics.ReasonUnequalPeriodLength}}
	}
	out := Change{Absolute: ptr(float64(cur - prev))}
	if prev > 0 {
		out.Relative = ptr(float64(cur-prev) / float64(prev))
	} else {
		out.Reasons = []economics.NotComparableReason{economics.ReasonZeroBaseline}
	}
	return out
}

func amountChange(cur, prev float64, blockers []economics.NotComparableReason) Change {
	if len(blockers) > 0 {
		return Change{Reasons: blockers}
	}
	out := Change{Absolute: ptr(cur - prev)}
	if prev > 0 {
		out.Relative = ptr((cur - prev) / prev)
	} else {
		out.Reasons = []economics.NotComparableReason{economics.ReasonZeroBaseline}
	}
	return out
}

// spendChange compares two amounts currency by currency. An amount without
// a recorded currency has no unit to compare in and gets no change.
func spendChange(cur, prev *money, blockers []economics.NotComparableReason) map[string]Change {
	out := map[string]Change{}
	for c, v := range cur.amounts {
		out[c] = amountChange(v, prev.amounts[c], blockers)
	}
	for c, v := range prev.amounts {
		if _, seen := out[c]; !seen {
			out[c] = amountChange(0, v, blockers)
		}
	}
	return out
}

// blockers are the reasons two cohorts of the report's periods have no
// comparable amount: unequal lengths, unpriced usage on either side (the
// recorded amount is then a floor) or a settlement still outstanding.
func (b *periodBuilder) blockers(cur, prev *cohort) []economics.NotComparableReason {
	var out []economics.NotComparableReason
	if !b.rep.PreviousPeriod.EqualLength {
		out = append(out, economics.ReasonUnequalPeriodLength)
	}
	if cur.unpriced > 0 || prev.unpriced > 0 {
		out = append(out, economics.ReasonUnpricedUsage)
	}
	if b.curBoundary.Pending > 0 || b.prevBoundary.Pending > 0 {
		out = append(out, economics.ReasonPendingSettlement)
	}
	return out
}

func (b *periodBuilder) assemble() {
	rep := b.rep
	b.crossed = [2]bool{crossesPeriod(b.curBoundary), crossesPeriod(b.prevBoundary)}
	var cur, prev cohort
	if b.view != ViewSessions {
		cur, prev = cohortOf(b.cur), cohortOf(b.prev)
		rep.Current = b.figures(b.cur, &cur, rep.Period.From, rep.Period.To, b.curBoundary, b.active[0])
		rep.Previous = b.figures(b.prev, &prev, rep.PreviousPeriod.From, rep.PreviousPeriod.To, b.prevBoundary, b.active[1])

		equal := rep.PreviousPeriod.EqualLength
		rep.Change = PeriodChange{
			Spend:           spendChange(&cur.spend, &prev.spend, b.blockers(&cur, &prev)),
			ModelRequests:   countChange(cur.modelRequests, prev.modelRequests, equal),
			CostPerRequest:  ratioChange(rep.Current.CostPerRequest, rep.Previous.CostPerRequest, equal),
			ActiveHumans:    peopleChange(b.active[0], b.active[1], equal),
			PricingIdentity: pricingIdentity(b.cur, b.prev),
		}
		rep.Trend = trend(b.cur, b.curActive, rep.Period.From, rep.Period.To, rep.Period.bucketSize(), true)
		rep.PreviousTrend = trend(b.prev, b.prevActive, rep.PreviousPeriod.From, rep.PreviousPeriod.To, rep.Period.bucketSize(), false)
		for i, label := range []string{"1d", "7d", "30d"} {
			w := b.windows[2+i]
			rep.Consumers.ActiveWindows = append(rep.Consumers.ActiveWindows, ActiveWindow{Window: label, From: w.From, To: w.To, ActiveConsumers: b.active[2+i]})
		}
	}
	if b.view != ViewSummary {
		rep.Sessions = b.sessionEconomics()
	}
	if b.view == "" {
		rep.Breakdown = b.breakdown(&cur)
		rep.Consumers.ByType, rep.Consumers.AttributionCoverage = b.consumerTypes()
		rep.Drivers = b.drivers(&cur, &prev)
		rep.BudgetDenials = budgetDenials(b.denials)
	}
}

func receiptGroups(groups []evidence.EconomicsGroup) []evidence.ReceiptGroup {
	out := make([]evidence.ReceiptGroup, len(groups))
	for i := range groups {
		out[i] = groups[i].ReceiptGroup
	}
	return out
}

func (b *periodBuilder) figures(groups []evidence.EconomicsGroup, c *cohort, from, to time.Time, boundary evidence.SettlementBoundary, active evidence.ActiveConsumers) PeriodFigures {
	rep := b.rep
	receipt := assembleReceipt(ReceiptScope{TenantID: b.tenant, AgentID: b.agent, From: from, To: to}, rep.Currency, receiptGroups(groups), boundary.Pending)
	receipt.GeneratedAt = rep.GeneratedAt
	var carried money
	carriedIn := 0
	for cur, a := range boundary.CarriedIn {
		carried.add(cur, a.Records, a.Amount)
		carriedIn += a.Records
	}
	out := PeriodFigures{
		Receipt: receipt, ModelRequests: c.modelRequests, RefusedRequests: c.refused,
		RequestCost: c.requestCost.amount(), OtherCost: c.otherCost.amount(),
		CostPerRequest:  c.costPerRequest(rep.Currency, crossesPeriod(boundary)),
		Settlement:      SettlementFigures{Pending: boundary.Pending, CarriedIn: carriedIn, CarriedInAmount: carried.amount()},
		ActiveConsumers: active,
	}
	out.CacheEconomics, out.CacheEconomicsByModel = cacheEconomics(groups)
	t := receipt.Tokens
	switch input := t.Input + t.CacheRead + t.CacheWrite; {
	case input == 0:
		out.CacheReadShare = Ratio{Unavailable: []economics.Unavailable{economics.UnavailableZeroDenominator}}
	case t.RecordsWithoutCacheCount > 0:
		out.CacheReadShare = Ratio{Unavailable: []economics.Unavailable{economics.UnavailableCacheCountsUnknown}}
	default:
		out.CacheReadShare = Ratio{Value: ptr(float64(t.CacheRead) / float64(input))}
	}
	return out
}

// ratioChange compares two cost-per-request ratios. A ratio that is absent
// on either side has no comparable value.
func ratioChange(cur, prev Ratio, equalLength bool) Change {
	var why []economics.NotComparableReason
	if !equalLength {
		why = append(why, economics.ReasonUnequalPeriodLength)
	}
	for _, r := range [2]Ratio{cur, prev} {
		for _, u := range r.Unavailable {
			switch u {
			case economics.UnavailableZeroDenominator:
				why = appendReason(why, economics.ReasonEmptySide)
			case economics.UnavailableNoSingleCurrency:
				why = appendReason(why, economics.ReasonCurrencyMismatch)
			case economics.UnavailableUnpricedUsage:
				why = appendReason(why, economics.ReasonUnpricedUsage)
			case economics.UnavailableSettlementCrosses:
				why = appendReason(why, economics.ReasonSettlementCrosses)
			}
		}
	}
	if len(why) == 0 && cur.Currency != prev.Currency {
		why = append(why, economics.ReasonCurrencyMismatch)
	}
	if len(why) > 0 {
		return Change{Reasons: why}
	}
	return amountChange(*cur.Value, *prev.Value, nil)
}

func appendReason(list []economics.NotComparableReason, r economics.NotComparableReason) []economics.NotComparableReason {
	for _, have := range list {
		if have == r {
			return list
		}
	}
	return append(list, r)
}

// pricingIdentity says whether the records that carry or consumed something
// were calculated with the same prices in both periods.
func pricingIdentity(cur, prev []evidence.EconomicsGroup) string {
	identities := func(groups []evidence.EconomicsGroup) (ids map[[2]string]bool, known bool) {
		ids, known = map[[2]string]bool{}, true
		for i := range groups {
			g := &groups[i].ReceiptGroup
			if economics.Classify(g.Facts()).Source == economics.SourceNoCharge {
				continue
			}
			if economics.ProvenanceOf(g.PricingRevision, g.PricingDigest) != economics.ProvenanceRevisionRecorded {
				known = false
			}
			ids[[2]string{g.PricingRevision, g.PricingDigest}] = true
		}
		return ids, known
	}
	a, aKnown := identities(cur)
	p, pKnown := identities(prev)
	if !aKnown || !pKnown || len(a) == 0 || len(p) == 0 {
		return PricingUnknown
	}
	if len(a) != len(p) {
		return PricingDifferent
	}
	for id := range a {
		if !p[id] {
			return PricingDifferent
		}
	}
	return PricingSame
}

// trend lists every bucket of [from, to), also those without a record.
func trend(groups []evidence.EconomicsGroup, active map[time.Time]evidence.ActiveConsumers, from, to time.Time, size time.Duration, running bool) []TrendBucket {
	by := map[time.Time]*cohort{}
	for i := range groups {
		c := by[groups[i].Bucket]
		if c == nil {
			c = &cohort{}
			by[groups[i].Bucket] = c
		}
		c.add(&groups[i].ReceiptGroup)
	}
	var out []TrendBucket
	for start := from; start.Before(to); start = start.Add(size) {
		tb := TrendBucket{Start: start, Amounts: map[string]float64{}}
		if c := by[start]; c != nil {
			tb.Amounts, tb.ModelRequests, tb.Tokens = c.spend.amount().Amounts, c.modelRequests, c.tokens
			tb.UnknownCurrencyAmount = c.spend.unknown
		}
		a := active[start]
		tb.ActiveHumans, tb.ActiveServices, tb.ConsumersUnidentified = a.Humans, a.Services, a.Unmeasured()
		tb.Provisional = running && !start.Add(size).Before(to)
		out = append(out, tb)
	}
	return out
}

type rowKey struct {
	tenant, key, ptype string
	unknown            bool
}

func (b *periodBuilder) rowKey(g *evidence.EconomicsGroup) rowKey {
	unknown := g.Consumer.PrincipalType == ""
	switch b.dimension {
	case DimensionApplication:
		return rowKey{tenant: g.TenantID, key: g.AgentID}
	case DimensionModel:
		return rowKey{key: g.Model}
	case DimensionProvider:
		return rowKey{key: g.Provider}
	case DimensionConsumerDepartment:
		return rowKey{key: g.Consumer.Department, unknown: unknown}
	case DimensionConsumerTeam:
		return rowKey{key: g.Consumer.Team, unknown: unknown}
	case DimensionConsumer:
		return rowKey{key: g.Consumer.PrincipalID, ptype: g.Consumer.PrincipalType, unknown: unknown}
	default:
		return rowKey{key: g.ApplicationTeam}
	}
}

func (b *periodBuilder) breakdown(total *cohort) PeriodBreakdown {
	type pair struct{ cur, prev cohort }
	rows := map[rowKey]*pair{}
	fold := func(groups []evidence.EconomicsGroup, prev bool) {
		for i := range groups {
			k := b.rowKey(&groups[i])
			p := rows[k]
			if p == nil {
				p = &pair{}
				rows[k] = p
			}
			if prev {
				p.prev.add(&groups[i].ReceiptGroup)
			} else {
				p.cur.add(&groups[i].ReceiptGroup)
			}
		}
	}
	fold(b.split, false)
	fold(b.prevRows, true)

	currency := b.rankCurrency
	periodAmount := total.spend.amounts[currency]
	// A share is a part of a whole made of non-negative parts.
	shares := periodAmount > 0
	for _, p := range rows {
		shares = shares && p.cur.spend.amounts[currency] >= 0
	}
	out := PeriodBreakdown{Dimension: b.dimension, Currency: currency, Rows: []BreakdownRow{}}
	for k, p := range rows {
		// The settlement boundary is the scope's, not a row's: when it is
		// crossed no row can show its cost and its requests to be the same.
		row := BreakdownRow{
			Key: k.key, TenantID: k.tenant, PrincipalType: k.ptype, UnknownConsumer: k.unknown,
			Spend: p.cur.spend.amount(), ModelRequests: p.cur.modelRequests,
			CostPerRequest: p.cur.costPerRequest(currency, b.crossed[0]),
			PreviousSpend:  p.prev.spend.amount(), PreviousModelRequests: p.prev.modelRequests,
			SpendChange: spendChange(&p.cur.spend, &p.prev.spend, b.blockers(&p.cur, &p.prev)),
		}
		if _, has := p.cur.spend.amounts[currency]; has && shares {
			row.Share = ptr(p.cur.spend.amounts[currency] / periodAmount)
		}
		if b.rowActive != nil && !k.unknown {
			activityKey := k.key
			if b.dimension == DimensionApplication {
				activityKey = evidence.UseCaseActivityKey(k.tenant, k.key)
			}
			a := b.rowActive[activityKey]
			row.ActiveHumans, row.ConsumersUnidentified = ptr(a.Humans), a.Unmeasured()
		}
		out.Rows = append(out.Rows, row)
	}
	rankRows(out.Rows, currency)
	return out
}

// rankRows orders rows by their amount in currency, highest first. A row
// without an amount in it is listed after every row that has one, never
// ranked against them.
func rankRows(rows []BreakdownRow, currency string) {
	sort.Slice(rows, func(i, j int) bool {
		a, c := &rows[i], &rows[j]
		x, hasX := a.Spend.Amounts[currency]
		y, hasY := c.Spend.Amounts[currency]
		if hasX != hasY {
			return hasX
		}
		if x != y {
			return x > y
		}
		if a.UnknownConsumer != c.UnknownConsumer {
			return !a.UnknownConsumer
		}
		if a.TenantID != c.TenantID {
			return a.TenantID < c.TenantID
		}
		if a.Key != c.Key {
			return a.Key < c.Key
		}
		return a.PrincipalType < c.PrincipalType
	})
}

func (b *periodBuilder) sessionEconomics() SessionEconomics {
	parts := map[evidence.SessionGrouping]*cohort{
		evidence.SessionIdentified: {}, evidence.SessionRequestOnly: {}, evidence.SessionExternalCorrelation: {},
	}
	for i := range b.split {
		if c := parts[b.split[i].Session]; c != nil {
			c.add(&b.split[i].ReceiptGroup)
		}
	}
	identified := parts[evidence.SessionIdentified]
	// An ambiguous identifier's records leave the identified cohort: they
	// stay in the period's amounts, under ungrouped activity.
	var ambiguous cohort
	for cur, a := range b.sessions.AmbiguousAmounts {
		ambiguous.records += a.Records
		ambiguous.spend.add(cur, a.Records, a.Amount)
		identified.records -= a.Records
		identified.spend.sub(cur, a.Records, a.Amount)
	}
	var ungrouped cohort
	for _, c := range []*cohort{parts[evidence.SessionRequestOnly], parts[evidence.SessionExternalCorrelation], &ambiguous} {
		ungrouped.records += c.records
		ungrouped.spend.addAll(&c.spend)
	}
	sessionCohort := func(c *cohort) SessionCohort { return SessionCohort{Records: c.records, Spend: c.spend.amount()} }
	out := SessionEconomics{
		Sessions: b.sessions.Sessions, AmbiguousIdentifiers: b.sessions.Ambiguous,
		Identified: sessionCohort(identified),
		Ungrouped: UngroupedActivity{
			SessionCohort: sessionCohort(&ungrouped), RequestOnly: sessionCohort(parts[evidence.SessionRequestOnly]),
			ExternalCorrelation: sessionCohort(parts[evidence.SessionExternalCorrelation]), AmbiguousIdentifier: sessionCohort(&ambiguous),
		},
	}
	for i := range b.sessionList {
		ps := &b.sessionList[i]
		var spend money
		for cur, a := range ps.Amounts {
			spend.add(cur, a.Records, a.Amount)
		}
		out.List = append(out.List, SessionRow{
			TenantID: ps.TenantID, AgentID: ps.AgentID, SessionID: ps.SessionID,
			OwnerPrincipalID: ps.OwnerPrincipalID, OwnerType: ps.OwnerType,
			Requests: ps.Requests, Denied: ps.Denied, Failed: ps.Failed, Spend: spend.amount(),
			FirstActivity: ps.FirstSeen, LastActivity: ps.LastSeen, BeganEarlier: ps.BeganEarlier,
		})
	}
	if out.Sessions == 0 {
		none := []economics.Unavailable{economics.UnavailableNoIdentifiedSessions}
		out.CostPerSession, out.Coverage = Ratio{Unavailable: none}, Ratio{Unavailable: none}
		return out
	}
	currency := b.rep.Currency
	cur, amount, single := identified.spend.single(currency)
	var why []economics.Unavailable
	if !single {
		why = append(why, economics.UnavailableNoSingleCurrency)
	}
	if amount < 0 {
		why = append(why, economics.UnavailableNonPositiveAmount)
	}
	// An amount that is a floor, or that a pending settlement will still
	// raise, is not divided by the sessions it is a part of.
	if identified.unpriced > 0 {
		why = append(why, economics.UnavailableUnpricedUsage)
	}
	if b.curBoundary.Pending > 0 {
		why = append(why, economics.UnavailableSettlementCrosses)
	}
	if len(why) > 0 {
		out.CostPerSession = Ratio{Unavailable: why}
	} else {
		out.CostPerSession = Ratio{Value: ptr(amount / float64(out.Sessions)), Currency: cur}
	}
	out.Coverage = coverage(&identified.spend, &ungrouped.spend, currency)
	return out
}

// coverage is part's share of part and rest together, both from the same
// records of one snapshot. It is absent when they are not one amount in one
// currency, and when an adjustment makes either of them negative: the part
// would then be more than the whole. The amounts are in the report either way.
func coverage(part, rest *money, fallback string) Ratio {
	var whole money
	whole.addAll(part)
	whole.addAll(rest)
	cur, total, ok := whole.single(fallback)
	const eps = 1e-12
	switch {
	case !ok:
		return Ratio{Unavailable: []economics.Unavailable{economics.UnavailableNoSingleCurrency}}
	case part.amounts[cur] < -eps || rest.amounts[cur] < -eps:
		return Ratio{Unavailable: []economics.Unavailable{economics.UnavailableNonPositiveAmount}}
	case total < eps:
		return Ratio{Unavailable: []economics.Unavailable{economics.UnavailableZeroDenominator}}
	}
	return Ratio{Value: ptr(part.amounts[cur] / total)}
}

// consumerTypes is the period's activity per kind of consumer, and the part
// of its amount recorded with one.
func (b *periodBuilder) consumerTypes() ([]ConsumerTypeFigures, Ratio) {
	types := map[string]*cohort{ConsumerTypeHuman: {}, ConsumerTypeService: {}, ConsumerTypeUnknown: {}}
	var attributed money
	for i := range b.split {
		g := &b.split[i]
		name := g.Consumer.PrincipalType
		if name == "" {
			name = ConsumerTypeUnknown
		}
		c := types[name]
		if c == nil { // a type this version does not know is still a consumer
			c = &cohort{}
			types[name] = c
		}
		c.add(&g.ReceiptGroup)
		if g.Consumer.PrincipalType != "" {
			attributed.add(g.Currency, g.Records, g.Cost)
		}
	}
	names := make([]string, 0, len(types))
	for name := range types {
		names = append(names, name)
	}
	order := map[string]int{ConsumerTypeHuman: 0, ConsumerTypeService: 1, ConsumerTypeUnknown: 3}
	sort.Slice(names, func(i, j int) bool {
		oi, iok := order[names[i]]
		oj, jok := order[names[j]]
		if !iok {
			oi = 2
		}
		if !jok {
			oj = 2
		}
		if oi != oj {
			return oi < oj
		}
		return names[i] < names[j]
	})
	var out []ConsumerTypeFigures
	for _, name := range names {
		c := types[name]
		out = append(out, ConsumerTypeFigures{Type: name, Records: c.records, ModelRequests: c.modelRequests, Spend: c.spend.amount()})
	}
	return out, coverage(&attributed, &types[ConsumerTypeUnknown].spend, b.rep.Currency)
}
