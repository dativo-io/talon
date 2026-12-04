// Package costs is the shared cost-report projection behind `talon costs` and
// the operations console (#535). It owns the calendar windows, the payload
// shape and the budget-status vocabulary; the SQL aggregations stay in
// internal/evidence and the effective-cap resolution stays with its callers
// (the CLI's server-first tri-state resolver, or a runtime probe). No caller
// may re-derive any number this package produces.
//
// Semantics are those `talon costs` has always had: UTC calendar day
// [00:00, +24h), UTC calendar month, and a 7-day window that ends with today;
// every amount is in the active pricing table's currency and sums
// execution.cost over every record class in scope (denied and unpriced records
// contribute 0, never a fabricated price).
//
// What the report measures is Talon-observed usage on its own route: the
// cost Talon calculated from the pricing table for each recorded request,
// the token counts providers reported, and the requests a spending cap
// denied before dispatch (#580). It is an accounting estimate, not the
// provider's invoice, and usage that does not pass through Talon is not in it.
package costs

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/dativo-io/talon/internal/evidence"
)

// Window is one evaluation of the calendar windows at Now, all UTC.
type Window struct {
	Now        time.Time
	DayStart   time.Time // today 00:00 UTC
	DayEnd     time.Time // tomorrow 00:00 UTC (exclusive)
	MonthStart time.Time
	MonthEnd   time.Time // first day of next month (exclusive)
	WeekStart  time.Time // DayStart - 6 days: the 7-day window is [WeekStart, DayEnd)
}

// WindowAt computes the windows `talon costs` uses for a given instant.
func WindowAt(now time.Time) Window {
	now = now.UTC()
	dayStart := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	monthStart := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	return Window{
		Now:        now,
		DayStart:   dayStart,
		DayEnd:     dayStart.Add(24 * time.Hour),
		MonthStart: monthStart,
		MonthEnd:   monthStart.AddDate(0, 1, 0),
		WeekStart:  dayStart.AddDate(0, 0, -6),
	}
}

// Breakdown selects which view of the tenant's spend the report carries. The
// views mirror the `talon costs` flags one-to-one.
type Breakdown string

const (
	// BreakdownAgents is the default tenant view: per-agent spend, tenant
	// budgets and cache usage.
	BreakdownAgents Breakdown = "agents"
	// BreakdownModel is `--by-model`: per-model spend for the tenant or one agent.
	BreakdownModel Breakdown = "model"
	// BreakdownProvider is `--by-provider`.
	BreakdownProvider Breakdown = "provider"
	// BreakdownTeam is `--by-team`: per-team spend for the whole tenant (the
	// evidence team field; records without one are "unassigned"). An agent
	// filter does not apply to this view.
	BreakdownTeam Breakdown = "team"
)

// Scope is what the report describes. An AgentID narrows the agents view to
// one agent (spend totals plus that agent's budgets, no cache figures), as
// `talon costs --agent` does.
//
// AllTenants describes the whole installation (#580, `talon costs
// --all-tenants`): every tenant's records, attributed per (tenant, AI use
// case) so two tenants' use cases of one name are never merged, including
// use cases that are no longer configured. TenantID and AgentID must be
// empty, the team view does not apply, and no budget is reported: caps are
// per AI use case, and their sum is not a cap anything enforces.
type Scope struct {
	TenantID   string
	AgentID    string
	Breakdown  Breakdown
	AllTenants bool
}

// Tenant scopes of a report.
const (
	TenantScopeTenant     = "tenant"
	TenantScopeAllTenants = "all_tenants"
)

// Source is the evidence-store surface the report reads. *evidence.Store
// satisfies it. Tenant "" spans every tenant in the methods that take one
// and are used for the all-tenants scope.
type Source interface {
	CostTotal(ctx context.Context, tenantID, agentID string, from, to time.Time) (float64, error)
	CostByAgent(ctx context.Context, tenantID string, from, to time.Time) (map[string]float64, error)
	CostByModel(ctx context.Context, tenantID, agentID string, from, to time.Time) (map[string]float64, error)
	CostByProvider(ctx context.Context, tenantID, agentID string, from, to time.Time) (map[string]float64, error)
	CostByTeam(ctx context.Context, tenantID string, from, to time.Time) (map[string]float64, error)
	CostByTenantAgent(ctx context.Context, from, to time.Time) ([]evidence.TenantAgentCost, error)
	CacheSavings(ctx context.Context, tenantID string, from, to time.Time) (hits int64, costSaved float64, err error)
	CountInRange(ctx context.Context, tenantID, agentID string, from, to time.Time) (int, error)
	CountUnpriced(ctx context.Context, tenantID, agentID string, from, to time.Time) (int, error)
	CurrencyAmountsInRange(ctx context.Context, tenantID, agentID string, from, to time.Time) (map[string]evidence.CurrencyAmount, error)
	CurrencyAmountsByDay(ctx context.Context, tenantID, agentID string, from, to time.Time) (map[string]map[string]evidence.CurrencyAmount, error)
	TokenTotals(ctx context.Context, tenantID, agentID string, from, to time.Time) (evidence.TokenTotals, error)
	TokenTotalsByModel(ctx context.Context, tenantID, agentID string, from, to time.Time) (map[string]evidence.TokenTotals, error)
	TokenTotalsByProvider(ctx context.Context, tenantID, agentID string, from, to time.Time) (map[string]evidence.TokenTotals, error)
	BudgetDenialsByUseCase(ctx context.Context, tenantID, agentID string, from, to time.Time) (map[evidence.UseCaseKey]map[string]evidence.DenialCount, error)
}

// BudgetResolver supplies the effective daily/monthly caps for a scope. The
// used amounts are passed in so a resolver that already knows the caps can
// return the usage without re-querying; a resolver that answers from a running
// server may return the server's own used figures verbatim (the CLI does).
// A nil daily or monthly result means "no cap known for this scope"; it is
// reported as such, never as 0.
type BudgetResolver interface {
	Resolve(ctx context.Context, tenantID, agentID string, dailyUsed, monthlyUsed float64) (daily, monthly *BudgetUsage, err error)
}

// Report is the `talon costs --json` contract. Field names keep their legacy
// _eur suffix for consumer compatibility; Currency is the authoritative unit
// of every amount (#216). The *_month_eur maps are additive (#535): the month
// breakdown the text output always printed next to the day breakdown.
type Report struct {
	TenantID string `json:"tenant_id"`
	// TenantScope is "tenant" (the report describes TenantID) or
	// "all_tenants" (#580: every tenant of the installation; TenantID is
	// empty). Additive.
	TenantScope string `json:"tenant_scope"`
	AgentID     string `json:"agent_id,omitempty"`
	Currency    string `json:"currency"`
	// Window bounds, so a consumer never has to guess the day/month/7d edges.
	Window WindowBounds `json:"window"`

	TodayEUR     float64 `json:"today_eur"`
	MonthEUR     float64 `json:"month_eur"`
	SevenDaysEUR float64 `json:"seven_days_eur"`

	ByAgentEUR         map[string]float64 `json:"by_agent_eur,omitempty"`
	ByAgentMonthEUR    map[string]float64 `json:"by_agent_month_eur,omitempty"`
	ByModelEUR         map[string]float64 `json:"by_model_eur,omitempty"`
	ByModelMonthEUR    map[string]float64 `json:"by_model_month_eur,omitempty"`
	ByProviderEUR      map[string]float64 `json:"by_provider_eur,omitempty"`
	ByProviderMonthEUR map[string]float64 `json:"by_provider_month_eur,omitempty"`
	ByTeamEUR          map[string]float64 `json:"by_team_eur,omitempty"`
	ByTeamMonthEUR     map[string]float64 `json:"by_team_month_eur,omitempty"`

	// ByUseCase is the all-tenants view's spend per (tenant, AI use case)
	// (#580), ordered by tenant then use case: one row for every use case
	// with a record in the day or month window, configured today or not.
	// Currency comparability is decided per row (UseCaseSpend).
	ByUseCase []UseCaseSpend `json:"by_use_case,omitempty"`

	DailyBudget   *BudgetUsage `json:"daily_budget,omitempty"`
	MonthlyBudget *BudgetUsage `json:"monthly_budget,omitempty"`

	CacheSevenDays *CacheUsage `json:"cache_7d,omitempty"`
	// CacheMonth covers the UTC calendar month. Its JSON name predates the
	// calendar-month definition and is kept for compatibility.
	CacheMonth *CacheUsage `json:"cache_30d,omitempty"`

	// Currencies counts the priced records per amount window ("day",
	// "seven_days", "month") and per stamped currency ("" = written before
	// the currency field; rendered as the table currency, the unit the
	// shipped tables always used). A window whose priced records are not all
	// in Currency, because they span several currencies or because the one
	// recorded currency is not the configured one, is NOT a sum of comparable
	// values: its fields are still computed as they always were, but listed in
	// UnavailableFields with a warning, so no consumer presents them as a
	// total (#535 review rounds 3 and 4).
	Currencies map[string]map[string]int `json:"currencies,omitempty"`
	// CurrencyAmounts is the recorded cost per amount window and stamped
	// currency, next to the counts in Currencies (#580): when a window is
	// not one sum in Currency, these are its amounts, each in its own unit,
	// never added together or converted. "" is unstamped (the table
	// currency, as in Currencies).
	CurrencyAmounts map[string]map[string]float64 `json:"currency_amounts,omitempty"`

	// Daily is the recorded spend per UTC calendar day (#580), oldest first:
	// one entry for every day from the earlier of the 7-day and the month
	// window's start through today (at most 37), so the days of either
	// window add up to that window's currency_amounts. See DaySpend. A
	// failed query names "daily" in UnavailableFields.
	Daily []DaySpend `json:"daily,omitempty"`

	// Tokens is the provider-reported token usage per amount window ("day",
	// "seven_days", "month") over the request-class records in scope
	// (#580): fresh input, output, cache read and cache write, and how many
	// records carry usage, lack a cache count (unknown, not zero) or carry
	// a cost without usage (the pre-request estimate). Token counts have no
	// unit, so a currency mismatch leaves them measurements; a failed query
	// names "tokens.<window>" in UnavailableFields.
	Tokens map[string]*evidence.TokenTotals `json:"tokens,omitempty"`
	// TokensByModelMonth and TokensByProviderMonth are the calendar month's
	// token usage per model or provider, keyed as by_model_month_eur and
	// by_provider_month_eur (model and provider views only).
	TokensByModelMonth    map[string]evidence.TokenTotals `json:"tokens_by_model_month,omitempty"`
	TokensByProviderMonth map[string]evidence.TokenTotals `json:"tokens_by_provider_month,omitempty"`

	// BudgetDenials counts per amount window the requests a spending cap
	// denied before dispatch (#580); see BudgetDenials. A failed query names
	// "budget_denials.<window>" in UnavailableFields.
	BudgetDenials map[string]*BudgetDenials `json:"budget_denials,omitempty"`

	// UnpricedRecords counts allowed model calls in the calendar month whose
	// cost was not derived from a pricing-table price (pricing_known absent
	// or false). When positive, every amount above understates real spend by
	// an unknown figure; consumers show the count next to the amounts
	// instead of presenting them as complete.
	UnpricedRecords int `json:"unpriced_records"`

	// Warnings lists secondary queries that failed (7-day total, cache,
	// tenant totals). The affected figure is left at 0 as it always was; the
	// warning says so instead of letting the 0 pass for a measurement.
	Warnings []string `json:"warnings,omitempty"`
	// UnavailableFields names the JSON fields whose value is NOT a
	// measurement because of a warning above (machine-readable form of the
	// same fact): a consumer renders them as unavailable, never as 0.
	UnavailableFields []string `json:"unavailable_fields,omitempty"`
}

// WindowBounds is the Window as it appears in the report (RFC 3339, UTC).
type WindowBounds struct {
	DayStart   time.Time `json:"day_start"`
	DayEnd     time.Time `json:"day_end"`
	MonthStart time.Time `json:"month_start"`
	MonthEnd   time.Time `json:"month_end"`
	WeekStart  time.Time `json:"week_start"`
	WeekEnd    time.Time `json:"week_end"`
}

// BudgetUsage is one period's spend against its effective cap. Source names
// where the cap came from (agent_effective_cap, policy_cost_limits,
// server_<budget_source>, ...).
type BudgetUsage struct {
	UsedEUR  float64 `json:"used_eur"`
	LimitEUR float64 `json:"limit_eur"`
	Percent  float64 `json:"percent"`
	Source   string  `json:"source"`
	// StatusWord is the operator vocabulary (OK/WARNING/CRITICAL/BLOCKED)
	// serialized so no consumer re-derives it from Percent.
	StatusWord string `json:"status"`
}

// Status maps utilization to the operator status vocabulary of the
// cost-control contract (#144): WARNING and CRITICAL correspond one-to-one to
// the gateway's BudgetWarnThresholds evidence events; BLOCKED means new
// requests whose estimate exceeds the remaining headroom are denied before
// the provider is called.
func (b BudgetUsage) Status() string { return StatusWord(b.Percent) }

// StatusWord is Status for a bare utilization percentage.
func StatusWord(pct float64) string {
	switch {
	case pct >= 100:
		return "BLOCKED"
	case pct >= 95:
		return "CRITICAL"
	case pct >= 80:
		return "WARNING"
	default:
		return "OK"
	}
}

// NewBudgetUsage builds a BudgetUsage; a non-positive limit means no cap and
// yields nil.
func NewBudgetUsage(used, limit float64, source string) *BudgetUsage {
	if limit <= 0 {
		return nil
	}
	pct := 100 * used / limit
	return &BudgetUsage{UsedEUR: used, LimitEUR: limit, Percent: pct, Source: source, StatusWord: StatusWord(pct)}
}

// DaySpend is the recorded spend of one UTC calendar day in the report's
// scope: the day's priced records (a non-zero recorded cost, whatever the
// record class: a failed provider attempt that carries its estimate is
// spend on its day, #643) and their amount per stamped currency ("" is
// unstamped: the table currency, as in Currencies). The amounts are what
// CurrencyAmounts holds for a window, grouped by day: never added across
// currencies or converted. A day without a priced record has Records 0 and
// no amounts: no spend was recorded that day, which says nothing about
// usage outside Talon's route.
type DaySpend struct {
	Day     string             `json:"day"` // "2006-01-02", UTC
	Records int                `json:"records"`
	Amounts map[string]float64 `json:"amounts,omitempty"`
}

// UseCaseSpend is one (tenant, AI use case) row of the all-tenants view:
// recorded spend in the UTC day and calendar month, in the report currency.
// A period whose priced records of this use case are not all in that
// currency is not a sum: its amount is absent and UnavailableFields names it
// (spend_day / spend_month), the rule of the fleet rows.
type UseCaseSpend struct {
	TenantID          string   `json:"tenant_id"`
	AgentID           string   `json:"agent_id"`
	SpendDay          *float64 `json:"spend_day,omitempty"`
	SpendMonth        *float64 `json:"spend_month,omitempty"`
	UnavailableFields []string `json:"unavailable_fields,omitempty"`
}

// BudgetDenials is the gateway requests a spending cap denied before
// dispatch in one window (#580), by code (govcode.CostDenialCodes:
// budget_exceeded for an agent or organization daily/monthly cap,
// session_budget_exceeded for a session cap), from
// evidence.Store.BudgetDenialsByUseCase. Such a request was not dispatched
// and records cost 0; its pre-request estimate is not spend and no saving is
// derived from it. budget_unavailable and pricing_unavailable are other
// conditions; a native `talon run` cost denial records a prose reason and is
// not counted. Newest names the most recent of them, the signed record to
// open.
type BudgetDenials struct {
	Total            int            `json:"total"`
	ByCode           map[string]int `json:"by_code,omitempty"`
	NewestEvidenceID string         `json:"newest_evidence_id,omitempty"`
	NewestAt         *time.Time     `json:"newest_at,omitempty"`
}

// CacheUsage is cache-hit accounting over a window: hits and saved cost from
// cache-hit records, hit rate against every record of the tenant in the window.
type CacheUsage struct {
	Hits      int64   `json:"hits"`
	SavedEUR  float64 `json:"saved_eur"`
	HitRate   float64 `json:"hit_rate_percent"`
	TotalSeen int     `json:"total_seen"`
}

// Build produces the report for scope at window w. currency is the active
// pricing table's ISO-4217 code. budgets may be nil (no caps reported).
func Build(ctx context.Context, src Source, scope Scope, w Window, currency string, budgets BudgetResolver) (*Report, error) {
	if scope.Breakdown == "" {
		scope.Breakdown = BreakdownAgents
	}
	tenantScope := TenantScopeTenant
	switch {
	case scope.AllTenants && (scope.TenantID != "" || scope.AgentID != ""):
		return nil, fmt.Errorf("the all-tenants cost report takes no tenant or AI use case: open one tenant for that scope")
	case scope.AllTenants && scope.Breakdown == BreakdownTeam:
		return nil, fmt.Errorf("the team view needs one tenant")
	case scope.AllTenants:
		tenantScope = TenantScopeAllTenants
	case scope.TenantID == "":
		scope.TenantID = "default"
	}
	r := &Report{
		TenantID:    scope.TenantID,
		TenantScope: tenantScope,
		AgentID:     scope.AgentID,
		Currency:    currency,
		Window: WindowBounds{
			DayStart: w.DayStart, DayEnd: w.DayEnd,
			MonthStart: w.MonthStart, MonthEnd: w.MonthEnd,
			WeekStart: w.WeekStart, WeekEnd: w.DayEnd,
		},
	}
	var err error
	switch scope.Breakdown {
	case BreakdownModel, BreakdownProvider, BreakdownTeam:
		err = buildBreakdown(ctx, src, scope, w, r)
	case BreakdownAgents:
		if scope.AllTenants {
			err = buildAllTenants(ctx, src, w, r)
		} else {
			err = buildAgents(ctx, src, scope, w, budgets, r)
		}
	default:
		err = fmt.Errorf("unknown cost breakdown %q", scope.Breakdown)
	}
	if err != nil {
		return nil, err
	}
	return r, nil
}

// weekTotal fills seven_days_eur; a failure is a warning on the report, the
// figure stays 0 as it always did in the CLI, and the warning says so.
func weekTotal(ctx context.Context, src Source, tenant, agent string, w Window, r *Report) {
	v, err := src.CostTotal(ctx, tenant, agent, w.WeekStart, w.DayEnd)
	if err != nil {
		r.markUnavailable("seven_days_eur", err)
		return
	}
	r.SevenDaysEUR = v
}

// buildBreakdown fills the model, provider or team view: a day map, a month
// map, their sums as the day/month totals, and the 7-day total.
func buildBreakdown(ctx context.Context, src Source, scope Scope, w Window, r *Report) error {
	tenant, agent := scope.TenantID, scope.AgentID
	var (
		daily, monthly map[string]float64
		err            error
		label          string
	)
	switch scope.Breakdown {
	case BreakdownModel:
		label = "model"
		if daily, err = src.CostByModel(ctx, tenant, agent, w.DayStart, w.DayEnd); err == nil {
			monthly, err = src.CostByModel(ctx, tenant, agent, w.MonthStart, w.MonthEnd)
		}
	case BreakdownProvider:
		label = "provider"
		if daily, err = src.CostByProvider(ctx, tenant, agent, w.DayStart, w.DayEnd); err == nil {
			monthly, err = src.CostByProvider(ctx, tenant, agent, w.MonthStart, w.MonthEnd)
		}
	case BreakdownTeam:
		// Team spend is a tenant-wide view: the store aggregation has no
		// agent dimension, so the agent filter does not apply and is not
		// echoed back.
		label, agent, r.AgentID = "team", "", ""
		if daily, err = src.CostByTeam(ctx, tenant, w.DayStart, w.DayEnd); err == nil {
			monthly, err = src.CostByTeam(ctx, tenant, w.MonthStart, w.MonthEnd)
		}
	}
	if err != nil {
		if daily == nil {
			return fmt.Errorf("cost by %s (daily): %w", label, err)
		}
		return fmt.Errorf("cost by %s (monthly): %w", label, err)
	}
	r.TodayEUR, r.MonthEUR = sumValues(daily), sumValues(monthly)
	weekTotal(ctx, src, tenant, agent, w, r)
	unpriced(ctx, src, tenant, agent, w, r)
	currencies(ctx, src, tenant, agent, w, r)
	dailySpend(ctx, src, tenant, agent, w, r)
	usage(ctx, src, tenant, agent, w, r)
	switch scope.Breakdown {
	case BreakdownModel:
		r.ByModelEUR, r.ByModelMonthEUR = daily, monthly
		r.TokensByModelMonth = monthTokens(ctx, src.TokenTotalsByModel, "tokens_by_model_month", tenant, agent, w, r)
	case BreakdownProvider:
		r.ByProviderEUR, r.ByProviderMonthEUR = daily, monthly
		r.TokensByProviderMonth = monthTokens(ctx, src.TokenTotalsByProvider, "tokens_by_provider_month", tenant, agent, w, r)
	case BreakdownTeam:
		r.ByTeamEUR, r.ByTeamMonthEUR = daily, monthly
	}
	return nil
}

// buildAllTenants fills the all-tenants agents view (#580): totals over
// every tenant and the spend per (tenant, AI use case). No budget and no
// cache figures: caps are per use case, and cache hit rates are a tenant
// figure.
func buildAllTenants(ctx context.Context, src Source, w Window, r *Report) error {
	daily, err := src.CostByTenantAgent(ctx, w.DayStart, w.DayEnd)
	if err != nil {
		return fmt.Errorf("cost by tenant and AI use case (daily): %w", err)
	}
	monthly, err := src.CostByTenantAgent(ctx, w.MonthStart, w.MonthEnd)
	if err != nil {
		return fmt.Errorf("cost by tenant and AI use case (monthly): %w", err)
	}
	r.ByUseCase = useCaseRows(daily, monthly, r.Currency)
	if r.TodayEUR, err = src.CostTotal(ctx, "", "", w.DayStart, w.DayEnd); err != nil {
		r.markUnavailable("today_eur", err)
	}
	if r.MonthEUR, err = src.CostTotal(ctx, "", "", w.MonthStart, w.MonthEnd); err != nil {
		r.markUnavailable("month_eur", err)
	}
	weekTotal(ctx, src, "", "", w, r)
	unpriced(ctx, src, "", "", w, r)
	currencies(ctx, src, "", "", w, r)
	dailySpend(ctx, src, "", "", w, r)
	usage(ctx, src, "", "", w, r)
	return nil
}

// useCaseRows merges the day and month (tenant, use case) amounts into rows
// ordered by tenant, then use case. A period whose priced records are not
// all in currency (unstamped counts as currency) has no amount and is named
// in the row's UnavailableFields: the other rows stay measurements.
func useCaseRows(daily, monthly []evidence.TenantAgentCost, currency string) []UseCaseSpend {
	byKey := map[evidence.UseCaseKey]*UseCaseSpend{}
	fill := func(costs []evidence.TenantAgentCost, field string, set func(*UseCaseSpend, *float64)) {
		for _, c := range costs {
			row := byKey[evidence.UseCaseKey{TenantID: c.TenantID, AgentID: c.AgentID}]
			if row == nil {
				row = &UseCaseSpend{TenantID: c.TenantID, AgentID: c.AgentID, SpendDay: new(float64), SpendMonth: new(float64)}
				byKey[evidence.UseCaseKey{TenantID: c.TenantID, AgentID: c.AgentID}] = row
			}
			sum, foreign := 0.0, false
			for cur, v := range c.ByCurrency {
				sum += v
				foreign = foreign || (cur != "" && cur != currency && v != 0)
			}
			if foreign {
				set(row, nil)
				row.UnavailableFields = append(row.UnavailableFields, field)
				continue
			}
			set(row, &sum)
		}
	}
	fill(daily, "spend_day", func(r *UseCaseSpend, v *float64) { r.SpendDay = v })
	fill(monthly, "spend_month", func(r *UseCaseSpend, v *float64) { r.SpendMonth = v })
	rows := make([]UseCaseSpend, 0, len(byKey))
	for _, r := range byKey {
		rows = append(rows, *r)
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].TenantID != rows[j].TenantID {
			return rows[i].TenantID < rows[j].TenantID
		}
		return rows[i].AgentID < rows[j].AgentID
	})
	return rows
}

// usage fills Tokens and BudgetDenials for every amount window. A failed
// query leaves that window absent and names it unavailable, never zero.
func usage(ctx context.Context, src Source, tenant, agent string, w Window, r *Report) {
	for _, win := range amountWindows(w) {
		if t, err := src.TokenTotals(ctx, tenant, agent, win.from, win.to); err != nil {
			r.markUnavailable("tokens."+win.name, err)
		} else {
			if r.Tokens == nil {
				r.Tokens = map[string]*evidence.TokenTotals{}
			}
			r.Tokens[win.name] = &t
		}
		d, err := src.BudgetDenialsByUseCase(ctx, tenant, agent, win.from, win.to)
		if err != nil {
			r.markUnavailable("budget_denials."+win.name, err)
			continue
		}
		if r.BudgetDenials == nil {
			r.BudgetDenials = map[string]*BudgetDenials{}
		}
		r.BudgetDenials[win.name] = budgetDenials(d)
	}
}

// budgetDenials folds the per-use-case counts of a scope into one window's
// figure; the newest is the latest timestamp, then the greatest id.
func budgetDenials(byUseCase map[evidence.UseCaseKey]map[string]evidence.DenialCount) *BudgetDenials {
	out := &BudgetDenials{}
	var newest evidence.DenialCount
	for _, codes := range byUseCase {
		for code, d := range codes {
			if out.ByCode == nil {
				out.ByCode = map[string]int{}
			}
			out.ByCode[code] += d.Count
			out.Total += d.Count
			if d.NewestAt.After(newest.NewestAt) || (d.NewestAt.Equal(newest.NewestAt) && d.NewestID > newest.NewestID) {
				newest = d
			}
		}
	}
	if out.Total > 0 {
		at := newest.NewestAt.UTC()
		out.NewestEvidenceID, out.NewestAt = newest.NewestID, &at
	}
	return out
}

// monthTokens is the calendar month's token usage per model or provider.
func monthTokens(ctx context.Context, read func(context.Context, string, string, time.Time, time.Time) (map[string]evidence.TokenTotals, error), field, tenant, agent string, w Window, r *Report) map[string]evidence.TokenTotals {
	m, err := read(ctx, tenant, agent, w.MonthStart, w.MonthEnd)
	if err != nil {
		r.markUnavailable(field, err)
		return nil
	}
	return m
}

// buildAgents fills the default view: one agent's totals and budgets, or the
// tenant's per-agent maps, totals, budgets and cache figures.
func buildAgents(ctx context.Context, src Source, scope Scope, w Window, budgets BudgetResolver, r *Report) error {
	tenant, agent := scope.TenantID, scope.AgentID
	if agent != "" {
		daily, err := src.CostTotal(ctx, tenant, agent, w.DayStart, w.DayEnd)
		if err != nil {
			return fmt.Errorf("cost total daily: %w", err)
		}
		monthly, err := src.CostTotal(ctx, tenant, agent, w.MonthStart, w.MonthEnd)
		if err != nil {
			return fmt.Errorf("cost total monthly: %w", err)
		}
		r.TodayEUR, r.MonthEUR = daily, monthly
		weekTotal(ctx, src, tenant, agent, w, r)
		unpriced(ctx, src, tenant, agent, w, r)
		currencies(ctx, src, tenant, agent, w, r)
		dailySpend(ctx, src, tenant, agent, w, r)
		usage(ctx, src, tenant, agent, w, r)
		return resolveBudgets(ctx, budgets, tenant, agent, r)
	}

	byAgentDaily, err := src.CostByAgent(ctx, tenant, w.DayStart, w.DayEnd)
	if err != nil {
		return fmt.Errorf("cost by agent (daily): %w", err)
	}
	byAgentMonthly, err := src.CostByAgent(ctx, tenant, w.MonthStart, w.MonthEnd)
	if err != nil {
		return fmt.Errorf("cost by agent (monthly): %w", err)
	}
	r.ByAgentEUR, r.ByAgentMonthEUR = byAgentDaily, byAgentMonthly
	if r.TodayEUR, err = src.CostTotal(ctx, tenant, "", w.DayStart, w.DayEnd); err != nil {
		r.markUnavailable("today_eur", err)
	}
	if r.MonthEUR, err = src.CostTotal(ctx, tenant, "", w.MonthStart, w.MonthEnd); err != nil {
		r.markUnavailable("month_eur", err)
	}
	weekTotal(ctx, src, tenant, "", w, r)
	unpriced(ctx, src, tenant, "", w, r)
	currencies(ctx, src, tenant, "", w, r)
	dailySpend(ctx, src, tenant, "", w, r)
	usage(ctx, src, tenant, "", w, r)
	if err := resolveBudgets(ctx, budgets, tenant, "", r); err != nil {
		return err
	}
	r.CacheSevenDays, r.CacheMonth = cacheUsage(ctx, src, tenant, w, r)
	return nil
}

// markUnavailable records that field holds no measurement.
func (r *Report) markUnavailable(field string, err error) {
	r.Warnings = append(r.Warnings, field+" unavailable: "+err.Error())
	r.UnavailableFields = append(r.UnavailableFields, field)
}

// unpriced fills UnpricedRecords for the calendar month in scope.
func unpriced(ctx context.Context, src Source, tenant, agent string, w Window, r *Report) {
	n, err := src.CountUnpriced(ctx, tenant, agent, w.MonthStart, w.MonthEnd)
	if err != nil {
		r.markUnavailable("unpriced_records", err)
		return
	}
	r.UnpricedRecords = n
}

// amountWindow is one time window over which the report adds execution.cost,
// with the report fields that hold that sum.
type amountWindow struct {
	name     string
	from, to time.Time
	fields   []string
}

// amountWindows lists the three windows of a Window. seven_days spans two
// calendar months around a month boundary, so it is checked on its own
// bounds, never inferred from the month.
func amountWindows(w Window) []amountWindow {
	return []amountWindow{
		{"day", w.DayStart, w.DayEnd, []string{"today_eur", "by_agent_eur", "by_model_eur", "by_provider_eur", "by_team_eur"}},
		{"seven_days", w.WeekStart, w.DayEnd, []string{"seven_days_eur"}},
		{"month", w.MonthStart, w.MonthEnd, []string{"month_eur", "by_agent_month_eur", "by_model_month_eur", "by_provider_month_eur", "by_team_month_eur"}},
	}
}

// currencies fills Currencies per amount window and marks the fields of
// every window whose priced records are not all in r.Currency, or whose
// currencies could not be read, as not a measurement: adding euros to dollars is not a total, and a sum of dollars
// labelled "EUR" is not one either (#535 review rounds 3 and 4). Unstamped
// records count as r.Currency, the unit the shipped tables always used.
// It reports whether every window is comparable.
func currencies(ctx context.Context, src Source, tenant, agent string, w Window, r *Report) bool {
	comparable := true
	for _, win := range amountWindows(w) {
		amounts, err := src.CurrencyAmountsInRange(ctx, tenant, agent, win.from, win.to)
		if err != nil {
			// Fail closed: a total whose unit could not be validated is not a
			// measurement either, and no budget utilization is derived from it
			// (#535 review round 5).
			r.markUnavailable("currencies."+win.name, err)
			r.Warnings = append(r.Warnings, win.name+" window: currency of the priced records could not be validated; amounts are not reported as sums in "+r.Currency)
			r.UnavailableFields = append(r.UnavailableFields, win.fields...)
			comparable = false
			continue
		}
		counts := make(map[string]int, len(amounts))
		sums := make(map[string]float64, len(amounts))
		for cur, a := range amounts {
			counts[cur], sums[cur] = a.Records, a.Amount
		}
		if len(amounts) > 0 {
			if r.Currencies == nil {
				r.Currencies = map[string]map[string]int{}
				r.CurrencyAmounts = map[string]map[string]float64{}
			}
			r.Currencies[win.name] = counts
			r.CurrencyAmounts[win.name] = sums
		}
		var foreign []string
		for cur := range counts {
			if cur != "" && cur != r.Currency && !containsString(foreign, cur) {
				foreign = append(foreign, cur)
			}
		}
		if len(foreign) == 0 {
			continue
		}
		comparable = false
		sort.Strings(foreign)
		r.Warnings = append(r.Warnings, win.name+" window: priced records in "+strings.Join(foreign, ", ")+" are not sums in "+r.Currency+"; see currencies."+win.name)
		r.UnavailableFields = append(r.UnavailableFields, win.fields...)
	}
	return comparable
}

// dailySpend fills Daily: one entry per UTC day from the earlier of the 7-day
// and the month window's start through today, from the query behind
// CurrencyAmounts grouped by day. A failed query leaves it absent and named
// unavailable, never a series of zeros.
func dailySpend(ctx context.Context, src Source, tenant, agent string, w Window, r *Report) {
	from := w.MonthStart
	if w.WeekStart.Before(from) {
		from = w.WeekStart
	}
	byDay, err := src.CurrencyAmountsByDay(ctx, tenant, agent, from, w.DayEnd)
	if err != nil {
		r.markUnavailable("daily", err)
		return
	}
	for day := from; day.Before(w.DayEnd); day = day.AddDate(0, 0, 1) {
		d := DaySpend{Day: day.Format("2006-01-02")}
		for cur, a := range byDay[d.Day] {
			if d.Amounts == nil {
				d.Amounts = map[string]float64{}
			}
			d.Amounts[cur] = a.Amount
			d.Records += a.Records
		}
		r.Daily = append(r.Daily, d)
	}
}

func containsString(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

// resolveBudgets derives utilization from TodayEUR and MonthEUR. When either
// is not a measurement in r.Currency (see currencies), no utilization or
// status word is derived from it: a percentage or BLOCKED computed from
// incomparable amounts would be presented as fact (#535 review round 4).
func resolveBudgets(ctx context.Context, budgets BudgetResolver, tenant, agent string, r *Report) error {
	if budgets == nil {
		return nil
	}
	if containsString(r.UnavailableFields, "today_eur") || containsString(r.UnavailableFields, "month_eur") {
		r.Warnings = append(r.Warnings, "budget utilization not computed: the summed amounts are not comparable in "+r.Currency)
		r.UnavailableFields = append(r.UnavailableFields, "daily_budget", "monthly_budget")
		return nil
	}
	daily, monthly, err := budgets.Resolve(ctx, tenant, agent, r.TodayEUR, r.MonthEUR)
	if err != nil {
		return err
	}
	r.DailyBudget, r.MonthlyBudget = daily, monthly
	return nil
}

// cacheUsage computes the 7-day and calendar-month cache figures. A failed
// savings query leaves that period nil (as the CLI always did) and records a
// warning; a failed count leaves TotalSeen at 0 with a warning.
func cacheUsage(ctx context.Context, src Source, tenant string, w Window, r *Report) (sevenDays, month *CacheUsage) {
	one := func(label string, from, to time.Time) *CacheUsage {
		hits, saved, err := src.CacheSavings(ctx, tenant, from, to)
		if err != nil {
			r.markUnavailable(label, err)
			return nil
		}
		total, err := src.CountInRange(ctx, tenant, "", from, to)
		if err != nil {
			r.markUnavailable(label+".total_seen", err)
		}
		return &CacheUsage{Hits: hits, SavedEUR: saved, HitRate: percentage(int(hits), total), TotalSeen: total}
	}
	sevenDays = one("cache_7d", w.WeekStart, w.DayEnd)
	if sevenDays == nil {
		return nil, nil
	}
	return sevenDays, one("cache_30d", w.MonthStart, w.MonthEnd)
}

func percentage(hits, total int) float64 {
	if total <= 0 {
		return 0
	}
	return 100 * float64(hits) / float64(total)
}

func sumValues(m map[string]float64) float64 {
	total := 0.0
	for _, v := range m {
		total += v
	}
	return total
}
