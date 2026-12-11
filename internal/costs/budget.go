// Package costs is the cost projection behind `talon costs` and the
// operations console: the period report (period_report.go, #645), the
// economic receipt (receipt.go, #583) and the budget-status vocabulary both
// carry. The SQL aggregations stay in internal/evidence and the
// effective-cap resolution stays with its callers (the CLI's server-first
// tri-state resolver, or the Console's fleet caps). No caller may re-derive
// a number this package produces.
//
// What it measures is Talon-observed usage on its own route: the cost Talon
// calculated from the pricing table for each recorded request, the token
// counts providers reported, and the requests a spending cap denied before
// dispatch (#580). It is an accounting estimate, not the provider's invoice,
// and usage that does not pass through Talon is not in it.
package costs

import (
	"context"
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

// Tenant scopes of a report.
const (
	TenantScopeTenant     = "tenant"
	TenantScopeAllTenants = "all_tenants"
)

// BudgetResolver supplies the effective daily/monthly caps for a scope. The
// used amounts are passed in so a resolver that already knows the caps can
// return the usage without re-querying; a resolver that answers from a running
// server may return the server's own used figures verbatim (the CLI does).
// A nil daily or monthly result means "no cap known for this scope"; it is
// reported as such, never as 0.
type BudgetResolver interface {
	Resolve(ctx context.Context, tenantID, agentID string, dailyUsed, monthlyUsed float64) (daily, monthly *BudgetUsage, err error)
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
