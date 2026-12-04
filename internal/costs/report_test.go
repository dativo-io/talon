package costs

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/govcode"
)

// fixtureNow is the frozen evaluation instant: windows are
//
//	day   [2026-03-15T00:00Z, 2026-03-16T00:00Z)
//	month [2026-03-01T00:00Z, 2026-04-01T00:00Z)
//	7d    [2026-03-09T00:00Z, 2026-03-16T00:00Z)
var fixtureNow = time.Date(2026, 3, 15, 10, 0, 0, 0, time.UTC)

// seedFixture stores the hand-designed dataset. Expected figures below are
// derived from this table by hand, not from the code under test.
//
//	id            tenant  agent  model provider team  ts (UTC)             cost  note
//	today_a       default a      m1    p1       t1    2026-03-15 08:00     0.10
//	today_b       default b      m2    p2       t2    2026-03-15 09:30     0.05
//	yesterday_a   default a      m1    p1       t1    2026-03-14 23:59:59  0.20  month + 7d, not today
//	eightdays_a   default a      m2    p1       t1    2026-03-07 12:00     0.40  month only (7d starts 03-09)
//	prevmonth_a   default a      m1    p1       t1    2026-02-28 12:00     0.80  out of every window
//	other_tenant  acme    a      m1    p1       t1    2026-03-15 08:30     1.00  other tenant
//	cache_b       default b      m2    p2       (none) 2026-03-13 12:00    0.00  cache hit, saved 0.03
//	unpriced_b    default b      m9    p2       (none) 2026-03-15 07:00    0.00  pricing_known=false, denied
func seedFixture(t *testing.T) *evidence.Store {
	t.Helper()
	store, err := evidence.NewStore(filepath.Join(t.TempDir(), "evidence.db"), "costs-report-test-signing-key-0001")
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()
	put := func(id, tenant, agent, model, provider, team string, ts time.Time, cost float64, mut func(*evidence.Evidence)) {
		ev := &evidence.Evidence{
			ID: id, CorrelationID: "corr_" + id, TenantID: tenant, AgentID: agent, Team: team,
			Timestamp: ts, InvocationType: "gateway",
			PolicyDecision:  evidence.PolicyDecision{Allowed: true, Action: "allow"},
			RoutingDecision: &evidence.RoutingDecision{SelectedProvider: provider},
			Execution:       evidence.Execution{ModelUsed: model, Cost: cost, Currency: "EUR", PricingKnown: true},
		}
		if mut != nil {
			mut(ev)
		}
		require.NoError(t, store.Store(ctx, ev))
	}
	put("today_a", "default", "a", "m1", "p1", "t1", time.Date(2026, 3, 15, 8, 0, 0, 0, time.UTC), 0.10, nil)
	put("today_b", "default", "b", "m2", "p2", "t2", time.Date(2026, 3, 15, 9, 30, 0, 0, time.UTC), 0.05, nil)
	put("yesterday_a", "default", "a", "m1", "p1", "t1", time.Date(2026, 3, 14, 23, 59, 59, 0, time.UTC), 0.20, nil)
	put("eightdays_a", "default", "a", "m2", "p1", "t1", time.Date(2026, 3, 7, 12, 0, 0, 0, time.UTC), 0.40, nil)
	put("prevmonth_a", "default", "a", "m1", "p1", "t1", time.Date(2026, 2, 28, 12, 0, 0, 0, time.UTC), 0.80, nil)
	put("other_tenant", "acme", "a", "m1", "p1", "t1", time.Date(2026, 3, 15, 8, 30, 0, 0, time.UTC), 1.00, nil)
	put("cache_b", "default", "b", "m2", "p2", "", time.Date(2026, 3, 13, 12, 0, 0, 0, time.UTC), 0, func(ev *evidence.Evidence) {
		ev.CacheHit = true
		ev.CostSaved = 0.03
	})
	put("unpriced_b", "default", "b", "m9", "p2", "", time.Date(2026, 3, 15, 7, 0, 0, 0, time.UTC), 0, func(ev *evidence.Evidence) {
		ev.PolicyDecision = evidence.PolicyDecision{Allowed: false, Action: "deny", Reasons: []string{"pricing_unavailable: m9"}}
		ev.Execution.PricingKnown = false
	})
	return store
}

const eps = 1e-9

func TestWindowAt_UTCCalendarEdges(t *testing.T) {
	w := WindowAt(time.Date(2026, 3, 15, 23, 30, 0, 0, time.FixedZone("CEST", 2*3600))) // 21:30Z
	assert.Equal(t, time.Date(2026, 3, 15, 0, 0, 0, 0, time.UTC), w.DayStart)
	assert.Equal(t, time.Date(2026, 3, 16, 0, 0, 0, 0, time.UTC), w.DayEnd)
	assert.Equal(t, time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC), w.MonthStart)
	assert.Equal(t, time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC), w.MonthEnd)
	assert.Equal(t, time.Date(2026, 3, 9, 0, 0, 0, 0, time.UTC), w.WeekStart)

	// Local time past midnight but UTC still the previous day: the UTC day wins.
	w2 := WindowAt(time.Date(2026, 3, 16, 1, 0, 0, 0, time.FixedZone("CEST", 2*3600))) // 2026-03-15T23:00Z
	assert.Equal(t, time.Date(2026, 3, 15, 0, 0, 0, 0, time.UTC), w2.DayStart)
	// Month edge: 1 April 00:30Z belongs to April.
	w3 := WindowAt(time.Date(2026, 4, 1, 0, 30, 0, 0, time.UTC))
	assert.Equal(t, time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC), w3.MonthStart)
	assert.Equal(t, time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC), w3.MonthEnd)
}

func TestBuild_AgentsView_HandExpectations(t *testing.T) {
	store := seedFixture(t)
	r, err := Build(context.Background(), store, Scope{TenantID: "default"}, WindowAt(fixtureNow), "EUR", nil)
	require.NoError(t, err)

	assert.Equal(t, "default", r.TenantID)
	assert.Empty(t, r.AgentID)
	assert.Equal(t, "EUR", r.Currency)
	assert.Equal(t, time.Date(2026, 3, 9, 0, 0, 0, 0, time.UTC), r.Window.WeekStart)
	assert.Equal(t, time.Date(2026, 3, 16, 0, 0, 0, 0, time.UTC), r.Window.WeekEnd)

	// today: today_a 0.10 + today_b 0.05 (+ unpriced_b 0, excluded other tenant)
	assert.InDelta(t, 0.15, r.TodayEUR, eps)
	// month: 0.10 + 0.05 + 0.20 + 0.40 (prevmonth_a out, cache/unpriced 0)
	assert.InDelta(t, 0.75, r.MonthEUR, eps)
	// 7d: 0.10 + 0.05 + 0.20 (eightdays_a out)
	assert.InDelta(t, 0.35, r.SevenDaysEUR, eps)

	require.Len(t, r.ByAgentEUR, 2)
	assert.InDelta(t, 0.10, r.ByAgentEUR["a"], eps)
	assert.InDelta(t, 0.05, r.ByAgentEUR["b"], eps)
	require.Len(t, r.ByAgentMonthEUR, 2)
	assert.InDelta(t, 0.70, r.ByAgentMonthEUR["a"], eps)
	assert.InDelta(t, 0.05, r.ByAgentMonthEUR["b"], eps)

	// Cache 7d: one hit saving 0.03 over 5 records in the window
	// (today_a, today_b, yesterday_a, cache_b, unpriced_b) → 20%.
	require.NotNil(t, r.CacheSevenDays)
	assert.Equal(t, int64(1), r.CacheSevenDays.Hits)
	assert.InDelta(t, 0.03, r.CacheSevenDays.SavedEUR, eps)
	assert.Equal(t, 5, r.CacheSevenDays.TotalSeen)
	assert.InDelta(t, 20.0, r.CacheSevenDays.HitRate, eps)
	// Calendar month adds eightdays_a → 6 records, 1 hit → 16.666…%.
	require.NotNil(t, r.CacheMonth)
	assert.Equal(t, int64(1), r.CacheMonth.Hits)
	assert.Equal(t, 6, r.CacheMonth.TotalSeen)
	assert.InDelta(t, 100.0/6.0, r.CacheMonth.HitRate, eps)

	assert.Nil(t, r.DailyBudget, "no resolver → no cap, never a zero cap")
	assert.Nil(t, r.MonthlyBudget)
	assert.Empty(t, r.Warnings)
	assert.Nil(t, r.ByModelEUR)
	assert.Nil(t, r.ByTeamEUR)
}

func TestBuild_SingleAgent_HandExpectations(t *testing.T) {
	store := seedFixture(t)
	r, err := Build(context.Background(), store, Scope{TenantID: "default", AgentID: "a"}, WindowAt(fixtureNow), "EUR", nil)
	require.NoError(t, err)
	assert.Equal(t, "a", r.AgentID)
	assert.InDelta(t, 0.10, r.TodayEUR, eps)
	assert.InDelta(t, 0.70, r.MonthEUR, eps)
	assert.InDelta(t, 0.30, r.SevenDaysEUR, eps)
	assert.Nil(t, r.ByAgentEUR, "single-agent view carries totals, not the per-agent map")
	assert.Nil(t, r.CacheSevenDays, "cache usage is a tenant figure; not reported per agent")
}

func TestBuild_ModelProviderTeamViews_HandExpectations(t *testing.T) {
	store := seedFixture(t)
	ctx := context.Background()
	w := WindowAt(fixtureNow)

	byModel, err := Build(ctx, store, Scope{TenantID: "default", AgentID: "a", Breakdown: BreakdownModel}, w, "EUR", nil)
	require.NoError(t, err)
	assert.Equal(t, "a", byModel.AgentID)
	assert.Equal(t, map[string]float64{"m1": 0.10}, roundMap(byModel.ByModelEUR))
	assert.Equal(t, map[string]float64{"m1": 0.30, "m2": 0.40}, roundMap(byModel.ByModelMonthEUR))
	assert.InDelta(t, 0.10, byModel.TodayEUR, eps)
	assert.InDelta(t, 0.70, byModel.MonthEUR, eps)
	assert.InDelta(t, 0.30, byModel.SevenDaysEUR, eps)

	byProvider, err := Build(ctx, store, Scope{TenantID: "default", Breakdown: BreakdownProvider}, w, "EUR", nil)
	require.NoError(t, err)
	assert.Equal(t, map[string]float64{"p1": 0.10, "p2": 0.05}, roundMap(byProvider.ByProviderEUR))
	assert.Equal(t, map[string]float64{"p1": 0.70, "p2": 0.05}, roundMap(byProvider.ByProviderMonthEUR))
	assert.InDelta(t, 0.35, byProvider.SevenDaysEUR, eps)

	// Team view is tenant-wide: the agent filter is dropped and not echoed.
	byTeam, err := Build(ctx, store, Scope{TenantID: "default", AgentID: "a", Breakdown: BreakdownTeam}, w, "EUR", nil)
	require.NoError(t, err)
	assert.Empty(t, byTeam.AgentID)
	// Records without a team bucket as "unassigned" (cache_b is outside today; unpriced_b is in).
	assert.Equal(t, map[string]float64{"t1": 0.10, "t2": 0.05, "unassigned": 0}, roundMap(byTeam.ByTeamEUR))
	assert.Equal(t, map[string]float64{"t1": 0.70, "t2": 0.05, "unassigned": 0}, roundMap(byTeam.ByTeamMonthEUR))
	assert.InDelta(t, 0.35, byTeam.SevenDaysEUR, eps, "7d total is the tenant total in the team view")
}

func TestBuild_OtherTenantIsolated(t *testing.T) {
	store := seedFixture(t)
	r, err := Build(context.Background(), store, Scope{TenantID: "acme"}, WindowAt(fixtureNow), "EUR", nil)
	require.NoError(t, err)
	assert.InDelta(t, 1.00, r.TodayEUR, eps)
	assert.InDelta(t, 1.00, r.MonthEUR, eps)
	assert.Equal(t, map[string]float64{"a": 1.00}, roundMap(r.ByAgentEUR))
	require.NotNil(t, r.CacheSevenDays)
	assert.Equal(t, int64(0), r.CacheSevenDays.Hits)
	assert.Equal(t, 1, r.CacheSevenDays.TotalSeen)
	assert.InDelta(t, 0, r.CacheSevenDays.HitRate, eps)
}

func TestBuild_EmptyTenant_ZeroIsAMeasurementWithNoWarnings(t *testing.T) {
	store := seedFixture(t)
	r, err := Build(context.Background(), store, Scope{TenantID: "nobody"}, WindowAt(fixtureNow), "USD", nil)
	require.NoError(t, err)
	assert.Zero(t, r.TodayEUR)
	assert.Zero(t, r.MonthEUR)
	assert.Empty(t, r.ByAgentEUR)
	assert.Empty(t, r.Warnings, "an empty tenant is a real zero, not an unavailable figure")
	require.NotNil(t, r.CacheSevenDays)
	assert.Equal(t, 0, r.CacheSevenDays.TotalSeen)
}

type fixedCaps struct{ daily, monthly float64 }

func (f fixedCaps) Resolve(_ context.Context, _, _ string, dailyUsed, monthlyUsed float64) (daily, monthly *BudgetUsage, err error) {
	return NewBudgetUsage(dailyUsed, f.daily, "test_cap"), NewBudgetUsage(monthlyUsed, f.monthly, "test_cap"), nil
}

type failingCaps struct{}

func (failingCaps) Resolve(context.Context, string, string, float64, float64) (daily, monthly *BudgetUsage, err error) {
	return nil, nil, errors.New("budget server refused")
}

func TestBuild_BudgetsComeFromTheResolver(t *testing.T) {
	store := seedFixture(t)
	w := WindowAt(fixtureNow)
	// Tenant view: today 0.15 of 0.20 → 75% OK; month 0.75 of 0.75 → 100% BLOCKED.
	r, err := Build(context.Background(), store, Scope{TenantID: "default"}, w, "EUR", fixedCaps{daily: 0.20, monthly: 0.75})
	require.NoError(t, err)
	require.NotNil(t, r.DailyBudget)
	assert.InDelta(t, 0.15, r.DailyBudget.UsedEUR, eps)
	assert.InDelta(t, 0.20, r.DailyBudget.LimitEUR, eps)
	assert.InDelta(t, 75, r.DailyBudget.Percent, eps)
	assert.Equal(t, "OK", r.DailyBudget.Status())
	assert.Equal(t, "test_cap", r.DailyBudget.Source)
	require.NotNil(t, r.MonthlyBudget)
	assert.InDelta(t, 100, r.MonthlyBudget.Percent, eps)
	assert.Equal(t, "BLOCKED", r.MonthlyBudget.Status())

	// No cap known → nil, never a zero-limit budget.
	r2, err := Build(context.Background(), store, Scope{TenantID: "default", AgentID: "a"}, w, "EUR", fixedCaps{})
	require.NoError(t, err)
	assert.Nil(t, r2.DailyBudget)
	assert.Nil(t, r2.MonthlyBudget)

	// A resolver failure is the caller's error, not a silently cap-less report.
	_, err = Build(context.Background(), store, Scope{TenantID: "default"}, w, "EUR", failingCaps{})
	require.ErrorContains(t, err, "budget server refused")
}

func TestStatusWord_Thresholds(t *testing.T) {
	cases := map[float64]string{0: "OK", 79.99: "OK", 80: "WARNING", 94.99: "WARNING", 95: "CRITICAL", 99.99: "CRITICAL", 100: "BLOCKED", 150: "BLOCKED"}
	for pct, want := range cases {
		assert.Equal(t, want, StatusWord(pct), "pct=%v", pct)
	}
	assert.Nil(t, NewBudgetUsage(1, 0, "x"))
	assert.Nil(t, NewBudgetUsage(1, -5, "x"))
}

// failingSource proves secondary-query failures surface as warnings while
// primary failures are errors: an operator must never read a 0 produced by a
// broken query as a measurement.
type failingSource struct {
	Source
	failWeek, failCache bool
}

func (f failingSource) CostTotal(ctx context.Context, tenantID, agentID string, from, to time.Time) (float64, error) {
	if f.failWeek && to.Sub(from) == 7*24*time.Hour {
		return 0, errors.New("disk I/O error")
	}
	return f.Source.CostTotal(ctx, tenantID, agentID, from, to)
}

func (f failingSource) CacheSavings(ctx context.Context, tenantID string, from, to time.Time) (hits int64, saved float64, err error) {
	if f.failCache {
		return 0, 0, errors.New("no such column")
	}
	return f.Source.CacheSavings(ctx, tenantID, from, to)
}

func TestBuild_SecondaryFailuresAreWarningsNotSilentZeros(t *testing.T) {
	store := seedFixture(t)
	src := failingSource{Source: store, failWeek: true, failCache: true}
	r, err := Build(context.Background(), src, Scope{TenantID: "default"}, WindowAt(fixtureNow), "EUR", nil)
	require.NoError(t, err)
	assert.InDelta(t, 0.15, r.TodayEUR, eps)
	assert.Zero(t, r.SevenDaysEUR)
	assert.Nil(t, r.CacheSevenDays)
	assert.Nil(t, r.CacheMonth)
	require.Len(t, r.Warnings, 2)
	assert.Contains(t, r.Warnings[0], "seven_days_eur unavailable")
	assert.Contains(t, r.Warnings[1], "cache_7d unavailable")
}

func TestBuild_UnknownBreakdownRejected(t *testing.T) {
	store := seedFixture(t)
	_, err := Build(context.Background(), store, Scope{TenantID: "default", Breakdown: "weekly"}, WindowAt(fixtureNow), "EUR", nil)
	require.ErrorContains(t, err, `unknown cost breakdown "weekly"`)
}

func roundMap(m map[string]float64) map[string]float64 {
	out := make(map[string]float64, len(m))
	for k, v := range m {
		out[k] = float64(int64(v*1e6+0.5)) / 1e6
		if v < 0 {
			out[k] = float64(int64(v*1e6-0.5)) / 1e6
		}
	}
	return out
}

// TestBuild_StatusSerializedAndUnpricedCounted (#535 review): the budget
// status word travels in the JSON, and allowed model calls without a
// pricing-table price are counted next to the amounts.
func TestBuild_StatusSerializedAndUnpricedCounted(t *testing.T) {
	store := seedFixture(t)
	ctx := context.Background()
	// An ALLOWED call to an unpriced model inside the month: cost 0, pricing_known false.
	require.NoError(t, store.Store(ctx, &evidence.Evidence{
		ID: "unpriced_allowed", CorrelationID: "corr_unpriced_allowed", TenantID: "default", AgentID: "b",
		Timestamp: time.Date(2026, 3, 14, 12, 0, 0, 0, time.UTC), InvocationType: "gateway",
		PolicyDecision:  evidence.PolicyDecision{Allowed: true, Action: "allow"},
		RoutingDecision: &evidence.RoutingDecision{SelectedProvider: "p2"},
		Execution:       evidence.Execution{ModelUsed: "mystery", Cost: 0, Currency: "EUR", PricingKnown: false},
	}))
	r, err := Build(ctx, store, Scope{TenantID: "default"}, WindowAt(fixtureNow), "EUR", fixedCaps{daily: 0.16, monthly: 1})
	require.NoError(t, err)
	assert.Equal(t, 1, r.UnpricedRecords, "the denied unpriced_b never reached a provider; unpriced_allowed did")
	require.NotNil(t, r.DailyBudget)
	assert.InDelta(t, 93.75, r.DailyBudget.Percent, eps)
	assert.Equal(t, "WARNING", r.DailyBudget.StatusWord)
	assert.Equal(t, r.DailyBudget.Status(), r.DailyBudget.StatusWord)
	assert.Equal(t, "OK", r.MonthlyBudget.StatusWord)
	assert.Empty(t, r.UnavailableFields)

	byAgent, err := Build(ctx, store, Scope{TenantID: "default", AgentID: "a"}, WindowAt(fixtureNow), "EUR", nil)
	require.NoError(t, err)
	assert.Zero(t, byAgent.UnpricedRecords, "agent a has only priced calls")
	byModel, err := Build(ctx, store, Scope{TenantID: "default", AgentID: "b", Breakdown: BreakdownModel}, WindowAt(fixtureNow), "EUR", nil)
	require.NoError(t, err)
	assert.Equal(t, 1, byModel.UnpricedRecords)
	assert.Contains(t, byModel.ByModelMonthEUR, "mystery", "the unpriced model appears with cost 0, visibly, next to the count")
}

func TestBuild_UnavailableFieldsAreMachineReadable(t *testing.T) {
	store := seedFixture(t)
	src := failingSource{Source: store, failWeek: true, failCache: true}
	r, err := Build(context.Background(), src, Scope{TenantID: "default"}, WindowAt(fixtureNow), "EUR", nil)
	require.NoError(t, err)
	assert.Equal(t, []string{"seven_days_eur", "cache_7d"}, r.UnavailableFields)
	assert.Len(t, r.Warnings, 2)
}

// TestBuild_MixedCurrenciesAreNotSummed (#535 review round 3): when the
// priced records of the month span two currencies, every amount is listed as
// unavailable with a warning and `currencies` says what was seen; one
// currency, or legacy records without a stamp next to the table currency,
// stay plain measurements.
func TestBuild_MixedCurrenciesAreNotSummed(t *testing.T) {
	store := seedFixture(t) // every priced record is EUR
	ctx := context.Background()
	w := WindowAt(fixtureNow)

	single, err := Build(ctx, store, Scope{TenantID: "default"}, w, "EUR", nil)
	require.NoError(t, err)
	assert.Equal(t, map[string]int{"EUR": 4}, single.Currencies["month"], "today_a, today_b, yesterday_a, eightdays_a carry a cost")
	assert.Equal(t, map[string]int{"EUR": 2}, single.Currencies["day"])
	assert.Equal(t, map[string]int{"EUR": 3}, single.Currencies["seven_days"])
	assert.Empty(t, single.UnavailableFields)

	// A legacy record (no currency stamp) is rendered in the table currency: still one unit.
	require.NoError(t, store.Store(ctx, &evidence.Evidence{
		ID: "legacy", CorrelationID: "corr_legacy", TenantID: "default", AgentID: "a", Timestamp: time.Date(2026, 3, 10, 9, 0, 0, 0, time.UTC),
		InvocationType: "gateway", PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow"},
		Execution: evidence.Execution{ModelUsed: "m1", Cost: 0.05},
	}))
	legacy, err := Build(ctx, store, Scope{TenantID: "default"}, w, "EUR", nil)
	require.NoError(t, err)
	assert.Equal(t, map[string]int{"EUR": 4, "": 1}, legacy.Currencies["month"])
	assert.Empty(t, legacy.UnavailableFields, "legacy stamps are the table currency, not a second unit")

	// A USD record in the month makes the sums incomparable.
	require.NoError(t, store.Store(ctx, &evidence.Evidence{
		ID: "usd", CorrelationID: "corr_usd", TenantID: "default", AgentID: "b", Timestamp: time.Date(2026, 3, 12, 9, 0, 0, 0, time.UTC),
		InvocationType: "gateway", PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow"},
		Execution: evidence.Execution{ModelUsed: "m2", Cost: 0.07, Currency: "USD", PricingKnown: true},
	}))
	mixed, err := Build(ctx, store, Scope{TenantID: "default"}, w, "EUR", nil)
	require.NoError(t, err)
	assert.Equal(t, map[string]int{"EUR": 4, "": 1, "USD": 1}, mixed.Currencies["month"])
	assert.Contains(t, mixed.UnavailableFields, "month_eur")
	assert.Contains(t, mixed.UnavailableFields, "by_agent_month_eur")
	assert.Contains(t, mixed.UnavailableFields, "seven_days_eur", "the USD record on 03-12 is inside the 7-day window too")
	assert.NotContains(t, mixed.UnavailableFields, "today_eur", "today has only EUR records: still a measurement")
	require.NotEmpty(t, mixed.Warnings)
	assert.Contains(t, mixed.Warnings[0], "USD")
	assert.InDelta(t, 0.75+0.05+0.07, mixed.MonthEUR, eps, "the legacy figure is still computed as the CLI always did; it is labelled, not hidden")
	// #580: the window's amounts per unit, never added together or converted.
	assert.Equal(t, map[string]float64{"EUR": 0.75, "": 0.05, "USD": 0.07}, roundMap(mixed.CurrencyAmounts["month"]))
	assert.Equal(t, map[string]float64{"EUR": 0.15}, roundMap(mixed.CurrencyAmounts["day"]))

	// Scoped to agent a (EUR + legacy only) the amounts are measurements again.
	onlyA, err := Build(ctx, store, Scope{TenantID: "default", AgentID: "a"}, w, "EUR", nil)
	require.NoError(t, err)
	assert.Empty(t, onlyA.UnavailableFields)
}

// TestBuild_SingleForeignCurrencyIsNotAMeasurement (#535 review round 4): the
// table currency is USD but every priced record is EUR. One distinct
// currency, yet labelling the sum "USD" would be false: every amount window
// is unavailable and no budget utilization is derived from it.
func TestBuild_SingleForeignCurrencyIsNotAMeasurement(t *testing.T) {
	store := seedFixture(t) // priced records are all EUR
	r, err := Build(context.Background(), store, Scope{TenantID: "default"}, WindowAt(fixtureNow), "USD", fixedCaps{daily: 1, monthly: 10})
	require.NoError(t, err)
	assert.Equal(t, "USD", r.Currency)
	for _, f := range []string{"today_eur", "seven_days_eur", "month_eur", "by_agent_eur", "by_agent_month_eur", "daily_budget", "monthly_budget"} {
		assert.Contains(t, r.UnavailableFields, f, f)
	}
	assert.Nil(t, r.DailyBudget, "no utilization from incomparable amounts")
	assert.Nil(t, r.MonthlyBudget)
	assert.InDelta(t, 0.75, r.MonthEUR, eps, "the legacy figure is still computed and labelled, not hidden")
	joined := strings.Join(r.Warnings, " | ")
	assert.Contains(t, joined, "priced records in EUR are not sums in USD")
	assert.Contains(t, joined, "budget utilization not computed")

	// The same store read with EUR configured is a measurement with budgets.
	ok, err := Build(context.Background(), store, Scope{TenantID: "default"}, WindowAt(fixtureNow), "EUR", fixedCaps{daily: 1, monthly: 10})
	require.NoError(t, err)
	assert.Empty(t, ok.UnavailableFields)
	require.NotNil(t, ok.DailyBudget)
	assert.Equal(t, "OK", ok.DailyBudget.StatusWord)
}

// TestBuild_SevenDayWindowCrossesMonthBoundary (#535 review round 4): a
// foreign-currency record in the previous month, inside the 7-day window,
// contaminates seven_days_eur while the month figures stay measurements.
func TestBuild_SevenDayWindowCrossesMonthBoundary(t *testing.T) {
	store := seedFixture(t)
	ctx := context.Background()
	now := time.Date(2026, 5, 2, 10, 0, 0, 0, time.UTC) // 7d = [04-25, 05-03); month = May (no fixture records)
	require.NoError(t, store.Store(ctx, &evidence.Evidence{
		ID: "apr_usd", CorrelationID: "corr_apr_usd", TenantID: "default", AgentID: "a", Timestamp: time.Date(2026, 4, 28, 12, 0, 0, 0, time.UTC),
		InvocationType: "gateway", PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow"},
		Execution: evidence.Execution{ModelUsed: "m1", Cost: 0.33, Currency: "USD", PricingKnown: true},
	}))
	require.NoError(t, store.Store(ctx, &evidence.Evidence{
		ID: "may_eur", CorrelationID: "corr_may_eur", TenantID: "default", AgentID: "a", Timestamp: time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC),
		InvocationType: "gateway", PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow"},
		Execution: evidence.Execution{ModelUsed: "m1", Cost: 0.11, Currency: "EUR", PricingKnown: true},
	}))
	r, err := Build(ctx, store, Scope{TenantID: "default"}, WindowAt(now), "EUR", nil)
	require.NoError(t, err)
	assert.Equal(t, map[string]int{"USD": 1, "EUR": 1}, r.Currencies["seven_days"])
	assert.Equal(t, map[string]int{"EUR": 1}, r.Currencies["month"])
	assert.Contains(t, r.UnavailableFields, "seven_days_eur")
	assert.NotContains(t, r.UnavailableFields, "month_eur")
	assert.NotContains(t, r.UnavailableFields, "today_eur")
	assert.InDelta(t, 0.11, r.MonthEUR, eps)
}

// currencyQueryFails is a Source whose aggregate cost queries succeed while
// the currency validation query fails.
type currencyQueryFails struct {
	Source
	err error
}

func (c currencyQueryFails) CurrencyAmountsInRange(context.Context, string, string, time.Time, time.Time) (map[string]evidence.CurrencyAmount, error) {
	return nil, c.err
}

// TestBuild_CurrencyValidationFailureFailsClosed (#535 review round 5): when
// the aggregate totals are computed but their unit cannot be validated, the
// totals are not measurements and no budget utilization is derived from them.
func TestBuild_CurrencyValidationFailureFailsClosed(t *testing.T) {
	store := seedFixture(t)
	src := currencyQueryFails{Source: store, err: errors.New("disk I/O error")}
	r, err := Build(context.Background(), src, Scope{TenantID: "default"}, WindowAt(fixtureNow), "EUR", fixedCaps{daily: 1, monthly: 10})
	require.NoError(t, err, "a failed validation query is reported, not fatal")
	assert.InDelta(t, 0.75, r.MonthEUR, eps, "the legacy figure is still computed")
	for _, f := range []string{"today_eur", "seven_days_eur", "month_eur", "by_agent_eur", "by_agent_month_eur", "currencies.day", "currencies.seven_days", "currencies.month", "daily_budget", "monthly_budget"} {
		assert.Contains(t, r.UnavailableFields, f, f)
	}
	assert.Nil(t, r.DailyBudget, "no utilization from totals whose unit was not validated")
	assert.Nil(t, r.MonthlyBudget)
	assert.Nil(t, r.Currencies)
	joined := strings.Join(r.Warnings, " | ")
	assert.Contains(t, joined, "disk I/O error")
	assert.Contains(t, joined, "could not be validated")
	assert.Contains(t, joined, "budget utilization not computed")

	// Agent scope takes the same path.
	ra, err := Build(context.Background(), src, Scope{TenantID: "default", AgentID: "a"}, WindowAt(fixtureNow), "EUR", fixedCaps{daily: 1, monthly: 10})
	require.NoError(t, err)
	assert.Contains(t, ra.UnavailableFields, "today_eur")
	assert.Nil(t, ra.DailyBudget)
}

// seedUsageFixture stores the hand-designed usage dataset of #580 in its own
// store (the amounts fixture above keeps its expectations). Windows as
// fixtureNow. Tokens are (input, output, cache read, cache write) as the
// gateway records them: input excludes cache tokens.
//
//	id                  tenant  agent        type                      model / provider            ts (UTC)          allowed  tokens               cost      note
//	u_oai_cached        default a            gateway                   gpt-4o-mini / openai        03-15 08:00       yes      1500,200,500,0       0.0004    OpenAI cached_tokens moved to cache read
//	u_anth_cache        default a            gateway                   claude-haiku-4-5 / anthropic 03-15 09:00      yes      100,50,2000,300      0.0010    Anthropic read + write
//	u_no_usage          default b            gateway                   gpt-4o-mini / openai        03-15 07:00       yes      0                    0.000375  answer without usage: estimate booked
//	u_denied_budget     default a            gateway                   gpt-4o-mini / -             03-15 09:30       no       0                    0         budget_exceeded (estimate 0.000375 not spend)
//	u_denied_unavail    default a            gateway                   gpt-4o-mini / -             03-15 06:00       no       0                    0         budget state unavailable: not a cap denial
//	u_denied_pricing    default a            gateway                   gpt-unknown / -             03-15 06:30       no       0                    0         pricing unavailable: not a cap denial
//	u_denied_tool       default a            gateway                   gpt-4o-mini / -             03-15 06:45       no       0                    0         forbidden tool
//	u_cache_hit         default a            gateway                   gpt-4o-mini / -             03-15 08:30       yes      0                    0         served from Talon's cache
//	u_count_tokens      default a            gateway_count_tokens      claude-haiku-4-5 / -        03-15 08:40       yes      900,0,0,0            0         a count, not consumption
//	u_failover_attempt  default a            gateway_failover_attempt  gpt-4o-mini / -             03-15 08:50       yes      0                    0         failed attempt
//	u_stream_nocache    default b            gateway                   gpt-4o-mini / openai        03-12 12:00       yes      800,100,0,0          0.0002    7d + month; no cache count
//	u_denied_session    default b            gateway                   gpt-4o-mini / -             03-14 10:00       no       0                    0         session_budget_exceeded
//	u_eightdays         default a            gateway                   gpt-4o-mini / openai        03-07 12:00       yes      10,10,0,0            0.0001    month only
//	u_prevmonth         default a            gateway                   gpt-4o-mini / openai        02-28 12:00       yes      999,999,0,0          0.5       outside every window
//	u_acme              acme    a            gateway                   gpt-4o-mini / openai        03-15 08:15       yes      300,30,0,0           0.0003    other tenant, same use-case name
//	u_acme_denied       acme    c            gateway                   gpt-4o-mini / -             03-15 09:45       no       0                    0         budget_exceeded, other tenant
//	u_sys_reload        system  talon-serve  config_reload             -                           03-15 05:00       yes      0                    0         installation event, no tenant
func seedUsageFixture(t *testing.T) *evidence.Store {
	t.Helper()
	store, err := evidence.NewStore(filepath.Join(t.TempDir(), "evidence.db"), "costs-report-test-signing-key-0001")
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()
	day := func(d, h, m int) time.Time { return time.Date(2026, 3, d, h, m, 0, 0, time.UTC) }
	type rec struct {
		id, tenant, agent, typ, model, provider string
		ts                                      time.Time
		allowed                                 bool
		reason                                  string
		tok                                     evidence.TokenUsage
		cost                                    float64
		mut                                     func(*evidence.Evidence)
	}
	recs := []rec{
		{"u_oai_cached", "default", "a", "gateway", "gpt-4o-mini", "openai", day(15, 8, 0), true, "", evidence.TokenUsage{Input: 1500, Output: 200, CacheRead: 500}, 0.0004, nil},
		{"u_anth_cache", "default", "a", "gateway", "claude-haiku-4-5", "anthropic", day(15, 9, 0), true, "", evidence.TokenUsage{Input: 100, Output: 50, CacheRead: 2000, CacheWrite: 300}, 0.0010, nil},
		{"u_no_usage", "default", "b", "gateway", "gpt-4o-mini", "openai", day(15, 7, 0), true, "", evidence.TokenUsage{}, 0.000375, nil},
		{"u_denied_budget", "default", "a", "gateway", "gpt-4o-mini", "", day(15, 9, 30), false, "budget_exceeded: request would exceed agent daily cost limit (0.0005)", evidence.TokenUsage{}, 0, func(ev *evidence.Evidence) {
			ev.Execution.EstimatedCost = 0.000375
			ev.CostBudget = &evidence.CostBudget{Period: "daily", Limit: 0.0005, Spent: 0.0014, Estimate: 0.000375}
		}},
		{"u_denied_unavail", "default", "a", "gateway", "gpt-4o-mini", "", day(15, 6, 0), false, "budget state unavailable: agent spend could not be read from the evidence store", evidence.TokenUsage{}, 0, nil},
		{"u_denied_pricing", "default", "a", "gateway", "gpt-unknown", "", day(15, 6, 30), false, "model pricing unavailable under a spending cap", evidence.TokenUsage{}, 0, nil},
		{"u_denied_tool", "default", "a", "gateway", "gpt-4o-mini", "", day(15, 6, 45), false, "forbidden_tools", evidence.TokenUsage{}, 0, nil},
		{"u_cache_hit", "default", "a", "gateway", "gpt-4o-mini", "", day(15, 8, 30), true, "", evidence.TokenUsage{}, 0, func(ev *evidence.Evidence) { ev.CacheHit, ev.CostSaved = true, 0.0004 }},
		{"u_count_tokens", "default", "a", "gateway_count_tokens", "claude-haiku-4-5", "", day(15, 8, 40), true, "", evidence.TokenUsage{Input: 900}, 0, nil},
		{"u_failover_attempt", "default", "a", "gateway_failover_attempt", "gpt-4o-mini", "", day(15, 8, 50), true, "", evidence.TokenUsage{}, 0, func(ev *evidence.Evidence) { ev.Execution.Error = "upstream status 503" }},
		{"u_stream_nocache", "default", "b", "gateway", "gpt-4o-mini", "openai", day(12, 12, 0), true, "", evidence.TokenUsage{Input: 800, Output: 100}, 0.0002, nil},
		{"u_denied_session", "default", "b", "gateway", "gpt-4o-mini", "", day(14, 10, 0), false, "session_budget_exceeded: session spend 0.9 + estimate 0.2 exceeds limit 1", evidence.TokenUsage{}, 0, nil},
		{"u_eightdays", "default", "a", "gateway", "gpt-4o-mini", "openai", day(7, 12, 0), true, "", evidence.TokenUsage{Input: 10, Output: 10}, 0.0001, nil},
		{"u_prevmonth", "default", "a", "gateway", "gpt-4o-mini", "openai", time.Date(2026, 2, 28, 12, 0, 0, 0, time.UTC), true, "", evidence.TokenUsage{Input: 999, Output: 999}, 0.5, nil},
		{"u_acme", "acme", "a", "gateway", "gpt-4o-mini", "openai", day(15, 8, 15), true, "", evidence.TokenUsage{Input: 300, Output: 30}, 0.0003, nil},
		{"u_acme_denied", "acme", "c", "gateway", "gpt-4o-mini", "", day(15, 9, 45), false, "budget_exceeded: request would exceed agent monthly cost limit (1)", evidence.TokenUsage{}, 0, nil},
		{"u_sys_reload", evidence.InstallationTenantID, "talon-serve", evidence.InvocationTypeConfigReload, "", "", day(15, 5, 0), true, "", evidence.TokenUsage{}, 0, nil},
	}
	for i := range recs {
		r := &recs[i]
		ev := &evidence.Evidence{
			ID: r.id, CorrelationID: "corr_" + r.id, TenantID: r.tenant, AgentID: r.agent, Timestamp: r.ts, InvocationType: r.typ,
			PolicyDecision: evidence.PolicyDecision{Allowed: r.allowed, Action: map[bool]string{true: "allow", false: "deny"}[r.allowed]},
			Execution:      evidence.Execution{ModelUsed: r.model, Cost: r.cost, Currency: "USD", PricingKnown: r.cost > 0, Tokens: r.tok},
		}
		if r.reason != "" {
			ev.PolicyDecision.Reasons = []string{r.reason}
		}
		if r.provider != "" {
			ev.RoutingDecision = &evidence.RoutingDecision{SelectedProvider: r.provider}
		}
		if r.mut != nil {
			r.mut(ev)
		}
		require.NoError(t, store.Store(ctx, ev))
	}
	return store
}

// TestBuild_TokensAndBudgetDenials_HandExpectations (#580): token categories
// per UTC window from request-class records only, with the records that
// carry usage, lack a cache count (unknown, never zero) or carry a cost
// without usage counted beside them; and the requests a spending cap denied
// before dispatch, which are not spend.
func TestBuild_TokensAndBudgetDenials_HandExpectations(t *testing.T) {
	store := seedUsageFixture(t)
	ctx := context.Background()
	w := WindowAt(fixtureNow)
	tok := func(in, out, cr, cw int64, withUsage, noCache, costNoUsage int) *evidence.TokenTotals {
		return &evidence.TokenTotals{Input: in, Output: out, CacheRead: cr, CacheWrite: cw, RecordsWithUsage: withUsage, RecordsWithoutCacheCount: noCache, RecordsCostWithoutUsage: costNoUsage}
	}
	at := func(d, h, m int) *time.Time { v := time.Date(2026, 3, d, h, m, 0, 0, time.UTC); return &v }

	tests := []struct {
		name    string
		scope   Scope
		tokens  map[string]*evidence.TokenTotals
		denials map[string]*BudgetDenials
		today   float64
		month   float64
	}{
		{
			// day: u_oai_cached + u_anth_cache carry usage, u_no_usage a cost
			// without usage; the count_tokens result (900) and the denied,
			// cache-hit and failover records add nothing. 7d adds
			// u_stream_nocache, the month u_eightdays.
			name:  "tenant",
			scope: Scope{TenantID: "default"},
			tokens: map[string]*evidence.TokenTotals{
				"day":        tok(1600, 250, 2500, 300, 2, 0, 1),
				"seven_days": tok(2400, 350, 2500, 300, 3, 1, 1),
				"month":      tok(2410, 360, 2500, 300, 4, 2, 1),
			},
			denials: map[string]*BudgetDenials{
				"day":        {Total: 1, ByCode: map[string]int{"budget_exceeded": 1}, NewestEvidenceID: "u_denied_budget", NewestAt: at(15, 9, 30)},
				"seven_days": {Total: 2, ByCode: map[string]int{"budget_exceeded": 1, "session_budget_exceeded": 1}, NewestEvidenceID: "u_denied_budget", NewestAt: at(15, 9, 30)},
				"month":      {Total: 2, ByCode: map[string]int{"budget_exceeded": 1, "session_budget_exceeded": 1}, NewestEvidenceID: "u_denied_budget", NewestAt: at(15, 9, 30)},
			},
			// the budget deny's 0.000375 estimate is not in the spend
			today: 0.0004 + 0.0010 + 0.000375,
			month: 0.0004 + 0.0010 + 0.000375 + 0.0002 + 0.0001,
		},
		{
			name:  "one AI use case",
			scope: Scope{TenantID: "default", AgentID: "b"},
			tokens: map[string]*evidence.TokenTotals{
				"day":        tok(0, 0, 0, 0, 0, 0, 1),
				"seven_days": tok(800, 100, 0, 0, 1, 1, 1),
				"month":      tok(800, 100, 0, 0, 1, 1, 1),
			},
			denials: map[string]*BudgetDenials{
				"day":        {},
				"seven_days": {Total: 1, ByCode: map[string]int{"session_budget_exceeded": 1}, NewestEvidenceID: "u_denied_session", NewestAt: at(14, 10, 0)},
				"month":      {Total: 1, ByCode: map[string]int{"session_budget_exceeded": 1}, NewestEvidenceID: "u_denied_session", NewestAt: at(14, 10, 0)},
			},
			today: 0.000375,
			month: 0.000375 + 0.0002,
		},
		{
			// every tenant: acme's call and acme/c's denial join; the
			// installation event belongs to no tenant.
			name:  "all tenants",
			scope: Scope{AllTenants: true},
			tokens: map[string]*evidence.TokenTotals{
				"day":        tok(1900, 280, 2500, 300, 3, 1, 1),
				"seven_days": tok(2700, 380, 2500, 300, 4, 2, 1),
				"month":      tok(2710, 390, 2500, 300, 5, 3, 1),
			},
			denials: map[string]*BudgetDenials{
				"day":        {Total: 2, ByCode: map[string]int{"budget_exceeded": 2}, NewestEvidenceID: "u_acme_denied", NewestAt: at(15, 9, 45)},
				"seven_days": {Total: 3, ByCode: map[string]int{"budget_exceeded": 2, "session_budget_exceeded": 1}, NewestEvidenceID: "u_acme_denied", NewestAt: at(15, 9, 45)},
				"month":      {Total: 3, ByCode: map[string]int{"budget_exceeded": 2, "session_budget_exceeded": 1}, NewestEvidenceID: "u_acme_denied", NewestAt: at(15, 9, 45)},
			},
			today: 0.0004 + 0.0010 + 0.000375 + 0.0003,
			month: 0.0004 + 0.0010 + 0.000375 + 0.0002 + 0.0001 + 0.0003,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r, err := Build(ctx, store, tc.scope, w, "USD", nil)
			require.NoError(t, err)
			assert.Empty(t, r.UnavailableFields)
			assert.Equal(t, tc.tokens, r.Tokens)
			assert.Equal(t, tc.denials, r.BudgetDenials)
			assert.InDelta(t, tc.today, r.TodayEUR, eps)
			assert.InDelta(t, tc.month, r.MonthEUR, eps)
		})
	}
}

// TestBuild_TokensByModelAndProvider_KeyedAsTheAmounts (#580): the month's
// token categories per model and per provider use the keys of the money
// maps, so every token row has its amount row.
func TestBuild_TokensByModelAndProvider_KeyedAsTheAmounts(t *testing.T) {
	store := seedUsageFixture(t)
	ctx := context.Background()
	w := WindowAt(fixtureNow)

	byModel, err := Build(ctx, store, Scope{TenantID: "default", Breakdown: BreakdownModel}, w, "USD", nil)
	require.NoError(t, err)
	assert.Equal(t, map[string]evidence.TokenTotals{
		// u_oai_cached, u_stream_nocache, u_eightdays carry usage; u_no_usage a
		// cost without usage; denied and cache-hit records count nothing.
		"gpt-4o-mini":      {Input: 2310, Output: 310, CacheRead: 500, RecordsWithUsage: 3, RecordsWithoutCacheCount: 2, RecordsCostWithoutUsage: 1},
		"claude-haiku-4-5": {Input: 100, Output: 50, CacheRead: 2000, CacheWrite: 300, RecordsWithUsage: 1},
		"gpt-unknown":      {},
	}, byModel.TokensByModelMonth, "the count_tokens record of claude-haiku-4-5 is not consumption")
	for model := range byModel.TokensByModelMonth {
		assert.Contains(t, byModel.ByModelMonthEUR, model, "token key %q has an amount row", model)
	}
	assert.Nil(t, byModel.TokensByProviderMonth)

	byProvider, err := Build(ctx, store, Scope{TenantID: "default", AgentID: "a", Breakdown: BreakdownProvider}, w, "USD", nil)
	require.NoError(t, err)
	assert.Equal(t, map[string]evidence.TokenTotals{
		"openai":    {Input: 1510, Output: 210, CacheRead: 500, RecordsWithUsage: 2, RecordsWithoutCacheCount: 1},
		"anthropic": {Input: 100, Output: 50, CacheRead: 2000, CacheWrite: 300, RecordsWithUsage: 1},
		"unknown":   {},
	}, byProvider.TokensByProviderMonth)
	assert.Equal(t, map[string]float64{"openai": 0.0005, "anthropic": 0.0010, "unknown": 0}, roundMap(byProvider.ByProviderMonthEUR))
	for p := range byProvider.TokensByProviderMonth {
		assert.Contains(t, byProvider.ByProviderMonthEUR, p)
	}
}

// TestBuild_AllTenants_AttributesEveryUseCaseAndNoCap (#580): the
// installation-wide view attributes spend per (tenant, AI use case), keeps
// two tenants' use cases of one name apart, lists every use case with
// records whether configured or not, reconciles its totals with the rows,
// and reports no budget: a sum of per-use-case caps is not a cap.
func TestBuild_AllTenants_AttributesEveryUseCaseAndNoCap(t *testing.T) {
	store := seedUsageFixture(t)
	ctx := context.Background()
	w := WindowAt(fixtureNow)

	r, err := Build(ctx, store, Scope{AllTenants: true}, w, "USD", fixedCaps{daily: 0.001, monthly: 0.002})
	require.NoError(t, err)
	assert.Equal(t, TenantScopeAllTenants, r.TenantScope)
	assert.Empty(t, r.TenantID)
	assert.Equal(t, []UseCaseSpend{
		{TenantID: "acme", AgentID: "a", SpendDay: f64(0.0003), SpendMonth: f64(0.0003)},
		{TenantID: "acme", AgentID: "c", SpendDay: f64(0), SpendMonth: f64(0)},
		{TenantID: "default", AgentID: "a", SpendDay: f64(0.0014), SpendMonth: f64(0.0015)},
		{TenantID: "default", AgentID: "b", SpendDay: f64(0.000375), SpendMonth: f64(0.000575)},
	}, roundRows(r.ByUseCase), "one row per (tenant, use case); no installation-event row")
	var day, month float64
	for _, row := range r.ByUseCase {
		day += *row.SpendDay
		month += *row.SpendMonth
	}
	assert.InDelta(t, r.TodayEUR, day, eps, "the rows add up to the total")
	assert.InDelta(t, r.MonthEUR, month, eps)
	assert.InDelta(t, 0.0003+0.0014+0.000375+0.0002, r.SevenDaysEUR, eps)
	assert.Nil(t, r.ByAgentEUR, "agent names alone would merge tenants")
	assert.Nil(t, r.DailyBudget, "no budget for the installation, even with a resolver")
	assert.Nil(t, r.MonthlyBudget)
	assert.Nil(t, r.CacheSevenDays)

	byProvider, err := Build(ctx, store, Scope{AllTenants: true, Breakdown: BreakdownProvider}, w, "USD", nil)
	require.NoError(t, err)
	assert.Equal(t, TenantScopeAllTenants, byProvider.TenantScope)
	// openai today over every tenant: u_oai_cached, u_no_usage, u_acme.
	assert.InDelta(t, 0.0004+0.000375+0.0003, byProvider.ByProviderEUR["openai"], eps)
	// the month adds u_stream_nocache and u_eightdays.
	assert.Equal(t, evidence.TokenTotals{Input: 2610, Output: 340, CacheRead: 500, RecordsWithUsage: 4, RecordsWithoutCacheCount: 3, RecordsCostWithoutUsage: 1}, byProvider.TokensByProviderMonth["openai"])

	tenant, err := Build(ctx, store, Scope{TenantID: "default"}, w, "USD", nil)
	require.NoError(t, err)
	assert.Equal(t, TenantScopeTenant, tenant.TenantScope)

	for name, bad := range map[string]Scope{
		"team view":     {AllTenants: true, Breakdown: BreakdownTeam},
		"with tenant":   {AllTenants: true, TenantID: "acme"},
		"with use case": {AllTenants: true, AgentID: "a"},
	} {
		_, err := Build(ctx, store, bad, w, "USD", nil)
		assert.Error(t, err, name)
	}
}

func f64(v float64) *float64 { return &v }

// roundRows rounds the amounts of rows (an absent amount stays absent).
func roundRows(rows []UseCaseSpend) []UseCaseSpend {
	round := func(v *float64) *float64 {
		if v == nil {
			return nil
		}
		return f64(roundMap(map[string]float64{"v": *v})["v"])
	}
	out := make([]UseCaseSpend, len(rows))
	for i, r := range rows {
		out[i] = UseCaseSpend{TenantID: r.TenantID, AgentID: r.AgentID, SpendDay: round(r.SpendDay), SpendMonth: round(r.SpendMonth), UnavailableFields: r.UnavailableFields}
	}
	return out
}

// usageQueryFails is a Source whose token and denial queries fail.
type usageQueryFails struct{ Source }

func (usageQueryFails) TokenTotals(context.Context, string, string, time.Time, time.Time) (evidence.TokenTotals, error) {
	return evidence.TokenTotals{}, errors.New("disk I/O error")
}

func (usageQueryFails) BudgetDenialsByUseCase(context.Context, string, string, time.Time, time.Time) (map[evidence.UseCaseKey]map[string]evidence.DenialCount, error) {
	return nil, errors.New("disk I/O error")
}

// TestBuild_UsageQueryFailureIsUnavailableNotZero (#580): a token or denial
// count that could not be read is named unavailable, never reported as 0.
func TestBuild_UsageQueryFailureIsUnavailableNotZero(t *testing.T) {
	store := seedUsageFixture(t)
	r, err := Build(context.Background(), usageQueryFails{store}, Scope{TenantID: "default"}, WindowAt(fixtureNow), "USD", nil)
	require.NoError(t, err)
	assert.Nil(t, r.Tokens)
	assert.Nil(t, r.BudgetDenials)
	for _, f := range []string{"tokens.day", "tokens.seven_days", "tokens.month", "budget_denials.day", "budget_denials.seven_days", "budget_denials.month"} {
		assert.Contains(t, r.UnavailableFields, f)
	}
	assert.InDelta(t, 0.0004+0.0010+0.000375, r.TodayEUR, eps, "the amounts are still measurements")
	assert.NotContains(t, r.UnavailableFields, "today_eur")
}

// TestBuild_AllTenants_CurrencyIsDecidedPerUseCase (#580): one use case that
// recorded another currency makes the installation's window totals
// unavailable and its own row unavailable, while every other row stays a
// measurement; the window keeps one amount per unit.
func TestBuild_AllTenants_CurrencyIsDecidedPerUseCase(t *testing.T) {
	store, err := evidence.NewStore(filepath.Join(t.TempDir(), "evidence.db"), "costs-report-test-signing-key-0001")
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()
	put := func(id, tenant, agent, currency string, cost float64) {
		require.NoError(t, store.Store(ctx, &evidence.Evidence{
			ID: id, CorrelationID: "corr_" + id, TenantID: tenant, AgentID: agent, Timestamp: time.Date(2026, 3, 15, 8, 0, 0, 0, time.UTC),
			InvocationType: "gateway", PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow"},
			Execution: evidence.Execution{ModelUsed: "m1", Cost: cost, Currency: currency, PricingKnown: true},
		}))
	}
	put("usd_a", "default", "a", "USD", 0.10)
	put("legacy_a", "default", "a", "", 0.01) // unstamped: the table currency
	put("eur_b", "acme", "b", "EUR", 2.50)
	put("tool_c", "acme", "c", "USD", 0) // a record without cost still makes a row

	r, err := Build(ctx, store, Scope{AllTenants: true}, WindowAt(fixtureNow), "USD", nil)
	require.NoError(t, err)
	assert.Equal(t, []UseCaseSpend{
		{TenantID: "acme", AgentID: "b", UnavailableFields: []string{"spend_day", "spend_month"}}, // not a sum: no amount
		{TenantID: "acme", AgentID: "c", SpendDay: f64(0), SpendMonth: f64(0)},
		{TenantID: "default", AgentID: "a", SpendDay: f64(0.11), SpendMonth: f64(0.11)},
	}, roundRows(r.ByUseCase))
	assert.Contains(t, r.UnavailableFields, "today_eur", "the installation's day is not one sum in USD")
	assert.Contains(t, r.UnavailableFields, "month_eur")
	assert.Equal(t, map[string]float64{"USD": 0.10, "": 0.01, "EUR": 2.50}, roundMap(r.CurrencyAmounts["day"]))
}

// TestBuild_BudgetDenials_CostReasonAtAnyPosition (#580 review D3): a denial
// is a spending-cap denial when any of its reasons carries a cap code, the
// rule the gateway applies (govcode.CostDenialCode); the first such reason
// names the code. The real engine returns the deny set sorted, so a session
// cap can follow model_not_allowed. Prose (a native talon run denial),
// pricing_unavailable, budget_unavailable and another letter case are not
// cap denials.
func TestBuild_BudgetDenials_CostReasonAtAnyPosition(t *testing.T) {
	store, err := evidence.NewStore(filepath.Join(t.TempDir(), "evidence.db"), "costs-report-test-signing-key-0001")
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()
	for i, reasons := range [][]string{
		{"model_not_allowed: Model gpt-x not in agent allowlist", "session_budget_exceeded: session spend 0.9 + estimate 0.2 exceeds limit 1"},
		{"data_tier_exceeded: tier 2", "budget_exceeded: request would exceed agent daily cost limit (1)"},
		{"budget_exceeded: request would exceed agent monthly cost limit (5)", "session_budget_exceeded: session spend 2 + estimate 1 exceeds limit 2"},
		{"Request would exceed daily budget: 1.0000/1.0000"},
		{"model pricing unavailable under a spending cap"},
		{"budget state unavailable: agent spend could not be read from the evidence store"},
		{"BUDGET_EXCEEDED: shouted"},
	} {
		id := fmt.Sprintf("deny_%d", i)
		require.NoError(t, store.Store(ctx, &evidence.Evidence{
			ID: id, CorrelationID: "corr_" + id, TenantID: "default", AgentID: "a", Timestamp: time.Date(2026, 3, 15, 8, i, 0, 0, time.UTC),
			InvocationType: "gateway", PolicyDecision: evidence.PolicyDecision{Allowed: false, Action: "deny", Reasons: reasons},
		}))
	}
	r, err := Build(ctx, store, Scope{TenantID: "default"}, WindowAt(fixtureNow), "USD", nil)
	require.NoError(t, err)
	d := r.BudgetDenials["day"]
	require.NotNil(t, d)
	assert.Equal(t, map[string]int{govcode.BudgetExceeded: 2, govcode.SessionBudgetExceeded: 1}, d.ByCode)
	assert.Equal(t, 3, d.Total)
	assert.Equal(t, "deny_2", d.NewestEvidenceID)
}

// The daily series (#580): one entry per UTC day from the earlier of the
// 7-day and the month window's start through today, each the day's priced
// records and their amount per currency. Hand expectations over the
// fixture, plus a failed provider attempt that carries its estimate (#643):
// it is spend on its day and in every window, in every scope, and it is not
// a request.
func TestBuild_Daily_HandExpectationsAndWindowSums(t *testing.T) {
	store := seedFixture(t)
	ctx := context.Background()
	// The attempt of a request of use case a, yesterday at 10:00.
	require.NoError(t, store.Store(ctx, &evidence.Evidence{
		ID: "attempt_a", CorrelationID: "corr_attempt_a", TenantID: "default", AgentID: "a",
		Timestamp: time.Date(2026, 3, 14, 10, 0, 0, 0, time.UTC), InvocationType: "gateway_failover_attempt",
		PolicyDecision:  evidence.PolicyDecision{Allowed: true, Action: "allow"},
		RoutingDecision: &evidence.RoutingDecision{SelectedProvider: "p1"},
		Execution:       evidence.Execution{ModelUsed: "m1", Cost: 0.03, EstimatedCost: 0.03, Currency: "EUR", Error: "EOF"},
	}))
	w := WindowAt(fixtureNow) // 2026-03-15: month from 03-01, 7 days from 03-09

	r, err := Build(ctx, store, Scope{TenantID: "default"}, w, "EUR", nil)
	require.NoError(t, err)
	assert.Empty(t, r.UnavailableFields)
	require.Len(t, r.Daily, 15, "03-01 through 03-15, every day present")
	want := map[string]DaySpend{
		"2026-03-07": {Records: 1, Amounts: map[string]float64{"EUR": 0.40}},
		"2026-03-14": {Records: 2, Amounts: map[string]float64{"EUR": 0.23}}, // yesterday_a + the attempt
		"2026-03-15": {Records: 2, Amounts: map[string]float64{"EUR": 0.15}}, // today_a + today_b; the denial adds nothing
	}
	for i, d := range r.Daily {
		assert.Equal(t, time.Date(2026, 3, 1+i, 0, 0, 0, 0, time.UTC).Format("2006-01-02"), d.Day, "oldest first, no gap")
		exp, ok := want[d.Day]
		if !ok {
			assert.Zero(t, d.Records, d.Day)
			assert.Nil(t, d.Amounts, "%s: no priced record, no amount", d.Day)
			continue
		}
		assert.Equal(t, exp.Records, d.Records, d.Day)
		require.Len(t, d.Amounts, 1, d.Day)
		assert.InDelta(t, exp.Amounts["EUR"], d.Amounts["EUR"], eps, d.Day)
	}

	// The days of a window add up to the window, and the attempt is in each.
	sumFrom := func(rep *Report, from time.Time) float64 {
		var sum float64
		for _, d := range rep.Daily {
			if d.Day >= from.Format("2006-01-02") {
				sum += d.Amounts["EUR"]
			}
		}
		return sum
	}
	assert.InDelta(t, 0.15, r.TodayEUR, eps)
	assert.InDelta(t, 0.15+0.23, r.SevenDaysEUR, eps, "hand: today 0.15, yesterday 0.20 + the attempt's 0.03")
	assert.InDelta(t, 0.15+0.23+0.40, r.MonthEUR, eps)
	assert.InDelta(t, r.TodayEUR, sumFrom(r, w.DayStart), eps)
	assert.InDelta(t, r.SevenDaysEUR, sumFrom(r, w.WeekStart), eps)
	assert.InDelta(t, r.MonthEUR, sumFrom(r, w.MonthStart), eps)
	assert.InDelta(t, r.CurrencyAmounts["month"]["EUR"], sumFrom(r, w.MonthStart), eps)
	assert.InDelta(t, 0.30+0.03, r.ByAgentMonthEUR["a"]-0.40, eps, "the use case's month carries the attempt")

	// The same series in every view of the scope; the use case's own series.
	for _, b := range []Breakdown{BreakdownModel, BreakdownProvider, BreakdownTeam} {
		v, err := Build(ctx, store, Scope{TenantID: "default", Breakdown: b}, w, "EUR", nil)
		require.NoError(t, err)
		assert.Equal(t, r.Daily, v.Daily, string(b))
	}
	byModel, err := Build(ctx, store, Scope{TenantID: "default", Breakdown: BreakdownModel}, w, "EUR", nil)
	require.NoError(t, err)
	assert.InDelta(t, r.MonthEUR, byModel.MonthEUR, eps, "the model rows add up to the same month")
	assert.InDelta(t, 0.10+0.20+0.03, byModel.ByModelMonthEUR["m1"], eps, "the attempt is under its own model")
	byProvider, err := Build(ctx, store, Scope{TenantID: "default", Breakdown: BreakdownProvider}, w, "EUR", nil)
	require.NoError(t, err)
	assert.InDelta(t, r.MonthEUR, byProvider.MonthEUR, eps)
	require.NotNil(t, r.Tokens["month"])
	assert.Equal(t, 5, r.Tokens["month"].RecordsCostWithoutUsage, "the four priced fixture requests carry no usage, and the attempt is booked at its estimate")

	b, err := Build(ctx, store, Scope{TenantID: "default", AgentID: "b"}, w, "EUR", nil)
	require.NoError(t, err)
	require.Len(t, b.Daily, 15)
	assert.InDelta(t, 0.05, b.Daily[14].Amounts["EUR"], eps)
	assert.InDelta(t, b.MonthEUR, sumFrom(b, w.MonthStart), eps)

	all, err := Build(ctx, store, Scope{AllTenants: true}, w, "EUR", nil)
	require.NoError(t, err)
	assert.InDelta(t, 0.15+1.00, all.Daily[14].Amounts["EUR"], eps, "every tenant: acme's 1.00 too")
	assert.InDelta(t, all.MonthEUR, sumFrom(all, w.MonthStart), eps)
}

// Around a month boundary the series starts with the 7-day window, which
// reaches into the previous month; currencies stay apart day by day.
func TestBuild_Daily_StartsWithTheEarlierWindowAndKeepsCurrenciesApart(t *testing.T) {
	store := seedFixture(t)
	ctx := context.Background()
	now := time.Date(2026, 5, 2, 10, 0, 0, 0, time.UTC) // 7 days = [04-26, 05-03); month = May
	for _, rec := range []struct {
		id, cur string
		at      time.Time
		cost    float64
	}{
		{"apr_usd", "USD", time.Date(2026, 4, 28, 12, 0, 0, 0, time.UTC), 0.33},
		{"apr_eur", "EUR", time.Date(2026, 4, 28, 13, 0, 0, 0, time.UTC), 0.07},
		{"may_eur", "EUR", time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC), 0.11},
	} {
		require.NoError(t, store.Store(ctx, &evidence.Evidence{
			ID: rec.id, CorrelationID: "corr_" + rec.id, TenantID: "default", AgentID: "a", Timestamp: rec.at,
			InvocationType: "gateway", PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow"},
			Execution: evidence.Execution{ModelUsed: "m1", Cost: rec.cost, Currency: rec.cur, PricingKnown: true},
		}))
	}
	r, err := Build(ctx, store, Scope{TenantID: "default"}, WindowAt(now), "EUR", nil)
	require.NoError(t, err)
	require.Len(t, r.Daily, 7, "04-26 through 05-02")
	assert.Equal(t, "2026-04-26", r.Daily[0].Day)
	assert.Equal(t, "2026-05-02", r.Daily[6].Day)
	mixed := r.Daily[2]
	assert.Equal(t, "2026-04-28", mixed.Day)
	assert.Equal(t, 2, mixed.Records)
	assert.InDelta(t, 0.33, mixed.Amounts["USD"], eps)
	assert.InDelta(t, 0.07, mixed.Amounts["EUR"], eps, "two amounts, each in its own currency, never one sum")
	var eur, usd float64
	for _, d := range r.Daily {
		eur, usd = eur+d.Amounts["EUR"], usd+d.Amounts["USD"]
	}
	assert.InDelta(t, r.CurrencyAmounts["seven_days"]["EUR"], eur, eps)
	assert.InDelta(t, r.CurrencyAmounts["seven_days"]["USD"], usd, eps)
	assert.Contains(t, r.UnavailableFields, "seven_days_eur", "the mixed window is still not a sum")
}

// dayQueryFails is a Source whose per-day query fails.
type dayQueryFails struct {
	Source
}

func (dayQueryFails) CurrencyAmountsByDay(context.Context, string, string, time.Time, time.Time) (map[string]map[string]evidence.CurrencyAmount, error) {
	return nil, errors.New("disk I/O error")
}

func TestBuild_Daily_QueryFailureIsUnavailableNotZeros(t *testing.T) {
	r, err := Build(context.Background(), dayQueryFails{Source: seedFixture(t)}, Scope{TenantID: "default"}, WindowAt(fixtureNow), "EUR", nil)
	require.NoError(t, err)
	assert.Nil(t, r.Daily, "no series of zeros")
	assert.Contains(t, r.UnavailableFields, "daily")
	assert.InDelta(t, 0.15, r.TodayEUR, eps, "the other figures stand")
}
