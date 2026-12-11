package evidence

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/govcode"
)

// TestCostUsage_WindowBoundsTheScan (#580 review): for a tenant or every
// tenant the cost report's queries range over the window on
// idx_evidence_timestamp, never walking every record the tenant ever wrote;
// one use case keeps its (tenant, agent) index range.
func TestCostUsage_WindowBoundsTheScan(t *testing.T) {
	store := pageStore(t)
	ctx := context.Background()
	from, to := time.Date(2026, 3, 15, 0, 0, 0, 0, time.UTC), time.Date(2026, 3, 16, 0, 0, 0, 0, time.UTC)
	const window = "idx_evidence_timestamp (timestamp>? AND timestamp<?)"
	// Any index that seeks on the tenant and the use case bounds the read; the
	// planner picks between them (another branch adds a covering cost index),
	// so the plan is pinned by the seek, not by an index name.
	const useCase = "(tenant_id=? AND agent_id=?"
	for _, tc := range []struct {
		name, want string
		query      string
		args       []interface{}
	}{
		{name: "currency amounts, tenant", want: window},
		{name: "budget denials, tenant", want: window},
		{name: "budget denials, use case", want: useCase},
		{name: "activity buckets, tenant", want: window},
		{name: "activity buckets, every tenant", want: window},
		{name: "activity buckets, use case", want: useCase},
	} {
		tenant, agent := "default", ""
		if strings.HasSuffix(tc.name, "every tenant") {
			tenant = ""
		}
		if strings.HasSuffix(tc.name, "use case") {
			agent = "a"
		}
		switch {
		case strings.HasPrefix(tc.name, "currency"):
			tc.query, tc.args = currencyAmountsQuery(`''`, tenant, agent, from, to)
		case strings.HasPrefix(tc.name, "budget"):
			tc.query, tc.args = budgetDenialsQuery(tenant, agent, from, to)
		default:
			tc.query, tc.args = activityBucketsQuery(tenant, agent, from, to, 86400)
		}
		lines, err := store.ExplainQueryPlan(ctx, tc.query, tc.args...)
		require.NoError(t, err, tc.name)
		plan := strings.Join(lines, " | ")
		assert.Contains(t, plan, tc.want, "%s: %s", tc.name, plan)
		assert.NotContains(t, plan, "idx_evidence_tenant ", "%s: %s", tc.name, plan)
		assert.NotRegexp(t, `SCAN evidence($| )`, plan, "%s: %s", tc.name, plan)
	}
}

// TestBudgetDenialsByUseCase_OneRuleKeyedByUseCase (#580 review): the SQL
// classification is govcode.CostDenialCode for every reason list, and the
// counts are keyed by (tenant, use case), then code, so one call serves
// every use case of a fleet table.
func TestBudgetDenialsByUseCase_OneRuleKeyedByUseCase(t *testing.T) {
	store := pageStore(t)
	ctx := context.Background()
	at := time.Date(2026, 3, 15, 8, 0, 0, 0, time.UTC)
	cases := [][]string{
		{"budget_exceeded: request would exceed agent daily cost limit (1)"},
		{"session_budget_exceeded: session spend 0.9 + estimate 0.2 exceeds limit 1"},
		{"model_not_allowed: Model gpt-x not in agent allowlist", "session_budget_exceeded: session spend 0.9 + estimate 0.2 exceeds limit 1"},
		{"budget_exceeded: monthly", "session_budget_exceeded: spend"},
		{"Request would exceed daily budget: 1.0000/1.0000"},
		{"model pricing unavailable under a spending cap"},
		{"budget state unavailable: agent spend could not be read"},
		{"BUDGET_EXCEEDED: shouted"},
		{"budget_exceeded"},
		nil,
	}
	for i, reasons := range cases {
		id := fmt.Sprintf("d%02d", i)
		require.NoError(t, store.Store(ctx, &Evidence{
			ID: id, CorrelationID: "c" + id, TenantID: "default", AgentID: id, Timestamp: at.Add(time.Duration(i) * time.Minute),
			InvocationType: "gateway", PolicyDecision: PolicyDecision{Allowed: false, Action: "deny", Reasons: reasons},
		}))
	}
	// One use-case name in two tenants, and an allowed record with a cost reason text.
	for i, tenant := range []string{"default", "acme"} {
		id := fmt.Sprintf("bot-%s", tenant)
		require.NoError(t, store.Store(ctx, &Evidence{
			ID: id, CorrelationID: "c" + id, TenantID: tenant, AgentID: "bot", Timestamp: at.Add(time.Duration(30+i) * time.Minute),
			InvocationType: "gateway", PolicyDecision: PolicyDecision{Allowed: false, Action: "deny", Reasons: []string{"budget_exceeded: x"}},
		}))
	}
	require.NoError(t, store.Store(ctx, &Evidence{
		ID: "allowed", CorrelationID: "callowed", TenantID: "default", AgentID: "bot", Timestamp: at,
		InvocationType: "gateway", PolicyDecision: PolicyDecision{Allowed: true, Action: "allow", Reasons: []string{"budget_exceeded: x"}},
	}))

	got, err := store.BudgetDenialsByUseCase(ctx, "", "", at.Add(-time.Hour), at.Add(time.Hour))
	require.NoError(t, err)
	for i, reasons := range cases {
		key := UseCaseKey{TenantID: "default", AgentID: fmt.Sprintf("d%02d", i)}
		want := govcode.CostDenialCode(reasons)
		if want == "" {
			assert.NotContains(t, got, key, "%q is not a cap denial", reasons)
			continue
		}
		assert.Equal(t, map[string]DenialCount{want: {Count: 1, NewestID: key.AgentID, NewestAt: at.Add(time.Duration(i) * time.Minute)}}, got[key], "%q", reasons)
	}
	assert.Equal(t, 1, got[UseCaseKey{"default", "bot"}][govcode.BudgetExceeded].Count, "the allowed record is not a denial")
	assert.Equal(t, 1, got[UseCaseKey{"acme", "bot"}][govcode.BudgetExceeded].Count, "acme's bot is its own use case")

	acme, err := store.BudgetDenialsByUseCase(ctx, "acme", "", at.Add(-time.Hour), at.Add(time.Hour))
	require.NoError(t, err)
	assert.Equal(t, []UseCaseKey{{"acme", "bot"}}, keysOf(acme))
}

func keysOf(m map[UseCaseKey]map[string]DenialCount) []UseCaseKey {
	out := make([]UseCaseKey, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// TestCostByModelAndProvider_RequestClassOnly (#580, found by the n8n
// template run): the money maps of the model and provider views read the
// records the token maps of those views read. Action Gateway lifecycle
// records, registrations and budget-threshold events carry no model and no
// cost; they are not a zero "unknown" model or provider. A model request
// with no recorded model or provider is still "unknown", with its cost.
func TestCostByModelAndProvider_RequestClassOnly(t *testing.T) {
	store := pageStore(t)
	ctx := context.Background()
	at := time.Date(2026, 3, 15, 8, 0, 0, 0, time.UTC)
	records := []*Evidence{
		{
			ID: "call", InvocationType: "gateway", AgentID: "invoices",
			Execution:       Execution{ModelUsed: "gpt-5.4-mini", Cost: 0.0015, Tokens: TokenUsage{Input: 1200, Output: 150}},
			RoutingDecision: &RoutingDecision{SelectedProvider: "openai", SelectedModel: "gpt-5.4-mini"},
		},
		{ID: "action", InvocationType: InvocationTypeActionLifecycle, AgentID: "refunds"},
		{ID: "registered", InvocationType: "agent_registered", AgentID: "refunds"},
		{ID: "threshold", InvocationType: "budget_threshold", AgentID: "invoices"},
		{ID: "attempt", InvocationType: "gateway_failover_attempt", AgentID: "invoices"},
	}
	for i, ev := range records {
		ev.CorrelationID, ev.TenantID, ev.Timestamp = "c"+ev.ID, "acme", at.Add(time.Duration(i)*time.Minute)
		ev.PolicyDecision = PolicyDecision{Allowed: true, Action: "allow"}
		require.NoError(t, store.Store(ctx, ev))
	}
	from, to := at.Add(-time.Hour), at.Add(time.Hour)

	byModel, err := store.CostByModel(ctx, "acme", "", from, to)
	require.NoError(t, err)
	assert.Equal(t, map[string]float64{"gpt-5.4-mini": 0.0015}, byModel)
	byProvider, err := store.CostByProvider(ctx, "acme", "", from, to)
	require.NoError(t, err)
	assert.Equal(t, map[string]float64{"openai": 0.0015}, byProvider)
	refunds, err := store.CostByModel(ctx, "acme", "refunds", from, to)
	require.NoError(t, err)
	assert.Empty(t, refunds, "a use case with Action Gateway operations only has no model")

	// A model request whose record names no model or provider is still counted, as unknown.
	require.NoError(t, store.Store(ctx, &Evidence{
		ID: "bare", CorrelationID: "cbare", TenantID: "acme", AgentID: "invoices", Timestamp: at,
		InvocationType: "gateway", PolicyDecision: PolicyDecision{Allowed: true, Action: "allow"}, Execution: Execution{Cost: 0.002},
	}))
	byModel, err = store.CostByModel(ctx, "acme", "", from, to)
	require.NoError(t, err)
	assert.Equal(t, map[string]float64{"gpt-5.4-mini": 0.0015, "unknown": 0.002}, byModel)
	byProvider, err = store.CostByProvider(ctx, "acme", "", from, to)
	require.NoError(t, err)
	assert.Equal(t, map[string]float64{"openai": 0.0015, "unknown": 0.002}, byProvider)
}

// A failed attempt the provider may have processed carries its own estimate
// (#643). The total spend and the budgets count it, so the per-model and
// per-provider views must too, under the attempt's own model and provider:
// the breakdowns add up to the total. An attempt without a charge stays out.
// (The receipt counts it as booked at an estimate: internal/costs.)
func TestSpendViews_IncludeChargedProviderAttempts(t *testing.T) {
	store := pageStore(t)
	ctx := context.Background()
	at := time.Date(2026, 3, 15, 8, 0, 0, 0, time.UTC)
	records := []*Evidence{
		{
			ID: "answered", InvocationType: "gateway", AgentID: "invoices",
			Execution:       Execution{ModelUsed: "gpt-4o-mini", Cost: 0.0015, Tokens: TokenUsage{Input: 1200, Output: 150}},
			RoutingDecision: &RoutingDecision{SelectedProvider: "openai-backup", SelectedModel: "gpt-4o-mini"},
		},
		{
			ID: "ambiguous", InvocationType: "gateway_failover_attempt", AgentID: "invoices",
			Execution:       Execution{ModelUsed: "gpt-4o", Cost: 0.002, EstimatedCost: 0.002},
			RoutingDecision: &RoutingDecision{SelectedProvider: "openai", SelectedModel: "gpt-4o"},
		},
		{
			ID: "refused", InvocationType: "gateway_failover_attempt", AgentID: "invoices",
			Execution:       Execution{ModelUsed: "gpt-4o"},
			RoutingDecision: &RoutingDecision{SelectedProvider: "openai", SelectedModel: "gpt-4o"},
		},
	}
	for i, ev := range records {
		ev.CorrelationID, ev.TenantID, ev.Timestamp = "c1", "acme", at.Add(time.Duration(i)*time.Second)
		ev.PolicyDecision = PolicyDecision{Allowed: true, Action: "allow"}
		require.NoError(t, store.Store(ctx, ev))
	}
	from, to := at.Add(-time.Hour), at.Add(time.Hour)

	byModel, err := store.CostByModel(ctx, "acme", "", from, to)
	require.NoError(t, err)
	assert.Equal(t, map[string]float64{"gpt-4o-mini": 0.0015, "gpt-4o": 0.002}, byModel)
	byProvider, err := store.CostByProvider(ctx, "acme", "", from, to)
	require.NoError(t, err)
	assert.Equal(t, map[string]float64{"openai-backup": 0.0015, "openai": 0.002}, byProvider)

	amounts, err := store.CurrencyAmountsInRange(ctx, "acme", "", from, to)
	require.NoError(t, err)
	var total, modelSum float64
	for _, a := range amounts {
		total += a.Amount
	}
	for _, v := range byModel {
		modelSum += v
	}
	assert.InDelta(t, total, modelSum, 1e-12, "the per-model view adds up to the total spend")
}

// A bucket's cost is the recorded spend of the bucket, every record class
// included, while its request, denial and error counts stay request-class
// (#580): a charged failed attempt adds money, never a request.
func TestActivityBuckets_CostCountsEveryRecordRequestsDoNot(t *testing.T) {
	store := pageStore(t)
	ctx := context.Background()
	day := time.Date(2026, 3, 15, 0, 0, 0, 0, time.UTC)
	for i, r := range []struct {
		id, typ string
		cost    float64
		errMsg  string
	}{
		{"answered", "gateway", 0.04, ""},
		{"ambiguous", "gateway_failover_attempt", 0.03, "EOF"},
		{"refused", "gateway_failover_attempt", 0, "upstream status 503"},
	} {
		require.NoError(t, store.Store(ctx, &Evidence{
			ID: r.id, CorrelationID: "c1", TenantID: "acme", AgentID: "invoices", Timestamp: day.Add(time.Duration(i+1) * time.Hour),
			InvocationType: r.typ, PolicyDecision: PolicyDecision{Allowed: true, Action: "allow"},
			Execution: Execution{ModelUsed: "m", Cost: r.cost, Currency: "USD", Error: r.errMsg},
		}))
	}
	s, err := store.ActivityBuckets(ctx, "acme", "", day, day.Add(24*time.Hour), 24*time.Hour)
	require.NoError(t, err)
	require.Len(t, s.Buckets, 1)
	b := s.Buckets[0]
	assert.Equal(t, 1, b.Requests, "one request; its two failed attempts are not requests")
	assert.Zero(t, b.Denied)
	assert.Zero(t, b.Errors, "the attempts' errors are not request errors")
	assert.InDelta(t, 0.07, b.Cost, 1e-12, "the answered request and the attempt that may have been processed")
	total, err := store.CostTotal(ctx, "acme", "", day, day.Add(24*time.Hour))
	require.NoError(t, err)
	assert.InDelta(t, total, b.Cost, 1e-12, "the day's bucket is the day's recorded spend")
}
