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
	const useCase = "idx_evidence_tenant_agent_type_ts (tenant_id=? AND agent_id=?)"
	for _, tc := range []struct {
		name, want string
		query      string
		args       []interface{}
	}{
		{name: "tokens, tenant", want: window},
		{name: "tokens, every tenant", want: window},
		{name: "tokens, use case", want: useCase},
		{name: "currency amounts, tenant", want: window},
		{name: "budget denials, tenant", want: window},
		{name: "budget denials, use case", want: useCase},
		{name: "cost by tenant and agent", want: window},
	} {
		tenant, agent := "default", ""
		if strings.HasSuffix(tc.name, "every tenant") || tc.name == "cost by tenant and agent" {
			tenant = ""
		}
		if strings.HasSuffix(tc.name, "use case") {
			agent = "a"
		}
		switch {
		case strings.HasPrefix(tc.name, "tokens"):
			tc.query, tc.args = tokensQuery(providerKeySQL, tenant, agent, from, to)
		case strings.HasPrefix(tc.name, "currency"):
			tc.query, tc.args = currencyAmountsQuery(tenant, agent, from, to)
		case strings.HasPrefix(tc.name, "budget"):
			tc.query, tc.args = budgetDenialsQuery(tenant, agent, from, to)
		default:
			tc.query, tc.args = costByTenantAgentQuery(from, to)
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
