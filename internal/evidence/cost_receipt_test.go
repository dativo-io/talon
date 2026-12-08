package evidence

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCostReceiptGroups_ScanIsBoundedByTheUseCase (#583): a receipt reads one
// use case's (tenant, agent) index range, with or without a session, never
// the whole table or every record of the tenant.
func TestCostReceiptGroups_ScanIsBoundedByTheUseCase(t *testing.T) {
	store := pageStore(t)
	ctx := context.Background()
	from, to := time.Date(2026, 3, 15, 0, 0, 0, 0, time.UTC), time.Date(2026, 3, 16, 0, 0, 0, 0, time.UTC)
	for _, session := range []string{"", "run-1"} {
		query, args := costReceiptQuery(ReceiptScope{TenantID: "default", AgentID: "a", SessionID: session, From: from, To: to})
		lines, err := store.ExplainQueryPlan(ctx, query, args...)
		require.NoError(t, err)
		plan := strings.Join(lines, " | ")
		assert.Regexp(t, `\(tenant_id=\? AND (agent_id|session_id)=\?`, plan, "session %q: %s", session, plan)
		assert.NotContains(t, plan, "idx_evidence_tenant ", plan)
		assert.NotRegexp(t, `SCAN evidence($| )`, plan, plan)
	}
}

func TestCostReceiptGroups_RefusesAnUnscopedRead(t *testing.T) {
	store := pageStore(t)
	ctx := context.Background()
	from, to := time.Date(2026, 3, 15, 0, 0, 0, 0, time.UTC), time.Date(2026, 3, 16, 0, 0, 0, 0, time.UTC)
	for name, scope := range map[string]ReceiptScope{
		"no tenant":   {AgentID: "a", From: from, To: to},
		"no use case": {TenantID: "default", From: from, To: to},
		"no window":   {TenantID: "default", AgentID: "a"},
		"reversed":    {TenantID: "default", AgentID: "a", From: to, To: from},
	} {
		_, err := store.CostReceiptGroups(ctx, scope)
		assert.Error(t, err, name)
	}
}

// TestCostReceiptGroups_TooManyGroupsIsRefusedNotTruncated: model names come
// from requests; a scope with more distinct groups than the bound is an
// error, never a silently partial receipt.
func TestCostReceiptGroups_TooManyGroupsIsRefusedNotTruncated(t *testing.T) {
	store := pageStore(t)
	ctx := context.Background()
	ts := time.Date(2026, 3, 15, 8, 0, 0, 0, time.UTC)
	for i := 0; i <= MaxReceiptGroups; i++ {
		require.NoError(t, store.Store(ctx, &Evidence{
			ID: fmt.Sprintf("r%05d", i), CorrelationID: fmt.Sprintf("c%05d", i), TenantID: "default", AgentID: "a",
			Timestamp: ts, InvocationType: "gateway", PolicyDecision: PolicyDecision{Allowed: true},
			Execution: Execution{ModelUsed: fmt.Sprintf("model-%05d", i), Cost: 0.001, Currency: "USD", PricingKnown: true},
		}))
	}
	scope := ReceiptScope{TenantID: "default", AgentID: "a", From: ts, To: ts.Add(time.Hour)}
	_, err := store.CostReceiptGroups(ctx, scope)
	require.ErrorIs(t, err, ErrReceiptTooManyGroups)

	// One fewer distinct group is read in full.
	scope.To = ts.Add(time.Nanosecond)
	_, err = store.db.ExecContext(ctx, `DELETE FROM evidence WHERE id = 'r00000'`)
	require.NoError(t, err)
	groups, err := store.CostReceiptGroups(ctx, scope)
	require.NoError(t, err)
	assert.Len(t, groups, MaxReceiptGroups)
}
