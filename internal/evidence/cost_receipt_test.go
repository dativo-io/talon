package evidence

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/economics"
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

// TestReceiptGroupFacts_AreTheRecordFacts (#583): the receipt classifies
// grouped rows read through SQL; each group must carry the facts of its
// records exactly, or the receipt and a per-record classification would
// disagree. One record per session makes every group one record.
func TestReceiptGroupFacts_AreTheRecordFacts(t *testing.T) {
	store := pageStore(t)
	ctx := context.Background()
	ts := time.Date(2026, 3, 15, 10, 0, 0, 0, time.UTC)
	want := map[string]economics.Facts{}
	n := 0
	for _, typ := range []string{"gateway", "gateway_response", "gateway_failover_attempt", "proxy_tool_call"} {
		for _, basis := range []string{"", economics.BasisTable, economics.BasisDefaultEstimate, economics.BasisAwaitingSettlement, economics.BasisEstimateUnsettled} {
			for _, status := range []string{"", StatusFailed, StatusUnknown, StatusDenied} {
				for bits := 0; bits < 128; bits += 5 { // a spread of the flag combinations
					n++
					id := fmt.Sprintf("s%05d", n)
					ev := &Evidence{
						ID: id, CorrelationID: id, SessionID: id, TenantID: "default", AgentID: "a", Timestamp: ts,
						InvocationType: typ, Status: status,
						PolicyDecision: PolicyDecision{Allowed: bits&1 != 0}, CacheHit: bits&2 != 0,
						Execution: Execution{PricingBasis: basis, PricingKnown: bits&4 != 0, Currency: "USD"},
					}
					if bits&8 != 0 {
						ev.Execution.Tokens = TokenUsage{CacheWrite: 5}
					}
					if bits&16 != 0 {
						ev.Execution.Cost = 0.0002
					}
					if bits&32 != 0 {
						ev.Execution.ModelUsed = "m"
					}
					if bits&64 != 0 {
						ev.RetryAttempt = "2"
					}
					// Only charged or spend-class records are read by a receipt.
					if RecordClassOf(typ) == ClassProviderAttempt && ev.Execution.Cost == 0 {
						continue
					}
					require.NoError(t, store.Store(ctx, ev))
					want[id] = EconomicFactsOf(ev)
				}
			}
		}
	}
	for id, f := range want {
		groups, err := store.CostReceiptGroups(ctx, ReceiptScope{TenantID: "default", AgentID: "a", SessionID: id, From: ts, To: ts.Add(time.Second)})
		require.NoError(t, err)
		require.Len(t, groups, 1, id)
		assert.Equal(t, f, groups[0].Facts(), id)
	}
}
