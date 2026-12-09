package evidence

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/economics"
)

// TestUnpricedModelCallSQL_AgreesWithTheClassifier (#583, D25): the SQL
// predicate behind unpriced_records is the Go classifier's
// IsUnpricedModelCall, over every combination of the facts it reads. One
// classification, two executions, proved equal.
func TestUnpricedModelCallSQL_AgreesWithTheClassifier(t *testing.T) {
	store := pageStore(t)
	ctx := context.Background()
	ts := time.Date(2026, 3, 15, 10, 0, 0, 0, time.UTC)
	bases := []string{
		"", economics.BasisTable, economics.BasisCacheFallback, economics.BasisDefaultEstimate,
		economics.BasisAwaitingSettlement, economics.BasisEstimateNoUsage, economics.BasisEstimateUnsettled, economics.BasisLateReconciliation,
		economics.BasisPricingUnrecovered,
	}
	types := []string{"gateway", "gateway_response", "gateway_failover_attempt", "proxy_tool_call", "config_reload"}
	want := map[string]bool{}
	n := 0
	for _, typ := range types {
		for _, basis := range bases {
			for _, status := range []string{"", StatusFailed, StatusUnknown} {
				for bits := 0; bits < 64; bits++ {
					n++
					ev := &Evidence{
						ID: fmt.Sprintf("e%05d", n), CorrelationID: fmt.Sprintf("c%05d", n), TenantID: "default", AgentID: "a",
						Timestamp: ts, InvocationType: typ, Status: status,
						PolicyDecision: PolicyDecision{Allowed: bits&1 != 0},
						CacheHit:       bits&2 != 0,
						Execution:      Execution{PricingBasis: basis, PricingKnown: bits&4 != 0, Currency: "USD"},
					}
					if bits&8 != 0 {
						ev.Execution.Tokens = TokenUsage{Input: 10, Output: 2}
					}
					if bits&16 != 0 {
						ev.Execution.Cost = 0.0001
					}
					if bits&32 != 0 {
						ev.Execution.ModelUsed = "m"
					}
					require.NoError(t, store.Store(ctx, ev))
					want[ev.ID] = economics.IsUnpricedModelCall(EconomicFactsOf(ev))
				}
			}
		}
	}
	//nolint:gosec // G202: internal constant predicate
	rows, err := store.db.QueryContext(ctx, `SELECT id, `+unpricedModelCallSQL()+` FROM evidence`)
	require.NoError(t, err)
	defer rows.Close()
	got := map[string]bool{}
	for rows.Next() {
		var id string
		var v bool
		require.NoError(t, rows.Scan(&id, &v))
		got[id] = v
	}
	require.NoError(t, rows.Err())
	require.Len(t, got, n)
	unpriced := 0
	for id, w := range want {
		if w {
			unpriced++
		}
		assert.Equal(t, w, got[id], "record %s", id)
	}
	assert.Positive(t, unpriced, "the matrix contains unpriced calls")
}

// TestCountUnpriced_EstimatesPendingAndCacheAnswersAreNotUnpriced (#583):
// v1.18 counted every allowed record with pricing_known false, so delegated
// decisions awaiting settlement, booked estimates and cache answers inflated
// the "amounts understate spend" warning. Each of them carries a basis or a
// flag that explains its amount.
func TestCountUnpriced_EstimatesPendingAndCacheAnswersAreNotUnpriced(t *testing.T) {
	store := pageStore(t)
	ctx := context.Background()
	ts := time.Date(2026, 3, 15, 10, 0, 0, 0, time.UTC)
	put := func(id, typ string, mut func(*Evidence)) {
		ev := &Evidence{
			ID: id, CorrelationID: "c_" + id, TenantID: "default", AgentID: "a", Timestamp: ts, InvocationType: typ,
			PolicyDecision: PolicyDecision{Allowed: true}, Execution: Execution{ModelUsed: "gpt-4o-mini", Currency: "USD"},
		}
		mut(ev)
		require.NoError(t, store.Store(ctx, ev))
	}
	put("pending", "gateway", func(ev *Evidence) { ev.Execution.PricingBasis = economics.BasisAwaitingSettlement })
	put("no_usage", "gateway_response", func(ev *Evidence) {
		ev.Execution.PricingBasis, ev.Execution.Cost = economics.BasisEstimateNoUsage, 0.0004
	})
	put("unsettled", "gateway_response", func(ev *Evidence) {
		ev.Execution.PricingBasis, ev.Execution.Cost, ev.Status = economics.BasisEstimateUnsettled, 0.0004, StatusUnknown
	})
	put("cache", "gateway", func(ev *Evidence) { ev.CacheHit = true })
	put("unknown_model", "gateway", func(ev *Evidence) {
		ev.Execution.ModelUsed, ev.Execution.PricingBasis, ev.Execution.Cost = "mystery", economics.BasisDefaultEstimate, 0.0001
		ev.Execution.Tokens = TokenUsage{Input: 100, Output: 10}
	})
	n, err := store.CountUnpriced(ctx, "default", "a", ts.Add(-time.Hour), ts.Add(time.Hour))
	require.NoError(t, err)
	assert.Equal(t, 1, n, "only the call to the unknown model lacks a price")
}
