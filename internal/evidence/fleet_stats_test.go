package evidence

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// storeRec writes one signed evidence record with full control over the fields
// the fleet-stats queries read.
func storeRec(t *testing.T, s *Store, id, tenant, agent, invType string, allowed bool, cost float64, ts time.Time, failoverRole string) {
	t.Helper()
	action := "allow"
	if !allowed {
		action = "deny"
	}
	ev := &Evidence{
		ID:             id,
		CorrelationID:  "corr_" + id,
		Timestamp:      ts,
		TenantID:       tenant,
		AgentID:        agent,
		InvocationType: invType,
		PolicyDecision: PolicyDecision{Allowed: allowed, Action: action},
		Execution:      Execution{Cost: cost, Currency: "EUR"},
	}
	if failoverRole != "" {
		ev.Failover = &FailoverContext{Role: failoverRole, Provider: "openai"}
	}
	require.NoError(t, s.Store(context.Background(), ev))
}

func TestAgentTrafficStats_RequestClassOnly(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	from := now.Add(-time.Hour)
	inWindow := now.Add(-30 * time.Minute)

	// coding: 3 request-class rows in window, 1 denied.
	storeRec(t, s, "c1", "acme", "coding", "gateway", true, 0.1, inWindow, "")
	storeRec(t, s, "c2", "acme", "coding", "api", true, 0.1, inWindow, "")
	storeRec(t, s, "c3", "acme", "coding", "http", false, 0, inWindow, "")
	// coding: non-request rows that must NOT count as traffic.
	storeRec(t, s, "c4", "acme", "coding", "config_reload", false, 0, inWindow, "")
	storeRec(t, s, "c5", "acme", "coding", "gateway_failover_attempt", false, 0, inWindow, "")
	storeRec(t, s, "c6", "acme", "coding", "agent_disabled", false, 0, inWindow, "")
	// coding: a request-class row OUTSIDE the window (2h ago) — excluded.
	storeRec(t, s, "c7", "acme", "coding", "gateway", true, 0.1, now.Add(-2*time.Hour), "")

	// summarizer: 1 allowed request-class row.
	storeRec(t, s, "s1", "acme", "summarizer", "gateway", true, 0.1, inWindow, "")

	stats, err := s.AgentTrafficStats(ctx, "acme", from, now)
	require.NoError(t, err)

	require.Equal(t, TrafficStats{Requests: 3, Denied: 1}, stats["coding"],
		"only in-window request-class rows count; failover/config/lifecycle excluded")
	require.Equal(t, TrafficStats{Requests: 1, Denied: 0}, stats["summarizer"])
}

func TestAgentTrafficStats_AllTenants(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	from := now.Add(-time.Hour)
	inWindow := now.Add(-10 * time.Minute)

	storeRec(t, s, "a1", "acme", "coding", "gateway", true, 0.1, inWindow, "")
	storeRec(t, s, "g1", "globex", "summarizer", "gateway", false, 0, inWindow, "")

	// Empty tenant spans all tenants (agent names are fleet-unique).
	all, err := s.AgentTrafficStats(ctx, "", from, now)
	require.NoError(t, err)
	require.Equal(t, 1, all["coding"].Requests)
	require.Equal(t, TrafficStats{Requests: 1, Denied: 1}, all["summarizer"])

	// Tenant-scoped sees only its own.
	scoped, err := s.AgentTrafficStats(ctx, "acme", from, now)
	require.NoError(t, err)
	require.Contains(t, scoped, "coding")
	require.NotContains(t, scoped, "summarizer")
}

// TestLastRequestByAgent covers #270 review round 1, P2: last-run is the most
// recent REQUEST-class timestamp all-time — a request from last month is found
// (no month boundary), and a newer operator event never becomes the last-run.
func TestLastRequestByAgent(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	lastMonth := now.AddDate(0, -1, 0)

	// A real request last month, and a NEWER operator event (agent_disabled).
	storeRec(t, s, "r1", "acme", "coding", "gateway", true, 0.1, lastMonth, "")
	storeRec(t, s, "op1", "acme", "coding", "agent_disabled", true, 0, now, "")

	last, err := s.LastRequestByAgent(ctx, "acme", time.Time{}, time.Time{})
	require.NoError(t, err)
	got, ok := last["coding"]
	require.True(t, ok)
	require.WithinDuration(t, lastMonth, got, time.Second,
		"last-run is the request-class row from last month, not the newer operator event")
}

func TestFallbackCountsByAgent_DispatchesOnly(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	from := now.Add(-time.Hour)
	inWindow := now.Add(-20 * time.Minute)

	// Two dispatches (fallback_decision) count; failed_attempt / fail_closed do not.
	storeRec(t, s, "f1", "acme", "coding", "llm_failover_decision", true, 0.1, inWindow, FailoverRoleFallbackDecision)
	storeRec(t, s, "f2", "acme", "coding", "gateway", true, 0.1, inWindow, FailoverRoleFallbackDecision)
	storeRec(t, s, "f3", "acme", "coding", "llm_failover_attempt", false, 0, inWindow, FailoverRoleFailedAttempt)
	storeRec(t, s, "f4", "acme", "coding", "gateway", false, 0, inWindow, FailoverRoleFailClosed)
	// A dispatch outside the window is excluded.
	storeRec(t, s, "f5", "acme", "coding", "gateway", true, 0.1, now.Add(-2*time.Hour), FailoverRoleFallbackDecision)

	counts, err := s.FallbackCountsByAgent(ctx, "acme", from, now)
	require.NoError(t, err)
	require.Equal(t, 2, counts["coding"], "only in-window fallback dispatches count")
}

// lifecycleRec writes one signed action lifecycle record of operation ref.
func lifecycleRec(t *testing.T, s *Store, id, tenant, agent, ref, event, opStatus, provenance string, ts time.Time) {
	t.Helper()
	ev := &Evidence{
		ID: id, CorrelationID: ref, Timestamp: ts, TenantID: tenant, AgentID: agent, InvocationType: InvocationTypeActionLifecycle,
		PolicyDecision:  PolicyDecision{Allowed: opStatus != "denied" && provenance == "", Action: event},
		ActionLifecycle: &ActionLifecycle{Event: event, OperationRef: ref, OperationID: "id-" + ref, OperationStatus: opStatus, ResultProvenance: provenance},
	}
	require.NoError(t, s.Store(context.Background(), ev))
}

// #577/#590: the denied governed actions of a window are distinct
// operations a policy rule denied at establishment. A conflicting request
// on a denied operation, an UNKNOWN outcome, a failed attempt and a
// reviewer's rejection are not counted; the window is half-open; tenants
// are separate; lifecycle records never enter the request counters.
func TestDeniedActionsByAgent_DistinctPolicyDenialsOnly(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	to := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	from := to.Add(-time.Hour)
	in := to.Add(-30 * time.Minute)

	lifecycleRec(t, s, "a1", "acme", "refund-bot", "op_a", ActionEventOperationEstablished, "denied", "", in)
	lifecycleRec(t, s, "a2", "acme", "refund-bot", "op_a", ActionEventOperationConflict, "denied", "", in.Add(time.Minute))
	lifecycleRec(t, s, "f1", "acme", "refund-bot", "op_from", ActionEventOperationEstablished, "denied", "", from)
	lifecycleRec(t, s, "t1", "acme", "refund-bot", "op_to", ActionEventOperationEstablished, "denied", "", to)
	lifecycleRec(t, s, "o1", "acme", "refund-bot", "op_old", ActionEventOperationEstablished, "denied", "", from.Add(-time.Second))
	lifecycleRec(t, s, "u1", "acme", "refund-bot", "op_unknown", ActionEventOperationEstablished, "authorized", "", in)
	lifecycleRec(t, s, "u2", "acme", "refund-bot", "op_unknown", ActionEventAttemptCompleted, "unknown", ResultProvenanceUnknown, in)
	lifecycleRec(t, s, "x2", "acme", "refund-bot", "op_failed", ActionEventAttemptCompleted, "failed", ResultProvenanceNotDispatched, in)
	lifecycleRec(t, s, "r1", "acme", "refund-bot", "op_rejected", ActionEventOperationEstablished, "awaiting_approval", "", in)
	lifecycleRec(t, s, "r2", "acme", "refund-bot", "op_rejected", ActionEventApprovalDecided, "cancelled", "", in)
	lifecycleRec(t, s, "b1", "globex", "billing-bot", "op_b", ActionEventOperationEstablished, "denied", "", in)

	got, err := s.DeniedActionsByAgent(ctx, "acme", from, to)
	require.NoError(t, err)
	require.Equal(t, map[string]int{"refund-bot": 2}, got, "op_a once (its conflict is not another action) and op_from (the window's start is inside); op_to, op_old, UNKNOWN, failed and rejected are not")
	got, err = s.DeniedActionsByAgent(ctx, "globex", from, to)
	require.NoError(t, err)
	require.Equal(t, map[string]int{"billing-bot": 1}, got)
	got, err = s.DeniedActionsByAgent(ctx, "", from, to)
	require.NoError(t, err)
	require.Equal(t, map[string]int{"refund-bot": 2, "billing-bot": 1}, got)
	got, err = s.DeniedActionsByAgent(ctx, "initech", from, to)
	require.NoError(t, err)
	require.Empty(t, got, "a tenant with no denial reads zero")

	traffic, err := s.AgentTrafficStats(ctx, "acme", from, to)
	require.NoError(t, err)
	require.Empty(t, traffic, "lifecycle records are not request-class: no request, no denied request")
}

// TestUnpricedRefusals (#760): requests refused for a missing price, by use
// case, provider and model. A cap denial, an allowed request and a record of
// another day are not among them.
func TestUnpricedRefusals(t *testing.T) {
	store := pageStore(t)
	ctx := context.Background()
	at := time.Date(2026, 3, 15, 8, 0, 0, 0, time.UTC)
	put := func(id, tenant, agent, model string, when time.Time, allowed bool, reasons ...string) {
		require.NoError(t, store.Store(ctx, &Evidence{
			ID: id, CorrelationID: "c" + id, TenantID: tenant, AgentID: agent, Timestamp: when, InvocationType: "gateway",
			PolicyDecision:  PolicyDecision{Allowed: allowed, Action: map[bool]string{true: "allow", false: "deny"}[allowed], Reasons: reasons},
			RoutingDecision: &RoutingDecision{SelectedProvider: "openai", SelectedModel: model},
		}))
	}
	const unpriced = "pricing_unavailable: model has no price"
	put("a1", "default", "bot", "gpt-9", at, false, unpriced)
	put("a2", "default", "bot", "gpt-9", at.Add(time.Minute), false, "first reason", unpriced)
	put("a3", "default", "bot", "gpt-10", at, false, unpriced)
	put("b1", "acme", "bot", "gpt-9", at, false, unpriced)
	put("n1", "default", "bot", "gpt-9", at, false, "budget_exceeded: daily")
	put("n2", "default", "bot", "gpt-9", at, true, unpriced)
	put("n3", "default", "bot", "gpt-9", at.Add(-24*time.Hour), false, unpriced)
	put("n4", "default", "bot", "gpt-9", at, false, "model pricing unavailable under a spending cap")

	all, err := store.UnpricedRefusals(ctx, "", "", at.Add(-time.Hour), at.Add(time.Hour))
	require.NoError(t, err)
	assert.Equal(t, []UnpricedRefusal{
		{UseCaseKey: UseCaseKey{"acme", "bot"}, Provider: "openai", Model: "gpt-9", Count: 1, NewestAt: at},
		{UseCaseKey: UseCaseKey{"default", "bot"}, Provider: "openai", Model: "gpt-9", Count: 2, NewestAt: at.Add(time.Minute)},
		{UseCaseKey: UseCaseKey{"default", "bot"}, Provider: "openai", Model: "gpt-10", Count: 1, NewestAt: at},
	}, all)

	acme, err := store.UnpricedRefusals(ctx, "acme", "", at.Add(-time.Hour), at.Add(time.Hour))
	require.NoError(t, err)
	require.Len(t, acme, 1)
	other, err := store.UnpricedRefusals(ctx, "default", "someone-else", at.Add(-time.Hour), at.Add(time.Hour))
	require.NoError(t, err)
	assert.Empty(t, other)

	// The Overview runs this on every read: an index range, never a full scan.
	query, args := unpricedRefusalsQuery("", "", at.Add(-time.Hour), at.Add(time.Hour))
	lines, err := store.ExplainQueryPlan(ctx, query, args...)
	require.NoError(t, err)
	assert.NotRegexp(t, `SCAN evidence($| )`, strings.Join(lines, " | "))
}
