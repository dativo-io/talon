package evidence

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/requestctx"
)

func consumerOf(principal, kind, department, team string) *requestctx.Consumer {
	if principal == "" {
		return nil
	}
	return &requestctx.Consumer{PrincipalID: principal, PrincipalType: kind, Department: department, Team: team, CredentialRef: "cred-" + principal}
}

// consumerRecord is one stored fixture record.
type consumerRecord struct {
	id, tenant, agent, kind, session string
	at                               time.Time
	consumer                         *requestctx.Consumer
	denied                           bool
	status                           string
	cost                             float64
	lifecycle                        *ActionLifecycle
}

func storeConsumerRecords(t *testing.T, store *Store, recs ...consumerRecord) {
	t.Helper()
	for i := range recs {
		r := &recs[i]
		ev := &Evidence{
			ID: r.id, CorrelationID: "corr_" + r.id, TenantID: r.tenant, AgentID: r.agent, InvocationType: r.kind,
			SessionID: r.session, Timestamp: r.at, Status: r.status, Consumer: r.consumer, ActionLifecycle: r.lifecycle,
			PolicyDecision: PolicyDecision{Allowed: !r.denied, Action: "allow"},
			Execution:      Execution{Cost: r.cost, Currency: "USD"},
		}
		if r.session == "synthetic" {
			ev.SessionID = "sess_" + ev.CorrelationID
		}
		require.NoError(t, store.Store(context.Background(), ev))
	}
}

// TestConsumer_SignedAndLegacyRecordsVerify (spec 1.14): the consumer block
// and the session-association marker are inside the signature, and a record
// without them has the canonical bytes it always had.
func TestConsumer_SignedAndLegacyRecordsVerify(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	at := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)

	base := Evidence{
		ID: "evt_legacy", CorrelationID: "corr_legacy", TenantID: "acme", AgentID: "uc", InvocationType: "gateway", Timestamp: at,
		PolicyDecision: PolicyDecision{Allowed: true, Action: "allow"}, ActionLifecycle: &ActionLifecycle{Event: ActionEventOperationEstablished, Sequence: 1},
	}
	legacy := base
	canonical, err := json.Marshal(&legacy)
	require.NoError(t, err)
	for _, field := range []string{`"consumer"`, "session_association", "principal_id"} {
		assert.NotContains(t, string(canonical), field, "absent fields add no bytes")
	}
	require.NoError(t, store.Store(ctx, &legacy))
	got, err := store.Get(ctx, legacy.ID)
	require.NoError(t, err)
	assert.True(t, store.VerifyRecord(got), "a record without consumer facts verifies")
	assert.Nil(t, got.Consumer)

	attributed := base
	attributed.ID, attributed.CorrelationID = "evt_attr", "corr_attr"
	attributed.Consumer = consumerOf("p-alice", "human", "finance", "ap")
	attributed.ActionLifecycle = &ActionLifecycle{Event: ActionEventOperationEstablished, Sequence: 1, SessionAssociation: SessionAssociationValidated}
	require.NoError(t, store.Store(ctx, &attributed))
	got, err = store.Get(ctx, attributed.ID)
	require.NoError(t, err)
	require.True(t, store.VerifyRecord(got))
	assert.Equal(t, attributed.Consumer, got.Consumer)

	for name, tamper := range map[string]func(*Evidence){
		"principal":      func(e *Evidence) { e.Consumer.PrincipalID = "p-bob" },
		"type":           func(e *Evidence) { e.Consumer.PrincipalType = "service" },
		"department":     func(e *Evidence) { e.Consumer.Department = "sales" },
		"team":           func(e *Evidence) { e.Consumer.Team = "" },
		"credential ref": func(e *Evidence) { e.Consumer.CredentialRef = "other" },
		"block removed":  func(e *Evidence) { e.Consumer = nil },
		"association":    func(e *Evidence) { e.ActionLifecycle.SessionAssociation = "" },
	} {
		fresh, err := store.Get(ctx, attributed.ID)
		require.NoError(t, err)
		tamper(fresh)
		assert.False(t, store.VerifyRecord(fresh), "%s is signed", name)
	}
	// Adding a block to a record that had none does not verify either.
	got, err = store.Get(ctx, legacy.ID)
	require.NoError(t, err)
	got.Consumer = consumerOf("p-alice", "human", "", "")
	assert.False(t, store.VerifyRecord(got), "attribution cannot be added to a historical record")
}

// SessionOwner answers from verified member records only.
func TestSessionOwner(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	at := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	alice, bob := consumerOf("p-alice", "human", "", ""), consumerOf("p-bob", "human", "", "")
	validated := &ActionLifecycle{Event: ActionEventOperationEstablished, Sequence: 1, SessionAssociation: SessionAssociationValidated}
	correlated := &ActionLifecycle{Event: ActionEventOperationEstablished, Sequence: 1}
	storeConsumerRecords(t, store,
		consumerRecord{id: "a1", tenant: "acme", agent: "uc", kind: "gateway", session: "s-alice", at: at, consumer: alice},
		consumerRecord{id: "a2", tenant: "acme", agent: "uc", kind: "gateway_failover_attempt", session: "s-alice", at: at.Add(time.Minute), consumer: alice},
		// Correlation only: bob's action and MCP records name alice's session.
		consumerRecord{id: "a3", tenant: "acme", agent: "uc", kind: InvocationTypeActionLifecycle, session: "s-alice", at: at.Add(2 * time.Minute), consumer: bob, lifecycle: correlated},
		consumerRecord{id: "a4", tenant: "acme", agent: "uc", kind: "mcp", session: "s-alice", at: at.Add(3 * time.Minute), consumer: bob},
		consumerRecord{id: "u1", tenant: "acme", agent: "uc", kind: "gateway", session: "s-unknown", at: at},
		consumerRecord{id: "c1", tenant: "acme", agent: "uc", kind: InvocationTypeActionLifecycle, session: "s-correlated", at: at, consumer: bob, lifecycle: correlated},
		consumerRecord{id: "m1", tenant: "acme", agent: "uc", kind: "mcp", session: "s-mcp", at: at, consumer: bob},
		consumerRecord{id: "v1", tenant: "acme", agent: "uc", kind: InvocationTypeActionLifecycle, session: "s-validated", at: at, consumer: bob, lifecycle: validated},
		consumerRecord{id: "y1", tenant: "acme", agent: "uc", kind: "gateway", session: "synthetic", at: at, consumer: bob},
		// The same id in another use case and another tenant is another session.
		consumerRecord{id: "o1", tenant: "acme", agent: "other-uc", kind: "gateway", session: "s-elsewhere", at: at, consumer: bob},
		consumerRecord{id: "o2", tenant: "globex", agent: "uc", kind: "gateway", session: "s-elsewhere", at: at, consumer: bob},
	)
	cases := []struct {
		session   string
		wantOwner string
		wantFound bool
	}{
		{"s-alice", "p-alice", true}, // the later correlation-only records of bob do not answer
		{"s-unknown", "", true},
		{"s-correlated", "", false},
		{"s-mcp", "", false},
		{"s-validated", "p-bob", true},
		{"sess_corr_y1", "", false}, // a synthetic per-request id is not a session
		{"s-elsewhere", "", false},
		{"never-seen", "", false},
	}
	for _, tc := range cases {
		owner, found, err := store.SessionOwner(ctx, "acme", "uc", tc.session)
		require.NoError(t, err, tc.session)
		assert.Equal(t, tc.wantFound, found, tc.session)
		assert.Equal(t, tc.wantOwner, owner, tc.session)
	}
	for _, bad := range [][3]string{{"", "uc", "s"}, {"acme", "", "s"}, {"acme", "uc", ""}} {
		_, _, err := store.SessionOwner(ctx, bad[0], bad[1], bad[2])
		require.Error(t, err)
	}
	// The read is indexed, not a scan of the tenant.
	rows, err := store.db.QueryContext(ctx, `EXPLAIN QUERY PLAN SELECT `+consumerPrincipalSQL+` FROM evidence
		WHERE tenant_id = ? AND session_id = ? AND agent_id = ? AND `+sessionMemberSQL+` ORDER BY timestamp DESC LIMIT 1`, "acme", "s-alice", "uc")
	require.NoError(t, err)
	defer rows.Close()
	plan := ""
	for rows.Next() {
		var id, parent, unused int
		var detail string
		require.NoError(t, rows.Scan(&id, &parent, &unused, &detail))
		plan += detail + "\n"
	}
	assert.Contains(t, plan, "USING INDEX", plan)
}

// ConsumerActivity is the canonical fact fixture later reporting builds on:
// what is counted, under whom, and what is not consumption at all.
func TestConsumerActivity(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	day1 := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	day2 := day1.Add(24 * time.Hour)
	alice := consumerOf("p-alice", "human", "finance", "ap")
	aliceMoved := consumerOf("p-alice", "human", "treasury", "")
	batch := consumerOf("svc-batch", "service", "", "")
	established := func(validated bool) *ActionLifecycle {
		l := &ActionLifecycle{Event: ActionEventOperationEstablished, Sequence: 1}
		if validated {
			l.SessionAssociation = SessionAssociationValidated
		}
		return l
	}
	storeConsumerRecords(t, store,
		// day 1, use case uc
		consumerRecord{id: "r1", tenant: "acme", agent: "uc", kind: "gateway", session: "s1", at: day1.Add(9 * time.Hour), consumer: alice, cost: 1.5},
		consumerRecord{id: "r2", tenant: "acme", agent: "uc", kind: "gateway", session: "synthetic", at: day1.Add(10 * time.Hour), consumer: alice, cost: 0.5},
		consumerRecord{id: "r3", tenant: "acme", agent: "uc", kind: "gateway", session: "synthetic", at: day1.Add(11 * time.Hour), consumer: alice, denied: true},
		consumerRecord{id: "r4", tenant: "acme", agent: "uc", kind: "gateway", session: "s1", at: day1.Add(12 * time.Hour), consumer: alice, status: StatusFailed, cost: 0.25},
		consumerRecord{id: "r5", tenant: "acme", agent: "uc", kind: "gateway_failover_attempt", session: "s1", at: day1.Add(12 * time.Hour), consumer: alice, status: StatusFailed, cost: 0.1},
		consumerRecord{id: "r6", tenant: "acme", agent: "uc", kind: "gateway_failover_attempt", session: "s1", at: day1.Add(12 * time.Hour), consumer: alice, status: StatusFailed}, // no charge: not activity
		consumerRecord{id: "r7", tenant: "acme", agent: "uc", kind: "gateway", session: "synthetic", at: day1.Add(13 * time.Hour), cost: 2},                                         // shared key
		consumerRecord{id: "r8", tenant: "acme", agent: "uc", kind: "gateway", session: "synthetic", at: day1.Add(14 * time.Hour), consumer: batch, cost: 3},
		consumerRecord{id: "r9", tenant: "acme", agent: "uc", kind: "mcp", session: "s1", at: day1.Add(15 * time.Hour), consumer: alice, denied: true},
		consumerRecord{id: "x1", tenant: "acme", agent: "uc", kind: InvocationTypeActionLifecycle, session: "s1", at: day1.Add(16 * time.Hour), consumer: alice, lifecycle: established(true)},
		consumerRecord{id: "x2", tenant: "acme", agent: "uc", kind: InvocationTypeActionLifecycle, session: "s-ext", at: day1.Add(16 * time.Hour), consumer: alice, lifecycle: established(false)},
		// Later transitions of an operation are not further actions.
		consumerRecord{
			id: "x3", tenant: "acme", agent: "uc", kind: InvocationTypeActionLifecycle, session: "s1", at: day1.Add(17 * time.Hour), consumer: alice,
			lifecycle: &ActionLifecycle{Event: ActionEventAttemptCompleted, Sequence: 4, SessionAssociation: SessionAssociationValidated},
		},
		// Not consumption: configuration and installation records.
		consumerRecord{id: "n1", tenant: InstallationTenantID, agent: "talon-serve", kind: "config_reload", at: day1.Add(18 * time.Hour)},
		// day 2: alice transferred; another use case; another tenant.
		consumerRecord{id: "d1", tenant: "acme", agent: "uc", kind: "gateway", session: "s1", at: day2.Add(9 * time.Hour), consumer: aliceMoved, cost: 4},
		consumerRecord{id: "d2", tenant: "acme", agent: "uc-2", kind: "gateway", session: "synthetic", at: day2.Add(9 * time.Hour), consumer: aliceMoved, cost: 5},
		consumerRecord{id: "d3", tenant: "globex", agent: "uc", kind: "gateway", session: "synthetic", at: day2.Add(9 * time.Hour), consumer: consumerOf("p-carol", "human", "", ""), cost: 6},
		// Exactly at the end of the window: excluded.
		consumerRecord{id: "e1", tenant: "acme", agent: "uc", kind: "gateway", session: "synthetic", at: day2.Add(24 * time.Hour), consumer: alice, cost: 100},
	)

	type row struct {
		day, agent, kind, principal, ptype, dept, team, outcome string
		records, session                                        int
		cost                                                    float64
	}
	read := func(t *testing.T, scope ConsumerActivityScope) []row {
		t.Helper()
		groups, err := store.ConsumerActivity(ctx, scope)
		require.NoError(t, err)
		out := make([]row, len(groups))
		for i, g := range groups {
			out[i] = row{g.Day, g.AgentID, g.Kind, g.PrincipalID, g.PrincipalType, g.Department, g.Team, g.Outcome, g.Records, g.SessionRecords, g.Cost}
			assert.Equal(t, scope.TenantID, g.TenantID)
			assert.Equal(t, "USD", g.Currency)
		}
		return out
	}

	acme := ConsumerActivityScope{TenantID: "acme", From: day1, To: day2.Add(24 * time.Hour)}
	assert.Equal(t, []row{
		{"2026-12-09", "uc", "action", "p-alice", "human", "finance", "ap", "allowed", 2, 1, 0},
		{"2026-12-09", "uc", "provider_attempt", "p-alice", "human", "finance", "ap", "failed", 1, 1, 0.1},
		{"2026-12-09", "uc", "request", "", "", "", "", "allowed", 1, 0, 2},
		{"2026-12-09", "uc", "request", "p-alice", "human", "finance", "ap", "allowed", 2, 1, 2},
		{"2026-12-09", "uc", "request", "p-alice", "human", "finance", "ap", "denied", 1, 0, 0},
		{"2026-12-09", "uc", "request", "p-alice", "human", "finance", "ap", "failed", 1, 1, 0.25},
		{"2026-12-09", "uc", "request", "svc-batch", "service", "", "", "allowed", 1, 0, 3},
		{"2026-12-09", "uc", "tool_call", "p-alice", "human", "finance", "ap", "denied", 1, 0, 0},
		{"2026-12-10", "uc", "request", "p-alice", "human", "treasury", "", "allowed", 1, 1, 4},
		{"2026-12-10", "uc-2", "request", "p-alice", "human", "treasury", "", "allowed", 1, 0, 5},
	}, read(t, acme), "the earlier day keeps the department it was recorded with")

	// The spend of the groups is the spend of the window: nothing is lost or
	// counted twice by attributing it.
	var total float64
	for _, r := range read(t, acme) {
		total += r.cost
	}
	spend, err := store.CostTotal(ctx, "acme", "", acme.From, acme.To)
	require.NoError(t, err)
	assert.InDelta(t, spend, total, 1e-9)

	assert.Len(t, read(t, ConsumerActivityScope{TenantID: "acme", AgentID: "uc-2", From: day1, To: day2.Add(24 * time.Hour)}), 1)
	assert.Len(t, read(t, ConsumerActivityScope{TenantID: "acme", From: day2, To: day2.Add(24 * time.Hour)}), 2, "the window is [from, to)")
	globex := read(t, ConsumerActivityScope{TenantID: "globex", From: day1, To: day2.Add(24 * time.Hour)})
	require.Len(t, globex, 1)
	assert.Equal(t, "p-carol", globex[0].principal)

	// Every tenant at once: installation records are still not consumption.
	all, err := store.ConsumerActivity(ctx, ConsumerActivityScope{From: day1, To: day2.Add(24 * time.Hour)})
	require.NoError(t, err)
	assert.Len(t, all, 11)
	for _, g := range all {
		assert.NotEqual(t, InstallationTenantID, g.TenantID)
	}

	// Bounded, never truncated; and a window is mandatory.
	_, err = store.consumerActivity(ctx, acme, 9)
	require.ErrorIs(t, err, ErrConsumerActivityTooManyGroups)
	bounded, err := store.consumerActivity(ctx, acme, 10)
	require.NoError(t, err)
	assert.Len(t, bounded, 10)
	for name, scope := range map[string]ConsumerActivityScope{
		"no window":               {TenantID: "acme"},
		"open end":                {TenantID: "acme", From: day1},
		"empty window":            {TenantID: "acme", From: day2, To: day2},
		"use case without tenant": {AgentID: "uc", From: day1, To: day2},
	} {
		_, err := store.ConsumerActivity(ctx, scope)
		require.Error(t, err, name)
	}
}

// The bound holds for a large scope without reading it into memory first.
func TestConsumerActivity_ManyPrincipals(t *testing.T) {
	store := newTestStore(t)
	at := time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)
	recs := make([]consumerRecord, 0, 60)
	for i := 0; i < 60; i++ {
		recs = append(recs, consumerRecord{
			id: fmt.Sprintf("m%02d", i), tenant: "acme", agent: "uc", kind: "gateway", session: "synthetic", at: at,
			consumer: consumerOf(fmt.Sprintf("p-%02d", i), "human", "", ""), cost: 1,
		})
	}
	storeConsumerRecords(t, store, recs...)
	scope := ConsumerActivityScope{TenantID: "acme", From: at.Add(-time.Hour), To: at.Add(time.Hour)}
	groups, err := store.consumerActivity(context.Background(), scope, 60)
	require.NoError(t, err)
	require.Len(t, groups, 60)
	assert.Equal(t, "p-00", groups[0].PrincipalID, "deterministic order")
	assert.Equal(t, "p-59", groups[59].PrincipalID)
	_, err = store.consumerActivity(context.Background(), scope, 59)
	require.ErrorIs(t, err, ErrConsumerActivityTooManyGroups)
}
