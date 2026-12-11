package evidence

import (
	"context"
	"encoding/json"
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
	rows, err := store.db.QueryContext(ctx, `EXPLAIN QUERY PLAN SELECT `+consumerKeySQL("principal_id")+` FROM evidence
		WHERE tenant_id = ? AND session_id = ? AND agent_id = ? AND `+sessionMemberSQL("")+` ORDER BY timestamp DESC LIMIT 1`, "acme", "s-alice", "uc")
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

// A ByConsumer receipt is the receipt, split by who consumed: the canonical
// fact fixture later reporting builds on. It selects, classifies and sums
// exactly what the receipt does (#583), so attributing spend can neither
// lose nor double count it.
func TestCostReceipt_ByConsumer(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	day1 := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	day2 := day1.Add(24 * time.Hour)
	alice := consumerOf("p-alice", "human", "finance", "ap")
	aliceMoved := consumerOf("p-alice", "human", "treasury", "")
	batch := consumerOf("svc-batch", "service", "", "")
	storeConsumerRecords(t, store,
		consumerRecord{id: "r1", tenant: "acme", agent: "uc", kind: "gateway", session: "s1", at: day1.Add(9 * time.Hour), consumer: alice, cost: 1.5},
		consumerRecord{id: "r2", tenant: "acme", agent: "uc", kind: "gateway", session: "synthetic", at: day1.Add(10 * time.Hour), consumer: alice, cost: 0.5},
		consumerRecord{id: "r3", tenant: "acme", agent: "uc", kind: "gateway", session: "synthetic", at: day1.Add(11 * time.Hour), consumer: alice, denied: true},
		// A failed request and its failed-but-charged provider attempt.
		consumerRecord{id: "r4", tenant: "acme", agent: "uc", kind: "gateway", session: "s1", at: day1.Add(12 * time.Hour), consumer: alice, status: StatusFailed, cost: 0.25},
		consumerRecord{id: "r5", tenant: "acme", agent: "uc", kind: "gateway_failover_attempt", session: "s1", at: day1.Add(12 * time.Hour), consumer: alice, status: StatusFailed, cost: 0.1},
		consumerRecord{id: "r7", tenant: "acme", agent: "uc", kind: "gateway", session: "synthetic", at: day1.Add(13 * time.Hour), cost: 2}, // shared key
		consumerRecord{id: "r8", tenant: "acme", agent: "uc", kind: "gateway", session: "synthetic", at: day1.Add(14 * time.Hour), consumer: batch, cost: 3},
		// Not spend: a governed-action record and an installation record.
		consumerRecord{
			id: "x1", tenant: "acme", agent: "uc", kind: InvocationTypeActionLifecycle, session: "s1", at: day1.Add(16 * time.Hour), consumer: alice,
			lifecycle: &ActionLifecycle{Event: ActionEventOperationEstablished, Sequence: 1, SessionAssociation: SessionAssociationValidated},
		},
		consumerRecord{id: "n1", tenant: InstallationTenantID, agent: "talon-serve", kind: "config_reload", at: day1.Add(18 * time.Hour)},
		// day 2: alice transferred; another use case; another tenant.
		consumerRecord{id: "d1", tenant: "acme", agent: "uc", kind: "gateway", session: "s1", at: day2.Add(9 * time.Hour), consumer: aliceMoved, cost: 4},
		consumerRecord{id: "d2", tenant: "acme", agent: "uc-2", kind: "gateway", session: "synthetic", at: day2.Add(9 * time.Hour), consumer: aliceMoved, cost: 5},
		consumerRecord{id: "d3", tenant: "globex", agent: "uc", kind: "gateway", session: "synthetic", at: day2.Add(9 * time.Hour), consumer: consumerOf("p-carol", "human", "", ""), cost: 6},
		// Exactly at the end of the window: excluded.
		consumerRecord{id: "e1", tenant: "acme", agent: "uc", kind: "gateway", session: "synthetic", at: day2.Add(24 * time.Hour), consumer: alice, cost: 100},
	)

	type who struct{ principal, ptype, dept, team string }
	type sum struct {
		records int
		cost    float64
	}
	byConsumer := func(t *testing.T, scope ReceiptScope) map[who]sum {
		t.Helper()
		scope.ByConsumer = true
		groups, err := store.CostReceiptGroups(ctx, scope)
		require.NoError(t, err)
		out := map[who]sum{}
		for i := range groups {
			c := groups[i].Consumer
			assert.Empty(t, c.CredentialRef, "a group is a consumer, not one of its credentials")
			k := who{c.PrincipalID, c.PrincipalType, c.Department, c.Team}
			out[k] = sum{out[k].records + groups[i].Records, out[k].cost + groups[i].Cost}
		}
		return out
	}
	uc := ReceiptScope{TenantID: "acme", AgentID: "uc", From: day1, To: day2.Add(24 * time.Hour)}
	assert.Equal(t, map[who]sum{
		{"p-alice", "human", "finance", "ap"}: {5, 2.35},
		{"p-alice", "human", "treasury", ""}:  {1, 4}, // event-time attribution: the transfer does not rewrite day 1
		{"", "", "", ""}:                      {1, 2}, // unknown consumer, never folded into a principal
		{"svc-batch", "service", "", ""}:      {1, 3},
	}, byConsumer(t, uc))

	// Session and window narrowing are the receipt's own.
	uc.SessionID = "s1"
	assert.Equal(t, map[who]sum{{"p-alice", "human", "finance", "ap"}: {3, 1.85}, {"p-alice", "human", "treasury", ""}: {1, 4}}, byConsumer(t, uc))
	assert.Equal(t, map[who]sum{{"p-alice", "human", "treasury", ""}: {1, 5}},
		byConsumer(t, ReceiptScope{TenantID: "acme", AgentID: "uc-2", From: day2, To: day2.Add(24 * time.Hour)}))

	// Reconciliation with the receipt: dropping the consumer key from the
	// split read gives the receipt's groups, record for record.
	uc.SessionID = ""
	fold := func(groups []ReceiptGroup) map[ReceiptGroup]sum {
		out := map[ReceiptGroup]sum{}
		for i := range groups {
			k := ReceiptGroup{
				InvocationType: groups[i].InvocationType, Allowed: groups[i].Allowed, Status: groups[i].Status,
				Currency: groups[i].Currency, PricingBasis: groups[i].PricingBasis, PricingKnown: groups[i].PricingKnown,
			}
			out[k] = sum{out[k].records + groups[i].Records, out[k].cost + groups[i].Cost}
		}
		return out
	}
	plain, err := store.CostReceiptGroups(ctx, uc)
	require.NoError(t, err)
	for i := range plain {
		assert.Zero(t, plain[i].Consumer, "a receipt read carries no consumer")
	}
	uc.ByConsumer = true
	split, err := store.CostReceiptGroups(ctx, uc)
	require.NoError(t, err)
	assert.Equal(t, fold(plain), fold(split))
	assert.Greater(t, len(split), len(plain))
}

// A request-only record whose id equals the id of an identified session is
// not read as part of that session: not in its receipt, its summary or its
// timeline. It still counts in the use case, and a request-only id that
// collides with nothing is still found by its own id.
func TestSessionRecords_RequestOnlyCollision(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	at := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	alice, bob := consumerOf("p-alice", "human", "", ""), consumerOf("p-bob", "human", "", "")
	// alice's identified session is named like a request-only id; the
	// correlation id of bob's request-only request ("corr_b1") produces it.
	const shared = "sess_corr_b1"
	storeConsumerRecords(t, store,
		consumerRecord{id: "a1", tenant: "acme", agent: "uc", kind: "gateway", session: shared, at: at, consumer: alice, cost: 1},
		consumerRecord{id: "a2", tenant: "acme", agent: "uc", kind: "gateway", session: shared, at: at.Add(time.Minute), consumer: alice, cost: 2},
		consumerRecord{id: "b1", tenant: "acme", agent: "uc", kind: "gateway", session: "synthetic", at: at.Add(2 * time.Minute), consumer: bob, cost: 40},
		// A request-only record that collides with nothing in its use case;
		// the same id is an identified session of another use case.
		consumerRecord{id: "c1", tenant: "acme", agent: "uc", kind: "gateway", session: "synthetic", at: at.Add(3 * time.Minute), consumer: bob, cost: 5},
		consumerRecord{id: "o1", tenant: "acme", agent: "uc-2", kind: "gateway", session: "sess_corr_c1", at: at, consumer: alice, cost: 7},
	)
	window := func(session string) ReceiptScope {
		return ReceiptScope{TenantID: "acme", AgentID: "uc", SessionID: session, From: at.Add(-time.Hour), To: at.Add(time.Hour), ByConsumer: true}
	}
	spend := func(t *testing.T, scope ReceiptScope) map[string]float64 {
		t.Helper()
		groups, err := store.CostReceiptGroups(ctx, scope)
		require.NoError(t, err)
		out := map[string]float64{}
		for i := range groups {
			out[groups[i].Consumer.PrincipalID] += groups[i].Cost
		}
		return out
	}
	assert.Equal(t, map[string]float64{"p-alice": 3}, spend(t, window(shared)), "the session's economics are its members' only")
	assert.Equal(t, map[string]float64{"p-alice": 3, "p-bob": 45}, spend(t, window("")), "the use case's spend still holds every record")
	assert.Equal(t, map[string]float64{"p-bob": 5}, spend(t, window("sess_corr_c1")), "a request is still found by its own request-only id")

	for session, want := range map[string]int{shared: 2, "sess_corr_c1": 1} {
		n, err := store.CountBySessionID(ctx, session, "acme", "uc")
		require.NoError(t, err)
		assert.Equal(t, want, n, session)
		page, err := store.ListBySessionIDPage(ctx, session, "acme", "uc", TimelineCursor{}, 100)
		require.NoError(t, err)
		assert.Len(t, page, want, session)
		sum, err := store.SummarizeSession(ctx, session, "acme", "uc")
		require.NoError(t, err)
		assert.Equal(t, want, sum.RecordCount, session)
	}
	all, err := store.ListBySessionID(ctx, shared)
	require.NoError(t, err)
	require.Len(t, all, 2)
	for _, ev := range all {
		assert.Equal(t, "p-alice", ev.Consumer.OwnerID())
	}
	owner, found, err := store.SessionOwner(ctx, "acme", "uc", shared)
	require.NoError(t, err)
	assert.True(t, found)
	assert.Equal(t, "p-alice", owner)
}

// D68 on the read surfaces: an action or MCP record that named a session id
// as correlation is not read as one of the session's records, also when the
// session was established after it. It stays in the use case's spend, and
// while no identified session has the id it is found by it as before.
func TestSessionRecords_UnvalidatedCorrelationNeverJoins(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	at := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	alice, bob := consumerOf("p-alice", "human", "", ""), consumerOf("p-bob", "human", "", "")
	validated := &ActionLifecycle{Event: ActionEventOperationEstablished, Sequence: 1, SessionAssociation: SessionAssociationValidated}
	correlated := &ActionLifecycle{Event: ActionEventOperationEstablished, Sequence: 1}
	storeConsumerRecords(t, store,
		// bob's action and MCP records name "s-later" before any session has that id.
		consumerRecord{id: "b1", tenant: "acme", agent: "uc", kind: InvocationTypeActionLifecycle, session: "s-later", at: at, consumer: bob, lifecycle: correlated, cost: 10},
		consumerRecord{id: "b2", tenant: "acme", agent: "uc", kind: "mcp", session: "s-later", at: at.Add(time.Minute), consumer: bob, cost: 20},
		// A client correlation no session ever takes.
		consumerRecord{id: "c1", tenant: "acme", agent: "uc", kind: "mcp", session: "s-client", at: at, consumer: bob, cost: 3},
		consumerRecord{id: "c2", tenant: "acme", agent: "uc", kind: InvocationTypeActionLifecycle, session: "s-client", at: at.Add(time.Minute), consumer: bob, lifecycle: correlated, cost: 4},
	)
	window := func(session string) ReceiptScope {
		return ReceiptScope{TenantID: "acme", AgentID: "uc", SessionID: session, From: at.Add(-time.Hour), To: at.Add(time.Hour), ByConsumer: true}
	}
	spend := func(scope ReceiptScope) map[string]float64 {
		t.Helper()
		groups, err := store.CostReceiptGroups(ctx, scope)
		require.NoError(t, err)
		out := map[string]float64{}
		for i := range groups {
			out[groups[i].Consumer.PrincipalID] += groups[i].Cost
		}
		return out
	}
	records := func(session string) []string {
		t.Helper()
		page, err := store.ListBySessionIDPage(ctx, session, "acme", "uc", TimelineCursor{}, 100)
		require.NoError(t, err)
		all, err := store.ListBySessionID(ctx, session)
		require.NoError(t, err)
		n, err := store.CountBySessionID(ctx, session, "acme", "uc")
		require.NoError(t, err)
		sum, err := store.SummarizeSession(ctx, session, "acme", "uc")
		require.NoError(t, err)
		ids := make([]string, 0, len(page))
		for _, ev := range page {
			ids = append(ids, ev.ID)
		}
		inUseCase := 0
		for _, ev := range all { // the unscoped list spans use cases
			if ev.AgentID == "uc" {
				inUseCase++
			}
		}
		require.Equal(t, len(ids), inUseCase, session)
		require.Equal(t, len(ids), n, session)
		require.Equal(t, len(ids), sum.RecordCount, session)
		return ids
	}

	// Before the session exists the id is the client's correlation.
	assert.Equal(t, []string{"b1", "b2"}, records("s-later"))
	assert.Equal(t, map[string]float64{"p-bob": 30}, spend(window("s-later")))

	// alice establishes the session; her validated action joins it.
	storeConsumerRecords(t, store,
		consumerRecord{id: "a1", tenant: "acme", agent: "uc", kind: "gateway", session: "s-later", at: at.Add(2 * time.Minute), consumer: alice, cost: 1},
		consumerRecord{id: "a2", tenant: "acme", agent: "uc", kind: InvocationTypeActionLifecycle, session: "s-later", at: at.Add(3 * time.Minute), consumer: alice, lifecycle: validated, cost: 2},
		// The same id in another use case is another session and changes nothing here.
		consumerRecord{id: "o1", tenant: "acme", agent: "uc-2", kind: "gateway", session: "s-client", at: at, consumer: alice, cost: 7},
	)
	assert.Equal(t, []string{"a1", "a2"}, records("s-later"), "the earlier correlation did not become membership")
	assert.Equal(t, map[string]float64{"p-alice": 3}, spend(window("s-later")))
	owner, found, err := store.SessionOwner(ctx, "acme", "uc", "s-later")
	require.NoError(t, err)
	assert.True(t, found)
	assert.Equal(t, "p-alice", owner)

	assert.Equal(t, map[string]float64{"p-alice": 3, "p-bob": 37}, spend(window("")), "the use case's spend holds every record")
	assert.Equal(t, []string{"c1", "c2"}, records("s-client"), "a correlation no session of this use case took is still found")
	assert.Equal(t, map[string]float64{"p-bob": 7}, spend(window("s-client")))
}
