package action

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/requestctx"
	"github.com/dativo-io/talon/internal/session"
)

// Consumer identity on governed actions (#644): original attribution on
// every lifecycle record, verify-only session association (D68), and
// cross-consumer operation replay (Check B).

// as is a request authenticated with a use-case credential: the shared key
// (principal "") or a principal-bound one. credential distinguishes two
// credentials of one principal.
func as(principal, credential string) context.Context {
	id := requestctx.AgentIdentity{AgentID: "support-bot", TenantID: "acme"}
	if principal != "" {
		id.Consumer = &requestctx.Consumer{PrincipalID: principal, PrincipalType: requestctx.ConsumerHuman, Department: "support", CredentialRef: credential}
	}
	return requestctx.SetAgentIdentity(context.Background(), id)
}

const notifyArgs = `{"ticket_id":"T-1"}`

// sessionHarness is the action harness with session-ownership verification
// over a real session store holding one session of alice and one of unknown
// owner.
func sessionHarness(t *testing.T, ownersPossible bool) (*harness, *session.Store) {
	t.Helper()
	h := newHarness(t)
	sess, err := session.NewStore(filepath.Join(t.TempDir(), "sess.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = sess.Close() })
	ctx := context.Background()
	_, err = sess.EstablishExternal(ctx, "acme", "support-bot", "sess-alice", session.SourceClientAsserted, "p-alice")
	require.NoError(t, err)
	_, err = sess.EstablishExternal(ctx, "acme", "support-bot", "sess-unknown", session.SourceClientAsserted, "")
	require.NoError(t, err)
	h.svc.SetSessionOwners(sess, ownersPossible)
	return h, sess
}

func (h *harness) establishAs(ctx context.Context, opID, action, args, sessionID string) (*EstablishResult, error) {
	req := EstablishRequest{OperationID: opID, Action: action, Arguments: json.RawMessage(args)}
	if sessionID != "" {
		req.Attribution = &Attribution{SessionID: sessionID}
	}
	return h.svc.Establish(ctx, req)
}

// The consumer that established an operation is on every one of its
// lifecycle records — the reviewer's decision and the attempt included —
// while each event's own actor stays where it was. A shared-key operation is
// recorded exactly as before.
func TestConsumer_OriginalAttributionOnEveryLifecycleRecord(t *testing.T) {
	h := newHarness(t)
	alice := as("p-alice", "support-alice")
	res, err := h.establishAs(alice, "op-refund-1", "create_refund_request", refundArgs, "")
	require.NoError(t, err)
	// The reviewer authenticates on its own: no use-case credential here.
	_, err = h.svc.Decide(context.Background(), DecideRequest{ApprovalID: res.Operation.Approval.ID, Approve: true, Reason: "ok", Reviewer: lead("lead-1")})
	require.NoError(t, err)
	// The same principal executes with another of its credentials.
	_, err = h.svc.Execute(as("p-alice", "support-alice-laptop"), "op-refund-1")
	require.NoError(t, err)
	require.Equal(t, int64(1), h.down.calls.Load())

	recs := h.lifecycle(t, "op-refund-1")
	require.GreaterOrEqual(t, len(recs), 5)
	var decided bool
	for _, r := range recs {
		require.NotNil(t, r.Consumer, "event %s lost the consumer", r.ActionLifecycle.Event)
		require.Equal(t, requestctx.Consumer{PrincipalID: "p-alice", PrincipalType: "human", Department: "support", CredentialRef: "support-alice"}, *r.Consumer,
			"event %s: the ORIGINAL attribution, not the credential of a later request", r.ActionLifecycle.Event)
		require.Empty(t, r.ActionLifecycle.SessionAssociation)
		require.True(t, h.store.VerifyRecord(r))
		if r.ActionLifecycle.Event == evidence.ActionEventApprovalDecided {
			decided = true
			require.Equal(t, "apr_lead-1", r.ActionLifecycle.ReviewerPrincipal, "the reviewer is the event's actor, never the consumer")
		}
	}
	require.True(t, decided)
	require.Equal(t, LifecycleValid, h.verify(t, "op-refund-1").Verdict)

	// The runtime-facing projection carries no consumer facts (D71).
	proj, err := h.svc.Get(alice, "op-refund-1")
	require.NoError(t, err)
	raw, err := json.Marshal(proj)
	require.NoError(t, err)
	require.NotContains(t, string(raw), "p-alice")
	require.NotContains(t, string(raw), "support-alice")
	// Neither does the reviewer's view of the approval: a reviewer decides
	// on the action, not on who asked.
	view, err := h.svc.Review(context.Background(), res.Operation.Approval.ID)
	require.NoError(t, err)
	raw, err = json.Marshal(view)
	require.NoError(t, err)
	require.NotContains(t, string(raw), "p-alice")
	require.NotContains(t, string(raw), "support-alice")

	// Shared key: no consumer, and the record bytes have no new member.
	_, err = h.establishAs(as("", ""), "op-shared", "notify_customer", notifyArgs, "")
	require.NoError(t, err)
	for _, r := range h.lifecycle(t, "op-shared") {
		require.Nil(t, r.Consumer)
		raw, err := json.Marshal(r)
		require.NoError(t, err)
		require.NotContains(t, string(raw), `"consumer"`)
		require.NotContains(t, string(raw), "session_association")
	}
}

// D68: a session id on an action is verified, never created or bound.
func TestSessionAssociation_VerifyOnly(t *testing.T) {
	cases := []struct {
		name      string
		caller    string // principal; "" = shared key
		sessionID string
		wantCode  string // empty: the operation is established
		validated bool
	}{
		{name: "no session id", caller: "p-alice"},
		{name: "existing session, matching principal", caller: "p-alice", sessionID: "sess-alice", validated: true},
		{name: "existing unknown-owner session, shared key", sessionID: "sess-unknown", validated: true},
		{name: "existing session of another principal", caller: "p-bob", sessionID: "sess-alice", wantCode: CodeSessionOwnerConflict},
		{name: "existing unknown-owner session, principal credential", caller: "p-alice", sessionID: "sess-unknown", wantCode: CodeSessionOwnerConflict},
		{name: "principal's session, shared key", sessionID: "sess-alice", wantCode: CodeSessionOwnerConflict},
		{name: "session does not exist", caller: "p-alice", sessionID: "sess-external"},
		{name: "session does not exist, shared key", sessionID: "sess-external"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, sess := sessionHarness(t, true)
			ctx := as(tc.caller, "cred")
			res, err := h.establishAs(ctx, "op-1", "create_refund_request", refundArgs, tc.sessionID)
			if tc.wantCode != "" {
				require.Equal(t, tc.wantCode, CodeOf(err), "%v", err)
				require.NotContains(t, err.Error(), "p-alice", "the refusal does not name the owner")
				_, getErr := h.svc.Get(ctx, "op-1")
				require.Equal(t, CodeNotFound, CodeOf(getErr), "nothing was established")
				_, execErr := h.svc.Execute(ctx, "op-1")
				require.Equal(t, CodeNotFound, CodeOf(execErr))
				require.Zero(t, h.down.calls.Load(), "zero downstream calls")
				n, err := h.store.CountInRange(context.Background(), "acme", "support-bot", h.now.AddDate(-1, 0, 0), h.now.AddDate(1, 0, 0))
				require.NoError(t, err)
				require.Zero(t, n, "no record claims the session")
				return
			}
			require.NoError(t, err)
			// A reviewer decision and the attempt follow; if the session did
			// not exist at establishment, one with that id is created in
			// between — by its rightful first user — and must change nothing.
			if tc.sessionID == "sess-external" {
				_, err := sess.EstablishExternal(context.Background(), "acme", "support-bot", "sess-external", session.SourceClientAsserted, tc.caller)
				require.NoError(t, err)
			}
			_, err = h.svc.Decide(context.Background(), DecideRequest{ApprovalID: res.Operation.Approval.ID, Approve: true, Reason: "ok", Reviewer: lead("lead-1")})
			require.NoError(t, err)
			_, err = h.svc.Execute(ctx, "op-1")
			require.NoError(t, err)

			recs := h.lifecycle(t, "op-1")
			require.GreaterOrEqual(t, len(recs), 5)
			for _, r := range recs {
				require.Equal(t, tc.sessionID, r.SessionID, "the client's session reference is preserved either way")
				want := ""
				if tc.validated {
					want = evidence.SessionAssociationValidated
				}
				require.Equal(t, want, r.ActionLifecycle.SessionAssociation, "event %s", r.ActionLifecycle.Event)
			}
			require.Equal(t, LifecycleValid, h.verify(t, "op-1").Verdict)

			if tc.sessionID != "" {
				// What evidence will say about the session: validated
				// lifecycle records are members; correlation never is.
				_, found, err := h.store.SessionOwner(context.Background(), "acme", "support-bot", tc.sessionID)
				require.NoError(t, err)
				require.Equal(t, tc.validated, found)
			}
		})
	}

	t.Run("an action never creates a session", func(t *testing.T) {
		h, sess := sessionHarness(t, true)
		_, err := h.establishAs(as("p-alice", "cred"), "op-1", "notify_customer", notifyArgs, "sess-never")
		require.NoError(t, err)
		_, found, err := sess.SessionOwner(context.Background(), "acme", "support-bot", "sess-never")
		require.NoError(t, err)
		require.False(t, found)
	})

	t.Run("a retry of an established operation is not re-judged on its session", func(t *testing.T) {
		h, sess := sessionHarness(t, true)
		alice := as("p-alice", "cred")
		_, err := h.establishAs(alice, "op-1", "notify_customer", notifyArgs, "sess-later")
		require.NoError(t, err)
		// Someone else legitimately establishes a session with that id.
		_, err = sess.EstablishExternal(context.Background(), "acme", "support-bot", "sess-later", session.SourceClientAsserted, "p-bob")
		require.NoError(t, err)
		again, err := h.establishAs(alice, "op-1", "notify_customer", notifyArgs, "sess-later")
		require.NoError(t, err, "the idempotent retry returns the operation as established")
		require.False(t, again.Created)
		for _, r := range h.lifecycle(t, "op-1") {
			require.Empty(t, r.ActionLifecycle.SessionAssociation, "and its correlation did not become membership of bob's session")
		}
	})
}

// D69 on the action path: unreadable session state refuses the establish
// when a principal could own the session, and only then.
func TestSessionAssociation_StoreUnavailable(t *testing.T) {
	cases := []struct {
		name           string
		caller         string
		ownersPossible bool
		sessionID      string
		wantCode       string
	}{
		{name: "principal credential", caller: "p-alice", ownersPossible: true, sessionID: "sess-alice", wantCode: CodeStoreUnavailable},
		{name: "shared key while principals are configured", ownersPossible: true, sessionID: "sess-unknown", wantCode: CodeStoreUnavailable},
		{name: "shared key, no principals configured", sessionID: "sess-unknown"},
		{name: "principal credential, no session named", caller: "p-alice", ownersPossible: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, sess := sessionHarness(t, tc.ownersPossible)
			require.NoError(t, sess.Close())
			ctx := as(tc.caller, "cred")
			_, err := h.establishAs(ctx, "op-1", "notify_customer", notifyArgs, tc.sessionID)
			if tc.wantCode == "" {
				require.NoError(t, err)
				for _, r := range h.lifecycle(t, "op-1") {
					require.Empty(t, r.ActionLifecycle.SessionAssociation, "an unverified session is correlation only")
				}
				return
			}
			require.Equal(t, tc.wantCode, CodeOf(err), "%v", err)
			_, getErr := h.svc.Get(ctx, "op-1")
			require.Equal(t, CodeNotFound, CodeOf(getErr))
			require.Zero(t, h.down.calls.Load())
		})
	}
}

// Check B — cross-principal operation replay. A caller in another consumer
// state cannot reuse the operation id, claim an attempt, change the
// attribution or learn the operation's state; the rightful consumer, the
// reviewer and Talon's own transitions are unaffected, and the effect
// happens at most once.
func TestConsumerReplay_AnotherConsumerCannotUseTheOperation(t *testing.T) {
	type party struct{ name, principal string }
	owners := []party{{"principal", "p-alice"}, {"shared key", ""}}
	intruders := map[string][]party{
		"p-alice": {{"another principal", "p-bob"}, {"the shared key", ""}},
		"":        {{"a principal", "p-alice"}},
	}
	for _, withSession := range []bool{false, true} {
		for _, owner := range owners {
			for _, intruder := range intruders[owner.principal] {
				name := owner.name + " operation vs " + intruder.name
				if withSession {
					name += " (with sessions)"
				}
				t.Run(name, func(t *testing.T) {
					h, _ := sessionHarness(t, true)
					ownerCtx, intruderCtx := as(owner.principal, "owner-cred"), as(intruder.principal, "intruder-cred")
					ownerSession, intruderSession := "", ""
					if withSession {
						ownerSession, intruderSession = "sess-unknown", "sess-alice"
						if owner.principal != "" {
							ownerSession, intruderSession = "sess-alice", "sess-unknown"
						}
					}
					res, err := h.establishAs(ownerCtx, "op-1", "create_refund_request", refundArgs, ownerSession)
					require.NoError(t, err)
					digest := res.Operation.Digest

					refused := func(err error) {
						t.Helper()
						require.Equal(t, CodeOperationConflict, CodeOf(err), "%v", err)
						var de *Error
						require.ErrorAs(t, err, &de)
						require.Nil(t, de.State, "the refusal discloses no operation state")
						require.NotContains(t, err.Error(), "p-alice")
					}
					// Same payload (an idempotent-looking replay), a changed
					// payload, and a direct claim: all refused.
					_, err = h.establishAs(intruderCtx, "op-1", "create_refund_request", refundArgs, intruderSession)
					refused(err)
					_, err = h.establishAs(intruderCtx, "op-1", "create_refund_request", strings.Replace(refundArgs, "50.00", "5000.00", 1), "")
					refused(err)
					_, err = h.svc.Execute(intruderCtx, "op-1")
					refused(err)

					// The reviewer decides on its own authority; the intruder
					// still cannot claim the now-approved operation.
					_, err = h.svc.Decide(context.Background(), DecideRequest{ApprovalID: res.Operation.Approval.ID, Approve: true, Reason: "ok", Reviewer: lead("lead-1")})
					require.NoError(t, err)
					_, err = h.svc.Execute(intruderCtx, "op-1")
					refused(err)
					require.Zero(t, h.down.calls.Load(), "no refused request reached the destination")

					// Talon's own recovery pass is not a consumer.
					_, err = h.svc.RecoverInterrupted(context.Background())
					require.NoError(t, err)

					// The rightful consumer executes, once.
					out, err := h.svc.Execute(as(owner.principal, "owner-cred-rotated"), "op-1")
					require.NoError(t, err)
					require.Equal(t, OpSucceeded, out.Operation.Status)
					require.Equal(t, int64(1), h.down.calls.Load())
					_, err = h.svc.Execute(ownerCtx, "op-1")
					require.Equal(t, CodeOperationAlreadySucceeded, CodeOf(err))
					_, err = h.svc.Execute(intruderCtx, "op-1")
					refused(err)
					require.Equal(t, int64(1), h.down.calls.Load(), "at most one effect")

					// Identity, payload binding and attribution are what the
					// owner established; the refusals are on the record.
					proj, err := h.svc.Get(ownerCtx, "op-1")
					require.NoError(t, err)
					require.Equal(t, digest, proj.Digest)
					refusals := 0
					for _, r := range h.lifecycle(t, "op-1") {
						require.Equal(t, owner.principal, r.Consumer.OwnerID(), "event %s", r.ActionLifecycle.Event)
						if r.Consumer != nil {
							require.Equal(t, "owner-cred", r.Consumer.CredentialRef)
						}
						require.Equal(t, ownerSession, r.SessionID)
						if r.ActionLifecycle.RefusalCode == CodeOperationConflict {
							refusals++
							require.False(t, r.PolicyDecision.Allowed)
							require.Contains(t, strings.Join(r.PolicyDecision.Reasons, " "), "different consumer identity")
							require.NotContains(t, strings.Join(r.PolicyDecision.Reasons, " "), "p-")
						}
						require.True(t, h.store.VerifyRecord(r))
					}
					require.Equal(t, 5, refusals, "every refused replay is evidenced on the operation")
					require.Equal(t, LifecycleValid, h.verify(t, "op-1").Verdict)
				})
			}
		}
	}
}

// A refused caller does not advance the operation either: an approval that
// has run out is expired by its own consumer's next claim, not by a stranger.
func TestConsumerReplay_RefusedCallerMovesNothing(t *testing.T) {
	h := newHarness(t)
	alice := as("p-alice", "cred")
	res, err := h.establishAs(alice, "op-1", "create_refund_request", refundArgs, "")
	require.NoError(t, err)
	h.now = h.now.Add(h.svc.Policy.ExpiresAfter + 1)

	_, err = h.svc.Execute(as("p-bob", "cred"), "op-1")
	require.Equal(t, CodeOperationConflict, CodeOf(err))
	ap, err := getApproval(context.Background(), h.repo.db, res.Operation.Approval.ID)
	require.NoError(t, err)
	require.Equal(t, ApprovalPending, ap.Status, "the stranger's request did not expire the approval")

	_, err = h.svc.Execute(alice, "op-1")
	require.Equal(t, CodeApprovalExpired, CodeOf(err))
	require.Zero(t, h.down.calls.Load())
}

// An operation written before consumer identity existed has no origin: it is
// an unknown-consumer operation, usable with the shared key as before.
func TestConsumer_LegacyOperationIsUnknownConsumer(t *testing.T) {
	h := newHarness(t)
	// Established by a caller with no identity in context, as every
	// operation was before the field: origin_json stays empty.
	h.establish(t, "op-legacy", "notify_customer", notifyArgs)
	var origin []byte
	require.NoError(t, h.repo.db.QueryRowContext(context.Background(), `SELECT origin_json FROM action_operations WHERE operation_id = 'op-legacy'`).Scan(&origin))
	require.Empty(t, origin, "no consumer, no workload, no session: the stored origin is unchanged")

	_, err := h.svc.Execute(as("p-alice", "cred"), "op-legacy")
	require.Equal(t, CodeOperationConflict, CodeOf(err))
	out, err := h.svc.Execute(as("", ""), "op-legacy")
	require.NoError(t, err)
	require.Equal(t, OpSucceeded, out.Operation.Status)
	require.Equal(t, int64(1), h.down.calls.Load())
}
