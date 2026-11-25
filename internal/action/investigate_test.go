package action

import (
	"context"
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/evidence"
)

// investigate reads one operation of the harness the way the CLI does: its
// whole lifecycle, every signature checked.
func (h *harness) investigate(t *testing.T, opID string, disclosure Disclosure) *Investigation {
	t.Helper()
	inv := Investigate(h.lifecycle(t, opID), h.store.VerifyRecord, false, disclosure, h.now)
	require.NotNil(t, inv)
	return inv
}

// One reading per outcome an operator meets (#577), each produced by the
// real service path: who decided, whether a reviewer was involved, whether
// the application claimed, whether anything left Talon, what the
// destination answered, and the one next step. UNKNOWN is never a denial,
// a reviewer rejection is not a policy denial, and an approval is not a
// dispatch.
func TestInvestigate_OneReadingPerOutcome(t *testing.T) {
	ctx := context.Background()

	t.Run("policy denial: denied before dispatch, the rule and its layer, change the policy", func(t *testing.T) {
		h := newHarness(t)
		h.establish(t, "op-deny", "delete_customer", `{"customer_id":"c1"}`)
		inv := h.investigate(t, "op-deny", DiscloseInstallation)
		assert.Equal(t, InvestigationDenied, inv.Outcome)
		assert.Equal(t, VerdictDeny, inv.Decision.Verdict)
		assert.Equal(t, "use_case:forbidden_tools", inv.Decision.RuleID)
		assert.Equal(t, PolicySourceUseCase, inv.Decision.RuleSource)
		assert.NotEmpty(t, inv.Decision.Reason, "the signed reason names the rule")
		assert.Equal(t, "Denied before dispatch by use-case rule forbidden_tools", inv.Headline)
		assert.Equal(t, evidence.DispatchNotDispatched, inv.Dispatch.State)
		assert.Equal(t, evidence.DownstreamNone, inv.Dispatch.Downstream)
		assert.False(t, inv.Review.Required)
		assert.Zero(t, inv.Claim.Attempts)
		assert.Equal(t, "change_policy", inv.Next.Code)
		assert.Equal(t, []string{"talon agents show support-bot --effective"}, inv.Next.Commands)
		assert.Equal(t, LifecycleValid, inv.Evidence.Lifecycle)
		assert.Equal(t, 1, inv.Evidence.Verified)
		assert.Equal(t, "talon audit verify --operation op-deny --tenant acme", inv.Evidence.Verify)
	})

	t.Run("approval required: waiting for its group, the approval to read", func(t *testing.T) {
		h := newHarness(t)
		res := h.establish(t, "op-wait", "create_refund_request", refundArgs)
		inv := h.investigate(t, "op-wait", DiscloseInstallation)
		assert.Equal(t, InvestigationAwaitingApproval, inv.Outcome)
		assert.True(t, inv.Review.Required)
		assert.Equal(t, res.Operation.Approval.ID, inv.Review.ApprovalID)
		assert.Equal(t, []string{"support-leads"}, inv.Review.ApproverGroups)
		assert.Equal(t, ApprovalPending, inv.Review.Status)
		require.NotNil(t, inv.Review.ExpiresAt)
		assert.Equal(t, evidence.DispatchNotDispatched, inv.Dispatch.State)
		assert.Equal(t, "await_review", inv.Next.Code)
		assert.Equal(t, []string{"talon approvals show " + res.Operation.Approval.ID}, inv.Next.Commands)
		assert.Equal(t, LifecycleIncomplete, inv.Evidence.Lifecycle)

		h.now = h.now.Add(31 * time.Minute)
		inv = h.investigate(t, "op-wait", DiscloseInstallation)
		assert.Equal(t, InvestigationApprovalExpired, inv.Outcome, "an elapsed lifetime is read from the record and the clock; the store still says pending")
		assert.Equal(t, OpAwaitingApproval, inv.Status)
		assert.Equal(t, "new_operation", inv.Next.Code)
	})

	t.Run("rejected by a reviewer: who, in which group, not a policy denial", func(t *testing.T) {
		h := newHarness(t)
		res := h.establish(t, "op-rej", "create_refund_request", refundArgs)
		_, err := h.svc.Decide(ctx, DecideRequest{ApprovalID: res.Operation.Approval.ID, Approve: false, Reason: "duplicate DE89370400440532013000", Reviewer: lead("lead-1")})
		require.NoError(t, err)
		inv := h.investigate(t, "op-rej", DiscloseInstallation)
		assert.Equal(t, InvestigationRejected, inv.Outcome)
		assert.Equal(t, VerdictRequireApproval, inv.Decision.Verdict, "the policy required approval; the reviewer rejected")
		assert.Equal(t, ApprovalRejected, inv.Review.Status)
		assert.Equal(t, "apr_lead-1", inv.Review.DecidedBy)
		assert.Equal(t, "lead-1", inv.Review.DecidedSubject)
		assert.Equal(t, "support-leads", inv.Review.DecidedGroup)
		assert.True(t, inv.Review.ReasonRecorded)
		assert.Equal(t, "Rejected by lead-1 (support-leads) — not dispatched", inv.Headline)
		raw, err := json.Marshal(inv)
		require.NoError(t, err)
		assert.NotContains(t, string(raw), "DE89370400440532013000", "the reviewer's free text never enters the projection")
		assert.Equal(t, LifecycleValid, inv.Evidence.Lifecycle)
	})

	t.Run("approved and never claimed: an approval is not a dispatch", func(t *testing.T) {
		h := newHarness(t)
		res := h.establish(t, "op-appr", "create_refund_request", refundArgs)
		h.approve(t, res, lead("lead-2"))
		inv := h.investigate(t, "op-appr", DiscloseInstallation)
		assert.Equal(t, InvestigationApprovedUnclaimed, inv.Outcome)
		assert.Equal(t, "Approved by lead-2 (support-leads) — not claimed, not dispatched", inv.Headline)
		assert.Zero(t, inv.Claim.Attempts)
		assert.Equal(t, evidence.DispatchNotDispatched, inv.Dispatch.State)
		assert.Equal(t, "claim", inv.Next.Code)
		assert.Contains(t, inv.Next.Text, "POST /v1/action-operations/op-appr/attempts")
		assert.Zero(t, h.down.calls.Load())
	})

	t.Run("allowed and claimed: dispatched, the destination's answer, the idempotency key", func(t *testing.T) {
		h := newHarness(t)
		h.establish(t, "op-ok", "notify_customer", `{"ticket_id":"T-1"}`)
		inv := h.investigate(t, "op-ok", DiscloseInstallation)
		assert.Equal(t, InvestigationAuthorizedUnclaimed, inv.Outcome)
		_, err := h.svc.Execute(ctx, "op-ok")
		require.NoError(t, err)
		inv = h.investigate(t, "op-ok", DiscloseInstallation)
		assert.Equal(t, InvestigationSucceeded, inv.Outcome)
		assert.Equal(t, evidence.DispatchDispatched, inv.Dispatch.State)
		assert.Equal(t, evidence.DownstreamCompleted, inv.Dispatch.Downstream)
		assert.Equal(t, 201, inv.Dispatch.HTTPStatus)
		assert.True(t, strings.HasPrefix(inv.Dispatch.IdempotencyKey, "talon-op_"), inv.Dispatch.IdempotencyKey)
		assert.Equal(t, 1, inv.Claim.Attempts)
		require.NotNil(t, inv.Claim.LatestAttempt)
		assert.True(t, inv.Claim.LatestAttempt.Armed)
		assert.Equal(t, "none", inv.Next.Code)
		assert.Contains(t, inv.Dispatch.Independent, inv.Dispatch.IdempotencyKey, "the destination's own record is the independent observation")
	})

	t.Run("UNKNOWN: never a denial; reconcile downstream by the idempotency key", func(t *testing.T) {
		h := newHarness(t)
		h.down.lossy.Store(true)
		h.establish(t, "op-unknown", "notify_customer", `{"ticket_id":"T-2"}`)
		_, err := h.svc.Execute(ctx, "op-unknown")
		require.NoError(t, err)
		inv := h.investigate(t, "op-unknown", DiscloseInstallation)
		assert.Equal(t, InvestigationUnknown, inv.Outcome)
		assert.Equal(t, VerdictAllow, inv.Decision.Verdict)
		assert.Equal(t, evidence.DispatchUnknown, inv.Dispatch.State)
		assert.Equal(t, evidence.DownstreamUnknown, inv.Dispatch.Downstream)
		assert.True(t, inv.Dispatch.RequestWritten)
		assert.False(t, inv.Dispatch.ResponseObserved)
		assert.Equal(t, "reconcile_downstream", inv.Next.Code)
		assert.Contains(t, inv.Next.Text, inv.Dispatch.IdempotencyKey)
		assert.Contains(t, inv.Next.Text, h.down.srv.URL+"/notify", "the host operator reads the full destination")
		assert.NotContains(t, strings.ToLower(inv.Headline), "denied")
		assert.Equal(t, LifecycleValid, inv.Evidence.Lifecycle)

		op := h.investigate(t, "op-unknown", DiscloseOperational)
		assert.NotContains(t, op.Next.Text, "/notify", "the console's disclosure keeps method, scheme and host")
		assert.Contains(t, op.Dispatch.Destination, "http://127.0.0.1:")
	})

	t.Run("failed before dispatch: nothing left Talon, an explicit claim retries", func(t *testing.T) {
		h := newHarness(t)
		lc := net.ListenConfig{}
		l, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
		require.NoError(t, err)
		addr := l.Addr().String()
		_ = l.Close()
		cat, err := CompileCatalog(testPolicy("http://"+addr).Actions, nil)
		require.NoError(t, err)
		h.svc.Catalog = cat
		h.establish(t, "op-down", "notify_customer", `{"ticket_id":"T-3"}`)
		_, err = h.svc.Execute(ctx, "op-down")
		require.NoError(t, err)
		inv := h.investigate(t, "op-down", DiscloseInstallation)
		assert.Equal(t, InvestigationFailed, inv.Outcome)
		assert.Equal(t, evidence.DispatchNotDispatched, inv.Dispatch.State)
		assert.Equal(t, "retry_claim", inv.Next.Code)
		assert.Equal(t, LifecycleIncomplete, inv.Evidence.Lifecycle)
	})

	t.Run("a record changed after signing: no reading is offered", func(t *testing.T) {
		h := newHarness(t)
		h.establish(t, "op-tamper", "delete_customer", `{"customer_id":"c1"}`)
		_, err := h.store.DB().ExecContext(ctx, `UPDATE evidence SET evidence_json = json_set(evidence_json, '$.action_lifecycle.matched_rule_id', 'none') WHERE invocation_type = 'action_lifecycle'`)
		require.NoError(t, err)
		inv := h.investigate(t, "op-tamper", DiscloseInstallation)
		assert.Equal(t, InvestigationUnverified, inv.Outcome)
		assert.Equal(t, "verify_evidence", inv.Next.Code)
		assert.Zero(t, inv.Evidence.Verified)
	})

	t.Run("a partial read is never a verified lifecycle", func(t *testing.T) {
		h := newHarness(t)
		h.establish(t, "op-part", "notify_customer", `{"ticket_id":"T-4"}`)
		_, err := h.svc.Execute(ctx, "op-part")
		require.NoError(t, err)
		recs := h.lifecycle(t, "op-part")
		inv := Investigate(recs[:2], h.store.VerifyRecord, true, DiscloseOperational, h.now)
		assert.True(t, inv.Evidence.Truncated)
		assert.Equal(t, LifecycleIncomplete, inv.Evidence.Lifecycle)
	})

	t.Run("no lifecycle record: nothing to read", func(t *testing.T) {
		assert.Nil(t, Investigate(nil, nil, false, DiscloseOperational, time.Now()))
	})
}

// The correlation an orchestrator asserted when the operation was
// established is read from the records; when none was supplied the fields
// are empty, never invented.
func TestInvestigate_CorrelationIsTheEstablishingCallsAttribution(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	attr, err := AttributionFromHeaders(map[string][]string{"X-Talon-Session-Id": {"n8n-exec-77"}, "X-Correlation-Id": {"n8n-wf-refund"}, "X-Talon-Client": {"n8n"}})
	require.NoError(t, err)
	_, err = h.svc.Establish(ctx, EstablishRequest{OperationID: "op-corr", Action: "notify_customer", Arguments: json.RawMessage(`{"ticket_id":"T-5"}`), Attribution: attr})
	require.NoError(t, err)
	inv := h.investigate(t, "op-corr", DiscloseOperational)
	assert.Equal(t, InvestigationCorrelation{SessionID: "n8n-exec-77", SessionSource: "client_asserted", Client: "n8n", CorrelationID: "n8n-wf-refund"}, inv.Correlation)

	h.establish(t, "op-bare", "notify_customer", `{"ticket_id":"T-6"}`)
	assert.Equal(t, InvestigationCorrelation{}, h.investigate(t, "op-bare", DiscloseOperational).Correlation)
}
