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

	"github.com/dativo-io/talon/internal/policy"
	"github.com/dativo-io/talon/internal/requestctx"
)

// investigate reads one operation of the harness the way the CLI does: its
// whole lifecycle with the verifier's finding.
func (h *harness) investigate(t *testing.T, opID string, disclosure Disclosure) *Investigation {
	t.Helper()
	recs := h.lifecycle(t, opID)
	inv := Investigate(recs, VerifyLifecycle(recs, h.store.VerifyRecord), false, disclosure, h.now)
	require.NotNil(t, inv)
	return inv
}

// line returns the text of one question's line.
func line(t *testing.T, inv *Investigation, label string) string {
	t.Helper()
	for _, l := range inv.Lines {
		if l.Label == label {
			return l.Text
		}
	}
	t.Fatalf("no %q line in %+v", label, inv.Lines)
	return ""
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
		assert.Equal(t, outcomeDenied, inv.Outcome)
		assert.Equal(t, "Denied before dispatch by use-case rule forbidden_tools", inv.Headline)
		assert.True(t, strings.HasPrefix(line(t, inv, "Decision"), "DENY by use-case rule forbidden_tools · "), "the signed reason follows the rule")
		assert.Equal(t, "not dispatched: no request left Talon", line(t, inv, "Dispatch"))
		assert.Equal(t, "not required by the policy", line(t, inv, "Review"))
		assert.Equal(t, "not claimed", line(t, inv, "Claim"))
		assert.Equal(t, "1 signed record(s): every signature and the lifecycle verify", line(t, inv, "Evidence"))
		assert.Equal(t, []string{"talon agents show support-bot --effective"}, inv.Next.Commands)
		assert.Equal(t, "talon audit verify --operation op-deny --tenant acme --agent support-bot", inv.Verify)
	})

	t.Run("approval required: waiting for its group, the approval to read; the lifetime ends", func(t *testing.T) {
		h := newHarness(t)
		res := h.establish(t, "op-wait", "create_refund_request", refundArgs)
		inv := h.investigate(t, "op-wait", DiscloseInstallation)
		assert.Equal(t, outcomeAwaitingApproval, inv.Outcome)
		assert.Contains(t, line(t, inv, "Review"), "required (support-leads) · pending, expires ")
		assert.Equal(t, []string{"talon approvals show " + res.Operation.Approval.ID}, inv.Next.Commands)
		assert.Equal(t, InvestigationLine{Label: "Review", Text: line(t, inv, "Review"), Link: "approval", Target: res.Operation.Approval.ID}, inv.Lines[3])
		assert.Contains(t, line(t, inv, "Evidence"), "the lifecycle is incomplete")

		h.now = h.now.Add(31 * time.Minute)
		inv = h.investigate(t, "op-wait", DiscloseInstallation)
		assert.Equal(t, outcomeApprovalExpired, inv.Outcome, "an elapsed lifetime is read from the record and the clock; the store still says pending")
	})

	t.Run("rejected by a reviewer: who, in which group, not a policy denial; the reason never enters", func(t *testing.T) {
		h := newHarness(t)
		res := h.establish(t, "op-rej", "create_refund_request", refundArgs)
		_, err := h.svc.Decide(ctx, DecideRequest{ApprovalID: res.Operation.Approval.ID, Approve: false, Reason: "duplicate DE89370400440532013000", Reviewer: lead("lead-1")})
		require.NoError(t, err)
		inv := h.investigate(t, "op-rej", DiscloseInstallation)
		assert.Equal(t, outcomeRejected, inv.Outcome)
		assert.Equal(t, "Rejected by lead-1 (support-leads) — not dispatched", inv.Headline)
		assert.Contains(t, line(t, inv, "Review"), "rejected by lead-1 (support-leads), principal apr_lead-1 at ")
		assert.Contains(t, line(t, inv, "Review"), "a reason was recorded")
		raw, err := json.Marshal(inv)
		require.NoError(t, err)
		assert.NotContains(t, string(raw), "DE89370400440532013000", "the reviewer's free text never enters the projection")
	})

	t.Run("approved and never claimed: an approval is not a dispatch", func(t *testing.T) {
		h := newHarness(t)
		res := h.establish(t, "op-appr", "create_refund_request", refundArgs)
		h.approve(t, res, lead("lead-2"))
		inv := h.investigate(t, "op-appr", DiscloseInstallation)
		assert.Equal(t, outcomeApprovedUnclaimed, inv.Outcome)
		assert.Equal(t, "Approved by lead-2 (support-leads) — not claimed, not dispatched", inv.Headline)
		assert.Contains(t, inv.Next.Text, "POST /v1/action-operations/op-appr/attempts")
		assert.Zero(t, h.down.calls.Load())
	})

	t.Run("authorization binding: a claim the changed policy refuses is named with its meaning", func(t *testing.T) {
		h := newHarness(t)
		res := h.establish(t, "op-bind", "create_refund_request", refundArgs)
		h.approve(t, res, lead("lead-1"))
		pol := testPolicy(h.down.srv.URL)
		pol.Policies.Approvals.ExpiresAfter = "45m" // the approval-relevant policy digest changes
		ap, err := CompileApprovalPolicy(pol)
		require.NoError(t, err)
		h.svc.Policy = ap
		_, err = h.svc.Execute(ctx, "op-bind")
		require.Equal(t, CodeApprovalBindingStale, CodeOf(err))
		inv := h.investigate(t, "op-bind", DiscloseInstallation)
		assert.Equal(t, outcomeApprovedUnclaimed, inv.Outcome)
		assert.Equal(t, "not claimed · last refusal approval_binding_stale", line(t, inv, "Claim"))
		assert.True(t, strings.HasPrefix(inv.Next.Text, "The last claim was refused (approval_binding_stale): the policy or action definition changed since the authorization; a new operation is needed."), inv.Next.Text)
		assert.Zero(t, h.down.calls.Load())
	})

	t.Run("invalidated: the definition changed before a decision", func(t *testing.T) {
		h := newHarness(t)
		res := h.establish(t, "op-inv", "create_refund_request", refundArgs)
		pol := testPolicy(h.down.srv.URL)
		d := pol.Actions.Definitions["create_refund_request"]
		d.Review = &policy.ActionReviewConfig{Fields: []string{"ticket_id", "currency", "iban"}, NonMaterial: []string{"note", "amount"}}
		pol.Actions.Definitions["create_refund_request"] = d
		cat, err := CompileCatalog(pol.Actions, nil)
		require.NoError(t, err)
		h.svc.Catalog = cat
		_, err = h.svc.Decide(ctx, DecideRequest{ApprovalID: res.Operation.Approval.ID, Approve: true, Reviewer: lead("lead-1")})
		require.Equal(t, CodeApprovalBindingStale, CodeOf(err))
		inv := h.investigate(t, "op-inv", DiscloseInstallation)
		assert.Equal(t, outcomeInvalidated, inv.Outcome)
		assert.Equal(t, "Approval invalidated by a policy or action-definition change — not dispatched", inv.Headline)
	})

	t.Run("in progress: claimed and armed, no result recorded yet", func(t *testing.T) {
		h := newHarness(t)
		h.establish(t, "op-run", "notify_customer", `{"ticket_id":"T-7"}`)
		h.svc.hookAfterArm = func() { panic("crash after arm") }
		func() {
			defer func() { _ = recover() }()
			_, _ = h.svc.Execute(ctx, "op-run")
		}()
		inv := h.investigate(t, "op-run", DiscloseInstallation)
		assert.Equal(t, outcomeInProgress, inv.Outcome)
		assert.Equal(t, "UNKNOWN · dispatch armed, no result recorded yet", line(t, inv, "Dispatch"))
		assert.Equal(t, []string{inv.Verify}, inv.Next.Commands)
		assert.Zero(t, h.down.calls.Load())
	})

	t.Run("allowed and claimed: dispatched, the destination's answer, the idempotency key", func(t *testing.T) {
		h := newHarness(t)
		h.establish(t, "op-ok", "notify_customer", `{"ticket_id":"T-1"}`)
		assert.Equal(t, outcomeAuthorizedUnclaimed, h.investigate(t, "op-ok", DiscloseInstallation).Outcome)
		_, err := h.svc.Execute(ctx, "op-ok")
		require.NoError(t, err)
		inv := h.investigate(t, "op-ok", DiscloseInstallation)
		assert.Equal(t, outcomeSucceeded, inv.Outcome)
		assert.Equal(t, "dispatched · destination completed (HTTP 201)", line(t, inv, "Dispatch"))
		assert.Equal(t, "1 attempt(s) · latest #1 succeeded, dispatch armed", line(t, inv, "Claim"))
		assert.Contains(t, line(t, inv, "Destination"), "Idempotency-Key talon-op_")
		assert.Contains(t, line(t, inv, "Downstream"), "the destination's own record")
	})

	t.Run("UNKNOWN: never a denial; reconcile downstream by the idempotency key", func(t *testing.T) {
		h := newHarness(t)
		h.down.lossy.Store(true)
		h.establish(t, "op-unknown", "notify_customer", `{"ticket_id":"T-2"}`)
		_, err := h.svc.Execute(ctx, "op-unknown")
		require.NoError(t, err)
		inv := h.investigate(t, "op-unknown", DiscloseInstallation)
		assert.Equal(t, outcomeUnknown, inv.Outcome)
		assert.True(t, strings.HasPrefix(line(t, inv, "Decision"), "ALLOW · no rule matched"))
		assert.Equal(t, "UNKNOWN · request written, no response observed · outcome dispatch_response_lost", line(t, inv, "Dispatch"))
		assert.Contains(t, inv.Next.Text, "Reconcile downstream")
		assert.Contains(t, inv.Next.Text, h.down.srv.URL+"/notify", "the host operator reads the full destination")
		assert.NotContains(t, strings.ToLower(inv.Headline+inv.Next.Text), "denied")

		op := h.investigate(t, "op-unknown", DiscloseOperational)
		assert.NotContains(t, op.Next.Text, "/notify", "the console's disclosure keeps method, scheme and host")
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
		assert.Equal(t, outcomeFailed, inv.Outcome)
		assert.Contains(t, line(t, inv, "Dispatch"), "not dispatched: no request left Talon")
	})

	t.Run("a record changed after signing: no reading is offered, the reason is shown", func(t *testing.T) {
		h := newHarness(t)
		h.establish(t, "op-tamper", "delete_customer", `{"customer_id":"c1"}`)
		_, err := h.store.DB().ExecContext(ctx, `UPDATE evidence SET evidence_json = json_set(evidence_json, '$.action_lifecycle.matched_rule_id', 'none') WHERE invocation_type = 'action_lifecycle'`)
		require.NoError(t, err)
		inv := h.investigate(t, "op-tamper", DiscloseInstallation)
		assert.Equal(t, outcomeUnverified, inv.Outcome)
		assert.Contains(t, line(t, inv, "Evidence"), "signature does not verify")
	})

	t.Run("a partial read states nothing the unread records could contradict", func(t *testing.T) {
		h := newHarness(t)
		h.establish(t, "op-part", "notify_customer", `{"ticket_id":"T-4"}`)
		_, err := h.svc.Execute(ctx, "op-part")
		require.NoError(t, err)
		inv := Investigate(h.lifecycle(t, "op-part")[:2], Finding{}, true, DiscloseOperational, h.now)
		assert.Empty(t, inv.Outcome)
		assert.Empty(t, inv.Lines)
		assert.Contains(t, inv.Headline, "More signed records exist than the 2 read here")
		assert.Equal(t, []string{"talon audit verify --operation op-part --tenant acme --agent support-bot"}, inv.Next.Commands)
	})

	t.Run("no lifecycle record: nothing to read", func(t *testing.T) {
		assert.Nil(t, Investigate(nil, Finding{}, false, DiscloseOperational, time.Now()))
	})
}

// The correlation an orchestrator asserted when the operation was
// established is read from the records; a verified workload's session and
// runtime reference are named as such; when none was supplied the line says
// so, never invents one.
func TestInvestigate_CorrelationIsTheEstablishingCallsAttribution(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	_, err := h.svc.Establish(ctx, EstablishRequest{OperationID: "op-corr", Action: "notify_customer", Arguments: json.RawMessage(`{"ticket_id":"T-5"}`), Attribution: &Attribution{SessionID: "n8n-exec-77", CorrelationID: "n8n-wf-refund"}})
	require.NoError(t, err)
	inv := h.investigate(t, "op-corr", DiscloseOperational)
	assert.Equal(t, InvestigationLine{Label: "Correlation", Text: "session n8n-exec-77 (client-asserted) · correlation id n8n-wf-refund (client-asserted)", Link: "session", Target: "n8n-exec-77"}, inv.Lines[1])

	hop := requestctx.SetWorkloadFacts(ctx, requestctx.WorkloadFacts{
		Runtime: "openshell", RuntimeIssuer: "openshell-gateway:gw-1", Subject: "spiffe://openshell/sandbox/sb-9", PrincipalID: "openshell-gateway:gw-1|spiffe://openshell/sandbox/sb-9",
		AuthMethod: "workload_hop_assertion", SandboxRef: "sb-9", RequestID: "req-1", SessionID: "sess-sb-9", VerifiedAt: "2026-09-30T12:00:00Z",
	})
	_, err = h.svc.Establish(hop, EstablishRequest{OperationID: "op-hop", Action: "notify_customer", Arguments: json.RawMessage(`{"ticket_id":"T-8"}`), IdentitySource: IdentityWorkloadAsserted})
	require.NoError(t, err)
	assert.Equal(t, "session sess-sb-9 (verified workload session) · correlation id not supplied · workload openshell sb-9 (verified)", line(t, h.investigate(t, "op-hop", DiscloseOperational), "Correlation"))

	h.establish(t, "op-bare", "notify_customer", `{"ticket_id":"T-6"}`)
	assert.Equal(t, InvestigationLine{Label: "Correlation", Text: "none supplied (no session, execution or correlation id was asserted when the operation was established)"}, h.investigate(t, "op-bare", DiscloseOperational).Lines[1])
}
