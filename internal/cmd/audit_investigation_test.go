package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/action"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/policy"
)

// investigationFixture is one use case with one governed refund action, a
// destination that can drop its answer, and a store holding the
// operations an operator investigates.
type investigationFixture struct {
	store *evidence.Store
	svc   *action.Service
	calls atomic.Int64
	lossy atomic.Bool
}

func newInvestigationFixture(t *testing.T) *investigationFixture {
	t.Helper()
	f := &investigationFixture{}
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		f.calls.Add(1)
		if f.lossy.Load() {
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					_ = conn.Close()
				}
			}
			return
		}
		w.WriteHeader(http.StatusCreated)
	}))
	t.Cleanup(down.Close)
	pol := &policy.Policy{
		Agent: policy.AgentConfig{Name: "refund-bot", TenantID: "acme"},
		Actions: &policy.ActionsConfig{Definitions: map[string]policy.ActionDefinitionConfig{
			"create_refund_request": {
				InputSchema: map[string]any{
					"type": "object", "additionalProperties": false, "required": []any{"ticket_id", "amount"},
					"properties": map[string]any{"ticket_id": map[string]any{"type": "string"}, "amount": map[string]any{"type": "string"}},
				},
				Review:      &policy.ActionReviewConfig{Fields: []string{"ticket_id", "amount"}},
				Destination: policy.ActionDestinationConfig{Type: "http", URL: down.URL + "/refunds", Method: "POST", Success: &policy.ActionSuccessConfig{StatusCodes: []int{201}}},
			},
		}},
		Policies: policy.PoliciesConfig{Approvals: &policy.ApprovalsConfig{ExpiresAfter: "30m", ArgumentRules: map[string]policy.ArgumentRuleConfig{
			"refund-too-large": {Actions: []string{"create_refund_request"}, Argument: "amount", Type: "decimal", Operator: "gt", Value: "500.00", Effect: "deny"},
		}}},
	}
	ctx := context.Background()
	var err error
	f.store, err = evidence.NewStore(filepath.Join(t.TempDir(), "evidence.db"), "audit-investigation-signing-key-0001")
	require.NoError(t, err)
	t.Cleanup(func() { _ = f.store.Close() })
	cat, err := action.CompileCatalog(pol.Actions, nil)
	require.NoError(t, err)
	ap, err := action.CompileApprovalPolicy(pol)
	require.NoError(t, err)
	repo, err := action.NewRepository(ctx, f.store.DB())
	require.NoError(t, err)
	cryptor, err := action.NewPayloadCryptor("0123456789abcdef0123456789abcdef")
	require.NoError(t, err)
	f.svc, err = action.NewService("acme", "refund-bot", cat, ap, repo, f.store, action.NewHTTPDispatcher(&http.Client{Timeout: 5 * time.Second}), cryptor)
	require.NoError(t, err)
	return f
}

func (f *investigationFixture) establish(t *testing.T, opID, amount string, headers http.Header) {
	t.Helper()
	attr, err := action.AttributionFromHeaders(headers)
	require.NoError(t, err)
	_, err = f.svc.Establish(context.Background(), action.EstablishRequest{OperationID: opID, Action: "create_refund_request", Arguments: json.RawMessage(`{"ticket_id":"T-9","amount":"` + amount + `"}`), Attribution: attr})
	require.NoError(t, err)
}

func verifyOperationOutput(t *testing.T, store *evidence.Store, opID string) string {
	t.Helper()
	var buf bytes.Buffer
	require.NoError(t, auditVerifyOperationLifecycle(context.Background(), store, opID, "", &buf))
	return buf.String()
}

// `talon audit verify --operation` answers the investigation questions of
// #577 for a policy denial and for an UNKNOWN outcome, from the signed
// records it verifies: which rule of which layer decided, whether anything
// was dispatched, the external execution it came from, and the next step.
// UNKNOWN never reads as a denial. The existing lifecycle lines and verdict
// stay as scripts read them.
func TestAuditVerifyOperation_ExplainsDeniedAndUnknown(t *testing.T) {
	f := newInvestigationFixture(t)
	f.establish(t, "refund-T-200", "900.00", nil)
	n8n := http.Header{}
	n8n.Set("X-Talon-Session-ID", "n8n-exec-1005")
	n8n.Set("X-Correlation-ID", "n8n-wf-refund")
	n8n.Set("X-Talon-Client", "n8n")
	f.establish(t, "refund-T-500", "20.00", n8n)
	f.lossy.Store(true)
	_, err := f.svc.Execute(context.Background(), "refund-T-500")
	require.NoError(t, err)
	require.Equal(t, int64(1), f.calls.Load(), "only the allowed operation reached the destination")

	out := verifyOperationOutput(t, f.store, "refund-T-200")
	for _, want := range []string{
		"Denied before dispatch by use-case rule refund-too-large",
		"Decision     DENY by use-case rule refund-too-large · use_case argument rule refund-too-large",
		"Review       not required by the policy",
		"Claim        not claimed",
		"Dispatch     not dispatched: no request left Talon",
		"Correlation  none supplied",
		"Evidence     1 record(s) · 1 signature(s) valid · lifecycle valid",
		"Next         Nothing was sent to the destination.",
		"talon agents show refund-bot --effective",
		"✓ #1 operation_established",
		"\nLifecycle: VALID\n",
	} {
		assert.Contains(t, out, want)
	}
	assert.NotContains(t, out, "900.00", "no argument value is printed")

	out = verifyOperationOutput(t, f.store, "refund-T-500")
	for _, want := range []string{
		"Outcome UNKNOWN — the request may have reached the destination (dispatch_response_lost)",
		"Correlation  session n8n-exec-1005 (client-asserted, client n8n) · correlation id n8n-wf-refund (client-asserted)",
		"Decision     ALLOW · no rule matched",
		"Claim        1 attempt(s) · latest #1 unknown, dispatch armed",
		"Dispatch     UNKNOWN · request written, no response observed · outcome dispatch_response_lost",
		"Idempotency-Key talon-op_",
		"Downstream   only the destination can say whether the effect exists",
		"Next         Reconcile downstream: Talon holds no trustworthy result and will not retry.",
		"\nLifecycle: VALID\n",
	} {
		assert.Contains(t, out, want)
	}
	assert.NotContains(t, strings.ToLower(out), "denied", "UNKNOWN is never a denial")
	assert.NotContains(t, out, "20.00")
	assert.Equal(t, 1, strings.Count(out, "\nLifecycle: "), "one lifecycle verdict line, as scripts parse it")
}

// `talon audit show` of an action lifecycle record names its operation and
// transition and reads the canonical outcome: an UNKNOWN attempt, signed
// with policy_decision.allowed=false, reads as allowed and dispatch
// unknown, never as a denial.
func TestAuditShow_ActionRecordReadsTheCanonicalOutcome(t *testing.T) {
	f := newInvestigationFixture(t)
	f.establish(t, "refund-T-501", "20.00", nil)
	f.lossy.Store(true)
	_, err := f.svc.Execute(context.Background(), "refund-T-501")
	require.NoError(t, err)
	recs, err := f.svc.ListLifecycle(context.Background(), "refund-T-501")
	require.NoError(t, err)
	last := recs[len(recs)-1]
	require.Equal(t, evidence.ActionEventAttemptCompleted, last.ActionLifecycle.Event)
	require.False(t, last.PolicyDecision.Allowed, "the signed record says allowed=false for the unknown attempt")

	var buf bytes.Buffer
	renderAuditShow(&buf, last, f.store.VerifyRecord(last))
	out := buf.String()
	for _, want := range []string{
		"Action Gateway",
		"Operation:   refund-T-501 (ref op_",
		"transition 4 attempt_completed",
		"Outcome:     decision allowed · dispatch unknown · destination unknown",
		"result unknown · request written true · response observed false",
		"Idempotency-Key talon-op_",
		"Whole operation: talon audit verify --operation refund-T-501 --tenant acme",
	} {
		assert.Contains(t, out, want)
	}
}

// In `talon audit list` and a session's record list an UNKNOWN attempt is
// marked "?" (dispatch unknown), never "✗" like a denial; a policy denial
// keeps "✗" (#577).
func TestAuditListings_UnknownIsNotMarkedDenied(t *testing.T) {
	f := newInvestigationFixture(t)
	f.establish(t, "refund-T-900", "900.00", nil)
	f.establish(t, "refund-T-502", "20.00", nil)
	f.lossy.Store(true)
	_, err := f.svc.Execute(context.Background(), "refund-T-502")
	require.NoError(t, err)
	denied, err := f.svc.ListLifecycle(context.Background(), "refund-T-900")
	require.NoError(t, err)
	unknown, err := f.svc.ListLifecycle(context.Background(), "refund-T-502")
	require.NoError(t, err)
	completion := unknown[len(unknown)-1]

	var buf bytes.Buffer
	renderAuditList(&buf, []evidence.Index{evidence.IndexOf(denied[0]), evidence.IndexOf(completion)})
	out := buf.String()
	assert.Contains(t, out, "✗ "+denied[0].ID)
	assert.Contains(t, out, "? "+completion.ID)
	buf.Reset()
	renderSessionRecords(&buf, []*evidence.Evidence{completion, denied[0]})
	assert.Contains(t, buf.String(), "? "+completion.ID)
	assert.Contains(t, buf.String(), "✗ "+denied[0].ID)
}
