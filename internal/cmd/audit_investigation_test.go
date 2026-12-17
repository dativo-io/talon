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

const investigationSigningKey = "audit-investigation-signing-key-0001"

// investigationFixture is one use case with one governed refund action, a
// destination that can drop its answer, and a store holding the
// operations an operator investigates.
type investigationFixture struct {
	store     *evidence.Store
	storePath string
	svc       *action.Service
	calls     atomic.Int64
	lossy     atomic.Bool
	// another builds a second use case of the same tenant over the same
	// store, catalog and policy.
	another func(agent string) *action.Service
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
	f.storePath = filepath.Join(t.TempDir(), "evidence.db")
	f.store, err = evidence.NewStore(f.storePath, investigationSigningKey)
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
	f.another = func(agent string) *action.Service {
		svc, err := action.NewService("acme", agent, cat, ap, repo, f.store, action.NewHTTPDispatcher(&http.Client{Timeout: 5 * time.Second}), cryptor)
		require.NoError(t, err)
		return svc
	}
	f.svc = f.another("refund-bot")
	return f
}

func (f *investigationFixture) establish(t *testing.T, opID, amount string, attr *action.Attribution) {
	t.Helper()
	_, err := f.svc.Establish(context.Background(), action.EstablishRequest{OperationID: opID, Action: "create_refund_request", Arguments: json.RawMessage(`{"ticket_id":"T-9","amount":"` + amount + `"}`), Attribution: attr})
	require.NoError(t, err)
}

func verifyOperationOutput(t *testing.T, store *evidence.Store, opID string) string {
	t.Helper()
	var buf bytes.Buffer
	require.NoError(t, auditVerifyOperationLifecycle(context.Background(), store, opID, "", "", &buf))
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
	n8n := &action.Attribution{SessionID: "n8n-exec-1005", CorrelationID: "n8n-wf-refund"}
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
		"Evidence     1 signed record(s): every signature and the lifecycle verify",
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
		"Correlation  session n8n-exec-1005 (client-asserted) · correlation id n8n-wf-refund (client-asserted)",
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
// transition, and the command that reads the whole operation.
func TestAuditShow_ActionRecordPointsAtItsOperation(t *testing.T) {
	f := newInvestigationFixture(t)
	f.establish(t, "refund-T-501", "20.00", nil)
	recs, err := f.svc.ListLifecycle(context.Background(), "refund-T-501")
	require.NoError(t, err)
	var buf bytes.Buffer
	renderAuditShow(&buf, recs[0], f.store.VerifyRecord(recs[0]))
	out := buf.String()
	assert.Contains(t, out, "Action Gateway\n  Operation:   refund-T-501 (ref op_")
	assert.Contains(t, out, "transition 1 operation_established")
	assert.Contains(t, out, "Whole operation: talon audit verify --operation refund-T-501 --tenant acme --agent refund-bot")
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

// D3 (#577 review): an attempt that failed before dispatch is not a
// success: `talon audit list` and a session's records mark it "✗", as before
// the investigation work; only an unknown dispatch reads "?".
func TestAuditListings_FailedBeforeDispatchIsNotMarkedSuccess(t *testing.T) {
	f := newInvestigationFixture(t)
	down := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	down.Close() // the destination refuses every connection
	def, ok := f.svc.Catalog.Lookup("create_refund_request")
	require.True(t, ok)
	def.Destination.URL = down.URL + "/refunds"
	f.establish(t, "refund-T-600", "10.00", nil)
	_, err := f.svc.Execute(context.Background(), "refund-T-600")
	require.NoError(t, err)
	recs, err := f.svc.ListLifecycle(context.Background(), "refund-T-600")
	require.NoError(t, err)
	failed := recs[len(recs)-1]
	require.Equal(t, action.AttemptFailed, failed.ActionLifecycle.AttemptStatus)
	var buf bytes.Buffer
	renderAuditList(&buf, []evidence.Index{evidence.IndexOf(failed)})
	assert.Contains(t, buf.String(), "✗ "+failed.ID)
	buf.Reset()
	renderSessionRecords(&buf, []*evidence.Evidence{failed})
	assert.Contains(t, buf.String(), "✗ "+failed.ID)
}

// D2 (#577 review): when two use cases of one tenant used the same
// operation id, the ambiguity says what is ambiguous, and the verify
// command the investigation prints selects the use case and works.
func TestAuditVerifyOperation_SharedOperationIDNamesTheUseCase(t *testing.T) {
	f := newInvestigationFixture(t)
	billing := f.another("billing-bot")
	f.establish(t, "refund-T-1", "900.00", nil)
	_, err := billing.Establish(context.Background(), action.EstablishRequest{OperationID: "refund-T-1", Action: "create_refund_request", Arguments: json.RawMessage(`{"ticket_id":"T-9","amount":"20.00"}`)})
	require.NoError(t, err)

	var buf bytes.Buffer
	err = auditVerifyOperationLifecycle(context.Background(), f.store, "refund-T-1", "acme", "", &buf)
	require.Error(t, err)
	assert.Equal(t, `operation_id "refund-T-1" exists in 2 use cases (acme/billing-bot, acme/refund-bot); pass --tenant and --agent`, err.Error())

	// The command printed for a record selects its use case, and it works.
	recs, err := billing.ListLifecycle(context.Background(), "refund-T-1")
	require.NoError(t, err)
	buf.Reset()
	renderAuditShow(&buf, recs[0], true)
	assert.Contains(t, buf.String(), "Whole operation: talon audit verify --operation refund-T-1 --tenant acme --agent billing-bot")
	assert.Contains(t, verifyOperationOutputFor(t, f.store, "refund-T-1", "acme", "billing-bot"), "Operation refund-T-1 (acme/billing-bot,")
	assert.Contains(t, verifyOperationOutputFor(t, f.store, "refund-T-1", "acme", "refund-bot"), "Denied before dispatch")
	flags := auditVerifyCmd.Flags()
	require.NotNil(t, flags.Lookup("agent"), "talon audit verify has --agent, the name talon audit list uses")
}

func verifyOperationOutputFor(t *testing.T, store *evidence.Store, opID, tenant, agent string) string {
	t.Helper()
	var buf bytes.Buffer
	require.NoError(t, auditVerifyOperationLifecycle(context.Background(), store, opID, tenant, agent, &buf))
	return buf.String()
}
