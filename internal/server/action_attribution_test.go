package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/action"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/testutil/acme"
)

// doWith sends one request with extra headers and returns the response
// headers too.
func (h *acmeHTTPHarness) doWith(method, path, bearer, body string, headers map[string]string) (status int, decoded map[string]any, hdr http.Header) {
	h.t.Helper()
	req := httptest.NewRequestWithContext(context.Background(), method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out, rec.Header()
}

// An orchestrator such as n8n sends its execution as X-Talon-Session-ID and
// its workflow as X-Correlation-ID on the HTTP Action Gateway (#577). They
// are linked to the operation as untrusted attribution, exactly as on the
// governed MCP route: every lifecycle record carries them (so the existing
// session, search and evidence views find the operation from the
// orchestrator's ids), they are echoed back, a later request cannot change
// them, they are never the operation's identity, and a malformed value is
// refused before anything is evaluated, recorded or dispatched.
func TestActionGateway_HTTPAttributionLinksTheOrchestratorExecution(t *testing.T) {
	h := newACMEHTTPHarness(t)
	ctx := context.Background()
	asserted := map[string]string{"X-Talon-Session-ID": "n8n-exec-1005", "X-Correlation-ID": "n8n-wf-refund.exec-1005", "X-Talon-Client": "n8n"}

	status, res, echoed := h.doWith(http.MethodPost, "/v1/action-operations", acme.SupportKey, establishBodyJSON("op-attr-1", acme.NotifyAction, `{"ticket_id":"T-1"}`), asserted)
	require.Equal(t, http.StatusCreated, status, "%v", res)
	assert.Equal(t, "n8n-exec-1005", echoed.Get("X-Talon-Session-ID"))
	assert.Equal(t, "n8n-wf-refund.exec-1005", echoed.Get("X-Correlation-ID"))
	ref, _ := acmeDig(res, "operation", "operation_ref").(string)
	require.NotEmpty(t, ref)

	// A replay and the claim come from another execution: the attribution
	// the operation was established with stays.
	other := map[string]string{"X-Talon-Session-ID": "n8n-exec-2000", "X-Correlation-ID": "n8n-wf-other"}
	status, res, _ = h.doWith(http.MethodPost, "/v1/action-operations", acme.SupportKey, establishBodyJSON("op-attr-1", acme.NotifyAction, `{"ticket_id":"T-1"}`), other)
	require.Equal(t, http.StatusOK, status, "%v", res)
	status, res, _ = h.doWith(http.MethodPost, "/v1/action-operations/op-attr-1/attempts", acme.SupportKey, "", other)
	require.Equal(t, http.StatusOK, status, "%v", res)
	require.Equal(t, action.OpSucceeded, acmeDig(res, "operation", "operation_status"))

	records, err := h.store.ListByCorrelationID(ctx, ref)
	require.NoError(t, err)
	require.Len(t, records, 4, "established, claimed, armed, completed")
	for _, r := range records {
		require.NotNil(t, r.ActionLifecycle)
		assert.Equal(t, "n8n-exec-1005", r.SessionID, "%s: the execution joins every lifecycle record", r.ActionLifecycle.Event)
		assert.Equal(t, "n8n-wf-refund.exec-1005", r.ActionLifecycle.ClientCorrelationID, r.ActionLifecycle.Event)
		assert.Equal(t, ref, r.CorrelationID, "the record's correlation id stays the operation reference")
		assert.Equal(t, "op-attr-1", r.ActionLifecycle.OperationID, "the operation id stays the idempotency identity")
		require.NotNil(t, r.Orchestration, r.ActionLifecycle.Event)
		assert.Equal(t, "n8n", r.Orchestration.Client)
		assert.Equal(t, "client_asserted", r.Orchestration.SessionSource)
		assert.Equal(t, "client_asserted", r.Orchestration.Provenance)
	}
	assert.Equal(t, action.LifecycleValid, action.VerifyLifecycle(records, h.store.VerifyRecord).Verdict)
	n, err := h.store.CountBySessionID(ctx, "n8n-exec-1005", acme.Tenant, "")
	require.NoError(t, err)
	assert.Equal(t, 4, n, "the existing session lookup finds the operation by the execution id")
	n, err = h.store.CountBySessionID(ctx, "n8n-exec-1005", "other-tenant", "")
	require.NoError(t, err)
	assert.Zero(t, n, "another tenant's lookup finds nothing")

	// A bare session id is recorded as client-asserted, never as Talon's.
	status, res, _ = h.doWith(http.MethodPost, "/v1/action-operations", acme.SupportKey, establishBodyJSON("op-attr-2", acme.NotifyAction, `{"ticket_id":"T-2"}`), map[string]string{"X-Talon-Session-ID": "n8n-exec-1006"})
	require.Equal(t, http.StatusCreated, status, "%v", res)
	ref2, _ := acmeDig(res, "operation", "operation_ref").(string)
	records, err = h.store.ListByCorrelationID(ctx, ref2)
	require.NoError(t, err)
	require.Len(t, records, 1)
	require.NotNil(t, records[0].Orchestration)
	assert.Equal(t, "client_asserted", records[0].Orchestration.SessionSource)
	assert.Equal(t, "generic", records[0].Orchestration.Client)
	assert.Empty(t, records[0].ActionLifecycle.ClientCorrelationID)

	// Malformed: refused before any domain call; nothing recorded, nothing
	// dispatched.
	ops, approvals, attempts, lifecycle := h.counts()
	calls := h.down.Calls.Load()
	for _, bad := range []map[string]string{
		{"X-Talon-Session-ID": "has space"},
		{"X-Correlation-ID": strings.Repeat("x", evidence.OrchHeaderMaxLen+1)},
		{"X-Talon-Client": "n8n<script>"},
	} {
		status, res, _ = h.doWith(http.MethodPost, "/v1/action-operations", acme.SupportKey, establishBodyJSON("op-attr-bad", acme.NotifyAction, `{"ticket_id":"T-3"}`), bad)
		require.Equal(t, http.StatusBadRequest, status, "%v: %v", bad, res)
		assert.Equal(t, action.CodeInvalidRequest, acmeErrCode(res))
	}
	o2, a2, at2, l2 := h.counts()
	assert.Equal(t, [4]int{ops, approvals, attempts, lifecycle}, [4]int{o2, a2, at2, l2}, "a refused request changes nothing")
	assert.Equal(t, calls, h.down.Calls.Load(), "a refused request dispatches nothing")
}
