package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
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
// are linked to the operation it establishes as untrusted correlation:
// every lifecycle record carries them, so the existing session, search and
// evidence views find the operation from the orchestrator's ids; a later
// request cannot change them; they are never the operation's identity.
// Nothing is echoed, and no other attribution header is read on this route.
func TestActionGateway_HTTPAttributionLinksTheOrchestratorExecution(t *testing.T) {
	h := newACMEHTTPHarness(t)
	ctx := context.Background()
	asserted := map[string]string{"X-Talon-Session-ID": "n8n-exec-1005", "X-Correlation-ID": "n8n-wf-refund.exec-1005", "X-Talon-Client": "n8n", "X-Talon-Agent-ID": "sub-1"}

	status, res, hdr := h.doWith(http.MethodPost, "/v1/action-operations", acme.SupportKey, establishBodyJSON("op-attr-1", acme.NotifyAction, `{"ticket_id":"T-1"}`), asserted)
	require.Equal(t, http.StatusCreated, status, "%v", res)
	ref, _ := acmeDig(res, "operation", "operation_ref").(string)
	require.NotEmpty(t, ref)
	assert.Empty(t, hdr.Get("X-Talon-Session-ID"), "nothing is echoed")
	assert.Empty(t, hdr.Get("X-Correlation-ID"))

	// A replay and the claim come from another execution: the attribution
	// the operation was established with stays, and the replay's ids are not
	// echoed as if they were recorded.
	other := map[string]string{"X-Talon-Session-ID": "n8n-exec-2000", "X-Correlation-ID": "n8n-wf-other"}
	status, res, hdr = h.doWith(http.MethodPost, "/v1/action-operations", acme.SupportKey, establishBodyJSON("op-attr-1", acme.NotifyAction, `{"ticket_id":"T-1"}`), other)
	require.Equal(t, http.StatusOK, status, "%v", res)
	assert.Empty(t, hdr.Get("X-Talon-Session-ID"), "a replay records nothing and echoes nothing")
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
		assert.Nil(t, r.Orchestration, "X-Talon-Client and X-Talon-Agent-ID are not read on this route")
	}
	assert.Equal(t, action.LifecycleValid, action.VerifyLifecycle(records, h.store.VerifyRecord).Verdict)
	n, err := h.store.CountBySessionID(ctx, "n8n-exec-1005", acme.Tenant, "")
	require.NoError(t, err)
	assert.Equal(t, 4, n, "the existing session lookup finds the operation by the execution id")
	n, err = h.store.CountBySessionID(ctx, "n8n-exec-1005", "other-tenant", "")
	require.NoError(t, err)
	assert.Zero(t, n, "another tenant's lookup finds nothing")
}

// The identifiers are optional (#577): one over the bound or outside the
// token charset is not recorded (it reads as absent) and is logged once at
// warn by header name, never by value. The action itself is established as
// without it: no new refusal on POST /v1/action-operations.
func TestActionGateway_MalformedCorrelationIsAbsentNotARefusal(t *testing.T) {
	h := newACMEHTTPHarness(t)
	ctx := context.Background()
	var logs bytes.Buffer
	prev := log.Logger
	log.Logger = zerolog.New(&logs)
	t.Cleanup(func() { log.Logger = prev })

	bad := map[string]string{"X-Talon-Session-ID": "n8n-exec-1006", "X-Correlation-ID": "wf 1006, secret-ish", "X-Talon-Client": strings.Repeat("x", evidence.OrchHeaderMaxLen+1)}
	status, res, _ := h.doWith(http.MethodPost, "/v1/action-operations", acme.SupportKey, establishBodyJSON("op-attr-2", acme.NotifyAction, `{"ticket_id":"T-2"}`), bad)
	require.Equal(t, http.StatusCreated, status, "%v", res)
	ref, _ := acmeDig(res, "operation", "operation_ref").(string)
	records, err := h.store.ListByCorrelationID(ctx, ref)
	require.NoError(t, err)
	require.Len(t, records, 1)
	assert.Equal(t, "n8n-exec-1006", records[0].SessionID, "a well-formed identifier is kept")
	assert.Empty(t, records[0].ActionLifecycle.ClientCorrelationID, "a malformed one reads as absent")
	out := logs.String()
	assert.Equal(t, 1, strings.Count(out, `"level":"warn"`), out)
	assert.Contains(t, out, "X-Correlation-ID")
	assert.NotContains(t, out, "secret-ish", "never the value")
	assert.NotContains(t, out, "X-Talon-Client", "a header this route does not read is not reported")

	status, res, _ = h.doWith(http.MethodPost, "/v1/action-operations", acme.SupportKey, establishBodyJSON("op-attr-3", acme.NotifyAction, `{"ticket_id":"T-3"}`), map[string]string{"X-Talon-Session-ID": strings.Repeat("s", evidence.OrchHeaderMaxLen+1)})
	require.Equal(t, http.StatusCreated, status, "%v", res)
	ref, _ = acmeDig(res, "operation", "operation_ref").(string)
	records, err = h.store.ListByCorrelationID(ctx, ref)
	require.NoError(t, err)
	assert.Empty(t, records[0].SessionID)
}
