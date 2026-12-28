package gateway

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/evidence"
)

// A provider attempt that fails before any byte reaches the client must be
// answered with an explicit gateway error. Before this contract the failover
// writer committed nothing — or only the provider's buffered 200 status — so
// net/http sent an empty HTTP 200: a failed invocation that read as
// successful inference, on which a workflow engine such as n8n continues.
// Evidence and accounting keep their conservative semantics: decision
// allowed, the transport error recorded, dispatch and downstream unknown,
// the pre-call estimate charged.

// hijackAndClose reads the request like a real provider, then writes raw (if
// any) straight to the socket and closes it.
func hijackAndClose(w http.ResponseWriter, r *http.Request, raw string) {
	_, _ = io.Copy(io.Discard, r.Body)
	conn, buf, err := w.(http.Hijacker).Hijack()
	if err != nil {
		return
	}
	if raw != "" {
		_, _ = buf.WriteString(raw)
		_ = buf.Flush()
	}
	_ = conn.Close()
}

// stallUntilGatewayGivesUp reads the request, then answers nothing until the
// gateway drops the connection. Reading the body matters: net/http notices a
// closed client connection (and cancels r.Context) only once the body was
// consumed. The bound only keeps a broken run from blocking server shutdown.
func stallUntilGatewayGivesUp(r *http.Request) {
	_, _ = io.Copy(io.Discard, r.Body)
	select {
	case <-r.Context().Done():
	case <-time.After(10 * time.Second):
	}
}

// sseHeaders commits a 200 event-stream response with no event yet.
func sseHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	w.(http.Flusher).Flush()
}

type upstreamFailure struct {
	name     string
	handler  http.HandlerFunc
	stream   bool   // an SSE response: only meaningful for stream:true requests
	timeout  bool   // a gateway-enforced timeout ends the attempt: 504, not 502
	refused  bool   // nothing listens at the provider address: no request arrives
	baseURL  string // the provider address never resolves: no request arrives
	answered bool   // the provider answered a success status with no content
}

var upstreamFailures = []upstreamFailure{
	{name: "connection refused", refused: true, handler: func(http.ResponseWriter, *http.Request) {}},
	{name: "provider host does not resolve", baseURL: "http://talon-provider.invalid", handler: func(http.ResponseWriter, *http.Request) {}},
	{name: "connection closed before response headers", handler: func(w http.ResponseWriter, r *http.Request) {
		hijackAndClose(w, r, "")
	}},
	{name: "body shorter than Content-Length", handler: func(w http.ResponseWriter, r *http.Request) {
		hijackAndClose(w, r, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{\"id\":\"chatcmpl-1\",")
	}},
	{name: "garbage instead of HTTP", handler: func(w http.ResponseWriter, r *http.Request) {
		hijackAndClose(w, r, "SSH-2.0-OpenSSH_9.6\r\n\r\n")
	}},
	{name: "no response within request_timeout", timeout: true, handler: func(_ http.ResponseWriter, r *http.Request) {
		stallUntilGatewayGivesUp(r)
	}},
	{name: "stream closed before its first event", stream: true, handler: func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		sseHeaders(w)
		hijackAndClose(w, r, "")
	}},
	{name: "stream silent past stream_idle_timeout before its first event", stream: true, timeout: true, handler: func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		sseHeaders(w)
		stallUntilGatewayGivesUp(r)
	}},
	{name: "success status with an empty body", answered: true, handler: func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(http.StatusOK)
	}},
	{name: "stream that ends without an event", stream: true, answered: true, handler: func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		sseHeaders(w)
	}},
}

type upstreamFailureRequest struct {
	name   string
	path   string
	body   string
	stream bool
	family string
}

var upstreamFailureRequests = []upstreamFailureRequest{
	{"chat completions", chatPath, `{"model":"gpt-4o-mini","messages":[{"role":"user","content":"who is the contact?"}]}`, false, "openai"},
	{"chat completions stream", chatPath, chatStreamBody, true, "openai"},
	{"responses", responsesPath, `{"model":"gpt-4o-mini","input":"who is the contact?"}`, false, "openai"},
	{"responses stream", responsesPath, responsesStreamBody, true, "openai"},
	{"anthropic messages", messagesPath, `{"model":"gpt-4o-mini","max_tokens":64,"messages":[{"role":"user","content":"who is the contact?"}]}`, false, "anthropic"},
	{"anthropic messages stream", messagesPath, messagesStreamBody, true, "anthropic"},
}

// countingHandler counts dispatches that reached the provider.
func countingHandler(calls *atomic.Int64, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		h(w, r)
	}
}

// assertUpstreamFailureAnswer checks the client got an explicit gateway
// error in the route's wire family: the status, a JSON envelope with a
// gateway-authored message, and no upstream address or transport error text.
func assertUpstreamFailureAnswer(t *testing.T, w *httptest.ResponseRecorder, family string, timeout bool, upstreamHost string) {
	t.Helper()
	wantStatus := http.StatusBadGateway
	if timeout {
		wantStatus = http.StatusGatewayTimeout
	}
	require.Equal(t, wantStatus, w.Code, "body: %q", w.Body.String())
	assert.Equal(t, "application/json", w.Header().Get("Content-Type"))
	body := w.Body.String()
	assert.NotContains(t, body, upstreamHost, "the upstream address never reaches the client")
	assert.NotContains(t, body, "EOF")
	if family == "anthropic" {
		var env struct {
			Type  string `json:"type"`
			Error struct {
				Type    string `json:"type"`
				Message string `json:"message"`
			} `json:"error"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &env), body)
		assert.Equal(t, "error", env.Type)
		assert.Equal(t, "api_error", env.Error.Type, "Anthropic's status-mapped type for a 5xx; no new machine code")
		assert.Contains(t, env.Error.Message, "upstream provider")
		return
	}
	var env struct {
		Error struct {
			Message string `json:"message"`
			Type    string `json:"type"`
			Code    string `json:"code"`
		} `json:"error"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &env), body)
	assert.Equal(t, "invalid_request_error", env.Error.Type, "the OpenAI family's documented status-mapped fallback; no new machine code")
	assert.Contains(t, env.Error.Message, "upstream provider")
}

// assertUnknownOutcomeCharged checks the gateway record kept its semantics:
// allowed, the transport error recorded, dispatch and downstream unknown
// (no provider answer proves delivery), and the pre-call estimate charged.
func assertUnknownOutcomeCharged(t *testing.T, ev *evidence.Evidence) {
	t.Helper()
	assert.Equal(t, "gateway", ev.InvocationType)
	assert.True(t, ev.PolicyDecision.Allowed)
	assert.NotEmpty(t, ev.Execution.Error, "the transport failure is the recorded execution error")
	o := evidence.OutcomeOf(ev)
	assert.Equal(t, evidence.DispatchUnknown, o.Dispatch, "basis: %s", o.Basis)
	assert.Equal(t, evidence.DownstreamUnknown, o.Downstream)
	assert.Positive(t, ev.Execution.EstimatedCost)
	assert.Equal(t, ev.Execution.EstimatedCost, ev.Execution.Cost, "no usage arrived: the pre-call estimate is charged")
}

func upstreamHostOf(t *testing.T, gw *Gateway) string {
	t.Helper()
	u, err := url.Parse(gw.config.Providers["openai"].BaseURL)
	require.NoError(t, err)
	return u.Host
}

// checkUpstreamFailure sends req through a gateway whose provider fails as f
// does, under the response PII action, and checks the client's answer, the
// dispatch count (no retry or fallback is configured, none is added) and
// the record.
func checkUpstreamFailure(t *testing.T, action string, req upstreamFailureRequest, f upstreamFailure) {
	var calls atomic.Int64
	gw, evStore := setupStreamGateway(t, action, countingHandler(&calls, f.handler), nil)
	if f.timeout {
		gw.timeouts.RequestTimeout = 300 * time.Millisecond
		gw.timeouts.StreamIdleTimeout = 300 * time.Millisecond
	}
	wantCalls := int64(1)
	if f.refused || f.baseURL != "" {
		if f.refused {
			refuseDials(t, gw, 0, "openai", "anthropic")
		} else {
			setBaseURL(gw, f.baseURL, "openai", "anthropic")
		}
		wantCalls = 0
	}

	w := makeGatewayRequestToPath(gw, req.path, req.body)

	assertUpstreamFailureAnswer(t, w, req.family, f.timeout, upstreamHostOf(t, gw))
	assert.Equal(t, wantCalls, calls.Load())
	ev := latestEvidence(t, evStore)
	if f.refused || f.baseURL != "" {
		// No connection existed (refused dial, unresolvable host): nothing
		// was sent, so nothing is charged (#628).
		assertNotDispatchedNoSpend(t, ev)
		return
	}
	assertUnknownOutcomeCharged(t, ev)
	if f.answered {
		assert.Equal(t, evidence.StatusFailed, ev.Status)
		assert.Contains(t, ev.Execution.Error, "empty body")
	}
}

func TestGateway_UpstreamFailureBeforeResponse_ExplicitError(t *testing.T) {
	for _, req := range upstreamFailureRequests {
		for _, f := range upstreamFailures {
			if f.stream && !req.stream {
				continue
			}
			t.Run(req.name+"/"+f.name, func(t *testing.T) { checkUpstreamFailure(t, "allow", req, f) })
		}
	}
}

// The explicit error reaches the client through every response-scan
// dispatch arm: the non-streaming capture (warn and block), the streamed
// warn observer and the preventive streamed buffer.
func TestGateway_UpstreamFailureBeforeResponse_EveryResponseScanArm(t *testing.T) {
	refused, closedBeforeHeaders, streamClosedBeforeFirstEvent, emptyStream := upstreamFailures[0], upstreamFailures[1], upstreamFailures[5], upstreamFailures[8]
	cases := []struct {
		req upstreamFailureRequest
		f   upstreamFailure
	}{
		{upstreamFailureRequests[0], refused},
		{upstreamFailureRequests[1], refused},
		{upstreamFailureRequests[0], closedBeforeHeaders},
		{upstreamFailureRequests[1], closedBeforeHeaders},
		{upstreamFailureRequests[1], streamClosedBeforeFirstEvent},
		{upstreamFailureRequests[5], streamClosedBeforeFirstEvent},
		{upstreamFailureRequests[1], emptyStream},
	}
	for _, action := range []string{"warn", "block"} {
		for _, c := range cases {
			t.Run(action+"/"+c.req.name+"/"+c.f.name, func(t *testing.T) { checkUpstreamFailure(t, action, c.req, c.f) })
		}
	}
}

// A stream held for the response scan (redact, block) that the provider
// breaks off after its first event was never sent: the status is still
// free, so the client gets the explicit upstream failure, not the partial,
// a redaction of it, or a terminal marker in a 200. The record keeps the
// scan, marked incomplete, and the transport error; a PII block keeps its
// 451 (TestGateway_StreamingPIIBlock_UpstreamDiesMidStream).
func TestGateway_BufferedStreamBrokenOff_ExplicitError(t *testing.T) {
	cases := []struct{ name, action, path, body, partial, family string }{
		{"redact/chat completions/clean", "redact", chatPath, chatStreamBody, chatDelta("Hello there"), "openai"},
		{"redact/chat completions/PII", "redact", chatPath, chatStreamBody, chatDelta("Contact jan.kowalski@gmail.com now"), "openai"},
		{"block/chat completions/clean", "block", chatPath, chatStreamBody, chatDelta("Hello there"), "openai"},
		{"redact/responses/PII", "redact", responsesPath, responsesStreamBody, responsesDelta("Contact jan.kowalski@gmail.com now"), "openai"},
		{"block/anthropic messages/clean", "block", messagesPath, messagesStreamBody, anthropicDelta("Hello there"), "anthropic"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			gw, evStore := setupStreamGateway(t, c.action, dieMidStreamHandler(c.partial), nil)

			w := makeGatewayRequestToPath(gw, c.path, c.body)

			assertUpstreamFailureAnswer(t, w, c.family, false, upstreamHostOf(t, gw))
			for _, s := range []string{"Hello", "Contact", "[DONE]", "finish_reason", "event:"} {
				assert.NotContains(t, w.Body.String(), s)
			}
			ev := latestEvidence(t, evStore)
			assertUnknownOutcomeCharged(t, ev)
			require.NotNil(t, ev.Classification.ResponseScan)
			assert.Equal(t, evidence.ResponseScanStatusIncomplete, ev.Classification.ResponseScan.Status)
		})
	}
}

// Once a byte reached the client the HTTP status is spent: the stream keeps
// its family's documented ending (#195) — Anthropic `event: error`,
// Responses `response.failed`, Chat Completions a truncation with no
// fabricated [DONE] — and the record stays an unknown-outcome failure.
func TestGateway_UpstreamDiesAfterFirstEvent_StreamEndingUnchanged(t *testing.T) {
	cases := []struct {
		name, path, body, first, terminal string
	}{
		{"chat completions", chatPath, chatStreamBody, chatDelta("Hel"), ""},
		{"responses", responsesPath, responsesStreamBody, responsesDelta("Hel"), "event: response.failed"},
		{"anthropic messages", messagesPath, messagesStreamBody, anthropicHead, "event: error"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			gw, evStore := setupStreamGateway(t, "allow", dieMidStreamHandler(c.first), nil)

			w := makeGatewayRequestToPath(gw, c.path, c.body)

			assert.Equal(t, http.StatusOK, w.Code, "the status was sent with the first event")
			body := w.Body.String()
			assert.True(t, strings.HasPrefix(body, c.first), "delivered bytes stay delivered: %q", body)
			assert.NotContains(t, body, "[DONE]", "an incomplete stream never ends as completed")
			if c.terminal == "" {
				assert.Equal(t, c.first, body, "Chat Completions has no standard mid-stream error event (LIMITATIONS)")
			} else {
				assert.Contains(t, body, c.terminal)
			}
			ev := latestEvidence(t, evStore)
			assert.NotEmpty(t, ev.Execution.Error)
			o := evidence.OutcomeOf(ev)
			assert.Equal(t, evidence.DispatchUnknown, o.Dispatch)
			assert.Equal(t, evidence.DownstreamUnknown, o.Downstream)
		})
	}
}

// Failover engaged (primary 503) and the only candidate failed before its
// first body byte after sending 200 headers: the chain is exhausted and the
// client gets the fail-closed 502, not the candidate's buffered 200 with an
// empty body. Dispatch counts and the fail-closed record are unchanged.
func TestGatewayFailover_CandidateFailsBeforeBody_FailsClosedExplicitly(t *testing.T) {
	primary := newFailoverUpstream(t, http.StatusServiceUnavailable)
	backup := newFailoverUpstream(t, -1) // 200 headers, then the body never arrives
	gw, store := setupFailoverGateway(t, "", "EU", "EU", primary, backup, "")

	w := makeFailoverRequest(gw, failoverTestBody)

	require.Equal(t, http.StatusBadGateway, w.Code, "body: %q", w.Body.String())
	// The fallback was dispatched and failed: the answer must not say none exists.
	assert.Contains(t, w.Body.String(), "no policy-valid fallback candidate succeeded")
	assert.Equal(t, int64(1), primary.calls.Load())
	assert.Equal(t, int64(1), backup.calls.Load())

	attempts, final := failoverRecords(t, store, correlationIDFromResponse(t, w))
	require.Len(t, attempts, 2)
	assert.Equal(t, "upstream_5xx", attempts[0].Failover.ErrorClass)
	assert.Equal(t, "connection_error", attempts[1].Failover.ErrorClass)
	require.NotNil(t, final)
	require.NotNil(t, final.Failover)
	assert.Equal(t, evidence.FailoverRoleFailClosed, final.Failover.Role)
	assert.Equal(t, evidence.StatusFailed, final.Status)
	assert.Equal(t, evidence.FailureReasonNoValidFallbackCandidate, final.FailureReason)
}

// A closed primary connection under eu_strict with only a US candidate: the
// sovereignty filter skips the candidate (never dispatched) and the client
// gets the explicit fail-closed 502. Failover rules are unchanged; this
// pins that the policy-constrained chain stays the only fallback.
func TestGatewayFailover_PrimaryNoResponse_SovereigntySkip_FailsClosed(t *testing.T) {
	primary := newFailoverUpstream(t, 0) // connection closed, no response
	backup := newFailoverUpstream(t, http.StatusOK)
	gw, store := setupFailoverGateway(t, config.DataSovereigntyEUStrict, "EU", "US", primary, backup, "")

	w := makeFailoverRequest(gw, failoverTestBody)

	require.Equal(t, http.StatusBadGateway, w.Code, "body: %q", w.Body.String())
	assert.Contains(t, w.Body.String(), "no policy-valid fallback candidate")
	assert.Equal(t, int64(1), primary.calls.Load())
	assert.Equal(t, int64(0), backup.calls.Load(), "a sovereignty-refused candidate is never dispatched")

	attempts, final := failoverRecords(t, store, correlationIDFromResponse(t, w))
	require.Len(t, attempts, 1)
	assert.Equal(t, "connection_error", attempts[0].Failover.ErrorClass)
	require.NotNil(t, final)
	require.NotNil(t, final.Failover)
	assert.Equal(t, evidence.FailoverRoleFailClosed, final.Failover.Role)
	require.Len(t, final.Failover.SkippedCandidates, 1)
	assert.Equal(t, "sovereignty", final.Failover.SkippedCandidates[0].Filter)
}

// The region of a candidate is that of its model: an entry of the chain that
// names a profile outside the EU is skipped, although its provider is in the EU.
func TestGatewayFailover_CandidateModelOutsideTheEU_Skipped(t *testing.T) {
	primary := newFailoverUpstream(t, 0)
	backup := newFailoverUpstream(t, http.StatusOK)
	gw, store := setupFailoverGateway(t, config.DataSovereigntyEUStrict, "EU", "EU", primary, backup, "global.anthropic.claude-haiku-5-5")

	w := makeFailoverRequest(gw, failoverTestBody)

	assert.Equal(t, http.StatusBadGateway, w.Code, w.Body.String())
	assert.Zero(t, backup.calls.Load(), "nothing is sent to a profile outside the EU")
	_, final := failoverRecords(t, store, correlationIDFromResponse(t, w))
	require.NotNil(t, final)
	require.NotNil(t, final.Failover)
	require.Len(t, final.Failover.SkippedCandidates, 1)
	assert.Equal(t, "sovereignty", final.Failover.SkippedCandidates[0].Filter)
	assert.Contains(t, final.Failover.SkippedCandidates[0].Reason, `"GLOBAL"`)
}

// A model request answered with a success status and no content is a failed
// attempt of the connection class, like a provider that died before its
// first byte: the policy-valid fallback answers, and the attempt is recorded
// as dispatched and failed with the provider's status. A request that names
// no model is not a model call; its empty answer is relayed as it came.
func TestGatewayFailover_EmptySuccessAnswer_FailsOver(t *testing.T) {
	primary := newFailoverUpstream(t, http.StatusNoContent) // a 204 carries no body
	backup := newFailoverUpstream(t, http.StatusOK)
	gw, store := setupFailoverGateway(t, "", "EU", "EU", primary, backup, "")

	w := makeFailoverRequest(gw, failoverTestBody)

	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), "fallback says hi")
	attempts, _ := failoverRecords(t, store, correlationIDFromResponse(t, w))
	require.Len(t, attempts, 1)
	assert.Equal(t, "connection_error", attempts[0].Failover.ErrorClass)
	assert.Equal(t, http.StatusNoContent, attempts[0].Failover.UpstreamStatus)
	assert.Equal(t, evidence.DispatchDispatched, evidence.OutcomeOf(attempts[0]).Dispatch)

	w = makeFailoverRequest(gw, `{"source":"a","destination":"b"}`)
	assert.Equal(t, http.StatusNoContent, w.Code, w.Body.String())
	assert.Equal(t, int64(1), backup.calls.Load(), "no fallback for an answer that may legitimately be empty")
}
