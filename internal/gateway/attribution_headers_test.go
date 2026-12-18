package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/evidence"
)

// #719: n8n's Custom Endpoint Chat Model node sends x-n8n-workflow-id,
// x-n8n-workflow-name (free text, can name a customer or a person) and
// x-n8n-execution-id by default. Header values are never PII-scanned and
// Talon does not consume these, so they are dropped before every dispatch.
// Every other client header is forwarded as before. The gateway runs behind
// a real listener so header names are parsed as in production; what left
// Talon is read from what each upstream received.

// n8nWorkflowName is the free-text value whose egress the fix prevents.
const n8nWorkflowName = "Refund%20for%20Jan%20Kowalski"

// n8nAttributionHeaders are sent with mixed-case names: HTTP header names
// are case-insensitive, and so is the strip.
var n8nAttributionHeaders = map[string]string{
	"x-n8n-workflow-id":   "wf-719",
	"X-N8N-Workflow-Name": n8nWorkflowName,
	"x-N8n-Execution-Id":  "exec-719",
}

// headerCaptureUpstream counts the requests it receives and keeps the
// headers of each one.
type headerCaptureUpstream struct {
	mu      sync.Mutex
	headers []http.Header
	respond func(w http.ResponseWriter, body []byte)
}

func (u *headerCaptureUpstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	u.mu.Lock()
	u.headers = append(u.headers, r.Header.Clone())
	u.mu.Unlock()
	u.respond(w, body)
}

func (u *headerCaptureUpstream) received() []http.Header {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]http.Header(nil), u.headers...)
}

// respondOpenAIFamily answers chat completions (JSON or SSE) and Responses.
func respondOpenAIFamily(w http.ResponseWriter, body []byte) {
	var req struct {
		Stream bool            `json:"stream"`
		Input  json.RawMessage `json:"input"`
	}
	_ = json.Unmarshal(body, &req)
	switch {
	case req.Stream:
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte(`data: {"id":"x","object":"chat.completion.chunk","model":"gpt-4o-mini","choices":[{"index":0,"delta":{"content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":3,"completion_tokens":1,"total_tokens":4}}` + "\n\ndata: [DONE]\n\n"))
	case len(req.Input) > 0:
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"resp_ok","object":"response","model":"gpt-4o-mini","output":[{"type":"message","content":[{"type":"output_text","text":"ok"}]}],"usage":{"input_tokens":3,"output_tokens":1}}`))
	default:
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(chatCompletion))
	}
}

func respondAnthropic(w http.ResponseWriter, _ []byte) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"id":"msg_719","type":"message","role":"assistant","model":"claude-sonnet-5","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":3,"output_tokens":1}}`))
}

// sendWithAttribution sends one request carrying the n8n headers and the
// given provider headers to the gateway behind a real listener.
func sendWithAttribution(t *testing.T, router http.Handler, path, agentKey, body string, providerHeaders map[string]string) int {
	t.Helper()
	srv := httptest.NewServer(router)
	t.Cleanup(srv.Close)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, srv.URL+path, bytes.NewReader([]byte(body)))
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+agentKey)
	req.Header.Set("Content-Type", "application/json")
	for k, v := range providerHeaders {
		req.Header.Set(k, v)
	}
	for k, v := range n8nAttributionHeaders {
		req.Header[k] = []string{v} // written to the wire as given
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode
}

func gatewayRouter(gw *Gateway) http.Handler {
	r := chi.NewRouter()
	r.Route("/v1/proxy", func(r chi.Router) { r.Handle("/*", gw) })
	return r
}

// assertAttributionStripped checks one upstream request: no n8n header and
// no n8n value arrived, and every provider header did.
func assertAttributionStripped(t *testing.T, label string, got http.Header, providerHeaders map[string]string) {
	t.Helper()
	require.NotNil(t, got, "%s: the upstream received no request", label)
	for k, vs := range got {
		assert.False(t, strings.HasPrefix(strings.ToLower(k), "x-n8n-"), "%s: attribution header %s reached the provider", label, k)
		for _, v := range vs {
			assert.NotContains(t, v, "Kowalski", "%s: the workflow name reached the provider in %s", label, k)
		}
	}
	for k, v := range providerHeaders {
		assert.Equal(t, v, got.Get(k), "%s: provider header %s is still forwarded", label, k)
	}
	for _, k := range []string{"Authorization", "X-Api-Key"} {
		assert.NotContains(t, got.Get(k), "talon-gw-", "%s: the Talon agent key never reaches the provider", label)
	}
}

// assertNotRecorded checks that the request's signed record does not carry
// the attribution values: Talon does not consume them.
func assertNotRecorded(t *testing.T, label string, ev *evidence.Store) {
	t.Helper()
	rec := newestRecord(t, ev)
	raw, err := json.Marshal(rec)
	require.NoError(t, err)
	for _, v := range n8nAttributionHeaders {
		assert.NotContains(t, string(raw), v, "%s: the record carries attribution value %q", label, v)
	}
}

func TestGateway_N8nAttributionHeadersAreNotForwarded(t *testing.T) {
	// X-Client-Trace is a permitted client header with no attribution meaning:
	// only the three n8n names are dropped, everything else is forwarded.
	openAIHeaders := map[string]string{"OpenAI-Beta": "assistants=v2", "OpenAI-Organization": "org-test", "X-Client-Trace": "trace-719"}

	for _, tc := range []struct {
		name string
		path string
		body string
	}{
		{"chat completions", "/v1/proxy/openai/v1/chat/completions", cleanChatBody},
		{"chat completions streaming", "/v1/proxy/openai/v1/chat/completions", `{"model":"gpt-4o-mini","stream":true,"messages":[{"role":"user","content":"hello"}]}`},
		{"responses", "/v1/proxy/openai/v1/responses", `{"model":"gpt-4o-mini","input":"hello"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			up := &headerCaptureUpstream{respond: respondOpenAIFamily}
			gw, _, ev := setupOpenClawGateway(t, "warn", up.ServeHTTP)

			status := sendWithAttribution(t, gatewayRouter(gw), tc.path, "talon-gw-openclaw-001", tc.body, openAIHeaders)
			require.Equal(t, http.StatusOK, status)

			got := up.received()
			require.Len(t, got, 1, "one dispatch")
			assertAttributionStripped(t, tc.name, got[0], openAIHeaders)
			assertNotRecorded(t, tc.name, ev)
		})
	}

	t.Run("anthropic messages", func(t *testing.T) {
		up := &headerCaptureUpstream{respond: respondAnthropic}
		upSrv := httptest.NewServer(up)
		t.Cleanup(upSrv.Close)
		_, ev, router := newConformanceGateway(t, upSrv.URL)
		anthropicHeaders := map[string]string{"anthropic-version": "2023-06-01", "anthropic-beta": "prompt-caching-2024-07-31", "X-Client-Trace": "trace-719"}

		status := sendWithAttribution(t, router, "/v1/proxy/anthropic/v1/messages", confAgentKeyWarn,
			`{"model":"claude-sonnet-5","max_tokens":64,"messages":[{"role":"user","content":"hello"}]}`, anthropicHeaders)
		require.Equal(t, http.StatusOK, status)

		got := up.received()
		require.Len(t, got, 1, "one dispatch")
		assertAttributionStripped(t, "anthropic", got[0], anthropicHeaders)
		assertNotRecorded(t, "anthropic", ev)
	})

	// A same-provider retry and the fallback dispatch reuse the primary
	// attempt's headers; neither may carry the attribution headers.
	t.Run("retry then failover", func(t *testing.T) {
		primary := newFailoverUpstream(t, http.StatusServiceUnavailable)
		backup := newFailoverUpstream(t, http.StatusOK)
		gw, ev := setupFailoverGateway(t, "", "EU", "EU", primary, backup, "")
		enableRetries(gw, 1)

		status := sendWithAttribution(t, gatewayRouter(gw), "/v1/proxy/openai/v1/chat/completions", failoverTestAgentKey, failoverTestBody, openAIHeaders)
		require.Equal(t, http.StatusOK, status)
		require.EqualValues(t, 2, primary.calls.Load(), "first attempt and one retry")
		require.EqualValues(t, 1, backup.calls.Load(), "the fallback answered")

		retried, _ := primary.lastHeaders.Load().(http.Header)
		assertAttributionStripped(t, "primary retry", retried, openAIHeaders)
		fallback, _ := backup.lastHeaders.Load().(http.Header)
		assertAttributionStripped(t, "fallback", fallback, openAIHeaders)
		assertNotRecorded(t, "failover", ev)
	})
}
