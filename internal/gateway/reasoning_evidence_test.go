package gateway

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/classifier"
	"github.com/dativo-io/talon/internal/evidence"
)

// D1 (v1.18 security finding): the text a client sends in X-Talon-Reasoning
// was stored verbatim and unscanned as agent_reasoning of the signed record,
// even under pii_action: block, and evidence is never deleted; the header was
// also forwarded to the provider. The text is now stored as
// evidence.RecordableReasoning returns it (redacted and bounded), no X-Talon-*
// header is forwarded, and the request is not refused because of the text.

const reasoningEmail = "jan.kowalski@example.com"

const cleanChatBody = `{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hello"}]}`

const chatCompletion = `{"id":"x","object":"chat.completion","model":"gpt-4o-mini","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":3,"completion_tokens":1,"total_tokens":4}}`

// upstreamCapture is a provider that records the request it received.
type upstreamCapture struct {
	body   []byte
	header http.Header
	calls  int
}

func (u *upstreamCapture) handle(w http.ResponseWriter, r *http.Request) {
	u.calls++
	u.body, _ = io.ReadAll(r.Body)
	u.header = r.Header.Clone()
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(chatCompletion))
}

// requestWithReasoning sends one chat completion through the gateway; an
// empty reasoning sends no X-Talon-Reasoning header.
func requestWithReasoning(gw *Gateway, body, reasoning string) *httptest.ResponseRecorder {
	r := chi.NewRouter()
	r.Route("/v1/proxy", func(r chi.Router) { r.Handle("/*", gw) })
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://test/v1/proxy/openai/v1/chat/completions", bytes.NewReader([]byte(body)))
	req.Header.Set("Authorization", "Bearer talon-gw-openclaw-001")
	req.Header.Set("Content-Type", "application/json")
	if reasoning != "" {
		req.Header.Set("X-Talon-Reasoning", reasoning)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

// newestRecord returns the record written last; it must verify.
func newestRecord(t *testing.T, ev *evidence.Store) evidence.Evidence {
	t.Helper()
	list, err := ev.List(context.Background(), "", "", time.Time{}, time.Time{}, 1)
	require.NoError(t, err)
	require.Len(t, list, 1)
	ok, err := ev.Verify(context.Background(), list[0].ID)
	require.NoError(t, err)
	require.True(t, ok, "the record verifies")
	return list[0]
}

// The reproduction: under block, a request whose only personal data is an
// e-mail address in the header is served, and the address must not be in
// the record.
func TestGateway_ReasoningHeader_PersonalDataIsNotStoredVerbatim(t *testing.T) {
	up := &upstreamCapture{}
	gw, _, ev := setupOpenClawGateway(t, "block", up.handle)

	w := requestWithReasoning(gw, cleanChatBody, "Refund approved for "+reasoningEmail)
	require.Equal(t, http.StatusOK, w.Code, "the header never blocks a request: %s", w.Body.String())

	rec := newestRecord(t, ev)
	assert.True(t, rec.PolicyDecision.Allowed)
	assert.NotContains(t, rec.AgentReasoning, reasoningEmail, "the address is not stored")
	assert.Equal(t, "Refund approved for [EMAIL]", rec.AgentReasoning, "redacted with the scanner's own placeholder")
	assert.False(t, strings.Contains(w.Body.String(), "[EMAIL]"), "the response is the provider's")
}

// Talon's own request headers are addressed to Talon. Before the fix every
// client header except a few was copied upstream, so X-Talon-Reasoning
// (personal data included) reached the provider unscanned under block.
// Provider headers are still forwarded.
func TestGateway_TalonHeadersAreNotForwardedToProvider(t *testing.T) {
	up := &upstreamCapture{}
	gw, _, _ := setupOpenClawGateway(t, "block", up.handle)

	r := chi.NewRouter()
	r.Route("/v1/proxy", func(r chi.Router) { r.Handle("/*", gw) })
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://test/v1/proxy/openai/v1/chat/completions", bytes.NewReader([]byte(cleanChatBody)))
	req.Header.Set("Authorization", "Bearer talon-gw-openclaw-001")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Talon-Reasoning", "Refund approved for "+reasoningEmail)
	req.Header.Set("X-Talon-Session-ID", "sess-forward-check")
	req.Header.Set("X-Talon-Client", "langgraph")
	req.Header.Set("OpenAI-Beta", "assistants=v2")
	req.Header.Set("OpenAI-Organization", "org-test")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	require.Equal(t, 1, up.calls)
	assert.Equal(t, "assistants=v2", up.header.Get("OpenAI-Beta"), "provider headers are forwarded")
	assert.Equal(t, "org-test", up.header.Get("OpenAI-Organization"))
	for k := range up.header {
		assert.False(t, strings.HasPrefix(http.CanonicalHeaderKey(k), "X-Talon-"), "Talon header %s reached the provider", k)
	}
	assert.NotContains(t, string(up.body), reasoningEmail)
	assert.Equal(t, "sess-forward-check", w.Header().Get("X-Talon-Session-ID"), "Talon still reads its own headers")
}

func TestGateway_ReasoningHeader_CleanTextUnchanged(t *testing.T) {
	up := &upstreamCapture{}
	gw, _, ev := setupOpenClawGateway(t, "block", up.handle)

	w := requestWithReasoning(gw, cleanChatBody, "batch-summarization")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, "batch-summarization", newestRecord(t, ev).AgentReasoning)
}

func TestGateway_ReasoningHeader_IsBounded(t *testing.T) {
	up := &upstreamCapture{}
	gw, _, ev := setupOpenClawGateway(t, "block", up.handle)

	// Within the scan bound: scanned, then cut to 1 KiB and marked.
	w := requestWithReasoning(gw, cleanChatBody, strings.Repeat("a", 4*1024))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, chatCompletion, w.Body.String(), "the response is the provider's, unaffected")
	got := newestRecord(t, ev).AgentReasoning
	assert.LessOrEqual(t, len(got), 1024)
	assert.True(t, strings.HasSuffix(got, " [truncated]"), "the cut is marked")
}

// Over the scan bound the text is not scanned and is withheld whole; the
// request is served.
func TestGateway_ReasoningHeader_OverScanBoundIsWithheld(t *testing.T) {
	up := &upstreamCapture{}
	gw, _, ev := setupOpenClawGateway(t, "block", up.handle)

	w := requestWithReasoning(gw, cleanChatBody, "Refund approved for "+reasoningEmail+" "+strings.Repeat("a", 64*1024))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, chatCompletion, w.Body.String(), "the response is the provider's, unaffected")
	assert.Equal(t, "[content withheld: reasoning longer than 8192 bytes]", newestRecord(t, ev).AgentReasoning)
}

// redactFailingScanner analyzes like the built-in scanner but cannot redact.
type redactFailingScanner struct{ classifier.Facade }

func (redactFailingScanner) RedactText(context.Context, string) (string, error) {
	return "", errors.New("scanner unavailable")
}

func TestGateway_ReasoningHeader_ScannerFailureStoresMarker(t *testing.T) {
	up := &upstreamCapture{}
	gw, _, ev := setupGatewayWithClassifier(t, "block", up.handle, redactFailingScanner{classifier.MustNewScanner()})

	w := requestWithReasoning(gw, cleanChatBody, "Refund approved for "+reasoningEmail)
	require.Equal(t, http.StatusOK, w.Code, "the text never blocks a request: %s", w.Body.String())
	assert.Equal(t, 1, up.calls)
	assert.Equal(t, "[content withheld: PII scanner unavailable]", newestRecord(t, ev).AgentReasoning, "the raw text is not stored")
}
