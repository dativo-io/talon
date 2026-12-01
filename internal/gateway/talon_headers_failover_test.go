package gateway

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/config"
)

// Talon's own headers reach neither the primary nor the fallback provider,
// whatever case or repetition the client used, and the reasoning they carry
// is stored redacted in every record of the request. The gateway runs behind
// a real HTTP listener so header names are parsed as in production; what
// left Talon is read from what each provider received.
func TestGatewayFailover_TalonHeadersReachNeitherProvider(t *testing.T) {
	primary := newFailoverUpstream(t, http.StatusServiceUnavailable)
	backup := newFailoverUpstream(t, http.StatusOK)
	gw, store := setupFailoverGateway(t, config.DataSovereigntyEUStrict, "EU", "EU", primary, backup, "")

	router := chi.NewRouter()
	router.Route("/v1/proxy", func(r chi.Router) { r.Handle("/*", gw) })
	srv := httptest.NewServer(router)
	t.Cleanup(srv.Close)

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost,
		srv.URL+"/v1/proxy/openai/v1/chat/completions", bytes.NewReader([]byte(failoverTestBody)))
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+failoverTestAgentKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("OpenAI-Beta", "assistants=v2")
	// Non-canonical names are written to the wire as given.
	req.Header["x-TALON-reasoning"] = []string{"Refund approved for " + reasoningEmail, "second value " + reasoningEmail}
	req.Header["X-TALON-CLIENT"] = []string{"langgraph"}
	req.Header["x-talon-session-id"] = []string{"sess-mixed-case"}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()

	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, int64(1), primary.calls.Load(), "the primary was tried once")
	require.Equal(t, int64(1), backup.calls.Load(), "the fallback answered")
	for name, up := range map[string]*failoverUpstream{"primary": primary, "fallback": backup} {
		got, _ := up.lastHeaders.Load().(http.Header)
		require.NotNil(t, got, name)
		for k := range got {
			assert.False(t, strings.HasPrefix(strings.ToLower(k), "x-talon-"), "%s received Talon header %s", name, k)
		}
		assert.Equal(t, "assistants=v2", got.Get("OpenAI-Beta"), "%s: a provider header is still forwarded", name)
		assert.NotContains(t, got.Get("Authorization"), failoverTestAgentKey, "%s: the use-case key never reaches a provider", name)
	}
	assert.Equal(t, "Bearer sk-backup-key-1234567890", backup.lastAuth.Load(), "the fallback uses its own provider key")

	records, err := store.ListByCorrelationID(context.Background(), strings.TrimPrefix(resp.Header.Get("X-Talon-Session-ID"), "sess_"))
	require.NoError(t, err)
	if len(records) == 0 {
		// The client chose the session id; find the request's records by it.
		all, lerr := store.List(context.Background(), "", "", time.Time{}, time.Time{}, 10)
		require.NoError(t, lerr)
		for i := range all {
			records = append(records, &all[i])
		}
	}
	require.GreaterOrEqual(t, len(records), 2, "a failover attempt record and the request record")
	for _, ev := range records {
		ok, verr := store.Verify(context.Background(), ev.ID)
		require.NoError(t, verr)
		assert.True(t, ok, "%s verifies", ev.ID)
		assert.NotContains(t, ev.AgentReasoning, reasoningEmail, "%s (%s) stores the reasoning redacted", ev.ID, ev.InvocationType)
		if ev.InvocationType == "gateway" {
			assert.Contains(t, ev.AgentReasoning, "Refund approved for", "the request record keeps the redacted reasoning")
		}
	}
}
