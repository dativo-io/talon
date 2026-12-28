package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/action"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/metrics"
	"github.com/dativo-io/talon/internal/policy"
	"github.com/dativo-io/talon/internal/requestctx"
	"github.com/dativo-io/talon/internal/testutil"
)

// Routes that may answer a request that carries no Talon key, each with the
// reason. Everything else is refused with 401 by a server that was started
// without any key. A new route belongs here only when its handler checks a
// credential of its own.
var routesWithoutTalonKey = map[string]string{
	"GET /health":     "liveness, says nothing about the installation",
	"HEAD /health":    "liveness",
	"GET /v1/health":  "liveness",
	"HEAD /v1/health": "liveness",

	"POST /v1/triggers/{name}":                   "the webhook's own secret",
	"POST /v1/approvals/{approval_id}/decisions": "the approver credential",
	"GET /v1/reviews":                            "the approver credential",
	"GET /v1/reviews/{approval_id}":              "the approver credential",
	"/v1/proxy/*":                                "the LLM gateway checks the agent key",
}

// Only with the quickstart facade: there these two paths are the gateway.
var quickstartRoutesWithoutTalonKey = map[string]string{
	"POST /v1/chat/completions": "the LLM gateway checks the agent key",
	"POST /v1/responses":        "the LLM gateway checks the agent key",
}

// TestRoutes_NoKeyOpensNoRoute is the guard for routes that are added later.
// It walks the route table of servers that were started without an admin key
// and without an agent key, with every optional part mounted, and asks each
// route without a credential. A route that lets the request through to its
// handler fails the test, unless it is in the list above.
func TestRoutes_NoKeyOpensNoRoute(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	store, err := evidence.NewStore(t.TempDir()+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	collector := metrics.NewCollector(nil)
	t.Cleanup(collector.Close)

	// Stands in for the parts that are handlers of their own.
	reached := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	noService := func(requestctx.AgentIdentity) (*action.Service, error) { return nil, nil }
	parts := []Option{
		WithMetricsCollector(collector),
		WithMCPServer(reached),
		WithActionGateway(noService, nil, nil),
		WithGraphEventsHandler(engine, evidence.NewGenerator(store), store),
	}

	for _, tc := range []struct {
		name    string
		options []Option
		allowed map[string]string
	}{
		{name: "native only", options: parts},
		{name: "with the LLM gateway", options: append([]Option{WithGateway(reached)}, parts...)},
		{
			name:    "with the quickstart facade",
			options: append([]Option{WithGateway(reached), WithQuickstartEnabled(true), WithProxyQuickstart(reached)}, parts...),
			allowed: quickstartRoutesWithoutTalonKey,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handler := NewServer(nil, store, nil, engine, pol, "", nil, "", nil, tc.options...).Routes()
			routes, ok := handler.(chi.Routes)
			require.True(t, ok, "Routes() must return the chi router so the route table can be walked")

			asked := map[string]bool{}
			require.NoError(t, chi.Walk(routes, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
				key := method + " " + route
				if routesWithoutTalonKey[key] != "" || routesWithoutTalonKey[route] != "" || tc.allowed[key] != "" {
					return nil
				}
				if method == "*" { // chi reports Handle() once more per method
					return nil
				}
				asked[key] = true
				path := strings.TrimSuffix(route, "*")
				for strings.Contains(path, "{") {
					open, end := strings.Index(path, "{"), strings.Index(path, "}")
					path = path[:open] + "x" + path[end+1:]
				}
				for _, from := range []string{"", "127.0.0.1"} {
					// A refusal is immediate. The deadline ends a stream that
					// a route without a check would start.
					ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
					req := httptest.NewRequestWithContext(ctx, method, path, strings.NewReader("{}"))
					req.Header.Set("Content-Type", "application/json")
					if from != "" { // what a proxy, or the caller itself, may claim
						req.Header.Set("X-Real-IP", from)
						req.Header.Set("X-Forwarded-For", from)
					}
					rec := httptest.NewRecorder()
					handler.ServeHTTP(rec, req)
					cancel()
					if rec.Code != http.StatusUnauthorized {
						t.Errorf("%s answers %d without a credential (X-Real-IP %q), want 401. "+
							"If its handler checks a credential of its own, add it to routesWithoutTalonKey with the reason.",
							key, rec.Code, from)
					}
				}
				return nil
			}))

			// The walk saw the table, not a stub of it.
			assert.Greater(t, len(asked), 60, "routes asked")
			for _, key := range []string{
				"GET /v1/secrets", "GET /v1/policies", "GET /v1/overrides", "POST /v1/overrides/{tenant_id}/lockdown",
				"POST /v1/agents/run", "GET /v1/evidence", "GET /api/v1/metrics", "POST /mcp", "POST /v1/action-operations",
			} {
				assert.True(t, asked[key], "%s was not asked", key)
			}
		})
	}
}
