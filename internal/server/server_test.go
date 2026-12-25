package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	_ "github.com/mattn/go-sqlite3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/agent"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/memory"
	"github.com/dativo-io/talon/internal/metrics"
	"github.com/dativo-io/talon/internal/policy"
	"github.com/dativo-io/talon/internal/requestctx"
	"github.com/dativo-io/talon/internal/secrets"
	talonsession "github.com/dativo-io/talon/internal/session"
	"github.com/dativo-io/talon/internal/testutil"
)

func TestHealthEndpoint(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	store, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	srv := NewServer(
		nil, nil, nil, engine, pol, "", nil,
		"",
		map[string]string{}, // no keys - health is unauthenticated
	)
	r := srv.Routes()

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/health", nil)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	var out map[string]interface{}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&out))
	assert.Equal(t, "ok", out["status"])
	// Product marker (#293): `talon costs` identifies Talon via this header
	// before trusting a failed budget probe on the default localhost URL.
	assert.Equal(t, "talon", rec.Header().Get("X-Talon-Service"))
	assert.Equal(t, "talon", out["service"])

	// HEAD must answer 200 too: `wget --spider` (the compose healthchecks)
	// probes with HEAD, and chi's Get-only registration answered 405 —
	// leaving every containerized Talon permanently "unhealthy" (#192 demo).
	for _, path := range []string{"/health", "/v1/health"} {
		headReq := httptest.NewRequestWithContext(context.Background(), http.MethodHead, path, nil)
		headRec := httptest.NewRecorder()
		r.ServeHTTP(headRec, headReq)
		assert.Equal(t, http.StatusOK, headRec.Code, "HEAD %s must be 200 for wget --spider healthchecks", path)
	}
}

func TestHealthDetail(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	store, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	srv := NewServer(nil, store, nil, engine, pol, "", nil, "", map[string]string{})
	r := srv.Routes()

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/health?detail=true", nil)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	var out map[string]interface{}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&out))
	assert.Equal(t, "ok", out["status"])
	comp, _ := out["components"].(map[string]interface{})
	require.NotNil(t, comp)
	assert.Equal(t, "ok", comp["evidence_store"])
}

func TestAuthMiddlewareRejectsMissingKey(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	store, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	srv := NewServer(nil, store, nil, engine, pol, "", nil, "", map[string]string{"secret": "default"})
	r := srv.Routes()

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/evidence", nil)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	var out map[string]string
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&out))
	assert.Equal(t, "unauthorized", out["error"])
}

func TestAuthMiddlewareAcceptsValidKey(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	store, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	srv := NewServer(nil, store, nil, engine, pol, "", nil, "", map[string]string{"mykey": "default"})
	r := srv.Routes()

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/evidence?limit=1", nil)
	req.Header.Set("Authorization", "Bearer mykey")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
}

func TestRouteAuthBehavior_TenantOnlyRequiresTenantBearer(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)

	srv := NewServer(nil, nil, nil, engine, pol, "", nil, "admin-secret", map[string]string{"tenant-secret": "default"})
	r := srv.Routes()

	// Tenant-only endpoint must reject admin auth.
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/chat/completions", strings.NewReader(`{`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Talon-Admin-Key", "admin-secret")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)

	// Tenant bearer is accepted by middleware and reaches handler (invalid JSON -> 400).
	req = httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/chat/completions", strings.NewReader(`{`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer tenant-secret")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestRouteAuthBehavior_ReadEndpointsAllowTenantOrAdmin(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)

	srv := NewServer(nil, nil, nil, engine, pol, "", nil, "admin-secret", map[string]string{"tenant-secret": "default"})
	r := srv.Routes()

	// Tenant bearer can read.
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/status", nil)
	req.Header.Set("Authorization", "Bearer tenant-secret")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)

	// Admin key can read.
	req = httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/status", nil)
	req.Header.Set("X-Talon-Admin-Key", "admin-secret")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)

	// Missing credentials must fail.
	req = httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/status", nil)
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
}

func TestRouteAuthBehavior_AdminEndpointsRequireAdminKey(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)

	srv := NewServer(nil, nil, nil, engine, pol, "", nil, "admin-secret", map[string]string{"tenant-secret": "default"})
	r := srv.Routes()

	// Admin-only endpoint rejects tenant bearer.
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/policies", nil)
	req.Header.Set("Authorization", "Bearer tenant-secret")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)

	// Admin key is accepted.
	req = httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/policies", nil)
	req.Header.Set("X-Talon-Admin-Key", "admin-secret")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
}

func TestRouteAuthBehavior_GatewayMetricsRequireAdminKey(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	collector := metrics.NewCollector(nil)
	t.Cleanup(collector.Close)

	srv := NewServer(
		nil, nil, nil, engine, pol, "", nil, "admin-secret", map[string]string{"tenant-secret": "default"},
		WithMetricsCollector(collector),
	)
	r := srv.Routes()

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/metrics", nil)
	req.Header.Set("Authorization", "Bearer tenant-secret")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)

	req = httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/metrics", nil)
	req.Header.Set("X-Talon-Admin-Key", "admin-secret")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
}

func TestQuickstartRoutingEnabled(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)

	quickstartCalled := false
	qsHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		quickstartCalled = true
		writeJSON(w, http.StatusCreated, map[string]string{"ok": "quickstart"})
	})
	srv := NewServer(nil, nil, nil, engine, pol, "", nil, "", map[string]string{"tenant-secret": "default"},
		WithProxyQuickstart(qsHandler),
		WithQuickstartEnabled(true),
	)
	r := srv.Routes()

	// Host-root chat route must be served by quickstart facade without tenant auth.
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/chat/completions", strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusCreated, rec.Code)
	assert.True(t, quickstartCalled)

	// Tenant agent chat is NOT mounted in quickstart — not even with tenant
	// keys configured. Quickstart never builds the identity registry (#266),
	// so this route could never be reached in production (#285).
	req = httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/agents/chat/completions", strings.NewReader(`{`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer tenant-secret")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusNotFound, rec.Code)
}

func TestQuickstartOmitsTenantChatPath(t *testing.T) {
	// Quickstart never mounts tenant agent chat — with or without tenant
	// keys (#285; see also TestQuickstartRoutingEnabled for the keyed case).
	// The host-root facade is still served, but /v1/agents/chat/completions
	// is absent (404) so quickstart stays a strict facade-only surface.
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)

	quickstartCalled := false
	qsHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		quickstartCalled = true
		writeJSON(w, http.StatusCreated, map[string]string{"ok": "quickstart"})
	})
	srv := NewServer(nil, nil, nil, engine, pol, "", nil, "", map[string]string{},
		WithProxyQuickstart(qsHandler),
		WithQuickstartEnabled(true),
	)
	r := srv.Routes()

	// Host-root facade still serves chat.
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/chat/completions", strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusCreated, rec.Code)
	assert.True(t, quickstartCalled)

	// Relocated tenant agent chat path is NOT mounted.
	req = httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/agents/chat/completions", strings.NewReader(`{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusNotFound, rec.Code)
}

func TestQuickstartRoutingDisabledKeepsTenantChatPath(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)

	srv := NewServer(nil, nil, nil, engine, pol, "", nil, "", map[string]string{"tenant-secret": "default"})
	r := srv.Routes()

	// Without auth, tenant middleware still protects /v1/chat/completions.
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/chat/completions", strings.NewReader(`{`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)

	// With tenant auth, request reaches existing handler path.
	req = httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/chat/completions", strings.NewReader(`{`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer tenant-secret")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestStatusEndpoint(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	store, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	srv := NewServer(nil, store, nil, engine, pol, "", nil, "", map[string]string{"k": "default"})
	r := srv.Routes()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/status", nil)
	req.Header.Set("Authorization", "Bearer k")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	var out map[string]interface{}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&out))
	assert.Equal(t, "ok", out["status"])
	assert.NotNil(t, out["evidence_count_today"])
	assert.NotNil(t, out["cost_today"])
	assert.Contains(t, out, "pending_memory_reviews")
	assert.Contains(t, out, "blocked_count")
	assert.Contains(t, out, "error_rate")
	assert.NotContains(t, out, "enforcement_mode", "no selectable posture is exposed (#442)")
	assert.Equal(t, "default", out["tenant_id"])
}

func TestStatusEndpoint_ActiveRunsFromTracker(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	store, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	tracker := &agent.ActiveRunTracker{}
	tracker.Increment("acme")
	tracker.Increment("acme")

	apiKeys := map[string]string{"k": "default", "k-acme": "acme"}
	srv := NewServer(nil, store, nil, engine, pol, "", nil, "", apiKeys, WithActiveRunTracker(tracker))
	r := srv.Routes()

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/status", nil)
	req.Header.Set("Authorization", "Bearer k-acme")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	var out map[string]interface{}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&out))
	assert.Equal(t, "ok", out["status"])
	assert.Equal(t, float64(2), out["active_runs"], "active_runs must reflect tracker count for tenant")

	req = httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/status", nil)
	req.Header.Set("Authorization", "Bearer k")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&out))
	assert.Equal(t, float64(0), out["active_runs"], "default tenant has no runs")
}

func TestStatusEndpoint_IncludesMetricsDroppedEvents(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	store, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	collector := metrics.NewCollector(store)
	collector.Close() // stop consumer to force backpressure drops
	for i := 0; i < 1200; i++ {
		collector.Record(metrics.GatewayEvent{Timestamp: time.Now().UTC(), AgentName: "app"})
	}

	srv := NewServer(nil, store, nil, engine, pol, "", nil, "", map[string]string{"k": "default"}, WithMetricsCollector(collector))
	r := srv.Routes()

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/status", nil)
	req.Header.Set("Authorization", "Bearer k")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)

	var out map[string]interface{}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&out))
	assert.Contains(t, out, "metrics_events_dropped")
	assert.Greater(t, out["metrics_events_dropped"].(float64), float64(0))
}

func TestCostsAndBudgetEndpoints(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	store, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	srv := NewServer(nil, store, nil, engine, pol, "", nil, "", map[string]string{"k": "default"})
	r := srv.Routes()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/costs", nil)
	req.Header.Set("Authorization", "Bearer k")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	var out map[string]interface{}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&out))
	assert.Equal(t, "default", out["tenant_id"])

	req = httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/costs/budget", nil)
	req.Header.Set("Authorization", "Bearer k")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
}

func TestTriggersListAndHistory(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	store, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	srv := NewServer(nil, store, nil, engine, pol, "", nil, "", map[string]string{"k": "default"})
	r := srv.Routes()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/triggers", nil)
	req.Header.Set("Authorization", "Bearer k")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	var out map[string]interface{}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&out))
	assert.NotNil(t, out["triggers"])

	req = httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/triggers/some-webhook/history", nil)
	req.Header.Set("Authorization", "Bearer k")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&out))
	assert.NotNil(t, out["entries"])
}

func TestPlansPendingDisabled(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	store, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	srv := NewServer(nil, store, nil, engine, pol, "", nil, "", map[string]string{"k": "default"})
	r := srv.Routes()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/plans/pending", nil)
	req.Header.Set("Authorization", "Bearer k")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
}

func TestPlansPendingAndGetWithStore(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	store, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	db, err := sql.Open("sqlite3", ":memory:")
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	planStore, err := agent.NewPlanReviewStore(db)
	require.NoError(t, err)

	srv := NewServer(nil, store, nil, engine, pol, "", nil, "", map[string]string{"k": "default"},
		WithPlanReviewStore(planStore))
	r := srv.Routes()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/plans/pending", nil)
	req.Header.Set("Authorization", "Bearer k")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	var out map[string]interface{}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&out))
	// plans may be nil (empty) or empty slice
	_, hasPlans := out["plans"]
	assert.True(t, hasPlans)

	req = httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/plans/nonexistent-id", nil)
	req.Header.Set("Authorization", "Bearer k")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusNotFound, rec.Code)
}

func TestPlanApproveSuccess(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	store, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	db, err := sql.Open("sqlite3", ":memory:")
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	planStore, err := agent.NewPlanReviewStore(db)
	require.NoError(t, err)
	plan := agent.GenerateExecutionPlan("corr1", "default", "agent1", "gpt-4", 0, nil, 0, "allow", "", "", 30)
	err = planStore.Save(context.Background(), plan)
	require.NoError(t, err)

	srv := NewServer(nil, store, nil, engine, pol, "", nil, "admin-secret", map[string]string{"k": "default"},
		WithPlanReviewStore(planStore))
	r := srv.Routes()
	body := `{"reviewed_by":"reviewer@test"}`
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/plans/"+plan.ID+"/approve", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Talon-Admin-Key", "admin-secret")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	var out map[string]string
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&out))
	assert.Equal(t, "approved", out["status"])
}

func TestPlanApproveMissingID(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	store, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	db, err := sql.Open("sqlite3", ":memory:")
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	planStore, err := agent.NewPlanReviewStore(db)
	require.NoError(t, err)
	srv := NewServer(nil, store, nil, engine, pol, "", nil, "admin-secret", map[string]string{"k": "default"},
		WithPlanReviewStore(planStore))
	r := srv.Routes()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/plans//approve", strings.NewReader(`{"reviewed_by":"x"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Talon-Admin-Key", "admin-secret")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestPlanRejectSuccess(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	store, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	db, err := sql.Open("sqlite3", ":memory:")
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	planStore, err := agent.NewPlanReviewStore(db)
	require.NoError(t, err)
	plan := agent.GenerateExecutionPlan("corr2", "default", "agent1", "gpt-4", 0, nil, 0, "allow", "", "", 30)
	require.NoError(t, planStore.Save(context.Background(), plan))
	srv := NewServer(nil, store, nil, engine, pol, "", nil, "admin-secret", map[string]string{"k": "default"},
		WithPlanReviewStore(planStore))
	r := srv.Routes()
	body := `{"reviewed_by":"admin","reason":"too expensive"}`
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/plans/"+plan.ID+"/reject", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Talon-Admin-Key", "admin-secret")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	var out map[string]string
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&out))
	assert.Equal(t, "rejected", out["status"])
}

func TestPlanRejectMissingID(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	store, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	db, err := sql.Open("sqlite3", ":memory:")
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	planStore, err := agent.NewPlanReviewStore(db)
	require.NoError(t, err)
	srv := NewServer(nil, store, nil, engine, pol, "", nil, "admin-secret", map[string]string{"k": "default"},
		WithPlanReviewStore(planStore))
	r := srv.Routes()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/plans//reject", strings.NewReader(`{"reviewed_by":"x","reason":"y"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Talon-Admin-Key", "admin-secret")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestPlanModifySuccess(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	store, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	db, err := sql.Open("sqlite3", ":memory:")
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	planStore, err := agent.NewPlanReviewStore(db)
	require.NoError(t, err)
	plan := agent.GenerateExecutionPlan("corr3", "default", "agent1", "gpt-4", 0, nil, 0, "allow", "", "", 30)
	require.NoError(t, planStore.Save(context.Background(), plan))
	srv := NewServer(nil, store, nil, engine, pol, "", nil, "admin-secret", map[string]string{"k": "default"},
		WithPlanReviewStore(planStore))
	r := srv.Routes()
	body := `{"reviewed_by":"admin","annotations":[{"type":"comment","content":"use cheaper model"}]}`
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/plans/"+plan.ID+"/modify", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Talon-Admin-Key", "admin-secret")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	var out map[string]string
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&out))
	assert.Equal(t, "modified", out["status"])
}

// TestPlanApproveRejectModify_NonexistentPlanReturns404 ensures approve/reject/modify
// with a nonexistent plan ID return 404 (not 409) so clients can distinguish not-found from not-pending.
func TestPlanApproveRejectModify_NonexistentPlanReturns404(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	store, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	db, err := sql.Open("sqlite3", ":memory:")
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	planStore, err := agent.NewPlanReviewStore(db)
	require.NoError(t, err)
	srv := NewServer(nil, store, nil, engine, pol, "", nil, "admin-secret", map[string]string{"k": "default"},
		WithPlanReviewStore(planStore))
	r := srv.Routes()
	nonexistentID := "plan_nonexistent_404_test"
	key := "X-Talon-Admin-Key"
	apiKey := "admin-secret"

	// Approve nonexistent plan -> 404
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/plans/"+nonexistentID+"/approve", strings.NewReader(`{"reviewed_by":"u"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(key, apiKey)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusNotFound, rec.Code, "approve nonexistent plan must return 404")
	var errResp map[string]string
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&errResp))
	assert.Equal(t, "not_found", errResp["error"])

	// Reject nonexistent plan -> 404
	req = httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/plans/"+nonexistentID+"/reject", strings.NewReader(`{"reviewed_by":"u","reason":"x"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(key, apiKey)
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusNotFound, rec.Code, "reject nonexistent plan must return 404")
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&errResp))
	assert.Equal(t, "not_found", errResp["error"])

	// Modify nonexistent plan -> 404
	req = httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/plans/"+nonexistentID+"/modify", strings.NewReader(`{"reviewed_by":"u","annotations":[]}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(key, apiKey)
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusNotFound, rec.Code, "modify nonexistent plan must return 404")
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&errResp))
	assert.Equal(t, "not_found", errResp["error"])
}

// TestPlanApproveRejectModify_AlreadyReviewedReturns409 ensures approve/reject/modify
// when the plan is already reviewed (e.g. already approved) return 409 conflict.
func TestPlanApproveRejectModify_AlreadyReviewedReturns409(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	store, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	db, err := sql.Open("sqlite3", ":memory:")
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	planStore, err := agent.NewPlanReviewStore(db)
	require.NoError(t, err)
	plan := agent.GenerateExecutionPlan("corr_409", "default", "agent1", "gpt-4", 0, nil, 0, "allow", "", "", 30)
	require.NoError(t, planStore.Save(context.Background(), plan))
	require.NoError(t, planStore.Approve(context.Background(), plan.ID, "default", "reviewer@test"))

	srv := NewServer(nil, store, nil, engine, pol, "", nil, "admin-secret", map[string]string{"k": "default"},
		WithPlanReviewStore(planStore))
	r := srv.Routes()
	key := "X-Talon-Admin-Key"
	apiKey := "admin-secret"

	// Second approve -> 409
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/plans/"+plan.ID+"/approve", strings.NewReader(`{"reviewed_by":"other"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(key, apiKey)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusConflict, rec.Code, "approve already-approved plan must return 409")
	var errResp map[string]string
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&errResp))
	assert.Equal(t, "conflict", errResp["error"])
	assert.Contains(t, errResp["message"], "not pending")

	// Reject already-approved plan -> 409
	req = httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/plans/"+plan.ID+"/reject", strings.NewReader(`{"reviewed_by":"u","reason":"x"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(key, apiKey)
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusConflict, rec.Code)
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&errResp))
	assert.Equal(t, "conflict", errResp["error"])

	// Modify already-approved plan -> 409
	req = httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/plans/"+plan.ID+"/modify", strings.NewReader(`{"reviewed_by":"u","annotations":[]}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(key, apiKey)
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusConflict, rec.Code)
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&errResp))
	assert.Equal(t, "conflict", errResp["error"])
}

func TestEvidenceExportInvalidFormat(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	store, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	srv := NewServer(nil, store, nil, engine, pol, "", nil, "", map[string]string{"k": "default"})
	r := srv.Routes()
	body := `{"tenant_id":"default","format":"xml"}`
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/evidence/export", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer k")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestMemoryApproveInvalidJSON(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	evStore, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = evStore.Close() })
	memStore, err := memory.NewStore(dir + "/mem.db")
	require.NoError(t, err)
	t.Cleanup(func() { _ = memStore.Close() })
	srv := NewServer(nil, evStore, nil, engine, pol, "", nil, "admin-secret", map[string]string{"k": "default"},
		WithMemoryStore(memStore))
	r := srv.Routes()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/memory/agent1/approve", strings.NewReader(`{`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Talon-Admin-Key", "admin-secret")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestMemoryReviewMissingAgentID(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	evStore, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = evStore.Close() })
	memStore, err := memory.NewStore(dir + "/mem.db")
	require.NoError(t, err)
	t.Cleanup(func() { _ = memStore.Close() })
	srv := NewServer(nil, evStore, nil, engine, pol, "", nil, "", map[string]string{"k": "default"},
		WithMemoryStore(memStore))
	r := srv.Routes()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/memory//review", nil)
	req.Header.Set("Authorization", "Bearer k")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestPoliciesList(t *testing.T) {
	pol := minimalPolicy()
	pol.Hash = "abc"
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	store, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	srv := NewServer(nil, store, nil, engine, pol, "", nil, "admin-secret", map[string]string{"k": "default"})
	r := srv.Routes()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/policies", nil)
	req.Header.Set("X-Talon-Admin-Key", "admin-secret")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	var out map[string]interface{}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&out))
	assert.Equal(t, "abc", out["hash"])
}

func TestPoliciesEvaluate(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	store, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	srv := NewServer(nil, store, nil, engine, pol, "", nil, "admin-secret", map[string]string{"k": "default"})
	r := srv.Routes()
	body := `{"input":{"agent_id":"test","tool":"search"}}`
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/policies/evaluate", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Talon-Admin-Key", "admin-secret")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	var out map[string]interface{}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&out))
	assert.NotNil(t, out)
}

func TestPoliciesEvaluateInvalidJSON(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	store, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	srv := NewServer(nil, store, nil, engine, pol, "", nil, "admin-secret", map[string]string{"k": "default"})
	r := srv.Routes()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/policies/evaluate", strings.NewReader(`{`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Talon-Admin-Key", "admin-secret")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestMemoryListDisabled(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	store, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	srv := NewServer(nil, store, nil, engine, pol, "", nil, "", map[string]string{"k": "default"})
	r := srv.Routes()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/memory?agent_id=a1", nil)
	req.Header.Set("Authorization", "Bearer k")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
}

func TestMemoryListWithStore(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	evStore, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = evStore.Close() })
	memStore, err := memory.NewStore(dir + "/mem.db")
	require.NoError(t, err)
	t.Cleanup(func() { _ = memStore.Close() })

	srv := NewServer(nil, evStore, nil, engine, pol, "", nil, "", map[string]string{"k": "default"},
		WithMemoryStore(memStore))
	r := srv.Routes()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/memory?agent_id=agent1&limit=10", nil)
	req.Header.Set("Authorization", "Bearer k")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	var out map[string]interface{}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&out))
	_, hasEntries := out["entries"]
	assert.True(t, hasEntries)
}

func TestSecretsList(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	evStore, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = evStore.Close() })
	secretsStore, err := secrets.NewSecretStore(dir+"/secrets.db", testutil.TestEncryptionKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = secretsStore.Close() })

	srv := NewServer(nil, evStore, nil, engine, pol, "", secretsStore, "admin-secret", map[string]string{"k": "default"})
	r := srv.Routes()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/secrets", nil)
	req.Header.Set("X-Talon-Admin-Key", "admin-secret")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	var out map[string]interface{}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&out))
	_, hasSecrets := out["secrets"]
	assert.True(t, hasSecrets)
}

func TestSecretsAudit(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	evStore, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = evStore.Close() })
	secretsStore, err := secrets.NewSecretStore(dir+"/secrets.db", testutil.TestEncryptionKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = secretsStore.Close() })
	srv := NewServer(nil, evStore, nil, engine, pol, "", secretsStore, "admin-secret", map[string]string{"k": "default"})
	r := srv.Routes()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/secrets/audit?limit=10", nil)
	req.Header.Set("X-Talon-Admin-Key", "admin-secret")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	var out map[string]interface{}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&out))
	_, hasAudit := out["audit"]
	assert.True(t, hasAudit)
}

// TestSecretsAuditTenantIsolation ensures GET /v1/secrets/audit only returns records for the authenticated tenant.
func TestSecretsAuditTenantIsolation(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	evStore, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = evStore.Close() })
	secretsStore, err := secrets.NewSecretStore(dir+"/secrets.db", testutil.TestEncryptionKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = secretsStore.Close() })

	ctx := context.Background()
	acl := secrets.ACL{Tenants: []string{"*"}, Agents: []string{"*"}}
	require.NoError(t, secretsStore.Set(ctx, "audit-key", []byte("secret"), acl))
	_, _ = secretsStore.Get(ctx, "audit-key", "acme", "agent1")
	_, _ = secretsStore.Get(ctx, "audit-key", "other", "agent2")

	apiKeys := map[string]string{"key-acme": "acme", "key-other": "other"}
	srv := NewServer(nil, evStore, nil, engine, pol, "", secretsStore, "admin-secret", apiKeys)
	r := srv.Routes()

	// The audit is an administrative read: no agent key opens it, its own
	// tenant's included.
	reqKey := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/secrets/audit?limit=50", nil)
	reqKey.Header.Set("Authorization", "Bearer key-acme")
	recKey := httptest.NewRecorder()
	r.ServeHTTP(recKey, reqKey)
	require.Equal(t, http.StatusUnauthorized, recKey.Code)

	// The admin names the tenant and gets only that tenant's records.
	reqAcme := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/secrets/audit?limit=50&tenant_id=acme", nil)
	reqAcme.Header.Set("X-Talon-Admin-Key", "admin-secret")
	recAcme := httptest.NewRecorder()
	r.ServeHTTP(recAcme, reqAcme)
	require.Equal(t, http.StatusOK, recAcme.Code)
	var outAcme struct {
		Audit []struct {
			TenantID string `json:"tenant_id"`
		} `json:"audit"`
	}
	require.NoError(t, json.NewDecoder(recAcme.Body).Decode(&outAcme))
	require.NotEmpty(t, outAcme.Audit)
	for _, r := range outAcme.Audit {
		assert.Equal(t, "acme", r.TenantID, "tenant_id=acme must only show acme audit records")
	}

	reqOther := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/secrets/audit?limit=50&tenant_id=other", nil)
	reqOther.Header.Set("X-Talon-Admin-Key", "admin-secret")
	recOther := httptest.NewRecorder()
	r.ServeHTTP(recOther, reqOther)
	require.Equal(t, http.StatusOK, recOther.Code)
	var outOther struct {
		Audit []struct {
			TenantID string `json:"tenant_id"`
		} `json:"audit"`
	}
	require.NoError(t, json.NewDecoder(recOther.Body).Decode(&outOther))
	require.NotEmpty(t, outOther.Audit)
	for _, r := range outOther.Audit {
		assert.Equal(t, "other", r.TenantID, "tenant_id=other must only show other audit records")
	}
}

func TestMemorySearchMissingParams(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	evStore, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = evStore.Close() })
	memStore, err := memory.NewStore(dir + "/mem.db")
	require.NoError(t, err)
	t.Cleanup(func() { _ = memStore.Close() })
	srv := NewServer(nil, evStore, nil, engine, pol, "", nil, "", map[string]string{"k": "default"},
		WithMemoryStore(memStore))
	r := srv.Routes()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/memory/search?agent_id=a1", nil)
	req.Header.Set("Authorization", "Bearer k")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestMemorySearchWithStore(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	evStore, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = evStore.Close() })
	memStore, err := memory.NewStore(dir + "/mem.db")
	require.NoError(t, err)
	t.Cleanup(func() { _ = memStore.Close() })
	srv := NewServer(nil, evStore, nil, engine, pol, "", nil, "", map[string]string{"k": "default"},
		WithMemoryStore(memStore))
	r := srv.Routes()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/memory/search?agent_id=a1&q=test&limit=5", nil)
	req.Header.Set("Authorization", "Bearer k")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	var out map[string]interface{}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&out))
	_, hasEntries := out["entries"]
	assert.True(t, hasEntries)
}

func TestMemoryReviewAndApproveWithStore(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	evStore, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = evStore.Close() })
	memStore, err := memory.NewStore(dir + "/mem.db")
	require.NoError(t, err)
	t.Cleanup(func() { _ = memStore.Close() })
	srv := NewServer(nil, evStore, nil, engine, pol, "", nil, "admin-secret", map[string]string{"k": "default"},
		WithMemoryStore(memStore))
	r := srv.Routes()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/memory/agent1/review?limit=10", nil)
	req.Header.Set("X-Talon-Admin-Key", "admin-secret")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	body := `{"entry_id":"mem_123","review_status":"approved"}`
	req = httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/memory/agent1/approve", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Talon-Admin-Key", "admin-secret")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	// May be 200 or 404 depending on whether entry exists
	assert.True(t, rec.Code == http.StatusOK || rec.Code == http.StatusNotFound)
}

func TestMemoryGetWithStore(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	evStore, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = evStore.Close() })
	memStore, err := memory.NewStore(dir + "/mem.db")
	require.NoError(t, err)
	t.Cleanup(func() { _ = memStore.Close() })
	srv := NewServer(nil, evStore, nil, engine, pol, "", nil, "", map[string]string{"k": "default"},
		WithMemoryStore(memStore))
	r := srv.Routes()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/memory/nonexistent-id", nil)
	req.Header.Set("Authorization", "Bearer k")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusNotFound, rec.Code)
}

func TestMemoryAsOfWithStore(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	evStore, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = evStore.Close() })
	memStore, err := memory.NewStore(dir + "/mem.db")
	require.NoError(t, err)
	t.Cleanup(func() { _ = memStore.Close() })
	ctx := context.Background()
	require.NoError(t, memStore.Write(ctx, &memory.Entry{
		TenantID: "default", AgentID: "agent1", Category: memory.CategoryDomainKnowledge,
		Title: "AsOf test", Content: "content", EvidenceID: "req_1", SourceType: memory.SourceAgentRun,
	}))
	srv := NewServer(nil, evStore, nil, engine, pol, "", nil, "", map[string]string{"k": "default"},
		WithMemoryStore(memStore))
	r := srv.Routes()
	asOf := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/memory/as-of?agent_id=agent1&as_of="+asOf+"&limit=10", nil)
	req.Header.Set("Authorization", "Bearer k")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	var out map[string]interface{}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&out))
	entries, _ := out["entries"].([]interface{})
	assert.GreaterOrEqual(t, len(entries), 1)
}

func TestMemoryAsOfBadRequest(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	evStore, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = evStore.Close() })
	memStore, err := memory.NewStore(dir + "/mem.db")
	require.NoError(t, err)
	t.Cleanup(func() { _ = memStore.Close() })
	srv := NewServer(nil, evStore, nil, engine, pol, "", nil, "", map[string]string{"k": "default"},
		WithMemoryStore(memStore))
	r := srv.Routes()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/memory/as-of?agent_id=agent1", nil)
	req.Header.Set("Authorization", "Bearer k")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestPlanGetSuccess(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	store, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	db, err := sql.Open("sqlite3", ":memory:")
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	planStore, err := agent.NewPlanReviewStore(db)
	require.NoError(t, err)
	plan := agent.GenerateExecutionPlan("corr4", "default", "agent1", "gpt-4", 0, nil, 0, "allow", "", "", 30)
	require.NoError(t, planStore.Save(context.Background(), plan))
	srv := NewServer(nil, store, nil, engine, pol, "", nil, "", map[string]string{"k": "default"},
		WithPlanReviewStore(planStore))
	r := srv.Routes()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/plans/"+plan.ID, nil)
	req.Header.Set("Authorization", "Bearer k")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	var out map[string]interface{}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&out))
	assert.Equal(t, plan.ID, out["id"])
}

// TestPlanCrossTenantAccess ensures plan Get/Approve/Reject/Modify are scoped by tenant:
// a user from one tenant cannot read or mutate another tenant's plans.
func TestPlanCrossTenantAccess(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	evidenceStore, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = evidenceStore.Close() })
	db, err := sql.Open("sqlite3", ":memory:")
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	planStore, err := agent.NewPlanReviewStore(db)
	require.NoError(t, err)
	acmePlan := agent.GenerateExecutionPlan("corr_cross", "acme", "agent1", "gpt-4", 0, nil, 0, "allow", "", "", 30)
	require.NoError(t, planStore.Save(context.Background(), acmePlan))

	// key_acme -> tenant acme, key_globex -> tenant globex
	apiKeys := map[string]string{"key_acme": "acme", "key_globex": "globex"}
	srv := NewServer(nil, evidenceStore, nil, engine, pol, "", nil, "admin-secret", apiKeys, WithPlanReviewStore(planStore))
	r := srv.Routes()

	// Globex user cannot GET acme's plan -> 404
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/plans/"+acmePlan.ID, nil)
	req.Header.Set("Authorization", "Bearer key_globex")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusNotFound, rec.Code, "GET plan from other tenant must return 404")

	// Acme user can GET acme's plan -> 200
	req = httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/plans/"+acmePlan.ID, nil)
	req.Header.Set("Authorization", "Bearer key_acme")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	var out map[string]interface{}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&out))
	assert.Equal(t, acmePlan.ID, out["id"])

	// Globex user cannot APPROVE acme's plan -> 401: a decision takes the admin key
	req = httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/plans/"+acmePlan.ID+"/approve", strings.NewReader(`{"reviewed_by":"attacker"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer key_globex")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusUnauthorized, rec.Code, "an agent key must not approve a plan")
	// Plan still pending for acme
	got, err := planStore.Get(context.Background(), acmePlan.ID, "acme")
	require.NoError(t, err)
	assert.Equal(t, "pending", string(got.Status))

	// Globex user cannot REJECT acme's plan -> 401
	req = httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/plans/"+acmePlan.ID+"/reject", strings.NewReader(`{"reviewed_by":"attacker","reason":"x"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer key_globex")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	got, err = planStore.Get(context.Background(), acmePlan.ID, "acme")
	require.NoError(t, err)
	assert.Equal(t, "pending", string(got.Status))

	// Globex user cannot MODIFY acme's plan -> 401
	req = httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/plans/"+acmePlan.ID+"/modify", strings.NewReader(`{"reviewed_by":"attacker","annotations":[]}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer key_globex")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	got, err = planStore.Get(context.Background(), acmePlan.ID, "acme")
	require.NoError(t, err)
	assert.Equal(t, "pending", string(got.Status))
}

// TestRoutes_NoLegacyDashboardRoutes is the static route guard for the
// legacy dashboard cutover (#533/#534): the embedded governance dashboard
// (/, /dashboard), the gateway dashboard page (/gateway/dashboard) and every
// dashboard-only /v1/dashboard/* endpoint are gone from the route table, and
// a request to any of them is a plain 404 — never HTML, never a redirect to a
// console that does not exist yet.
func TestRoutes_NoLegacyDashboardRoutes(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	collector := metrics.NewCollector(nil)
	t.Cleanup(collector.Close)
	srv := NewServer(nil, nil, nil, engine, pol, "", nil, "admin-secret", map[string]string{"k": "default"},
		WithMetricsCollector(collector))
	r := srv.Routes()

	legacyPattern := regexp.MustCompile(`(^/$)|(^/dashboard)|(^/gateway/dashboard)|(^/v1/dashboard/)`)
	routes, ok := r.(chi.Routes)
	require.True(t, ok, "Routes() must return the chi router so the route table can be walked")
	var registered []string
	require.NoError(t, chi.Walk(routes, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		registered = append(registered, method+" "+route)
		if legacyPattern.MatchString(route) {
			t.Errorf("legacy dashboard route still registered: %s %s", method, route)
		}
		return nil
	}))
	require.NotEmpty(t, registered)
	assert.Contains(t, registered, "GET /api/v1/metrics", "the machine-readable metrics API must stay mounted")

	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/"},
		{http.MethodHead, "/"},
		{http.MethodGet, "/dashboard"},
		{http.MethodHead, "/dashboard"},
		{http.MethodGet, "/gateway/dashboard"},
		{http.MethodGet, "/v1/dashboard/tenants-summary"},
		{http.MethodGet, "/v1/dashboard/denials-by-reason"},
		{http.MethodGet, "/v1/dashboard/governance-alerts"},
		{http.MethodGet, "/v1/dashboard/audit-pack"},
		{http.MethodGet, "/v1/dashboard/review-history"},
		{http.MethodGet, "/v1/dashboard/agent-health"},
		{http.MethodGet, "/v1/dashboard/drift-signals"},
	} {
		for _, withKey := range []bool{false, true} {
			req := httptest.NewRequestWithContext(context.Background(), tc.method, tc.path, nil)
			if withKey {
				req.Header.Set("X-Talon-Admin-Key", "admin-secret")
			}
			rec := httptest.NewRecorder()
			r.ServeHTTP(rec, req)
			assert.Equal(t, http.StatusNotFound, rec.Code, "%s %s (admin key: %v)", tc.method, tc.path, withKey)
			assert.NotContains(t, rec.Header().Get("Content-Type"), "text/html", "%s %s must not serve HTML", tc.method, tc.path)
			assert.Empty(t, rec.Header().Get("Location"), "%s %s must not redirect", tc.method, tc.path)
			assert.NotContains(t, rec.Body.String(), "<html", "%s %s must not serve a page", tc.method, tc.path)
		}
	}
}

func TestEvidenceGetAndVerify(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	store, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	srv := NewServer(nil, store, nil, engine, pol, "", nil, "", map[string]string{"k": "default"})
	r := srv.Routes()
	// Get non-existent id -> 404
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/evidence/nonexistent", nil)
	req.Header.Set("Authorization", "Bearer k")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusNotFound, rec.Code)
	// Verify non-existent id -> internal error or not found depending on store impl
	req = httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/evidence/nonexistent/verify", nil)
	req.Header.Set("Authorization", "Bearer k")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	// Store may return 404 or 500; either exercises the handler
	assert.True(t, rec.Code == http.StatusNotFound || rec.Code == http.StatusInternalServerError)
}

func TestEvidenceTimelineMissingParam(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	store, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	srv := NewServer(nil, store, nil, engine, pol, "", nil, "", map[string]string{"k": "default"})
	r := srv.Routes()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/evidence/timeline", nil)
	req.Header.Set("Authorization", "Bearer k")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestEvidenceExportInvalidJSON(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	store, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	srv := NewServer(nil, store, nil, engine, pol, "", nil, "", map[string]string{"k": "default"})
	r := srv.Routes()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/evidence/export", strings.NewReader(`{`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer k")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestEvidenceExport(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	store, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	srv := NewServer(nil, store, nil, engine, pol, "", nil, "", map[string]string{"k": "default"})
	r := srv.Routes()
	body := `{"tenant_id":"default","format":"json","limit":10}`
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/evidence/export", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer k")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	var arr []interface{}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&arr))
	assert.NotNil(t, arr)
	// CSV path
	body = `{"tenant_id":"default","format":"csv"}`
	req = httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/evidence/export", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer k")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "text/csv; charset=utf-8", rec.Header().Get("Content-Type"))
}

func TestCostsExport_IncludesDeniedRowsAndProvider(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	store, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	ev := &evidence.Evidence{
		ID:             "gw_cost_export_1",
		CorrelationID:  "corr_cost_export_1",
		Timestamp:      time.Now().UTC(),
		TenantID:       "default",
		AgentID:        "support-slack-bot",
		InvocationType: "gateway",
		PolicyDecision: evidence.PolicyDecision{
			Allowed: false,
			Action:  "deny",
			Reasons: []string{"budget_exceeded: daily limit"},
		},
		Classification: evidence.Classification{},
		Execution: evidence.Execution{
			ModelUsed:     "gpt-4o-mini",
			Cost:          0,
			EstimatedCost: 0.02,
			Tokens:        evidence.TokenUsage{},
		},
		RoutingDecision: &evidence.RoutingDecision{
			SelectedProvider: "openai",
			SelectedModel:    "gpt-4o-mini",
		},
		AuditTrail: evidence.AuditTrail{},
		Compliance: evidence.Compliance{},
	}
	require.NoError(t, store.Store(context.Background(), ev))

	srv := NewServer(nil, store, nil, engine, pol, "", nil, "", map[string]string{"k": "default"})
	r := srv.Routes()

	// JSON path
	body := `{"tenant_id":"default","agent_id":"support-slack-bot","format":"json","limit":10}`
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/costs/export", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer k")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	var rows []map[string]interface{}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&rows))
	require.Len(t, rows, 1)
	assert.Equal(t, "gw_cost_export_1", rows[0]["id"])
	assert.Equal(t, "openai", rows[0]["provider"])
	assert.Equal(t, "deny", rows[0]["policy_action"])

	// CSV path
	body = `{"tenant_id":"default","agent_id":"support-slack-bot","format":"csv","limit":10}`
	req = httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/costs/export", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer k")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "text/csv; charset=utf-8", rec.Header().Get("Content-Type"))
	assert.Contains(t, rec.Body.String(), "evidence_id,tenant_id,agent_id")
	assert.Contains(t, rec.Body.String(), "budget_exceeded")
}

func TestEvidenceGetAndVerifySuccess(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	store, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	ev := &evidence.Evidence{
		ID:             "ev_test_1",
		CorrelationID:  "corr_1",
		Timestamp:      time.Now().UTC(),
		TenantID:       "default",
		AgentID:        "agent1",
		InvocationType: "test",
		PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow", PolicyVersion: "v1"},
		Execution:      evidence.Execution{},
		AuditTrail:     evidence.AuditTrail{},
	}
	err = store.Store(context.Background(), ev)
	require.NoError(t, err)

	srv := NewServer(nil, store, nil, engine, pol, "", nil, "", map[string]string{"k": "default"})
	r := srv.Routes()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/evidence/ev_test_1", nil)
	req.Header.Set("Authorization", "Bearer k")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	req = httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/evidence/ev_test_1/verify", nil)
	req.Header.Set("Authorization", "Bearer k")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	var out map[string]interface{}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&out))
	assert.True(t, out["valid"].(bool))

	// Timeline with stored id
	req = httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/evidence/timeline?around=ev_test_1&before=2&after=2", nil)
	req.Header.Set("Authorization", "Bearer k")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
}

// TestEvidenceGetVerifyTimelineTenantIsolation ensures GET /v1/evidence/<id>, verify, and timeline
// return 404 when the evidence belongs to another tenant (cross-tenant data leak prevention).
func TestEvidenceGetVerifyTimelineTenantIsolation(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	store, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	// Evidence for tenant "acme"
	ev := &evidence.Evidence{
		ID:             "ev_acme_1",
		CorrelationID:  "corr_acme",
		Timestamp:      time.Now().UTC(),
		TenantID:       "acme",
		AgentID:        "agent1",
		InvocationType: "test",
		PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow", PolicyVersion: "v1"},
		Execution:      evidence.Execution{},
		AuditTrail:     evidence.AuditTrail{},
	}
	err = store.Store(context.Background(), ev)
	require.NoError(t, err)

	// API key "k" maps to tenant "default", not "acme"
	srv := NewServer(nil, store, nil, engine, pol, "", nil, "", map[string]string{"k": "default"})
	r := srv.Routes()

	// GET with default tenant must not return acme's evidence
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/evidence/ev_acme_1", nil)
	req.Header.Set("Authorization", "Bearer k")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusNotFound, rec.Code, "GET must return 404 for other tenant's evidence")

	// Verify with default tenant must not reveal acme's evidence
	req = httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/evidence/ev_acme_1/verify", nil)
	req.Header.Set("Authorization", "Bearer k")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusNotFound, rec.Code, "verify must return 404 for other tenant's evidence")

	// Timeline around acme's id with default tenant must return 404
	req = httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/evidence/timeline?around=ev_acme_1&before=2&after=2", nil)
	req.Header.Set("Authorization", "Bearer k")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusNotFound, rec.Code, "timeline must return 404 when around id belongs to other tenant")
}

// TestEvidenceTenantIsolation_SameTenantSucceeds ensures that when the key's tenant matches
// the evidence tenant, GET, verify, and timeline return 200 and correct data.
func TestEvidenceTenantIsolation_SameTenantSucceeds(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	store, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	ev := &evidence.Evidence{
		ID:             "ev_acme_2",
		CorrelationID:  "corr_acme_2",
		Timestamp:      time.Now().UTC(),
		TenantID:       "acme",
		AgentID:        "agent1",
		InvocationType: "test",
		PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow", PolicyVersion: "v1"},
		Execution:      evidence.Execution{},
		AuditTrail:     evidence.AuditTrail{},
	}
	err = store.Store(context.Background(), ev)
	require.NoError(t, err)

	// Key "k_acme" maps to tenant "acme"
	srv := NewServer(nil, store, nil, engine, pol, "", nil, "", map[string]string{"k_acme": "acme"})
	r := srv.Routes()

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/evidence/ev_acme_2", nil)
	req.Header.Set("Authorization", "Bearer k_acme")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, "GET must succeed for same-tenant evidence")
	var got map[string]interface{}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&got))
	assert.Equal(t, "acme", got["tenant_id"], "response must be acme's evidence")

	req = httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/evidence/ev_acme_2/verify", nil)
	req.Header.Set("Authorization", "Bearer k_acme")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&got))
	assert.True(t, got["valid"].(bool))

	req = httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/evidence/timeline?around=ev_acme_2&before=1&after=1", nil)
	req.Header.Set("Authorization", "Bearer k_acme")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	var timelineResp map[string]interface{}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&timelineResp))
	entries, _ := timelineResp["entries"].([]interface{})
	require.NotEmpty(t, entries, "timeline must return at least the target entry")
}

// TestEvidenceTenantIsolation_ListOnlyReturnsOwnTenant ensures GET /v1/evidence list
// returns only entries for the authenticated tenant.
func TestEvidenceTenantIsolation_ListOnlyReturnsOwnTenant(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	store, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	ctx := context.Background()
	for _, e := range []struct {
		id       string
		tenantID string
	}{
		{"ev_default_1", "default"},
		{"ev_default_2", "default"},
		{"ev_acme_1", "acme"},
		{"ev_acme_2", "acme"},
	} {
		err = store.Store(ctx, &evidence.Evidence{
			ID:             e.id,
			CorrelationID:  "c",
			Timestamp:      time.Now().UTC(),
			TenantID:       e.tenantID,
			AgentID:        "a",
			InvocationType: "test",
			PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow", PolicyVersion: "v1"},
			Execution:      evidence.Execution{},
			AuditTrail:     evidence.AuditTrail{},
		})
		require.NoError(t, err)
	}

	srv := NewServer(nil, store, nil, engine, pol, "", nil, "", map[string]string{"k_acme": "acme", "k_default": "default"})
	r := srv.Routes()

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/evidence", nil)
	req.Header.Set("Authorization", "Bearer k_acme")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	var listResp map[string]interface{}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&listResp))
	entries, _ := listResp["entries"].([]interface{})
	require.Len(t, entries, 2, "acme must see only 2 acme entries")
	for _, e := range entries {
		ent := e.(map[string]interface{})
		assert.Equal(t, "acme", ent["tenant_id"], "every list entry must be acme tenant")
	}

	req = httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/evidence", nil)
	req.Header.Set("Authorization", "Bearer k_default")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&listResp))
	entries, _ = listResp["entries"].([]interface{})
	require.Len(t, entries, 2, "default must see only 2 default entries")
	for _, e := range entries {
		ent := e.(map[string]interface{})
		assert.Equal(t, "default", ent["tenant_id"], "every list entry must be default tenant")
	}
}

// TestEvidenceListQueryParams ensures GET /v1/evidence accepts tenant_id, agent_id, allowed, model, invocation_type, from, to.
func TestEvidenceListQueryParams(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	store, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	ctx := context.Background()
	now := time.Now().UTC()
	for _, e := range []struct {
		id             string
		tenantID       string
		agentID        string
		allowed        bool
		model          string
		invocationType string
	}{
		{"ev_q1", "default", "agent-a", true, "gpt-4", "test"},
		{"ev_q2", "default", "agent-a", false, "gpt-4", "test"},
		{"ev_q3", "default", "agent-b", true, "claude-3", "test"},
		{"ev_q4", "default", "agent-a", true, "gpt-4", "plan_dispatch"},
	} {
		err = store.Store(ctx, &evidence.Evidence{
			ID:             e.id,
			CorrelationID:  "c",
			Timestamp:      now,
			TenantID:       e.tenantID,
			AgentID:        e.agentID,
			InvocationType: e.invocationType,
			PolicyDecision: evidence.PolicyDecision{Allowed: e.allowed, Action: "allow", PolicyVersion: "v1"},
			Execution:      evidence.Execution{ModelUsed: e.model, Cost: 0.01},
			AuditTrail:     evidence.AuditTrail{},
		})
		require.NoError(t, err)
	}

	srv := NewServer(nil, store, nil, engine, pol, "", nil, "", map[string]string{"k": "default"})
	r := srv.Routes()

	// No filter: all 4
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/evidence?limit=10", nil)
	req.Header.Set("Authorization", "Bearer k")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	var listResp map[string]interface{}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&listResp))
	entries, _ := listResp["entries"].([]interface{})
	require.Len(t, entries, 4)

	// invocation_type=plan_dispatch: 1
	req = httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/evidence?limit=10&invocation_type=plan_dispatch", nil)
	req.Header.Set("Authorization", "Bearer k")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&listResp))
	entries, _ = listResp["entries"].([]interface{})
	require.Len(t, entries, 1)
	assert.Equal(t, "plan_dispatch", entries[0].(map[string]interface{})["invocation_type"])

	// allowed=false: 1
	req = httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/evidence?limit=10&allowed=false", nil)
	req.Header.Set("Authorization", "Bearer k")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&listResp))
	entries, _ = listResp["entries"].([]interface{})
	require.Len(t, entries, 1)
	assert.Equal(t, false, entries[0].(map[string]interface{})["allowed"])

	// model=claude-3: 1
	req = httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/evidence?limit=10&model=claude-3", nil)
	req.Header.Set("Authorization", "Bearer k")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&listResp))
	entries, _ = listResp["entries"].([]interface{})
	require.Len(t, entries, 1)
	assert.Equal(t, "claude-3", entries[0].(map[string]interface{})["model_used"])

	// agent_id=agent-b: 1
	req = httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/evidence?limit=10&agent_id=agent-b", nil)
	req.Header.Set("Authorization", "Bearer k")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&listResp))
	entries, _ = listResp["entries"].([]interface{})
	require.Len(t, entries, 1)
	assert.Equal(t, "agent-b", entries[0].(map[string]interface{})["agent_id"])
}

func TestEvidenceListIncludesPrimaryExplanationFields(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	store, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	gen := evidence.NewGenerator(store)
	_, err = gen.Generate(context.Background(), evidence.GenerateParams{
		CorrelationID:  "corr_expl_list",
		TenantID:       "default",
		AgentID:        "agent-a",
		InvocationType: "test",
		PolicyDecision: evidence.PolicyDecision{
			Allowed:       false,
			Action:        "deny",
			Reasons:       []string{"daily budget exceeded"},
			PolicyVersion: "1.0.0:sha256:abc12345",
		},
	})
	require.NoError(t, err)

	srv := NewServer(nil, store, nil, engine, pol, "", nil, "", map[string]string{"k": "default"})
	r := srv.Routes()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/evidence?limit=1", nil)
	req.Header.Set("Authorization", "Bearer k")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)

	var out map[string]interface{}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&out))
	entries, _ := out["entries"].([]interface{})
	require.Len(t, entries, 1)
	first := entries[0].(map[string]interface{})
	_, hasCode := first["primary_explanation_code"]
	_, hasReason := first["primary_explanation_reason"]
	assert.True(t, hasCode)
	assert.True(t, hasReason)
}

func TestEvidenceTraceIncludesExplanations(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	store, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	gen := evidence.NewGenerator(store)
	ev, err := gen.Generate(context.Background(), evidence.GenerateParams{
		CorrelationID:  "corr_trace_expl",
		TenantID:       "default",
		AgentID:        "agent-trace",
		InvocationType: "test",
		PolicyDecision: evidence.PolicyDecision{
			Allowed:       false,
			Action:        "deny",
			Reasons:       []string{"routing policy returned no results (fail-closed)"},
			PolicyVersion: "2.0.0:sha256:abcd1234",
		},
	})
	require.NoError(t, err)

	srv := NewServer(nil, store, nil, engine, pol, "", nil, "", map[string]string{"k": "default"})
	r := srv.Routes()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/evidence/"+ev.ID+"/trace", nil)
	req.Header.Set("Authorization", "Bearer k")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)

	var out map[string]interface{}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&out))
	evidenceObj, ok := out["evidence"].(map[string]interface{})
	require.True(t, ok)
	explanations, ok := evidenceObj["explanations"].([]interface{})
	require.True(t, ok)
	require.NotEmpty(t, explanations)
	first := explanations[0].(map[string]interface{})
	assert.NotEmpty(t, first["code"])
	assert.NotEmpty(t, first["reason"])
	assert.NotEmpty(t, first["stage"])
	assert.NotEmpty(t, first["version_identity"])
}

// TestEvidenceTenantIsolation_NonexistentIDReturns404 ensures that requesting a
// nonexistent evidence ID returns 404 (not 403) so we don't leak existence.
func TestEvidenceTenantIsolation_NonexistentIDReturns404(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	store, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	srv := NewServer(nil, store, nil, engine, pol, "", nil, "", map[string]string{"k": "default"})
	r := srv.Routes()

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/evidence/nonexistent_id_12345", nil)
	req.Header.Set("Authorization", "Bearer k")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusNotFound, rec.Code, "nonexistent ID must return 404")
	var errResp map[string]interface{}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&errResp))
	assert.Equal(t, "not_found", errResp["error"], "error body must use 'error' field per writeError")
}

// TestEvidenceTenantIsolation_ContextOverQueryParam ensures tenant comes from
// auth context; query param tenant_id is only used when context has no tenant (e.g. no auth).
func TestEvidenceTenantIsolation_ContextOverQueryParam(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	store, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	// Only default tenant has evidence
	err = store.Store(context.Background(), &evidence.Evidence{
		ID:             "ev_default_only",
		CorrelationID:  "c",
		Timestamp:      time.Now().UTC(),
		TenantID:       "default",
		AgentID:        "a",
		InvocationType: "test",
		PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow", PolicyVersion: "v1"},
		Execution:      evidence.Execution{},
		AuditTrail:     evidence.AuditTrail{},
	})
	require.NoError(t, err)

	// Key "k" -> default. Request list with ?tenant_id=acme (attempt to list acme).
	// Context wins: we must see default's list, not acme's (acme would be empty).
	srv := NewServer(nil, store, nil, engine, pol, "", nil, "", map[string]string{"k": "default"})
	r := srv.Routes()

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/evidence?tenant_id=acme", nil)
	req.Header.Set("Authorization", "Bearer k")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	var listResp map[string]interface{}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&listResp))
	entries, _ := listResp["entries"].([]interface{})
	require.Len(t, entries, 1, "context tenant is default; must not use query param to switch to acme")
	assert.Equal(t, "default", entries[0].(map[string]interface{})["tenant_id"])
}

// TestChatCompletionsErrorShape ensures /v1/chat/completions returns OpenAI-compatible
// error format: {"error": {"message": "...", "type": "...", "code": "..."}} so SDKs can parse error.message.
func TestChatCompletionsErrorShape(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	store, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	srv := NewServer(nil, store, nil, engine, pol, "", nil, "", map[string]string{"k": "default"})
	r := srv.Routes()

	var errBody struct {
		Error struct {
			Message string `json:"message"`
			Type    string `json:"type"`
			Code    string `json:"code"`
		} `json:"error"`
	}

	// Invalid JSON -> 400 with nested error
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/chat/completions", strings.NewReader(`{`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer k")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusBadRequest, rec.Code, "response: %s", rec.Body.String())
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&errBody))
	assert.Contains(t, errBody.Error.Message, "invalid JSON", "OpenAI SDKs expect error.message")
	assert.Equal(t, "invalid_request_error", errBody.Error.Type)
	assert.Equal(t, "invalid_json", errBody.Error.Code)

	// Empty messages -> 400 with nested error
	req2 := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"gpt-4","messages":[]}`))
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set("Authorization", "Bearer k")
	rec2 := httptest.NewRecorder()
	r.ServeHTTP(rec2, req2)
	assert.Equal(t, http.StatusBadRequest, rec2.Code, "response: %s", rec2.Body.String())
	require.NoError(t, json.NewDecoder(rec2.Body).Decode(&errBody), "body: %s", rec2.Body.String())
	assert.Equal(t, "no user message content in messages", errBody.Error.Message)
	assert.Equal(t, "messages_required", errBody.Error.Code)
}

// --- CoPaw handlers and helpers ---

func TestCoPawStatsNoStore(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	srv := NewServer(nil, nil, nil, engine, pol, "", nil, "admin-secret", map[string]string{"k": "default"})
	r := srv.Routes()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/copaw/stats", nil)
	req.Header.Set("X-Talon-Admin-Key", "admin-secret")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	var out map[string]interface{}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&out))
	assert.Equal(t, "ok", out["status"])
}

func TestCoPawStatsWithStore(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	store, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	srv := NewServer(nil, store, nil, engine, pol, "", nil, "admin-secret", map[string]string{"k": "default"})
	r := srv.Routes()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/copaw/stats", nil)
	req.Header.Set("X-Talon-Admin-Key", "admin-secret")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	var out map[string]interface{}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&out))
	assert.Equal(t, "ok", out["status"])
	assert.NotNil(t, out["requests_today"])
	assert.NotNil(t, out["cost_today"])
	assert.NotNil(t, out["cost_month"])
}

func TestCoPawAlertsNoStore(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	srv := NewServer(nil, nil, nil, engine, pol, "", nil, "admin-secret", map[string]string{"k": "default"})
	r := srv.Routes()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/copaw/alerts", nil)
	req.Header.Set("X-Talon-Admin-Key", "admin-secret")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	var out map[string]interface{}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&out))
	assert.Equal(t, "ok", out["status"])
	alerts, _ := out["alerts"].([]interface{})
	assert.NotNil(t, alerts)
	assert.Len(t, alerts, 0)
}

func TestCoPawAlertsWithStore(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	store, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	gen := evidence.NewGenerator(store)
	_, err = gen.Generate(context.Background(), evidence.GenerateParams{
		CorrelationID:  "corr_copaw_deny",
		TenantID:       "default",
		AgentID:        "copaw-main",
		InvocationType: "gateway",
		PolicyDecision: evidence.PolicyDecision{Allowed: false, Action: "deny"},
		Classification: evidence.Classification{InputTier: 0, PIIDetected: []string{}},
		ModelUsed:      "gpt-4",
		InputPrompt:    "test",
	})
	require.NoError(t, err)
	srv := NewServer(nil, store, nil, engine, pol, "", nil, "admin-secret", map[string]string{"k": "default"})
	r := srv.Routes()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/copaw/alerts", nil)
	req.Header.Set("X-Talon-Admin-Key", "admin-secret")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	var out map[string]interface{}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&out))
	assert.Equal(t, "ok", out["status"])
	alerts, _ := out["alerts"].([]interface{})
	if alerts == nil {
		alerts = []interface{}{}
	}
	// Alerts may be empty if evidence timestamp is outside handler's UTC window (timezone-dependent)
	if len(alerts) > 0 {
		a, _ := alerts[0].(map[string]interface{})
		assert.Equal(t, true, a["policy_denied"])
	}
}

func TestRecordControlPlaneActionIncludesSessionID(t *testing.T) {
	dir := t.TempDir()
	evStore, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = evStore.Close() })

	ss, err := talonsession.NewStore(dir + "/e.db")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ss.Close() })

	srv := &Server{
		evidenceStore: evStore,
		sessionStore:  ss,
	}

	srv.recordControlPlaneAction(context.Background(), "default", "tenant_lockdown", "admin_api", "lockdown enabled")

	records, err := evStore.List(context.Background(), "default", "", time.Time{}, time.Time{}, 10)
	require.NoError(t, err)
	require.NotEmpty(t, records)
	assert.Equal(t, "control_plane", records[0].InvocationType)
	assert.NotEmpty(t, records[0].SessionID, "control-plane evidence must carry a session_id")
}

func minimalPolicy() *policy.Policy {
	return &policy.Policy{
		Agent:      policy.AgentConfig{Name: "test", Version: "1.0"},
		Policies:   policy.PoliciesConfig{},
		VersionTag: "test",
	}
}

// TestEvidenceAgentScope_AgentKeySeesOnlyOwnAgent (#266 review round 4):
// two agents in the SAME tenant are isolated — an agent key reads only its
// own agent's evidence and cannot fetch another agent's record by id, while
// the admin key sees both.
func TestEvidenceAgentScope_AgentKeySeesOnlyOwnAgent(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	store, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	ctx := context.Background()
	for _, e := range []struct{ id, agent string }{
		{"ev_support_1", "support-bot"},
		{"ev_finance_1", "finance-bot"},
	} {
		require.NoError(t, store.Store(ctx, &evidence.Evidence{
			ID: e.id, CorrelationID: "c", Timestamp: time.Now().UTC(),
			TenantID: "acme", AgentID: e.agent, InvocationType: "test",
			PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow", PolicyVersion: "v1"},
			Execution:      evidence.Execution{},
			AuditTrail:     evidence.AuditTrail{},
		}))
	}

	srv := NewServer(nil, store, nil, engine, pol, "", nil, "admin-secret", nil,
		WithAgentIdentities(map[string]requestctx.AgentIdentity{
			"k_support": {AgentID: "support-bot", TenantID: "acme"},
			"k_finance": {AgentID: "finance-bot", TenantID: "acme"},
		}))
	r := srv.Routes()

	get := func(path, bearer, adminKey string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, path, nil)
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		if adminKey != "" {
			req.Header.Set("X-Talon-Admin-Key", adminKey)
		}
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		return rec
	}

	// support-bot's list returns only its own record.
	rec := get("/v1/evidence", "k_support", "")
	require.Equal(t, http.StatusOK, rec.Code)
	body := rec.Body.String()
	assert.Contains(t, body, "ev_support_1")
	assert.NotContains(t, body, "ev_finance_1", "an agent key must not see another agent's evidence")

	// support-bot cannot fetch finance-bot's record by id (404).
	assert.Equal(t, http.StatusNotFound, get("/v1/evidence/ev_finance_1", "k_support", "").Code)
	// ...but can fetch its own.
	assert.Equal(t, http.StatusOK, get("/v1/evidence/ev_support_1", "k_support", "").Code)

	// Admin sees both.
	adminBody := get("/v1/evidence?tenant_id=*", "", "admin-secret").Body.String()
	assert.Contains(t, adminBody, "ev_support_1")
	assert.Contains(t, adminBody, "ev_finance_1")

	// Timeline neighbors are agent-scoped: support-bot's timeline around its
	// own record must not surface finance-bot's neighbor (#266 review r5).
	tl := get("/v1/evidence/timeline?around=ev_support_1&before=5&after=5", "k_support", "").Body.String()
	assert.NotContains(t, tl, "ev_finance_1", "timeline must not leak another agent's neighbors")

	// Operational events are agent-scoped.
	evs := get("/api/v1/events/recent", "k_support", "").Body.String()
	assert.NotContains(t, evs, "ev_finance_1", "events must not surface another agent's records")
}

// TestCostsBudget_RuntimeResolvedContract (#288): with a running gateway (a
// caps lookup is injected), /v1/costs/budget answers from the runtime
// resolution ONLY — a named-but-unknown agent gets an explicit unknown_agent
// answer instead of the default agent file's caps, and the no-agent question
// resolves the tenant's single agent. Native mode (no lookup) keeps the
// policy_cost_limits fallback: those ARE what the runner enforces.
func TestCostsBudget_RuntimeResolvedContract(t *testing.T) {
	pol := minimalPolicy()
	pol.Policies.CostLimits = &policy.CostLimitsConfig{Daily: 11, Monthly: 111}
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	store, err := evidence.NewStore(t.TempDir()+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	lookup := func(tenantID, agentID string) (float64, float64, bool) {
		if tenantID == "acme" && (agentID == "support-bot" || agentID == "") {
			return 50, 400, true // the runtime-resolved binding caps
		}
		return 0, 0, false
	}

	get := func(r http.Handler, path string) map[string]interface{} {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, path, nil)
		req.Header.Set("X-Talon-Admin-Key", "admin-secret")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		require.Equal(t, http.StatusOK, rec.Code)
		var out map[string]interface{}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
		return out
	}

	t.Run("gateway mode", func(t *testing.T) {
		srv := NewServer(nil, store, nil, engine, pol, "", nil, "admin-secret", nil,
			WithAgentCapsLookup(lookup))
		r := srv.Routes()

		known := get(r, "/v1/costs/budget?tenant_id=acme&agent_id=support-bot")
		assert.Equal(t, "agent_effective_cap", known["budget_source"])
		assert.Equal(t, 50.0, known["daily_limit"])
		assert.Equal(t, 400.0, known["monthly_limit"])

		single := get(r, "/v1/costs/budget?tenant_id=acme")
		assert.Equal(t, "agent_effective_cap", single["budget_source"], "no agent_id resolves the tenant's single agent")
		assert.Equal(t, 50.0, single["daily_limit"])

		unknown := get(r, "/v1/costs/budget?tenant_id=acme&agent_id=rogue")
		assert.Equal(t, "unknown_agent", unknown["budget_source"],
			"an unregistered agent must get an explicit answer, never the default file's caps")
		assert.NotContains(t, unknown, "daily_limit")
		assert.Contains(t, unknown["note"], "#267")

		ambiguous := get(r, "/v1/costs/budget?tenant_id=globex")
		assert.Equal(t, "unresolved_multi_agent", ambiguous["budget_source"])
		assert.NotContains(t, ambiguous, "daily_limit")
	})

	t.Run("native mode keeps policy_cost_limits", func(t *testing.T) {
		srv := NewServer(nil, store, nil, engine, pol, "", nil, "admin-secret", nil)
		r := srv.Routes()
		out := get(r, "/v1/costs/budget?tenant_id=acme")
		assert.Equal(t, "policy_cost_limits", out["budget_source"])
		assert.Equal(t, 11.0, out["daily_limit"])
	})
}

// TestSessionsPlansTriggersAgentScope (#286): sessions, plans, and trigger
// history are agent-scoped for agent keys — two agents in one tenant cannot
// read each other's records; the admin key keeps the tenant-wide view. This
// extends the evidence/costs/memory isolation from #279 (finding 2) to the
// remaining read surfaces.
func TestSessionsPlansTriggersAgentScope(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()

	evStore, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = evStore.Close() })

	sessStore, err := talonsession.NewStore(dir + "/s.db")
	require.NoError(t, err)
	t.Cleanup(func() { _ = sessStore.Close() })

	dbPlan, err := sql.Open("sqlite3", dir+"/p.db?_journal_mode=WAL")
	require.NoError(t, err)
	t.Cleanup(func() { _ = dbPlan.Close() })
	planStore, err := agent.NewPlanReviewStore(dbPlan)
	require.NoError(t, err)

	ctx := context.Background()

	// One session per agent, same tenant; a third in another tenant.
	sessSupport, err := sessStore.Create(ctx, "acme", "support-bot", "", 0)
	require.NoError(t, err)
	sessFinance, err := sessStore.Create(ctx, "acme", "finance-bot", "", 0)
	require.NoError(t, err)
	_, err = sessStore.Create(ctx, "globex", "other-bot", "", 0)
	require.NoError(t, err)

	// One pending plan per agent in the shared tenant.
	planSupport := agent.GenerateExecutionPlan("c1", "acme", "support-bot", "gpt-4", 0, nil, 0, "allow", "", "", 30)
	planFinance := agent.GenerateExecutionPlan("c2", "acme", "finance-bot", "gpt-4", 0, nil, 0, "allow", "", "", 30)
	require.NoError(t, planStore.Save(ctx, planSupport))
	require.NoError(t, planStore.Save(ctx, planFinance))

	// One webhook-trigger evidence record per agent.
	for _, e := range []struct{ id, agent string }{
		{"ev_trig_support", "support-bot"},
		{"ev_trig_finance", "finance-bot"},
	} {
		require.NoError(t, evStore.Store(ctx, &evidence.Evidence{
			ID: e.id, CorrelationID: "c", Timestamp: time.Now().UTC(),
			TenantID: "acme", AgentID: e.agent, InvocationType: "webhook:deploy",
			PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow", PolicyVersion: "v1"},
			Execution:      evidence.Execution{},
			AuditTrail:     evidence.AuditTrail{},
		}))
	}

	srv := NewServer(nil, evStore, nil, engine, pol, "", nil, "admin-secret", nil,
		WithSessionStore(sessStore),
		WithPlanReviewStore(planStore),
		WithAgentIdentities(map[string]requestctx.AgentIdentity{
			"k_support": {AgentID: "support-bot", TenantID: "acme"},
			"k_finance": {AgentID: "finance-bot", TenantID: "acme"},
		}))
	r := srv.Routes()

	get := func(path, bearer, adminKey string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, path, nil)
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		if adminKey != "" {
			req.Header.Set("X-Talon-Admin-Key", adminKey)
		}
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		return rec
	}

	t.Run("session list is agent-scoped", func(t *testing.T) {
		body := get("/v1/sessions", "k_support", "").Body.String()
		assert.Contains(t, body, sessSupport.ID)
		assert.NotContains(t, body, sessFinance.ID, "an agent key must not list another agent's sessions")

		// The query parameter cannot widen an agent key's scope.
		widened := get("/v1/sessions?agent_id=finance-bot", "k_support", "").Body.String()
		assert.NotContains(t, widened, sessFinance.ID, "agent_id parameter must not override the key's scope")

		adminBody := get("/v1/sessions?tenant_id=acme", "", "admin-secret").Body.String()
		assert.Contains(t, adminBody, sessSupport.ID)
		assert.Contains(t, adminBody, sessFinance.ID, "admin keeps the tenant-wide view")
	})

	t.Run("session get hides another agent's session", func(t *testing.T) {
		assert.Equal(t, http.StatusOK, get("/v1/sessions/"+sessSupport.ID, "k_support", "").Code)
		assert.Equal(t, http.StatusNotFound, get("/v1/sessions/"+sessFinance.ID, "k_support", "").Code,
			"another agent's session must be indistinguishable from a missing one")
		assert.Equal(t, http.StatusOK, get("/v1/sessions/"+sessFinance.ID, "", "admin-secret").Code)
	})

	t.Run("session complete is agent-scoped too (mutation, #291 review P1)", func(t *testing.T) {
		post := func(path, bearer, adminKey string) *httptest.ResponseRecorder {
			req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, path, nil)
			if bearer != "" {
				req.Header.Set("Authorization", "Bearer "+bearer)
			}
			if adminKey != "" {
				req.Header.Set("X-Talon-Admin-Key", adminKey)
			}
			rec := httptest.NewRecorder()
			r.ServeHTTP(rec, req)
			return rec
		}
		// Agent A cannot complete agent B's session — and the session stays active.
		assert.Equal(t, http.StatusNotFound, post("/v1/sessions/"+sessFinance.ID+"/complete", "k_support", "").Code,
			"an agent key must not mutate another agent's session")
		still, err := sessStore.Get(ctx, sessFinance.ID, "acme")
		require.NoError(t, err)
		assert.Equal(t, talonsession.StatusActive, still.Status, "cross-agent completion attempt must not mutate")

		// The owner can complete its own session. (The route is agent-key
		// only by design — session completion is accounting, not execution —
		// so there is no admin case here.)
		assert.Equal(t, http.StatusOK, post("/v1/sessions/"+sessSupport.ID+"/complete", "k_support", "").Code)
		done, err := sessStore.Get(ctx, sessSupport.ID, "acme")
		require.NoError(t, err)
		assert.Equal(t, talonsession.StatusCompleted, done.Status)
	})

	t.Run("pending plans are agent-scoped", func(t *testing.T) {
		body := get("/v1/plans/pending", "k_support", "").Body.String()
		assert.Contains(t, body, planSupport.ID)
		assert.NotContains(t, body, planFinance.ID, "an agent key must not list another agent's plans")

		adminBody := get("/v1/plans/pending?tenant_id=acme", "", "admin-secret").Body.String()
		assert.Contains(t, adminBody, planSupport.ID)
		assert.Contains(t, adminBody, planFinance.ID)
	})

	t.Run("plan get hides another agent's plan", func(t *testing.T) {
		assert.Equal(t, http.StatusOK, get("/v1/plans/"+planSupport.ID, "k_support", "").Code)
		assert.Equal(t, http.StatusNotFound, get("/v1/plans/"+planFinance.ID, "k_support", "").Code)
		assert.Equal(t, http.StatusOK, get("/v1/plans/"+planFinance.ID+"?tenant_id=acme", "", "admin-secret").Code)
	})

	t.Run("trigger history is agent-scoped", func(t *testing.T) {
		body := get("/v1/triggers/deploy/history", "k_support", "").Body.String()
		assert.Contains(t, body, "ev_trig_support")
		assert.NotContains(t, body, "ev_trig_finance", "an agent key must not see another agent's trigger invocations")

		adminBody := get("/v1/triggers/deploy/history?tenant_id=acme", "", "admin-secret").Body.String()
		assert.Contains(t, adminBody, "ev_trig_support")
		assert.Contains(t, adminBody, "ev_trig_finance")
	})
}

// TestNativeExecutionRoutesRequireAdminWhenGatewayServed (#266 review round
// 5): when the gateway is serving agent traffic, native execution routes
// (/v1/agents/run, native /v1/chat/completions) reject agent keys — an agent
// key must use /v1/proxy so org policy + provider constraints apply. Admin
// (operator) keeps access. Native-only deployments still accept agent keys.
func TestNativeExecutionRoutesRequireAdminWhenGatewayServed(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)

	agentIDs := map[string]requestctx.AgentIdentity{"k_agent": {AgentID: "bot", TenantID: "acme"}}
	body := `{"prompt":"hi"}`

	post := func(r http.Handler, path, bearer, admin string) int {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		if admin != "" {
			req.Header.Set("X-Talon-Admin-Key", admin)
		}
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		return rec.Code
	}

	t.Run("gateway served: agent key blocked, admin allowed", func(t *testing.T) {
		gwStub := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
		srv := NewServer(nil, nil, nil, engine, pol, "", nil, "admin-secret", nil,
			WithAgentIdentities(agentIDs), WithGateway(gwStub))
		r := srv.Routes()
		assert.Equal(t, http.StatusUnauthorized, post(r, "/v1/agents/run", "k_agent", ""),
			"agent key must not reach the ungoverned native runner when the gateway is served")
		// Admin passes auth (a 4xx/5xx from the nil runner is fine; 401 is not).
		assert.NotEqual(t, http.StatusUnauthorized, post(r, "/v1/agents/run", "", "admin-secret"))
	})

	t.Run("native-only: agent key allowed through auth", func(t *testing.T) {
		srv := NewServer(nil, nil, nil, engine, pol, "", nil, "admin-secret", nil,
			WithAgentIdentities(agentIDs))
		r := srv.Routes()
		// No gateway → agent key passes auth (the nil runner then errors, but not 401).
		assert.NotEqual(t, http.StatusUnauthorized, post(r, "/v1/agents/run", "k_agent", ""))
	})

	// #266 review round 6: a gateway deployment WITHOUT TALON_ADMIN_KEY must
	// fail closed on the native execution routes — a missing admin key
	// must not turn "operator did not set an admin key" into unauthenticated
	// ungoverned execution. Full matrix on every native execution route.
	t.Run("gateway served, NO admin key: everything denied on native exec routes", func(t *testing.T) {
		gwStub := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
		srv := NewServer(nil, nil, nil, engine, pol, "", nil, "", nil,
			WithAgentIdentities(agentIDs), WithGateway(gwStub))
		r := srv.Routes()
		for _, path := range []string{"/v1/agents/run", "/v1/chat/completions"} {
			assert.Equalf(t, http.StatusUnauthorized, post(r, path, "", ""),
				"%s: unauthenticated must be denied when gateway served without admin key", path)
			assert.Equalf(t, http.StatusUnauthorized, post(r, path, "k_agent", ""),
				"%s: agent key must be denied when gateway served without admin key", path)
			assert.Equalf(t, http.StatusUnauthorized, post(r, path, "", "any-admin-guess"),
				"%s: a guessed admin key must be denied when none is configured", path)
		}
	})

	t.Run("gateway served, admin key configured: no-auth denied", func(t *testing.T) {
		gwStub := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
		srv := NewServer(nil, nil, nil, engine, pol, "", nil, "admin-secret", nil,
			WithAgentIdentities(agentIDs), WithGateway(gwStub))
		r := srv.Routes()
		for _, path := range []string{"/v1/agents/run", "/v1/chat/completions"} {
			assert.Equalf(t, http.StatusUnauthorized, post(r, path, "", ""),
				"%s: unauthenticated must be denied when gateway served with admin key", path)
		}
	})

	t.Run("native-only, no keys at all: refused", func(t *testing.T) {
		// A server without any key runs nothing for a caller it cannot name
		// (see also TestTenantKeyMiddleware_NeedsAnAgentKey).
		srv := NewServer(nil, nil, nil, engine, pol, "", nil, "", nil)
		r := srv.Routes()
		for _, path := range []string{"/v1/agents/run", "/v1/chat/completions"} {
			assert.Equalf(t, http.StatusUnauthorized, post(r, path, "", ""), "%s without a credential", path)
			assert.Equalf(t, http.StatusUnauthorized, post(r, path, "any-guess", ""), "%s with a guessed agent key", path)
			assert.Equalf(t, http.StatusUnauthorized, post(r, path, "", "any-guess"), "%s with a guessed admin key", path)
		}
	})
}

// TestConsumerFacts_ManagementOnly (#644, D71): who consumed — the principal,
// its department and team, the credential reference, a session's owner — is
// management information. No read surface a usage credential can reach
// returns it, for a shared key or a principal-bound one, about a colleague
// or about itself; the admin key keeps the full signed record. A record
// returned without its consumer block carries no signature, and records that
// never had one are returned byte for byte as before.
func TestConsumerFacts_ManagementOnly(t *testing.T) {
	pol := minimalPolicy()
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	dir := t.TempDir()
	store, err := evidence.NewStore(dir+"/e.db", testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	sessions, err := talonsession.NewStore(dir + "/e.db")
	require.NoError(t, err)
	t.Cleanup(func() { _ = sessions.Close() })
	ctx := context.Background()

	alice := &requestctx.Consumer{PrincipalID: "p-alice-7f3a", PrincipalType: "human", Department: "Treasury-Dept-X", Team: "Team-Zeta-Q", CredentialRef: "cred-ref-alice"}
	bob := &requestctx.Consumer{PrincipalID: "p-bob-91c2", PrincipalType: "human", Department: "Sales-Dept-Y", CredentialRef: "cred-ref-bob"}
	markers := []string{"p-alice-7f3a", "p-bob-91c2", "Treasury-Dept-X", "Sales-Dept-Y", "Team-Zeta-Q", "cred-ref-", `"consumer"`, "principal_id", "principal_type", "owner_principal"}

	owned, err := sessions.EstablishExternal(ctx, "acme", "uc", "sess-of-alice", talonsession.SourceClientAsserted, alice.PrincipalID)
	require.NoError(t, err)
	base := time.Now().UTC().Add(-time.Minute)
	for i, e := range []struct {
		id, kind, session string
		consumer          *requestctx.Consumer
		lifecycle         *evidence.ActionLifecycle
	}{
		{"ev_alice", "gateway", "sess-of-alice", alice, nil},
		{"ev_bob", "gateway", "", bob, nil},
		{"ev_shared", "gateway", "", nil, nil},
		{
			"ev_action", evidence.InvocationTypeActionLifecycle, "sess-of-alice", alice,
			&evidence.ActionLifecycle{Event: evidence.ActionEventOperationEstablished, Sequence: 1, OperationID: "op-1", SessionAssociation: evidence.SessionAssociationValidated},
		},
	} {
		require.NoError(t, store.Store(ctx, &evidence.Evidence{
			ID: e.id, CorrelationID: "corr_" + e.id, SessionID: e.session, Timestamp: base.Add(time.Duration(i) * time.Second),
			TenantID: "acme", AgentID: "uc", InvocationType: e.kind, Consumer: e.consumer, ActionLifecycle: e.lifecycle,
			PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow", PolicyVersion: "v1"},
			Execution:      evidence.Execution{ModelUsed: "gpt-4o-mini", Cost: 0.5, Currency: "USD"},
		}))
	}

	srv := NewServer(nil, store, nil, engine, pol, "", nil, "admin-secret", nil,
		WithSessionStore(sessions),
		WithAgentIdentities(map[string]requestctx.AgentIdentity{
			"k_shared": {AgentID: "uc", TenantID: "acme"},
			"k_alice":  {AgentID: "uc", TenantID: "acme", Consumer: alice},
			"k_bob":    {AgentID: "uc", TenantID: "acme", Consumer: bob},
		}))
	r := srv.Routes()
	do := func(method, path, body, bearer, adminKey string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(context.Background(), method, path, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		if adminKey != "" {
			req.Header.Set("X-Talon-Admin-Key", adminKey)
		}
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		return rec
	}

	reads := []struct{ method, path, body string }{
		{"GET", "/v1/evidence", ""},
		{"GET", "/v1/evidence?limit=100", ""},
		{"GET", "/v1/evidence/timeline?around=ev_bob&before=5&after=5", ""},
		{"GET", "/v1/evidence/ev_alice", ""},
		{"GET", "/v1/evidence/ev_bob", ""},
		{"GET", "/v1/evidence/ev_action", ""},
		{"GET", "/v1/evidence/ev_alice/trace", ""},
		{"GET", "/v1/evidence/ev_alice/verify", ""},
		{"POST", "/v1/evidence/export", `{"format":"json"}`},
		{"POST", "/v1/evidence/export", `{"format":"csv"}`},
		{"GET", "/api/v1/events/recent", ""},
		{"GET", "/v1/status", ""},
		{"GET", "/v1/costs", ""},
		{"GET", "/v1/costs/budget", ""},
		{"GET", "/v1/costs/report", ""},
		{"POST", "/v1/costs/export", `{"format":"json"}`},
		{"GET", "/v1/sessions", ""},
		{"GET", "/v1/sessions/" + owned.ID, ""},
	}
	for _, key := range []string{"k_shared", "k_alice", "k_bob"} {
		for _, read := range reads {
			rec := do(read.method, read.path, read.body, key, "")
			require.Less(t, rec.Code, 500, "%s %s as %s: %s", read.method, read.path, key, rec.Body.String())
			for _, marker := range markers {
				assert.NotContains(t, rec.Body.String(), marker, "%s %s as %s leaks consumer facts", read.method, read.path, key)
			}
		}
	}
	// The reads above returned the records, not errors: the absence of
	// consumer facts is not the absence of an answer.
	require.Contains(t, do("GET", "/v1/evidence", "", "k_shared", "").Body.String(), "ev_alice")
	require.Contains(t, do("GET", "/v1/sessions", "", "k_bob", "").Body.String(), "sess-of-alice")

	stored, err := store.Get(ctx, "ev_alice")
	require.NoError(t, err)
	require.True(t, store.VerifyRecord(stored))

	// A usage credential — the principal's own included — gets the record
	// without the block and without a signature; everything else is intact.
	for _, key := range []string{"k_shared", "k_alice", "k_bob"} {
		rec := do("GET", "/v1/evidence/ev_alice", "", key, "")
		require.Equal(t, http.StatusOK, rec.Code)
		var got evidence.Evidence
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
		assert.Nil(t, got.Consumer)
		assert.Empty(t, got.Signature, "a record that is not the signed record must not carry its signature")
		assert.False(t, store.VerifyRecord(&got))
		want := *stored
		want.Consumer, want.Signature = nil, ""
		wantJSON, err := json.Marshal(&want)
		require.NoError(t, err)
		assert.JSONEq(t, string(wantJSON), rec.Body.String())
		// The stored record still verifies, server-side.
		verify := do("GET", "/v1/evidence/ev_alice/verify", "", key, "")
		require.Equal(t, http.StatusOK, verify.Code)
		assert.Contains(t, verify.Body.String(), `"valid":true`)
		var trace struct {
			Evidence evidence.Evidence `json:"evidence"`
		}
		require.NoError(t, json.Unmarshal(do("GET", "/v1/evidence/ev_alice/trace", "", key, "").Body.Bytes(), &trace))
		assert.Nil(t, trace.Evidence.Consumer)
		assert.Empty(t, trace.Evidence.Signature)
	}

	// A principal's credential is a usage credential: it opens no operator
	// surface that the shared key does not.
	for _, key := range []string{"k_shared", "k_alice"} {
		for _, path := range []string{"/v1/agents/fleet", "/v1/secrets", "/v1/runs", "/v1/evidence?tenant_id=*"} {
			rec := do("GET", path, "", key, "")
			if path == "/v1/evidence?tenant_id=*" {
				assert.NotContains(t, rec.Body.String(), `"consumer"`, "%s as %s", path, key)
				continue
			}
			assert.Contains(t, []int{http.StatusUnauthorized, http.StatusForbidden}, rec.Code, "GET %s as %s: %s", path, key, rec.Body.String())
		}
	}

	// A record without consumer facts is the same bytes for everyone, signed.
	sharedAsAdmin := do("GET", "/v1/evidence/ev_shared?tenant_id=acme", "", "", "admin-secret")
	require.Equal(t, http.StatusOK, sharedAsAdmin.Code)
	sharedAsUsage := do("GET", "/v1/evidence/ev_shared", "", "k_bob", "")
	assert.Equal(t, sharedAsAdmin.Body.String(), sharedAsUsage.Body.String())
	var unchanged evidence.Evidence
	require.NoError(t, json.Unmarshal(sharedAsUsage.Body.Bytes(), &unchanged))
	assert.True(t, store.VerifyRecord(&unchanged))

	// Management keeps the whole signed record.
	admin := do("GET", "/v1/evidence/ev_alice?tenant_id=acme", "", "", "admin-secret")
	require.Equal(t, http.StatusOK, admin.Code)
	var full evidence.Evidence
	require.NoError(t, json.Unmarshal(admin.Body.Bytes(), &full))
	require.NotNil(t, full.Consumer)
	assert.Equal(t, *alice, *full.Consumer)
	assert.True(t, store.VerifyRecord(&full), "the admin's copy is the signed record")
	adminTrace := do("GET", "/v1/evidence/ev_alice/trace?tenant_id=acme", "", "", "admin-secret")
	assert.Contains(t, adminTrace.Body.String(), "p-alice-7f3a")
}
