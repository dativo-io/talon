package effective

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/agentbridge"
	"github.com/dativo-io/talon/internal/classifier"
	"github.com/dativo-io/talon/internal/fleetview"
	"github.com/dativo-io/talon/internal/gateway"
	"github.com/dativo-io/talon/internal/policy"
	"github.com/dativo-io/talon/internal/pricing"
	"github.com/dativo-io/talon/internal/secrets"
	"github.com/dativo-io/talon/internal/testutil"
)

// TestVerification_ModelDiscoveryIsNotTraffic (#575): a real gateway over the
// fixture's files serves model discovery (GET /v1/proxy/openai/v1/models) to
// the use case's key, and the report built from the same evidence store still
// reads "loaded, no traffic observed", which `talon agents show` prints as
// "Waiting for its first request": discovery never marks a use case as
// verified for governed inference. One model request then is traffic, so the
// reading is live.
func TestVerification_ModelDiscoveryIsNotTraffic(t *testing.T) {
	f := peopleAnalytics(t)
	ctx := context.Background()
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && r.URL.Path == "/v1/models" {
			_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"gpt-4o-mini","object":"model","created":1}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"id":"c1","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`))
	}))
	t.Cleanup(provider.Close)

	cfg, err := gateway.LoadGatewayConfig(f.gw)
	require.NoError(t, err)
	p := cfg.Providers["openai"]
	p.BaseURL = provider.URL
	cfg.Providers["openai"] = p
	scan, err := fleetview.Scan(ctx, f.agents, "")
	require.NoError(t, err)
	loaded := agentbridge.LoadedAgentFromPolicy(scan.Agents[0].Policy, scan.Agents[0].Path)
	loaded.KeySecretName = "hr-analytics-key"
	vault, err := secrets.NewSecretStore(filepath.Join(f.dir, "secrets.db"), testutil.TestEncryptionKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = vault.Close() })
	acl := secrets.ACL{Tenants: []string{"default"}, Agents: []string{"*"}}
	require.NoError(t, vault.Set(ctx, "hr-analytics-key", []byte("talon-hr-analytics-key"), acl))
	require.NoError(t, vault.Set(ctx, "openai-api-key", []byte("sk-provider-key"), acl))
	registry, err := gateway.BuildIdentityRegistry(ctx, []gateway.LoadedAgent{loaded}, vault, "")
	require.NoError(t, err)
	engine, err := policy.NewGatewayEngine(ctx)
	require.NoError(t, err)
	table, err := pricing.Load("../../pricing/models.yaml")
	require.NoError(t, err)
	gw, err := gateway.NewGateway(cfg, gateway.NewRegistryHolder(registry), classifier.MustNewScanner(), f.store, vault, engine, gateway.PricingTableEstimator(table))
	require.NoError(t, err)
	call := func(method, path, body string) int {
		req := httptest.NewRequestWithContext(ctx, method, "http://talon"+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer talon-hr-analytics-key")
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		gw.ServeHTTP(rec, req)
		return rec.Code
	}
	in := f.inputs()
	in.Runtime, in.RuntimeReadable = loadedView(f, t), true

	for i := 0; i < 3; i++ {
		require.Equal(t, http.StatusOK, call(http.MethodGet, "/v1/proxy/openai/v1/models", ""))
	}
	r, err := Build(ctx, in)
	require.NoError(t, err)
	assert.Equal(t, ReadingLoadedNoTraffic, r.Verification.Reading.Code)
	assert.Equal(t, NextSendRequest, r.Verification.Next.Code, "the report still waits for the first request")
	assert.Nil(t, r.LastDecision, "discovery is never a decision")
	assert.Equal(t, TrafficNone, observation(t, r, BoundaryLLMGateway).State)

	require.Equal(t, http.StatusOK, call(http.MethodPost, "/v1/proxy/openai/v1/chat/completions",
		`{"model":"gpt-4o-mini","messages":[{"role":"user","content":"Say hello in one word."}]}`))
	r, err = Build(ctx, in)
	require.NoError(t, err)
	assert.NotEqual(t, ReadingLoadedNoTraffic, r.Verification.Reading.Code, "a model request is traffic")
	assert.NotEqual(t, NextSendRequest, r.Verification.Next.Code)
	require.NotNil(t, r.LastDecision)
	assert.NotEqual(t, TrafficNone, observation(t, r, BoundaryLLMGateway).State)
}
