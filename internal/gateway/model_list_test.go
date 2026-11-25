package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/dativo-io/talon/internal/classifier"
	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/pricing"
	"github.com/dativo-io/talon/internal/secrets"
	"github.com/dativo-io/talon/internal/session"
	"github.com/dativo-io/talon/internal/testutil"
)

// Model discovery (#575): GET /v1/proxy/<provider>/v1/models lists the
// provider's models this use case may call, and is not governed traffic.

const (
	mlKeyA        = "talon-ml-key-acme"
	mlKeyB        = "talon-ml-key-globex"
	mlKeyStopped  = "talon-ml-key-stopped"
	mlProviderKey = "sk-upstream-ml-provider-key-0123456789"
	mlListPath    = "/v1/proxy/openai/v1/models"
)

// mlProviderList is what the provider reports: priced and unpriced models,
// a dated variant, a fine-tuned model whose owner is an organization id, a
// duplicate and malformed entries. Every "SECRET" marker is upstream
// administrative detail that must never reach the client.
const mlProviderList = `{"object":"list","data":[
 {"id":"gpt-4o","object":"model","created":1715367049,"owned_by":"system"},
 {"id":"gpt-4o-mini","object":"model","created":1721172741,"owned_by":"system"},
 {"id":"gpt-4o-mini-2024-07-18","object":"model","created":1721172717,"owned_by":"system"},
 {"id":"gpt-5-mini","object":"model","created":1754425928,"owned_by":"system"},
 {"id":"text-embedding-3-small","object":"model","created":1705948997,"owned_by":"system"},
 {"id":"ft:gpt-4o-mini-2024-07-18:acme::abc123","object":"model","created":1730000000,"owned_by":"org-SECRET-owner","permission":[{"id":"modelperm-SECRET"}]},
 {"id":"gpt-4o","object":"model","created":1715367049,"owned_by":"system"},
 {"object":"model"},
 {"id":42},
 {"id":"bad\u0007id"},
 "not-an-object"
]}`

// mlProviderModelIDs are the well-formed ids above, once each.
var mlProviderModelIDs = []string{"ft:gpt-4o-mini-2024-07-18:acme::abc123", "gpt-4o", "gpt-4o-mini", "gpt-4o-mini-2024-07-18", "gpt-5-mini", "text-embedding-3-small"}

// mlPricedIDs are the ids the pricing table can price (gpt-4o-mini-2024-07-18
// through its dated suffix).
var mlPricedIDs = []string{"gpt-4o", "gpt-4o-mini", "gpt-4o-mini-2024-07-18"}

// mlUpstream is the provider: it counts what reached it.
type mlUpstream struct {
	srv        *httptest.Server
	mu         sync.Mutex
	listCalls  int
	chatCalls  int
	listAuth   []string
	listOrg    []string
	listStatus int
	listBody   string
}

func newMLUpstream(t *testing.T) *mlUpstream {
	t.Helper()
	u := &mlUpstream{listStatus: http.StatusOK, listBody: mlProviderList}
	u.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.mu.Lock()
		defer u.mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/models":
			u.listCalls++
			u.listAuth = append(u.listAuth, r.Header.Get("Authorization"))
			u.listOrg = append(u.listOrg, r.Header.Get("OpenAI-Organization"))
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Openai-Organization", "org-SECRET-header")
			w.Header().Set("X-Request-Id", "req_SECRET_header")
			w.WriteHeader(u.listStatus)
			_, _ = w.Write([]byte(u.listBody))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/chat/completions"):
			u.chatCalls++
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"cmpl_1","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(u.srv.Close)
	return u
}

func (u *mlUpstream) counts() (list, chat int) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.listCalls, u.chatCalls
}

func (u *mlUpstream) answer(status int, body string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.listStatus, u.listBody = status, body
}

type mlEnv struct {
	gw  *Gateway
	up  *mlUpstream
	ev  *evidence.Store
	sec *secrets.SecretStore
	h   http.Handler
}

// mlAgents are the default use cases: two tenants and a disabled one.
func mlAgents(overrideA, overrideB *PolicyOverride) []*ResolvedIdentity {
	stopped := testIdentity("stopped", "acme", mlKeyStopped, nil)
	stopped.Enabled = false
	return []*ResolvedIdentity{
		testIdentity("support-a", "acme", mlKeyA, overrideA),
		testIdentity("support-b", "globex", mlKeyB, overrideB),
		stopped,
	}
}

// newMLEnv builds a gateway over the real policy engine and the repository
// pricing table, with binding caps (the organization baseline always binds
// one in production). mutate adjusts the config before validation.
func newMLEnv(t *testing.T, mutate func(*GatewayConfig), secretTenants []string, ids ...*ResolvedIdentity) *mlEnv {
	t.Helper()
	up := newMLUpstream(t)
	cfg := &GatewayConfig{
		Enabled: true, ListenPrefix: "/v1/proxy",
		Providers: map[string]ProviderConfig{
			"openai":    {Enabled: true, BaseURL: up.srv.URL, SecretName: "openai-api-key", Region: "US"},
			"anthropic": {Enabled: true, BaseURL: up.srv.URL, SecretName: "openai-api-key"},
		},
		OrganizationPolicy: OrganizationPolicy{Defaults: OrgDefaults{PIIAction: "warn", DailyCost: 100, MonthlyCost: 2000}},
		RateLimits:         RateLimitsConfig{GlobalRequestsPerMin: 100000, PerAgentRequestsPerMin: 100000},
		Timeouts:           TimeoutsConfig{ConnectTimeout: "5s", RequestTimeout: "30s", StreamIdleTimeout: "60s"},
	}
	if mutate != nil {
		mutate(cfg)
	}
	require.NoError(t, cfg.Validate())
	if len(ids) == 0 {
		ids = mlAgents(nil, nil)
	}
	dir := t.TempDir()
	ev, err := evidence.NewStore(filepath.Join(dir, "e.db"), testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ev.Close() })
	sec, err := secrets.NewSecretStore(filepath.Join(dir, "s.db"), testutil.TestEncryptionKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = sec.Close() })
	if secretTenants == nil {
		secretTenants = []string{"acme", "globex"}
	}
	require.NoError(t, sec.Set(context.Background(), "openai-api-key", []byte(mlProviderKey),
		secrets.ACL{Tenants: secretTenants, Agents: []string{"*"}}))
	table, err := pricing.Load("../../pricing/models.yaml")
	require.NoError(t, err)
	gw, err := NewGateway(cfg, NewRegistryHolder(testRegistry(ids...)), classifier.MustNewScanner(), ev, sec, testGatewayPolicy(t), PricingTableEstimator(table))
	require.NoError(t, err)
	r := chi.NewRouter()
	r.Route("/v1/proxy", func(r chi.Router) { r.Handle("/*", gw) })
	return &mlEnv{gw: gw, up: up, ev: ev, sec: sec, h: r}
}

// do sends one request the way n8n's OpenAI credential does: a bearer key
// and an OpenAI-Organization header.
func (e *mlEnv) do(t *testing.T, method, path, key, body string, header ...string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(context.Background(), method, "http://talon"+path, bytes.NewReader([]byte(body)))
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	req.Header.Set("OpenAI-Organization", "org-client-asserted")
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec
}

func (e *mlEnv) list(t *testing.T, key string, header ...string) *httptest.ResponseRecorder {
	t.Helper()
	return e.do(t, http.MethodGet, mlListPath, key, "", header...)
}

func (e *mlEnv) chat(t *testing.T, key, model string) *httptest.ResponseRecorder {
	t.Helper()
	return e.do(t, http.MethodPost, "/v1/proxy/openai/v1/chat/completions", key,
		`{"model":"`+model+`","messages":[{"role":"user","content":"Say hello in one word."}]}`)
}

// records is every evidence record of the tenant, of any kind.
func (e *mlEnv) records(t *testing.T, tenant string) []evidence.Evidence {
	t.Helper()
	list, err := e.ev.List(context.Background(), tenant, "", time.Time{}, time.Time{}, 100)
	require.NoError(t, err)
	return list
}

type mlList struct {
	Object string `json:"object"`
	Data   []struct {
		ID      string `json:"id"`
		Object  string `json:"object"`
		Created int64  `json:"created"`
		OwnedBy string `json:"owned_by"`
	} `json:"data"`
}

func decodeMLList(t *testing.T, rec *httptest.ResponseRecorder) mlList {
	t.Helper()
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var out mlList
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out), rec.Body.String())
	require.Equal(t, "list", out.Object)
	require.NotNil(t, out.Data, "data is an array, never null")
	return out
}

func (l mlList) ids() []string {
	ids := make([]string, 0, len(l.Data))
	for _, m := range l.Data {
		ids = append(ids, m.ID)
	}
	return ids
}

// TestModelList_ListsPermittedProviderModels: a valid key gets the
// provider's models it may call, read with Talon's provider credential, in
// the OpenAI list shape, with nothing of the provider's account detail.
func TestModelList_ListsPermittedProviderModels(t *testing.T) {
	env := newMLEnv(t, nil, nil)

	rec := env.list(t, mlKeyA)
	got := decodeMLList(t, rec)
	assert.Equal(t, "application/json", rec.Header().Get("Content-Type"))
	assert.Equal(t, mlPricedIDs, got.ids(), "the provider's models a capped use case can be priced for, sorted, once each")
	created := map[string]int64{"gpt-4o": 1715367049, "gpt-4o-mini": 1721172741, "gpt-4o-mini-2024-07-18": 1721172717}
	for _, m := range got.Data {
		assert.Equal(t, "model", m.Object)
		assert.Equal(t, "openai", m.OwnedBy, "owned_by names the Talon provider, never the provider's owner value")
		assert.Equal(t, created[m.ID], m.Created)
	}

	list, chat := env.up.counts()
	assert.Equal(t, 1, list, "one provider model-list call")
	assert.Equal(t, 0, chat, "no inference")
	assert.Equal(t, []string{"Bearer " + mlProviderKey}, env.up.listAuth, "the provider is called with the vault credential, never the use-case key")
	assert.Equal(t, []string{""}, env.up.listOrg, "client headers are not relayed on Talon's own provider call")

	body := rec.Body.String()
	for _, leak := range []string{"SECRET", mlProviderKey, mlKeyA} {
		assert.NotContains(t, body, leak)
	}
	assert.Empty(t, rec.Header().Get("Openai-Organization"), "provider headers are not relayed")
	assert.Empty(t, rec.Header().Get("X-Request-Id"), "provider headers are not relayed")
}

// TestModelList_InvalidKeyFailsAsToday: discovery authenticates exactly like
// a model request; an unknown or missing key is the same 401 and nothing
// reaches the provider.
func TestModelList_InvalidKeyFailsAsToday(t *testing.T) {
	env := newMLEnv(t, nil, nil)
	inference := env.chat(t, "talon-wrong-key", "gpt-4o-mini")
	require.Equal(t, http.StatusUnauthorized, inference.Code)

	for name, key := range map[string]string{"unknown key": "talon-wrong-key", "no key": ""} {
		t.Run(name, func(t *testing.T) {
			rec := env.list(t, key)
			require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
			assert.Equal(t, "invalid_agent_key", providerErrorType(t, rec))
			assert.JSONEq(t, inference.Body.String(), rec.Body.String(), "the same 401 a model request gets")
		})
	}
	list, chat := env.up.counts()
	assert.Equal(t, 0, list+chat, "an unauthenticated request never reaches the provider")
	assert.Empty(t, env.records(t, "acme"))
}

// TestModelList_DisabledUseCaseCannotDiscover: the kill switch refuses
// discovery with the same agent_disabled code, before any provider call,
// and discovery writes no record.
func TestModelList_DisabledUseCaseCannotDiscover(t *testing.T) {
	env := newMLEnv(t, nil, nil)

	rec := env.list(t, mlKeyStopped)
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Equal(t, CodeAgentDisabled, providerErrorType(t, rec))
	assert.NotContains(t, rec.Body.String(), "gpt-4o")
	list, chat := env.up.counts()
	assert.Equal(t, 0, list+chat, "a disabled use case never reaches the provider")
	assert.Empty(t, env.records(t, "acme"), "discovery is not a model request: no record, also when refused")

	// The model request of the same use case keeps its signed denial.
	require.Equal(t, http.StatusForbidden, env.chat(t, mlKeyStopped, "gpt-4o-mini").Code)
	require.Len(t, env.records(t, "acme"), 1)
}

// TestModelList_EffectivePolicyFiltersTheList: every company, use-case and
// provider restriction a model request meets regardless of its content
// shapes the list, and the list is accurate: each model the provider offers
// is listed exactly when a model request for it is not refused.
func TestModelList_EffectivePolicyFiltersTheList(t *testing.T) {
	cases := []struct {
		name     string
		mutate   func(*GatewayConfig)
		override *PolicyOverride
		want     []string // nil = refused with wantCode
		wantCode string
		noCall   bool // no provider call is needed
	}{
		{name: "no model lists", want: mlPricedIDs},
		{name: "use-case allowlist, an allowed model unpriced", override: &PolicyOverride{AllowedModels: []string{"gpt-4o-mini", "gpt-5-mini"}}, want: []string{"gpt-4o-mini"}},
		{name: "company allowlist", mutate: func(c *GatewayConfig) { c.OrganizationPolicy.Constraints.AllowedModels = []string{"gpt-4o"} }, want: []string{"gpt-4o"}},
		{name: "company blocklist", mutate: func(c *GatewayConfig) { c.OrganizationPolicy.Constraints.BlockedModels = []string{"gpt-4o"} }, want: []string{"gpt-4o-mini", "gpt-4o-mini-2024-07-18"}},
		{name: "use case cannot widen the company allowlist", mutate: func(c *GatewayConfig) { c.OrganizationPolicy.Constraints.AllowedModels = []string{"gpt-4o"} }, override: &PolicyOverride{AllowedModels: []string{"gpt-4o", "gpt-4o-mini"}}, want: []string{"gpt-4o"}},
		{name: "provider blocklist", mutate: func(c *GatewayConfig) {
			p := c.Providers["openai"]
			p.BlockedModels = []string{"gpt-4o-mini"}
			c.Providers["openai"] = p
		}, want: []string{"gpt-4o", "gpt-4o-mini-2024-07-18"}},
		{name: "provider allowlist", mutate: func(c *GatewayConfig) {
			p := c.Providers["openai"]
			p.AllowedModels = []string{"gpt-4o-mini-2024-07-18"}
			c.Providers["openai"] = p
		}, want: []string{"gpt-4o-mini-2024-07-18"}},
		{name: "use case blocks every model", override: &PolicyOverride{BlockedModels: []string{"*"}}, want: []string{}, noCall: true},
		{name: "disjoint company and use-case allowlists", mutate: func(c *GatewayConfig) { c.OrganizationPolicy.Constraints.AllowedModels = []string{"gpt-4o"} }, override: &PolicyOverride{AllowedModels: []string{"gpt-4o-mini"}}, want: []string{}, noCall: true},
		{name: "use-case provider allowlist", override: &PolicyOverride{AllowedProviders: []string{"anthropic"}}, wantCode: "provider_not_allowed", noCall: true},
		{name: "company provider allowlist", mutate: func(c *GatewayConfig) { c.OrganizationPolicy.Constraints.AllowedProviders = []string{"anthropic"} }, wantCode: "provider_not_allowed", noCall: true},
		{name: "eu_strict excludes a US provider", mutate: func(c *GatewayConfig) { c.EffectiveSovereigntyMode = config.DataSovereigntyEUStrict }, wantCode: "", noCall: true},
		{name: "no binding cap: unpriced models are callable", mutate: func(c *GatewayConfig) {
			c.OrganizationPolicy.Defaults.DailyCost, c.OrganizationPolicy.Defaults.MonthlyCost = 0, 0
		}, want: mlProviderModelIDs},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newMLEnv(t, tc.mutate, nil, mlAgents(tc.override, nil)...)
			rec := env.list(t, mlKeyA)
			list, _ := env.up.counts()
			if tc.noCall {
				assert.Equal(t, 0, list, "nothing to ask the provider")
			}
			if tc.want == nil {
				require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
				if tc.wantCode != "" {
					assert.Equal(t, tc.wantCode, providerErrorType(t, rec))
				}
			} else {
				assert.Equal(t, tc.want, decodeMLList(t, rec).ids())
			}
			assert.Empty(t, env.records(t, "acme"), "discovery writes no record")

			// Accuracy: listed ⇔ a model request for it is admitted.
			listed := map[string]bool{}
			for _, id := range tc.want {
				listed[id] = true
			}
			for _, id := range mlProviderModelIDs {
				chat := env.chat(t, mlKeyA, id)
				if listed[id] {
					assert.Equal(t, http.StatusOK, chat.Code, "listed %q must be callable: %s", id, chat.Body.String())
				} else {
					assert.Equal(t, http.StatusForbidden, chat.Code, "unlisted %q must be refused: %s", id, chat.Body.String())
				}
			}
		})
	}
}

// TestModelList_TenantIsolation: the list derives from the authenticated
// use case only, and the provider credential is read under that use case's
// tenant: a tenant the vault secret does not admit gets no list and never
// borrows another tenant's credential.
func TestModelList_TenantIsolation(t *testing.T) {
	ids := mlAgents(&PolicyOverride{AllowedModels: []string{"gpt-4o-mini"}}, &PolicyOverride{AllowedModels: []string{"gpt-4o"}})

	t.Run("each use case sees its own policy", func(t *testing.T) {
		env := newMLEnv(t, nil, nil, ids...)
		assert.Equal(t, []string{"gpt-4o-mini"}, decodeMLList(t, env.list(t, mlKeyA)).ids())
		assert.Equal(t, []string{"gpt-4o"}, decodeMLList(t, env.list(t, mlKeyB)).ids())
	})

	t.Run("the provider credential is tenant-scoped", func(t *testing.T) {
		env := newMLEnv(t, nil, []string{"acme"}, ids...)
		rec := env.list(t, mlKeyB)
		require.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
		assert.NotContains(t, rec.Body.String(), "gpt-4o")
		list, _ := env.up.counts()
		assert.Equal(t, 0, list, "globex is refused the acme-only credential; no provider call is made")
		assert.Equal(t, []string{"gpt-4o-mini"}, decodeMLList(t, env.list(t, mlKeyA)).ids(), "acme keeps working")
		assert.Empty(t, env.records(t, "globex"))
	})
}

// TestModelList_NotGovernedTraffic: discovery records nothing the console,
// the CLI or a budget reads — no evidence record (so the use case stays
// "Waiting for its first request"), no gateway request metric, no metrics
// event, no session row, no budget claim — while the next model request is
// counted exactly as before.
func TestModelList_NotGovernedTraffic(t *testing.T) {
	env := newMLEnv(t, nil, nil)
	spy := &metricsRecorderSpy{}
	env.gw.SetMetricsRecorder(spy)
	sessStore, err := session.NewStore(filepath.Join(t.TempDir(), "sess.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = sessStore.Close() })
	env.gw.SetSessionStore(sessStore)

	requests := func(metrics []metricdata.Metrics) int64 {
		var n int64
		if m := findMetric(metrics, "talon.gateway.requests.total"); m != nil {
			for _, dp := range m.Data.(metricdata.Sum[int64]).DataPoints {
				n += dp.Value
			}
		}
		return n
	}

	discovery := collectGatewayMetrics(t, func(context.Context) {
		for i := 0; i < 3; i++ {
			decodeMLList(t, env.list(t, mlKeyA, "X-Talon-Session-ID", "sess-discovery"))
		}
	})
	assert.Equal(t, int64(0), requests(discovery), "no gateway request metric")
	assert.Equal(t, 0, spy.count(), "no metrics event (console traffic, cost, latency)")
	assert.Empty(t, env.records(t, "acme"), "no evidence record: the use case is still waiting for its first request")
	_, err = sessStore.GetByExternal(context.Background(), "acme", "support-a", "sess-discovery")
	assert.ErrorIs(t, err, session.ErrSessionNotFound, "no session row")
	env.gw.agentInflight.mu.Lock()
	assert.Empty(t, env.gw.agentInflight.m, "no budget claim")
	env.gw.agentInflight.mu.Unlock()
	_, chat := env.up.counts()
	assert.Equal(t, 0, chat, "no inference")

	// The instruments work: one model request is one record, one event, one metric.
	inference := collectGatewayMetrics(t, func(context.Context) {
		require.Equal(t, http.StatusOK, env.chat(t, mlKeyA, "gpt-4o-mini").Code)
	})
	assert.Equal(t, int64(1), requests(inference))
	assert.Equal(t, 1, spy.count())
	records := env.records(t, "acme")
	require.Len(t, records, 1)
	assert.True(t, records[0].PolicyDecision.Allowed)
}

// TestModelList_ModelRequestsGovernedAsBefore: the same model requests get
// the same decisions, records and dispatches whether or not discovery ran
// first.
func TestModelList_ModelRequestsGovernedAsBefore(t *testing.T) {
	type outcome struct {
		codes     []int
		types     []string
		decisions []string // allowed + reasons per record, sorted
		dispatch  int
	}
	run := func(discoverFirst bool) outcome {
		env := newMLEnv(t, nil, nil, mlAgents(&PolicyOverride{AllowedModels: []string{"gpt-4o-mini"}}, nil)...)
		if discoverFirst {
			decodeMLList(t, env.list(t, mlKeyA))
		}
		var out outcome
		for _, model := range []string{"gpt-4o-mini", "gpt-4o", "gpt-5-mini"} {
			rec := env.chat(t, mlKeyA, model)
			out.codes = append(out.codes, rec.Code)
			typ := ""
			if rec.Code != http.StatusOK {
				typ = providerErrorType(t, rec)
			}
			out.types = append(out.types, typ)
		}
		for _, rec := range env.records(t, "acme") {
			out.decisions = append(out.decisions, fmt.Sprintf("allowed=%t %s", rec.PolicyDecision.Allowed, strings.Join(rec.PolicyDecision.Reasons, ";")))
		}
		sort.Strings(out.decisions)
		_, out.dispatch = env.up.counts()
		return out
	}
	before, after := run(false), run(true)
	assert.Equal(t, before, after)
	assert.Equal(t, []int{http.StatusOK, http.StatusForbidden, http.StatusForbidden}, after.codes)
	assert.Equal(t, []string{"", "model_not_allowed", CodePricingUnavailable}, after.types)
	assert.Len(t, after.decisions, 3, "one record per model request")
	assert.Equal(t, 1, after.dispatch)
}

// TestModelList_ProviderFailureIsNotRelayed: a provider that cannot list its
// models yields a 502 naming its status, never its error body (which can
// carry a masked provider key), and never an invented list.
func TestModelList_ProviderFailureIsNotRelayed(t *testing.T) {
	cases := []struct {
		name, body, wantMsg string
		status              int
	}{
		{"provider rejects Talon's credential", `{"error":{"message":"Incorrect API key provided: sk-proj-****SECRET.","code":"invalid_api_key"}}`, "upstream status 401", http.StatusUnauthorized},
		{"provider has no model list", `{"error":{"message":"Not found SECRET"}}`, "upstream status 404", http.StatusNotFound},
		{"not JSON", `<html>SECRET</html>`, "could not be read", http.StatusOK},
		{"no data array", `{"object":"list","owner":"SECRET"}`, "could not be read", http.StatusOK},
		{"oversized", `{"data":[` + strings.Repeat(`{"id":"gpt-4o"},`, maxModelListBytes/16) + `{"id":"gpt-4o"}]}`, "could not be read", http.StatusOK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newMLEnv(t, nil, nil)
			env.up.answer(tc.status, tc.body)
			rec := env.list(t, mlKeyA)
			require.Equal(t, http.StatusBadGateway, rec.Code, rec.Body.String())
			assert.Contains(t, rec.Body.String(), tc.wantMsg)
			for _, leak := range []string{"SECRET", "sk-proj", "gpt-4o"} {
				assert.NotContains(t, rec.Body.String(), leak)
			}
			assert.Empty(t, env.records(t, "acme"))
		})
	}

	t.Run("provider unreachable", func(t *testing.T) {
		env := newMLEnv(t, nil, nil)
		env.up.srv.Close()
		metrics := collectGatewayMetrics(t, func(context.Context) {
			rec := env.list(t, mlKeyA)
			require.Equal(t, http.StatusBadGateway, rec.Code, rec.Body.String())
		})
		m := findMetric(metrics, "talon.gateway.errors.total")
		require.NotNil(t, m, "a failed discovery is a gateway error")
		var n int64
		for _, dp := range m.Data.(metricdata.Sum[int64]).DataPoints {
			if v, ok := dp.Attributes.Value("error_type"); ok && v.AsString() == "model_list_unavailable" {
				n += dp.Value
			}
		}
		assert.Equal(t, int64(1), n)
	})
}

// TestModelList_RateLimited: discovery spends the use case's rate limit like
// any request, and a refusal writes no record.
func TestModelList_RateLimited(t *testing.T) {
	env := newMLEnv(t, func(c *GatewayConfig) { c.RateLimits.PerAgentRequestsPerMin = 1 }, nil)
	decodeMLList(t, env.list(t, mlKeyA))
	rec := env.list(t, mlKeyA)
	require.Equal(t, http.StatusTooManyRequests, rec.Code, rec.Body.String())
	assert.Equal(t, "rate_limited", providerErrorType(t, rec))
	list, _ := env.up.counts()
	assert.Equal(t, 1, list)
	assert.Empty(t, env.records(t, "acme"))
}

// TestModelList_OtherRequestsUnchanged: only GET on the OpenAI-family model
// list is discovery; every other method or path keeps today's handling.
func TestModelList_OtherRequestsUnchanged(t *testing.T) {
	env := newMLEnv(t, nil, nil)
	for _, path := range []string{
		"/v1/proxy/openai/v1/chat/completions",
		"/v1/proxy/openai/v1/responses",
		"/v1/proxy/openai/v1/models/gpt-4o",
		"/v1/proxy/openai/models",
		"/v1/proxy/anthropic/v1/models",
	} {
		rec := env.do(t, http.MethodGet, path, mlKeyA, "")
		assert.Equal(t, http.StatusMethodNotAllowed, rec.Code, "GET %s: %s", path, rec.Body.String())
	}
	list, chat := env.up.counts()
	assert.Equal(t, 0, list+chat)
}

// TestModelPermitted_MatchesRegoPolicy pins the Go model-list matcher used by
// discovery to the policy engine that enforces model requests: for every
// combination below both give the same verdict.
func TestModelPermitted_MatchesRegoPolicy(t *testing.T) {
	engine := testGatewayPolicy(t)
	agent := testIdentity("parity", "t", "k", nil)
	models := []string{"gpt-4o", "gpt-4o-mini", " gpt-4o ", "GPT-4O", "*", "claude-sonnet-4"}
	policies := []EffectivePolicy{
		{},
		{AllowedModels: []string{"gpt-4o"}},
		{OrgAllowedModels: []string{"gpt-4o", "gpt-4o-mini"}, AllowedModels: []string{"gpt-4o-mini"}},
		{OrgAllowedModels: []string{"gpt-4o"}, AllowedModels: []string{"gpt-4o-mini"}},
		{ProviderAllowedModels: []string{"gpt-4o"}, AllowedModels: []string{"gpt-4o", "gpt-4o-mini"}},
		{BlockedModels: []string{"gpt-4o"}},
		{OrgBlockedModels: []string{"gpt-4o-mini"}, ProviderBlockedModels: []string{"claude-sonnet-4"}},
		{BlockedModels: []string{"*"}},
		{OrgBlockedModels: []string{"*"}},
		{ProviderBlockedModels: []string{"*"}},
		{BlockedModels: []string{" * "}},
		{OrgAllowedModels: []string{" gpt-4o "}},
		{AllowedModels: []string{"gpt-4o", "gpt-4o-mini"}, OrgBlockedModels: []string{"gpt-4o-mini"}},
	}
	for i := range policies {
		eff := policies[i]
		for _, model := range models {
			input := buildGatewayPolicyInput(agent, eff, "openai", model, 0, 0, 0, 0, "")
			allowed, reasons, err := engine.EvaluateGateway(context.Background(), input)
			require.NoError(t, err)
			assert.Equal(t, allowed, eff.modelPermitted(model), "policy %d %+v, model %q (rego reasons %v)", i, eff, model, reasons)
		}
	}
}
