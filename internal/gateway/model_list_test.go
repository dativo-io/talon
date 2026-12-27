package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/dativo-io/talon/internal/classifier"
	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/costs"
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
 {"id":"whisper-1","object":"model","created":1705948997,"owned_by":"system"},
 {"id":"ft:gpt-4o-mini-2024-07-18:acme::abc123","object":"model","created":1730000000,"owned_by":"org-SECRET-owner","permission":[{"id":"modelperm-SECRET"}]},
 {"id":"gpt-4o","object":"model","created":1715367049,"owned_by":"system"},
 {"object":"model"},
 {"id":42},
 {"id":"bad\u0007id"},
 "not-an-object"
]}`

// mlProviderModelIDs are the well-formed ids above, once each.
var mlProviderModelIDs = []string{"ft:gpt-4o-mini-2024-07-18:acme::abc123", "gpt-4o", "gpt-4o-mini", "gpt-4o-mini-2024-07-18", "gpt-5-mini", "whisper-1"}

// mlPricedIDs are the ids the pricing table can price (gpt-4o-mini-2024-07-18
// through its dated suffix).
var mlPricedIDs = []string{"gpt-4o", "gpt-4o-mini", "gpt-4o-mini-2024-07-18"}

// mlUpstream is the provider: it counts and records every request that
// reached it.
type mlUpstream struct {
	srv        *httptest.Server
	mu         sync.Mutex
	listCalls  int
	chatCalls  int
	otherCalls int
	listAuth   []string
	listOrg    []string
	listURIs   []string
	listStatus int
	listBody   string
	listFunc   http.HandlerFunc // when set, answers the model list instead
}

func newMLUpstream(t *testing.T) *mlUpstream {
	t.Helper()
	u := &mlUpstream{listStatus: http.StatusOK, listBody: mlProviderList}
	u.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/models":
			u.mu.Lock()
			u.listCalls++
			u.listAuth = append(u.listAuth, r.Header.Get("Authorization"))
			u.listOrg = append(u.listOrg, r.Header.Get("OpenAI-Organization"))
			u.listURIs = append(u.listURIs, r.URL.RequestURI())
			status, body, custom := u.listStatus, u.listBody, u.listFunc
			u.mu.Unlock()
			if custom != nil {
				custom(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Openai-Organization", "org-SECRET-header")
			w.Header().Set("X-Request-Id", "req_SECRET_header")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/chat/completions"):
			u.mu.Lock()
			u.chatCalls++
			u.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"cmpl_1","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`))
		default:
			u.mu.Lock()
			u.otherCalls++
			u.mu.Unlock()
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

// total is every request that reached the provider, on any path.
func (u *mlUpstream) total() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.listCalls + u.chatCalls + u.otherCalls
}

func (u *mlUpstream) answer(status int, body string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.listStatus, u.listBody = status, body
}

func (u *mlUpstream) answerWith(h http.HandlerFunc) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.listFunc = h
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
	stopped.ConfigPath = "agents/stopped/agent.talon.yaml"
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

func (e *mlEnv) chat(t *testing.T, key, model string, header ...string) *httptest.ResponseRecorder {
	t.Helper()
	return e.do(t, http.MethodPost, "/v1/proxy/openai/v1/chat/completions", key,
		`{"model":"`+model+`","messages":[{"role":"user","content":"Say hello in one word."}]}`, header...)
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

// mlLogs captures the gateway's structured log for one test.
type mlLogs struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *mlLogs) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

// entries returns the logged events with the given message.
func (l *mlLogs) entries(t *testing.T, msg string) []map[string]any {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []map[string]any
	for _, line := range strings.Split(l.b.String(), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var e map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &e), line)
		if e["message"] == msg {
			out = append(out, e)
		}
	}
	return out
}

func captureMLLogs(t *testing.T) *mlLogs {
	t.Helper()
	l := &mlLogs{}
	prev := log.Logger
	log.Logger = zerolog.New(l)
	t.Cleanup(func() { log.Logger = prev })
	return l
}

// metricSum sums a counter's data points; with key set, only those whose
// attribute key has the value.
func metricSum(metrics []metricdata.Metrics, name, key, value string) int64 {
	m := findMetric(metrics, name)
	if m == nil {
		return 0
	}
	var n int64
	for _, dp := range m.Data.(metricdata.Sum[int64]).DataPoints {
		if key == "" {
			n += dp.Value
			continue
		}
		if v, ok := dp.Attributes.Value(attribute.Key(key)); ok && v.AsString() == value {
			n += dp.Value
		}
	}
	return n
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

// TestModelList_ProviderListsNothing: an empty provider list is answered with
// an empty list, never an invented one.
func TestModelList_ProviderListsNothing(t *testing.T) {
	env := newMLEnv(t, nil, nil)
	env.up.answer(http.StatusOK, `{"object":"list","data":[]}`)
	rec := env.list(t, mlKeyA)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.JSONEq(t, `{"object":"list","data":[]}`, rec.Body.String())
	list, _ := env.up.counts()
	assert.Equal(t, 1, list)
	assert.Empty(t, env.records(t, "acme"))
}

// TestModelList_MixedListAnsweredWithExactlyTheAllowedIDs: one provider list
// mixing models every layer allows with models the company, the use case,
// the provider and the pricing table each exclude is answered with exactly
// the allowed ids, in the OpenAI list shape and nothing else. Each exclusion
// is the decision the gateway makes on a model request for that id.
func TestModelList_MixedListAnsweredWithExactlyTheAllowedIDs(t *testing.T) {
	refusedWith := map[string]string{
		"gpt-4o":       "model_not_allowed",    // company allows it; the use case's allowlist does not
		"gpt-5.2":      "model_not_allowed",    // both allow it; the provider blocks it
		"gpt-5.1":      "model_not_allowed",    // the company blocks it
		"gpt-4.1":      "model_not_allowed",    // the use case blocks it
		"gpt-4.1-mini": "model_not_allowed",    // outside the company allowlist; the use case cannot widen it
		"gpt-5.5":      "model_not_allowed",    // outside both allowlists
		"gpt-5-mini":   CodePricingUnavailable, // every list allows it; the pricing table cannot price it under the cap
	}
	allowed := []string{"gpt-4o-mini", "gpt-5.4-mini"}
	env := newMLEnv(t, func(c *GatewayConfig) {
		c.OrganizationPolicy.Constraints.AllowedModels = []string{"gpt-4o-mini", "gpt-5.4-mini", "gpt-4o", "gpt-5.2", "gpt-5.1", "gpt-4.1", "gpt-5-mini"}
		c.OrganizationPolicy.Constraints.BlockedModels = []string{"gpt-5.1"}
		p := c.Providers["openai"]
		p.BlockedModels = []string{"gpt-5.2"}
		c.Providers["openai"] = p
	}, nil, mlAgents(&PolicyOverride{
		AllowedModels: []string{"gpt-4o-mini", "gpt-5.4-mini", "gpt-5.2", "gpt-5.1", "gpt-4.1", "gpt-5-mini", "gpt-4.1-mini"},
		BlockedModels: []string{"gpt-4.1"},
	}, nil)...)
	var offered []string
	var entries []string
	for i, id := range append(append([]string{}, allowed...), mlSortedKeys(refusedWith)...) {
		offered = append(offered, id)
		entries = append(entries, fmt.Sprintf(`{"id":%q,"object":"model","created":%d,"owned_by":"org-SECRET-%d"}`, id, 1700000000+i, i))
	}
	env.up.answer(http.StatusOK, `{"object":"list","data":[`+strings.Join(entries, ",")+`]}`)

	rec := env.list(t, mlKeyA)
	assert.Equal(t, allowed, decodeMLList(t, rec).ids(), "exactly the ids every layer allows")
	body := rec.Body.String()
	for id := range refusedWith {
		assert.NotContains(t, body, fmt.Sprintf("%q", id), "a disallowed id never appears in the answer")
	}
	assert.NotContains(t, body, "SECRET")

	// Nothing but the OpenAI list fields, and no response metadata beyond the
	// content type and the gateway's own session echo.
	var raw map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &raw))
	assert.ElementsMatch(t, []string{"object", "data"}, mlMapKeys(raw))
	for _, e := range raw["data"].([]any) {
		assert.ElementsMatch(t, []string{"id", "object", "created", "owned_by"}, mlMapKeys(e.(map[string]any)))
	}
	var headers []string
	for k := range rec.Header() {
		headers = append(headers, k)
	}
	assert.ElementsMatch(t, []string{"Content-Type", "X-Talon-Session-Id"}, headers)
	list, _ := env.up.counts()
	assert.Equal(t, 1, list)

	// Filtered against the actual effective policy: a model request for each
	// offered id is admitted exactly when the id was listed, and refused with
	// the code of the layer that excludes it.
	for _, id := range offered {
		chat := env.chat(t, mlKeyA, id)
		if want, refused := refusedWith[id]; refused {
			require.Equal(t, http.StatusForbidden, chat.Code, "%s: %s", id, chat.Body.String())
			assert.Equal(t, want, providerErrorType(t, chat), id)
		} else {
			assert.Equal(t, http.StatusOK, chat.Code, "%s: %s", id, chat.Body.String())
		}
	}
}

// TestModelList_IdentityRefusals: discovery authenticates through the use
// case's key exactly like a model request and is refused for every identity
// that may not use the provider: unknown, missing, disabled, outside the
// use-case or company provider allowlist, under eu_strict, or without a
// readable provider credential under its own tenant. None reaches the
// provider or writes a record; each logs one line. Only the model path's
// agent_disabled and discovery's model_list_unavailable count in
// talon.gateway.errors.total, and the eu_strict denial counter never moves.
func TestModelList_IdentityRefusals(t *testing.T) {
	cases := []struct {
		name          string
		key           string
		mutate        func(*GatewayConfig)
		override      *PolicyOverride
		secretTenants []string
		deleteSecret  bool
		status        int
		code          string // error.type; "" = the status-mapped type
		logMsg        string // "" = refused before discovery (the auth path logs nothing)
		errorType     string // the one talon.gateway.errors.total value; "" = none
	}{
		{name: "unknown key", key: "talon-not-a-key", status: http.StatusUnauthorized, code: "invalid_agent_key", errorType: "auth"},
		{name: "no key", key: "", status: http.StatusUnauthorized, code: "invalid_agent_key", errorType: "auth"},
		{name: "disabled use case", key: mlKeyStopped, status: http.StatusForbidden, code: CodeAgentDisabled, logMsg: "gateway_agent_disabled_denied", errorType: CodeAgentDisabled},
		{
			name: "provider outside the use-case allowlist", key: mlKeyA, override: &PolicyOverride{AllowedProviders: []string{"anthropic"}},
			status: http.StatusForbidden, code: "provider_not_allowed", logMsg: "gateway_model_list_refused",
		},
		{
			name: "provider outside the company allowlist", key: mlKeyA, mutate: func(c *GatewayConfig) {
				c.OrganizationPolicy.Constraints.AllowedProviders = []string{"anthropic"}
			}, status: http.StatusForbidden, code: "provider_not_allowed", logMsg: "gateway_model_list_refused",
		},
		{
			name: "eu_strict excludes the provider", key: mlKeyA, mutate: func(c *GatewayConfig) {
				c.EffectiveSovereigntyMode = config.DataSovereigntyEUStrict
			}, status: http.StatusForbidden, logMsg: "gateway_model_list_refused",
		},
		{
			name: "provider credential of another tenant", key: mlKeyB, secretTenants: []string{"acme"},
			status: http.StatusInternalServerError, logMsg: "gateway_secret_get_failed", errorType: "model_list_unavailable",
		},
		{
			name: "provider credential deleted", key: mlKeyA, deleteSecret: true,
			status: http.StatusInternalServerError, logMsg: "gateway_secret_get_failed", errorType: "model_list_unavailable",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureMLLogs(t)
			env := newMLEnv(t, tc.mutate, tc.secretTenants, mlAgents(tc.override, nil)...)
			if tc.deleteSecret {
				require.NoError(t, env.sec.Delete(context.Background(), "openai-api-key"))
			}
			var rec *httptest.ResponseRecorder
			metrics := collectGatewayMetrics(t, func(context.Context) { rec = env.list(t, tc.key) })
			require.Equal(t, tc.status, rec.Code, rec.Body.String())
			if tc.code != "" {
				assert.Equal(t, tc.code, providerErrorType(t, rec))
			}
			for _, leak := range []string{`"gpt-4o-mini"`, mlProviderKey} {
				assert.NotContains(t, rec.Body.String(), leak)
			}
			assert.Equal(t, 0, env.up.total(), "nothing reaches the provider")
			assert.Empty(t, env.records(t, "acme"), "no evidence record")
			assert.Empty(t, env.records(t, "globex"), "no evidence record")
			errCount := metricSum(metrics, "talon.gateway.errors.total", "", "")
			if tc.errorType == "" {
				assert.Zero(t, errCount, "no gateway error value of its own")
			} else {
				assert.Equal(t, int64(1), errCount)
				assert.Equal(t, int64(1), metricSum(metrics, "talon.gateway.errors.total", "error_type", tc.errorType))
			}
			assert.Zero(t, metricSum(metrics, "talon.sovereignty.provider_denied_total", "", ""), "a metadata call never moves the eu_strict denial counter")
			assert.Zero(t, metricSum(metrics, "talon.gateway.requests.total", "status", "blocked"), "not counted as a governed request")
			if tc.logMsg != "" {
				got := logs.entries(t, tc.logMsg)
				require.Len(t, got, 1, "one %s log line", tc.logMsg)
				assert.Equal(t, modelListPath, got[0]["path"], "the log line names the discovery path")
			}
			assert.Empty(t, logs.entries(t, "gateway_model_list"), "no list was served")

			// A model request with the same identity gets the same answer, and
			// a disabled use case's model request keeps its signed denial.
			if tc.status == http.StatusUnauthorized || tc.code == CodeAgentDisabled {
				chat := env.chat(t, tc.key, "gpt-4o-mini")
				require.Equal(t, tc.status, chat.Code)
				if tc.status == http.StatusUnauthorized {
					assert.JSONEq(t, chat.Body.String(), rec.Body.String(), "the same 401 a model request gets")
				} else {
					assert.Len(t, env.records(t, "acme"), 1)
				}
			}
		})
	}

	t.Run("the vault records the refused credential read", func(t *testing.T) {
		env := newMLEnv(t, nil, []string{"acme"})
		require.Equal(t, http.StatusInternalServerError, env.list(t, mlKeyB).Code)
		audit, err := env.sec.AuditLog(context.Background(), "globex", "openai-api-key", 10)
		require.NoError(t, err)
		require.Len(t, audit, 1)
		assert.False(t, audit[0].Allowed)
		assert.Equal(t, "support-b", audit[0].AgentID)
	})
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

// TestModelList_NotGovernedTraffic: discovery changes nothing a budget, the
// console or `talon costs` reads, asserted on the real state: no evidence
// record (the use case stays "Waiting for its first request"), no daily or
// monthly spend as the budget gate reads it, no in-flight budget claim, no
// session row and no session reservation, an empty `talon costs` report, no
// gateway request metric and no metrics event. The next model request moves
// every one of them, so the instruments are live.
func TestModelList_NotGovernedTraffic(t *testing.T) {
	override := &PolicyOverride{MaxDailyCost: 50, MaxMonthlyCost: 500, MaxSessionCost: 5}
	env := newMLEnv(t, nil, nil, mlAgents(override, nil)...)
	spy := &metricsRecorderSpy{}
	env.gw.SetMetricsRecorder(spy)
	sessStore, err := session.NewStore(filepath.Join(t.TempDir(), "sess.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = sessStore.Close() })
	env.gw.SetSessionStore(sessStore)
	ctx := context.Background()
	_, err = sessStore.GetOrCreateExternal(ctx, "acme", "support-a", "sess-existing", session.SourceClientAsserted)
	require.NoError(t, err)
	existing, err := sessStore.GetByExternal(ctx, "acme", "support-a", "sess-existing")
	require.NoError(t, err)
	agent := env.gw.registry.Current().identities[0]
	require.Equal(t, "support-a", agent.Name)

	state := func() (daily, monthly float64, sess *session.Session, report *costs.PeriodReport) {
		t.Helper()
		var unavailable bool
		daily, monthly, unavailable = env.gw.agentCostTotals(ctx, agent)
		require.False(t, unavailable)
		sess, err := sessStore.GetByExternal(ctx, "acme", "support-a", "sess-existing")
		require.NoError(t, err)
		report, err = costs.BuildPeriodReport(ctx, env.ev, costs.PeriodQuery{
			TenantID: "acme", AgentID: "support-a", Preset: costs.PresetMonth,
		}, "USD")
		require.NoError(t, err)
		return daily, monthly, sess, report
	}

	metrics := collectGatewayMetrics(t, func(context.Context) {
		for i := 0; i < 3; i++ {
			decodeMLList(t, env.list(t, mlKeyA, "X-Talon-Session-ID", "sess-existing"))
		}
		decodeMLList(t, env.list(t, mlKeyA, "X-Talon-Session-ID", "sess-new"))
	})
	daily, monthly, sess, report := state()
	assert.Zero(t, daily, "no daily spend")
	assert.Zero(t, monthly, "no monthly spend")
	assert.Zero(t, sess.TotalCost)
	assert.Zero(t, sess.TotalTokens)
	assert.Zero(t, sess.ReservedCost, "no session reservation")
	assert.True(t, existing.UpdatedAt.Equal(sess.UpdatedAt), "the session row is untouched")
	_, err = sessStore.GetByExternal(ctx, "acme", "support-a", "sess-new")
	assert.ErrorIs(t, err, session.ErrSessionNotFound, "no session row is created")
	env.gw.agentInflight.mu.Lock()
	assert.Empty(t, env.gw.agentInflight.m, "no in-flight budget claim")
	env.gw.agentInflight.mu.Unlock()
	assert.Empty(t, report.Current.Receipt.Amounts, "no recorded cost")
	assert.Zero(t, report.Current.Receipt.Records)
	assert.Zero(t, report.Current.ModelRequests)
	assert.Empty(t, report.Breakdown.Rows)
	assert.Empty(t, env.records(t, "acme"), "no evidence record: the use case is still waiting for its first request")
	assert.Zero(t, metricSum(metrics, "talon.gateway.requests.total", "", ""), "no gateway request metric")
	assert.Zero(t, metricSum(metrics, "talon.cache.misses", "", ""), "no per-request cache metric")
	assert.Equal(t, 0, spy.count(), "no metrics event (console traffic, cost, latency)")
	_, chat := env.up.counts()
	assert.Equal(t, 0, chat, "no inference")

	// The instruments are live: one model request moves every one of them.
	metrics = collectGatewayMetrics(t, func(context.Context) {
		require.Equal(t, http.StatusOK, env.chat(t, mlKeyA, "gpt-4o-mini", "X-Talon-Session-ID", "sess-existing").Code)
	})
	daily, monthly, sess, report = state()
	assert.Positive(t, daily)
	assert.Positive(t, monthly)
	assert.Positive(t, sess.TotalCost)
	assert.Equal(t, 15, sess.TotalTokens)
	assert.Equal(t, 1, report.Current.ModelRequests)
	// This gateway stamps no currency: the amount is listed apart, without a unit.
	require.NotNil(t, report.Current.Receipt.UnknownCurrency)
	assert.Positive(t, report.Current.Receipt.UnknownCurrency.Amount)
	assert.Equal(t, int64(1), metricSum(metrics, "talon.gateway.requests.total", "", ""))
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
		env := newMLEnv(t, nil, nil, mlAgents(&PolicyOverride{AllowedModels: []string{"gpt-4o-mini", "gpt-5-mini"}}, nil)...)
		if discoverFirst {
			decodeMLList(t, env.list(t, mlKeyA))
		}
		var out outcome
		// Allowed; not allowed; allowed without a price; neither.
		for _, model := range []string{"gpt-4o-mini", "gpt-4o", "gpt-5-mini", "gpt-5-nano"} {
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
	assert.Equal(t, []int{http.StatusOK, http.StatusForbidden, http.StatusForbidden, http.StatusForbidden}, after.codes)
	assert.Equal(t, []string{"", "model_not_allowed", CodePricingUnavailable, "model_not_allowed"}, after.types)
	assert.Len(t, after.decisions, 4, "one record per model request")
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
			logs := captureMLLogs(t)
			env := newMLEnv(t, nil, nil)
			env.up.answer(tc.status, tc.body)
			rec := env.list(t, mlKeyA)
			require.Equal(t, http.StatusBadGateway, rec.Code, rec.Body.String())
			assert.Contains(t, rec.Body.String(), tc.wantMsg)
			for _, leak := range []string{"SECRET", "sk-proj", "gpt-4o"} {
				assert.NotContains(t, rec.Body.String(), leak)
			}
			assert.Empty(t, env.records(t, "acme"))
			failed := logs.entries(t, "gateway_model_list_upstream_failed")
			require.Len(t, failed, 1)
			assert.NotContains(t, fmt.Sprint(failed[0]), "SECRET", "the provider's body is not logged either")
		})
	}

	t.Run("provider unreachable", func(t *testing.T) {
		env := newMLEnv(t, nil, nil)
		env.up.srv.Close()
		metrics := collectGatewayMetrics(t, func(context.Context) {
			rec := env.list(t, mlKeyA)
			require.Equal(t, http.StatusBadGateway, rec.Code, rec.Body.String())
		})
		assert.Equal(t, int64(1), metricSum(metrics, "talon.gateway.errors.total", "error_type", "model_list_unavailable"), "a failed discovery is a gateway error")
	})
}

// TestModelList_SlowProviderIsBoundedByTheRequestTimeout: the provider call
// is bounded by the gateway's request_timeout for the whole exchange, so a
// provider that never answers, or stalls inside its answer, yields a 502
// instead of holding the client.
func TestModelList_SlowProviderIsBoundedByTheRequestTimeout(t *testing.T) {
	for _, tc := range []struct {
		name         string
		headersFirst bool
	}{
		{"provider never answers", false},
		{"provider stalls inside its answer", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newMLEnv(t, func(c *GatewayConfig) { c.Timeouts.RequestTimeout = "300ms" }, nil)
			release := make(chan struct{})
			t.Cleanup(func() { close(release) })
			env.up.answerWith(func(w http.ResponseWriter, r *http.Request) {
				if tc.headersFirst {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"gpt-4o-mini"},`))
					w.(http.Flusher).Flush()
				}
				select {
				case <-r.Context().Done():
				case <-release:
				}
			})
			done := make(chan *httptest.ResponseRecorder, 1)
			start := time.Now()
			go func() { done <- env.list(t, mlKeyA) }()
			select {
			case rec := <-done:
				assert.Less(t, time.Since(start), 5*time.Second, "bounded by request_timeout (300ms)")
				require.Equal(t, http.StatusBadGateway, rec.Code, rec.Body.String())
				assert.Contains(t, rec.Body.String(), "could not be read")
				assert.NotContains(t, rec.Body.String(), "gpt-4o-mini")
			case <-time.After(15 * time.Second):
				t.Fatal("discovery was not bounded by request_timeout")
			}
			list, _ := env.up.counts()
			assert.Equal(t, 1, list)
			assert.Empty(t, env.records(t, "acme"))
		})
	}
}

// mlGuard stands in for the air-gap egress guard: serve installs it as the
// gateway's upstream transport (GatewayConfig.UpstreamTransport) and the
// gateway hands it the base transport through SetBase.
type mlGuard struct {
	mu   sync.Mutex
	base http.RoundTripper
	deny bool
	seen []string
}

func (g *mlGuard) SetBase(rt http.RoundTripper) { g.base = rt }

func (g *mlGuard) RoundTrip(r *http.Request) (*http.Response, error) {
	g.mu.Lock()
	g.seen = append(g.seen, r.Method+" "+r.URL.Path+" "+r.Header.Get("Authorization"))
	deny := g.deny
	g.mu.Unlock()
	if deny {
		return nil, errors.New("egress blocked by test guard")
	}
	return g.base.RoundTrip(r)
}

// TestModelList_ProviderCallUsesTheGatewayTransport: the provider call goes
// through the gateway's own upstream client, the one model requests use,
// with its configured transport: a guard there sees the call and can refuse
// it, in which case nothing reaches the provider.
func TestModelList_ProviderCallUsesTheGatewayTransport(t *testing.T) {
	for _, deny := range []bool{false, true} {
		t.Run(fmt.Sprintf("guard denies=%t", deny), func(t *testing.T) {
			guard := &mlGuard{deny: deny}
			env := newMLEnv(t, func(c *GatewayConfig) { c.UpstreamTransport = guard }, nil)
			rec := env.list(t, mlKeyA)
			assert.Equal(t, []string{"GET /v1/models Bearer " + mlProviderKey}, guard.seen)
			list, _ := env.up.counts()
			if deny {
				require.Equal(t, http.StatusBadGateway, rec.Code, rec.Body.String())
				assert.Equal(t, 0, list, "refused at the transport: nothing reached the provider")
			} else {
				assert.Equal(t, mlPricedIDs, decodeMLList(t, rec).ids())
				assert.Equal(t, 1, list)
			}
		})
	}
}

// TestModelList_RateLimited: discovery spends the use case's rate limit like
// any request; a refusal writes no record and logs the model path's
// gateway_rate_limited line, which, as on the model path, is no gateway error.
func TestModelList_RateLimited(t *testing.T) {
	logs := captureMLLogs(t)
	env := newMLEnv(t, func(c *GatewayConfig) { c.RateLimits.PerAgentRequestsPerMin = 1 }, nil)
	decodeMLList(t, env.list(t, mlKeyA))
	var rec *httptest.ResponseRecorder
	metrics := collectGatewayMetrics(t, func(context.Context) { rec = env.list(t, mlKeyA) })
	require.Equal(t, http.StatusTooManyRequests, rec.Code, rec.Body.String())
	assert.Equal(t, "rate_limited", providerErrorType(t, rec))
	list, _ := env.up.counts()
	assert.Equal(t, 1, list)
	assert.Empty(t, env.records(t, "acme"))
	assert.Zero(t, metricSum(metrics, "talon.gateway.errors.total", "", ""))
	limited := logs.entries(t, "gateway_rate_limited")
	require.Len(t, limited, 1)
	assert.Equal(t, modelListPath, limited[0]["path"])
}

// TestModelList_ObservableWithoutEvidence: a served list writes no evidence
// record and no second store, and stays observable through the existing
// diagnostics: one gateway_model_list log line naming the use case, tenant,
// provider and counts, and one vault access-log entry for the provider key
// read under the use case's identity (`talon secrets audit`).
func TestModelList_ObservableWithoutEvidence(t *testing.T) {
	logs := captureMLLogs(t)
	env := newMLEnv(t, nil, nil)
	decodeMLList(t, env.list(t, mlKeyA))

	served := logs.entries(t, "gateway_model_list")
	require.Len(t, served, 1)
	for k, v := range map[string]any{"agent": "support-a", "tenant_id": "acme", "provider": "openai", "path": modelListPath, "upstream_models": float64(len(mlProviderModelIDs)), "listed": float64(len(mlPricedIDs))} {
		assert.Equal(t, v, served[0][k], k)
	}
	assert.NotContains(t, fmt.Sprint(served[0]), mlProviderKey)
	audit, err := env.sec.AuditLog(context.Background(), "acme", "openai-api-key", 10)
	require.NoError(t, err)
	require.Len(t, audit, 1, "the provider key read is in the vault's access log")
	assert.True(t, audit[0].Allowed)
	assert.Equal(t, "support-a", audit[0].AgentID)
	assert.Empty(t, env.records(t, "acme"))
}

// TestModelList_GenericOpenAICompatibleProvider: the route is the gateway's
// OpenAI-compatible surface for every OpenAI-family provider, not for one
// client. A self-hosted provider (no credential, zero-cost in the pricing
// table) lists what it serves minus its own policy, called without any
// credential; a provider the pricing table does not know lists nothing while
// a cap binds, because a request for any of its models is refused.
func TestModelList_GenericOpenAICompatibleProvider(t *testing.T) {
	env := newMLEnv(t, func(c *GatewayConfig) {
		base := c.Providers["openai"].BaseURL
		c.Providers["ollama"] = ProviderConfig{Enabled: true, BaseURL: base, BlockedModels: []string{"gpt-4o"}}
		c.Providers["vllm-internal"] = ProviderConfig{Enabled: true, BaseURL: base, SecretName: "openai-api-key"}
	}, nil)

	rec := env.do(t, http.MethodGet, "/v1/proxy/ollama/v1/models", mlKeyA, "")
	got := decodeMLList(t, rec)
	assert.Equal(t, []string{"ft:gpt-4o-mini-2024-07-18:acme::abc123", "gpt-4o-mini", "gpt-4o-mini-2024-07-18", "gpt-5-mini", "whisper-1"}, got.ids())
	for _, m := range got.Data {
		assert.Equal(t, "ollama", m.OwnedBy)
	}
	assert.Equal(t, []string{""}, env.up.listAuth, "a provider without a credential is called without one")
	chat := env.do(t, http.MethodPost, "/v1/proxy/ollama/v1/chat/completions", mlKeyA, `{"model":"gpt-5-mini","messages":[{"role":"user","content":"hi"}]}`)
	assert.Equal(t, http.StatusOK, chat.Code, chat.Body.String())

	assert.Empty(t, decodeMLList(t, env.do(t, http.MethodGet, "/v1/proxy/vllm-internal/v1/models", mlKeyA, "")).ids())
	chat = env.do(t, http.MethodPost, "/v1/proxy/vllm-internal/v1/chat/completions", mlKeyA, `{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`)
	require.Equal(t, http.StatusForbidden, chat.Code, chat.Body.String())
	assert.Equal(t, CodePricingUnavailable, providerErrorType(t, chat))
}

// TestModelList_IsNotAGenericGetProxy: only GET on <provider>/v1/models of
// an OpenAI-family provider is discovery, and the provider is only ever
// asked for that one fixed path; any other method or path keeps today's 405
// and reaches nothing, and a client query string is not forwarded.
func TestModelList_IsNotAGenericGetProxy(t *testing.T) {
	env := newMLEnv(t, nil, nil)
	for _, method := range []string{http.MethodHead, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions} {
		rec := env.do(t, method, mlListPath, mlKeyA, "")
		assert.Equal(t, http.StatusMethodNotAllowed, rec.Code, "%s %s", method, mlListPath)
	}
	for _, path := range []string{
		"/v1/proxy/openai/v1/chat/completions",
		"/v1/proxy/openai/v1/responses",
		"/v1/proxy/openai/v1/models/gpt-4o",
		"/v1/proxy/openai/v1/models/",
		"/v1/proxy/openai/v1//models",
		"/v1/proxy/openai/models",
		"/v1/proxy/openai/v2/models",
		"/v1/proxy/openai/v1/files",
		"/v1/proxy/openai/v1/organization/projects",
		"/v1/proxy/anthropic/v1/models",
	} {
		rec := env.do(t, http.MethodGet, path, mlKeyA, "")
		assert.Equal(t, http.StatusMethodNotAllowed, rec.Code, "GET %s: %s", path, rec.Body.String())
	}
	assert.Equal(t, 0, env.up.total(), "nothing reached the provider")

	decodeMLList(t, env.do(t, http.MethodGet, mlListPath+"?limit=1&after=x&path=/v1/files", mlKeyA, ""))
	assert.Equal(t, []string{"/v1/models"}, env.up.listURIs, "the provider is asked for the fixed path only, without the client's query")
}

// TestModelPermitted_MatchesRegoPolicy pins modelPermitted, the Go mirror of
// the model rules, to the policy engine that decides model requests, over the
// full cross product of the list shapes the rules distinguish, for each of the
// six lists (organization, use case and provider; allowed and blocked): allow
// lists unrestricted, a two-id list, or a padded literal; block lists empty,
// one id, the "*" wildcard, or a padded "*" that is not the wildcard. That is
// 1,728 policies, each checked for a listed id and its padded variant (an
// empty id is out of scope: discovery never evaluates one).
func TestModelPermitted_MatchesRegoPolicy(t *testing.T) {
	engine := testGatewayPolicy(t)
	agent := testIdentity("parity", "t", "k", nil)
	const id, padded = "gpt-4o", " gpt-4o "
	allowShapes := [][]string{nil, {"gpt-4o-mini", id}, {padded}}
	blockShapes := [][]string{nil, {id}, {"*"}, {" * "}}
	checked, mismatches := 0, 0
	for n := 0; n < 27*64; n++ {
		eff := EffectivePolicy{
			OrgAllowedModels: allowShapes[n%3], AllowedModels: allowShapes[n/3%3], ProviderAllowedModels: allowShapes[n/9%3],
			OrgBlockedModels: blockShapes[n/27%4], BlockedModels: blockShapes[n/108%4], ProviderBlockedModels: blockShapes[n/432%4],
		}
		for _, model := range []string{id, padded} {
			allowed, reasons, err := engine.EvaluateGateway(context.Background(), buildGatewayPolicyInput(agent, eff, "openai", model, 0, 0, 0, 0, ""))
			require.NoError(t, err)
			checked++
			if got := eff.modelPermitted(model); got != allowed {
				mismatches++
				t.Errorf("policy %+v, id %q: modelPermitted=%t, engine=%t (reasons %v)", eff, model, got, allowed, reasons)
				if mismatches == 10 {
					t.FailNow()
				}
			}
		}
	}
	assert.Equal(t, 27*64*2, checked)
}

func mlSortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func mlMapKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}
