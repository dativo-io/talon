package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/classifier"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/policy"
	"github.com/dativo-io/talon/internal/pricing"
	"github.com/dativo-io/talon/internal/secrets"
	"github.com/dativo-io/talon/internal/session"
	"github.com/dativo-io/talon/internal/testutil"
)

// Preventive budget governance for the agent daily/monthly caps: the caps
// are enforced BEFORE dispatch, hold under concurrency across sessions, and
// fail closed when the state they depend on cannot be established. Every
// denial here is proven preventive by the upstream call counter (AGENTS.md
// "Preventive-control proof"), never by the status code alone.

type budgetUpstream struct {
	calls   atomic.Int64
	handler atomic.Pointer[http.HandlerFunc]
}

func (u *budgetUpstream) set(h http.HandlerFunc) { u.handler.Store(&h) }

// newBudgetGateway builds an enforce gateway for one agent ("coder-a" in
// "tenant-a") with the given override and estimator. The openai upstream
// answers with a fixed usage unless the test installs its own handler.
func newBudgetGateway(t testing.TB, override *PolicyOverride, estimator CostEstimator) (gw *Gateway, evStore *evidence.Store, sessStore *session.Store, h http.Handler, up *budgetUpstream) {
	t.Helper()
	up = &budgetUpstream{}
	up.set(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"cmpl_1","choices":[{"message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`))
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		up.calls.Add(1)
		(*up.handler.Load())(w, r)
	}))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	cfg := &GatewayConfig{
		Enabled: true, ListenPrefix: "/v1/proxy",
		Providers: map[string]ProviderConfig{
			"openai":    {Enabled: true, BaseURL: srv.URL, SecretName: "openai-key"},
			"anthropic": {Enabled: true, BaseURL: srv.URL, SecretName: "openai-key"},
		},
		OrganizationPolicy: OrganizationPolicy{Defaults: OrgDefaults{PIIAction: "warn", ResponsePIIAction: "allow"}},
		RateLimits:         RateLimitsConfig{GlobalRequestsPerMin: 100000, PerAgentRequestsPerMin: 100000},
		Timeouts:           TimeoutsConfig{ConnectTimeout: "5s", RequestTimeout: "30s", StreamIdleTimeout: "60s"},
	}
	require.NoError(t, cfg.Validate())
	if override == nil {
		override = &PolicyOverride{PIIAction: "warn"}
	}
	registry := testRegistry(testIdentity("coder-a", "tenant-a", sbTenantKeyA, override))
	evStore, err := evidence.NewStore(filepath.Join(dir, "e.db"), testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = evStore.Close() })
	secStore, err := secrets.NewSecretStore(filepath.Join(dir, "s.db"), testutil.TestEncryptionKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = secStore.Close() })
	require.NoError(t, secStore.Set(context.Background(), "openai-key", []byte("sk-test-000-budget"), secrets.ACL{Tenants: []string{"tenant-a"}, Agents: []string{"*"}}))
	policyEngine, err := policy.NewGatewayEngine(context.Background())
	require.NoError(t, err)
	sessStore, err = session.NewStore(filepath.Join(dir, "sess.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = sessStore.Close() })
	gw, err = NewGateway(cfg, NewRegistryHolder(registry), classifier.MustNewScanner(), evStore, secStore, policyEngine, estimator)
	require.NoError(t, err)
	gw.SetSessionStore(sessStore)
	gw.SetPricingCurrency("USD")
	r := chi.NewRouter()
	r.Route("/v1/proxy", func(r chi.Router) { r.Handle("/*", gw) })
	return gw, evStore, sessStore, r, up
}

func agentSpendToday(t *testing.T, evStore *evidence.Store, tenant, agent string) float64 {
	t.Helper()
	now := time.Now().UTC()
	byAgent, err := evStore.CostByAgent(context.Background(), tenant, time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC), now.Add(time.Minute))
	require.NoError(t, err)
	return byAgent[agent]
}

// TestBudget_ConcurrentSessions_AgentCapHardBound: an agent daily cap of 3
// at a flat 1.0 estimate/actual, five concurrent first requests on five
// DIFFERENT sessions — before the in-flight ledger all five read the same
// zero spend and all five reached the provider. Now exactly three do.
func TestBudget_ConcurrentSessions_AgentCapHardBound(t *testing.T) {
	gw, evStore, _, h, up := newBudgetGateway(t, &PolicyOverride{PIIAction: "warn", MaxDailyCost: 3}, sbFlatEstimator)
	const n = 5
	var wg sync.WaitGroup
	codes := make([]int, n)
	bodies := make([]string, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			rec := sbDo(t, h, "openai", sbTenantKeyA, "sess-"+string(rune('a'+i)))
			codes[i], bodies[i] = rec.Code, rec.Body.String()
		}(i)
	}
	wg.Wait()
	allowed, denied := 0, 0
	for i, c := range codes {
		switch c {
		case http.StatusOK:
			allowed++
		case http.StatusForbidden:
			denied++
			assert.Contains(t, bodies[i], "budget_exceeded")
		default:
			t.Fatalf("request %d: unexpected status %d: %s", i, c, bodies[i])
		}
	}
	assert.Equal(t, 3, allowed, "cap 3 at 1.0/request admits exactly 3 across sessions")
	assert.Equal(t, 2, denied)
	assert.Equal(t, int64(3), up.calls.Load(), "denied requests never reach the provider")
	assert.InDelta(t, 3.0, agentSpendToday(t, evStore, "tenant-a", "coder-a"), 1e-9, "settled spend equals the admitted requests")
	assert.Zero(t, gw.agentInflight.pending(agentInflightKey(testIdentity("coder-a", "tenant-a", "", nil))), "every in-flight claim released")
}

// TestBudget_HealthyState_Unaffected: with healthy stores and a priced
// model, capped traffic flows exactly as before — allowed records, settled
// spend accumulating, no claim left behind.
func TestBudget_HealthyState_Unaffected(t *testing.T) {
	gw, evStore, sessStore, h, up := newBudgetGateway(t, &PolicyOverride{PIIAction: "warn", MaxDailyCost: 100, MaxSessionCost: 50}, sbEstimator)
	for i := 0; i < 3; i++ {
		rec := sbDo(t, h, "openai", sbTenantKeyA, "sess-healthy")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	}
	assert.Equal(t, int64(3), up.calls.Load())
	ev := lastGatewayEvidence(t, evStore, "tenant-a")
	assert.True(t, ev.PolicyDecision.Allowed)
	assert.Empty(t, ev.GatewayAnnotations, "healthy state carries no budget-gap annotation")
	assert.InDelta(t, 3*sbActual, agentSpendToday(t, evStore, "tenant-a", "coder-a"), 1e-9)
	sess, err := sessStore.GetByExternal(context.Background(), "tenant-a", "coder-a", "sess-healthy")
	require.NoError(t, err)
	assert.InDelta(t, 3*sbActual, sess.TotalCost, 1e-9)
	assert.Zero(t, sess.ReservedCost)
	assert.Zero(t, gw.agentInflight.pending(agentInflightKey(testIdentity("coder-a", "tenant-a", "", nil))))
}

// TestBudget_AgentSpendUnreadable_FailClosed: the agent spend read fails
// while a daily cap binds. The request is denied 503 budget_unavailable
// before any dispatch, and the signed deny record carries the
// agent_budget_unavailable annotation (which used to be silently dropped by
// the annotation registry) so exhaustion and system failure are told apart.
func TestBudget_AgentSpendUnreadable_FailClosed(t *testing.T) {
	gw, evStore, _, h, up := newBudgetGateway(t, &PolicyOverride{PIIAction: "warn", MaxDailyCost: 3}, sbEstimator)
	gw.budgetReadHook = func(context.Context) error { return errors.New("injected: evidence store unreachable") }

	rec := sbDo(t, h, "openai", sbTenantKeyA, "sess-unreadable")
	require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	assert.Equal(t, CodeBudgetUnavailable, providerErrorType(t, rec))
	assert.Equal(t, int64(0), up.calls.Load(), "a request whose budget state is unknown must not reach the provider")

	ev := lastGatewayEvidence(t, evStore, "tenant-a")
	assertEnforcedDenial(t, ev)
	assert.Contains(t, ev.GatewayAnnotations, "agent_budget_unavailable")
	assert.Contains(t, strings.Join(ev.PolicyDecision.Reasons, " "), "budget state unavailable")
	assert.NotContains(t, strings.Join(ev.PolicyDecision.Reasons, " "), "budget_exceeded", "system failure is not exhaustion")
	assert.Nil(t, ev.CostBudget, "no cap was exceeded; the deny carries no exhaustion detail")

	// The store recovers: the very next request is admitted (retriable code).
	gw.budgetReadHook = nil
	rec = sbDo(t, h, "openai", sbTenantKeyA, "sess-unreadable")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, int64(1), up.calls.Load())
}

// TestBudget_EvidenceStoreOutage_FailClosed: a real outage (store closed)
// — no spend read, and no record could be written either. The client gets
// the operational error, nothing is dispatched, and no receipt is claimed.
func TestBudget_EvidenceStoreOutage_FailClosed(t *testing.T) {
	_, evStore, _, h, up := newBudgetGateway(t, &PolicyOverride{PIIAction: "warn", MaxDailyCost: 3}, sbEstimator)
	require.NoError(t, evStore.Close())
	rec := sbDo(t, h, "openai", sbTenantKeyA, "")
	require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	assert.Equal(t, CodeBudgetUnavailable, providerErrorType(t, rec))
	assert.Equal(t, int64(0), up.calls.Load())
	assert.NotContains(t, rec.Header().Get("X-Talon-Evidence-ID"), "ev_", "no audit receipt may be claimed for an unrecorded denial")
}

// TestBudget_UnpricedModel_DeniedUnderCap: a model the pricing table does
// not know would be admitted and settled at a flat fallback that
// under-counts frontier models by an order of magnitude. Under a binding
// cap the request is denied pricing_unavailable before dispatch; a priced
// model on the same agent is unaffected.
func TestBudget_UnpricedModel_DeniedUnderCap(t *testing.T) {
	list := priceListOf(t, "providers: {anthropic: {models: {claude-sonnet-5: {input_per_1m: 3, output_per_1m: 15}}}}")
	_, evStore, _, h, up := newBudgetGateway(t, &PolicyOverride{PIIAction: "warn", MaxDailyCost: 5}, PricingTableEstimator(list))

	rec := sbDo(t, h, "openai", sbTenantKeyA, "")
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Equal(t, CodePricingUnavailable, providerErrorType(t, rec))
	for _, want := range []string{"was not sent", "runs `talon costs pricing update` and restarts talon serve"} {
		assert.Contains(t, rec.Body.String(), want, "the error says what is missing and whose step is next: this release ships a price for the model")
	}
	assert.Equal(t, int64(0), up.calls.Load(), "an unpriced request under a cap never reaches the provider")
	ev := lastGatewayEvidence(t, evStore, "tenant-a")
	assertEnforcedDenial(t, ev)
	assert.Equal(t, []string{`pricing_unavailable: model "gpt-4o-mini" on provider "openai" has no price`}, ev.PolicyDecision.Reasons, "the signed reason carries the code (#760)")
	require.Len(t, ev.Explanations, 1)
	assert.Equal(t, "POLICY_DENIED_COST", ev.Explanations[0].Code)
	assert.Contains(t, ev.Explanations[0].Fix, "Give the model a price", "raising a limit would not help")

	rec = sbDo(t, h, "anthropic", sbTenantKeyA, "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, int64(1), up.calls.Load())
	ev = lastGatewayEvidence(t, evStore, "tenant-a")
	assert.True(t, ev.PolicyDecision.Allowed)
	assert.True(t, ev.Execution.PricingKnown)
}

func priceListOf(t *testing.T, list string) *pricing.PricingTable {
	t.Helper()
	path := filepath.Join(t.TempDir(), "operator", "models.yaml")
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(list), 0o600))
	table, err := pricing.Load(path)
	require.NoError(t, err)
	return table
}

// askFor sends one request for model to an OpenAI-shaped provider.
func askFor(h http.Handler, provider, model string) *httptest.ResponseRecorder {
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/proxy/"+provider+"/v1/chat/completions",
		strings.NewReader(`{"model":"`+model+`","messages":[{"role":"user","content":"hi"}]}`))
	req.Header.Set("Authorization", "Bearer "+sbTenantKeyA)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// TestBudget_AMalformedOverrideIsRefusedUnderCap (#760): an entry that states no
// price is not priced by the entry it overrides, neither a dated ID by its model
// nor an alias by its parent. Under a cap the request is refused, the provider
// receives nothing, and the message names what the operator does about it.
func TestBudget_AMalformedOverrideIsRefusedUnderCap(t *testing.T) {
	const rates = "{input_per_1m: 2.5, output_per_1m: 10}"
	list := priceListOf(t, `
providers:
  openai: {models: {gpt-4o: `+rates+`, gpt-4o-2024-08-06: {input: 3, output: 12}, zero: {input_per_1m: 0, output_per_1m: 0}}}
  eu: {inherit: openai, models: {gpt-4o: {input: 4, output: 16}, gpt-4.1: `+rates+`}}
  lab: {models: {}}
`)
	gw, evStore, _, h, up := newBudgetGateway(t, &PolicyOverride{PIIAction: "warn", MaxDailyCost: 5}, PricingTableEstimator(list))
	for _, name := range []string{"eu", "lab"} {
		gw.config.Providers[name] = gw.config.Providers["openai"]
	}

	const next = ", gives `revision` a new name and restarts talon serve"
	for _, tc := range []struct{ provider, model, step string }{
		{"openai", "gpt-4o-2024-08-06", "corrects providers.openai.models.gpt-4o-2024-08-06 there, which states no price" + next},
		{"eu", "gpt-4o", "corrects providers.eu.models.gpt-4o there, which states no price" + next},
		{"eu", "gpt-4o-2024-08-06", "corrects providers.openai.models.gpt-4o-2024-08-06 there, which states no price" + next},
		{"openai", "gpt-4.1", "runs `talon costs pricing update` and restarts talon serve"},
		{"openai", "gpt-block_on_pii-9", "adds the model there under providers.openai "},
	} {
		rec := askFor(h, tc.provider, tc.model)
		name := tc.provider + "/" + tc.model
		require.Equal(t, http.StatusForbidden, rec.Code, "%s: %s", name, rec.Body.String())
		assert.Equal(t, CodePricingUnavailable, providerErrorType(t, rec), name)
		var answer struct{ Error struct{ Message string } }
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &answer))
		assert.Contains(t, answer.Error.Message, tc.step, name)
		assert.Contains(t, answer.Error.Message, fmt.Sprintf("model %q on provider %q", tc.model, tc.provider))
		assert.NotContains(t, answer.Error.Message, "models.yaml", "where the list is on the operator's disk is not the application's business")

		ev := lastGatewayEvidence(t, evStore, "tenant-a")
		assertEnforcedDenial(t, ev)
		assert.True(t, evStore.VerifyRecord(ev), "the refusal is signed")
		assert.Equal(t, []string{fmt.Sprintf("pricing_unavailable: model %q on provider %q has no price", tc.model, tc.provider)}, ev.PolicyDecision.Reasons)
		require.Len(t, ev.Explanations, 1)
		assert.Equal(t, "POLICY_DENIED_COST", ev.Explanations[0].Code, name)
		assert.Zero(t, ev.Execution.Cost)
	}
	assert.Zero(t, up.calls.Load(), "a refused request never reaches the provider")

	for i, ok := range [][2]string{{"openai", "gpt-4o"}, {"openai", "gpt-4o-2024-11-20"}, {"openai", "zero"}, {"eu", "gpt-4.1"}, {"lab", "anything"}} {
		rec := askFor(h, ok[0], ok[1])
		require.Equal(t, http.StatusOK, rec.Code, "%v: %s", ok, rec.Body.String())
		assert.Equal(t, int64(i+1), up.calls.Load(), "its valid siblings are not affected")
	}
}

// askMessages posts body to an endpoint of the Anthropic-shaped provider.
func askMessages(h http.Handler, endpoint, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/proxy/anthropic"+endpoint, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+sbTenantKeyA)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func messagesFor(model string) string {
	return `{"model":"` + model + `","max_tokens":32,"messages":[{"role":"user","content":"hi"}]}`
}

const (
	opusPrices     = "providers: {anthropic: {models: {claude-opus-5-5: {input_per_1m: 5, output_per_1m: 25}, claude-opus-5-6: {input_per_1m: 5, output_per_1m: 25}}}}"
	messageNoModel = `{"max_tokens":32,"messages":[{"role":"user","content":"hi"}]}`
	messageBatch   = `{"requests":[{"custom_id":"a","params":{"model":"claude-opus-5-5","max_tokens":32,"messages":[{"role":"user","content":"hi"}]}}]}`
)

// TestBudget_AModelRuleAnswersBeforeAMissingPrice (#760): whoever prices a model
// that a rule blocks restarts Talon and is refused again. So a model outside the
// lists gets the same answer and the same signed reason with and without a price,
// from each layer, and is not counted as refused for its price. A request without
// a model is told that: no price could be added for it. Nothing is sent.
func TestBudget_AModelRuleAnswersBeforeAMissingPrice(t *testing.T) {
	allowed := []string{"claude-opus-5-5", "claude-next"} // the second has no price
	for layer, tc := range map[string]struct {
		rule   func(*GatewayConfig)
		agent  []string
		reason string
	}{
		"provider": {reason: "model_not_allowed: Model %s not allowed for provider", rule: func(c *GatewayConfig) {
			p := c.Providers["anthropic"]
			p.AllowedModels = allowed
			c.Providers["anthropic"] = p
		}},
		"organization": {reason: "model_not_allowed: Model %s not in organization allowlist", rule: func(c *GatewayConfig) {
			c.OrganizationPolicy.Constraints.AllowedModels = allowed
		}},
		"use case": {reason: "model_not_allowed: Model %s not in agent allowlist", rule: func(*GatewayConfig) {}, agent: allowed},
	} {
		t.Run(layer, func(t *testing.T) {
			gw, evStore, _, h, up := newBudgetGateway(t, &PolicyOverride{PIIAction: "warn", MaxDailyCost: 5, AllowedModels: tc.agent}, PricingTableEstimator(priceListOf(t, opusPrices)))
			tc.rule(gw.config)
			refused := func(name, endpoint, body string, status int, code, reason, explanation string) {
				t.Helper()
				rec := askMessages(h, endpoint, body)
				require.Equal(t, status, rec.Code, "%s: %s", name, rec.Body.String())
				assert.Equal(t, code, providerErrorType(t, rec), name)
				ev := lastGatewayEvidence(t, evStore, "tenant-a")
				assertEnforcedDenial(t, ev)
				assert.True(t, evStore.VerifyRecord(ev), "the refusal is signed")
				assert.Equal(t, []string{reason}, ev.PolicyDecision.Reasons, name)
				require.Len(t, ev.Explanations, 1, name)
				assert.Equal(t, explanation, ev.Explanations[0].Code, name)
				assert.Zero(t, up.calls.Load(), name)
			}
			for _, model := range []string{"claude-opus-5-6", "opus", "claude-fable-5-2"} { // only the first has a price
				refused(model, "/v1/messages", messagesFor(model), http.StatusForbidden, "model_not_allowed", fmt.Sprintf(tc.reason, model), "POLICY_DENIED_ROUTING")
			}
			const required = "model_required_for_policy_evaluation"
			for endpoint, body := range map[string]string{"/v1/messages": messageNoModel, "/v1/messages/batches": messageBatch} {
				refused(endpoint, endpoint, body, http.StatusBadRequest, required, required+": request omits model but a model allow/block policy is active", "POLICY_DENIED_ROUTING")
			}
			assert.Zero(t, gw.agentInflight.pending(agentInflightKey(failoverAgent(gw))), "a refused request holds nothing against the cap")

			refused("claude-next", "/v1/messages", messagesFor("claude-next"), http.StatusForbidden, CodePricingUnavailable,
				`pricing_unavailable: model "claude-next" on provider "anthropic" has no price`, "POLICY_DENIED_COST")
			unpriced, err := evStore.UnpricedRefusals(context.Background(), "", "", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
			require.NoError(t, err)
			require.Len(t, unpriced, 1, "only the model that the rules allow needs a price")
			assert.Equal(t, "claude-next", unpriced[0].Model)

			rec := askMessages(h, "/v1/messages", messagesFor("claude-opus-5-5"))
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			assert.Equal(t, int64(1), up.calls.Load())
		})
	}
}

// TestBudget_ARequestWithoutAModel (#760): with a cap or a model list, a request
// that names no model gets the documented 400, whatever the list says, and not
// the advice to price the model "". With every model blocked, naming one would
// not help, so that is the answer. A free provider without lists still takes it.
func TestBudget_ARequestWithoutAModel(t *testing.T) {
	const omits = "model_required_for_policy_evaluation: request omits model but "
	for name, tc := range map[string]struct {
		provider ProviderConfig
		prices   string
		status   int
		reasons  []string
	}{
		"no list":         {prices: opusPrices, status: http.StatusBadRequest, reasons: []string{omits + "a spending cap applies"}},
		"a block list":    {prices: opusPrices, provider: ProviderConfig{BlockedModels: []string{"claude-fable-5-2"}}, status: http.StatusBadRequest, reasons: []string{omits + "a spending cap applies"}},
		"free, with list": {prices: "providers: {anthropic: {models: {}}}", provider: ProviderConfig{AllowedModels: []string{"claude-opus-5-5"}}, status: http.StatusBadRequest, reasons: []string{omits + "a model allow/block policy is active"}},
		"all blocked": {
			prices: opusPrices, provider: ProviderConfig{BlockedModels: []string{"*"}}, status: http.StatusForbidden,
			reasons: []string{"model_not_allowed: All models are blocked for this provider", omits + "a model allow/block policy is active"},
		},
		"free, no list": {prices: "providers: {anthropic: {models: {}}}", status: http.StatusOK},
	} {
		for endpoint, body := range map[string]string{"/v1/messages": messageNoModel, "/v1/messages/batches": messageBatch} {
			t.Run(name+endpoint, func(t *testing.T) {
				gw, evStore, _, h, up := newBudgetGateway(t, &PolicyOverride{PIIAction: "warn", MaxDailyCost: 5}, PricingTableEstimator(priceListOf(t, tc.prices)))
				p := gw.config.Providers["anthropic"]
				p.AllowedModels, p.BlockedModels = tc.provider.AllowedModels, tc.provider.BlockedModels
				gw.config.Providers["anthropic"] = p

				rec := askMessages(h, endpoint, body)
				require.Equal(t, tc.status, rec.Code, rec.Body.String())
				if tc.status == http.StatusOK {
					assert.Equal(t, int64(1), up.calls.Load())
					return
				}
				code, _, _ := strings.Cut(tc.reasons[0], ":")
				assert.Equal(t, code, providerErrorType(t, rec))
				assert.Equal(t, tc.reasons, lastGatewayEvidence(t, evStore, "tenant-a").PolicyDecision.Reasons)
				assert.Zero(t, up.calls.Load())
			})
		}
	}
}

// TestBudget_AGuessedPriceDecidesNothing (#760): the flat amount that stands in
// for a missing price must not turn the refusal of a blocked model into an
// exceeded budget, which would be sent to the cost webhook.
func TestBudget_AGuessedPriceDecidesNothing(t *testing.T) {
	list := priceListOf(t, opusPrices)
	gw, evStore, _, h, up := newBudgetGateway(t, &PolicyOverride{PIIAction: "warn", MaxDailyCost: 1e-9, BlockedModels: []string{"claude-fable-5-2"}}, PricingTableEstimator(list))
	require.Greater(t, gw.admissionEstimate("anthropic", "claude-fable-5-2").Amount, 1e-9, "the guess is above the cap")

	rec := askMessages(h, "/v1/messages", messagesFor("claude-fable-5-2"))
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	ev := lastGatewayEvidence(t, evStore, "tenant-a")
	assert.Equal(t, []string{"model_not_allowed: Model claude-fable-5-2 is blocked for this agent"}, ev.PolicyDecision.Reasons)
	assert.Nil(t, ev.CostBudget)
	assert.Zero(t, up.calls.Load())
}

type allowAllPolicy struct{}

func (allowAllPolicy) EvaluateGateway(context.Context, map[string]interface{}) (allowed bool, reasons []string, err error) {
	return true, nil, nil
}

// TestBudget_WhatThePolicyAllowsStillNeedsAPrice: the lists that skip the price
// check are a mirror of the policy engine. Where the two disagree, the engine
// decides, and an unpriced request is still not sent under a cap.
func TestBudget_WhatThePolicyAllowsStillNeedsAPrice(t *testing.T) {
	gw, evStore, _, h, up := newBudgetGateway(t, &PolicyOverride{PIIAction: "warn", MaxDailyCost: 5, BlockedModels: []string{"*"}}, PricingTableEstimator(priceListOf(t, opusPrices)))
	gw.setPolicy(allowAllPolicy{})

	rec := askMessages(h, "/v1/messages", messagesFor("opus"))
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Equal(t, CodePricingUnavailable, providerErrorType(t, rec))
	assert.Zero(t, up.calls.Load())
	assert.Zero(t, gw.agentInflight.pending(agentInflightKey(failoverAgent(gw))))
	assertEnforcedDenial(t, lastGatewayEvidence(t, evStore, "tenant-a"))

	rec = askMessages(h, "/v1/messages", messagesFor("claude-opus-5-5"))
	require.Equal(t, http.StatusOK, rec.Code, "the same engine lets a model with a price through")
}

// TestBudget_StreamingSettledOnce: a streamed completion settles exactly one
// charge — priced from the usage the stream reported — into the evidence
// record, the agent's daily spend and the session total; the reservation
// is consumed, not leaked.
func TestBudget_StreamingSettledOnce(t *testing.T) {
	_, evStore, sessStore, h, up := newBudgetGateway(t, &PolicyOverride{PIIAction: "warn", MaxDailyCost: 100, MaxSessionCost: 50}, sbEstimator)
	up.set(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: {\"id\":\"c\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ok\"}}]}\n\n" +
			"data: {\"id\":\"c\",\"object\":\"chat.completion.chunk\",\"choices\":[],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":5}}\n\n" +
			"data: [DONE]\n\n"))
	})
	body := `{"model":"gpt-4o-mini","stream":true,"messages":[{"role":"user","content":"hi"}]}`
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/proxy/openai/v1/chat/completions", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+sbTenantKeyA)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Talon-Session-ID", "sess-stream")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Equal(t, int64(1), up.calls.Load())

	ev := lastGatewayEvidence(t, evStore, "tenant-a")
	assert.True(t, ev.PolicyDecision.Allowed)
	assert.Equal(t, 10, ev.Execution.Tokens.Input)
	assert.Equal(t, 5, ev.Execution.Tokens.Output)
	assert.InDelta(t, sbActual, ev.Execution.Cost, 1e-9, "settled from reported usage, not the estimate")
	assert.InDelta(t, sbEstimate, ev.Execution.EstimatedCost, 1e-9)
	assert.InDelta(t, sbActual, agentSpendToday(t, evStore, "tenant-a", "coder-a"), 1e-9, "one charge in the agent's spend")
	sess, err := sessStore.GetByExternal(context.Background(), "tenant-a", "coder-a", "sess-stream")
	require.NoError(t, err)
	assert.InDelta(t, sbActual, sess.TotalCost, 1e-9, "one charge on the session")
	assert.Zero(t, sess.ReservedCost)
}

// TestBudget_RetrySettledOnce: a transient upstream failure that recovers
// on a same-provider retry is one request with two provider attempts: the
// failed attempt is signed evidence carrying no cost, and the agent's spend
// grows by exactly one settled charge.
func TestBudget_RetrySettledOnce(t *testing.T) {
	_, evStore, sessStore, h, up := newBudgetGateway(t, &PolicyOverride{
		PIIAction: "warn", MaxDailyCost: 100, MaxSessionCost: 50,
		Retry: &RetryConfig{MaxAttempts: 2, InitialBackoff: "1ms", MaxBackoff: "5ms"},
	}, sbEstimator)
	var attempt atomic.Int64
	up.set(func(w http.ResponseWriter, _ *http.Request) {
		if attempt.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":{"message":"upstream unavailable","type":"server_error"}}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"cmpl_1","choices":[{"message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`))
	})
	rec := sbDo(t, h, "openai", sbTenantKeyA, "sess-retry")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Equal(t, int64(2), up.calls.Load(), "first attempt + one retry")

	recs, err := evStore.List(context.Background(), "tenant-a", "coder-a", time.Time{}, time.Time{}, 50)
	require.NoError(t, err)
	var attempts, finals int
	for i := range recs {
		switch recs[i].InvocationType {
		case "gateway_failover_attempt":
			attempts++
			assert.Zero(t, recs[i].Execution.Cost, "a failed attempt books no cost")
		case "gateway":
			finals++
			assert.InDelta(t, sbActual, recs[i].Execution.Cost, 1e-9)
		}
	}
	assert.Equal(t, 1, attempts)
	assert.Equal(t, 1, finals)
	assert.InDelta(t, sbActual, agentSpendToday(t, evStore, "tenant-a", "coder-a"), 1e-9, "retries never double-count")
	sess, err := sessStore.GetByExternal(context.Background(), "tenant-a", "coder-a", "sess-retry")
	require.NoError(t, err)
	assert.InDelta(t, sbActual, sess.TotalCost, 1e-9)
	assert.Zero(t, sess.ReservedCost)
}

// TestAgentInflight_ReserveRelease pins the ledger arithmetic: earlier
// claims are visible to a later admission (and not the reverse), releases
// are idempotent, and an emptied key does not linger.
func TestAgentInflight_ReserveRelease(t *testing.T) {
	var a agentInflight
	noRead := func() {}
	r1 := a.reserve("k", 1)
	assert.Zero(t, a.readSettled(r1, false, noRead))
	r2 := a.reserve("k", 2)
	assert.InDelta(t, 1.0, a.readSettled(r2, false, noRead), 1e-12)
	assert.Zero(t, a.readSettled(r1, false, noRead), "a later claim does not count against an earlier admission")
	assert.InDelta(t, 3.0, a.pending("k"), 1e-12)
	a.release(r1)
	a.release(r1) // idempotent
	assert.InDelta(t, 2.0, a.pending("k"), 1e-12)
	a.release(r2)
	assert.Zero(t, a.pending("k"))
	assert.Empty(t, a.m)
	a.release(nil) // nil-safe
}

// TestAgentInflight_CommittedClaimCountedOnce (#704): a request is counted
// either as a claim or in settled spend, never both. B is admitted while A
// is in flight; A's record commits (settle) before B reads settled spend:
// B sees A once, in the store. Then, concurrently and many times over, a
// commit racing an admission's read counts A exactly once in every
// interleaving — never twice (over-denial), never zero times (overshoot).
func TestAgentInflight_CommittedClaimCountedOnce(t *testing.T) {
	var a agentInflight
	settled, read := 0.0, 0.0
	rA := a.reserve("k", 1)
	rB := a.reserve("k", 1)
	a.settle(rA, func() { settled = 1 })
	others := a.readSettled(rB, false, func() { read = settled })
	assert.InDelta(t, 1.0, read+others, 1e-12, "A is counted in settled spend, not also as a claim")
	a.release(rB)
	assert.Empty(t, a.m)

	for i := 0; i < 500; i++ {
		var a agentInflight
		settled, read := 0.0, 0.0
		rA := a.reserve("k", 1)
		rB := a.reserve("k", 1)
		done := make(chan struct{})
		go func() {
			defer close(done)
			a.settle(rA, func() { settled = 1 })
		}()
		others := a.readSettled(rB, false, func() { read = settled })
		<-done
		require.InDelta(t, 1.0, read+others, 1e-12, "iteration %d: read %.0f, claims %.0f", i, read, others)
	}
}

// TestBudget_FailoverCandidateUnpriced_FailsClosed: the pricing precondition
// binds fallback candidates too. A capped agent whose primary fails must not
// be rescued by a provider Talon cannot price — the candidate is skipped,
// the request fails closed, and the backup is never dispatched.
func TestBudget_FailoverCandidateUnpriced_FailsClosed(t *testing.T) {
	primary := newFailoverUpstream(t, http.StatusServiceUnavailable)
	backup := newFailoverUpstream(t, http.StatusOK)
	gw, store := setupFailoverGateway(t, "", "EU", "EU", primary, backup, "")
	gw.costEstimate = func(provider, model string, u Usage) CostResult {
		if provider == "backup" {
			return defaultCostEstimator(provider, model, u) // not in the pricing table
		}
		return testTableEstimator(provider, model, u)
	}

	w := makeFailoverRequest(gw, failoverTestBody)
	assert.NotEqual(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, int64(1), primary.calls.Load())
	assert.Equal(t, int64(0), backup.calls.Load(), "an unpriced candidate must never be dispatched under a cap")

	_, final := failoverRecords(t, store, correlationIDFromResponse(t, w))
	require.NotNil(t, final)
	require.NotNil(t, final.Failover)
	assert.Equal(t, evidence.FailoverRoleFailClosed, final.Failover.Role)
	require.Len(t, final.Failover.SkippedCandidates, 1)
	assert.Equal(t, "backup", final.Failover.SkippedCandidates[0].Provider)
	assert.Contains(t, final.Failover.SkippedCandidates[0].Reason, CodePricingUnavailable)
}

// TestBudget_FailoverCandidate_AModelRuleIsTheReason (#760): a fallback model
// that a rule of the use case refuses is recorded as such, also without a price:
// pricing it would not make it a candidate. The engine has the last word there
// too.
func TestBudget_FailoverCandidate_AModelRuleIsTheReason(t *testing.T) {
	for name, tc := range map[string]struct {
		policy GatewayPolicyEvaluator
		reason string
	}{
		"the rules refuse it": {reason: "model_not_allowed: Model gpt-4o is blocked for this agent"},
		"the engine does not": {policy: allowAllPolicy{}, reason: `pricing_unavailable: model "gpt-4o" on provider "backup" has no price`},
	} {
		t.Run(name, func(t *testing.T) {
			primary, backup := newFailoverUpstream(t, http.StatusServiceUnavailable), newFailoverUpstream(t, http.StatusOK)
			gw, store := setupFailoverGateway(t, "", "EU", "EU", primary, backup, "gpt-4o")
			gw.costEstimate = func(provider, model string, u Usage) CostResult {
				if provider == "backup" {
					return defaultCostEstimator(provider, model, u) // not in the pricing table
				}
				return testTableEstimator(provider, model, u)
			}
			failoverAgent(gw).Override.BlockedModels = []string{"gpt-4o"}
			if tc.policy != nil {
				gw.setPolicy(tc.policy)
			}

			w := makeFailoverRequest(gw, failoverTestBody)
			assert.NotEqual(t, http.StatusOK, w.Code, w.Body.String())
			assert.Equal(t, int64(1), primary.calls.Load())
			assert.Zero(t, backup.calls.Load())
			_, final := failoverRecords(t, store, correlationIDFromResponse(t, w))
			require.NotNil(t, final)
			require.NotNil(t, final.Failover)
			require.Len(t, final.Failover.SkippedCandidates, 1)
			assert.Equal(t, tc.reason, final.Failover.SkippedCandidates[0].Reason)
			assert.Zero(t, gw.agentInflight.pending(agentInflightKey(failoverAgent(gw))), "the claim of the candidate is handed back")
		})
	}
}

// TestBudget_FailoverBurst_AgentCapHardBound: the agent-cap claim follows
// the model that is actually dispatched. Daily cap 3; the primary prices at
// 0.01 and always fails transiently; the fallback prices at 2. Five
// concurrent requests on five sessions each claim 0.01 for the primary —
// enough for all five — but every fallback candidate is re-admitted at ITS
// estimate against settled spend + the other requests' fallback claims, so
// exactly one request reaches the backup provider; the others fail closed
// with no policy-valid candidate.
func TestBudget_FailoverBurst_AgentCapHardBound(t *testing.T) {
	primary := newFailoverUpstream(t, http.StatusServiceUnavailable)
	backup := newFailoverUpstream(t, http.StatusOK)
	gw, store := setupFailoverGateway(t, "", "EU", "EU", primary, backup, "")
	gw.costEstimate = func(provider, _ string, _ Usage) CostResult {
		if provider == "backup" {
			return CostResult{Amount: 2, PricingKnown: true, PricingBasis: PricingBasisTable}
		}
		return CostResult{Amount: 0.01, PricingKnown: true, PricingBasis: PricingBasisTable}
	}
	agent := failoverAgent(gw)
	if agent.Override == nil {
		agent.Override = &PolicyOverride{}
	}
	agent.Override.MaxDailyCost = 3

	const n = 5
	var wg sync.WaitGroup
	codes := make([]int, n)
	bodies := make([]string, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			r := chi.NewRouter()
			r.Route("/v1/proxy", func(r chi.Router) { r.Handle("/*", gw) })
			req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://test/v1/proxy/openai/v1/chat/completions", strings.NewReader(failoverTestBody))
			req.Header.Set("Authorization", "Bearer "+failoverTestAgentKey)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Talon-Session-ID", "sess-fo-"+string(rune('a'+i)))
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			codes[i], bodies[i] = w.Code, w.Body.String()
		}(i)
	}
	wg.Wait()

	ok := 0
	for i, c := range codes {
		if c == http.StatusOK {
			ok++
			continue
		}
		assert.NotEqual(t, http.StatusOK, c, "request %d: %s", i, bodies[i])
	}
	assert.Equal(t, 1, ok, "cap 3 admits exactly one fallback at 2.0: codes=%v", codes)
	// The hard bound is the backup count. How many requests reached the
	// primary depends on scheduling: a request admitted after the winner
	// settled 2.0 while another still holds its 2.0 fallback claim sees the
	// cap exceeded and is denied before the primary — conservative, never
	// an over-admission — so the primary count is bounded, not fixed.
	primaryCalls := primary.calls.Load()
	assert.GreaterOrEqual(t, primaryCalls, int64(1), "the winner tried the primary first")
	assert.LessOrEqual(t, primaryCalls, int64(n), "no request tried the primary twice")
	assert.Equal(t, int64(1), backup.calls.Load(), "fallback candidates serialize against each other's fallback estimates")

	recs, err := store.List(context.Background(), "test-tenant", "", time.Time{}, time.Time{}, 100)
	require.NoError(t, err)
	var settled float64
	for i := range recs {
		if recs[i].InvocationType == "gateway" && recs[i].PolicyDecision.Allowed && recs[i].Status != "failed" {
			settled += recs[i].Execution.Cost
		}
	}
	assert.InDelta(t, 2.0, settled, 1e-9, "one fallback charge settled")
	assert.Zero(t, gw.agentInflight.pending(agentInflightKey(agent)), "every claim released, re-priced ones included")
}

// TestBudget_UnrecordedCharge_CountedUntilRestart: the provider answered,
// the evidence record failed to commit. The charge counts against the next
// admission either way: remembered in this process while the record is
// kept (TestEvidenceOutage_NoDispatchUntilTheStoreAcceptsWritesAgain), or
// from the store once the next request has written the kept record (here:
// only the first write was refused). The next request is denied once the
// cap is reached rather than admitted on a short total.
func TestBudget_UnrecordedCharge_CountedUntilRestart(t *testing.T) {
	gw, evStore, sessStore, h, up := newBudgetGateway(t, &PolicyOverride{PIIAction: "warn", MaxDailyCost: 6.5, MaxSessionCost: 50}, sbEstimator)
	var failures atomic.Int64
	gw.evidenceWriteHook = func(_ context.Context, p *RecordGatewayEvidenceParams) error {
		if p.PolicyAllowed && failures.Add(1) == 1 {
			return errors.New("injected: evidence store refused the record")
		}
		return nil
	}

	// 1. Dispatched and answered; the record is lost. The client got its
	//    response (nothing can un-send it), the session is still settled.
	rec := sbDo(t, h, "openai", sbTenantKeyA, "sess-lost")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Equal(t, int64(1), up.calls.Load())
	assert.Zero(t, agentSpendToday(t, evStore, "tenant-a", "coder-a"), "the lost record never reached the store")
	sess, err := sessStore.GetByExternal(context.Background(), "tenant-a", "coder-a", "sess-lost")
	require.NoError(t, err)
	assert.InDelta(t, sbActual, sess.TotalCost, 1e-9, "the session is settled regardless")
	assert.Zero(t, sess.ReservedCost)

	// 2. The next admission counts the unrecorded 6.0: 6.0 + 1.0 estimate
	//    > 6.5 → denied budget_exceeded, no dispatch. On the old code it read
	//    zero spend and dispatched.
	rec = sbDo(t, h, "openai", sbTenantKeyA, "sess-next")
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Equal(t, "budget_exceeded", providerErrorType(t, rec))
	assert.Equal(t, int64(1), up.calls.Load(), "the lost charge still gates the next request")
	ev := lastGatewayEvidence(t, evStore, "tenant-a")
	assertEnforcedDenial(t, ev)
	require.NotNil(t, ev.CostBudget)
	assert.InDelta(t, sbActual, ev.CostBudget.Spent, 1e-9, "the deny record shows the unrecorded charge as spend")
}

func TestAgentInflight_AdjustAndUnrecorded(t *testing.T) {
	var a agentInflight
	noRead := func() {}
	r1 := a.reserve("k", 0.01)
	r2 := a.reserve("k", 0.01)
	r1 = a.adjust(r1, "k", 2)
	assert.InDelta(t, 0.01, a.readSettled(r1, true, noRead), 1e-12, "the other claim is still at the primary price")
	assert.InDelta(t, 2.01, a.pending("k"), 1e-12)
	r2 = a.adjust(r2, "k", 2)
	assert.InDelta(t, 2.0, a.readSettled(r2, true, noRead), 1e-12, "the re-priced claim is visible to the next candidate")
	r1 = a.adjust(r1, "k", 0.01) // reverted
	assert.InDelta(t, 2.01, a.pending("k"), 1e-12)
	a.release(r1)
	a.release(r2)
	assert.Zero(t, a.pending("k"))
	created := a.adjust(nil, "k", 3) // a claim that did not exist (zero primary estimate)
	assert.Zero(t, a.readSettled(created, true, noRead))
	a.release(created)
	assert.Empty(t, a.m)

	now := time.Date(2026, 10, 22, 12, 0, 0, 0, time.UTC)
	day := time.Date(2026, 10, 22, 0, 0, 0, 0, time.UTC)
	month := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	a.noteUnrecorded("k", 1.5, now)
	a.noteUnrecorded("k", 0.5, day.Add(-time.Hour)) // yesterday: monthly only
	a.noteUnrecorded("k", 9, month.Add(-time.Hour)) // last month: pruned
	a.noteUnrecorded("k", 0, now)                   // nothing to remember
	assert.InDelta(t, 1.5, a.unrecordedSince("k", day, month), 1e-12)
	assert.InDelta(t, 2.0, a.unrecordedSince("k", month, month), 1e-12)
	assert.Len(t, a.unrecorded["k"], 2, "last month's charge was pruned")
}

// TestBudget_FailoverBurst_SessionCapHardBound is the session-cap twin of
// the agent-cap burst: session cap 3, agent cap 100, primary 0.01 (always
// failing transiently), fallback 2, five concurrent requests on ONE
// session. Each reserved 0.01 against the session for the primary; a
// dearer fallback re-reserves the difference atomically in the session
// store and is admitted against settled + every other request's fallback
// reservation — exactly one reaches the backup, the session settles 2.0
// and holds no reservation afterwards.
func TestBudget_FailoverBurst_SessionCapHardBound(t *testing.T) {
	primary := newFailoverUpstream(t, http.StatusServiceUnavailable)
	backup := newFailoverUpstream(t, http.StatusOK)
	gw, _ := setupFailoverGateway(t, "", "EU", "EU", primary, backup, "")
	sessStore, err := session.NewStore(filepath.Join(t.TempDir(), "sess.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = sessStore.Close() })
	gw.SetSessionStore(sessStore)
	gw.costEstimate = func(provider, _ string, _ Usage) CostResult {
		if provider == "backup" {
			return CostResult{Amount: 2, PricingKnown: true, PricingBasis: PricingBasisTable}
		}
		return CostResult{Amount: 0.01, PricingKnown: true, PricingBasis: PricingBasisTable}
	}
	agent := failoverAgent(gw)
	if agent.Override == nil {
		agent.Override = &PolicyOverride{}
	}
	agent.Override.MaxDailyCost = 100
	agent.Override.MaxSessionCost = 3

	const n = 5
	var wg sync.WaitGroup
	codes := make([]int, n)
	bodies := make([]string, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			r := chi.NewRouter()
			r.Route("/v1/proxy", func(r chi.Router) { r.Handle("/*", gw) })
			req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://test/v1/proxy/openai/v1/chat/completions", strings.NewReader(failoverTestBody))
			req.Header.Set("Authorization", "Bearer "+failoverTestAgentKey)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Talon-Session-ID", "sess-fo-shared")
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			codes[i], bodies[i] = w.Code, w.Body.String()
		}(i)
	}
	wg.Wait()

	ok := 0
	for _, c := range codes {
		if c == http.StatusOK {
			ok++
		}
	}
	assert.Equal(t, 1, ok, "session cap 3 admits exactly one fallback at 2.0: codes=%v", codes)
	// The hard bound is the backup count. How many requests reached the
	// primary depends on scheduling: a request admitted after the winner
	// settled 2.0 while another still holds its re-priced 2.0 session
	// reservation sees settled + reserved + 0.01 > 3 and is denied before
	// the primary — conservative, never an over-admission — so the primary
	// count is bounded, not fixed, and the settled total follows it.
	primaryCalls := primary.calls.Load()
	assert.GreaterOrEqual(t, primaryCalls, int64(1), "the winner tried the primary first")
	assert.LessOrEqual(t, primaryCalls, int64(n), "no request tried the primary twice")
	assert.Equal(t, int64(1), backup.calls.Load(), "fallback candidates serialize against each other's session reservations")

	sess, err := sessStore.GetByExternal(context.Background(), agent.TenantID, agent.Name, "sess-fo-shared")
	require.NoError(t, err)
	// 2.0 for the one fallback, nothing else: every primary attempt was
	// answered 503, an error status that bills nothing (#580; before, each
	// request that failed closed booked its primary estimate). A request
	// denied before the primary books nothing either.
	assert.InDelta(t, 2.0, sess.TotalCost, 1e-9, "the one fallback settled at its actual cost; primary attempts the provider refused with 503 cost nothing")
	assert.InDelta(t, 0, sess.ReservedCost, 1e-9, "every reservation — re-priced or reverted — was released")
	assert.Zero(t, gw.agentInflight.pending(agentInflightKey(agent)))
}

// insertUnsummableRecords writes two evidence rows of tenant-a for agent
// whose costs overflow SQLite's integer SUM: any sum that reads them fails
// ("integer overflow"), so they reveal which records a spend read touches.
func insertUnsummableRecords(t *testing.T, evStore *evidence.Store, agent string) {
	t.Helper()
	for _, n := range []string{"1", "2"} {
		_, err := evStore.DB().ExecContext(context.Background(),
			`INSERT INTO evidence (id, correlation_id, timestamp, tenant_id, agent_id, invocation_type, evidence_json, signature) VALUES (?, ?, ?, 'tenant-a', ?, 'gateway', '{"execution":{"cost":9223372036854775807}}', 'unsigned')`,
			"ev_unsummable_"+agent+"_"+n, "corr_unsummable", time.Now().UTC(), agent)
		require.NoError(t, err)
	}
}

// TestBudget_SpendReadIsScopedToTheUseCase (#575): budget admission reads
// the records of the requesting use case only. It used to sum every record
// of the tenant, twice per request (today, this month), so each request got
// slower as the tenant's evidence grew. Proof that other use cases' records
// are not read: records of ANOTHER use case of the same tenant that cannot
// be summed fail every tenant-wide sum, and this use case's request is
// admitted regardless. The use case's own unreadable spend still fails
// closed with nothing dispatched.
func TestBudget_SpendReadIsScopedToTheUseCase(t *testing.T) {
	gw, evStore, _, h, up := newBudgetGateway(t, &PolicyOverride{PIIAction: "warn", MaxDailyCost: 100}, sbEstimator)
	ctx := context.Background()
	agent := testIdentity("coder-a", "tenant-a", "", nil)

	insertUnsummableRecords(t, evStore, "coder-b")
	_, err := evStore.CostByAgent(ctx, "tenant-a", time.Time{}, time.Time{})
	require.Error(t, err, "control: a tenant-wide sum reads the other use case's records")

	rec := sbDo(t, h, "openai", sbTenantKeyA, "")
	require.Equal(t, http.StatusOK, rec.Code, "the spend read must not depend on another use case's records: %s", rec.Body.String())
	assert.Equal(t, int64(1), up.calls.Load())
	daily, monthly, unavailable := gw.agentCostTotals(ctx, agent)
	require.False(t, unavailable)
	assert.InDelta(t, sbActual, daily, 1e-9)
	assert.InDelta(t, sbActual, monthly, 1e-9)

	// Fail-closed is unchanged for the use case's own records.
	insertUnsummableRecords(t, evStore, "coder-a")
	rec = sbDo(t, h, "openai", sbTenantKeyA, "")
	require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	assert.Equal(t, CodeBudgetUnavailable, providerErrorType(t, rec))
	assert.Equal(t, int64(1), up.calls.Load(), "an unreadable spend state dispatches nothing")
	_, _, unavailable = gw.agentCostTotals(ctx, agent)
	assert.True(t, unavailable)
}

// TestBudget_SpendRead_SameTotalsAsTheTenantWideSums (#575): the scoped read
// returns exactly what the two tenant-wide sums returned for this use case:
// the same records, the same UTC day and month windows. Records at the
// window starts are inside, the last instant of the previous month is
// outside, and other use cases and tenants never count.
func TestBudget_SpendRead_SameTotalsAsTheTenantWideSums(t *testing.T) {
	gw, evStore, _, _, _ := newBudgetGateway(t, &PolicyOverride{PIIAction: "warn", MaxDailyCost: 100}, sbEstimator)
	ctx := context.Background()
	now := time.Now().UTC()
	todayStart := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	monthStart := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	for i, r := range []struct {
		tenant, agent string
		at            time.Time
		cost          float64
		allowed       bool
	}{
		{"tenant-a", "coder-a", todayStart, 0.25, true},
		{"tenant-a", "coder-a", monthStart, 0.5, true},
		{"tenant-a", "coder-a", monthStart.Add(-time.Nanosecond), 4, true},
		{"tenant-a", "coder-a", todayStart, 0, false}, // a denial: no cost
		{"tenant-a", "coder-b", todayStart, 8, true},
		{"tenant-b", "coder-a", todayStart, 16, true},
	} {
		decision := evidence.PolicyDecision{Allowed: r.allowed, Action: "allow"}
		if !r.allowed {
			decision.Action = "deny"
		}
		require.NoError(t, evStore.Store(ctx, &evidence.Evidence{
			ID: "ev_parity_" + string(rune('a'+i)), CorrelationID: "corr_parity", Timestamp: r.at,
			TenantID: r.tenant, AgentID: r.agent, InvocationType: "gateway",
			PolicyDecision: decision, Execution: evidence.Execution{Cost: r.cost},
		}))
	}

	daily, monthly, unavailable := gw.agentCostTotals(ctx, testIdentity("coder-a", "tenant-a", "", nil))
	require.False(t, unavailable)

	end := time.Now().UTC()
	byAgentDay, err := evStore.CostByAgent(ctx, "tenant-a", todayStart, end)
	require.NoError(t, err)
	byAgentMonth, err := evStore.CostByAgent(ctx, "tenant-a", monthStart, end)
	require.NoError(t, err)
	assert.InDelta(t, byAgentDay["coder-a"], daily, 1e-12, "today: equal to the tenant-wide sum's figure for this use case")
	assert.InDelta(t, byAgentMonth["coder-a"], monthly, 1e-12, "this month: equal to the tenant-wide sum's figure for this use case")
	assert.InDelta(t, 0.75, monthly, 1e-12, "both records of this month, nothing of last month, another use case or another tenant")
	wantDaily := 0.25
	if todayStart.Equal(monthStart) {
		wantDaily = 0.75 // on the 1st the month's first instant is today
	}
	assert.InDelta(t, wantDaily, daily, 1e-12)
}

// TestBudget_MissingOrRotatedSessionIDs_CapsStillBind (#583 Part C, D46): a
// session ID is attribution, not a budget boundary the caller controls.
// Requests with no session ID, or a new one each time, still count against
// the use case's daily cap, whether the use case sets it or inherits it from
// the company baseline (organization_policy.defaults.daily_cost): omitting
// or rotating the ID never escapes it. Both cases bound one use case's own
// spend. The inherited case proves a per-use-case limit, not a quota shared
// across use cases.
func TestBudget_MissingOrRotatedSessionIDs_CapsStillBind(t *testing.T) {
	for _, tc := range []struct {
		name     string
		override *PolicyOverride
		orgDaily float64
	}{
		{"cap set on the use case", &PolicyOverride{PIIAction: "warn", MaxDailyCost: 3}, 0},
		{"cap inherited from the company baseline", &PolicyOverride{PIIAction: "warn"}, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gw, evStore, _, h, up := newBudgetGateway(t, tc.override, sbFlatEstimator)
			gw.config.OrganizationPolicy.Defaults.DailyCost = tc.orgDaily
			sessions := []string{"", "rotated-1", "", "rotated-2", "rotated-3", ""}
			for i, id := range sessions {
				rec := sbDo(t, h, "openai", sbTenantKeyA, id)
				if i < 3 {
					require.Equal(t, http.StatusOK, rec.Code, "request %d (session %q): %s", i, id, rec.Body.String())
					continue
				}
				require.Equal(t, http.StatusForbidden, rec.Code, "request %d (session %q) is past the cap: %s", i, id, rec.Body.String())
				assert.Contains(t, rec.Body.String(), "budget_exceeded")
			}
			assert.Equal(t, int64(3), up.calls.Load(), "refused requests never reach the provider")
			assert.InDelta(t, 3.0, agentSpendToday(t, evStore, "tenant-a", "coder-a"), 1e-9)
		})
	}
}

// firstEventGate is a MetricsRecorder that holds the first gateway event:
// the event is emitted after the request's record has committed and before
// its handler returns, which is the window #704 is about.
type firstEventGate struct {
	once      sync.Once
	committed chan struct{}
	release   chan struct{}
}

func newFirstEventGate() *firstEventGate {
	return &firstEventGate{committed: make(chan struct{}), release: make(chan struct{})}
}

func (g *firstEventGate) RecordGatewayEvent(interface{}) {
	first := false
	g.once.Do(func() { first = true })
	if first {
		close(g.committed)
		<-g.release
	}
}

// TestBudget_CommittedRequestCountedOnce (#704): daily cap 2 at a flat 1.0
// estimate and cost. The first request's record has committed (1.0 settled)
// and its handler has not returned yet. A second request fits: 1.0 settled +
// 1.0 estimate = 2.0. Before the fix the first request's claim outlived its
// commit, the second admission counted it in settled spend AND as a claim
// (3.0 > 2.0) and refused a request the cap had room for. The cap still
// binds: a third request is refused and never dispatched.
func TestBudget_CommittedRequestCountedOnce(t *testing.T) {
	gw, evStore, _, h, up := newBudgetGateway(t, &PolicyOverride{PIIAction: "warn", MaxDailyCost: 2}, sbFlatEstimator)
	gate := newFirstEventGate()
	gw.SetMetricsRecorder(gate)
	key := agentInflightKey(testIdentity("coder-a", "tenant-a", "", nil))

	first := make(chan *httptest.ResponseRecorder, 1)
	go func() { first <- sbDo(t, h, "openai", sbTenantKeyA, "sess-first") }()
	<-gate.committed
	require.InDelta(t, 1.0, agentSpendToday(t, evStore, "tenant-a", "coder-a"), 1e-9, "the first request's record has committed")

	rec := sbDo(t, h, "openai", sbTenantKeyA, "sess-second")
	assert.Equal(t, http.StatusOK, rec.Code, "1.0 settled + 1.0 estimate fits a cap of 2.0; the committed request is counted once: %s", rec.Body.String())
	assert.Zero(t, gw.agentInflight.pending(key), "no claim is held for a request whose record has committed")

	close(gate.release)
	require.Equal(t, http.StatusOK, (<-first).Code)

	rec = sbDo(t, h, "openai", sbTenantKeyA, "sess-third")
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Equal(t, "budget_exceeded", providerErrorType(t, rec))
	assert.Equal(t, int64(2), up.calls.Load(), "provider calls equal admissions; the refused request was never dispatched")
	assert.InDelta(t, 2.0, agentSpendToday(t, evStore, "tenant-a", "coder-a"), 1e-9, "settled spend equals the admitted requests, never above the cap")
	assert.Zero(t, gw.agentInflight.pending(key), "every in-flight claim released")
}

// TestEvaluateDelegated_CommittedDecisionCountedOnce is the delegated twin
// of TestBudget_CommittedRequestCountedOnce (one decision, two surfaces):
// the decision record (or, with response governance, the settlement
// ledger's pending row) carries the estimate from its commit, so the claim
// ends there too. Daily cap 2 at a flat 1.0: the second decision fits while
// the first is still returning; the third is refused.
func TestEvaluateDelegated_CommittedDecisionCountedOnce(t *testing.T) {
	for _, tc := range []struct {
		name string
		mut  func(*GatewayConfig)
	}{
		{"decision record books the estimate", nil},
		{"settlement ledger carries the estimate", responseGoverned},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gw, _ := setupDelegatedGatewayWith(t, "warn", &PolicyOverride{MaxDailyCost: 2}, tc.mut)
			gw.costEstimate = sbFlatEstimator
			gate := newFirstEventGate()
			gw.SetMetricsRecorder(gate)
			agent := testIdentity("sandboxed-agent", "acme", "", nil)
			key := agentInflightKey(agent)
			req := func(id string) DelegatedRequest {
				r := delegatedReq(delegatedPrincipal(delegatedSubject), chatBody)
				r.RequestID = id
				return r
			}

			first := make(chan DelegatedDecision, 1)
			go func() { first <- gw.EvaluateDelegated(context.Background(), req("req-1")) }()
			<-gate.committed

			dec := gw.EvaluateDelegated(context.Background(), req("req-2"))
			assert.True(t, dec.Allowed, "1.0 committed + 1.0 estimate fits a cap of 2.0; the committed decision is counted once: %+v", dec)
			assert.Zero(t, gw.agentInflight.pending(key), "no claim is held for a decision whose record has committed")

			close(gate.release)
			require.True(t, (<-first).Allowed)

			dec = gw.EvaluateDelegated(context.Background(), req("req-3"))
			require.False(t, dec.Allowed, "%+v", dec)
			assert.Equal(t, "budget_exceeded", dec.Code)
			daily, _, unavailable := gw.agentCostTotals(context.Background(), agent)
			require.False(t, unavailable)
			assert.InDelta(t, 2.0, daily, 1e-9, "counted spend equals the admitted decisions, never above the cap")
			assert.Zero(t, gw.agentInflight.pending(key), "every in-flight claim released")
		})
	}
}
