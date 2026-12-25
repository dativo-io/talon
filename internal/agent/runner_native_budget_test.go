package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/attachment"
	"github.com/dativo-io/talon/internal/classifier"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/explanation"
	"github.com/dativo-io/talon/internal/llm"
	"github.com/dativo-io/talon/internal/policy"
	"github.com/dativo-io/talon/internal/pricing"
	"github.com/dativo-io/talon/internal/secrets"
	talonsession "github.com/dativo-io/talon/internal/session"
	"github.com/dativo-io/talon/internal/testutil"
)

// nativeBudgetHarness is a native runner over real evidence (and optionally
// session) stores with a counting provider: every call costs 0.001 and the
// pre-run estimate is 0.001, so a cap of 0.0015 admits exactly one run.
type nativeBudgetHarness struct {
	dir    string
	runner *Runner
	store  *evidence.Store
	prov   *countingProvider
}

func newNativeBudgetHarness(t *testing.T, cfg func(*RunnerConfig)) *nativeBudgetHarness {
	t.Helper()
	dir := t.TempDir()
	prov := &countingProvider{MockProvider: &testutil.MockProvider{ProviderName: "openai", Content: "ok"}}
	tier := &policy.TierConfig{Primary: "gpt-4"}
	router := llm.NewRouter(&policy.ModelRoutingConfig{Tier0: tier, Tier1: tier, Tier2: tier}, map[string]llm.Provider{"openai": prov}, nil)

	secretsStore, err := secrets.NewSecretStore(filepath.Join(dir, "secrets.db"), testutil.TestEncryptionKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = secretsStore.Close() })
	store, err := evidence.NewStore(filepath.Join(dir, "evidence.db"), testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	rc := RunnerConfig{
		PolicyDir: dir, Classifier: classifier.MustNewScanner(), AttScanner: attachment.MustNewScanner(),
		Extractor: attachment.NewExtractor(10), Router: router, Secrets: secretsStore, Evidence: store,
	}
	if cfg != nil {
		cfg(&rc)
	}
	return &nativeBudgetHarness{dir: dir, runner: NewRunner(rc), store: store, prov: prov}
}

// policy writes an agent file whose policies block is the given YAML
// (indented under "policies:") and returns its path.
func (h *nativeBudgetHarness) policy(t *testing.T, agent, policies string) string {
	t.Helper()
	path := filepath.Join(h.dir, agent+".talon.yaml")
	content := "agent:\n  name: \"" + agent + "\"\n  version: \"1.0.0\"\npolicies:\n" + policies +
		"  model_routing:\n    tier_0:\n      primary: \"gpt-4\"\n    tier_1:\n      primary: \"gpt-4\"\n    tier_2:\n      primary: \"gpt-4\"\n"
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

func (h *nativeBudgetHarness) run(t *testing.T, agent, policyPath string, edit func(*RunRequest)) *RunResponse {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	req := &RunRequest{TenantID: "acme", AgentName: agent, Prompt: "hello", InvocationType: "manual", PolicyPath: policyPath}
	if edit != nil {
		edit(req)
	}
	resp, err := h.runner.Run(ctx, req)
	require.NoError(t, err)
	return resp
}

// breakSpendSums makes every spend sum over agent's records fail the way a
// damaged store does (malformed JSON in one record) while plain row reads and
// writes keep working. The returned func removes the damage.
func (h *nativeBudgetHarness) breakSpendSums(t *testing.T, agent string) (repair func()) {
	t.Helper()
	ctx := context.Background()
	db := h.store.DB()
	rows, err := db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'evidence' AND sql LIKE '%json_extract%'`)
	require.NoError(t, err)
	var indexes []string
	for rows.Next() {
		var name string
		require.NoError(t, rows.Scan(&name))
		indexes = append(indexes, name)
	}
	require.NoError(t, rows.Err())
	require.NoError(t, rows.Close())
	for _, name := range indexes {
		_, err := db.ExecContext(ctx, `DROP INDEX "`+name+`"`)
		require.NoError(t, err)
	}
	_, err = db.ExecContext(ctx, `INSERT INTO evidence (id, correlation_id, timestamp, tenant_id, agent_id, invocation_type, evidence_json, signature)
		VALUES ('ev_damaged', 'corr_damaged', ?, 'acme', ?, 'manual', '{not json', 'x')`, time.Now().UTC(), agent)
	require.NoError(t, err)
	return func() {
		_, err := db.ExecContext(ctx, `DELETE FROM evidence WHERE id = 'ev_damaged'`)
		require.NoError(t, err)
	}
}

// deniedRecords returns the signed deny records of agent whose first reason
// starts with prefix.
func (h *nativeBudgetHarness) deniedRecords(t *testing.T, agent, prefix string) []evidence.Evidence {
	t.Helper()
	records, err := h.store.List(context.Background(), "acme", agent, time.Time{}, time.Time{}, 50)
	require.NoError(t, err)
	var out []evidence.Evidence
	for i := range records {
		d := records[i].PolicyDecision
		if !d.Allowed && len(d.Reasons) > 0 && strings.HasPrefix(d.Reasons[0], prefix) {
			out = append(out, records[i])
		}
	}
	return out
}

// #712: a spend read that fails must not count as zero spend. With a daily
// cap binding, the run is denied budget_unavailable before dispatch and the
// denial is signed.
func TestRun_BudgetSpendUnreadable_FailClosed(t *testing.T) {
	h := newNativeBudgetHarness(t, nil)
	pol := h.policy(t, "capped", "  cost_limits:\n    per_request: 1.0\n    daily: 0.0015\n    monthly: 10.0\n")

	first := h.run(t, "capped", pol, nil)
	require.True(t, first.PolicyAllow, first.DenyReason)
	require.Equal(t, int64(1), h.prov.calls.Load())

	// Control: with the spend readable the next run is over the cap.
	control := h.run(t, "capped", pol, nil)
	require.False(t, control.PolicyAllow)
	require.Contains(t, control.DenyReason, "Request would exceed daily budget: 0.0020/0.0015")
	require.Equal(t, int64(1), h.prov.calls.Load())

	repair := h.breakSpendSums(t, "capped")
	now := time.Now().UTC()
	day := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	_, readErr := h.store.BudgetSpend(context.Background(), "acme", "capped", day, day.Add(24*time.Hour))
	require.Error(t, readErr, "the fault must make the spend read fail")

	resp := h.run(t, "capped", pol, nil)
	assert.False(t, resp.PolicyAllow, "an unreadable spend must not admit the run")
	assert.True(t, strings.HasPrefix(resp.DenyReason, "budget_unavailable: "), resp.DenyReason)
	assert.Equal(t, int64(1), h.prov.calls.Load(), "the provider must not be reached")

	repair()
	denials := h.deniedRecords(t, "capped", "budget_unavailable: ")
	require.Len(t, denials, 1, "one signed deny record names the unavailable budget state")
	ok, err := h.store.Verify(context.Background(), denials[0].ID)
	require.NoError(t, err)
	assert.True(t, ok, "the deny record verifies")
}

// A failed spend read without a binding cap is not a reason to refuse: the
// value is not an input to any rule.
func TestRun_BudgetSpendUnreadable_NoCapStillRuns(t *testing.T) {
	h := newNativeBudgetHarness(t, nil)
	pol := h.policy(t, "uncapped", "  cost_limits:\n    per_request: 1.0\n")
	repair := h.breakSpendSums(t, "uncapped")
	defer repair()

	resp := h.run(t, "uncapped", pol, nil)
	assert.True(t, resp.PolicyAllow, resp.DenyReason)
	assert.Equal(t, int64(1), h.prov.calls.Load())
}

// #712, rate limits: a request counter that cannot be read must not count as
// zero requests while a rate limit depends on it.
func TestRun_RequestCountUnreadable_FailClosed(t *testing.T) {
	for name, tc := range map[string]struct {
		rateLimits string
		wantDeny   bool
	}{
		"tenant requests_per_minute binds":           {rateLimits: "  rate_limits:\n    requests_per_minute: 100\n", wantDeny: true},
		"per_agent_requests_per_minute binds":        {rateLimits: "  rate_limits:\n    per_agent_requests_per_minute: 100\n", wantDeny: true},
		"no request-rate limit: the count is unused": {rateLimits: "  rate_limits:\n    concurrent_executions: 5\n", wantDeny: false},
	} {
		t.Run(name, func(t *testing.T) {
			h := newNativeBudgetHarness(t, nil)
			h.runner.admissionReadHook = func(context.Context, string) error { return errors.New("injected: evidence store unreachable") }
			pol := h.policy(t, "rated", "  cost_limits:\n    per_request: 1.0\n"+tc.rateLimits)

			resp := h.run(t, "rated", pol, nil)
			if !tc.wantDeny {
				assert.True(t, resp.PolicyAllow, resp.DenyReason)
				assert.Equal(t, int64(1), h.prov.calls.Load())
				return
			}
			assert.False(t, resp.PolicyAllow, "an unreadable request count must not admit the run")
			assert.True(t, strings.HasPrefix(resp.DenyReason, "store_unavailable: "), resp.DenyReason)
			assert.Equal(t, int64(0), h.prov.calls.Load(), "the provider must not be reached")

			h.runner.admissionReadHook = nil
			denials := h.deniedRecords(t, "rated", "store_unavailable: ")
			require.Len(t, denials, 1)
			ok, err := h.store.Verify(context.Background(), denials[0].ID)
			require.NoError(t, err)
			assert.True(t, ok)
		})
	}
}

// #717: a use case's daily cap is checked against that use case's spend, not
// the tenant's. B's spend must neither deny A nor appear in A's figures.
func TestRun_NativeCaps_ArePerUseCase(t *testing.T) {
	h := newNativeBudgetHarness(t, nil)
	caps := "  cost_limits:\n    per_request: 1.0\n    daily: 0.0015\n    monthly: 10.0\n"
	polA := h.policy(t, "agent-a", caps)
	polB := h.policy(t, "agent-b", caps)

	b := h.run(t, "agent-b", polB, nil)
	require.True(t, b.PolicyAllow, b.DenyReason)
	require.Equal(t, int64(1), h.prov.calls.Load())

	a := h.run(t, "agent-a", polA, nil)
	assert.True(t, a.PolicyAllow, "B's spend must not count against A's cap: %s", a.DenyReason)
	assert.Equal(t, int64(2), h.prov.calls.Load(), "A's first run reaches the provider")

	// A's own spend still binds A, and the reason quotes A's figures.
	again := h.run(t, "agent-a", polA, nil)
	assert.False(t, again.PolicyAllow)
	assert.Contains(t, again.DenyReason, "Request would exceed daily budget: 0.0020/0.0015")
	assert.Equal(t, int64(2), h.prov.calls.Load(), "a denied run must not reach the provider")
}

// #717: the budget alert names the use case and carries its figures, and one
// use case's alert does not suppress another's within the cooldown.
func TestEmitBudgetAlert_PerUseCase(t *testing.T) {
	budgetAlertDedupe.mu.Lock()
	budgetAlertDedupe.lastFired = make(map[string]time.Time)
	budgetAlertDedupe.mu.Unlock()

	got := make(chan map[string]interface{}, 4)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p map[string]interface{}
		_ = json.NewDecoder(r.Body).Decode(&p)
		got <- p
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(hook.Close)
	limits := &policy.CostLimitsConfig{Daily: 1, Monthly: 100, BudgetAlertWebhook: hook.URL}

	emitBudgetAlertIfNeeded(context.Background(), "alert-tenant", "agent-a", 0.9, 0.9, limits)
	emitBudgetAlertIfNeeded(context.Background(), "alert-tenant", "agent-b", 0.85, 0.85, limits)

	byAgent := map[string]map[string]interface{}{}
	for i := 0; i < 2; i++ {
		select {
		case p := <-got:
			agent, _ := p["agent_id"].(string)
			byAgent[agent] = p
		case <-time.After(10 * time.Second):
			t.Fatalf("expected two alerts, got %d", len(byAgent))
		}
	}
	require.Contains(t, byAgent, "agent-a")
	require.Contains(t, byAgent, "agent-b")
	assert.InDelta(t, 0.9, byAgent["agent-a"]["daily_cost"], 1e-9)
	assert.InDelta(t, 0.85, byAgent["agent-b"]["daily_cost"], 1e-9)
	assert.Equal(t, "alert-tenant", byAgent["agent-b"]["tenant_id"])
}

// #718: session_limits.max_cost binds native runs. The joined session's total
// plus the run's estimate is checked before dispatch, including a first run
// whose estimate alone exceeds the cap.
func TestRun_NativeSessionCap_DeniedBeforeDispatch(t *testing.T) {
	sessions, err := talonsession.NewStore(filepath.Join(t.TempDir(), "sessions.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = sessions.Close() })
	h := newNativeBudgetHarness(t, func(c *RunnerConfig) { c.SessionStore = sessions })
	ctx := context.Background()
	limits := func(maxCost string) string {
		return "  cost_limits:\n    per_request: 1.0\n    daily: 10.0\n    monthly: 100.0\n  session_limits:\n    max_cost: " + maxCost + "\n"
	}

	// The issue's reproduction: an existing session at 0.01, cap 0.0015.
	pol := h.policy(t, "sess", limits("0.0015"))
	spent, err := sessions.Create(ctx, "acme", "sess", "", 0)
	require.NoError(t, err)
	require.NoError(t, sessions.AddUsage(ctx, spent.ID, 0.01, 0))
	resp := h.run(t, "sess", pol, func(r *RunRequest) { r.SessionID = spent.ID })
	assert.False(t, resp.PolicyAllow, "a run that joins a session over its cap must be denied")
	assert.Contains(t, resp.DenyReason, "Request would exceed session budget: 0.0110/0.0015")
	assert.Equal(t, int64(0), h.prov.calls.Load(), "the provider must not be reached")
	after, err := sessions.Get(ctx, spent.ID, "acme")
	require.NoError(t, err)
	assert.InDelta(t, 0.01, after.TotalCost, 1e-12, "the denied run adds nothing to the session")
	require.Len(t, h.deniedRecords(t, "sess", "Request would exceed session budget"), 1, "the denial is signed")

	// A new session within the cap is admitted and charged to the session.
	ok := h.run(t, "sess", pol, nil)
	require.True(t, ok.PolicyAllow, ok.DenyReason)
	assert.Equal(t, int64(1), h.prov.calls.Load())
	fresh, err := sessions.Get(ctx, ok.SessionID, "acme")
	require.NoError(t, err)
	assert.InDelta(t, 0.001, fresh.TotalCost, 1e-12)

	// A first run whose estimate (0.001) alone exceeds the cap.
	tight := h.policy(t, "tight", limits("0.0005"))
	first := h.run(t, "tight", tight, nil)
	assert.False(t, first.PolicyAllow)
	assert.Contains(t, first.DenyReason, "Request would exceed session budget: 0.0010/0.0005")
	assert.Equal(t, int64(1), h.prov.calls.Load(), "the provider must not be reached")

	// A client-asserted id is not joined: the run's estimate alone is checked.
	asserted := h.run(t, "tight", tight, func(r *RunRequest) {
		r.SessionID = "client-run-1"
		r.SessionSource = talonsession.SourceClientAsserted
	})
	assert.False(t, asserted.PolicyAllow)
	assert.Contains(t, asserted.DenyReason, "Request would exceed session budget: 0.0010/0.0005")
	assert.Equal(t, int64(1), h.prov.calls.Load(), "the provider must not be reached")
}

// #718: the session total is budget state. When the session cap binds and the
// session row cannot be read, the run is denied budget_unavailable.
func TestRun_NativeSessionCap_UnreadableSessionFailsClosed(t *testing.T) {
	sessions, err := talonsession.NewStore(filepath.Join(t.TempDir(), "sessions.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = sessions.Close() })
	h := newNativeBudgetHarness(t, func(c *RunnerConfig) { c.SessionStore = sessions })
	h.runner.admissionReadHook = func(_ context.Context, read string) error {
		if read == "session spend" {
			return errors.New("injected: session store unreachable")
		}
		return nil
	}
	pol := h.policy(t, "sess", "  cost_limits:\n    per_request: 1.0\n  session_limits:\n    max_cost: 1.0\n")

	resp := h.run(t, "sess", pol, nil)
	assert.False(t, resp.PolicyAllow)
	assert.True(t, strings.HasPrefix(resp.DenyReason, "budget_unavailable: session spend"), resp.DenyReason)
	assert.Equal(t, int64(0), h.prov.calls.Load(), "the provider must not be reached")
}

// pricesWith is a price list that has gpt-4o at OpenAI and the given entries.
func pricesWith(t *testing.T, entries ...string) *pricing.PricingTable {
	t.Helper()
	path := filepath.Join(t.TempDir(), "models.yaml")
	list := "version: \"1\"\ncurrency: USD\nproviders:\n  openai: {models: {gpt-4o: {input_per_1m: 2.5, output_per_1m: 10}}}\n  ollama: {models: {}}\n"
	for _, e := range entries {
		list += "  " + e + "\n"
	}
	require.NoError(t, os.WriteFile(path, []byte(list), 0o600))
	table, err := pricing.Load(path)
	require.NoError(t, err)
	return table
}

const (
	dailyCap = "  cost_limits:\n    daily: 5\n"
	noCap    = "  cost_limits: {}\n"
)

// TestRun_NoPriceUnderACap: a run without a price is recorded with cost 0, so
// no spending cap would ever count it. While one applies, nothing is sent.
func TestRun_NoPriceUnderACap(t *testing.T) {
	for name, tc := range map[string]struct {
		limits string
		prices []string
		sent   bool
	}{
		"daily cap":            {limits: dailyCap},
		"monthly cap":          {limits: "  cost_limits:\n    monthly: 5\n"},
		"cap per request":      {limits: "  cost_limits:\n    per_request: 5\n"},
		"session cap":          {limits: "  cost_limits: {}\n  session_limits:\n    max_cost: 5\n"},
		"another model priced": {limits: dailyCap, prices: []string{"generic-openai: {models: {other: {input_per_1m: 1, output_per_1m: 1}}}"}},
		"a price":              {limits: dailyCap, prices: []string{"generic-openai: {models: {my-model: {input_per_1m: 1, output_per_1m: 1}}}"}, sent: true},
		"declared free":        {limits: dailyCap, prices: []string{"generic-openai: {models: {}}"}, sent: true},
		"no cap":               {limits: noCap, sent: true},
	} {
		t.Run(name, func(t *testing.T) {
			endpoint := &countingProvider{MockProvider: &testutil.MockProvider{ProviderName: "generic-openai", Content: "ok"}}
			tier := &policy.TierConfig{Primary: "my-model"}
			h := newNativeBudgetHarness(t, func(rc *RunnerConfig) {
				rc.Router = llm.NewRouter(&policy.ModelRoutingConfig{Tier0: tier, Tier1: tier, Tier2: tier}, map[string]llm.Provider{"generic-openai": endpoint}, nil)
				rc.Pricing = pricesWith(t, tc.prices...)
			})
			resp := h.run(t, "capped", h.policy(t, "capped", tc.limits), nil)
			if tc.sent {
				assert.True(t, resp.PolicyAllow, resp.DenyReason)
				assert.EqualValues(t, 1, endpoint.calls.Load())
				return
			}
			assert.False(t, resp.PolicyAllow)
			assert.Contains(t, resp.DenyReason, `pricing_unavailable: model "my-model" on provider "generic-openai" has no price`)
			assert.Zero(t, endpoint.calls.Load(), "nothing may be sent")
			denied := h.deniedRecords(t, "capped", "pricing_unavailable")
			require.Len(t, denied, 1)
			assert.Equal(t, string(RunStatusDenied), denied[0].Status)
			require.NotEmpty(t, denied[0].Explanations)
			assert.Equal(t, explanation.CodePolicyDeniedCost, denied[0].Explanations[0].Code)
			refused, err := h.store.UnpricedRefusals(t.Context(), "acme", "capped", time.Time{}, time.Time{})
			require.NoError(t, err)
			require.Len(t, refused, 1, "the Operations Console names what was refused")
			assert.Equal(t, []string{"generic-openai", "my-model"}, []string{refused[0].Provider, refused[0].Model})
		})
	}
}

// A fallback model is held to the same rule: the next one gets the request, and
// the record says why the first was left out.
func TestRun_NoPriceUnderACap_FallbackModels(t *testing.T) {
	for name, tc := range map[string]struct {
		limits          string
		endpoint, local int
	}{
		"daily cap": {limits: dailyCap, local: 1},
		"no cap":    {limits: noCap, endpoint: 1},
	} {
		t.Run(name, func(t *testing.T) {
			down := &flakyProvider{name: "openai", failWith: llm.StatusError("openai", 503, "overloaded")}
			endpoint, local := &flakyProvider{name: "generic-openai"}, &flakyProvider{name: "ollama"}
			tier := &policy.TierConfig{Primary: "gpt-4o", FallbackChain: []string{"my-model", "llama3"}}
			h := newNativeBudgetHarness(t, func(rc *RunnerConfig) {
				rc.Router = llm.NewRouter(&policy.ModelRoutingConfig{Tier0: tier, Tier1: tier, Tier2: tier}, map[string]llm.Provider{"openai": down, "generic-openai": endpoint, "ollama": local}, nil)
				rc.Pricing = pricesWith(t)
			})
			resp := h.run(t, "capped", h.policy(t, "capped", tc.limits), nil)
			assert.True(t, resp.PolicyAllow, resp.DenyReason)
			assert.Equal(t, []int{1, tc.endpoint, tc.local}, []int{down.calls, endpoint.calls, local.calls}, "requests to openai, the endpoint and ollama")
			if tc.endpoint > 0 {
				return
			}
			records, err := h.store.List(t.Context(), "acme", "capped", time.Time{}, time.Time{}, 10)
			require.NoError(t, err)
			var skipped []evidence.SkippedCandidate
			for i := range records {
				if f := records[i].Failover; f != nil {
					skipped = append(skipped, f.SkippedCandidates...)
				}
			}
			require.Len(t, skipped, 1)
			assert.Equal(t, "my-model", skipped[0].Model)
			assert.Contains(t, skipped[0].Reason, "pricing_unavailable: ")
		})
	}
}

// The cheaper model near the daily cap has to have a price as well.
func TestRun_NoPriceUnderACap_DegradedModel(t *testing.T) {
	openai, endpoint := &flakyProvider{name: "openai"}, &flakyProvider{name: "generic-openai"}
	tier := &policy.TierConfig{Primary: "gpt-4o"}
	limits := &policy.CostLimitsConfig{Daily: 5, Degradation: &policy.DegradationConfig{Enabled: true, ThresholdPercent: 0.001, FallbackModel: "my-model"}}
	h := newNativeBudgetHarness(t, func(rc *RunnerConfig) {
		rc.Router = llm.NewRouter(&policy.ModelRoutingConfig{Tier0: tier, Tier1: tier, Tier2: tier}, map[string]llm.Provider{"openai": openai, "generic-openai": endpoint}, limits)
		rc.Pricing = pricesWith(t)
	})
	path := h.policy(t, "capped", dailyCap)
	require.True(t, h.run(t, "capped", path, nil).PolicyAllow, "the first run is below the threshold")
	resp := h.run(t, "capped", path, nil)
	assert.False(t, resp.PolicyAllow)
	assert.Contains(t, resp.DenyReason, "pricing_unavailable: ")
	assert.Equal(t, []int{1, 0}, []int{openai.calls, endpoint.calls})
}
