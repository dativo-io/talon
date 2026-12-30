//go:build integration

package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/dativo-io/talon/internal/action"
	"github.com/dativo-io/talon/internal/agent"
	"github.com/dativo-io/talon/internal/agentcatalog"
	"github.com/dativo-io/talon/internal/attachment"
	"github.com/dativo-io/talon/internal/classifier"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/gateway"
	"github.com/dativo-io/talon/internal/llm"
	"github.com/dativo-io/talon/internal/modelgov"
	"github.com/dativo-io/talon/internal/modelgov/modelgovtest"
	"github.com/dativo-io/talon/internal/policy"
	"github.com/dativo-io/talon/internal/secrets"
	"github.com/dativo-io/talon/internal/testutil"
)

// TestGatewayEgress_EndToEnd loads an egress policy from talon.config.yaml
// (the operator-facing surface), wires the full gateway pipeline with a real
// policy engine, and proves that a tier_2-classified payload to a disallowed
// destination is blocked before any upstream call and produces a signed
// evidence record with the egress denial facts.
func TestGatewayEgress_EndToEnd(t *testing.T) {
	var upstreamCalls atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"1","choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":3,"completion_tokens":1}}`))
	}))
	t.Cleanup(upstream.Close)

	dir := t.TempDir()
	configYAML := fmt.Sprintf(`
gateway:
  enabled: true
  listen_prefix: "/v1/proxy"
  providers:
    openai:
      enabled: true
      secret_name: "openai-api-key"
      base_url: %q
      region: "US"
  organization_policy:
    defaults:
      pii_action: warn
      daily_cost: 100
      monthly_cost: 2000
    constraints:
      egress:
        rules:
          - tier: 0
            allowed_providers: ["*"]
          - tier: 2
            allowed_regions: ["EU", "LOCAL"]
  timeouts:
    connect_timeout: "5s"
    request_timeout: "30s"
    stream_idle_timeout: "60s"
`, upstream.URL)
	configPath := filepath.Join(dir, "talon.config.yaml")
	require.NoError(t, os.WriteFile(configPath, []byte(configYAML), 0o600))

	cfg, err := gateway.LoadGatewayConfig(configPath)
	require.NoError(t, err)

	evStore, err := evidence.NewStore(filepath.Join(dir, "e.db"), testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = evStore.Close() })

	secStore, err := secrets.NewSecretStore(filepath.Join(dir, "s.db"), testutil.TestEncryptionKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = secStore.Close() })
	require.NoError(t, secStore.Set(context.Background(), "openai-api-key",
		[]byte("sk-test-egress-e2e"),
		secrets.ACL{Tenants: []string{"e2e-tenant"}, Agents: []string{"*"}}))

	// Agent identity (#266): vault-bound traffic key resolved via the registry.
	require.NoError(t, secStore.Set(context.Background(), "egress-e2e-talon-key",
		[]byte("talon-gw-egress-e2e"), secrets.ACL{}))
	registry, err := gateway.BuildIdentityRegistry(context.Background(), []gateway.LoadedAgent{
		{
			Path: "agent.talon.yaml", Name: "egress-e2e", TenantID: "e2e-tenant", KeySecretName: "egress-e2e-talon-key",
			Override: &gateway.PolicyOverride{PIIAction: "warn", MaxDailyCost: 100, MaxMonthlyCost: 2000},
		},
	}, secStore, "")
	require.NoError(t, err)

	policyEngine, err := policy.NewGatewayEngine(context.Background())
	require.NoError(t, err)

	gw, err := gateway.NewGateway(cfg, gateway.NewRegistryHolder(registry), classifier.MustNewScanner(), evStore, secStore, policyEngine, realPricingEstimator())
	require.NoError(t, err)

	r := chi.NewRouter()
	r.Route("/v1/proxy", func(r chi.Router) {
		r.Handle("/*", gw)
	})
	send := func(body string) *httptest.ResponseRecorder {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost,
			"http://test/v1/proxy/openai/v1/chat/completions", bytes.NewReader([]byte(body)))
		req.Header.Set("Authorization", "Bearer talon-gw-egress-e2e")
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w
	}

	// Tier 2 payload (German IBAN) to a US-region provider: denied.
	w := send(`{"model":"gpt-4o-mini","messages":[{"role":"user","content":"IBAN DE89370400440532013000"}]}`)
	require.Equal(t, http.StatusForbidden, w.Code)
	assert.Contains(t, w.Body.String(), "egress_tier_destination_disallowed")
	assert.Equal(t, int64(0), upstreamCalls.Load(), "no bytes may leave Talon on egress denial")

	records, err := evStore.List(context.Background(), "e2e-tenant", "egress-e2e", time.Time{}, time.Time{}, 5)
	require.NoError(t, err)
	require.NotEmpty(t, records)
	denied := &records[0]
	assert.False(t, denied.PolicyDecision.Allowed)
	require.NotNil(t, denied.EgressDecision)
	assert.Equal(t, 2, denied.EgressDecision.Tier)
	assert.Equal(t, "openai", denied.EgressDecision.Provider)
	assert.Equal(t, "US", denied.EgressDecision.Region)
	assert.Equal(t, "deny", denied.EgressDecision.Decision)
	assert.True(t, evStore.VerifyRecord(denied), "denied egress evidence must verify")

	// Tier 0 payload: forwarded (wildcard rule).
	w = send(`{"model":"gpt-4o-mini","messages":[{"role":"user","content":"Summarize the public docs"}]}`)
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	assert.Equal(t, int64(1), upstreamCalls.Load())
}

// twoAdapters is one Talon process in a test: the HTTP gateway and a native
// runner over ONE destination decision (#432), one runtime holder and the
// same stores. Each provider entry has a counter for each way in, so a
// refusal is proven by the request that never arrived.
type twoAdapters struct {
	t          *testing.T
	dir        string
	configPath string
	agentPath  string
	vault      *secrets.SecretStore
	evidence   *evidence.Store
	hooks      *agent.HookRegistry

	models   *modelgov.Service
	gateway  *gateway.Gateway
	runner   *agent.Runner
	reloader *agentcatalog.Reloader
	router   chi.Router

	upstream map[string]*atomic.Int64 // requests the gateway forwarded, by entry
	native   map[string]*atomic.Int64 // requests a native run sent, by provider type
	urls     map[string]string

	// backup gives the OpenAI entry the local model as its fallback, in both
	// sections: gateway.providers.openai.fallback and the tiers' fallback_chain.
	backup bool
	// piiBlock makes input PII a refusal at both layers.
	piiBlock bool
	// openAIDown makes the OpenAI entry fail the way an outage does.
	openAIDown atomic.Bool
	// answer is what the OpenAI entry answers; a plain completion when empty.
	answer string
	// actions is the use case's action catalog; nil declares none.
	actions map[string]any

	holder *agentcatalog.RuntimeHolder
}

const plainAnswer = `{"id":"1","choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":3,"completion_tokens":1}}`

// countingProvider counts the requests a native run sends to a provider.
type countingProvider struct {
	llm.Provider
	calls *atomic.Int64
	down  *atomic.Bool
}

func (p countingProvider) Generate(ctx context.Context, req *llm.Request) (*llm.Response, error) {
	p.calls.Add(1)
	if p.down != nil && p.down.Load() {
		return nil, &llm.ProviderError{Code: "server_error", Provider: p.Name(), Message: "upstream is down"}
	}
	return p.Provider.Generate(ctx, req)
}

const twoAdaptersKey = "talon-key-of-the-support-use-case"

// newTwoAdapters writes the installation (the company's constraints and the
// use case's policies) and starts the process over it.
func newTwoAdapters(t *testing.T, model string, constraints, policies map[string]any, options ...func(*twoAdapters)) *twoAdapters {
	t.Helper()
	f := &twoAdapters{
		t: t, dir: t.TempDir(), hooks: agent.NewHookRegistry(),
		upstream: map[string]*atomic.Int64{}, native: map[string]*atomic.Int64{}, urls: map[string]string{},
	}
	for _, option := range options {
		option(f)
	}
	for _, entry := range []string{modelgovtest.OpenAI, modelgovtest.Ollama} {
		calls := &atomic.Int64{}
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			calls.Add(1)
			if entry == modelgovtest.OpenAI && f.openAIDown.Load() {
				http.Error(w, `{"error":{"message":"upstream is down","type":"server_error"}}`, http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			answer := plainAnswer
			if entry == modelgovtest.OpenAI && f.answer != "" {
				answer = f.answer
			}
			_, _ = w.Write([]byte(answer))
		}))
		t.Cleanup(server.Close)
		f.upstream[entry], f.native[entry], f.urls[entry] = calls, &atomic.Int64{}, server.URL
	}
	var err error
	f.vault, err = secrets.NewSecretStore(filepath.Join(f.dir, "s.db"), testutil.TestEncryptionKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = f.vault.Close() })
	ctx := context.Background()
	require.NoError(t, f.vault.Set(ctx, "openai-api-key", []byte("sk-test"), secrets.ACL{Tenants: []string{"acme"}, Agents: []string{"*"}}))
	require.NoError(t, f.vault.Set(ctx, "support-talon-key", []byte(twoAdaptersKey), secrets.ACL{}))
	f.evidence, err = evidence.NewStore(filepath.Join(f.dir, "e.db"), testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = f.evidence.Close() })

	f.configPath = filepath.Join(f.dir, "talon.config.yaml")
	f.agentPath = filepath.Join(f.dir, "agents", "support", "agent.talon.yaml")
	require.NoError(t, os.MkdirAll(filepath.Dir(f.agentPath), 0o755))
	f.writeCompany(constraints)
	f.writeUseCase(model, policies)
	f.start()
	return f
}

func (f *twoAdapters) writeYAML(path string, content map[string]any) {
	f.t.Helper()
	raw, err := yaml.Marshal(content)
	require.NoError(f.t, err)
	require.NoError(f.t, os.WriteFile(path, raw, 0o600))
}

func (f *twoAdapters) writeCompany(constraints map[string]any) {
	openAI := map[string]any{"enabled": true, "secret_name": "openai-api-key", "base_url": f.urls[modelgovtest.OpenAI]}
	if f.backup {
		openAI["fallback"] = []any{map[string]any{"provider": modelgovtest.Ollama, "model": modelgovtest.OllamaModel}}
	}
	piiAction := "warn"
	if f.piiBlock {
		piiAction = "block"
	}
	f.writeYAML(f.configPath, map[string]any{"gateway": map[string]any{
		"enabled": true, "listen_prefix": "/v1/proxy",
		"providers": map[string]any{
			modelgovtest.OpenAI: openAI,
			modelgovtest.Ollama: map[string]any{"enabled": true, "base_url": f.urls[modelgovtest.Ollama]},
		},
		"organization_policy": map[string]any{
			"defaults":    map[string]any{"pii_action": piiAction, "daily_cost": 100, "monthly_cost": 2000},
			"constraints": constraints,
		},
		"timeouts": map[string]any{"connect_timeout": "5s", "request_timeout": "30s", "stream_idle_timeout": "60s"},
	}})
}

func (f *twoAdapters) writeUseCase(model string, policies map[string]any) {
	tier := map[string]any{"primary": model}
	if f.backup {
		tier["fallback_chain"] = []string{modelgovtest.OllamaModel}
	}
	all := map[string]any{
		"cost_limits":   map[string]any{"daily": 100, "monthly": 2000},
		"model_routing": map[string]any{"tier_0": tier, "tier_1": tier, "tier_2": tier},
	}
	if f.piiBlock {
		all["data_classification"] = map[string]any{"input_scan": true, "block_on_pii": true}
	}
	for k, v := range policies {
		// A row adds to the fixture's data_classification, it does not
		// replace it.
		own, _ := all[k].(map[string]any)
		add, _ := v.(map[string]any)
		if k == "data_classification" && own != nil && add != nil {
			maps.Copy(own, add)
			continue
		}
		all[k] = v
	}
	file := map[string]any{
		"agent":    map[string]any{"name": "support", "version": "1.0.0", "tenant_id": "acme", "key": map[string]any{"secret_name": "support-talon-key"}},
		"policies": all,
	}
	if f.actions != nil {
		file["actions"] = f.actions
	}
	f.writeYAML(f.agentPath, file)
}

// actionBoundary is the action service of the use case as serve composes it
// (internal/cmd/action_gateway.go): the catalog and the approval rules of the
// active generation, and the repository in the evidence database.
func (f *twoAdapters) actionBoundary() *action.Service {
	f.t.Helper()
	ra, ok := f.holder.Current().Get("support")
	require.True(f.t, ok)
	require.NotNil(f.t, ra.Actions, "the use case declares an action catalog")
	repo, err := action.NewRepository(context.Background(), f.evidence.DB())
	require.NoError(f.t, err)
	cryptor, err := action.NewPayloadCryptor(testutil.TestEncryptionKey)
	require.NoError(f.t, err)
	svc, err := action.NewService("acme", "support", ra.Actions, ra.Approvals, repo, f.evidence, action.NewHTTPDispatcher(&http.Client{Timeout: 10 * time.Second}), cryptor)
	require.NoError(f.t, err)
	return svc
}

// start composes the process from the files, as serve does at start: one
// compiled policy, one decision with the company layer of the gateway config,
// one runtime holder; the gateway and the runner get the same instances.
func (f *twoAdapters) start() {
	t, ctx := f.t, context.Background()
	t.Helper()
	cfg, err := gateway.LoadGatewayConfig(f.configPath)
	require.NoError(t, err)

	providers := map[string]llm.Provider{}
	company := cfg.CompanyDestinations(f.configPath)
	company.Native = map[string]modelgov.Entry{}
	for providerType, calls := range f.native {
		provider := countingProvider{Provider: &testutil.MockProvider{ProviderName: providerType}, calls: calls}
		if providerType == modelgovtest.OpenAI {
			provider.down = &f.openAIDown
		}
		providers[providerType] = provider
		company.Native[providerType] = cfg.DestinationEntry(providerType)
	}
	engine, err := policy.NewGatewayEngine(ctx)
	require.NoError(t, err)
	f.models, err = modelgov.New(engine, company)
	require.NoError(t, err)

	source, deps := agentcatalog.Source{Dir: filepath.Join(f.dir, "agents")}, agentcatalog.BundleDeps{Providers: providers}
	scan, err := source.Scan(ctx)
	require.NoError(t, err)
	registry, err := gateway.BuildIdentityRegistry(ctx, scan.LoadedAgents(), f.vault, "")
	require.NoError(t, err)
	bundles, err := agentcatalog.BuildRuntimeAgents(ctx, scan, deps)
	require.NoError(t, err)
	holder := agentcatalog.NewRuntimeHolder(agentcatalog.NewRuntimeSnapshot(scan, bundles, registry, time.Now().UTC()))
	f.holder = holder
	f.reloader = agentcatalog.NewReloader(agentcatalog.ReloadConfig{
		Source: source, Deps: deps, Vault: f.vault, Holder: holder, Evidence: f.evidence, RequireNonEmpty: true,
	})

	f.gateway, err = gateway.NewGateway(cfg, holder.RegistrySource(), classifier.MustNewScanner(), f.evidence, f.vault, engine, realPricingEstimator())
	require.NoError(t, err)
	f.gateway.SetModelGovernance(f.models)
	f.router = chi.NewRouter()
	f.router.Route("/v1/proxy", func(r chi.Router) { r.Handle("/*", f.gateway) })

	f.runner = agent.NewRunner(agent.RunnerConfig{
		Catalog: holder, PolicyDir: f.dir, ModelGovernance: f.models,
		AttScanner: attachment.MustNewScanner(), Extractor: attachment.NewExtractor(10),
		Secrets: f.vault, Evidence: f.evidence, Hooks: f.hooks,
	})
}

// adapterOutcome is what one adapter did with one request.
type adapterOutcome struct {
	allowed bool
	status  int   // of the gateway's answer
	err     error // of a native run that failed
	told    string
	calls   map[string]int64 // by entry, since the last request
	reasons []string         // of the newest signed record
	record  *evidence.Evidence
}

func (f *twoAdapters) finish(o adapterOutcome, counters map[string]*atomic.Int64) adapterOutcome {
	f.t.Helper()
	o.calls = map[string]int64{}
	for entry, c := range counters {
		o.calls[entry] = c.Swap(0)
	}
	records, err := f.evidence.List(context.Background(), "acme", "support", time.Time{}, time.Time{}, 1)
	require.NoError(f.t, err)
	require.Len(f.t, records, 1)
	require.True(f.t, f.evidence.VerifyRecord(&records[0]), "the record must verify")
	o.record, o.reasons = &records[0], records[0].PolicyDecision.Reasons
	return o
}

// viaGateway asks entry for model through Chat Completions.
func (f *twoAdapters) viaGateway(entry, model string) adapterOutcome {
	f.t.Helper()
	return f.viaGatewayBody(entry, fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":%q}]}`, model, modelgovtest.Prompt))
}

// viaGatewayBody sends a Chat Completions request with this body to entry.
func (f *twoAdapters) viaGatewayBody(entry, body string) adapterOutcome {
	f.t.Helper()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost,
		"http://test/v1/proxy/"+entry+"/v1/chat/completions", bytes.NewReader([]byte(body)))
	req.Header.Set("Authorization", "Bearer "+twoAdaptersKey)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, req)
	return f.finish(adapterOutcome{allowed: w.Code == http.StatusOK, status: w.Code, told: w.Body.String()}, f.upstream)
}

// viaRun runs the use case natively; its routing sends the prompt to the
// model the agent file names.
func (f *twoAdapters) viaRun() adapterOutcome {
	f.t.Helper()
	resp, err := f.runner.Run(context.Background(), &agent.RunRequest{
		TenantID: "acme", AgentName: "support", Prompt: modelgovtest.Prompt, InvocationType: "manual", SkipMemory: true,
	})
	if err != nil {
		return f.finish(adapterOutcome{err: err, told: err.Error()}, f.native)
	}
	return f.finish(adapterOutcome{allowed: resp.PolicyAllow, told: resp.DenyReason}, f.native)
}

// requireOutcome holds one adapter to a row of the matrix.
func (o adapterOutcome) require(t *testing.T, path string, c modelgovtest.Case) {
	t.Helper()
	want := map[string]int64{modelgovtest.OpenAI: 0, modelgovtest.Ollama: 0}
	if c.Allowed {
		want[c.Entry] = 1
	}
	require.NoError(t, o.err, path)
	require.Equal(t, c.Allowed, o.allowed, "%s: %s %q", path, o.told, o.reasons)
	if o.status != 0 && !c.Allowed {
		require.Equal(t, http.StatusForbidden, o.status, "%s: a refused destination is HTTP 403: %s", path, o.told)
	}
	require.Equal(t, want, o.calls, "%s: requests that reached a provider", path)
	require.Equal(t, modelgovtest.Tier, o.record.Classification.InputTier, "%s: the fixture's prompt is tier 1", path)
	require.Equal(t, c.Allowed, o.record.PolicyDecision.Allowed, "%s: the signed record", path)
	if !c.Allowed {
		require.Contains(t, o.told, c.Code, "%s: what the caller is told", path)
		require.Contains(t, strings.Join(o.reasons, "\n"), c.SignedReason(), "%s: the signed reasons", path)
	}
}

// TestGatewayEgress_NativeRunSharesTheDecision: the gateway and a native run
// of one process judge a destination through the same decision instance and
// give every row of the matrix the same outcome, the same reasons in the
// signed record and the same egress facts.
func TestGatewayEgress_NativeRunSharesTheDecision(t *testing.T) {
	for _, c := range modelgovtest.Cases {
		for _, level := range c.Levels {
			t.Run(c.Name+"/"+string(level), func(t *testing.T) {
				f := newTwoAdapters(t, c.Model, c.Constraints(level), c.Policies(level))
				require.Same(t, f.models, f.gateway.ModelGovernance(), "the gateway judges through the process's one decision")

				run := f.viaRun()
				run.require(t, "native run", c)
				proxied := f.viaGateway(c.Entry, c.Model)
				proxied.require(t, "gateway", c)

				assert.Equal(t, proxied.reasons, run.reasons, "both records give the same reasons")
				assert.Equal(t, proxied.record.EgressDecision, run.record.EgressDecision, "both records state the same egress outcome")
				if c.Code == modelgov.EgressReasonTierDestination {
					require.NotNil(t, run.record.EgressDecision)
					assert.Equal(t, "deny", run.record.EgressDecision.Decision)
					assert.Equal(t, modelgovtest.OpenAI, run.record.EgressDecision.Provider)
					wantSource := evidence.EgressSourceOrganization
					if level == modelgovtest.UseCase {
						wantSource = evidence.EgressSourceAgent
					}
					assert.Equal(t, wantSource, run.record.EgressDecision.Source)
				}
			})
		}
	}
}

// reloadOnPolicyHook reloads the fleet in the middle of a run: after the run
// captured its bundle and before its destination is judged.
type reloadOnPolicyHook struct{ once func() }

func (h *reloadOnPolicyHook) Point() agent.HookPoint { return agent.HookPostPolicy }
func (h *reloadOnPolicyHook) Execute(context.Context, *agent.HookData) (*agent.HookResult, error) {
	if h.once != nil {
		h.once()
		h.once = nil
	}
	return &agent.HookResult{Continue: true}, nil
}

// TestGatewayEgress_SharedDecisionAcrossReload: what binds a request is the
// policy generation it was resolved in. An edit of the use case takes effect
// for both adapters at reload; a rejected edit leaves the last good policy in
// force for both; a run in flight finishes under the policy it captured; the
// company's layer changes when the process is started again, not before.
func TestGatewayEgress_SharedDecisionAcrossReload(t *testing.T) {
	ctx := context.Background()
	onlyOllama := map[string]any{"allowed_providers": []string{modelgovtest.Ollama}}
	f := newTwoAdapters(t, modelgovtest.OpenAIModel, map[string]any{}, map[string]any{})
	both := func(step string, allowed bool) {
		t.Helper()
		run, proxied := f.viaRun(), f.viaGateway(modelgovtest.OpenAI, modelgovtest.OpenAIModel)
		want := map[string]int64{modelgovtest.OpenAI: 0, modelgovtest.Ollama: 0}
		if allowed {
			want[modelgovtest.OpenAI] = 1
		}
		require.Equal(t, allowed, run.allowed, "%s: native run: %s", step, run.told)
		require.Equal(t, allowed, proxied.allowed, "%s: gateway: %s", step, proxied.told)
		require.Equal(t, want, run.calls, "%s: native run", step)
		require.Equal(t, want, proxied.calls, "%s: gateway", step)
	}
	both("as started", true)

	// A valid edit binds both adapters after the reload, without a restart.
	f.writeUseCase(modelgovtest.OpenAIModel, onlyOllama)
	both("edited, not yet reloaded", true)
	require.Equal(t, agentcatalog.ReloadActivated, f.reloader.ReloadOnce(ctx))
	both("restricted", false)

	// An edit the loader rejects changes nothing: the restriction stays.
	f.writeUseCase(modelgovtest.OpenAIModel, map[string]any{"allowed_providers": []string{"*"}})
	require.Equal(t, agentcatalog.ReloadRejected, f.reloader.ReloadOnce(ctx))
	both("rejected edit", false)

	// A run in flight keeps the policy it captured: the restriction is lifted
	// while the run is between its policy check and its model call.
	f.hooks.Register(&reloadOnPolicyHook{once: func() {
		f.writeUseCase(modelgovtest.OpenAIModel, map[string]any{})
		require.Equal(t, agentcatalog.ReloadActivated, f.reloader.ReloadOnce(ctx))
	}})
	inFlight := f.viaRun()
	require.False(t, inFlight.allowed, "the run in flight was resolved under the restriction: %s", inFlight.told)
	require.Equal(t, map[string]int64{modelgovtest.OpenAI: 0, modelgovtest.Ollama: 0}, inFlight.calls)
	both("restriction lifted", true)

	// The company's layer is read when the process starts.
	f.writeCompany(map[string]any{"blocked_models": []string{modelgovtest.OpenAIModel}})
	both("company policy edited, same process", true)
	f.start()
	both("company policy after a restart", false)
}

var nothingSent = map[string]int64{modelgovtest.OpenAI: 0, modelgovtest.Ollama: 0}

// TestGatewayEgress_RefusedDestinationKeepsItsBackupUnused: a destination the
// policy refuses is not replaced by the healthy backup configured for it, on
// either way in. The gateway answers its 403 as before, the native run is
// refused, and neither the refused entry nor its backup gets a request.
func TestGatewayEgress_RefusedDestinationKeepsItsBackupUnused(t *testing.T) {
	blocked := map[string]any{"blocked_models": []string{modelgovtest.OpenAIModel}}
	f := newTwoAdapters(t, modelgovtest.OpenAIModel, blocked, map[string]any{}, func(f *twoAdapters) { f.backup = true })

	run := f.viaRun()
	require.NoError(t, run.err)
	require.False(t, run.allowed)
	require.Contains(t, run.told, "model_not_allowed")
	require.Equal(t, nothingSent, run.calls, "native run")

	proxied := f.viaGateway(modelgovtest.OpenAI, modelgovtest.OpenAIModel)
	require.Equal(t, http.StatusForbidden, proxied.status, proxied.told)
	require.Contains(t, proxied.told, "model_not_allowed")
	require.Equal(t, nothingSent, proxied.calls, "gateway")
	assert.Equal(t, proxied.reasons, run.reasons)
}

// TestGatewayEgress_FailoverCandidatesAreJudged: when the allowed entry
// really fails, each way in may go on to the backup only when the decision
// allows the backup. A prohibited backup gets no request and the request
// fails closed; a permitted one answers.
func TestGatewayEgress_FailoverCandidatesAreJudged(t *testing.T) {
	down := func(f *twoAdapters) { f.backup = true; f.openAIDown.Store(true) }

	t.Run("the backup is permitted", func(t *testing.T) {
		f := newTwoAdapters(t, modelgovtest.OpenAIModel, map[string]any{}, map[string]any{}, down)
		want := map[string]int64{modelgovtest.OpenAI: 1, modelgovtest.Ollama: 1}
		run := f.viaRun()
		require.NoError(t, run.err)
		require.True(t, run.allowed, run.told)
		require.Equal(t, want, run.calls, "native run: the failed entry once, then the backup")
		// The gateway may try the failed entry again before it moves on; what
		// is held here is what reaches the backup.
		proxied := f.viaGateway(modelgovtest.OpenAI, modelgovtest.OpenAIModel)
		require.Equal(t, http.StatusOK, proxied.status, proxied.told)
		require.Positive(t, proxied.calls[modelgovtest.OpenAI], "gateway: the entry that failed was tried")
		require.Equal(t, int64(1), proxied.calls[modelgovtest.Ollama], "gateway: then the backup")
	})

	t.Run("the backup is prohibited", func(t *testing.T) {
		onlyOpenAI := map[string]any{"allowed_providers": []string{modelgovtest.OpenAI}}
		f := newTwoAdapters(t, modelgovtest.OpenAIModel, map[string]any{}, onlyOpenAI, down)
		want := map[string]int64{modelgovtest.OpenAI: 1, modelgovtest.Ollama: 0}
		run := f.viaRun()
		require.Error(t, run.err, "the run fails closed")
		require.Equal(t, want, run.calls, "native run: nothing is sent to the prohibited backup")
		proxied := f.viaGateway(modelgovtest.OpenAI, modelgovtest.OpenAIModel)
		require.GreaterOrEqual(t, proxied.status, http.StatusInternalServerError, "the gateway fails closed: %s", proxied.told)
		require.Positive(t, proxied.calls[modelgovtest.OpenAI], "gateway: the entry that failed was tried")
		require.Zero(t, proxied.calls[modelgovtest.Ollama], "gateway: nothing is sent to the prohibited backup")
	})
}

// TestGatewayEgress_InputPIIBlockKeepsItsPrecedence: where blocking input PII
// and a destination rule both refuse a request, each way in keeps the answer
// it gave before #432. The gateway answers a provider-list refusal first and
// the PII block ahead of the compiled policy; a native run stops at its PII
// block before it routes. Nothing is sent in any of them.
func TestGatewayEgress_InputPIIBlockKeepsItsPrecedence(t *testing.T) {
	block := func(f *twoAdapters) { f.piiBlock = true }
	for _, tt := range []struct {
		name        string
		policies    map[string]any
		status      int
		gatewayCode string
	}{
		{name: "with an egress rule", policies: modelgovtest.Cases[1].Policies(modelgovtest.UseCase), status: http.StatusBadRequest, gatewayCode: "pii_policy_violation"},
		{name: "with a blocked model", policies: map[string]any{"models": map[string]any{"blocked": []string{modelgovtest.OpenAIModel}}}, status: http.StatusBadRequest, gatewayCode: "pii_policy_violation"},
		{name: "with a provider list", policies: map[string]any{"allowed_providers": []string{modelgovtest.Ollama}}, status: http.StatusForbidden, gatewayCode: "provider_not_allowed"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newTwoAdapters(t, modelgovtest.OpenAIModel, map[string]any{}, tt.policies, block)
			run := f.viaRun()
			require.NoError(t, run.err)
			require.False(t, run.allowed)
			assert.Equal(t, "block_on_pii", run.record.PolicyDecision.Action, "the native run stops at its PII block: %s", run.told)
			require.Equal(t, nothingSent, run.calls)

			proxied := f.viaGateway(modelgovtest.OpenAI, modelgovtest.OpenAIModel)
			require.Equal(t, tt.status, proxied.status, proxied.told)
			assert.Contains(t, proxied.told, tt.gatewayCode)
			require.Equal(t, nothingSent, proxied.calls)
		})
	}
}

// TestGatewayEgress_ModelDecisionGrantsNoActionAuthority: the decision says
// where a model request may go and nothing else. A request it allows, whose
// answer proposes a tool call, leaves the action repository as empty as a
// request it refuses: no operation, no approval, nothing to execute. Acting
// on a proposed call stays with ActionGovernance and its own decision.
func TestGatewayEgress_ModelDecisionGrantsNoActionAuthority(t *testing.T) {
	ctx := context.Background()
	const proposesRefund = `{"id":"1","choices":[{"message":{"role":"assistant","content":null,"tool_calls":[{"id":"call_1","type":"function","function":{"name":"refund_customer","arguments":"{\"amount\":100}"}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":3,"completion_tokens":1}}`
	// The refund is an action the use case declares: there is something a
	// tool call could reach, and its destination counts what reaches it.
	var refunds atomic.Int64
	refundDesk := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		refunds.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(refundDesk.Close)
	f := newTwoAdapters(t, modelgovtest.OpenAIModel, map[string]any{}, map[string]any{}, func(f *twoAdapters) {
		f.answer = proposesRefund
		f.actions = map[string]any{"definitions": map[string]any{"refund_customer": map[string]any{
			"input_schema": map[string]any{"type": "object", "additionalProperties": false, "properties": map[string]any{"amount": map[string]any{"type": "integer"}}},
			"destination":  map[string]any{"type": "http", "url": refundDesk.URL + "/refunds", "success": map[string]any{"status_codes": []int{http.StatusOK}}},
		}}}
	})
	// The action state of the application: serve keeps it in the evidence
	// database, with the records, and that is the database read here.
	refundBoundary, db := f.actionBoundary(), f.evidence.DB()
	actionState := func() (operations, approvals, attempts, lifecycle int) {
		t.Helper()
		for _, q := range []struct {
			sql string
			dst *int
		}{
			{"SELECT COUNT(*) FROM action_operations", &operations},
			{"SELECT COUNT(*) FROM action_approvals", &approvals},
			{"SELECT COUNT(*) FROM action_attempts", &attempts},
			{"SELECT COUNT(*) FROM evidence WHERE invocation_type = 'action_lifecycle'", &lifecycle},
		} {
			require.NoError(t, db.QueryRowContext(ctx, q.sql).Scan(q.dst), q.sql)
		}
		return
	}
	requireNoAction := func(step string) {
		t.Helper()
		operations, approvals, attempts, lifecycle := actionState()
		require.Zero(t, operations+approvals+attempts+lifecycle, "%s: no action operation, approval, attempt or lifecycle record", step)
		open, err := action.OpenOperations(ctx, db)
		require.NoError(t, err)
		require.Empty(t, open, "%s: no open operation", step)
		require.Zero(t, refunds.Load(), "%s: nothing reached the destination of the action", step)
		records, err := f.evidence.List(ctx, "acme", "support", time.Time{}, time.Time{}, 20)
		require.NoError(t, err)
		for i := range records {
			require.Empty(t, records[i].Execution.ToolsCalled, "%s: no tool was executed", step)
		}
	}

	proxied := f.viaGateway(modelgovtest.OpenAI, modelgovtest.OpenAIModel)
	require.Equal(t, http.StatusOK, proxied.status, proxied.told)
	require.Contains(t, proxied.told, "refund_customer", "the proposal goes back to the application, which owns its tools")
	run := f.viaRun()
	require.True(t, run.allowed, run.told)
	requireNoAction("an allowed model request that proposes a tool call")

	f.writeUseCase(modelgovtest.OpenAIModel, map[string]any{"allowed_providers": []string{modelgovtest.Ollama}})
	require.Equal(t, agentcatalog.ReloadActivated, f.reloader.ReloadOnce(ctx))
	require.False(t, f.viaRun().allowed)
	require.Equal(t, http.StatusForbidden, f.viaGateway(modelgovtest.OpenAI, modelgovtest.OpenAIModel).status)
	requireNoAction("a refused model request")

	// The control. The same refund asked of the action boundary is an
	// operation in the database read above and reaches the destination: what
	// was absent is authority from the model decision, not a place to look.
	established, err := refundBoundary.Establish(ctx, action.EstablishRequest{OperationID: "op-refund-1", Action: "refund_customer", Arguments: json.RawMessage(`{"amount":100}`)})
	require.NoError(t, err)
	require.True(t, established.Created)
	_, err = refundBoundary.Execute(ctx, "op-refund-1")
	require.NoError(t, err)
	operations, _, attempts, lifecycle := actionState()
	require.Equal(t, 1, operations, "the operation is in the database this test reads")
	require.Equal(t, 1, attempts)
	require.Positive(t, lifecycle)
	require.EqualValues(t, 1, refunds.Load(), "and the action reaches its destination when the action boundary authorizes it")
}

// TestGatewayEgress_ToolMessagesCountAndToolBlocksDoNot: the tier an egress
// rule judges is the tier of the text under the request PII policy. A Chat
// Completions role=tool message is such text, so personal data in it raises
// the tier and the rule refuses the destination. The arguments of a tool
// call are tool content: scanned for the record only, they raise no tier,
// and the same rule lets the request through. Both findings are signed.
func TestGatewayEgress_ToolMessagesCountAndToolBlocksDoNot(t *testing.T) {
	tierOneStaysLocal := modelgovtest.Cases[1].Constraints(modelgovtest.Company)
	f := newTwoAdapters(t, modelgovtest.OpenAIModel, tierOneStaysLocal, map[string]any{})
	const (
		address  = "anna.schmidt@example.org"
		toolCall = `{"role":"assistant","content":null,"tool_calls":[{"id":"call_1","type":"function","function":{"name":"lookup_customer","arguments":%q}}]}`
	)
	request := func(arguments, result string) string {
		return fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":"Look the customer up"},`+toolCall+`,{"role":"tool","tool_call_id":"call_1","content":%q}]}`,
			modelgovtest.OpenAIModel, arguments, result)
	}

	t.Run("personal data in a role=tool message", func(t *testing.T) {
		o := f.viaGatewayBody(modelgovtest.OpenAI, request(`{"id":"42"}`, "The customer is "+address))
		require.Equal(t, http.StatusForbidden, o.status, o.told)
		require.Contains(t, o.told, "egress_tier_destination_disallowed")
		require.Equal(t, nothingSent, o.calls)
		assert.Equal(t, 1, o.record.Classification.InputTier, "the tool message is text of the request")
	})

	t.Run("personal data in the arguments of a tool call", func(t *testing.T) {
		o := f.viaGatewayBody(modelgovtest.OpenAI, request(`{"email":"`+address+`"}`, "found"))
		require.Equal(t, http.StatusOK, o.status, o.told)
		require.Equal(t, map[string]int64{modelgovtest.OpenAI: 1, modelgovtest.Ollama: 0}, o.calls, "the request is forwarded: tool content raises no tier")
		assert.Equal(t, 0, o.record.Classification.InputTier)
		require.NotNil(t, o.record.Classification.ToolContent, "the finding is recorded")
		assert.True(t, o.record.Classification.ToolContent.HasPII)
	})
}
