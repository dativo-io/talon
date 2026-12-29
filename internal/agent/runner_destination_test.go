package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/agentcatalog"
	"github.com/dativo-io/talon/internal/attachment"
	"github.com/dativo-io/talon/internal/cache"
	"github.com/dativo-io/talon/internal/classifier"
	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/govcode"
	"github.com/dativo-io/talon/internal/llm"
	"github.com/dativo-io/talon/internal/modelgov"
	"github.com/dativo-io/talon/internal/modelgov/modelgovtest"
	"github.com/dativo-io/talon/internal/policy"
	"github.com/dativo-io/talon/internal/testutil"
)

var (
	modelPolicyOnce sync.Once
	modelPolicy     *policy.GatewayEngine
)

// compiledModelPolicy is the model policy Talon ships, compiled once for the
// tests of this package.
func compiledModelPolicy(t *testing.T) *policy.GatewayEngine {
	t.Helper()
	modelPolicyOnce.Do(func() {
		var err error
		modelPolicy, err = policy.NewGatewayEngine(context.Background())
		require.NoError(t, err)
	})
	require.NotNil(t, modelPolicy)
	return modelPolicy
}

// destinationHarness is a native runner over the agent catalog, the
// destination decision (#432) and three provider entries that count what they
// are sent. The entries have the names their types have, as in an
// installation whose two sections name them alike.
type destinationHarness struct {
	t         *testing.T
	agentsDir string
	providers map[string]llm.Provider
	deps      agentcatalog.BundleDeps
	holder    *agentcatalog.RuntimeHolder
	runner    *Runner
	store     *evidence.Store

	openAI, anthropic, ollama *flakyProvider
}

type destinationSetup struct {
	// policies is the YAML under "policies:" of the one use case "support".
	policies string
	// company is gateway.organization_policy.constraints for destinations.
	company modelgov.Layer
	// installation is the operator config: the sovereignty mode. Nil has none.
	installation *config.Config
	// configure edits the runner's configuration.
	configure func(*RunnerConfig)
}

// ampleBudget is a budget no test here comes near; the schema asks for one.
const ampleBudget = "  cost_limits:\n    per_request: 100.0\n    daily: 1000.0\n    monthly: 10000.0\n"

func routingYAML(tier1 string) string {
	return "  model_routing:\n    tier_0:\n      primary: gpt-4o\n    tier_1:\n" + tier1 + "    tier_2:\n      primary: gpt-4o\n"
}

func newDestinationHarness(t *testing.T, setup destinationSetup) *destinationHarness {
	t.Helper()
	h := &destinationHarness{
		t: t, agentsDir: t.TempDir(),
		openAI:    &flakyProvider{name: "openai", jurisdiction: "US"},
		anthropic: &flakyProvider{name: "anthropic", jurisdiction: "US"},
		ollama:    &flakyProvider{name: "ollama", jurisdiction: "LOCAL"},
	}
	h.providers = map[string]llm.Provider{"openai": h.openAI, "anthropic": h.anthropic, "ollama": h.ollama}
	h.deps = agentcatalog.BundleDeps{Config: setup.installation, Providers: h.providers}
	h.writeUseCase("support", setup.policies)

	var err error
	h.store, err = evidence.NewStore(filepath.Join(t.TempDir(), "e.db"), testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = h.store.Close() })
	models, err := modelgov.New(compiledModelPolicy(t), modelgov.Company{
		Organization: setup.company,
		Native: map[string]modelgov.Entry{
			"openai":    {Name: "openai", Region: "US"},
			"anthropic": {Name: "anthropic", Region: "US"},
			"ollama":    {Name: "ollama", Region: "LOCAL"},
		},
	})
	require.NoError(t, err)
	h.holder = agentcatalog.NewRuntimeHolder(h.snapshot())
	// The router and scanners of the configuration serve only a run from an
	// explicit policy file; a catalog run uses those of its bundle.
	tier := &policy.TierConfig{Primary: "gpt-4o"}
	rc := RunnerConfig{
		Evidence: h.store, Catalog: h.holder, ModelGovernance: models, PolicyDir: h.agentsDir,
		Classifier: classifier.MustNewScanner(), AttScanner: attachment.MustNewScanner(), Extractor: attachment.NewExtractor(10),
		Router: llm.NewRouter(&policy.ModelRoutingConfig{Tier0: tier, Tier1: tier, Tier2: tier}, h.providers, nil),
	}
	if setup.configure != nil {
		setup.configure(&rc)
	}
	h.runner = NewRunner(rc)
	return h
}

func (h *destinationHarness) writeUseCase(name, policies string) string {
	h.t.Helper()
	dir := filepath.Join(h.agentsDir, name)
	require.NoError(h.t, os.MkdirAll(dir, 0o755))
	path := filepath.Join(dir, "agent.talon.yaml")
	if !strings.Contains(policies, "cost_limits:") {
		policies = ampleBudget + policies
	}
	content := "agent:\n  name: " + name + "\n  version: \"1.0.0\"\n  tenant_id: acme\npolicies:\n" + policies
	require.NoError(h.t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

func (h *destinationHarness) snapshot() *agentcatalog.RuntimeSnapshot {
	h.t.Helper()
	ctx := context.Background()
	scan, err := agentcatalog.DiscoverAgents(ctx, h.agentsDir)
	require.NoError(h.t, err)
	bundles, err := agentcatalog.BuildRuntimeAgents(ctx, scan, h.deps)
	require.NoError(h.t, err)
	return agentcatalog.NewRuntimeSnapshot(scan, bundles, nil, time.Now())
}

func (h *destinationHarness) run(edit func(*RunRequest)) (*RunResponse, error) {
	h.t.Helper()
	req := &RunRequest{TenantID: "acme", AgentName: "support", Prompt: modelgovtest.Prompt, InvocationType: "manual", SkipMemory: true}
	if edit != nil {
		edit(req)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return h.runner.Run(ctx, req)
}

// calls is what reached each provider since the harness was built.
func (h *destinationHarness) calls() map[string]int {
	return map[string]int{"openai": h.openAI.calls, "anthropic": h.anthropic.calls, "ollama": h.ollama.calls}
}

// last is the newest signed record of the use case.
func (h *destinationHarness) last(agent string) *evidence.Evidence {
	h.t.Helper()
	records, err := h.store.List(context.Background(), "acme", agent, time.Time{}, time.Time{}, 1)
	require.NoError(h.t, err)
	require.Len(h.t, records, 1)
	require.True(h.t, h.store.VerifyRecord(&records[0]))
	return &records[0]
}

var transient = &llm.ProviderError{Code: "server_error", Provider: "openai", Message: "boom"}

// A destination the policy refuses ends the run. The healthy backup of the
// tier does not take its place: filtering the refused primary out of the
// candidates would have promoted it, and the application, which chose the
// model, would have been answered by another one. With and without a
// sovereignty mode, which are two branches of the router.
func TestRun_RefusedDestinationDoesNotPromoteTheBackup(t *testing.T) {
	chain := routingYAML("      primary: gpt-4o\n      fallback_chain: [\"llama3.2\"]\n")
	legacy := routingYAML("      primary: gpt-4o\n      fallback: llama3.2\n")
	for _, tt := range []struct {
		name, policies string
		company        modelgov.Layer
		installation   *config.Config
		code           string
	}{
		{name: "the use case's provider list", policies: chain + "  allowed_providers: [ollama]\n", code: "provider_not_allowed"},
		{name: "the company's provider list", policies: chain, company: modelgov.Layer{AllowedProviders: []string{"ollama"}}, code: "provider_not_allowed"},
		{name: "a blocked model", policies: chain + "  models:\n    blocked: [gpt-4o]\n", code: "model_not_allowed"},
		{name: "an egress rule for the tier", policies: chain + "  egress:\n    rules:\n      - tier: 1\n        allowed_providers: [ollama]\n", code: modelgov.EgressReasonTierDestination},
		{name: "the legacy fallback field", policies: legacy + "  allowed_providers: [ollama]\n", code: "provider_not_allowed"},
		{
			name: "under a sovereignty mode", policies: chain + "  allowed_providers: [ollama]\n", code: "provider_not_allowed",
			installation: &config.Config{Sovereignty: &config.SovereigntyConfig{SovereigntyMode: config.DataSovereigntyGlobal}},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newDestinationHarness(t, destinationSetup{policies: tt.policies, company: tt.company, installation: tt.installation})
			resp, err := h.run(nil)
			require.NoError(t, err)
			require.False(t, resp.PolicyAllow, "the run must be refused")
			assert.Contains(t, resp.DenyReason, tt.code)
			assert.Equal(t, map[string]int{"openai": 0, "anthropic": 0, "ollama": 0}, h.calls(), "nothing is sent, to the refused model or to its backup")

			ev := h.last("support")
			assert.False(t, ev.PolicyDecision.Allowed)
			assert.Equal(t, modelgovtest.Tier, ev.Classification.InputTier)
			assert.Empty(t, ev.Execution.ModelUsed, "no model was called")
			require.NotNil(t, ev.RoutingDecision)
			assert.Empty(t, ev.RoutingDecision.SelectedProvider, "nothing was selected in its place")
			require.NotEmpty(t, ev.RoutingDecision.RejectedCandidates)
			rejected := ev.RoutingDecision.RejectedCandidates[len(ev.RoutingDecision.RejectedCandidates)-1]
			assert.Equal(t, "openai", rejected.ProviderID)
			assert.Contains(t, rejected.Reason, "gpt-4o: "+tt.code)
			_, terminals := runFailoverRecords(t, h.store, ev.CorrelationID)
			assert.Empty(t, terminals, "a policy refusal is not a provider failure: no failover was engaged")
		})
	}
}

// When the allowed primary really fails, the fallback chain is walked, and
// the destination decision holds each candidate: a prohibited one is skipped
// without a request, a permitted one answers. When no permitted candidate is
// left the run fails closed.
func TestRun_FailoverHoldsEveryCandidateToTheDecision(t *testing.T) {
	chain := routingYAML("      primary: gpt-4o\n      fallback_chain: [\"claude-haiku-5-5\", \"gpt-4o-mini\", \"llama3.2\"]\n")

	t.Run("a prohibited candidate is skipped and a permitted one answers", func(t *testing.T) {
		h := newDestinationHarness(t, destinationSetup{
			policies: chain + "  allowed_providers: [openai, ollama]\n  models:\n    blocked: [gpt-4o-mini]\n",
		})
		h.openAI.failWith = transient
		resp, err := h.run(nil)
		require.NoError(t, err)
		require.True(t, resp.PolicyAllow, resp.DenyReason)
		assert.Equal(t, "llama3.2", resp.ModelUsed)
		assert.Equal(t, map[string]int{"openai": 1, "anthropic": 0, "ollama": 1}, h.calls(),
			"the primary once; the prohibited provider and the blocked model never; the permitted local model once")

		_, terminals := runFailoverRecords(t, h.store, h.last("support").CorrelationID)
		require.Len(t, terminals, 1)
		fo := terminals[0].Failover
		require.NotNil(t, fo)
		assert.Equal(t, evidence.FailoverRoleFallbackDecision, fo.Role)
		assert.Equal(t, "ollama", fo.Provider)
		require.Len(t, fo.SkippedCandidates, 2)
		assert.Equal(t, evidence.SkippedCandidate{
			Provider: "anthropic", Model: "claude-haiku-5-5", ChainPosition: 1,
			Filter: modelgov.DenySourceAgentProviderAllowlist, Reason: modelgov.ProviderNotAllowedMessage(modelgov.DenySourceAgentProviderAllowlist),
		}, fo.SkippedCandidates[0])
		assert.Equal(t, "openai", fo.SkippedCandidates[1].Provider)
		assert.Equal(t, "gpt-4o-mini", fo.SkippedCandidates[1].Model)
		assert.Equal(t, destinationFilter, fo.SkippedCandidates[1].Filter)
		assert.Contains(t, fo.SkippedCandidates[1].Reason, "model_not_allowed")
	})

	t.Run("no permitted candidate is left", func(t *testing.T) {
		h := newDestinationHarness(t, destinationSetup{policies: chain + "  allowed_providers: [openai]\n  models:\n    blocked: [gpt-4o-mini]\n"})
		h.openAI.failWith = transient
		_, err := h.run(nil)
		require.Error(t, err, "the run fails closed: the provider failed and no other destination is permitted")
		assert.Equal(t, map[string]int{"openai": 1, "anthropic": 0, "ollama": 0}, h.calls())

		records, listErr := h.store.List(context.Background(), "acme", "support", time.Time{}, time.Time{}, 10)
		require.NoError(t, listErr)
		var closed *evidence.FailoverContext
		for i := range records {
			if f := records[i].Failover; f != nil && f.Role == evidence.FailoverRoleFailClosed {
				closed = f
			}
		}
		require.NotNil(t, closed, "the refusal to go further has its own signed record")
		assert.Len(t, closed.SkippedCandidates, 3)
	})

	t.Run("an unrestricted chain recovers as before", func(t *testing.T) {
		h := newDestinationHarness(t, destinationSetup{policies: chain})
		h.openAI.failWith = transient
		resp, err := h.run(nil)
		require.NoError(t, err)
		require.True(t, resp.PolicyAllow)
		assert.Equal(t, map[string]int{"openai": 1, "anthropic": 1, "ollama": 0}, h.calls(), "the first candidate of the chain answers")
	})
}

// seedSpend records what the use case has spent today.
func (h *destinationHarness) seedSpend(cost float64) {
	h.t.Helper()
	_, err := evidence.NewGenerator(h.store).Generate(context.Background(), evidence.GenerateParams{
		CorrelationID: "seed", TenantID: "acme", AgentID: "support", InvocationType: "manual",
		PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow"}, Cost: cost,
	})
	require.NoError(h.t, err)
}

// A spent daily budget moves a run to a cheaper model. That model is a
// candidate like any other: when the decision refuses it nothing is sent to
// it, and the run keeps its primary only when the primary is itself allowed.
func TestRun_BudgetFallbackIsHeldToTheDecision(t *testing.T) {
	const budget = "  cost_limits:\n    per_request: 1.0\n    daily: 10.0\n    monthly: 100.0\n    degradation:\n      enabled: true\n      threshold_percent: 50\n      fallback_model: llama3.2\n"
	base := budget + routingYAML("      primary: gpt-4o\n")

	t.Run("the cheaper model is allowed", func(t *testing.T) {
		h := newDestinationHarness(t, destinationSetup{policies: base})
		h.seedSpend(6)
		resp, err := h.run(nil)
		require.NoError(t, err)
		require.True(t, resp.PolicyAllow, resp.DenyReason)
		assert.Equal(t, map[string]int{"openai": 0, "anthropic": 0, "ollama": 1}, h.calls())
		assert.True(t, h.last("support").Execution.Degraded)
	})

	t.Run("the cheaper model is prohibited and the primary allowed", func(t *testing.T) {
		h := newDestinationHarness(t, destinationSetup{policies: base + "  allowed_providers: [openai]\n"})
		h.seedSpend(6)
		resp, err := h.run(nil)
		require.NoError(t, err)
		require.True(t, resp.PolicyAllow, resp.DenyReason)
		assert.Equal(t, map[string]int{"openai": 1, "anthropic": 0, "ollama": 0}, h.calls(), "nothing is sent to the prohibited cheaper model")
		ev := h.last("support")
		assert.Equal(t, "gpt-4o", ev.Execution.ModelUsed)
		assert.False(t, ev.Execution.Degraded)
		require.NotNil(t, ev.RoutingDecision)
		assert.Equal(t, []evidence.RejectedCandidate{{
			ProviderID: "ollama",
			Reason:     "policies.cost_limits.degradation.fallback_model llama3.2: " + modelgov.ProviderNotAllowedMessage(modelgov.DenySourceAgentProviderAllowlist),
		}}, ev.RoutingDecision.RejectedCandidates)
	})

	t.Run("both are prohibited", func(t *testing.T) {
		h := newDestinationHarness(t, destinationSetup{policies: base + "  allowed_providers: [openai]\n  models:\n    blocked: [gpt-4o]\n"})
		h.seedSpend(6)
		resp, err := h.run(nil)
		require.NoError(t, err)
		require.False(t, resp.PolicyAllow)
		assert.Contains(t, resp.DenyReason, "model_not_allowed")
		assert.Equal(t, map[string]int{"openai": 0, "anthropic": 0, "ollama": 0}, h.calls())
		rejected := h.last("support").RoutingDecision.RejectedCandidates
		require.Len(t, rejected, 2, "the cheaper model and the primary, each with its reason")
		assert.Equal(t, "ollama", rejected[0].ProviderID)
		assert.Equal(t, "openai", rejected[1].ProviderID)
	})

	t.Run("the daily cap still ends the run", func(t *testing.T) {
		h := newDestinationHarness(t, destinationSetup{policies: base + "  allowed_providers: [openai]\n"})
		h.seedSpend(10)
		resp, err := h.run(nil)
		require.NoError(t, err)
		require.False(t, resp.PolicyAllow, "a prohibited fallback is no way past the cap")
		assert.Equal(t, map[string]int{"openai": 0, "anthropic": 0, "ollama": 0}, h.calls())
	})
}

// Under eu_strict the routing policy already takes a provider outside the EU
// out and may choose an eligible candidate of the tier. That stays. The
// candidate it chooses is then held to the destination decision, and a
// refusal there ends the run with the reason of the destination rule: the
// record keeps the two refusals apart.
func TestRun_SovereigntyRoutingThenTheDecision(t *testing.T) {
	strict := &config.Config{Sovereignty: &config.SovereigntyConfig{SovereigntyMode: config.DataSovereigntyEUStrict}}
	chain := routingYAML("      primary: gpt-4o\n      fallback_chain: [\"llama3.2\"]\n")

	t.Run("the eligible local candidate is allowed", func(t *testing.T) {
		h := newDestinationHarness(t, destinationSetup{policies: chain, installation: strict})
		resp, err := h.run(nil)
		require.NoError(t, err)
		require.True(t, resp.PolicyAllow, resp.DenyReason)
		assert.Equal(t, map[string]int{"openai": 0, "anthropic": 0, "ollama": 1}, h.calls(), "the stricter routing is preserved")
		ev := h.last("support")
		require.NotNil(t, ev.RoutingDecision)
		assert.Equal(t, "ollama", ev.RoutingDecision.SelectedProvider)
		require.Len(t, ev.RoutingDecision.RejectedCandidates, 1)
		assert.Equal(t, "openai", ev.RoutingDecision.RejectedCandidates[0].ProviderID)
		assert.NotContains(t, ev.RoutingDecision.RejectedCandidates[0].Reason, "_not_allowed", "refused by the sovereignty routing, not by a destination rule")
	})

	t.Run("the eligible local candidate is prohibited", func(t *testing.T) {
		h := newDestinationHarness(t, destinationSetup{policies: chain + "  models:\n    blocked: [llama3.2]\n", installation: strict})
		resp, err := h.run(nil)
		require.NoError(t, err)
		require.False(t, resp.PolicyAllow)
		assert.Contains(t, resp.DenyReason, "model_not_allowed")
		assert.Equal(t, map[string]int{"openai": 0, "anthropic": 0, "ollama": 0}, h.calls())
		rejected := h.last("support").RoutingDecision.RejectedCandidates
		require.Len(t, rejected, 2)
		assert.Equal(t, "openai", rejected[0].ProviderID)
		assert.NotContains(t, rejected[0].Reason, "model_not_allowed")
		assert.Equal(t, "ollama", rejected[1].ProviderID)
		assert.Contains(t, rejected[1].Reason, "llama3.2: model_not_allowed")
	})
}

// Every way a native run starts is held to the decision: a caller's run, a
// trigger, the dispatch of an approved plan, a use case chosen from a fleet
// and a run from an explicit policy file. The use case next to it, which has
// no restriction, keeps working.
func TestRun_EveryEntryPointIsHeldToTheDecision(t *testing.T) {
	restricted := routingYAML("      primary: gpt-4o\n") + "  allowed_providers: [ollama]\n"
	h := newDestinationHarness(t, destinationSetup{policies: restricted})
	h.writeUseCase("unrestricted", routingYAML("      primary: gpt-4o\n"))
	explicit := filepath.Join(h.agentsDir, "explicit.talon.yaml")
	require.NoError(t, os.WriteFile(explicit, []byte("agent:\n  name: explicit\n  version: \"1.0.0\"\npolicies:\n"+ampleBudget+restricted), 0o600))
	h.holder.Swap(h.snapshot())
	ctx := context.Background()

	refused := func(t *testing.T, agent string) {
		t.Helper()
		assert.Equal(t, map[string]int{"openai": 0, "anthropic": 0, "ollama": 0}, h.calls())
		ev := h.last(agent)
		assert.False(t, ev.PolicyDecision.Allowed)
		assert.Contains(t, strings.Join(ev.PolicyDecision.Reasons, "\n"), modelgov.ProviderNotAllowedReason(modelgov.DenySourceAgentProviderAllowlist))
	}

	t.Run("a caller's run", func(t *testing.T) {
		resp, err := h.run(nil)
		require.NoError(t, err)
		require.False(t, resp.PolicyAllow)
		refused(t, "support")
	})
	t.Run("a trigger", func(t *testing.T) {
		// A trigger has no caller to tell: the refusal is in the record.
		_ = h.runner.RunFromTrigger(ctx, "support", modelgovtest.Prompt, "webhook:ticket")
		refused(t, "support")
	})
	t.Run("an approved plan", func(t *testing.T) {
		resp, err := h.run(func(req *RunRequest) { req.InvocationType, req.BypassPlanReview = "plan_dispatch", true })
		require.NoError(t, err)
		require.False(t, resp.PolicyAllow, "the approval of a plan is not a permission for a destination")
		refused(t, "support")
	})
	t.Run("an explicit policy file", func(t *testing.T) {
		resp, err := h.run(func(req *RunRequest) { req.AgentName, req.PolicyPath, req.TenantID = "explicit", explicit, "acme" })
		require.NoError(t, err)
		require.False(t, resp.PolicyAllow)
		refused(t, "explicit")
	})
	t.Run("the unrestricted use case of the fleet", func(t *testing.T) {
		resp, err := h.run(func(req *RunRequest) { req.AgentName = "unrestricted" })
		require.NoError(t, err)
		require.True(t, resp.PolicyAllow, resp.DenyReason)
		assert.Equal(t, map[string]int{"openai": 1, "anthropic": 0, "ollama": 0}, h.calls())
	})
}

// An answer in the semantic cache does not turn a refused destination into an
// answer: the destination is judged before the cache is read.
func TestRun_CachedAnswerDoesNotAnswerARefusedDestination(t *testing.T) {
	cacheStore, err := cache.NewStore(filepath.Join(t.TempDir(), "cache.db"), testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = cacheStore.Close() })
	cachePolicy, err := cache.NewEvaluator(context.Background())
	require.NoError(t, err)
	const prompt = "What are the opening hours of the support desk"
	routing := routingYAML("      primary: gpt-4o\n")

	h := newDestinationHarness(t, destinationSetup{policies: routing, configure: func(rc *RunnerConfig) {
		rc.CacheStore, rc.CacheEmbedder, rc.CachePolicy = cacheStore, cache.NewBM25(), cachePolicy
		rc.CacheConfig = &RunnerCacheConfig{Enabled: true, DefaultTTL: 3600}
	}})
	ask := func() *RunResponse {
		resp, runErr := h.run(func(req *RunRequest) { req.Prompt = prompt })
		require.NoError(t, runErr)
		return resp
	}
	require.True(t, ask().PolicyAllow)
	require.True(t, ask().PolicyAllow)
	require.Equal(t, 1, h.openAI.calls, "the fixture works: the second answer came from the cache")
	require.True(t, h.last("support").CacheHit)

	// The model is blocked while its answer is in the cache.
	h.writeUseCase("support", routing+"  models:\n    blocked: [gpt-4o]\n")
	h.holder.Swap(h.snapshot())
	resp := ask()
	require.False(t, resp.PolicyAllow, "a cached answer must not be served for a refused destination")
	assert.Contains(t, resp.DenyReason, "model_not_allowed")
	assert.Equal(t, 1, h.openAI.calls)
	assert.False(t, h.last("support").CacheHit)
}

// A runner that was built without the decision sends nothing for a use case
// that restricts destinations. Production wiring always gives the decision.
func TestRun_RestrictedUseCaseNeedsTheDecision(t *testing.T) {
	h := newDestinationHarness(t, destinationSetup{
		policies:  routingYAML("      primary: gpt-4o\n") + "  allowed_providers: [openai]\n",
		configure: func(rc *RunnerConfig) { rc.ModelGovernance = nil },
	})
	_, err := h.run(nil)
	require.ErrorIs(t, err, errNoModelGovernance)
	assert.Equal(t, map[string]int{"openai": 0, "anthropic": 0, "ollama": 0}, h.calls())
}

// A dry run resolves and judges the destination the way a run does and stops
// there. It answers "allowed" only for a destination a run would be allowed
// to call, says what a run would be refused for, and reports a destination
// it cannot resolve as unresolved. Nothing is sent, nothing is charged and
// the record has no execution in it.
func TestRun_DryRunJudgesTheDestination(t *testing.T) {
	strict := &config.Config{Sovereignty: &config.SovereigntyConfig{SovereigntyMode: config.DataSovereigntyEUStrict}}
	routing := routingYAML("      primary: gpt-4o\n")
	dry := func(req *RunRequest) { req.DryRun = true }

	for _, tt := range []struct {
		name         string
		setup        destinationSetup
		allowed      bool
		reason       string // in what the caller is told
		unresolved   bool
		destination  string
		recordAction string
	}{
		{name: "an allowed destination", setup: destinationSetup{policies: routing}, allowed: true, destination: "openai/gpt-4o", recordAction: "allow"},
		{
			name:  "a provider the use case does not allow",
			setup: destinationSetup{policies: routing + "  allowed_providers: [ollama]\n"}, reason: "provider_not_allowed", recordAction: "deny",
		},
		{
			name:  "an egress rule of the company",
			setup: destinationSetup{policies: routing, company: modelgovtest.Cases[1].Policy(modelgovtest.Company).Organization}, reason: modelgov.EgressReasonTierDestination, recordAction: "deny",
		},
		{
			name:  "a model without a price under a cap",
			setup: destinationSetup{policies: routingYAML("      primary: gpt-4o-mini\n"), configure: func(rc *RunnerConfig) { rc.Pricing = pricesWith(t) }}, reason: "pricing_unavailable", recordAction: "deny",
		},
		{
			name:  "every candidate refused by the sovereignty routing",
			setup: destinationSetup{policies: routing, installation: strict}, reason: llm.ErrRouteRefused.Error(), recordAction: "early_termination",
		},
		{
			name:  "a model no configured provider serves",
			setup: destinationSetup{policies: routingYAML("      primary: eu.anthropic.claude-haiku-5-5\n      bedrock_only: true\n")}, reason: llm.ErrProviderNotAvailable.Error(), unresolved: true, recordAction: "early_termination",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newDestinationHarness(t, tt.setup)
			resp, err := h.run(dry)
			require.NoError(t, err)
			require.NotNil(t, resp.DryRun)
			assert.Equal(t, tt.allowed, resp.PolicyAllow, resp.DenyReason)
			assert.Equal(t, tt.unresolved, resp.DryRun.Unresolved != "", "unresolved: %q", resp.DryRun.Unresolved)
			assert.Equal(t, modelgovtest.Tier, resp.InputTier)
			if tt.allowed {
				assert.Equal(t, tt.destination, resp.DryRun.Provider+"/"+resp.DryRun.Model)
			} else {
				assert.Contains(t, resp.DenyReason, tt.reason)
				assert.Empty(t, resp.DryRun.Model, "no destination is reported for a check that did not pass")
			}
			assert.Equal(t, map[string]int{"openai": 0, "anthropic": 0, "ollama": 0}, h.calls(), "a dry run sends nothing")

			ev := h.last("support")
			assert.Equal(t, tt.allowed, ev.PolicyDecision.Allowed)
			assert.Equal(t, tt.recordAction, ev.PolicyDecision.Action)
			assert.Empty(t, ev.Execution.ModelUsed, "no model was called")
			assert.Zero(t, ev.Execution.Cost, "nothing is charged")
			assert.Zero(t, ev.Execution.Tokens.Input+ev.Execution.Tokens.Output)
			assert.NotEqual(t, string(RunStatusFailed), ev.Status, "no run failed: none ran")
		})
	}

	t.Run("the same refusal as the run it stands for", func(t *testing.T) {
		h := newDestinationHarness(t, destinationSetup{policies: routing + "  models:\n    blocked: [gpt-4o]\n"})
		rehearsal, err := h.run(dry)
		require.NoError(t, err)
		rehearsed := h.last("support").PolicyDecision.Reasons
		run, err := h.run(nil)
		require.NoError(t, err)
		assert.Equal(t, run.DenyReason, rehearsal.DenyReason)
		assert.Equal(t, h.last("support").PolicyDecision.Reasons, rehearsed)
	})
}

// The codes a native run refuses a destination with are the gateway's, and
// the catalog names native runs as their producer too.
func TestDestinationCodes_NameNativeRunsAsProducer(t *testing.T) {
	for _, code := range []string{
		govcode.ModelNotAllowed, govcode.ProviderNotAllowed,
		govcode.EgressTierDestinationDisallowed, govcode.EgressDestinationDisallowed,
		govcode.PricingUnavailable, govcode.BudgetUnavailable,
	} {
		spec, ok := govcode.Lookup(code)
		require.True(t, ok, code)
		assert.Contains(t, spec.Producers, govcode.ProducerRun, code)
		assert.Contains(t, spec.Producers, govcode.ProducerGateway, code)
	}
}

// A run the egress rules allow signs what they made of the destination it
// called, as the gateway does for a request it forwards: the tier, the entry,
// the rule and the layer. After a failover it is the fallback's.
func TestRun_AllowedRunRecordsTheEgressDecision(t *testing.T) {
	policies := routingYAML("      primary: gpt-4o\n      fallback_chain: [\"llama3.2\"]\n") +
		"  egress:\n    rules:\n      - tier: 1\n        allowed_providers: [openai, ollama]\n"
	want := func(provider, region string) *evidence.EgressDecision {
		return &evidence.EgressDecision{
			Tier: 1, Provider: provider, Region: region, Decision: modelgov.EgressActionAllow,
			MatchedRule: "tier_1:allowed_providers", Source: evidence.EgressSourceAgent,
		}
	}

	t.Run("the primary answers", func(t *testing.T) {
		h := newDestinationHarness(t, destinationSetup{policies: policies})
		resp, err := h.run(nil)
		require.NoError(t, err)
		require.True(t, resp.PolicyAllow, resp.DenyReason)
		assert.Equal(t, want("openai", "US"), h.last("support").EgressDecision)
	})

	t.Run("the fallback answers", func(t *testing.T) {
		h := newDestinationHarness(t, destinationSetup{policies: policies})
		h.openAI.failWith = transient
		resp, err := h.run(nil)
		require.NoError(t, err)
		require.True(t, resp.PolicyAllow, resp.DenyReason)
		ev := h.last("support")
		assert.Equal(t, "llama3.2", ev.Execution.ModelUsed)
		assert.Equal(t, want("ollama", "LOCAL"), ev.EgressDecision)
	})

	t.Run("no egress rule, no egress decision", func(t *testing.T) {
		h := newDestinationHarness(t, destinationSetup{policies: routingYAML("      primary: gpt-4o\n")})
		_, err := h.run(nil)
		require.NoError(t, err)
		assert.Nil(t, h.last("support").EgressDecision)
	})
}
