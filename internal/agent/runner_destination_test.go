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
	"go.opentelemetry.io/otel"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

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
	"github.com/dativo-io/talon/internal/pricing"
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
	// native are the entries behind the provider types; nil gives each the
	// name of its type.
	native map[string]modelgov.Entry
	// excluded are the provider types the sovereignty mode rules out, with
	// the reason: configured, and never sent to.
	excluded map[string]string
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
	for name, reason := range setup.excluded {
		h.providers[name] = llm.Excluded{Provider: h.providers[name], Reason: reason}
	}
	h.deps = agentcatalog.BundleDeps{Config: setup.installation, Providers: h.providers}
	h.writeUseCase("support", setup.policies)

	var err error
	h.store, err = evidence.NewStore(filepath.Join(t.TempDir(), "e.db"), testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = h.store.Close() })
	native := setup.native
	if native == nil {
		native = map[string]modelgov.Entry{
			"openai":    {Name: "openai", Region: "US"},
			"anthropic": {Name: "anthropic", Region: "US"},
			"ollama":    {Name: "ollama", Region: "LOCAL"},
		}
	}
	models, err := modelgov.New(compiledModelPolicy(t), modelgov.Company{Organization: setup.company, Native: native})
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

// recordIDs are the ids of the use case's signed records so far.
func (h *destinationHarness) recordIDs(agent string) map[string]bool {
	h.t.Helper()
	records, err := h.store.List(context.Background(), "acme", agent, time.Time{}, time.Time{}, 200)
	require.NoError(h.t, err)
	ids := map[string]bool{}
	for i := range records {
		ids[records[i].ID] = true
	}
	return ids
}

// newRecord is the one signed record the use case got since before was read.
// The newest record of a use case can be the record of an earlier step; this
// one is of the step between the two readings.
func (h *destinationHarness) newRecord(agent string, before map[string]bool) *evidence.Evidence {
	h.t.Helper()
	records, err := h.store.List(context.Background(), "acme", agent, time.Time{}, time.Time{}, 200)
	require.NoError(h.t, err)
	var fresh []*evidence.Evidence
	for i := range records {
		if !before[records[i].ID] {
			fresh = append(fresh, &records[i])
		}
	}
	require.Len(h.t, fresh, 1, "one new record")
	require.True(h.t, h.store.VerifyRecord(fresh[0]), "the new record verifies")
	return fresh[0]
}

// Every way a native run starts is held to the decision: a caller's run, a
// trigger, a use case chosen from a fleet and a run from an explicit policy
// file. Each step is proven by the record it signs itself, of its own
// invocation type, and by what reached the providers. The use case next to
// it, which has no restriction, keeps working. The dispatch of an approved
// plan is proven where the dispatcher is
// (internal/cmd: TestDispatchApprovedPlans_HeldToTheDestinationDecision).
func TestRun_EveryEntryPointIsHeldToTheDecision(t *testing.T) {
	restricted := routingYAML("      primary: gpt-4o\n") + "  allowed_providers: [ollama]\n"
	h := newDestinationHarness(t, destinationSetup{policies: restricted})
	h.writeUseCase("unrestricted", routingYAML("      primary: gpt-4o\n"))
	explicit := filepath.Join(h.agentsDir, "explicit.talon.yaml")
	require.NoError(t, os.WriteFile(explicit, []byte("agent:\n  name: explicit\n  version: \"1.0.0\"\npolicies:\n"+ampleBudget+restricted), 0o600))
	h.holder.Swap(h.snapshot())
	ctx := context.Background()

	refused := func(t *testing.T, agent, invocation string, before map[string]bool) {
		t.Helper()
		assert.Equal(t, map[string]int{"openai": 0, "anthropic": 0, "ollama": 0}, h.calls())
		ev := h.newRecord(agent, before)
		assert.Equal(t, invocation, ev.InvocationType, "the record of this entry point")
		assert.False(t, ev.PolicyDecision.Allowed)
		assert.Contains(t, strings.Join(ev.PolicyDecision.Reasons, "\n"), modelgov.ProviderNotAllowedReason(modelgov.DenySourceAgentProviderAllowlist))
		assert.Empty(t, ev.Execution.ModelUsed, "no model was called")
	}

	t.Run("a caller's run", func(t *testing.T) {
		before := h.recordIDs("support")
		resp, err := h.run(nil)
		require.NoError(t, err)
		require.False(t, resp.PolicyAllow)
		refused(t, "support", "manual", before)
	})
	t.Run("a trigger", func(t *testing.T) {
		// A trigger has no caller to tell: the refusal is in the record the
		// trigger signs, which is not the record of the run before it.
		before := h.recordIDs("support")
		require.NoError(t, h.runner.RunFromTrigger(ctx, "support", modelgovtest.Prompt, "webhook:ticket"))
		refused(t, "support", "webhook:ticket", before)
	})
	t.Run("a scheduled trigger", func(t *testing.T) {
		before := h.recordIDs("support")
		require.NoError(t, h.runner.RunFromTrigger(ctx, "support", modelgovtest.Prompt, "cron:nightly"))
		refused(t, "support", "cron:nightly", before)
	})
	t.Run("an explicit policy file", func(t *testing.T) {
		before := h.recordIDs("explicit")
		resp, err := h.run(func(req *RunRequest) { req.AgentName, req.PolicyPath, req.TenantID = "explicit", explicit, "acme" })
		require.NoError(t, err)
		require.False(t, resp.PolicyAllow)
		refused(t, "explicit", "manual", before)
	})
	t.Run("the unrestricted use case of the fleet", func(t *testing.T) {
		before := h.recordIDs("unrestricted")
		resp, err := h.run(func(req *RunRequest) { req.AgentName = "unrestricted" })
		require.NoError(t, err)
		require.True(t, resp.PolicyAllow, resp.DenyReason)
		assert.Equal(t, map[string]int{"openai": 1, "anthropic": 0, "ollama": 0}, h.calls())
		assert.True(t, h.newRecord("unrestricted", before).PolicyDecision.Allowed)
	})
	t.Run("a trigger of the unrestricted use case", func(t *testing.T) {
		// The control: a trigger does run, and its record says so.
		before := h.recordIDs("unrestricted")
		require.NoError(t, h.runner.RunFromTrigger(ctx, "unrestricted", modelgovtest.Prompt, "webhook:ticket"))
		assert.Equal(t, map[string]int{"openai": 2, "anthropic": 0, "ollama": 0}, h.calls())
		ev := h.newRecord("unrestricted", before)
		assert.Equal(t, "webhook:ticket", ev.InvocationType)
		assert.True(t, ev.PolicyDecision.Allowed)
		assert.Equal(t, "gpt-4o", ev.Execution.ModelUsed)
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
		rc.Pricing = pricing.LoadOrDefault("")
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
	assert.Equal(t, "USD", h.last("support").Execution.Currency, "the saved cost has a unit (#751)")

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
	global := &config.Config{Sovereignty: &config.SovereigntyConfig{SovereigntyMode: config.DataSovereigntyGlobal}}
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
		// The same two answers whichever way the router works: a provider
		// that is missing is unresolved under a sovereignty mode too, and a
		// provider the mode rules out is a refusal without its routing policy.
		{
			name:   "a model no configured provider serves, under a sovereignty mode",
			setup:  destinationSetup{policies: routingYAML("      primary: eu.anthropic.claude-haiku-5-5\n      bedrock_only: true\n"), installation: global},
			reason: llm.ErrProviderNotAvailable.Error(), unresolved: true, recordAction: "early_termination",
		},
		{
			name:   "a provider the sovereignty mode rules out",
			setup:  destinationSetup{policies: routing, excluded: map[string]string{"openai": `region "eastus" is not permitted under eu_strict`}},
			reason: `region "eastus" is not permitted under eu_strict`, recordAction: "early_termination",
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
		govcode.EgressProviderRetentionDisallowed,
		govcode.PricingUnavailable, govcode.BudgetUnavailable,
	} {
		spec, ok := govcode.Lookup(code)
		require.True(t, ok, code)
		assert.Contains(t, spec.Producers, govcode.ProducerRun, code)
		assert.Contains(t, spec.Producers, govcode.ProducerGateway, code)
	}
}

// A retention limit (#766) refuses a native run: the limit is put to what a
// gateway provider entry declares, and the provider of a native run declares
// nothing, which no limit accepts. No provider is called, for any data tier,
// and the signed record says what was judged. Without a limit a run is sent
// as before.
func TestRun_RetentionLimitRefusesNativeRuns(t *testing.T) {
	zero := 0
	routing := routingYAML("      primary: gpt-4o\n      fallback_chain: [\"llama3.2\"]\n")

	for _, tc := range []struct {
		name     string
		setup    destinationSetup
		source   string
		wantText string
	}{
		{
			name:     "the company's limit",
			setup:    destinationSetup{policies: routing, company: modelgov.Layer{Egress: &modelgov.Egress{DefaultAction: modelgov.EgressActionAllow, MaxProviderRetentionDays: &zero}}},
			source:   evidence.EgressSourceOrganization,
			wantText: "provider openai declares no retention period, and the organization policy allows at most 0 days",
		},
		{
			name:     "the use case's limit",
			setup:    destinationSetup{policies: routing + "  egress:\n    max_provider_retention_days: 30\n"},
			source:   evidence.EgressSourceAgent,
			wantText: "provider openai declares no retention period, and the agent egress policy allows at most 30 days",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newDestinationHarness(t, tc.setup)
			resp, err := h.run(nil)
			require.NoError(t, err)
			require.False(t, resp.PolicyAllow)
			assert.True(t, strings.HasPrefix(resp.DenyReason, govcode.EgressProviderRetentionDisallowed+": "), resp.DenyReason)
			assert.Contains(t, resp.DenyReason, tc.wantText)
			assert.Equal(t, map[string]int{"openai": 0, "anthropic": 0, "ollama": 0}, h.calls(), "no provider is called, the local fallback included")

			ev := h.last("support")
			assert.False(t, ev.PolicyDecision.Allowed)
			assert.Zero(t, ev.Execution.Cost)
			require.NotNil(t, ev.EgressDecision)
			assert.Equal(t, "openai", ev.EgressDecision.Provider)
			assert.Equal(t, modelgov.EgressActionDeny, ev.EgressDecision.Decision)
			assert.Equal(t, modelgov.EgressReasonRetention, ev.EgressDecision.Reason)
			require.NotNil(t, ev.EgressDecision.Retention)
			assert.Nil(t, ev.EgressDecision.Retention.DeclaredDays, "a native entry declares nothing, and nothing is made up for it")
			assert.Equal(t, tc.source, ev.EgressDecision.Retention.Source)
			assert.Equal(t, modelgov.EgressActionDeny, ev.EgressDecision.Retention.Decision)
		})
	}

	t.Run("no limit: sent as before", func(t *testing.T) {
		h := newDestinationHarness(t, destinationSetup{policies: routing})
		resp, err := h.run(nil)
		require.NoError(t, err)
		require.True(t, resp.PolicyAllow, resp.DenyReason)
		assert.Equal(t, 1, h.calls()["openai"])
		assert.Nil(t, h.last("support").EgressDecision)
	})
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

// providerFlow is where the record says the prompt went.
func providerFlow(t *testing.T, ev *evidence.Evidence) evidence.FlowDestination {
	t.Helper()
	require.NotNil(t, ev.DataFlow)
	for i := range ev.DataFlow.Items {
		if d := ev.DataFlow.Items[i].Destination; d.Kind == evidence.FlowDestLLMProvider {
			return d
		}
	}
	require.Fail(t, "the record names no provider the prompt went to")
	return evidence.FlowDestination{}
}

// Every section of a signed record names one destination: the configured
// entry the request went to and the region the decision judged it by (#432
// review). The router knows a provider by its type, and prices are keyed by
// the type; where the data went is the entry. A record whose egress decision
// names one entry and whose data flow names another does not say where the
// data went.
func TestRun_RecordNamesTheEntryThatWasCalled(t *testing.T) {
	aliased := map[string]modelgov.Entry{
		"openai":    {Name: "eu-account", Region: "EU"},
		"anthropic": {Name: "anthropic", Region: "US"},
		"ollama":    {Name: "in-house", Region: "LOCAL"},
	}
	egress := func(tier string) string {
		return "  egress:\n    rules:\n      - tier: " + tier + "\n        allowed_regions: [EU, LOCAL]\n"
	}

	t.Run("the primary answers", func(t *testing.T) {
		h := newDestinationHarness(t, destinationSetup{policies: routingYAML("      primary: gpt-4o\n") + egress("1"), native: aliased})
		resp, err := h.run(nil)
		require.NoError(t, err)
		require.True(t, resp.PolicyAllow, resp.DenyReason)
		ev := h.last("support")
		require.NotNil(t, ev.EgressDecision)
		assert.Equal(t, "eu-account", ev.EgressDecision.Provider)
		assert.Equal(t, "EU", ev.EgressDecision.Region)
		assert.Equal(t, evidence.FlowDestination{Kind: evidence.FlowDestLLMProvider, Name: "eu-account", Model: "gpt-4o", Region: "EU"}, providerFlow(t, ev),
			"the data flow names the entry and the region of the egress decision")
	})

	// Naming the entry changes nothing about the price: it is the price of
	// the provider type, with or without an entry of another name.
	t.Run("the price stays that of the provider type", func(t *testing.T) {
		execution := func(native map[string]modelgov.Entry, entry string) evidence.Execution {
			h := newDestinationHarness(t, destinationSetup{policies: routingYAML("      primary: gpt-4o\n"), native: native})
			resp, err := h.run(nil)
			require.NoError(t, err)
			require.True(t, resp.PolicyAllow, resp.DenyReason)
			ev := h.last("support")
			assert.Equal(t, entry, providerFlow(t, ev).Name)
			return ev.Execution
		}
		byType, byEntry := execution(nil, "openai"), execution(aliased, "eu-account")
		assert.Positive(t, byEntry.Cost)
		assert.Equal(t, byType.Cost, byEntry.Cost)
		assert.Equal(t, byType.PricingKnown, byEntry.PricingKnown)
		assert.Equal(t, byType.PricingBasis, byEntry.PricingBasis)
		assert.Equal(t, byType.Currency, byEntry.Currency)
	})

	t.Run("a fallback answers", func(t *testing.T) {
		chain := routingYAML("      primary: gpt-4o\n      fallback_chain: [\"llama3.2\"]\n")
		h := newDestinationHarness(t, destinationSetup{policies: chain + egress("1"), native: aliased})
		h.openAI.failWith = transient
		resp, err := h.run(nil)
		require.NoError(t, err)
		require.True(t, resp.PolicyAllow, resp.DenyReason)
		assert.Equal(t, map[string]int{"openai": 1, "anthropic": 0, "ollama": 1}, h.calls())

		ev := h.last("support")
		require.NotNil(t, ev.EgressDecision)
		assert.Equal(t, "in-house", ev.EgressDecision.Provider, "the egress decision of the entry that answered")
		assert.Equal(t, "LOCAL", ev.EgressDecision.Region)
		assert.Equal(t, evidence.FlowDestination{Kind: evidence.FlowDestLLMProvider, Name: "in-house", Model: "llama3.2", Region: "LOCAL"}, providerFlow(t, ev))

		attempts, terminals := runFailoverRecords(t, h.store, ev.CorrelationID)
		require.Len(t, attempts, 1)
		require.Len(t, terminals, 1)
		failed, chosen := attempts[0], terminals[0]
		assert.Equal(t, "eu-account", failed.Failover.Provider, "the attempt that failed went to the primary's entry")
		assert.Equal(t, "EU", failed.Failover.Region)
		assert.Equal(t, evidence.FlowDestination{Kind: evidence.FlowDestLLMProvider, Name: "eu-account", Model: "gpt-4o", Region: "EU"}, providerFlow(t, failed))
		assert.Equal(t, "in-house", chosen.Failover.Provider)
		assert.Equal(t, "LOCAL", chosen.Failover.Region)
		assert.Equal(t, evidence.FlowDestination{Kind: evidence.FlowDestLLMProvider, Name: "in-house", Model: "llama3.2", Region: "LOCAL"}, providerFlow(t, chosen))

		finding, err := h.store.VerifyFailoverChain(context.Background(), ev.CorrelationID)
		require.NoError(t, err)
		assert.True(t, finding.OK(), "%+v", finding)
	})

	t.Run("the answer is blocked", func(t *testing.T) {
		// A sovereignty mode makes the routing decision part of the record.
		h := newDestinationHarness(t, destinationSetup{
			policies:     routingYAML("      primary: gpt-4o\n") + egress("0") + "  data_classification:\n    output_scan: true\n    block_on_pii: true\n",
			native:       aliased,
			installation: &config.Config{Sovereignty: &config.SovereigntyConfig{SovereigntyMode: config.DataSovereigntyGlobal}},
		})
		h.openAI.answer = "Write to jane.doe@example.org about it."
		resp, err := h.run(func(req *RunRequest) { req.Prompt = "Summarize the release notes" })
		require.NoError(t, err)
		require.False(t, resp.PolicyAllow)
		assert.Equal(t, map[string]int{"openai": 1, "anthropic": 0, "ollama": 0}, h.calls(), "the request was sent; the answer is withheld")

		ev := h.last("support")
		require.Equal(t, "block_on_output_pii", ev.PolicyDecision.Action)
		require.NotNil(t, ev.EgressDecision, "the request went out under an egress decision, and the record of the blocked answer keeps it")
		assert.Equal(t, "eu-account", ev.EgressDecision.Provider)
		assert.Equal(t, "allow", ev.EgressDecision.Decision)
		require.NotNil(t, ev.RoutingDecision, "and the routing decision")
		assert.Equal(t, "openai", ev.RoutingDecision.SelectedProvider, "the router's provider type, which prices are keyed by")
		assert.Equal(t, "gpt-4o", ev.RoutingDecision.SelectedModel)
		dest := providerFlow(t, ev)
		assert.Equal(t, "eu-account", dest.Name)
		assert.Equal(t, "EU", dest.Region)
	})
}

// A run the destination decision refuses is not a denial for the circuit
// breaker (#432 review). The breaker suspends a use case whose runs the
// policy keeps denying; a destination refusal answers the data of one prompt,
// and the next prompt of a lower tier is sent. Counted, as this branch first
// had it, five prompts with personal data suspended the use case for every
// prompt, with the breaker serve builds and no rate_limits in the policy. A
// half-open probe that is refused still proves no recovery: the circuit
// stays half-open and the next run is the probe.
func TestRun_DestinationRefusalDoesNotCountForTheCircuitBreaker(t *testing.T) {
	open := routingYAML("      primary: gpt-4o\n")
	// Personal data may reach only ollama and is routed to gpt-4o: a prompt
	// with an address is refused, one without is sent.
	personalStaysLocal := open + "  egress:\n    rules:\n      - tier: 1\n        allowed_providers: [ollama]\n"
	const clean = "Summarize the release notes"
	nothingSent := map[string]int{"openai": 0, "anthropic": 0, "ollama": 0}
	oneSent := map[string]int{"openai": 1, "anthropic": 0, "ollama": 0}
	harness := func(t *testing.T, cb *CircuitBreaker, policies string) *destinationHarness {
		t.Helper()
		return newDestinationHarness(t, destinationSetup{policies: policies, configure: func(rc *RunnerConfig) { rc.CircuitBreaker = cb }})
	}
	refused := func(t *testing.T, h *destinationHarness, dryRun bool) {
		t.Helper()
		resp, err := h.run(func(req *RunRequest) { req.DryRun = dryRun })
		require.NoError(t, err)
		require.False(t, resp.PolicyAllow)
		require.Contains(t, resp.DenyReason, govcode.EgressTierDestinationDisallowed, "the destination decision refuses it, not the circuit")
	}
	sent := func(t *testing.T, h *destinationHarness) {
		t.Helper()
		resp, err := h.run(func(req *RunRequest) { req.Prompt = clean })
		require.NoError(t, err)
		require.True(t, resp.PolicyAllow, resp.DenyReason)
	}

	for name, dryRun := range map[string]bool{"five refusals, then an allowed run is sent": false, "five refused dry runs, then an allowed run is sent": true} {
		t.Run(name, func(t *testing.T) {
			cb := NewCircuitBreaker(0, 0) // the breaker serve builds: five denials in a minute
			h := harness(t, cb, personalStaysLocal)
			for range 5 {
				refused(t, h, dryRun)
			}
			assert.Equal(t, CircuitClosed, cb.State("acme", "support"))
			require.Equal(t, nothingSent, h.calls())
			sent(t, h)
			assert.Equal(t, oneSent, h.calls(), "the use case is not suspended")
		})
	}

	// What the breaker is for is unchanged: a denial of the policy counts,
	// also between destination refusals, and suspends the use case.
	t.Run("a policy denial still counts", func(t *testing.T) {
		cb := NewCircuitBreaker(2, time.Hour)
		overBudget := "  cost_limits:\n    per_request: 0.000000001\n    daily: 1000.0\n    monthly: 10000.0\n" + personalStaysLocal
		h := harness(t, cb, overBudget)
		denied := func() string {
			resp, err := h.run(func(req *RunRequest) { req.Prompt = clean })
			require.NoError(t, err)
			require.False(t, resp.PolicyAllow)
			return resp.DenyReason
		}
		assert.NotContains(t, denied(), "circuit_open")
		assert.Equal(t, CircuitClosed, cb.State("acme", "support"), "one denial is under the threshold")
		assert.NotContains(t, denied(), "circuit_open")
		assert.Equal(t, CircuitOpen, cb.State("acme", "support"), "the second denial reaches it")
		assert.Contains(t, denied(), "circuit_open")
		assert.Equal(t, nothingSent, h.calls())
	})

	// A window of one nanosecond has passed by the next run, so the next run
	// is the probe of a half-open circuit; no test waits. The circuit was
	// opened by a denial of the policy, which is what RecordPolicyDenial is.
	for name, dryRun := range map[string]bool{"a refused probe": false, "a refused dry-run probe": true} {
		t.Run(name+" neither closes the circuit nor is left in flight", func(t *testing.T) {
			cb := NewCircuitBreaker(1, time.Nanosecond)
			h := harness(t, cb, personalStaysLocal)
			cb.RecordPolicyDenial("acme", "support")
			require.Equal(t, CircuitOpen, cb.State("acme", "support"))

			refused(t, h, dryRun)
			assert.Equal(t, CircuitHalfOpen, cb.State("acme", "support"), "the probe showed no recovery, and is no denial that opens the circuit again")
			refused(t, h, dryRun)
			assert.Equal(t, CircuitHalfOpen, cb.State("acme", "support"), "the next run is the probe: none was left in flight")
			require.Equal(t, nothingSent, h.calls())

			sent(t, h)
			assert.Equal(t, CircuitClosed, cb.State("acme", "support"), "an admitted probe closes it")
			assert.Equal(t, oneSent, h.calls())
		})
	}

	// A probe that ends before any destination is judged is not left in
	// flight: the circuit would refuse every later run as "probe in progress".
	t.Run("a probe that ends without a destination is not left in flight", func(t *testing.T) {
		cb := NewCircuitBreaker(1, time.Nanosecond)
		h := harness(t, cb, routingYAML("      primary: no-such-model-anywhere\n"))
		cb.RecordPolicyDenial("acme", "support")
		require.Equal(t, CircuitOpen, cb.State("acme", "support"))
		_, err := h.run(nil)
		require.Error(t, err, "no provider serves the model")
		assert.NotEqual(t, CircuitHalfOpen, cb.State("acme", "support"))
	})
}

var (
	switchMeterOnce sync.Once
	switchMeter     *sdkmetric.ManualReader
)

// modelSwitches reads talon.provider.failover.total as the process has
// counted it so far: how often a run was moved to another model, by reason. A
// test compares two readings.
func modelSwitches(t *testing.T) map[string]int64 {
	t.Helper()
	switchMeterOnce.Do(func() {
		switchMeter = sdkmetric.NewManualReader()
		otel.SetMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(switchMeter)))
	})
	var rm metricdata.ResourceMetrics
	require.NoError(t, switchMeter.Collect(context.Background(), &rm))
	out := map[string]int64{}
	for _, scope := range rm.ScopeMetrics {
		for _, m := range scope.Metrics {
			if m.Name != "talon.provider.failover.total" {
				continue
			}
			for _, point := range m.Data.(metricdata.Sum[int64]).DataPoints {
				reason, _ := point.Attributes.Value("reason")
				out[reason.AsString()] += point.Value
			}
		}
	}
	return out
}

// talon.provider.failover.total counts the runs that were moved to another
// model, when they are (#432 review). Counted while routing, it also counted
// a dry run, a cheaper model the destination decision then refused and an
// answer that came from the cache: three runs that sent nothing to the
// cheaper model.
func TestRun_ModelSwitchIsCountedWhenItHappens(t *testing.T) {
	const budget = "  cost_limits:\n    per_request: 1.0\n    daily: 10.0\n    monthly: 100.0\n    degradation:\n      enabled: true\n      threshold_percent: 50\n      fallback_model: llama3.2\n"
	base := budget + routingYAML("      primary: gpt-4o\n")
	const degradation = "cost_degradation"
	counted := func(t *testing.T, reason string, during func()) int64 {
		t.Helper()
		before := modelSwitches(t)[reason]
		during()
		return modelSwitches(t)[reason] - before
	}

	t.Run("a run moved to the cheaper model", func(t *testing.T) {
		h := newDestinationHarness(t, destinationSetup{policies: base})
		h.seedSpend(6)
		assert.EqualValues(t, 1, counted(t, degradation, func() {
			resp, err := h.run(nil)
			require.NoError(t, err)
			require.True(t, resp.PolicyAllow, resp.DenyReason)
		}))
		assert.Equal(t, map[string]int{"openai": 0, "anthropic": 0, "ollama": 1}, h.calls())
	})

	t.Run("a dry run", func(t *testing.T) {
		h := newDestinationHarness(t, destinationSetup{policies: base})
		h.seedSpend(6)
		assert.Zero(t, counted(t, degradation, func() {
			resp, err := h.run(func(req *RunRequest) { req.DryRun = true })
			require.NoError(t, err)
			require.True(t, resp.PolicyAllow, resp.DenyReason)
			require.True(t, resp.DryRun.Degraded, "the dry run reports the cheaper model it would use")
		}))
		assert.Equal(t, map[string]int{"openai": 0, "anthropic": 0, "ollama": 0}, h.calls())
	})

	t.Run("a cheaper model the decision refuses", func(t *testing.T) {
		h := newDestinationHarness(t, destinationSetup{policies: base + "  allowed_providers: [openai]\n"})
		h.seedSpend(6)
		assert.Zero(t, counted(t, degradation, func() {
			resp, err := h.run(nil)
			require.NoError(t, err)
			require.True(t, resp.PolicyAllow, resp.DenyReason)
		}))
		assert.Equal(t, map[string]int{"openai": 1, "anthropic": 0, "ollama": 0}, h.calls(), "the run kept its primary")
	})

	t.Run("an answer from the cache", func(t *testing.T) {
		cacheStore, err := cache.NewStore(filepath.Join(t.TempDir(), "cache.db"), testutil.TestSigningKey)
		require.NoError(t, err)
		t.Cleanup(func() { _ = cacheStore.Close() })
		cachePolicy, err := cache.NewEvaluator(context.Background())
		require.NoError(t, err)
		h := newDestinationHarness(t, destinationSetup{policies: base, configure: func(rc *RunnerConfig) {
			rc.CacheStore, rc.CacheEmbedder, rc.CachePolicy = cacheStore, cache.NewBM25(), cachePolicy
			rc.CacheConfig = &RunnerCacheConfig{Enabled: true, DefaultTTL: 3600}
		}})
		h.seedSpend(6)
		ask := func() {
			resp, runErr := h.run(func(req *RunRequest) { req.Prompt = "What are the opening hours of the support desk" })
			require.NoError(t, runErr)
			require.True(t, resp.PolicyAllow, resp.DenyReason)
		}
		assert.EqualValues(t, 1, counted(t, degradation, ask), "the first answer came from the cheaper model")
		assert.Zero(t, counted(t, degradation, ask), "the second came from the cache: no model was switched to")
		require.True(t, h.last("support").CacheHit, "the fixture works")
		assert.Equal(t, 1, h.ollama.calls)
	})

	t.Run("a fallback that answers after the primary failed", func(t *testing.T) {
		chain := routingYAML("      primary: gpt-4o\n      fallback_chain: [\"claude-haiku-5-5\", \"llama3.2\"]\n")
		h := newDestinationHarness(t, destinationSetup{policies: chain + "  allowed_providers: [openai, ollama]\n"})
		h.openAI.failWith = transient
		before := modelSwitches(t)
		resp, err := h.run(nil)
		require.NoError(t, err)
		require.True(t, resp.PolicyAllow, resp.DenyReason)
		var switched int64
		for reason, n := range modelSwitches(t) {
			switched += n - before[reason]
		}
		assert.EqualValues(t, 1, switched, "one switch: the candidate the decision skipped is not one")
		assert.Equal(t, map[string]int{"openai": 1, "anthropic": 0, "ollama": 1}, h.calls())
	})

	t.Run("a failover with no permitted candidate", func(t *testing.T) {
		chain := routingYAML("      primary: gpt-4o\n      fallback_chain: [\"claude-haiku-5-5\"]\n")
		h := newDestinationHarness(t, destinationSetup{policies: chain + "  allowed_providers: [openai]\n"})
		h.openAI.failWith = transient
		before := modelSwitches(t)
		_, err := h.run(nil)
		require.Error(t, err)
		assert.Equal(t, before, modelSwitches(t), "nothing was switched to")
	})
}
