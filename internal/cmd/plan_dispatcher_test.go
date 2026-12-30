package cmd

import (
	"context"
	"database/sql"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/agent"
	"github.com/dativo-io/talon/internal/agentcatalog"
	"github.com/dativo-io/talon/internal/attachment"
	"github.com/dativo-io/talon/internal/classifier"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/llm"
	"github.com/dativo-io/talon/internal/modelgov"
	"github.com/dativo-io/talon/internal/policy"
	"github.com/dativo-io/talon/internal/testutil"
)

func TestDispatchApprovedPlan_UsesPlanSessionID(t *testing.T) {
	ctx := context.Background()
	db, err := sql.Open("sqlite3", ":memory:")
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })

	store, err := agent.NewPlanReviewStore(db)
	require.NoError(t, err)

	plan := agent.GenerateExecutionPlan("corr_dispatch_test", "default", "smoke-agent", "gpt-4o-mini", 0, nil, 0.01, "allow", "", "hello", 30)
	plan.Status = agent.PlanApproved
	plan.SessionID = "sess_dispatch_test_001"
	plan.Prompt = "dispatch this approved plan"
	plan.CreatedAt = time.Now().UTC()
	plan.TimeoutAt = plan.CreatedAt.Add(10 * time.Minute)
	require.NoError(t, store.Save(ctx, plan))

	origRunPlanDispatch := runPlanDispatch
	t.Cleanup(func() { runPlanDispatch = origRunPlanDispatch })

	called := false
	runPlanDispatch = func(_ context.Context, _ *agent.Runner, req *agent.RunRequest) (*agent.RunResponse, error) {
		called = true
		require.NotNil(t, req)
		assert.Equal(t, plan.SessionID, req.SessionID)
		assert.Equal(t, "plan_dispatch", req.InvocationType)
		assert.Equal(t, plan.TenantID, req.TenantID)
		assert.Equal(t, plan.AgentID, req.AgentName)
		return &agent.RunResponse{PolicyAllow: true, EvidenceID: "req_dispatch_test", ModelUsed: "gpt-4o-mini"}, nil
	}

	dispatchApprovedPlan(ctx, store, nil, plan)
	require.True(t, called, "dispatcher must execute approved plan")

	remaining, err := store.GetApprovedUndispatched(ctx, plan.TenantID)
	require.NoError(t, err)
	assert.Len(t, remaining, 0, "approved plan should be marked dispatched")
}

// countedLLM counts the requests a provider is sent.
type countedLLM struct {
	*testutil.MockProvider
	calls atomic.Int64
}

func (p *countedLLM) Generate(ctx context.Context, req *llm.Request) (*llm.Response, error) {
	p.calls.Add(1)
	return p.MockProvider.Generate(ctx, req)
}

func (p *countedLLM) WithHTTPClient(*http.Client) llm.Provider { return p }

// The dispatch of an approved plan is a native run: the approval of a plan is
// not a permission for a destination (#432 review). Nothing is stood in for:
// the plan is made by the review gate of a run, approved in the store and
// dispatched by the dispatcher serve runs, with the run it starts. The use
// case next to it shows that a dispatch does send, so the refusal is the
// destination decision's and not a dispatcher that does nothing.
func TestDispatchApprovedPlans_HeldToTheDestinationDecision(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	agentsDir := filepath.Join(dir, "agents")
	useCase := func(name, restriction string) {
		t.Helper()
		path := filepath.Join(agentsDir, name, "agent.talon.yaml")
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		content := "agent:\n  name: " + name + "\n  version: \"1.0.0\"\n  tenant_id: acme\n" +
			"policies:\n  cost_limits:\n    per_request: 100.0\n    daily: 1000.0\n    monthly: 10000.0\n" +
			"  model_routing:\n    tier_0:\n      primary: gpt-4o\n    tier_1:\n      primary: gpt-4o\n    tier_2:\n      primary: gpt-4o\n" +
			restriction + "compliance:\n  human_oversight: always\n"
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	}
	useCase("support", "  allowed_providers: [ollama]\n")
	useCase("open", "")

	openAI := &countedLLM{MockProvider: &testutil.MockProvider{ProviderName: "openai"}}
	ollama := &countedLLM{MockProvider: &testutil.MockProvider{ProviderName: "ollama"}}
	providers := map[string]llm.Provider{"openai": openAI, "ollama": ollama}
	scan, err := agentcatalog.DiscoverAgents(ctx, agentsDir)
	require.NoError(t, err)
	bundles, err := agentcatalog.BuildRuntimeAgents(ctx, scan, agentcatalog.BundleDeps{Providers: providers})
	require.NoError(t, err)
	engine, err := policy.NewGatewayEngine(ctx)
	require.NoError(t, err)
	models, err := modelgov.New(engine, modelgov.Company{Native: map[string]modelgov.Entry{
		"openai": {Name: "openai", Region: "US"}, "ollama": {Name: "ollama", Region: "LOCAL"},
	}})
	require.NoError(t, err)
	records, err := evidence.NewStore(filepath.Join(dir, "e.db"), testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = records.Close() })
	db, err := sql.Open("sqlite3", filepath.Join(dir, "plans.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	plans, err := agent.NewPlanReviewStore(db)
	require.NoError(t, err)
	tier := &policy.TierConfig{Primary: "gpt-4o"}
	runner := agent.NewRunner(agent.RunnerConfig{
		Evidence: records, PlanReview: plans, ModelGovernance: models, PolicyDir: agentsDir,
		Catalog:    agentcatalog.NewRuntimeHolder(agentcatalog.NewRuntimeSnapshot(scan, bundles, nil, time.Now())),
		Classifier: classifier.MustNewScanner(), AttScanner: attachment.MustNewScanner(), Extractor: attachment.NewExtractor(10),
		Router: llm.NewRouter(&policy.ModelRoutingConfig{Tier0: tier, Tier1: tier, Tier2: tier}, providers, nil),
	})

	// approvedPlan runs the use case up to its review gate and approves the
	// plan the gate made.
	approvedPlan := func(name string) string {
		t.Helper()
		resp, runErr := runner.Run(ctx, &agent.RunRequest{TenantID: "acme", AgentName: name, Prompt: "Summarize the release notes", InvocationType: "manual", SkipMemory: true})
		require.NoError(t, runErr)
		require.NotEmpty(t, resp.PlanPending, "the run waits for its reviewer")
		require.NoError(t, plans.Approve(ctx, resp.PlanPending, "acme", "reviewer@example.org"))
		return resp.PlanPending
	}
	// dispatched is what the dispatch of the use case's plan left behind: its
	// result in the plan store and the one record it signed.
	dispatched := func(name, planID string) (result string, record *evidence.Evidence) {
		t.Helper()
		var stored sql.NullString
		require.NoError(t, db.QueryRowContext(ctx, `SELECT dispatch_error FROM execution_plans WHERE id = ? AND dispatched_at IS NOT NULL`, planID).Scan(&stored),
			"the plan is marked dispatched")
		all, listErr := records.List(ctx, "acme", name, time.Time{}, time.Time{}, 50)
		require.NoError(t, listErr)
		for i := range all {
			if all[i].InvocationType != "plan_dispatch" {
				continue
			}
			require.Nil(t, record, "one record of the dispatch")
			record = &all[i]
		}
		require.NotNil(t, record, "the dispatch signs a record of its own")
		require.True(t, records.VerifyRecord(record))
		return stored.String, record
	}

	restricted, open := approvedPlan("support"), approvedPlan("open")
	require.Zero(t, openAI.calls.Load()+ollama.calls.Load(), "nothing is sent before a plan is dispatched")
	dispatchApprovedPlans(ctx, plans, runner)

	result, record := dispatched("support", restricted)
	assert.Contains(t, result, "dispatch denied by policy")
	assert.Contains(t, result, "provider_not_allowed")
	assert.False(t, record.PolicyDecision.Allowed)
	assert.Contains(t, record.PolicyDecision.Reasons, modelgov.ProviderNotAllowedReason(modelgov.DenySourceAgentProviderAllowlist))
	assert.Empty(t, record.Execution.ModelUsed)

	result, record = dispatched("open", open)
	assert.Empty(t, result, "the dispatch of the unrestricted use case succeeded")
	assert.True(t, record.PolicyDecision.Allowed)
	assert.Equal(t, "gpt-4o", record.Execution.ModelUsed)

	assert.EqualValues(t, 1, openAI.calls.Load(), "one request: the unrestricted plan's; the approved plan of the restricted use case sent none")
	assert.Zero(t, ollama.calls.Load())
	remaining, err := plans.GetApprovedUndispatched(ctx, "acme")
	require.NoError(t, err)
	assert.Empty(t, remaining)
}
