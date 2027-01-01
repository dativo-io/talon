package agent

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/agentcatalog"
	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/llm"
	_ "github.com/dativo-io/talon/internal/llm/providers" // registers the clients
	llmtest "github.com/dativo-io/talon/internal/llm/testutil"
	"github.com/dativo-io/talon/internal/policy"
	"github.com/dativo-io/talon/internal/testutil"
)

// TestRun_RefusedRunSendsNothing: the routing policy keeps confidential data
// from every provider a native run reaches over the network, on the three ways
// that start or move a run without a caller's sovereignty mode: a trigger, an
// approved plan and the budget fallback. Each provider is its real client with
// a transport that records instead of sending, so the test sees what the wire
// would have seen. The same run with public data reaches the provider: the
// route under test is one that works.
func TestRun_RefusedRunSendsNothing(t *testing.T) {
	const (
		confidential = "Refund IBAN DE89370400440532013000, card 4111 1111 1111 1111"
		public       = "Say hello"
		gemini       = `{"candidates":[{"content":{"role":"model","parts":[{"text":"hello"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":5,"candidatesTokenCount":2,"totalTokenCount":7}}`
		cohere       = `{"id":"x","finish_reason":"COMPLETE","message":{"role":"assistant","content":[{"type":"text","text":"hello"}]},"usage":{"billed_units":{"input_tokens":5,"output_tokens":2},"tokens":{"input_tokens":5,"output_tokens":2}}}`
		converse     = `{"output":{"message":{"role":"assistant","content":[{"text":"hello"}]}},"stopReason":"end_turn","usage":{"inputTokens":5,"outputTokens":2,"totalTokens":7}}`
		claude       = `{"id":"x","type":"message","role":"assistant","model":"m","content":[{"type":"text","text":"hello"}],"stop_reason":"end_turn","usage":{"input_tokens":5,"output_tokens":2}}`
	)
	ctx := context.Background()
	llmtest.GoogleCredentials(t)
	for name, value := range map[string]string{
		"AWS_ACCESS_KEY_ID": "id", "AWS_SECRET_ACCESS_KEY": "secret", "AWS_CONFIG_FILE": "none", "AWS_SHARED_CREDENTIALS_FILE": "none", "AWS_MAX_ATTEMPTS": "1",
	} {
		t.Setenv(name, value)
	}
	installation := &config.Config{Sovereignty: &config.SovereigntyConfig{SovereigntyMode: config.DataSovereigntyEUPreferred}}

	for _, tt := range []struct{ provider, settings, model, answer string }{
		{"azure-openai", "{resource_name: my-res, region: westeurope, api_key: k}", "gpt-5.4-mini", llmtest.ChatAnswer},
		{"vertex", "{project: my-project, region: europe-west1}", "gemini-3.5-flash", gemini},
		{"mistral", "api_key: k", "mistral-small-latest", llmtest.ChatAnswer},
		{"cohere", "api_key: k", "command-a-03-2025", cohere},
		{"qwen", "api_key: k", "qwen-plus", llmtest.ChatAnswer},
		{"generic-openai", "{base_url: 'https://llm.example/', api_key: k}", "my-model", llmtest.ChatAnswer},
		// The providers a native run reached before these six.
		{"openai", "api_key: k", "gpt-5.4", llmtest.ChatAnswer},
		{"anthropic", "api_key: k", "claude-haiku-5-5", claude},
		{"bedrock", "region: eu-central-1", "eu.anthropic.claude-haiku-5-5", converse},
	} {
		// providers returns the provider under test, what it would have sent,
		// and the local model that confidential data may go to.
		providers := func(t *testing.T) (map[string]llm.Provider, *llmtest.Recorder, *flakyProvider) {
			t.Helper()
			client, err := llm.NewProvider(tt.provider, []byte(tt.settings))
			require.NoError(t, err)
			sent, local := &llmtest.Recorder{Answer: tt.answer}, &flakyProvider{name: "ollama", jurisdiction: "LOCAL"}
			return map[string]llm.Provider{tt.provider: client.WithHTTPClient(sent.Client()), "ollama": local}, sent, local
		}
		check := func(t *testing.T, start func(prompt string) error, sent *llmtest.Recorder, local *flakyProvider) {
			t.Helper()
			require.NoError(t, start(confidential))
			assert.Nil(t, sent.Request, "confidential data must not be sent to %s", tt.provider)
			assert.Equal(t, 1, local.calls, "it goes to the local model")

			require.NoError(t, start(public))
			require.NotNil(t, sent.Request, "public data reaches %s: the route works", tt.provider)
			assert.Equal(t, 1, local.calls)
		}

		// The agent of the catalog: its model is the provider's, and only
		// confidential data has a local model to go to.
		catalogRunner := func(t *testing.T) (*Runner, *llmtest.Recorder, *flakyProvider) {
			t.Helper()
			agentsDir := t.TempDir()
			writeCatalogTestAgent(t, agentsDir, "support", "acme", tt.model)
			path := filepath.Join(agentsDir, "support", "agent.talon.yaml")
			raw, err := os.ReadFile(path)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(path, append(raw, []byte("      fallback_chain: [\"llama3:70b\"]\n")...), 0o600))
			all, sent, local := providers(t)
			store, err := evidence.NewStore(filepath.Join(t.TempDir(), "e.db"), testutil.TestSigningKey)
			require.NoError(t, err)
			t.Cleanup(func() { _ = store.Close() })
			scan, err := agentcatalog.DiscoverAgents(ctx, agentsDir)
			require.NoError(t, err)
			bundles, err := agentcatalog.BuildRuntimeAgents(ctx, scan, agentcatalog.BundleDeps{Config: installation, Providers: all})
			require.NoError(t, err)
			catalog := agentcatalog.NewRuntimeHolder(agentcatalog.NewRuntimeSnapshot(scan, bundles, nil, time.Now()))
			return NewRunner(RunnerConfig{Evidence: store, Catalog: catalog}), sent, local
		}

		t.Run(tt.provider+"/trigger", func(t *testing.T) {
			r, sent, local := catalogRunner(t)
			check(t, func(prompt string) error { return r.RunFromTrigger(ctx, "support", prompt, "webhook:ticket") }, sent, local)
		})

		t.Run(tt.provider+"/approved plan", func(t *testing.T) {
			r, sent, local := catalogRunner(t)
			check(t, func(prompt string) error {
				_, err := r.Run(ctx, &RunRequest{AgentName: "support", Prompt: prompt, InvocationType: "plan_dispatch", BypassPlanReview: true})
				return err
			}, sent, local)
		})

		t.Run(tt.provider+"/budget fallback", func(t *testing.T) {
			all, sent, local := providers(t)
			tier := &policy.TierConfig{Primary: "llama3:70b"}
			h := newNativeBudgetHarness(t, func(rc *RunnerConfig) {
				rc.SovereigntyMode = installation.EffectiveSovereigntyMode()
				rc.Router = llm.NewRouter(&policy.ModelRoutingConfig{Tier0: tier, Tier1: tier, Tier2: tier}, all,
					&policy.CostLimitsConfig{Daily: 10, Degradation: &policy.DegradationConfig{Enabled: true, ThresholdPercent: 50, FallbackModel: tt.model}})
			})
			pol := h.policy(t, "thrifty", "  cost_limits:\n    per_request: 1.0\n    daily: 10.0\n    monthly: 100.0\n")
			_, err := evidence.NewGenerator(h.store).Generate(ctx, evidence.GenerateParams{
				CorrelationID: "seed", TenantID: "acme", AgentID: "thrifty", InvocationType: "manual",
				PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow"}, Cost: 6,
			})
			require.NoError(t, err)
			// Past the threshold every run moves to the fallback model, so the
			// local model answers only the run that may not move.
			check(t, func(prompt string) error {
				resp := h.run(t, "thrifty", pol, func(req *RunRequest) { req.Prompt = prompt })
				require.True(t, resp.PolicyAllow, resp.DenyReason)
				return nil
			}, sent, local)
		})
	}
}

// TestRun_BudgetFallbackToAProfileOfAnotherArea: at Amazon Bedrock the name of
// a model can say that another area than the EU processes the request. Under
// eu_strict the budget does not move a run to such a model, and nothing is sent
// to Bedrock; the EU's profile is used.
func TestRun_BudgetFallbackToAProfileOfAnotherArea(t *testing.T) {
	const converse = `{"output":{"message":{"role":"assistant","content":[{"text":"hello"}]}},"stopReason":"end_turn","usage":{"inputTokens":5,"outputTokens":2,"totalTokens":7}}`
	ctx := context.Background()
	for name, value := range map[string]string{
		"AWS_ACCESS_KEY_ID": "id", "AWS_SECRET_ACCESS_KEY": "secret", "AWS_CONFIG_FILE": "none", "AWS_SHARED_CREDENTIALS_FILE": "none", "AWS_MAX_ATTEMPTS": "1",
	} {
		t.Setenv(name, value)
	}
	for fallback, area := range map[string]string{
		"us.anthropic.claude-haiku-5-5":     "us",
		"global.anthropic.claude-haiku-5-5": "global",
		"us.deepseek.r1-v1:0":               "us", // a vendor that Talon does not know
		"eu.anthropic.claude-haiku-5-5":     "",   // stays in the EU
	} {
		t.Run(fallback, func(t *testing.T) {
			client, err := llm.NewProvider("bedrock", []byte("region: eu-central-1"))
			require.NoError(t, err)
			sent, local := &llmtest.Recorder{Answer: converse}, &flakyProvider{name: "ollama", jurisdiction: "LOCAL"}
			tier := &policy.TierConfig{Primary: "llama3:70b"}
			h := newNativeBudgetHarness(t, func(rc *RunnerConfig) {
				rc.Router = llm.NewRouter(&policy.ModelRoutingConfig{Tier0: tier, Tier1: tier, Tier2: tier},
					map[string]llm.Provider{"bedrock": client.WithHTTPClient(sent.Client()), "ollama": local},
					&policy.CostLimitsConfig{Daily: 10, Degradation: &policy.DegradationConfig{Enabled: true, ThresholdPercent: 50, FallbackModel: fallback}})
			})
			pol := h.policy(t, "thrifty", "  cost_limits:\n    per_request: 1.0\n    daily: 10.0\n    monthly: 100.0\n")
			_, err = evidence.NewGenerator(h.store).Generate(ctx, evidence.GenerateParams{
				CorrelationID: "seed", TenantID: "acme", AgentID: "thrifty", InvocationType: "manual",
				PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow"}, Cost: 6,
			})
			require.NoError(t, err)

			resp := h.run(t, "thrifty", pol, func(req *RunRequest) { req.Prompt, req.SovereigntyMode = "Say hello", "eu_strict" })
			require.True(t, resp.PolicyAllow, resp.DenyReason)
			ev, err := h.store.Get(ctx, resp.EvidenceID)
			require.NoError(t, err)
			require.NotNil(t, ev.RoutingDecision)

			if area == "" {
				require.NotNil(t, sent.Request)
				assert.Equal(t, "bedrock-runtime.eu-central-1.amazonaws.com", sent.Request.URL.Host)
				assert.Zero(t, local.calls)
				assert.Equal(t, fallback, ev.Execution.ModelUsed)
				assert.True(t, ev.Execution.Degraded)
				assert.Empty(t, ev.RoutingDecision.RejectedCandidates)
				return
			}
			assert.Nil(t, sent.Request, "nothing is sent to Bedrock for a model that %s processes", area)
			assert.Equal(t, 1, local.calls, "the run keeps its model")
			assert.Equal(t, "llama3:70b", ev.Execution.ModelUsed)
			assert.False(t, ev.Execution.Degraded)
			assert.Contains(t, ev.RoutingDecision.RejectedCandidates, evidence.RejectedCandidate{
				ProviderID: "bedrock", Reason: "policies.cost_limits.degradation.fallback_model: provider region is not in allowed EU regions for eu_strict",
			})
		})
	}
}
