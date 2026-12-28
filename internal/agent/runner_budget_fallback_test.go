package agent

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/llm"
	"github.com/dativo-io/talon/internal/policy"
)

// TestRun_BudgetFallbackKeepsConfidentialDataLocal: past the threshold of
// cost_limits.degradation, a run moves to the fallback model only where the
// routing policy lets its data go. The cloud provider gets no call otherwise.
func TestRun_BudgetFallbackKeepsConfidentialDataLocal(t *testing.T) {
	const agent = "thrifty"
	for _, mode := range []string{"global", "eu_preferred", "eu_strict"} {
		t.Run(mode, func(t *testing.T) {
			local := &flakyProvider{name: "ollama", jurisdiction: "LOCAL"}
			cloud := &flakyProvider{name: "openai", jurisdiction: "EU"}
			tier := &policy.TierConfig{Primary: "llama3:70b"}
			h := newNativeBudgetHarness(t, func(rc *RunnerConfig) {
				rc.Router = llm.NewRouter(&policy.ModelRoutingConfig{Tier0: tier, Tier1: tier, Tier2: tier},
					map[string]llm.Provider{"ollama": local, "openai": cloud},
					&policy.CostLimitsConfig{Daily: 10, Degradation: &policy.DegradationConfig{Enabled: true, ThresholdPercent: 50, FallbackModel: "gpt-5.4-mini"}})
			})
			pol := h.policy(t, agent, "  cost_limits:\n    per_request: 1.0\n    daily: 10.0\n    monthly: 100.0\n")
			_, err := evidence.NewGenerator(h.store).Generate(context.Background(), evidence.GenerateParams{
				CorrelationID: "seed", TenantID: "acme", AgentID: agent, InvocationType: "manual",
				PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow"}, Cost: 6,
			})
			require.NoError(t, err)

			run := func(prompt string) *evidence.Evidence {
				t.Helper()
				resp := h.run(t, agent, pol, func(req *RunRequest) { req.Prompt, req.SovereigntyMode = prompt, mode })
				require.True(t, resp.PolicyAllow, resp.DenyReason)
				ev, err := h.store.Get(context.Background(), resp.EvidenceID)
				require.NoError(t, err)
				require.NotNil(t, ev.RoutingDecision)
				return ev
			}

			ev := run("Refund IBAN DE89370400440532013000, card 4111 1111 1111 1111")
			assert.Equal(t, 2, ev.Classification.InputTier)
			assert.Zero(t, cloud.calls, "confidential data must not reach the cloud provider")
			assert.Equal(t, 1, local.calls)
			assert.Equal(t, "llama3:70b", ev.Execution.ModelUsed)
			assert.False(t, ev.Execution.Degraded)
			assert.Equal(t, "ollama", ev.RoutingDecision.SelectedProvider)
			assert.Contains(t, ev.RoutingDecision.RejectedCandidates, evidence.RejectedCandidate{
				ProviderID: "openai", Reason: "policies.cost_limits.degradation.fallback_model: confidential tier blocks cloud providers",
			})

			ev = run("Say hello")
			assert.Equal(t, 1, cloud.calls, "public data still moves to the fallback model")
			assert.Equal(t, 1, local.calls)
			assert.Equal(t, "gpt-5.4-mini", ev.Execution.ModelUsed)
			assert.True(t, ev.Execution.Degraded)
			assert.Empty(t, ev.RoutingDecision.RejectedCandidates)
		})
	}
}
