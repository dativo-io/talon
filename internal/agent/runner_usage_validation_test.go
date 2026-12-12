package agent

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/attachment"
	"github.com/dativo-io/talon/internal/classifier"
	"github.com/dativo-io/talon/internal/economics"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/llm"
	_ "github.com/dativo-io/talon/internal/llm/providers/anthropic"
	"github.com/dativo-io/talon/internal/policy"
	"github.com/dativo-io/talon/internal/pricing"
	"github.com/dativo-io/talon/internal/secrets"
	"github.com/dativo-io/talon/internal/testutil"
)

// usageRun is a native run against the real Anthropic provider and the
// shipped pricing table, with an upstream that answers with a chosen usage
// block and counts its calls (#584).
type usageRun struct {
	runner   *Runner
	store    *evidence.Store
	policy   string
	calls    *int
	estimate float64 // the native pre-run estimate of the model: 300 in, 300 out
}

const usageRunModel = "claude-sonnet-5"

func newUsageRun(t *testing.T, usage string, dailyLimitInEstimates float64) usageRun {
	t.Helper()
	dir := t.TempDir()
	calls := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"m","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":` + usage + `}`))
	}))
	t.Cleanup(upstream.Close)

	table, err := pricing.Load("../../pricing/models.yaml")
	require.NoError(t, err)
	estimate, known := table.Estimate("anthropic", usageRunModel, 300, 300)
	require.True(t, known)
	require.Greater(t, estimate, 0.0)

	provider, err := llm.NewProvider("anthropic", []byte("api_key: test-key\nbase_url: "+upstream.URL+"\n"))
	require.NoError(t, err)
	priced, ok := provider.(interface{ SetPricing(*pricing.PricingTable) })
	require.True(t, ok)
	priced.SetPricing(table)

	policyPath := filepath.Join(dir, "usage-agent.talon.yaml")
	require.NoError(t, os.WriteFile(policyPath, []byte(fmt.Sprintf(`
agent:
  name: "usage-agent"
  version: "1.0.0"
policies:
  cost_limits:
    per_request: 1.0
    daily: %g
    monthly: 10.0
  model_routing:
    tier_0:
      primary: %q
    tier_1:
      primary: %q
    tier_2:
      primary: %q
`, dailyLimitInEstimates*estimate, usageRunModel, usageRunModel, usageRunModel)), 0o600))

	secretsStore, err := secrets.NewSecretStore(filepath.Join(dir, "secrets.db"), testutil.TestEncryptionKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = secretsStore.Close() })
	store, err := evidence.NewStore(filepath.Join(dir, "evidence.db"), testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	tier := &policy.TierConfig{Primary: usageRunModel}
	router := llm.NewRouter(&policy.ModelRoutingConfig{Tier0: tier, Tier1: tier, Tier2: tier}, map[string]llm.Provider{"anthropic": provider}, nil)
	return usageRun{
		runner: NewRunner(RunnerConfig{
			PolicyDir: dir, DefaultPolicyPath: policyPath, Classifier: classifier.MustNewScanner(),
			AttScanner: attachment.MustNewScanner(), Extractor: attachment.NewExtractor(10),
			Router: router, Secrets: secretsStore, Evidence: store, Pricing: table,
		}),
		store: store, policy: policyPath, calls: &calls, estimate: estimate,
	}
}

func (u usageRun) run(t *testing.T) (*RunResponse, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return u.runner.Run(ctx, &RunRequest{TenantID: "default", AgentName: "usage-agent", Prompt: "hello", InvocationType: "manual", PolicyPath: u.policy})
}

func (u usageRun) spendToday(t *testing.T) float64 {
	t.Helper()
	now := time.Now().UTC()
	day := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	spend, err := u.store.CostTotal(context.Background(), "default", "", day, day.Add(24*time.Hour))
	require.NoError(t, err)
	return spend
}

// A provider answer whose counts are out of range, or that carries no count,
// keeps the run's result and is recorded as an estimate without usage: no
// negative or zero amount, no token count the provider did not validly
// report. A valid count of zero beside a positive one is usage.
func TestRun_ProviderUsage_InvalidOrAbsentBooksTheEstimate(t *testing.T) {
	for name, usage := range map[string]string{
		"negative input":        `{"input_tokens":-1000000000000,"output_tokens":5}`,
		"negative output":       `{"input_tokens":10000,"output_tokens":-1}`,
		"input above the bound": `{"input_tokens":1000000001,"output_tokens":5}`,
		"no counts":             `{}`,
		"both counts zero":      `{"input_tokens":0,"output_tokens":0}`,
	} {
		t.Run(name, func(t *testing.T) {
			u := newUsageRun(t, usage, 100)
			resp, err := u.run(t)
			require.NoError(t, err)
			require.True(t, resp.PolicyAllow)
			assert.Equal(t, "ok", resp.Response, "the answer is kept")
			assert.Equal(t, 1, *u.calls)
			assert.Equal(t, u.estimate, resp.Cost)
			assert.Zero(t, resp.InputTokens)
			assert.Zero(t, resp.OutputTokens)

			rec, err := u.store.Get(context.Background(), resp.EvidenceID)
			require.NoError(t, err)
			assert.True(t, u.store.VerifyRecord(rec))
			assert.Equal(t, u.estimate, rec.Execution.Cost)
			assert.Equal(t, evidence.TokenUsage{}, rec.Execution.Tokens)
			assert.Equal(t, economics.BasisEstimateNoUsage, rec.Execution.PricingBasis)
			assert.False(t, rec.Execution.PricingKnown, "an estimate is not a table price of reported usage")
			assert.Nil(t, rec.Execution.PricingRates)
			assert.Equal(t, u.estimate, u.spendToday(t))
		})
	}

	t.Run("a zero count beside a positive one is reported usage", func(t *testing.T) {
		u := newUsageRun(t, `{"input_tokens":0,"output_tokens":1000}`, 100)
		resp, err := u.run(t)
		require.NoError(t, err)
		rec, err := u.store.Get(context.Background(), resp.EvidenceID)
		require.NoError(t, err)
		assert.Equal(t, evidence.TokenUsage{Output: 1000}, rec.Execution.Tokens)
		assert.Equal(t, economics.BasisTable, rec.Execution.PricingBasis)
		assert.True(t, rec.Execution.PricingKnown)
		assert.Greater(t, rec.Execution.Cost, 0.0)
	})
}

// A provider that reports a negative count does not buy budget: a daily
// limit that admits two runs admits two, proven by the provider's calls.
func TestRun_ProviderUsage_NegativeCountDoesNotBuyBudget(t *testing.T) {
	u := newUsageRun(t, `{"input_tokens":-1000000000000,"output_tokens":5}`, 2.5)
	admitted := 0
	for i := 0; i < 4; i++ {
		if resp, err := u.run(t); err == nil && resp.PolicyAllow {
			admitted++
		}
	}
	assert.Equal(t, 2, *u.calls, "provider calls under a daily limit of 2.5 estimates")
	assert.Equal(t, 2, admitted)
	assert.InDelta(t, 2*u.estimate, u.spendToday(t), 1e-12)
}

// A record written by a release before the validation, with a negative
// token count and the negative cost priced from it, does not lift the daily
// limit either (D92); the record is not rewritten.
func TestRun_HistoricalInvalidCreditDoesNotBuyBudget(t *testing.T) {
	u := newUsageRun(t, `{}`, 2.5)
	old := &evidence.Evidence{
		ID: "ev_before_584", CorrelationID: "corr_before_584", Timestamp: time.Now().UTC().Add(-time.Second),
		TenantID: "default", AgentID: "usage-agent", InvocationType: "manual",
		PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow"},
		Execution:      evidence.Execution{Cost: -1000000, Tokens: evidence.TokenUsage{Input: -1000000000000, Output: 5}},
	}
	require.NoError(t, u.store.Store(context.Background(), old))
	admitted := 0
	for i := 0; i < 4; i++ {
		if resp, err := u.run(t); err == nil && resp.PolicyAllow {
			admitted++
		}
	}
	assert.Equal(t, 2, *u.calls, "provider calls under a daily limit of 2.5 estimates")
	assert.Equal(t, 2, admitted)
	got, err := u.store.Get(context.Background(), old.ID)
	require.NoError(t, err)
	assert.Equal(t, old.Execution.Cost, got.Execution.Cost)
}

// A count the provider's typed decoding cannot hold (out of the integer
// range, fractional) fails the call: no result, and nothing negative or
// truncated is recorded. The call's cost is not recorded either (see
// LIMITATIONS.md).
func TestRun_ProviderUsage_UndecodableCountFailsTheRun(t *testing.T) {
	for name, usage := range map[string]string{
		"beyond the integer range":  `{"input_tokens":1e300,"output_tokens":5}`,
		"fractional":                `{"input_tokens":1000.7,"output_tokens":5}`,
		"fraction that rounds away": `{"input_tokens":1000.00000000000000001,"output_tokens":5}`,
	} {
		t.Run(name, func(t *testing.T) {
			u := newUsageRun(t, usage, 100)
			_, err := u.run(t)
			require.Error(t, err)
			assert.Equal(t, 1, *u.calls)
			assert.Zero(t, u.spendToday(t))
		})
	}
}
