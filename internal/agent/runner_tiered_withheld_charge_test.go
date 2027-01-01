package agent

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/classifier"
	"github.com/dativo-io/talon/internal/economics"
	"github.com/dativo-io/talon/internal/evidence"
	talonsession "github.com/dativo-io/talon/internal/session"
)

// tieredRunPrices has a price for each prompt length (#760), in EUR (#751): 1
// and 1 per million tokens, and 3 and 7 for a prompt above 1,000 tokens.
const tieredRunPrices = `version: "1"
revision: list-7
currency: EUR
providers:
  openai:
    models:
      gpt-4o:
        input_per_1m: 1
        output_per_1m: 1
        prompt_tiers: [{above_input_tokens: 1000, input_per_1m: 3, output_per_1m: 7}]
`

// tieredRunPricesDigest is the digest of tieredRunPrices, written out: one
// that the test computed with the product's own code would agree with any
// change to that code.
const tieredRunPricesDigest = "sha256:a474f07fccde04859840efbe36e2f2d56ec1698f4db9d2a82bb276eced2e7fab"

// A run is admitted at its estimate, 300 input and 300 output tokens at the
// rates of a short prompt: 0.0006. The provider reports 10,000 and 2,000,
// which the rates of a long prompt price at 0.03 + 0.014 = 0.044 (those of a
// short one at 0.012, below the limit of one request). The answer is
// withheld, for its cost or for the personal data in it. Its charge is stated
// once and alike by the result, the signed record, the use case's spend and
// the session that Talon keeps: the cap of that session, 0.0445, then refuses
// the estimate of the next run before anything is sent.
func TestRun_TieredChargeOfAWithheldAnswerCountsInItsSession(t *testing.T) {
	const (
		charge     = 0.044 // 10,000 at 3 and 2,000 at 7 per million
		estimate   = 0.0006
		sessionCap = 0.0445 // above one charge, below the charge and an estimate
	)
	for name, tt := range map[string]struct {
		perRequest, pii, deny, action string
	}{
		"above the limit of one request": {"0.02", "redact_pii: true", "per-request cost exceeded (€0.044 > €0.02)", "allow"},
		"personal data in the answer":    {"1", "block_on_pii: true", "Output contains PII", "block_on_output_pii"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWithheldRunAt(t, tieredRunPrices, "gpt-4o", `{"prompt_tokens":10000,"completion_tokens":2000}`, classifier.MustNewScanner(), nil)
			w.limits(t, tt.perRequest, "10", tt.pii)
			raw, err := os.ReadFile(w.policy)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(w.policy, append(raw, fmt.Sprintf("  session_limits: {max_cost: %g}\n", sessionCap)...), 0o600))
			ctx := context.Background()
			sess, err := w.sessions.Create(ctx, "default", "withheld", "", 0)
			require.NoError(t, err)
			booked := func(cost float64, tokens int) {
				t.Helper()
				got, err := w.sessions.Get(ctx, sess.ID, "default")
				require.NoError(t, err)
				assert.InDelta(t, cost, got.TotalCost, 1e-12, "the session's cost")
				assert.Equal(t, tokens, got.TotalTokens, "the session's tokens")
			}
			spent := func() float64 {
				t.Helper()
				day := time.Now().UTC().Truncate(24 * time.Hour)
				spend, err := w.evidence.BudgetSpend(ctx, "default", "withheld", day, day.Add(24*time.Hour))
				require.NoError(t, err)
				return spend
			}
			// stated is the charge as a result says it.
			stated := func(resp *RunResponse) {
				t.Helper()
				require.False(t, resp.PolicyAllow)
				assert.Contains(t, resp.DenyReason, tt.deny)
				assert.Empty(t, resp.Response, "nothing of the answer reaches the caller")
				assert.NotContains(t, fmt.Sprintf("%+v", *resp), "hans.mueller")
				assert.InDelta(t, charge, resp.Cost, 1e-12)
				assert.Equal(t, "EUR", resp.Currency)
				assert.Equal(t, "table", resp.PricingBasis)
				assert.True(t, resp.PricingKnown)
				assert.Equal(t, "gpt-4o", resp.ModelUsed)
				assert.Equal(t, sess.ID, resp.SessionID)
			}

			stated(w.ask(t, "hello", sess.ID))
			require.Equal(t, 1, w.calls, "the provider answered, and charges for it")
			records := w.records(t) // each with a valid signature, and without the answer
			require.Len(t, records, 1)
			rec := records[0]
			x := rec.Execution
			assert.Equal(t, tt.action, rec.PolicyDecision.Action)
			assert.Equal(t, sess.ID, rec.SessionID)
			assert.InDelta(t, charge, x.Cost, 1e-12)
			assert.Equal(t, evidence.TokenUsage{Input: 10000, Output: 2000}, x.Tokens)
			assert.Equal(t, "EUR", x.Currency)
			assert.Equal(t, "table", x.PricingBasis)
			assert.True(t, x.PricingKnown)
			assert.Equal(t, "list-7", x.PricingRevision)
			assert.Equal(t, tieredRunPricesDigest, x.PricingDigest)
			require.NotNil(t, x.PricingRates)
			assert.Equal(t, 3.0, x.PricingRates.InputPer1M, "the rate of a long prompt")
			assert.Equal(t, 7.0, x.PricingRates.OutputPer1M, "the rate of a long prompt")
			require.NotNil(t, rec.RoutingDecision)
			require.NotNil(t, rec.RoutingDecision.PostRequestCost)
			assert.InDelta(t, charge, rec.RoutingDecision.PostRequestCost.EstimatedUSD, 1e-12)
			steps, err := w.evidence.ListStepsByCorrelationID(ctx, rec.CorrelationID)
			require.NoError(t, err)
			assert.NotContains(t, fmt.Sprintf("%+v", steps), "Reach out", "nothing of the answer is in the steps")
			assert.InDelta(t, charge, spent(), 1e-12, "booked once to the use case")
			booked(charge, 12000)

			// 0.044 and the estimate of 0.0006 are above the cap: refused
			// before the call, and nothing more is booked.
			next := w.ask(t, "and again", sess.ID)
			assert.False(t, next.PolicyAllow)
			assert.Contains(t, next.DenyReason, "session budget")
			assert.Contains(t, next.DenyReason, "0.0446/0.0445", "the charge and the estimate of %v against the cap", estimate)
			assert.Zero(t, next.Cost)
			assert.Equal(t, 1, w.calls, "refused before the call")
			records = w.records(t)
			require.Len(t, records, 2)
			assert.Zero(t, records[0].Execution.Cost, "a run refused before its call costs nothing")
			assert.Equal(t, evidence.TokenUsage{}, records[0].Execution.Tokens)
			assert.InDelta(t, charge, spent(), 1e-12)
			booked(charge, 12000)

			// The same id, asserted by a client, only correlates: the run is
			// its own first, the use case pays for it and the session does not.
			stated(w.ask(t, "hello", sess.ID, func(r *RunRequest) { r.SessionSource = talonsession.SourceClientAsserted }))
			assert.Equal(t, 2, w.calls)
			records = w.records(t)
			require.Len(t, records, 3)
			assert.Equal(t, sess.ID, records[0].SessionID, "the record keeps the id for correlation")
			assert.InDelta(t, charge, records[0].Execution.Cost, 1e-12)
			assert.InDelta(t, 2*charge, spent(), 1e-12, "the use case is charged for both answers")
			booked(charge, 12000)
		})
	}
}

// An answer without usage and an answer of a model without a price both have
// no charge that Talon can calculate, and are not the same: the first books
// the estimate it was admitted at and says so; the second books nothing, keeps
// its tokens and is usage without a price. Neither is said to be priced.
func TestRun_WithheldAnswerWithoutUsageIsNotUnpriced(t *testing.T) {
	type stated struct {
		cost   float64
		basis  string
		source string
		tokens evidence.TokenUsage
	}
	for name, tt := range map[string]struct {
		model, usage string
		want         stated
	}{
		// 300 and 300 tokens at the rates of a short prompt, 1 and 1.
		"priced, no usage": {"gpt-4o", `{}`, stated{0.0006, "estimate_no_usage", "estimated_without_usage", evidence.TokenUsage{}}},
		"usage, no price":  {"gpt-4o-mini", `{"prompt_tokens":10000,"completion_tokens":2000}`, stated{0, "", "unpriced", evidence.TokenUsage{Input: 10000, Output: 2000}}},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWithheldRunAt(t, tieredRunPrices, tt.model, tt.usage, classifier.MustNewScanner(), nil)
			// Without a cap: with one, a model without a price is refused before the call.
			require.NoError(t, os.WriteFile(w.policy, []byte(fmt.Sprintf(`
agent: {name: withheld, version: "1.0.0"}
policies:
  cost_limits: {}
  data_classification: {input_scan: true, output_scan: true, block_on_pii: true}
  model_routing:
    tier_0: {primary: %[1]s}
    tier_1: {primary: %[1]s}
    tier_2: {primary: %[1]s}
`, tt.model)), 0o600))
			ctx := context.Background()
			sess, err := w.sessions.Create(ctx, "default", "withheld", "", 0)
			require.NoError(t, err)

			resp := w.ask(t, "hello", sess.ID)
			require.False(t, resp.PolicyAllow)
			require.Contains(t, resp.DenyReason, "Output contains PII")
			require.Equal(t, 1, w.calls)
			assert.InDelta(t, tt.want.cost, resp.Cost, 1e-12)
			assert.Equal(t, "EUR", resp.Currency)
			assert.Equal(t, tt.want.basis, resp.PricingBasis)
			assert.False(t, resp.PricingKnown)

			records := w.records(t)
			require.Len(t, records, 1)
			x := records[0].Execution
			assert.InDelta(t, tt.want.cost, x.Cost, 1e-12)
			assert.Equal(t, tt.want.tokens, x.Tokens)
			assert.Equal(t, "EUR", x.Currency)
			assert.Equal(t, tt.want.basis, x.PricingBasis)
			assert.False(t, x.PricingKnown)
			assert.Nil(t, x.PricingRates, "no rates were applied")
			assert.Equal(t, tt.want.source, string(economics.Classify(evidence.EconomicFactsOf(&records[0])).Source))

			got, err := w.sessions.Get(ctx, sess.ID, "default")
			require.NoError(t, err)
			assert.InDelta(t, tt.want.cost, got.TotalCost, 1e-12)
			assert.Equal(t, tt.want.tokens.Input+tt.want.tokens.Output, got.TotalTokens)
		})
	}
}

// A price of zero is a price. An answer at free rates that is withheld has
// its tokens, costs nothing and is recorded as priced, with the rates that
// were applied: it is neither usage without a price nor an estimate. Caps do
// not refuse it, as they refuse a model without a price.
func TestRun_WithheldAnswerAtFreeRates(t *testing.T) {
	for name, prices := range map[string]string{
		"a price of zero":         "version: \"1\"\nrevision: free-1\ncurrency: EUR\nproviders:\n  openai:\n    models:\n      gpt-4o: {input_per_1m: 0, output_per_1m: 0}\n",
		"a provider that is free": "version: \"1\"\nrevision: free-1\ncurrency: EUR\nproviders:\n  openai:\n    models: {}\n",
	} {
		t.Run(name, func(t *testing.T) {
			w := newWithheldRunAt(t, prices, "gpt-4o", `{"prompt_tokens":10000,"completion_tokens":2000}`, classifier.MustNewScanner(), nil)
			w.limits(t, "1", "1", "block_on_pii: true")
			ctx := context.Background()
			sess, err := w.sessions.Create(ctx, "default", "withheld", "", 0)
			require.NoError(t, err)

			resp := w.ask(t, "hello", sess.ID)
			require.False(t, resp.PolicyAllow)
			require.Contains(t, resp.DenyReason, "Output contains PII")
			require.Equal(t, 1, w.calls)
			assert.Zero(t, resp.Cost)
			assert.Equal(t, "EUR", resp.Currency)
			assert.Equal(t, "table", resp.PricingBasis)
			assert.True(t, resp.PricingKnown)

			records := w.records(t)
			require.Len(t, records, 1)
			x := records[0].Execution
			assert.Zero(t, x.Cost)
			assert.Equal(t, evidence.TokenUsage{Input: 10000, Output: 2000}, x.Tokens)
			assert.Equal(t, "EUR", x.Currency)
			assert.Equal(t, "table", x.PricingBasis)
			assert.True(t, x.PricingKnown)
			assert.Equal(t, "free-1", x.PricingRevision)
			require.NotNil(t, x.PricingRates, "the rates that were applied")
			assert.Equal(t, evidence.PricingRates{}, *x.PricingRates)
			class := economics.Classify(evidence.EconomicFactsOf(&records[0]))
			assert.Equal(t, "explicit_zero_cost", string(class.Pricing))
			assert.Equal(t, "calculated_from_reported_usage", string(class.Source))

			got, err := w.sessions.Get(ctx, sess.ID, "default")
			require.NoError(t, err)
			assert.Zero(t, got.TotalCost)
			assert.Equal(t, 12000, got.TotalTokens)
		})
	}
}
