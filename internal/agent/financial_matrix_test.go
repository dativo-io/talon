package agent

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/economics"
	"github.com/dativo-io/talon/internal/llm"
	"github.com/dativo-io/talon/internal/policy"
	"github.com/dativo-io/talon/internal/pricing"
	"github.com/dativo-io/talon/internal/testutil"
)

// meteredProvider answers with a fixed usage, as a native provider does: the
// price is the runner's to find.
type meteredProvider struct {
	*countingProvider
	in, out int
	table   *pricing.PricingTable
}

func (p *meteredProvider) Generate(ctx context.Context, req *llm.Request) (*llm.Response, error) {
	resp, err := p.countingProvider.Generate(ctx, req)
	if resp != nil {
		resp.InputTokens, resp.OutputTokens = p.in, p.out
	}
	return resp, err
}

func (p *meteredProvider) EstimateCost(model string, in, out int) float64 {
	cost, _ := p.table.Estimate(p.Name(), model, in, out)
	return cost
}

// TestFinancialMatrix_NativeRuns (#760) is TestFinancialMatrix of
// internal/gateway for `talon run`: the rows that its usage can express, with
// the same rates and the same amounts computed by hand, in millionths.
func TestFinancialMatrix_NativeRuns(t *testing.T) {
	const paid = "{input_per_1m: 3, output_per_1m: 7}"
	const tiered = "openai: {models: {gpt-m: {input_per_1m: 3, output_per_1m: 7, prompt_tiers: [{above_input_tokens: 1000, input_per_1m: 5, output_per_1m: 11}, {above_input_tokens: 2000, input_per_1m: 13, output_per_1m: 17}]}}}"
	for _, tc := range []struct {
		name, prices, model string
		in, out             int
		micro               float64
		refused             bool
	}{
		{name: "a paid model", prices: "openai: {models: {gpt-m: " + paid + "}}", in: 1000, out: 500, micro: 1000*3 + 500*7},
		{name: "a model that is free", prices: "openai: {models: {gpt-m: {input_per_1m: 0, output_per_1m: 0}}}", in: 1000, out: 500},
		{name: "a self-hosted provider that is free", prices: "openai: {models: {}}", in: 1000, out: 500},
		{name: "a charge below a millionth", prices: "openai: {models: {gpt-m: {input_per_1m: 0.02, output_per_1m: 0}}}", in: 1, out: 1, micro: 0.02},
		{name: "a dated ID", prices: "openai: {models: {gpt-m: " + paid + "}}", model: "gpt-m-2026-08-06", in: 1000, out: 500, micro: 1000*3 + 500*7},
		{name: "an endpoint priced like another", prices: "maker: {models: {gpt-m: " + paid + "}}\n  openai: {inherit: maker}", in: 1000, out: 500, micro: 1000*3 + 500*7},
		{name: "a prompt of exactly the length", prices: tiered, in: 1000, out: 500, micro: 1000*3 + 500*7},
		{name: "one token more", prices: tiered, in: 1001, out: 500, micro: 1001*5 + 500*11},
		{name: "exactly the second length", prices: tiered, in: 2000, out: 500, micro: 2000*5 + 500*11},
		{name: "above the second length", prices: tiered, in: 2001, out: 500, micro: 2001*13 + 500*17},
		{name: "a model that is not listed", prices: "openai: {models: {other: " + paid + "}}", refused: true},
		{name: "a provider that is not listed", prices: "other: {models: {gpt-m: " + paid + "}}", refused: true},
		{name: "no models key", prices: "openai: {gpt-m: " + paid + "}", refused: true},
		{name: "misspelled prices", prices: "openai: {models: {gpt-m: {input: 3, output: 7}}}", refused: true},
		{name: "a longer prompt without a price", prices: "openai: {models: {gpt-m: {input_per_1m: 3, output_per_1m: 7, prompt_tiers: [{above_input_tokens: 1000, input_per_1m: 5}]}}}", refused: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.model == "" {
				tc.model = "gpt-m"
			}
			table, err := pricing.Parse([]byte("version: \"1\"\nrevision: matrix\nproviders:\n  " + tc.prices + "\n"))
			require.NoError(t, err)
			prov := &meteredProvider{countingProvider: &countingProvider{MockProvider: &testutil.MockProvider{ProviderName: "openai", Content: "ok"}}, in: tc.in, out: tc.out, table: table}
			tier := &policy.TierConfig{Primary: tc.model}
			h := newNativeBudgetHarness(t, func(rc *RunnerConfig) {
				rc.Router = llm.NewRouter(&policy.ModelRoutingConfig{Tier0: tier, Tier1: tier, Tier2: tier}, map[string]llm.Provider{"openai": prov}, nil)
				rc.Pricing = table
			})
			resp := h.run(t, "matrix", h.policy(t, "matrix", dailyCap), nil)
			if tc.refused {
				assert.False(t, resp.PolicyAllow)
				assert.Contains(t, resp.DenyReason, "pricing_unavailable")
				assert.Zero(t, prov.calls.Load(), "nothing may be sent")
				require.Len(t, h.deniedRecords(t, "matrix", "pricing_unavailable"), 1)
				return
			}
			require.True(t, resp.PolicyAllow, resp.DenyReason)
			assert.EqualValues(t, 1, prov.calls.Load())
			ev, err := h.store.Get(t.Context(), resp.EvidenceID)
			require.NoError(t, err)
			ex := ev.Execution
			assert.InDelta(t, tc.micro/1e6, ex.Cost, 1e-15)
			assert.True(t, ex.PricingKnown)
			assert.Equal(t, economics.BasisTable, ex.PricingBasis)
			assert.Equal(t, "matrix", ex.PricingRevision)
			assert.Equal(t, "USD", ex.Currency)
			require.NotNil(t, ex.PricingRates)
			assert.InDelta(t, ex.Cost, (float64(tc.in)*ex.PricingRates.InputPer1M+float64(tc.out)*ex.PricingRates.OutputPer1M)/1e6, 1e-15, "the amount follows from the record alone")
			assert.True(t, h.store.VerifyRecord(ev))
			spent, err := h.store.CostByAgent(t.Context(), "acme", time.Now().UTC().Add(-time.Hour), time.Now().UTC().Add(time.Minute))
			require.NoError(t, err)
			assert.InDelta(t, tc.micro/1e6, spent["matrix"], 1e-15, "the cap counts the recorded cost")
		})
	}
}
