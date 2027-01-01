package agent

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/economics"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/pricing"
)

// A run refused after its call because it cost more than the per-request
// limit was still charged. Its record names the currency and the prices of
// that charge like any other: without them, reports list the amount outside
// every total, as money of unknown currency (#751).
func TestRun_ChargeOverThePerRequestLimitIsInTheRecordsCurrency(t *testing.T) {
	for currency, sign := range map[string]string{"USD": "$", "EUR": "€"} {
		t.Run(currency, func(t *testing.T) {
			u := newUsageRun(t, `{"input_tokens":100000,"output_tokens":1000}`, 1000)
			u.runner.pricing.Currency = currency
			agentFile, err := os.ReadFile(u.policy)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(u.policy, []byte(strings.Replace(string(agentFile), "per_request: 1.0", "per_request: 0.02", 1)), 0o600))

			resp, err := u.run(t)
			require.NoError(t, err)
			require.False(t, resp.PolicyAllow)
			require.Equal(t, 1, *u.calls, "the provider was called and charges for it")
			require.Greater(t, resp.Cost, 0.02)
			assert.Equal(t, "per-request cost exceeded ("+sign+pricing.ExactNumber(resp.Cost)+" > "+sign+"0.02)", resp.DenyReason)

			list, err := u.store.List(context.Background(), "default", "usage-agent", time.Time{}, time.Time{}, 10)
			require.NoError(t, err)
			require.Len(t, list, 1)
			rec := list[0]
			assert.True(t, u.store.VerifyRecord(&rec))
			assert.Equal(t, resp.Cost, rec.Execution.Cost)
			assert.Equal(t, currency, rec.Execution.Currency)
			assert.Equal(t, economics.BasisTable, rec.Execution.PricingBasis)
			assert.True(t, rec.Execution.PricingKnown)
			assert.NotNil(t, rec.Execution.PricingRates)
			assert.NotEmpty(t, rec.Execution.PricingDigest)

			byCurrency, err := u.store.CurrencyAmountsInRange(context.Background(), "default", "", time.Time{}, time.Time{})
			require.NoError(t, err)
			assert.Equal(t, map[string]evidence.CurrencyAmount{currency: {Records: 1, Amount: resp.Cost}}, byCurrency)
		})
	}
}

// The result of a run says what its record says, so a caller that prints the
// cost needs no other source for its unit.
func TestRun_ResultCarriesTheRecordsPricing(t *testing.T) {
	for name, usage := range map[string]string{"usage": `{"input_tokens":3,"output_tokens":1}`, "no usage": `{}`} {
		t.Run(name, func(t *testing.T) {
			u := newUsageRun(t, usage, 1000)
			u.runner.pricing.Currency = "EUR"
			resp, err := u.run(t)
			require.NoError(t, err)
			rec, err := u.store.Get(context.Background(), resp.EvidenceID)
			require.NoError(t, err)
			assert.Equal(t, "EUR", resp.Currency)
			assert.Equal(t, rec.Execution.Currency, resp.Currency)
			assert.Equal(t, rec.Execution.Cost, resp.Cost)
			assert.Equal(t, rec.Execution.PricingBasis, resp.PricingBasis)
			assert.Equal(t, rec.Execution.PricingKnown, resp.PricingKnown)
		})
	}
}

// The summary a run leaves in memory states its cost like every other view.
func TestCompressObservation_CostInTheRunsCurrency(t *testing.T) {
	for want, resp := range map[string]*RunResponse{
		"Cost: $0.0020 |":                          {Cost: 0.002, Currency: "USD", PricingBasis: economics.BasisTable, PricingKnown: true},
		"Cost: €0.0020 |":                          {Cost: 0.002, Currency: "EUR", PricingBasis: economics.BasisTable, PricingKnown: true},
		"Cost: €0.0000004 |":                       {Cost: 4e-7, Currency: "EUR", PricingBasis: economics.BasisTable, PricingKnown: true},
		"Cost: €0.00 |":                            {Currency: "EUR", PricingBasis: economics.BasisTable, PricingKnown: true},
		"Cost: €0.0020 (estimate) |":               {Cost: 0.002, Currency: "EUR", PricingBasis: economics.BasisEstimateNoUsage},
		"Cost: unknown (no price for the model) |": {Currency: "EUR"},
	} {
		assert.Contains(t, compressObservation(resp, "x"), want)
	}
}
