package gateway

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/pricing"
)

// financialMatrix (#760) is what a price list and a provider's usage must come
// to, on every path that settles a gateway cost. Rates are made up and every
// amount is computed by hand, in millionths. Native runs have the same table in
// internal/agent (TestFinancialMatrix_NativeRuns).
var financialMatrix = []struct {
	name   string
	prices string // the providers of the list
	model  string // default "m"
	usage  string // the provider's usage object; "" is an answer without one
	micro  float64
	basis  string // default: priced from the table
	// refused: no price is known, so nothing may be sent.
	refused bool
}{
	{name: "a paid model", prices: "openai: {models: {m: {input_per_1m: 3, output_per_1m: 7}}}", usage: usage1000in500out, micro: 1000*3 + 500*7},
	{name: "a model that is free", prices: "openai: {models: {m: {input_per_1m: 0, output_per_1m: 0}}}", usage: usage1000in500out},
	{name: "a self-hosted provider that is free", prices: "openai: {models: {}}", usage: usage1000in500out},
	{name: "a model that charges for input only", prices: "openai: {models: {m: {input_per_1m: 3, output_per_1m: 0}}}", usage: `{"prompt_tokens":1000,"total_tokens":1000}`, micro: 1000 * 3},
	{name: "a charge below a millionth", prices: "openai: {models: {m: {input_per_1m: 0.02, output_per_1m: 0}}}", usage: `{"prompt_tokens":1,"total_tokens":1}`, micro: 0.02},

	{name: "a dated ID", prices: "openai: {models: {m: {input_per_1m: 3, output_per_1m: 7}}}", model: "m-2026-08-06", usage: usage1000in500out, micro: 1000*3 + 500*7},
	{name: "a dated ID with a price of its own", prices: "openai: {models: {m: {input_per_1m: 3, output_per_1m: 7}, m-2026-08-06: {input_per_1m: 4, output_per_1m: 8}}}", model: "m-2026-08-06", usage: usage1000in500out, micro: 1000*4 + 500*8},
	{name: "an endpoint priced like another", prices: "maker: {models: {m: {input_per_1m: 3, output_per_1m: 7}}}\n  openai: {inherit: maker}", usage: usage1000in500out, micro: 1000*3 + 500*7},

	{name: "a prompt of exactly the length", prices: twoTiers, usage: usage1000in500out, micro: 1000*3 + 500*7},
	{name: "one token more", prices: twoTiers, usage: `{"prompt_tokens":1001,"completion_tokens":500}`, micro: 1001*5 + 500*11},
	{name: "one token more, all but one of them cached", prices: twoTiers, usage: `{"prompt_tokens":1001,"completion_tokens":500,"prompt_tokens_details":{"cached_tokens":1000}}`, micro: 1*5 + 1000*0.5 + 500*11},
	{name: "exactly the second length", prices: twoTiers, usage: `{"prompt_tokens":2000,"completion_tokens":500}`, micro: 2000*5 + 500*11},
	{name: "above the second length", prices: twoTiers, usage: `{"prompt_tokens":2001,"completion_tokens":500}`, micro: 2001*13 + 500*17},

	{name: "a cache read at its rate", prices: "openai: {models: {m: {input_per_1m: 3, output_per_1m: 7, cache_read_per_1m: 0.3}}}", usage: `{"prompt_tokens":1000,"completion_tokens":500,"prompt_tokens_details":{"cached_tokens":400}}`, micro: 600*3 + 400*0.3 + 500*7},
	{name: "a cache read without a rate", prices: "openai: {models: {m: {input_per_1m: 3, output_per_1m: 7}}}", usage: `{"prompt_tokens":1000,"completion_tokens":500,"prompt_tokens_details":{"cached_tokens":400}}`, micro: 1000*3 + 500*7, basis: PricingBasisCacheFalling},
	{name: "a cache write", prices: "openai: {models: {m: {input_per_1m: 3, output_per_1m: 7, cache_read_per_1m: 0.3, cache_write_per_1m: 4, cache_write_extended_per_1m: 6}}}", usage: `{"prompt_tokens":1000,"completion_tokens":500,"prompt_tokens_details":{"cached_tokens":100,"cache_write_tokens":400}}`, micro: 500*3 + 100*0.3 + 400*4 + 500*7},

	{name: "no usage in the answer", prices: "openai: {models: {m: {input_per_1m: 3, output_per_1m: 7}}}", micro: 500*3 + 500*7, basis: PricingBasisEstimateNoUsage},
	{name: "usage that cannot be", prices: "openai: {models: {m: {input_per_1m: 3, output_per_1m: 7}}}", usage: `{"prompt_tokens":-1000,"completion_tokens":500}`, micro: 500*3 + 500*7, basis: PricingBasisEstimateNoUsage},

	{name: "a model that is not listed", prices: "openai: {models: {other: {input_per_1m: 3, output_per_1m: 7}}}", refused: true},
	{name: "a provider that is not listed", prices: "other: {models: {m: {input_per_1m: 3, output_per_1m: 7}}}", refused: true},
	{name: "no models key", prices: "openai: {m: {input_per_1m: 3, output_per_1m: 7}}", refused: true},
	{name: "an empty models key", prices: "openai: {models: }", refused: true},
	{name: "misspelled prices", prices: "openai: {models: {m: {input: 3, output: 7}}}", refused: true},
	{name: "empty prices", prices: "openai: {models: {m: {input_per_1m: , output_per_1m: }}}", refused: true},
	{name: "a misspelled price of a dated ID", prices: "openai: {models: {m: {input_per_1m: 3, output_per_1m: 7}, m-2026-08-06: {input: 4, output: 8}}}", model: "m-2026-08-06", refused: true},
	{name: "a longer prompt without a price", prices: "openai: {models: {m: {input_per_1m: 3, output_per_1m: 7, prompt_tiers: [{above_input_tokens: 1000, input_per_1m: 5}]}}}", refused: true},
	{name: "an alias of an alias", prices: "maker: {models: {m: {input_per_1m: 3, output_per_1m: 7}}}\n  proxy: {inherit: maker}\n  openai: {inherit: proxy}", refused: true},
}

const (
	usage1000in500out = `{"prompt_tokens":1000,"completion_tokens":500}`
	twoTiers          = `openai: {models: {m: {input_per_1m: 3, output_per_1m: 7, cache_read_per_1m: 0.3, prompt_tiers: [{above_input_tokens: 1000, input_per_1m: 5, output_per_1m: 11, cache_read_per_1m: 0.5}, {above_input_tokens: 2000, input_per_1m: 13, output_per_1m: 17}]}}}`
)

// TestFinancialMatrix takes every row through the gateway and through a
// delegated request that a restarted Talon settles. A row without a price is
// refused before the provider is asked, and a free one is told from an unknown
// one on the signed record.
func TestFinancialMatrix(t *testing.T) {
	for _, tc := range financialMatrix {
		if tc.model == "" {
			tc.model = "m"
		}
		if tc.basis == "" {
			tc.basis = PricingBasisTable
		}
		table, err := pricing.Parse([]byte("version: \"1\"\nrevision: matrix\nproviders:\n  " + tc.prices + "\n"))
		require.NoError(t, err, tc.name)
		request := `{"model":"` + tc.model + `","messages":[{"role":"user","content":"hello"}]}`
		answer := `{"id":"c1","model":"` + tc.model + `","choices":[{"message":{"role":"assistant","content":"ok"}}]}`
		if tc.usage != "" {
			answer = strings.TrimSuffix(answer, "}") + `,"usage":` + tc.usage + `}`
		}
		settled := func(t *testing.T, store *evidence.Store, ev *evidence.Evidence) {
			t.Helper()
			ex := ev.Execution
			assert.InDelta(t, tc.micro/1e6, ex.Cost, 1e-15)
			assert.Equal(t, tc.basis, ex.PricingBasis)
			assert.Equal(t, tc.basis != PricingBasisEstimateNoUsage, ex.PricingKnown)
			assert.Equal(t, "matrix", ex.PricingRevision)
			assert.Equal(t, "USD", ex.Currency)
			assert.True(t, store.VerifyRecord(ev))
		}

		t.Run(tc.name+"/gateway", func(t *testing.T) {
			gw, store, _, h, up := newBudgetGateway(t, &PolicyOverride{PIIAction: "warn", MaxDailyCost: 100}, PricingTableEstimator(table))
			usePricing(gw, table)
			up.set(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(answer))
			})
			req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/proxy/openai/v1/chat/completions", strings.NewReader(request))
			req.Header.Set("Authorization", "Bearer "+sbTenantKeyA)
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			ev := lastGatewayEvidence(t, store, "tenant-a")
			if tc.refused {
				assert.Equal(t, http.StatusForbidden, rec.Code)
				assert.Contains(t, rec.Body.String(), CodePricingUnavailable)
				assert.Zero(t, up.calls.Load(), "nothing may be sent")
				assert.False(t, ev.Execution.PricingKnown, "unknown, not free")
				assert.Zero(t, agentSpendToday(t, store, "tenant-a", "coder-a"))
				return
			}
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			assert.EqualValues(t, 1, up.calls.Load())
			settled(t, store, ev)
			assert.InDelta(t, tc.micro/1e6, agentSpendToday(t, store, "tenant-a", "coder-a"), 1e-15, "the cap counts the recorded cost")
		})

		t.Run(tc.name+"/delegated", func(t *testing.T) {
			gw, store := setupDelegatedGatewayWith(t, "warn", nil, responseGoverned)
			usePricing(gw, table)
			dec := gw.EvaluateDelegated(context.Background(), delegatedReq(delegatedPrincipal(delegatedSubject), request))
			if tc.refused {
				assert.False(t, dec.Allowed)
				assert.Equal(t, CodePricingUnavailable, dec.Code)
				assert.Zero(t, pendingSettlements(t, gw))
				return
			}
			require.True(t, dec.Allowed, "%+v", dec)
			after := restartWith(t, store, pricingRevisionTable(t, "after-the-restart", "1000", "1000"))
			st := after.SettleDelegatedResponse(context.Background(), DelegatedResponseBody{Preflight: preflightFor(200, "application/json"), Mode: ResponseModeWholeBody, Body: []byte(answer)})
			require.False(t, st.Block, "%+v", st)
			records := recordsOfType(t, store, InvocationTypeGatewayResponse)
			require.Len(t, records, 1)
			settled(t, store, &records[0])
		})
	}
}
