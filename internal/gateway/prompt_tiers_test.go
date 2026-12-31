package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/pricing"
)

// Models priced by prompt length (#760), from the provider's answer to the
// signed record: the tier is the one of the tokens the provider reports, the
// record carries the rates that were used, and the amount follows from the two.
// Lengths and rates are made up, and every expected amount is computed by hand.
const promptTierPricing = `
version: "1"
revision: "test-760.1"
currency: USD
providers:
  openai:
    models:
      gpt-long:
        input_per_1m: 2
        output_per_1m: 10
        cache_read_per_1m: 0.2
        cache_write_per_1m: 2.5
        prompt_tiers:
          - {above_input_tokens: 10000, input_per_1m: 4, output_per_1m: 15, cache_read_per_1m: 0.4, cache_write_per_1m: 5}
          - {above_input_tokens: 50000, input_per_1m: 9, output_per_1m: 31, cache_read_per_1m: 0.7, cache_write_per_1m: 11}
  anthropic:
    models:
      claude-long:
        input_per_1m: 1
        output_per_1m: 5
        cache_read_per_1m: 0.1
        cache_write_per_1m: 1.25
        cache_write_extended_per_1m: 2
        prompt_tiers:
          - {above_input_tokens: 10000, input_per_1m: 6, output_per_1m: 23, cache_read_per_1m: 0.6, cache_write_per_1m: 7, cache_write_extended_per_1m: 13}
`

func promptTierTable(t *testing.T) *pricing.PricingTable {
	t.Helper()
	table, err := pricing.Parse([]byte(promptTierPricing))
	require.NoError(t, err)
	require.Empty(t, table.Problems())
	return table
}

func TestPromptTiers_SettledAtTheRatesOfTheReportedPrompt(t *testing.T) {
	short, long, longest := evidence.PricingRates{InputPer1M: 2, OutputPer1M: 10, CacheReadPer1M: 0.2, CacheWritePer1M: 2.5},
		evidence.PricingRates{InputPer1M: 4, OutputPer1M: 15, CacheReadPer1M: 0.4, CacheWritePer1M: 5},
		evidence.PricingRates{InputPer1M: 9, OutputPer1M: 31, CacheReadPer1M: 0.7, CacheWritePer1M: 11}
	claudeShort, claudeLong := evidence.PricingRates{InputPer1M: 1, OutputPer1M: 5, CacheReadPer1M: 0.1, CacheWritePer1M: 1.25, CacheWriteExtendedPer1M: 2},
		evidence.PricingRates{InputPer1M: 6, OutputPer1M: 23, CacheReadPer1M: 0.6, CacheWritePer1M: 7, CacheWriteExtendedPer1M: 13}

	chat := func(prompt, cached, out int) (path, request, contentType, answer string) {
		return "openai/v1/chat/completions", `{"model":"gpt-long","messages":[{"role":"user","content":"hi"}]}`, "application/json",
			fmt.Sprintf(`{"id":"c","choices":[{"message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":%d,"completion_tokens":%d,"prompt_tokens_details":{"cached_tokens":%d,"cache_write_tokens":0}}}`, prompt, out, cached)
	}
	responses := func(prompt, cached, out int) (path, request, contentType, answer string) {
		return "openai/v1/responses", `{"model":"gpt-long","stream":true,"input":"hi"}`, "text/event-stream",
			sseBody(`data: {"type":"response.output_text.delta","delta":"ok"}`,
				fmt.Sprintf(`data: {"type":"response.completed","response":{"usage":{"input_tokens":%d,"output_tokens":%d,"input_tokens_details":{"cached_tokens":%d,"cache_write_tokens":0}}}}`, prompt, out, cached))
	}
	messages := func(usage string) (path, request, contentType, answer string) {
		return "anthropic/v1/messages", `{"model":"claude-long","max_tokens":50,"messages":[{"role":"user","content":"hi"}]}`, "application/json",
			`{"id":"m","type":"message","role":"assistant","model":"claude-long","content":[{"type":"text","text":"ok"}],"usage":` + usage + `}`
	}
	type exchange struct{ path, request, contentType, answer string }
	of := func(path, request, contentType, answer string) exchange {
		return exchange{path, request, contentType, answer}
	}
	// One run of the model as Anthropic lists it.
	turn := func(in, read, out int) string {
		return fmt.Sprintf(`{"type":"message","model":"claude-long","input_tokens":%d,"output_tokens":%d,"cache_read_input_tokens":%d,"cache_creation_input_tokens":0}`, in, out, read)
	}

	for _, tc := range []struct {
		name  string
		x     exchange
		micro float64
		rates *evidence.PricingRates // nil: no one set of rates gives the amount
	}{
		{"exactly the first length", of(chat(10000, 0, 100)), 10000*2 + 100*10, &short},
		{"one token more", of(chat(10001, 0, 100)), 10001*4 + 100*15, &long},
		{"cached tokens count", of(chat(10001, 9000, 100)), 1001*4 + 9000*0.4 + 100*15, &long},
		{"exactly the second length", of(chat(50000, 0, 100)), 50000*4 + 100*15, &long},
		{"above the second length", of(chat(50001, 0, 100)), 50001*9 + 100*31, &longest},
		{"output does not count", of(chat(100, 0, 60000)), 100*2 + 60000*10, &short},
		{"a stream, exactly the length", of(responses(10000, 4000, 100)), 6000*2 + 4000*0.2 + 100*10, &short},
		{"a stream, one token more", of(responses(10001, 4000, 100)), 6001*4 + 4000*0.4 + 100*15, &long},
		{
			"a provider that reports cached tokens beside the input, exactly the length",
			of(messages(`{"input_tokens":1000,"output_tokens":100,"cache_read_input_tokens":6000,"cache_creation_input_tokens":3000,"cache_creation":{"ephemeral_5m_input_tokens":2000,"ephemeral_1h_input_tokens":1000}}`)),
			1000*1 + 6000*0.1 + 2000*1.25 + 1000*2 + 100*5, &claudeShort,
		},
		{
			"and one token more",
			of(messages(`{"input_tokens":1001,"output_tokens":100,"cache_read_input_tokens":6000,"cache_creation_input_tokens":3000,"cache_creation":{"ephemeral_5m_input_tokens":2000,"ephemeral_1h_input_tokens":1000}}`)),
			1001*6 + 6000*0.6 + 2000*7 + 1000*13 + 100*23, &claudeLong,
		},
		// The counts of an answer that took several runs of the model are sums,
		// longer than any prompt that was sent. Each run is a prompt.
		{
			"two runs, each a short prompt",
			of(messages(`{"input_tokens":2000,"output_tokens":100,"cache_read_input_tokens":14000,"cache_creation_input_tokens":0,"iterations":[` + turn(1000, 6000, 40) + `,` + turn(1000, 8000, 60) + `]}`)),
			2000*1 + 14000*0.1 + 100*5, &claudeShort,
		},
		{
			"two runs, the second a long prompt",
			of(messages(`{"input_tokens":2000,"output_tokens":100,"cache_read_input_tokens":17000,"cache_creation_input_tokens":0,"iterations":[` + turn(1000, 6000, 40) + `,` + turn(1000, 11000, 60) + `]}`)),
			1000*1 + 6000*0.1 + 40*5 + 1000*6 + 11000*0.6 + 60*23, nil,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, store, _, h, up := newBudgetGateway(t, &PolicyOverride{PIIAction: "warn", MaxDailyCost: 100}, PricingTableEstimator(promptTierTable(t)))
			up.set(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", tc.x.contentType)
				_, _ = w.Write([]byte(tc.x.answer))
			})
			req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/proxy/"+tc.x.path, strings.NewReader(tc.x.request))
			req.Header.Set("Authorization", "Bearer "+sbTenantKeyA)
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			require.Equal(t, int64(1), up.calls.Load())

			ev := lastGatewayEvidence(t, store, "tenant-a")
			require.True(t, store.VerifyRecord(ev))
			assert.InDelta(t, tc.micro/1e6, ev.Execution.Cost, 1e-12)
			assert.True(t, ev.Execution.PricingKnown)
			assert.Equal(t, PricingBasisTable, ev.Execution.PricingBasis)
			assert.InDelta(t, tc.micro/1e6, agentSpendToday(t, store, "tenant-a", "coder-a"), 1e-12, "the budget sees the recorded cost")
			assert.Equal(t, tc.rates, ev.Execution.PricingRates)
			signed, err := json.Marshal(ev.Execution)
			require.NoError(t, err)
			assert.NotContains(t, string(signed), "tier", "the record states the rates that were used, not the price list")
			if tc.rates == nil {
				return
			}
			// Someone who has only the record gets the same amount.
			tk, r := ev.Execution.Tokens, ev.Execution.PricingRates
			assert.InDelta(t, ev.Execution.Cost, (float64(tk.Input)*r.InputPer1M+float64(tk.CacheRead)*r.CacheReadPer1M+
				float64(tk.CacheWrite-tk.CacheWriteExtended)*r.CacheWritePer1M+float64(tk.CacheWriteExtended)*r.CacheWriteExtendedPer1M+
				float64(tk.Output)*r.OutputPer1M)/1e6, 1e-12)
		})
	}
}

// Counts of runs that do not add up to the answer's say nothing about it: the
// answer is priced as one prompt, which never lowers the amount.
func TestPromptTiers_RunsThatDoNotAddUpAreNotUsed(t *testing.T) {
	price := func(model string, usage Usage) CostResult {
		return PricingTableEstimator(promptTierTable(t))("anthropic", model, usage)
	}
	u := &TokenUsage{Input: 12000, Output: 100}
	u.answer.turns = []Usage{{Input: 6000, Output: 50}, {Input: 5000, Output: 50}}
	got := usageCost("claude-long", "claude-long", u, price)
	assert.InDelta(t, (12000*6.0+100*23)/1e6, got.Amount, 1e-12)
	u.answer.turns[1].Input = 6000
	got = usageCost("claude-long", "claude-long", u, price)
	assert.InDelta(t, (12000*1.0+100*5)/1e6, got.Amount, 1e-12)
}

// The admission estimate is of a short prompt. It bounds nothing: a long
// prompt is admitted on it, and costs what it costs.
func TestPromptTiers_AdmissionIsAnEstimateOfAShortPrompt(t *testing.T) {
	gw, store, _, h, up := newBudgetGateway(t, &PolicyOverride{PIIAction: "warn", MaxDailyCost: 0.01}, PricingTableEstimator(promptTierTable(t)))
	const estimate = (500*2.5 + 500*10) / 1e6 // the write rate is the highest input-side rate
	assert.InDelta(t, estimate, gw.admissionEstimate("openai", "gpt-long").Amount, 1e-12)
	up.set(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"c","choices":[{"message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":60000,"completion_tokens":100}}`))
	})
	send := func() *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/proxy/openai/v1/chat/completions", strings.NewReader(`{"model":"gpt-long","messages":[{"role":"user","content":"hi"}]}`))
		req.Header.Set("Authorization", "Bearer "+sbTenantKeyA)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	require.Equal(t, http.StatusOK, send().Code)
	ev := lastGatewayEvidence(t, store, "tenant-a")
	assert.InDelta(t, estimate, ev.Execution.EstimatedCost, 1e-12)
	assert.InDelta(t, (60000*9.0+100*31)/1e6, ev.Execution.Cost, 1e-12)

	// The actual amount counts from then on: the next request is refused.
	rec := send()
	assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Equal(t, int64(1), up.calls.Load(), "refused before the provider is called")
}

// A delegated request is admitted before the length of its prompt is known and
// may be settled by a restarted Talon with other prices. The ledger keeps the
// rates of every length, so the settlement picks the tier of the price list
// that admitted the request.
func TestPromptTiers_DelegatedSettlementPicksTheTierAcrossARestart(t *testing.T) {
	tiered, err := pricing.Parse([]byte("version: \"1\"\nrevision: rev-a\nproviders:\n  openai:\n    models:\n      gpt-4o-mini: {input_per_1m: 1, output_per_1m: 2, prompt_tiers: [{above_input_tokens: 1000, input_per_1m: 5, output_per_1m: 7, cache_read_per_1m: 0.5}, {above_input_tokens: 9000, input_per_1m: 11, output_per_1m: 13}]}\n"))
	require.NoError(t, err)
	other := pricingRevisionTable(t, "rev-b", "100", "200")
	for _, tc := range []struct {
		name           string
		prompt, cached int
		micro          float64
		rates          evidence.PricingRates
	}{
		{"exactly the length", 1000, 0, 1000*1 + 500*2, evidence.PricingRates{InputPer1M: 1, OutputPer1M: 2}},
		{"one token more", 1001, 0, 1001*5 + 500*7, evidence.PricingRates{InputPer1M: 5, OutputPer1M: 7, CacheReadPer1M: 0.5}},
		{"with cached tokens", 1001, 1000, 1*5 + 1000*0.5 + 500*7, evidence.PricingRates{InputPer1M: 5, OutputPer1M: 7, CacheReadPer1M: 0.5}},
		{"the longest", 9001, 0, 9001*11 + 500*13, evidence.PricingRates{InputPer1M: 11, OutputPer1M: 13}},
	} {
		body := fmt.Sprintf(`{"id":"c1","model":"gpt-4o-mini","choices":[{"message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":%d,"completion_tokens":500,"prompt_tokens_details":{"cached_tokens":%d}}}`, tc.prompt, tc.cached)
		for after, table := range map[string]*pricing.PricingTable{"the same prices": tiered, "other prices": other} {
			t.Run(tc.name+"/"+after, func(t *testing.T) {
				store := admitUnder(t, tiered)
				gw := restartWith(t, store, table)
				settle := func() DelegatedSettlement {
					return gw.SettleDelegatedResponse(context.Background(), DelegatedResponseBody{Preflight: preflightFor(200, "application/json"), Mode: ResponseModeWholeBody, Body: []byte(body)})
				}
				st := settle()
				require.False(t, st.Block, "%+v", st)
				assert.InDelta(t, tc.micro/1e6, st.Cost, 1e-12)
				settle() // the proxy asks again: nothing is counted twice

				settled := recordsOfType(t, store, InvocationTypeGatewayResponse)
				require.Len(t, settled, 1)
				ex := settled[0].Execution
				assert.InDelta(t, tc.micro/1e6, ex.Cost, 1e-12)
				assert.Equal(t, "rev-a", ex.PricingRevision)
				require.NotNil(t, ex.PricingRates)
				assert.Equal(t, tc.rates, *ex.PricingRates)
				assert.True(t, store.VerifyRecord(&settled[0]))
			})
		}
	}
}

// What the ledger stores for a model priced by length, and what it refuses to
// price with.
func TestPromptTiers_LedgerKeepsEveryTierOrPricesNothing(t *testing.T) {
	m := pricing.ModelPricing{InputPer1M: 1, OutputPer1M: 2, PromptTiers: []pricing.PromptTier{
		{AboveInputTokens: 1000, InputPer1M: 5, OutputPer1M: 7, CacheReadPer1M: 0.5, CacheWritePer1M: 6, CacheWriteExtendedPer1M: 8},
		{AboveInputTokens: 9000, InputPer1M: 11, OutputPer1M: 13},
	}}
	got, corrupt := parseLedgerRates(ratesJSON(&m))
	require.False(t, corrupt)
	assert.Equal(t, m, *got, "round trip")
	flat := pricing.ModelPricing{InputPer1M: 1, OutputPer1M: 2}
	assert.Equal(t, `{"InputPer1M":1,"OutputPer1M":2,"CacheReadPer1M":0,"CacheWritePer1M":0}`, ratesJSON(&flat), "a model with one price is stored as before")

	const tier = `{"AboveInputTokens":1000,"InputPer1M":5,"OutputPer1M":7,"CacheReadPer1M":0,"CacheWritePer1M":0,"CacheWriteExtendedPer1M":0}`
	ledger := func(tiers string) string {
		return `{"InputPer1M":1,"OutputPer1M":2,"CacheReadPer1M":0,"CacheWritePer1M":0,"PromptTiers":` + tiers + `}`
	}
	_, corrupt = parseLedgerRates(ledger("[" + tier + "]"))
	require.False(t, corrupt)
	for name, tiers := range map[string]string{
		"no length":               "[" + strings.Replace(tier, `"AboveInputTokens":1000,`, "", 1) + "]",
		"length zero":             "[" + strings.Replace(tier, `:1000,`, ":0,", 1) + "]",
		"a missing rate":          "[" + strings.Replace(tier, `"OutputPer1M":7,`, "", 1) + "]",
		"a null rate":             "[" + strings.Replace(tier, `"OutputPer1M":7`, `"OutputPer1M":null`, 1) + "]",
		"a negative rate":         "[" + strings.Replace(tier, `"OutputPer1M":7`, `"OutputPer1M":-7`, 1) + "]",
		"a rate that is a string": "[" + strings.Replace(tier, `"OutputPer1M":7`, `"OutputPer1M":"7"`, 1) + "]",
		"the same length twice":   "[" + tier + "," + tier + "]",
		"not a list":              tier,
	} {
		m, corrupt := parseLedgerRates(ledger(tiers))
		assert.True(t, corrupt, name)
		assert.Nil(t, m, name)
	}

	// A corrupt row books the admission estimate and says so.
	gw, _, _, _, _ := newBudgetGateway(t, nil, PricingTableEstimator(promptTierTable(t)))
	row := &settlementRow{model: "gpt-long", estimate: 0.01, pricingDigest: "sha256:another-table", pricingCurrency: "USD", pricingRatesCorrupt: true}
	settled := gw.settlementCost(row, "openai", "gpt-long", Usage{Input: 60000, Output: 100})
	assert.InDelta(t, 0.01, settled.cost.Amount, 1e-12)
	assert.False(t, settled.cost.PricingKnown)
	assert.Equal(t, PricingBasisPricingUnrecovered, settled.cost.PricingBasis)
}
