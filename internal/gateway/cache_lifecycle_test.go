package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/pricing"
)

// Cache-write retention classes and the reported-cache fact from the
// provider's answer to the signed record and the receipt read (#584 G1–G3).
// Prices come from the production estimator over a table that declares the
// rates each case needs; every expected amount is computed by hand.

const cacheLifecyclePricing = `
version: "1"
revision: "test-584.1"
currency: USD
providers:
  openai:
    models:
      gpt-writes:
        input_per_1m: 2.00
        output_per_1m: 10.00
        cache_read_per_1m: 0.20
        cache_write_per_1m: 2.50
        cache_write_extended_per_1m: 5.00
      gpt-read-only:
        input_per_1m: 0.75
        output_per_1m: 4.50
        cache_read_per_1m: 0.075
      gpt-tiered:
        input_per_1m: 10.00
        output_per_1m: 45.00
        cache_read_per_1m: 1.00
        highest_prompt_tier: true
  anthropic:
    models:
      claude-classes:
        input_per_1m: 3.00
        output_per_1m: 15.00
        cache_read_per_1m: 0.30
        cache_write_per_1m: 3.75
        cache_write_extended_per_1m: 6.00
      claude-standard-only:
        input_per_1m: 3.00
        output_per_1m: 15.00
        cache_read_per_1m: 0.30
        cache_write_per_1m: 3.75
      claude-no-read-rate:
        input_per_1m: 3.00
        output_per_1m: 15.00
        cache_write_per_1m: 3.75
        cache_write_extended_per_1m: 6.00
`

func cacheLifecycleEstimator(t *testing.T) CostEstimator {
	t.Helper()
	path := filepath.Join(t.TempDir(), "models.yaml")
	require.NoError(t, os.WriteFile(path, []byte(cacheLifecyclePricing), 0o600))
	table, err := pricing.Load(path)
	require.NoError(t, err)
	return PricingTableEstimator(table)
}

func TestCacheLifecycle_FromProviderAnswerToReceipt(t *testing.T) {
	const (
		anthUsage = `{"input_tokens":1000,"output_tokens":100,"cache_read_input_tokens":10000,"cache_creation_input_tokens":3000,"cache_creation":{"ephemeral_5m_input_tokens":2000,"ephemeral_1h_input_tokens":1000}}`
		anthBody  = `{"id":"m","type":"message","role":"assistant","model":"%MODEL%","content":[{"type":"text","text":"ok"}],"usage":%USAGE%}`
		chatBody  = `{"id":"c","choices":[{"message":{"role":"assistant","content":"ok"}}],"usage":%USAGE%}`
	)
	anth := func(model, usage string) string {
		return strings.NewReplacer("%MODEL%", model, "%USAGE%", usage).Replace(anthBody)
	}
	anthReq := func(model string, stream bool) string {
		if stream {
			return `{"model":"` + model + `","max_tokens":50,"stream":true,"messages":[{"role":"user","content":"hi"}]}`
		}
		return `{"model":"` + model + `","max_tokens":50,"messages":[{"role":"user","content":"hi"}]}`
	}
	for _, tc := range []struct {
		name, provider, path, request, contentType, response string
		tokens                                               evidence.TokenUsage
		cost                                                 float64
		basis                                                string
		extendedRate                                         float64
		tiered                                               bool // the model's rates are its highest prompt-length tier
	}{
		{
			name: "anthropic: standard and extended writes at their rates", provider: "anthropic", path: "/v1/messages",
			request: anthReq("claude-classes", false), contentType: "application/json", response: anth("claude-classes", anthUsage),
			tokens: evidence.TokenUsage{Input: 1000, Output: 100, CacheRead: 10000, CacheWrite: 3000, CacheWriteExtended: 1000, CacheReported: true},
			cost:   (1000*3.00 + 10000*0.30 + 2000*3.75 + 1000*6.00 + 100*15.00) / 1e6, basis: PricingBasisTable, extendedRate: 6,
		},
		{
			name: "anthropic stream: the same classes from message_start", provider: "anthropic", path: "/v1/messages",
			request: anthReq("claude-classes", true), contentType: "text/event-stream",
			response: sseBody(`data: {"type":"message_start","message":{"id":"m","type":"message","role":"assistant","model":"claude-classes","usage":`+strings.Replace(anthUsage, `"output_tokens":100`, `"output_tokens":1`, 1)+`}}`,
				`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"ok"}}`,
				`data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":100}}`, `data: {"type":"message_stop"}`),
			tokens: evidence.TokenUsage{Input: 1000, Output: 100, CacheRead: 10000, CacheWrite: 3000, CacheWriteExtended: 1000, CacheReported: true},
			cost:   (1000*3.00 + 10000*0.30 + 2000*3.75 + 1000*6.00 + 100*15.00) / 1e6, basis: PricingBasisTable, extendedRate: 6,
		},
		{
			name: "anthropic: extended writes without an extended rate are an estimate at the standard rate", provider: "anthropic", path: "/v1/messages",
			request: anthReq("claude-standard-only", false), contentType: "application/json", response: anth("claude-standard-only", anthUsage),
			tokens: evidence.TokenUsage{Input: 1000, Output: 100, CacheRead: 10000, CacheWrite: 3000, CacheWriteExtended: 1000, CacheReported: true},
			cost:   (1000*3.00 + 10000*0.30 + 3000*3.75 + 100*15.00) / 1e6, basis: PricingBasisCacheWriteEstimate,
		},
		{
			name: "anthropic: a write without its classes is an estimate at the highest write rate", provider: "anthropic", path: "/v1/messages",
			request: anthReq("claude-classes", false), contentType: "application/json",
			response: anth("claude-classes", `{"input_tokens":1000,"output_tokens":100,"cache_read_input_tokens":10000,"cache_creation_input_tokens":3000}`),
			tokens:   evidence.TokenUsage{Input: 1000, Output: 100, CacheRead: 10000, CacheWrite: 3000, CacheIncomplete: true},
			cost:     (1000*3.00 + 10000*0.30 + 3000*6.00 + 100*15.00) / 1e6, basis: PricingBasisCacheWriteEstimate, extendedRate: 6,
		},
		{
			// Hand-computed: 1M read at the input rate (no read rate) is 3,
			// 1M written in an unknown class at the highest write rate is 6.
			name: "anthropic: a read at the input rate and a write estimate are both recorded", provider: "anthropic", path: "/v1/messages",
			request: anthReq("claude-no-read-rate", false), contentType: "application/json",
			response: anth("claude-no-read-rate", `{"input_tokens":0,"output_tokens":0,"cache_read_input_tokens":1000000,"cache_creation_input_tokens":1000000}`),
			tokens:   evidence.TokenUsage{CacheRead: 1000000, CacheWrite: 1000000, CacheIncomplete: true},
			cost:     9, basis: PricingBasisCacheFallingWriteEstimate, extendedRate: 6,
		},
		{
			name: "anthropic stream: a read without the write field is priced and is not a complete report", provider: "anthropic", path: "/v1/messages",
			request: anthReq("claude-classes", true), contentType: "text/event-stream",
			response: sseBody(`data: {"type":"message_start","message":{"id":"m","type":"message","role":"assistant","model":"claude-classes","usage":{"input_tokens":1000,"output_tokens":1,"cache_read_input_tokens":10000}}}`,
				`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"ok"}}`,
				`data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":100}}`, `data: {"type":"message_stop"}`),
			tokens: evidence.TokenUsage{Input: 1000, Output: 100, CacheRead: 10000, CacheIncomplete: true},
			cost:   (1000*3.00 + 10000*0.30 + 100*15.00) / 1e6, basis: PricingBasisTable, extendedRate: 6,
		},
		{
			name: "openai responses: a write without its classes is an estimate and not a complete report", provider: "openai", path: "/v1/responses",
			request: `{"model":"gpt-writes","input":"hi"}`, contentType: "application/json",
			response: `{"id":"r","object":"response","status":"completed","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"ok"}]}],"usage":{"input_tokens":12000,"output_tokens":20,"input_tokens_details":{"cached_tokens":4000,"cache_write_tokens":7000}}}`,
			tokens:   evidence.TokenUsage{Input: 1000, Output: 20, CacheRead: 4000, CacheWrite: 7000, CacheIncomplete: true},
			cost:     (1000*2.00 + 4000*0.20 + 7000*5.00 + 20*10.00) / 1e6, basis: PricingBasisCacheWriteEstimate, extendedRate: 5,
		},
		{
			name: "openai responses stream: read and write subsets leave the fresh input", provider: "openai", path: "/v1/responses",
			request: `{"model":"gpt-writes","stream":true,"input":"hi"}`, contentType: "text/event-stream",
			response: sseBody(`data: {"type":"response.output_text.delta","delta":"ok"}`,
				`data: {"type":"response.completed","response":{"usage":{"input_tokens":12000,"output_tokens":20,"input_tokens_details":{"cached_tokens":4000,"cache_write_tokens":7000,"cache_write_tokens_details":{"ttl_30m_tokens":5000,"ttl_12h_tokens":2000}}}}}`),
			tokens: evidence.TokenUsage{Input: 1000, Output: 20, CacheRead: 4000, CacheWrite: 7000, CacheWriteExtended: 2000, CacheReported: true},
			cost:   (1000*2.00 + 4000*0.20 + 5000*2.50 + 2000*5.00 + 20*10.00) / 1e6, basis: PricingBasisTable, extendedRate: 5,
		},
		{
			name: "openai chat: the write subset is a standard-class write", provider: "openai", path: "/v1/chat/completions",
			request: `{"model":"gpt-writes","messages":[{"role":"user","content":"hi"}]}`, contentType: "application/json",
			response: strings.Replace(chatBody, "%USAGE%", `{"prompt_tokens":12000,"completion_tokens":20,"prompt_tokens_details":{"cached_tokens":4000,"cache_write_tokens":7000}}`, 1),
			tokens:   evidence.TokenUsage{Input: 1000, Output: 20, CacheRead: 4000, CacheWrite: 7000, CacheReported: true},
			cost:     (1000*2.00 + 4000*0.20 + 7000*2.50 + 20*10.00) / 1e6, basis: PricingBasisTable, extendedRate: 5,
		},
		{
			name: "openai chat: a reported zero is a known count", provider: "openai", path: "/v1/chat/completions",
			request: `{"model":"gpt-writes","messages":[{"role":"user","content":"hi"}]}`, contentType: "application/json",
			response: strings.Replace(chatBody, "%USAGE%", `{"prompt_tokens":900,"completion_tokens":20,"prompt_tokens_details":{"cached_tokens":0,"cache_write_tokens":0}}`, 1),
			tokens:   evidence.TokenUsage{Input: 900, Output: 20, CacheReported: true},
			cost:     (900*2.00 + 20*10.00) / 1e6, basis: PricingBasisTable, extendedRate: 5,
		},
		// A read-only cache model (no write rate) needs no write count; a
		// model that charges writes does, and without it the report is not
		// complete: any write would be inside the fresh input.
		{
			name: "openai chat: a read-only cache model reports in full without a write count", provider: "openai", path: "/v1/chat/completions",
			request: `{"model":"gpt-read-only","messages":[{"role":"user","content":"hi"}]}`, contentType: "application/json",
			response: strings.Replace(chatBody, "%USAGE%", `{"prompt_tokens":5000,"completion_tokens":20,"prompt_tokens_details":{"cached_tokens":4000}}`, 1),
			tokens:   evidence.TokenUsage{Input: 1000, Output: 20, CacheRead: 4000, CacheReported: true},
			cost:     (1000*0.75 + 4000*0.075 + 20*4.50) / 1e6, basis: PricingBasisTable,
		},
		{
			name: "openai chat: a read-only cache model's reported zero is a known count", provider: "openai", path: "/v1/chat/completions",
			request: `{"model":"gpt-read-only","messages":[{"role":"user","content":"hi"}]}`, contentType: "application/json",
			response: strings.Replace(chatBody, "%USAGE%", `{"prompt_tokens":900,"completion_tokens":20,"prompt_tokens_details":{"cached_tokens":0}}`, 1),
			tokens:   evidence.TokenUsage{Input: 900, Output: 20, CacheReported: true},
			cost:     (900*0.75 + 20*4.50) / 1e6, basis: PricingBasisTable,
		},
		{
			name: "openai chat: a write-charged model without its write count is not a complete report", provider: "openai", path: "/v1/chat/completions",
			request: `{"model":"gpt-writes","messages":[{"role":"user","content":"hi"}]}`, contentType: "application/json",
			response: strings.Replace(chatBody, "%USAGE%", `{"prompt_tokens":5000,"completion_tokens":20,"prompt_tokens_details":{"cached_tokens":4000}}`, 1),
			tokens:   evidence.TokenUsage{Input: 1000, Output: 20, CacheRead: 4000, CacheIncomplete: true},
			cost:     (1000*2.00 + 4000*0.20 + 20*10.00) / 1e6, basis: PricingBasisTable, extendedRate: 5,
		},
		{
			name: "openai chat: a write-charged model's zero read without a write count is unknown, not zero", provider: "openai", path: "/v1/chat/completions",
			request: `{"model":"gpt-writes","messages":[{"role":"user","content":"hi"}]}`, contentType: "application/json",
			response: strings.Replace(chatBody, "%USAGE%", `{"prompt_tokens":900,"completion_tokens":20,"prompt_tokens_details":{"cached_tokens":0}}`, 1),
			tokens:   evidence.TokenUsage{Input: 900, Output: 20},
			cost:     (900*2.00 + 20*10.00) / 1e6, basis: PricingBasisTable, extendedRate: 5,
		},
		{
			name: "openai responses stream: a write-charged model without its write count is not a complete report", provider: "openai", path: "/v1/responses",
			request: `{"model":"gpt-writes","stream":true,"input":"hi"}`, contentType: "text/event-stream",
			response: sseBody(`data: {"type":"response.output_text.delta","delta":"ok"}`,
				`data: {"type":"response.completed","response":{"usage":{"input_tokens":5000,"output_tokens":20,"input_tokens_details":{"cached_tokens":4000}}}}`),
			tokens: evidence.TokenUsage{Input: 1000, Output: 20, CacheRead: 4000, CacheIncomplete: true},
			cost:   (1000*2.00 + 4000*0.20 + 20*10.00) / 1e6, basis: PricingBasisTable, extendedRate: 5,
		},
		{
			name: "openai chat: rates of the highest prompt-length tier are recorded as that", provider: "openai", path: "/v1/chat/completions",
			request: `{"model":"gpt-tiered","messages":[{"role":"user","content":"hi"}]}`, contentType: "application/json",
			response: strings.Replace(chatBody, "%USAGE%", `{"prompt_tokens":5000,"completion_tokens":100,"prompt_tokens_details":{"cached_tokens":4000}}`, 1),
			tokens:   evidence.TokenUsage{Input: 1000, Output: 100, CacheRead: 4000, CacheReported: true},
			cost:     (1000*10.00 + 4000*1.00 + 100*45.00) / 1e6, basis: PricingBasisTable, tiered: true,
		},
		{
			name: "openai chat: no cache fields leaves the cache count unknown", provider: "openai", path: "/v1/chat/completions",
			request: `{"model":"gpt-writes","messages":[{"role":"user","content":"hi"}]}`, contentType: "application/json",
			response: strings.Replace(chatBody, "%USAGE%", `{"prompt_tokens":900,"completion_tokens":20}`, 1),
			tokens:   evidence.TokenUsage{Input: 900, Output: 20},
			cost:     (900*2.00 + 20*10.00) / 1e6, basis: PricingBasisTable, extendedRate: 5,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, store, _, h, up := newBudgetGateway(t, &PolicyOverride{PIIAction: "warn", MaxDailyCost: 100}, cacheLifecycleEstimator(t))
			up.set(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", tc.contentType)
				_, _ = w.Write([]byte(tc.response))
			})
			req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/proxy/"+tc.provider+tc.path, strings.NewReader(tc.request))
			req.Header.Set("Authorization", "Bearer "+sbTenantKeyA)
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			require.Equal(t, int64(1), up.calls.Load())

			ev := lastGatewayEvidence(t, store, "tenant-a")
			require.True(t, store.VerifyRecord(ev))
			assert.Equal(t, tc.tokens, ev.Execution.Tokens)
			assert.InDelta(t, tc.cost, ev.Execution.Cost, 1e-12)
			assert.Equal(t, tc.basis, ev.Execution.PricingBasis)
			assert.True(t, ev.Execution.PricingKnown)
			require.NotNil(t, ev.Execution.PricingRates)
			assert.Equal(t, tc.extendedRate, ev.Execution.PricingRates.CacheWriteExtendedPer1M)
			assert.Equal(t, tc.tiered, ev.Execution.PricingRates.HighestPromptTier)
			assert.InDelta(t, tc.cost, agentSpendToday(t, store, "tenant-a", "coder-a"), 1e-12, "the budget sees the recorded cost")

			// The optional fields are absent from the signed JSON unless set,
			// so a record without them has the bytes it had before they existed.
			signed, err := json.Marshal(ev.Execution)
			require.NoError(t, err)
			assert.Equal(t, tc.tokens.CacheReported, strings.Contains(string(signed), `"cache_reported"`))
			assert.Equal(t, tc.tokens.CacheIncomplete, strings.Contains(string(signed), `"cache_incomplete"`))
			assert.False(t, tc.tokens.CacheReported && tc.tokens.CacheIncomplete, "a report is complete or it is not")
			assert.Equal(t, tc.tokens.CacheWriteExtended > 0, strings.Contains(string(signed), `"cache_write_extended"`))
			assert.Equal(t, tc.extendedRate > 0, strings.Contains(string(signed), `"cache_write_extended_per_1m"`))
			assert.Equal(t, tc.tiered, strings.Contains(string(signed), `"highest_prompt_tier"`))

			now := time.Now().UTC()
			groups, err := store.CostReceiptGroups(context.Background(), evidence.ReceiptScope{TenantID: "tenant-a", AgentID: "coder-a", From: now.Add(-time.Hour), To: now.Add(time.Hour)})
			require.NoError(t, err)
			var withUsage int
			for i := range groups {
				g := &groups[i]
				if !g.HasUsage {
					continue
				}
				withUsage++
				assert.Equal(t, int64(tc.tokens.CacheWrite), g.CacheWrite)
				assert.Equal(t, int64(tc.tokens.CacheWriteExtended), g.CacheWriteExtended)
				assert.Equal(t, tc.tokens.CacheReported, g.HasCacheCount,
					"a reported zero is a known cache count; absent telemetry and a partial report are not")
				assert.Equal(t, tc.basis, g.PricingBasis)
				assert.Equal(t, tc.tiered, g.HighestPromptTier)
				assert.InDelta(t, tc.cost, g.Cost, 1e-12)
			}
			assert.Equal(t, 1, withUsage)
		})
	}
}

// The delegated path parses the same usage blocks and signs the same facts
// on its settlement record: a reported zero is complete, a write whose
// retention class is unknown is priced and marked as a partial report, on
// the whole-body and the guarded-stream paths.
func TestCacheLifecycle_DelegatedSettlementCarriesTheFacts(t *testing.T) {
	const partial = `{"input_tokens":12000,"output_tokens":20,"input_tokens_details":{"cached_tokens":4000,"cache_write_tokens":7000}}`
	for _, tc := range []struct {
		name, usage string
		want        evidence.TokenUsage
	}{
		{"reported zero", `{"prompt_tokens":1000,"completion_tokens":30,"prompt_tokens_details":{"cached_tokens":0}}`, evidence.TokenUsage{Input: 1000, Output: 30, CacheReported: true}},
		{"no cache fields", `{"prompt_tokens":1000,"completion_tokens":30}`, evidence.TokenUsage{Input: 1000, Output: 30}},
		{"write in an unknown class", partial, evidence.TokenUsage{Input: 1000, Output: 20, CacheRead: 4000, CacheWrite: 7000, CacheIncomplete: true}},
		// A read-only cache model: its reads are a full report.
		{"read-only cache model, reads without a write count", `{"prompt_tokens":5000,"completion_tokens":30,"prompt_tokens_details":{"cached_tokens":4000}}`, evidence.TokenUsage{Input: 1000, Output: 30, CacheRead: 4000, CacheReported: true}},
		// The same block from a model that charges writes is not.
		{"write-charged model, reads without a write count", `{"prompt_tokens":5000,"completion_tokens":30,"prompt_tokens_details":{"cached_tokens":4000}}`, evidence.TokenUsage{Input: 1000, Output: 30, CacheRead: 4000, CacheIncomplete: true}},
	} {
		// Priced by a table: gpt-read-only has no write rate, gpt-writes
		// charges writes.
		model := "gpt-read-only"
		if strings.HasPrefix(tc.name, "write") {
			model = "gpt-writes"
		}
		request := strings.Replace(chatBody, `"gpt-4o-mini"`, `"`+model+`"`, 1)
		setup := func(t *testing.T, piiAction string) (*Gateway, *evidence.Store) {
			t.Helper()
			gw, store := setupDelegatedGatewayWith(t, piiAction, nil, responseGoverned)
			// The settlement is priced as its admission was: with the
			// pricing identity this process runs.
			gw.SetPricingProvenance(pricing.Provenance{Revision: "test-584.1", Digest: "sha256:test-584"})
			gw.costEstimate = cacheLifecycleEstimator(t)
			require.True(t, gw.EvaluateDelegated(context.Background(), delegatedReq(delegatedPrincipal(delegatedSubject), request)).Allowed)
			return gw, store
		}
		check := func(t *testing.T, store *evidence.Store) {
			t.Helper()
			settlements := recordsOfType(t, store, InvocationTypeGatewayResponse)
			require.Len(t, settlements, 1)
			require.True(t, store.VerifyRecord(&settlements[0]))
			assert.Equal(t, tc.want, settlements[0].Execution.Tokens)
			require.NotNil(t, settlements[0].Execution.PricingRates, "priced at the admission's rates")
			now := time.Now().UTC()
			groups, err := store.CostReceiptGroups(context.Background(), evidence.ReceiptScope{TenantID: settlements[0].TenantID, AgentID: settlements[0].AgentID, From: now.Add(-time.Hour), To: now.Add(time.Hour)})
			require.NoError(t, err)
			var withUsage int
			for i := range groups {
				if groups[i].HasUsage {
					withUsage += groups[i].Records
					assert.Equal(t, tc.want.CacheReported, groups[i].HasCacheCount)
				}
			}
			assert.Equal(t, 1, withUsage)
		}
		t.Run(tc.name+"/whole body", func(t *testing.T) {
			gw, store := setup(t, "warn")
			body := `{"id":"c","model":"` + model + `","choices":[{"message":{"role":"assistant","content":"ok"}}],"usage":` + tc.usage + `}`
			st := gw.SettleDelegatedResponse(context.Background(), DelegatedResponseBody{Preflight: preflightFor(200, "application/json"), Mode: ResponseModeWholeBody, Body: []byte(body)})
			require.False(t, st.Block)
			check(t, store)
		})
		t.Run(tc.name+"/guarded stream", func(t *testing.T) {
			gw, store := setup(t, "redact")
			stream := sseBody(`data: {"id":"c","object":"chat.completion.chunk","model":"`+model+`","choices":[{"index":0,"delta":{"content":"ok"}}]}`,
				`data: {"id":"c","object":"chat.completion.chunk","model":"`+model+`","choices":[],"usage":`+tc.usage+`}`, `data: [DONE]`)
			pf := preflightFor(200, "text/event-stream")
			pf.BodyInspectable = false
			require.Equal(t, ResponseModeStreamGuarded, gw.PlanDelegatedResponse(context.Background(), pf).Mode)
			guard, refused := gw.GuardDelegatedStream(context.Background(), pf)
			require.Nil(t, refused)
			require.False(t, guard.Inspect(context.Background(), []byte(stream)).Block)
			st := gw.SettleDelegatedResponse(context.Background(), DelegatedResponseBody{Preflight: pf, Mode: ResponseModeStreamGuarded, Body: []byte(stream), BytesSeen: int64(len(stream)), CaptureCap: 1 << 20, Guard: guard.Summary()})
			require.False(t, st.Block)
			check(t, store)
		})
	}
}

// The flat admission estimate prices its 500 input tokens at the model's
// highest input-side rate, so a model that charges for cache writes is not
// admitted against the input rate alone (#584, D92). Hand-computed per
// model; the cap case counts the provider's calls.
func TestAdmissionEstimate_InputSideAtTheHighestInputRate(t *testing.T) {
	for _, tc := range []struct {
		name, provider, path, model string
		want, inputRateOnly         float64
	}{
		{"extended write rate is the highest", "anthropic", "/v1/messages", "claude-classes", (500*6.00 + 500*15.00) / 1e6, (500*3.00 + 500*15.00) / 1e6},
		{"standard write rate when no extended rate is declared", "anthropic", "/v1/messages", "claude-standard-only", (500*3.75 + 500*15.00) / 1e6, (500*3.00 + 500*15.00) / 1e6},
		{"no write rate: the input rate, as before", "openai", "/v1/chat/completions", "gpt-tiered", (500*10.00 + 500*45.00) / 1e6, (500*10.00 + 500*45.00) / 1e6},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := func(h http.Handler) *httptest.ResponseRecorder {
				body := `{"model":"` + tc.model + `","max_tokens":50,"messages":[{"role":"user","content":"hi"}]}`
				req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/proxy/"+tc.provider+tc.path, strings.NewReader(body))
				req.Header.Set("Authorization", "Bearer "+sbTenantKeyA)
				req.Header.Set("Content-Type", "application/json")
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				return rec
			}
			// The provider answers without usage: the estimate is what is booked.
			noUsage := func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"id":"m","type":"message","role":"assistant","content":[{"type":"text","text":"ok"}],"choices":[{"message":{"role":"assistant","content":"ok"}}]}`))
			}
			gw, store, _, h, up := newBudgetGateway(t, &PolicyOverride{PIIAction: "warn", MaxDailyCost: 100}, cacheLifecycleEstimator(t))
			up.set(noUsage)
			assert.InDelta(t, tc.want, gw.admissionEstimate(tc.provider, tc.model).Amount, 1e-12)
			require.Equal(t, http.StatusOK, request(h).Code)
			ev := lastGatewayEvidence(t, store, "tenant-a")
			assert.InDelta(t, tc.want, ev.Execution.EstimatedCost, 1e-12)
			assert.InDelta(t, tc.want, ev.Execution.Cost, 1e-12, "no usage reported: the estimate is booked")
			assert.Equal(t, evidence.TokenUsage{}, ev.Execution.Tokens)

			if tc.want == tc.inputRateOnly {
				return
			}
			// A cap between the two estimates: the input rate alone would
			// have admitted the request; it is refused before the provider.
			_, _, _, capped, cappedUp := newBudgetGateway(t, &PolicyOverride{PIIAction: "warn", MaxDailyCost: (tc.want + tc.inputRateOnly) / 2}, cacheLifecycleEstimator(t))
			cappedUp.set(noUsage)
			rec := request(capped)
			assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
			assert.Contains(t, rec.Body.String(), "budget_exceeded")
			assert.Zero(t, cappedUp.calls.Load(), "refused before dispatch")
		})
	}
}

// The settlement ledger stores the extended rate only when the admission's
// pricing declared one; a row written before the rate existed has none and
// settles extended writes as an estimate at its standard rate (#584).
func TestLedgerRates_ExtendedWriteRateIsOptional(t *testing.T) {
	old, corrupt := parseLedgerRates(`{"InputPer1M":3,"OutputPer1M":15,"CacheReadPer1M":0.3,"CacheWritePer1M":3.75}`)
	require.False(t, corrupt)
	assert.Equal(t, pricing.ModelPricing{InputPer1M: 3, OutputPer1M: 15, CacheReadPer1M: 0.3, CacheWritePer1M: 3.75}, *old)
	assert.NotContains(t, ratesJSON(old), "CacheWriteExtendedPer1M", "a table without the rate stores what it stored before")

	with := pricing.ModelPricing{InputPer1M: 3, OutputPer1M: 15, CacheReadPer1M: 0.3, CacheWritePer1M: 3.75, CacheWriteExtendedPer1M: 6}
	got, corrupt := parseLedgerRates(ratesJSON(&with))
	require.False(t, corrupt)
	assert.Equal(t, with, *got, "round trip")

	for _, raw := range []string{
		`{"InputPer1M":3,"OutputPer1M":15,"CacheReadPer1M":0.3,"CacheWritePer1M":3.75,"CacheWriteExtendedPer1M":-1}`,
		`{"InputPer1M":3,"OutputPer1M":15,"CacheReadPer1M":0.3,"CacheWritePer1M":3.75,"CacheWriteExtendedPer1M":"6"}`,
	} {
		m, corrupt := parseLedgerRates(raw)
		assert.Nil(t, m, raw)
		assert.True(t, corrupt, raw)
	}

	// A response settled after a restart with other pricing is priced with
	// the rates its admission recorded.
	gw, _, _, _, _ := newBudgetGateway(t, nil, cacheLifecycleEstimator(t))
	usage := Usage{Input: 1000, CacheRead: 10000, CacheWrite: 3000, CacheWriteExtended: 1000, Output: 100}
	row := &settlementRow{model: "claude-classes", estimate: 0.01, pricingDigest: "sha256:another-table", pricingCurrency: "USD", pricingRates: old}
	settled := gw.settlementCost(row, "anthropic", "claude-classes", usage)
	assert.InDelta(t, (1000*3.00+10000*0.30+3000*3.75+100*15.00)/1e6, settled.cost.Amount, 1e-12)
	assert.Equal(t, PricingBasisCacheWriteEstimate, settled.cost.PricingBasis, "the admission's pricing had no extended rate")

	// Rates that are a model's highest prompt-length tier say so across a
	// restart: the ledger stores the statement only when it is made.
	tiered := pricing.ModelPricing{InputPer1M: 10, OutputPer1M: 45, CacheReadPer1M: 1, HighestPromptTier: true}
	assert.Contains(t, ratesJSON(&tiered), `"HighestPromptTier":true`)
	assert.NotContains(t, ratesJSON(&with), "HighestPromptTier")
	got, corrupt = parseLedgerRates(ratesJSON(&tiered))
	require.False(t, corrupt)
	assert.Equal(t, tiered, *got, "round trip")
	row.pricingRates = got
	settled = gw.settlementCost(row, "anthropic", "claude-classes", Usage{Input: 1000, Output: 100})
	assert.InDelta(t, (1000*10.00+100*45.00)/1e6, settled.cost.Amount, 1e-12)
	require.NotNil(t, settled.cost.Rates)
	assert.True(t, settled.cost.Rates.HighestPromptTier, "the settlement record states the estimate")

	// A delegated settlement with both qualifications records both: the
	// read at the input rate (3) and the unknown-class write at the highest
	// write rate (6).
	row.pricingRates = &pricing.ModelPricing{InputPer1M: 3, OutputPer1M: 15, CacheWritePer1M: 3.75, CacheWriteExtendedPer1M: 6}
	settled = gw.settlementCost(row, "anthropic", "claude-classes", Usage{CacheRead: 1000000, CacheWrite: 1000000, WriteClassUnknown: true})
	assert.InDelta(t, 9.0, settled.cost.Amount, 1e-12)
	assert.Equal(t, PricingBasisCacheFallingWriteEstimate, settled.cost.PricingBasis)

	row.pricingRates = &with
	settled = gw.settlementCost(row, "anthropic", "claude-classes", usage)
	assert.InDelta(t, (1000*3.00+10000*0.30+2000*3.75+1000*6.00+100*15.00)/1e6, settled.cost.Amount, 1e-12)
	assert.Equal(t, PricingBasisTable, settled.cost.PricingBasis)
}
