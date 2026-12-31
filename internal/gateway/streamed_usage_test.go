package gateway

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/evidence"
)

// The counts of Anthropic's message_delta are cumulative. A server tool sends
// the grown conversation to the model again, so message_start has only the
// first prompt of such an answer (platform.claude.com, "Streaming messages":
// the web search example starts with 2,679 input tokens and ends with 10,682).
func TestStreamedUsage_TheLastCountsAreThoseOfTheAnswer(t *testing.T) {
	short := &evidence.PricingRates{InputPer1M: 1, OutputPer1M: 5, CacheReadPer1M: 0.1, CacheWritePer1M: 1.25, CacheWriteExtendedPer1M: 2}
	long := &evidence.PricingRates{InputPer1M: 6, OutputPer1M: 23, CacheReadPer1M: 0.6, CacheWritePer1M: 7, CacheWriteExtendedPer1M: 13}
	run := func(in, read, write, extended, out int) string {
		return fmt.Sprintf(`{"type":"message","model":"claude-long","input_tokens":%d,"output_tokens":%d,"cache_read_input_tokens":%d,"cache_creation_input_tokens":%d,"cache_creation":{"ephemeral_5m_input_tokens":%d,"ephemeral_1h_input_tokens":%d}}`,
			in, out, read, write, write-extended, extended)
	}
	const written = `{"input_tokens":1000,"output_tokens":3,"cache_read_input_tokens":0,"cache_creation_input_tokens":2000,"cache_creation":{"ephemeral_5m_input_tokens":500,"ephemeral_1h_input_tokens":1500}}`

	const writtenMicro = 1000*1 + 500*1.25 + 1500*2 + 100*5
	writtenTokens := evidence.TokenUsage{Input: 1000, Output: 100, CacheWrite: 2000, CacheWriteExtended: 1500}

	for _, tc := range []struct {
		name       string
		start, end string
		micro      float64
		rates      *evidence.PricingRates // nil: no one set of rates gives the amount
		tokens     evidence.TokenUsage
		basis      string // "" is the price list
	}{
		{
			name:  "an ordinary answer: the end has only the output",
			start: `{"input_tokens":1000,"output_tokens":1,"cache_read_input_tokens":0,"cache_creation_input_tokens":0}`, end: `{"output_tokens":100}`,
			micro: 1000*1 + 100*5, rates: short, tokens: evidence.TokenUsage{Input: 1000, Output: 100},
		},
		{
			name:  "a server tool: the end has every prompt",
			start: `{"input_tokens":2679,"output_tokens":3,"cache_read_input_tokens":0,"cache_creation_input_tokens":0}`,
			end:   `{"input_tokens":10682,"output_tokens":510,"cache_read_input_tokens":0,"cache_creation_input_tokens":0,"server_tool_use":{"web_search_requests":1}}`,
			micro: 10682*6 + 510*23, rates: long, tokens: evidence.TokenUsage{Input: 10682, Output: 510},
		},
		{
			name:  "with the runs listed, each is priced as its own prompt",
			start: `{"input_tokens":6000,"output_tokens":3,"cache_read_input_tokens":0,"cache_creation_input_tokens":0}`,
			end:   `{"input_tokens":19000,"output_tokens":100,"cache_read_input_tokens":0,"cache_creation_input_tokens":0,"iterations":[` + run(6000, 0, 0, 0, 40) + `,` + run(13000, 0, 0, 0, 60) + `]}`,
			micro: 6000*1 + 40*5 + 13000*6 + 60*23, tokens: evidence.TokenUsage{Input: 19000, Output: 100},
		},
		{
			name:  "runs listed beside an output count only",
			start: `{"input_tokens":6000,"output_tokens":3,"cache_read_input_tokens":0,"cache_creation_input_tokens":0}`,
			end:   `{"output_tokens":100,"iterations":[` + run(6000, 0, 0, 0, 40) + `,` + run(13000, 0, 0, 0, 60) + `]}`,
			micro: 6000*1 + 40*5 + 13000*6 + 60*23, tokens: evidence.TokenUsage{Input: 19000, Output: 100},
		},
		{
			name:  "the class of a cache write is only at the start",
			start: written, end: `{"input_tokens":1000,"output_tokens":100,"cache_read_input_tokens":0,"cache_creation_input_tokens":2000}`,
			micro: 1000*1 + 500*1.25 + 1500*2 + 100*5, rates: short,
			tokens: evidence.TokenUsage{Input: 1000, Output: 100, CacheWrite: 2000, CacheWriteExtended: 1500},
		},
		{
			name:  "more was written, and the runs say in which class",
			start: written,
			end:   `{"input_tokens":2000,"output_tokens":100,"cache_read_input_tokens":2000,"cache_creation_input_tokens":3000,"iterations":[` + run(1000, 0, 2000, 1500, 40) + `,` + run(1000, 2000, 1000, 1000, 60) + `]}`,
			micro: 2000*1 + 2000*0.1 + 500*1.25 + 2500*2 + 100*5, rates: short,
			tokens: evidence.TokenUsage{Input: 2000, Output: 100, CacheRead: 2000, CacheWrite: 3000, CacheWriteExtended: 2500},
		},
		{
			name:  "the end repeats the write and its classes as zero",
			start: written, end: `{"input_tokens":0,"output_tokens":100,"cache_read_input_tokens":0,"cache_creation_input_tokens":0,"cache_creation":{"ephemeral_5m_input_tokens":0,"ephemeral_1h_input_tokens":0}}`,
			micro: writtenMicro, rates: short, tokens: writtenTokens,
		},
		{
			name:  "zero classes beside no write count",
			start: written, end: `{"output_tokens":100,"cache_creation":{"ephemeral_5m_input_tokens":0,"ephemeral_1h_input_tokens":0}}`,
			micro: writtenMicro, rates: short, tokens: writtenTokens,
		},
		{
			name:  "the end leaves out every input count",
			start: written, end: `{"output_tokens":100}`,
			micro: writtenMicro, rates: short, tokens: writtenTokens,
		},
		{
			name:  "null says nothing either",
			start: written, end: `{"output_tokens":100,"cache_creation_input_tokens":null,"cache_creation":null}`,
			micro: writtenMicro, rates: short, tokens: writtenTokens,
		},
		{
			name:  "more was written, and the end says in which class",
			start: written, end: `{"output_tokens":100,"cache_creation_input_tokens":3000,"cache_creation":{"ephemeral_5m_input_tokens":500,"ephemeral_1h_input_tokens":2500}}`,
			micro: 1000*1 + 500*1.25 + 2500*2 + 100*5, rates: short,
			tokens: evidence.TokenUsage{Input: 1000, Output: 100, CacheWrite: 3000, CacheWriteExtended: 2500},
		},
		{
			// The higher of the two write rates, and the record says it is an estimate.
			name:  "more was written, in no stated class",
			start: written, end: `{"output_tokens":100,"cache_creation_input_tokens":3000}`,
			micro: 1000*1 + 3000*2 + 100*5, rates: short, basis: PricingBasisCacheWriteEstimate,
			tokens: evidence.TokenUsage{Input: 1000, Output: 100, CacheWrite: 3000},
		},
		{
			name:  "classes beside a write count of zero contradict it",
			start: written, end: `{"output_tokens":100,"cache_creation_input_tokens":0,"cache_creation":{"ephemeral_5m_input_tokens":2000,"ephemeral_1h_input_tokens":0}}`,
			micro: 500*2 + 500*5, basis: PricingBasisEstimateNoUsage,
		},
		{
			name:  "classes that do not add up to the write count",
			start: written, end: `{"output_tokens":100,"cache_creation_input_tokens":2000,"cache_creation":{"ephemeral_5m_input_tokens":499,"ephemeral_1h_input_tokens":1500}}`,
			micro: 500*2 + 500*5, basis: PricingBasisEstimateNoUsage,
		},
		{
			name:  "a server that repeats the counts as zero",
			start: `{"input_tokens":1000,"output_tokens":1,"cache_read_input_tokens":200,"cache_creation_input_tokens":0}`,
			end:   `{"input_tokens":0,"output_tokens":100,"cache_read_input_tokens":0,"cache_creation_input_tokens":0}`,
			micro: 1000*1 + 200*0.1 + 100*5, rates: short, tokens: evidence.TokenUsage{Input: 1000, Output: 100, CacheRead: 200},
		},
	} {
		basis := tc.basis
		if basis == "" {
			basis = PricingBasisTable
		}
		stream := sseBody(
			`data: {"type":"message_start","message":{"id":"m","type":"message","role":"assistant","model":"claude-long","content":[],"usage":`+tc.start+`}}`,
			`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"ok"}}`,
			`data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":`+tc.end+`}`,
			`data: {"type":"message_stop"}`)
		const request = `{"model":"claude-long","max_tokens":50,"stream":true,"messages":[{"role":"user","content":"hi"}]}`
		check := func(t *testing.T, store *evidence.Store, ev *evidence.Evidence) {
			t.Helper()
			require.True(t, store.VerifyRecord(ev))
			got := ev.Execution.Tokens
			assert.Equal(t, []int{tc.tokens.Input, tc.tokens.CacheRead, tc.tokens.CacheWrite, tc.tokens.CacheWriteExtended, tc.tokens.Output},
				[]int{got.Input, got.CacheRead, got.CacheWrite, got.CacheWriteExtended, got.Output}, "input, read, write, extended, output")
			assert.InDelta(t, tc.micro/1e6, ev.Execution.Cost, 1e-12)
			assert.Equal(t, basis, ev.Execution.PricingBasis)
			assert.Equal(t, tc.rates, ev.Execution.PricingRates)
		}
		t.Run(tc.name+"/proxied", func(t *testing.T) {
			_, store, _, h, up := newBudgetGateway(t, &PolicyOverride{PIIAction: "warn", MaxDailyCost: 100}, PricingTableEstimator(promptTierTable(t)))
			up.set(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = w.Write([]byte(stream))
			})
			req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/proxy/anthropic/v1/messages", strings.NewReader(request))
			req.Header.Set("Authorization", "Bearer "+sbTenantKeyA)
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			require.Equal(t, int64(1), up.calls.Load())
			check(t, store, lastGatewayEvidence(t, store, "tenant-a"))
			assert.InDelta(t, tc.micro/1e6, agentSpendToday(t, store, "tenant-a", "coder-a"), 1e-12, "the budget sees the recorded cost")
		})
		t.Run(tc.name+"/delegated", func(t *testing.T) {
			gw, store := setupDelegatedGatewayWith(t, "warn", nil, func(c *GatewayConfig) {
				responseGoverned(c)
				c.Providers["anthropic"] = ProviderConfig{Enabled: true, BaseURL: "https://api.anthropic.com", SecretName: "anthropic-key"}
			})
			usePricing(gw, promptTierTable(t))
			admitted := delegatedReq(delegatedPrincipal(delegatedSubject), request)
			admitted.Host, admitted.Path = "api.anthropic.com", "/v1/messages"
			require.True(t, gw.EvaluateDelegated(context.Background(), admitted).Allowed)
			pf := preflightFor(http.StatusOK, "text/event-stream")
			pf.Host = "api.anthropic.com"
			gw.SettleDelegatedResponse(context.Background(), DelegatedResponseBody{Preflight: pf, Mode: ResponseModeStream, Body: []byte(stream), BytesSeen: int64(len(stream)), CaptureCap: 1 << 20})
			settlements := recordsOfType(t, store, InvocationTypeGatewayResponse)
			require.Len(t, settlements, 1)
			check(t, store, &settlements[0])
			assert.InDelta(t, tc.micro/1e6, settlementCostTotal(t, store), 1e-12, "the budget sees the recorded cost")
		})
	}
}

// More was written than at the start, and nothing says in which class: the
// write is priced as an estimate. A count that cannot be true is no usage.
func TestStreamedUsage_WhatTheEndLeavesOpen(t *testing.T) {
	read := func(end string) TokenUsage {
		var u TokenUsage
		extractUsageFromJSONPayload([]byte(`{"type":"message_start","message":{"model":"claude-long","usage":{"input_tokens":10,"output_tokens":1,"cache_read_input_tokens":0,"cache_creation_input_tokens":5,"cache_creation":{"ephemeral_5m_input_tokens":0,"ephemeral_1h_input_tokens":5}}}}`), &u)
		extractUsageFromJSONPayload([]byte(`{"type":"message_delta","usage":`+end+`}`), &u)
		return u
	}
	grown := read(`{"input_tokens":30,"output_tokens":9,"cache_read_input_tokens":5,"cache_creation_input_tokens":8}`)
	assert.Equal(t, []int{30, 9, 5, 8, 0}, []int{grown.Input, grown.Output, grown.CacheRead, grown.CacheWrite, grown.CacheWriteExtended})
	assert.True(t, grown.WriteClassUnknown)
	for _, bad := range []string{`{"input_tokens":-1,"output_tokens":9}`, `{"output_tokens":9,"cache_read_input_tokens":1.5}`, `{"output_tokens":9,"cache_creation_input_tokens":1e300}`} {
		assert.True(t, read(bad).Invalid, bad)
	}
}
