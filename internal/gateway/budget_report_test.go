package gateway

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/costs"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/govcode"
	"github.com/dativo-io/talon/internal/pricing"
)

// capResolver reports one fixed daily cap, the cap the gateway enforces in
// the test below.
type capResolver struct{ daily float64 }

func (c capResolver) Resolve(_ context.Context, _, _ string, dailyUsed, _ float64) (daily, monthly *costs.BudgetUsage, err error) {
	return costs.NewBudgetUsage(dailyUsed, c.daily, "test_effective_cap"), nil, nil
}

// TestBudget_CapDecisionReconcilesWithTheCostReport (#580): an allowed
// OpenAI call that reports cached prompt tokens, an allowed streamed
// Anthropic call that reports cache reads and writes, then a request whose
// pre-request estimate no longer fits the cap, all through the real gateway
// priced from the embedded catalog. The shared cost report (talon costs
// --json, /console/v1/costs) must then count:
//   - as spend exactly the two settled charges, which the catalog rates times
//     the provider's reported usage reproduce, and never the denied
//     request's estimate;
//   - the token categories the provider reported, cache reads not counted
//     as fresh input;
//   - one budget_exceeded denial naming the signed deny record, which the
//     upstream counter proves was never dispatched;
//
// while utilization is 36% of the cap: no approaching-limit warning (80%) is
// due, and yet a request was refused. The two facts are separate.
func TestBudget_CapDecisionReconcilesWithTheCostReport(t *testing.T) {
	const capDaily = 0.005
	_, evStore, _, h, up := newBudgetGateway(t, &PolicyOverride{PIIAction: "warn", MaxDailyCost: capDaily}, PricingTableEstimator(pricing.LoadOrDefault("")))
	up.set(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/messages" {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"usage\":{\"input_tokens\":100,\"cache_creation_input_tokens\":300,\"cache_creation\":{\"ephemeral_5m_input_tokens\":300,\"ephemeral_1h_input_tokens\":0},\"cache_read_input_tokens\":2000,\"output_tokens\":1}}}\n\n" +
				"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"ok\"}}\n\n" +
				"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":50}}\n\n" +
				"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"cmpl_1","choices":[{"message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":2000,"completion_tokens":1000,"prompt_tokens_details":{"cached_tokens":500}}}`))
	})
	anthropicStream := func() *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/proxy/anthropic/v1/messages",
			bytes.NewBufferString(`{"model":"claude-haiku-4-5","max_tokens":64,"stream":true,"messages":[{"role":"user","content":"hi"}]}`))
		req.Header.Set("Authorization", "Bearer "+sbTenantKeyA)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Catalog rates per 1M tokens: gpt-4o-mini 0.15 in / 0.075 cache read /
	// 0.60 out; claude-haiku-4-5 1.00 in / 0.10 cache read / 1.25 cache
	// write / 2.00 extended cache write / 5.00 out. The pre-request estimate
	// is 500 in + 500 out, the input side at the model's highest input-side
	// rate (#584): the extended write rate for claude-haiku-4-5, the input
	// rate for gpt-4o-mini, which has no write rate.
	const (
		openaiCharge = (1500*0.15 + 500*0.075 + 1000*0.60) / 1e6         // 0.0008625
		anthCharge   = (100*1.00 + 2000*0.10 + 300*1.25 + 50*5.00) / 1e6 // 0.000925
		anthEstimate = (500*2.00 + 500*5.00) / 1e6                       // 0.0035
	)

	// 1. 0 + 0.000375 fits the 0.005 cap; settles 0.0008625.
	rec := sbDo(t, h, "openai", sbTenantKeyA, "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	// 2. 0.0008625 + 0.0035 fits; settles 0.000925 from the streamed usage.
	rec = anthropicStream()
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Equal(t, int64(2), up.calls.Load())
	// 3. 0.0017875 + 0.0035 exceeds 0.005: denied before dispatch.
	rec = anthropicStream()
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "budget_exceeded")
	assert.Equal(t, int64(2), up.calls.Load(), "the denied request never reached the provider")

	deny := lastGatewayEvidence(t, evStore, "tenant-a")
	require.False(t, deny.PolicyDecision.Allowed)
	assert.Zero(t, deny.Execution.Cost, "a deny books no cost")
	assert.InDelta(t, anthEstimate, deny.Execution.EstimatedCost, 1e-12, "the estimate it was refused on is recorded")
	require.NotNil(t, deny.CostBudget, "the signed deny carries the window it was decided on")
	assert.InDelta(t, capDaily, deny.CostBudget.Limit, 1e-12)
	assert.InDelta(t, openaiCharge+anthCharge, deny.CostBudget.Spent, 1e-12)
	assert.True(t, evStore.VerifyRecord(deny), "the deny record verifies")

	r, err := costs.BuildPeriodReport(context.Background(), evStore, costs.PeriodQuery{
		TenantID: "tenant-a", AgentID: "coder-a", Preset: costs.PresetToday, Budgets: capResolver{daily: capDaily},
		AsOf: deny.Timestamp.Add(time.Second), // the gateway's clock, not the wall clock
	}, "USD")
	require.NoError(t, err)
	receipt := r.Current.Receipt
	assert.Len(t, receipt.Amounts, 1)
	assert.InDelta(t, openaiCharge+anthCharge, receipt.Amounts["USD"], 1e-12, "spend is the two settled charges; the denied estimate is not in it")
	assert.Equal(t, 2, r.Current.ModelRequests)
	assert.Equal(t, 1, r.Current.RefusedRequests, "the request the cap refused is not a model request")
	assert.Equal(t, evidence.TokenTotals{Input: 1600, Output: 1050, CacheRead: 2500, CacheWrite: 300, RecordsWithUsage: 2}, receipt.Tokens,
		"fresh input excludes OpenAI's 500 cached prompt tokens; both calls carry a cache count")
	require.NotNil(t, r.BudgetDenials)
	assert.Equal(t, 1, r.BudgetDenials.Total)
	assert.Equal(t, map[string]int{govcode.BudgetExceeded: 1}, r.BudgetDenials.ByCode)
	assert.Equal(t, deny.ID, r.BudgetDenials.NewestEvidenceID, "the drill-down opens the signed deny record")
	require.NotNil(t, r.Budgets)
	require.NotNil(t, r.Budgets.Daily)
	assert.InDelta(t, 100*(openaiCharge+anthCharge)/capDaily, r.Budgets.Daily.Percent, 1e-9)
	assert.Equal(t, "OK", r.Budgets.Daily.StatusWord, "below the warning threshold, yet a request was denied: approaching a limit and a cap denial are different facts")
}
