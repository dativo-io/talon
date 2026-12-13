package gateway

import (
	"context"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/pricing"
)

// Malformed provider usage, end to end (#584 G4). A provider's usage block is
// untrusted input: a count that is not a whole number in range, or counts
// that contradict one another, must not become signed token and cost facts.
// Such a response is one whose usage was not reported: the request books its
// admission estimate, exactly as a response without a usage block does.
//
// The tests price with the production estimator over the shipped pricing
// table, because the defect was in what real prices made of a bad count: a
// count of 1e300 converted to the most negative integer and was priced as a
// negative amount of about -1.4e12 USD at gpt-4o-mini's input rate, which
// the agent's budget then added to its spend.

func malformedUsageEstimator(t *testing.T) CostEstimator {
	t.Helper()
	table, err := pricing.Load("../../pricing/models.yaml")
	require.NoError(t, err)
	return PricingTableEstimator(table)
}

type malformedUsageCase struct {
	name        string
	provider    string
	path        string
	request     string
	contentType string
	response    string
}

func sseBody(events ...string) string {
	var b strings.Builder
	for _, e := range events {
		b.WriteString(e)
		b.WriteString("\n\n")
	}
	return b.String()
}

func malformedUsageCases() []malformedUsageCase {
	const (
		chatReq       = `{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`
		chatStreamReq = `{"model":"gpt-4o-mini","stream":true,"messages":[{"role":"user","content":"hi"}]}`
		respReq       = `{"model":"gpt-4o-mini","input":"hi"}`
		respStreamReq = `{"model":"gpt-4o-mini","stream":true,"input":"hi"}`
		anthReq       = `{"model":"claude-sonnet-5","max_tokens":50,"messages":[{"role":"user","content":"hi"}]}`
		anthStreamReq = `{"model":"claude-sonnet-5","max_tokens":50,"stream":true,"messages":[{"role":"user","content":"hi"}]}`
		chatPath      = "/v1/chat/completions"
		respPath      = "/v1/responses"
		anthPath      = "/v1/messages"
		jsonType      = "application/json"
		sseType       = "text/event-stream"
		chatAnswer    = `{"id":"c","choices":[{"message":{"role":"assistant","content":"ok"}}],"usage":%s}`
		anthAnswer    = `{"id":"m","type":"message","role":"assistant","model":"claude-sonnet-5","content":[{"type":"text","text":"ok"}],"usage":%s}`
		chatDelta     = `data: {"id":"c","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"ok"}}]}`
		anthStart     = `data: {"type":"message_start","message":{"id":"m","type":"message","role":"assistant","model":"claude-sonnet-5","usage":%s}}`
		anthText      = `data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"ok"}}`
	)
	chat := func(usage string) string { return strings.Replace(chatAnswer, "%s", usage, 1) }
	anth := func(usage string) string { return strings.Replace(anthAnswer, "%s", usage, 1) }
	start := func(usage string) string { return strings.Replace(anthStart, "%s", usage, 1) }
	return []malformedUsageCase{
		{
			"chat: count beyond the integer range", "openai", chatPath, chatReq, jsonType,
			chat(`{"prompt_tokens":1e300,"completion_tokens":5}`),
		},
		{
			"chat: count beyond any float", "openai", chatPath, chatReq, jsonType,
			chat(`{"prompt_tokens":1e999,"completion_tokens":5}`),
		},
		{
			"chat: fractional count", "openai", chatPath, chatReq, jsonType,
			chat(`{"prompt_tokens":1000.7,"completion_tokens":5}`),
		},
		{
			"chat: fraction that rounds to a whole float", "openai", chatPath, chatReq, jsonType,
			chat(`{"prompt_tokens":1000.00000000000000001,"completion_tokens":5}`),
		},
		{
			"chat: nonzero count that rounds to zero", "openai", chatPath, chatReq, jsonType,
			chat(`{"prompt_tokens":10,"completion_tokens":1e-400}`),
		},
		{
			"anthropic: cache write with a fraction that rounds away", "anthropic", anthPath, anthReq, jsonType,
			anth(`{"input_tokens":100,"output_tokens":5,"cache_creation_input_tokens":4000.00000000000000001,"cache_read_input_tokens":0}`),
		},
		{
			"chat: negative count", "openai", chatPath, chatReq, jsonType,
			chat(`{"prompt_tokens":10,"completion_tokens":-5}`),
		},
		{
			"chat: count as a string", "openai", chatPath, chatReq, jsonType,
			chat(`{"prompt_tokens":"10","completion_tokens":5}`),
		},
		{
			"chat: cached tokens exceed the prompt they are a part of", "openai", chatPath, chatReq, jsonType,
			chat(`{"prompt_tokens":2000,"completion_tokens":5,"prompt_tokens_details":{"cached_tokens":5000}}`),
		},
		{
			"chat: exponent at the limit of a machine integer", "openai", chatPath, chatReq, jsonType,
			chat(`{"prompt_tokens":1e9223372036854775807,"completion_tokens":5}`),
		},
		{
			"responses: exponent at the negative limit of a machine integer", "openai", respPath, respReq, jsonType,
			chat(`{"input_tokens":1.5e-9223372036854775808,"output_tokens":3}`),
		},
		{
			"messages stream: cache read with an exponent at the limit of a machine integer", "anthropic", anthPath, anthStreamReq, sseType,
			sseBody(start(`{"input_tokens":100,"output_tokens":1,"cache_creation_input_tokens":0,"cache_read_input_tokens":10e9223372036854775807}`), anthText,
				`data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":5}}`,
				`data: {"type":"message_stop"}`),
		},
		{
			"chat: valid usage followed by trailing content", "openai", chatPath, chatReq, jsonType,
			chat(`{"prompt_tokens":10,"completion_tokens":5}`) + ` {"usage":{"prompt_tokens":1}}`,
		},
		{
			"chat stream: valid usage event followed by trailing content", "openai", chatPath, chatStreamReq, sseType,
			sseBody(chatDelta, `data: {"id":"c","object":"chat.completion.chunk","choices":[],"usage":{"prompt_tokens":10,"completion_tokens":5}} x`, `data: [DONE]`),
		},
		{
			"chat stream: count beyond the integer range", "openai", chatPath, chatStreamReq, sseType,
			sseBody(chatDelta, `data: {"id":"c","object":"chat.completion.chunk","choices":[],"usage":{"prompt_tokens":1e300,"completion_tokens":5}}`, `data: [DONE]`),
		},
		{
			"responses stream: count beyond the integer range", "openai", respPath, respStreamReq, sseType,
			sseBody(`data: {"type":"response.output_text.delta","delta":"ok"}`,
				`data: {"type":"response.completed","response":{"usage":{"input_tokens":1e300,"output_tokens":3}}}`),
		},
		{
			"messages: cache write beyond the integer range", "anthropic", anthPath, anthReq, jsonType,
			anth(`{"input_tokens":100,"output_tokens":5,"cache_creation_input_tokens":1e300,"cache_read_input_tokens":0}`),
		},
		{
			"messages: retention classes do not add up to the cache write", "anthropic", anthPath, anthReq, jsonType,
			anth(`{"input_tokens":100,"output_tokens":5,"cache_creation_input_tokens":248,"cache_read_input_tokens":0,"cache_creation":{"ephemeral_5m_input_tokens":148,"ephemeral_1h_input_tokens":50}}`),
		},
		{
			"messages stream: a valid start, then output beyond the integer range", "anthropic", anthPath, anthStreamReq, sseType,
			sseBody(start(`{"input_tokens":100,"output_tokens":1}`), anthText,
				`data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":1e300}}`,
				`data: {"type":"message_stop"}`),
		},
	}
}

func malformedUsageRequest(c malformedUsageCase, session string) *http.Request {
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/proxy/"+c.provider+c.path, strings.NewReader(c.request))
	req.Header.Set("Authorization", "Bearer "+sbTenantKeyA)
	req.Header.Set("Content-Type", "application/json")
	if session != "" {
		req.Header.Set("X-Talon-Session-ID", session)
	}
	return req
}

// TestMalformedUsage_BooksTheEstimate: for every parsing path and every kind
// of bad count, the request is answered, its record carries no token count
// and the admission estimate as its cost, the agent's and the session's
// spend grow by that estimate and nothing stays reserved.
func TestMalformedUsage_BooksTheEstimate(t *testing.T) {
	for _, c := range malformedUsageCases() {
		t.Run(c.name, func(t *testing.T) {
			gw, evStore, sessStore, h, up := newBudgetGateway(t, &PolicyOverride{PIIAction: "warn", MaxDailyCost: 100, MaxSessionCost: 50}, malformedUsageEstimator(t))
			up.set(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", c.contentType)
				_, _ = w.Write([]byte(c.response))
			})
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, malformedUsageRequest(c, "sess-malformed"))
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			require.Equal(t, int64(1), up.calls.Load(), "the provider was called: the request is chargeable")

			ev := lastGatewayEvidence(t, evStore, "tenant-a")
			require.True(t, evStore.VerifyRecord(ev))
			assert.True(t, ev.PolicyDecision.Allowed)
			assert.Equal(t, evidence.TokenUsage{}, ev.Execution.Tokens, "no count of an invalid usage block is recorded")
			require.Greater(t, ev.Execution.EstimatedCost, 0.0)
			assert.InDelta(t, ev.Execution.EstimatedCost, ev.Execution.Cost, 1e-12, "the admission estimate is booked: not a negative amount, not zero")

			assert.InDelta(t, ev.Execution.EstimatedCost, agentSpendToday(t, evStore, "tenant-a", "coder-a"), 1e-12, "the agent's spend grows by the estimate")
			sess, err := sessStore.GetByExternal(context.Background(), "tenant-a", "coder-a", "sess-malformed")
			require.NoError(t, err)
			assert.InDelta(t, ev.Execution.EstimatedCost, sess.TotalCost, 1e-12, "the session's spend grows by the estimate")
			assert.Zero(t, sess.ReservedCost, "the session reservation is settled, not left or over-released")
			assert.Zero(t, gw.agentInflight.pending("tenant-a\x00coder-a"), "the agent reservation is released once")

			// What the cost reads make of the record: a cost without usage,
			// never a record with usage whose cache counts read as known.
			groups, err := evStore.CostReceiptGroups(context.Background(), evidence.ReceiptScope{TenantID: "tenant-a", AgentID: "coder-a", From: time.Now().UTC().Add(-time.Hour), To: time.Now().UTC().Add(time.Hour)})
			require.NoError(t, err)
			var charged float64
			for i := range groups {
				assert.False(t, groups[i].HasUsage, "no group reads as provider-reported usage")
				assert.False(t, groups[i].HasCacheCount, "no group reads as a known cache count")
				assert.GreaterOrEqual(t, groups[i].Cost, 0.0)
				charged += groups[i].Cost
			}
			assert.InDelta(t, ev.Execution.EstimatedCost, charged, 1e-12)
		})
	}
}

// TestMalformedUsage_DoesNotBuyBudget: a daily cap that admits two requests
// admits two, whatever the provider reports. Before the fix one answer with
// a count of 1e300 turned the agent's spend negative and every later request
// was admitted. Proven by the upstream call counter, not by the status.
func TestMalformedUsage_DoesNotBuyBudget(t *testing.T) {
	for _, bad := range []string{`1e300`, `-500000000`, `1000.00000000000000001`, `1e-400`, `1e9223372036854775807`, `1.5e-9223372036854775808`} {
		t.Run(bad, func(t *testing.T) { malformedUsageDoesNotBuyBudget(t, bad) })
	}
}

func malformedUsageDoesNotBuyBudget(t *testing.T, bad string) {
	estimator := malformedUsageEstimator(t)
	estimate := estimator("openai", "gpt-4o-mini", Usage{Input: 500, Output: 500}).Amount
	require.Greater(t, estimate, 0.0)
	_, evStore, _, h, up := newBudgetGateway(t, &PolicyOverride{PIIAction: "warn", MaxDailyCost: 2.5 * estimate}, estimator)
	up.set(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"c","choices":[{"message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":` + bad + `,"completion_tokens":5}}`))
	})
	c := malformedUsageCases()[0]
	codes := make([]int, 0, 4)
	for i := 0; i < 4; i++ {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, malformedUsageRequest(c, ""))
		codes = append(codes, rec.Code)
	}
	assert.Equal(t, int64(2), up.calls.Load(), "the cap admits two estimates; the third and fourth requests never reach the provider (codes %v)", codes)
	assert.InDelta(t, 2*estimate, agentSpendToday(t, evStore, "tenant-a", "coder-a"), 1e-12)
}

// TestHistoricalInvalidCredit_DoesNotBuyBudget (D92): a record written by a
// release before the validation, with a negative token count and the
// negative cost priced from it, sits in today's window. The cap still admits
// two requests, by the upstream call counter, and the record itself is
// untouched.
func TestHistoricalInvalidCredit_DoesNotBuyBudget(t *testing.T) {
	estimator := malformedUsageEstimator(t)
	estimate := estimator("openai", "gpt-4o-mini", Usage{Input: 500, Output: 500}).Amount
	_, evStore, _, h, up := newBudgetGateway(t, &PolicyOverride{PIIAction: "warn", MaxDailyCost: 2.5 * estimate}, estimator)
	old := &evidence.Evidence{
		ID: "ev_before_584", CorrelationID: "corr_before_584", Timestamp: time.Now().UTC().Add(-time.Second),
		TenantID: "tenant-a", AgentID: "coder-a", InvocationType: "gateway",
		PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow"},
		Execution:      evidence.Execution{Cost: -1383505805528.2, Tokens: evidence.TokenUsage{Input: math.MinInt64, Output: 5}},
	}
	require.NoError(t, evStore.Store(context.Background(), old))
	up.set(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"c","choices":[{"message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":-1,"completion_tokens":5}}`))
	})
	c := malformedUsageCases()[0]
	for i := 0; i < 4; i++ {
		h.ServeHTTP(httptest.NewRecorder(), malformedUsageRequest(c, ""))
	}
	assert.Equal(t, int64(2), up.calls.Load(), "the old credit does not lift the cap")
	got, err := evStore.Get(context.Background(), old.ID)
	require.NoError(t, err)
	assert.True(t, evStore.VerifyRecord(got))
	assert.Equal(t, old.Execution.Cost, got.Execution.Cost, "signed history is not rewritten")
}

// TestMalformedUsage_CountTokens: a count-token answer with an invalid count
// records no count. The endpoint stays free.
func TestMalformedUsage_CountTokens(t *testing.T) {
	for _, bad := range []string{`1e300`, `1000.00000000000000001`, `-7`} {
		t.Run(bad, func(t *testing.T) { malformedCountTokens(t, bad) })
	}
}

func malformedCountTokens(t *testing.T, bad string) {
	_, evStore, _, h, up := newBudgetGateway(t, &PolicyOverride{PIIAction: "warn", MaxDailyCost: 100}, malformedUsageEstimator(t))
	up.set(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"input_tokens":` + bad + `}`))
	})
	c := malformedUsageCase{provider: "anthropic", path: "/v1/messages/count_tokens", request: `{"model":"claude-sonnet-5","messages":[{"role":"user","content":"hi"}]}`}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, malformedUsageRequest(c, ""))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Equal(t, int64(1), up.calls.Load())
	ev := lastGatewayEvidence(t, evStore, "tenant-a")
	assert.Equal(t, evidence.TokenUsage{}, ev.Execution.Tokens)
	assert.Zero(t, ev.Execution.Cost)
	assert.Zero(t, agentSpendToday(t, evStore, "tenant-a", "coder-a"))
}

// TestMalformedUsage_Delegated: the response settlement of a delegated
// request (whole body, captured stream, guarded stream) settles a malformed
// usage block at the admission estimate, on the basis that says no usage was
// observed.
func TestMalformedUsage_Delegated(t *testing.T) {
	for _, bad := range []string{`1e300`, `1000.00000000000000001`} {
		t.Run(bad, func(t *testing.T) { malformedUsageDelegated(t, bad) })
	}
}

func malformedUsageDelegated(t *testing.T, bad string) {
	badJSON := `{"id":"cmpl-1","model":"gpt-4o-mini","choices":[{"message":{"role":"assistant","content":"all good"}}],"usage":{"prompt_tokens":` + bad + `,"completion_tokens":30}}`
	badStream := sseBody(`data: {"id":"c","object":"chat.completion.chunk","model":"gpt-4o-mini","choices":[{"index":0,"delta":{"content":"ok"}}]}`,
		`data: {"id":"c","object":"chat.completion.chunk","model":"gpt-4o-mini","choices":[],"usage":{"prompt_tokens":`+bad+`,"completion_tokens":5}}`, `data: [DONE]`)

	check := func(t *testing.T, store *evidence.Store, st DelegatedSettlement) {
		t.Helper()
		decisions := recordsOfType(t, store, "gateway")
		settlements := recordsOfType(t, store, InvocationTypeGatewayResponse)
		require.Len(t, decisions, 1)
		require.Len(t, settlements, 1)
		s := settlements[0]
		require.True(t, store.VerifyRecord(&s))
		require.Greater(t, decisions[0].Execution.EstimatedCost, 0.0)
		assert.Zero(t, st.Tokens.Input+st.Tokens.Output+st.Tokens.CacheRead+st.Tokens.CacheWrite)
		assert.Equal(t, PricingBasisEstimateNoUsage, st.Basis)
		assert.InDelta(t, decisions[0].Execution.EstimatedCost, st.Cost, 1e-12)
		assert.Equal(t, evidence.TokenUsage{}, s.Execution.Tokens)
		assert.InDelta(t, decisions[0].Execution.EstimatedCost, s.Execution.Cost, 1e-12, "the estimate is booked: not a negative amount, not zero")
		assert.InDelta(t, decisions[0].Execution.EstimatedCost, settlementCostTotal(t, store), 1e-12)
	}

	t.Run("whole body", func(t *testing.T) {
		gw, store := setupDelegatedGatewayWith(t, "warn", nil, responseGoverned)
		require.True(t, gw.EvaluateDelegated(context.Background(), delegatedReq(delegatedPrincipal(delegatedSubject), chatBody)).Allowed)
		st := gw.SettleDelegatedResponse(context.Background(), DelegatedResponseBody{Preflight: preflightFor(200, "application/json"), Mode: ResponseModeWholeBody, Body: []byte(badJSON)})
		assert.False(t, st.Block)
		check(t, store, st)
	})
	t.Run("captured stream", func(t *testing.T) {
		gw, store := setupDelegatedGatewayWith(t, "warn", nil, responseGoverned)
		require.True(t, gw.EvaluateDelegated(context.Background(), delegatedReq(delegatedPrincipal(delegatedSubject), chatBody)).Allowed)
		st := gw.SettleDelegatedResponse(context.Background(), DelegatedResponseBody{Preflight: preflightFor(200, "text/event-stream"), Mode: ResponseModeWholeBody, Body: []byte(badStream)})
		assert.False(t, st.Block)
		check(t, store, st)
	})
	t.Run("guarded stream", func(t *testing.T) {
		gw, store := setupDelegatedGatewayWith(t, "redact", nil, responseGoverned)
		require.True(t, gw.EvaluateDelegated(context.Background(), delegatedReq(delegatedPrincipal(delegatedSubject), chatBody)).Allowed)
		pf := preflightFor(200, "text/event-stream")
		pf.BodyInspectable = false
		require.Equal(t, ResponseModeStreamGuarded, gw.PlanDelegatedResponse(context.Background(), pf).Mode)
		guard, refused := gw.GuardDelegatedStream(context.Background(), pf)
		require.Nil(t, refused)
		require.False(t, guard.Inspect(context.Background(), []byte(badStream)).Block)
		st := gw.SettleDelegatedResponse(context.Background(), DelegatedResponseBody{Preflight: pf, Mode: ResponseModeStreamGuarded, Body: []byte(badStream), BytesSeen: int64(len(badStream)), CaptureCap: 1 << 20, Guard: guard.Summary()})
		assert.False(t, st.Block)
		check(t, store, st)
	})
}
