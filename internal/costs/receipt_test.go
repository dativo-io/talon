package costs

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/evidence"
)

// receiptFrom/receiptTo bound the workload of the receipt fixture.
var (
	receiptFrom = time.Date(2026, 3, 15, 10, 0, 0, 0, time.UTC)
	receiptTo   = time.Date(2026, 3, 15, 12, 0, 0, 0, time.UTC)
)

// seedReceiptFixture stores one benchmark workload of use case "bench" and
// the records a receipt must leave out. Expected figures in the tests are
// derived from this table by hand, not from the code under test.
//
//	id            type                     allowed model/provider        tokens in/out/cr  cost     basis               note
//	ok            gateway                  yes     gpt-4o-mini/openai    1000/200/500      0.0010   table               session run-1, 800 ms
//	retry         gateway                  yes     gpt-4o-mini/openai    1000/200/-        0.0011   table               retry_attempt 1, run-1, 1200 ms
//	failed        gateway_failover_attempt yes     claude-x/anthropic    -                 0.0004   (none)              estimate, run-1
//	fallback      gateway                  yes     gpt-4o-mini/openai    500/100/-         0.0005   table               fallback_decision, run-2, 1000 ms
//	refused_pre   gateway                  no      gpt-4o-mini/openai    -                 0        default_estimate    refused before dispatch
//	refused_post  gateway                  no      gpt-4o-mini/openai    100/50/-          0.0002   table               refused after the provider answered
//	unpriced      gateway                  yes     mystery/openai        300/30/-          0.00066  default_estimate    flat placeholder, 600 ms
//	decision      gateway                  yes     gpt-4o-mini/openai    -                 0        awaiting_settlement delegated
//	unsettled     gateway_response         yes     gpt-4o-mini/openai    -                 0.0003   estimate_unsettled
//	late          gateway_response         yes     gpt-4o-mini/openai    400/80/-          0.0001   late_reconciliation actual − estimate, no duration
//	cache         gateway                  yes     gpt-4o-mini/openai    -                 0        (none)              semantic cache hit
//	local         gateway                  yes     llama3.2/ollama       100/100/-         0        table               zero-cost provider, 400 ms
//
// Outside the receipt: the same use case before the window, another use case
// and another tenant in the window (1.00 each), a config reload in the window.
func seedReceiptFixture(t *testing.T) *evidence.Store {
	t.Helper()
	store, err := evidence.NewStore(filepath.Join(t.TempDir(), "evidence.db"), "costs-receipt-test-signing-key-001")
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()
	at := receiptFrom.Add(15 * time.Minute)
	n := 0
	put := func(id, tenant, agent, typ string, allowed bool, model, provider string, tok evidence.TokenUsage, cost float64, basis string, known bool, mut func(*evidence.Evidence)) {
		n++
		ev := &evidence.Evidence{
			ID: id, CorrelationID: "corr_" + id, TenantID: tenant, AgentID: agent,
			Timestamp: at.Add(time.Duration(n) * time.Minute), InvocationType: typ,
			PolicyDecision:  evidence.PolicyDecision{Allowed: allowed, Action: map[bool]string{true: "allow", false: "deny"}[allowed]},
			RoutingDecision: &evidence.RoutingDecision{SelectedProvider: provider},
			Execution: evidence.Execution{
				ModelUsed: model, Cost: cost, Currency: "USD", Tokens: tok, PricingBasis: basis, PricingKnown: known,
			},
		}
		if mut != nil {
			mut(ev)
		}
		require.NoError(t, store.Store(ctx, ev))
	}
	session := func(s string, ms int64) func(*evidence.Evidence) {
		return func(ev *evidence.Evidence) { ev.SessionID, ev.Execution.DurationMS = s, ms }
	}
	none := evidence.TokenUsage{}
	put("ok", "default", "bench", "gateway", true, "gpt-4o-mini", "openai", evidence.TokenUsage{Input: 1000, Output: 200, CacheRead: 500}, 0.0010, "table", true, session("run-1", 800))
	put("retry", "default", "bench", "gateway", true, "gpt-4o-mini", "openai", evidence.TokenUsage{Input: 1000, Output: 200}, 0.0011, "table", true, func(ev *evidence.Evidence) {
		session("run-1", 1200)(ev)
		ev.RetryAttempt = "1"
	})
	put("failed", "default", "bench", "gateway_failover_attempt", true, "claude-x", "anthropic", none, 0.0004, "", false, func(ev *evidence.Evidence) {
		session("run-1", 300)(ev)
		ev.Execution.EstimatedCost = 0.0004
		ev.Status = "failed"
		ev.Failover = &evidence.FailoverContext{Role: evidence.FailoverRoleFailedAttempt, Provider: "anthropic", Model: "claude-x"}
	})
	put("fallback", "default", "bench", "gateway", true, "gpt-4o-mini", "openai", evidence.TokenUsage{Input: 500, Output: 100}, 0.0005, "table", true, func(ev *evidence.Evidence) {
		session("run-2", 1000)(ev)
		ev.Failover = &evidence.FailoverContext{Role: evidence.FailoverRoleFallbackDecision, Provider: "openai", ChainPosition: 1}
	})
	put("refused_pre", "default", "bench", "gateway", false, "gpt-4o-mini", "openai", none, 0, "default_estimate", false, nil)
	put("refused_post", "default", "bench", "gateway", false, "gpt-4o-mini", "openai", evidence.TokenUsage{Input: 100, Output: 50}, 0.0002, "table", true, nil)
	put("unpriced", "default", "bench", "gateway", true, "mystery", "openai", evidence.TokenUsage{Input: 300, Output: 30}, 0.00066, "default_estimate", false, session("", 600))
	put("decision", "default", "bench", "gateway", true, "gpt-4o-mini", "openai", none, 0, "awaiting_settlement", false, nil)
	put("unsettled", "default", "bench", "gateway_response", true, "gpt-4o-mini", "openai", none, 0.0003, "estimate_unsettled", false, nil)
	put("late", "default", "bench", "gateway_response", true, "gpt-4o-mini", "openai", evidence.TokenUsage{Input: 400, Output: 80}, 0.0001, "late_reconciliation", true, nil)
	put("cache", "default", "bench", "gateway", true, "gpt-4o-mini", "openai", none, 0, "", false, func(ev *evidence.Evidence) {
		ev.CacheHit, ev.CostSaved = true, 0.0009
	})
	put("local", "default", "bench", "gateway", true, "llama3.2", "ollama", evidence.TokenUsage{Input: 100, Output: 100}, 0, "table", true, session("", 400))

	put("other_agent", "default", "other", "gateway", true, "gpt-4o-mini", "openai", evidence.TokenUsage{Input: 1, Output: 1}, 1.00, "table", true, nil)
	put("other_tenant", "acme", "bench", "gateway", true, "gpt-4o-mini", "openai", evidence.TokenUsage{Input: 1, Output: 1}, 1.00, "table", true, nil)
	put("reload", "default", "bench", evidence.InvocationTypeConfigReload, true, "", "", none, 0, "", false, nil)
	put("before", "default", "bench", "gateway", true, "gpt-4o-mini", "openai", evidence.TokenUsage{Input: 1, Output: 1}, 1.00, "table", true, func(ev *evidence.Evidence) {
		ev.Timestamp = receiptFrom.Add(-time.Second)
	})
	return store
}

func usd(v float64) map[string]float64 { return map[string]float64{"USD": v} }

// assertAmounts compares per-currency amounts within eps (sums of floats).
func assertAmounts(t *testing.T, want, got map[string]float64, msg string) {
	t.Helper()
	require.Len(t, got, len(want), "%s: %v", msg, got)
	for cur, v := range want {
		assert.InDelta(t, v, got[cur], eps, "%s %s", msg, cur)
	}
}

func TestBuildReceipt_WorkloadLedger(t *testing.T) {
	store := seedReceiptFixture(t)
	r, err := BuildReceipt(context.Background(), store, ReceiptScope{AgentID: "bench", From: receiptFrom, To: receiptTo}, "USD")
	require.NoError(t, err)

	assert.Equal(t, ReceiptVersion, r.ReceiptVersion)
	assert.Equal(t, ReceiptScope{TenantID: "default", AgentID: "bench", From: receiptFrom, To: receiptTo}, r.Scope)
	assert.Equal(t, "talon_calculated", r.AmountBasis)
	assert.Equal(t, 12, r.Records, "the config reload, other use cases, tenants and the record before the window are not in it")
	require.NotNil(t, r.Total)
	assert.InDelta(t, 0.00426, *r.Total, eps)
	assertAmounts(t, usd(0.00426), r.Amounts, "amounts")

	want := map[CostSource]Figures{
		SourceReportedUsage:    {Records: 5, Amounts: usd(0.0029)}, // ok, retry, fallback, refused_post, late
		SourceZeroCostProvider: {Records: 1},                       // local
		SourceEstimate:         {Records: 2, Amounts: usd(0.0007)}, // failed, unsettled
		SourceUnpriced:         {Records: 1, Amounts: usd(0.00066)},
		SourceNoCharge:         {Records: 3}, // refused_pre, decision, cache
	}
	require.Len(t, r.BySource, len(want))
	for k, f := range want {
		assert.Equal(t, f.Records, r.BySource[k].Records, "by_source %s", k)
		assertAmounts(t, f.Amounts, r.BySource[k].Amounts, "by_source "+string(k))
	}

	wantRoles := map[AttemptRole]Figures{
		RoleRequest:               {Records: 6, Amounts: usd(0.00256)}, // ok, fallback, unpriced, unsettled, late, local
		RoleRetry:                 {Records: 1, Amounts: usd(0.0011)},
		RoleFailedProviderAttempt: {Records: 1, Amounts: usd(0.0004)},
		RoleRefused:               {Records: 2, Amounts: usd(0.0002)}, // refused_pre spent nothing; refused_post was billed
		RoleAwaitingSettlement:    {Records: 1},
		RoleCacheHit:              {Records: 1},
	}
	require.Len(t, r.ByRole, len(wantRoles))
	for k, f := range wantRoles {
		assert.Equal(t, f.Records, r.ByRole[k].Records, "by_role %s", k)
		assertAmounts(t, f.Amounts, r.ByRole[k].Amounts, "by_role "+string(k))
	}

	assert.Equal(t, map[string]int{"": 2, "table": 5, "default_estimate": 2, "awaiting_settlement": 1, "estimate_unsettled": 1, "late_reconciliation": 1}, r.ByPricingBasis)

	assert.Equal(t, evidence.TokenTotals{
		Input: 3400, Output: 760, CacheRead: 500,
		RecordsWithUsage: 7, RecordsWithoutCacheCount: 6, RecordsCostWithoutUsage: 2,
	}, r.Tokens)

	require.Len(t, r.Models, 4)
	assert.Equal(t, [][2]string{{"anthropic", "claude-x"}, {"ollama", "llama3.2"}, {"openai", "gpt-4o-mini"}, {"openai", "mystery"}},
		[][2]string{{r.Models[0].Provider, r.Models[0].Model}, {r.Models[1].Provider, r.Models[1].Model}, {r.Models[2].Provider, r.Models[2].Model}, {r.Models[3].Provider, r.Models[3].Model}})
	assert.Equal(t, 9, r.Models[2].Records)
	assertAmounts(t, usd(0.0032), r.Models[2].Amounts, "gpt-4o-mini")
	assert.Empty(t, r.Models[1].Amounts, "a zero-cost provider has no amount, not a fabricated price")
	assert.Equal(t, int64(500), r.Models[2].Tokens.CacheRead)

	// Requests and retries the provider answered with usage, with a duration:
	// ok 800, retry 1200, fallback 1000, unpriced 600, local 400 (late has none).
	require.NotNil(t, r.Latency)
	assert.Equal(t, Latency{Records: 5, MeanMS: 800, MinMS: 400, MaxMS: 1200}, *r.Latency)

	codes := map[string]int{}
	for _, u := range r.Unknowns {
		codes[u.Code] = u.Records
		assert.NotEmpty(t, u.Detail, u.Code)
	}
	assert.Equal(t, map[string]int{
		UnknownUnpricedUsage: 1, UnknownEstimatedAmounts: 2, UnknownCacheCounts: 6,
		UnknownPricingVersion: 0, UnknownProviderInvoice: 0,
	}, codes)
}

// TestBuildReceipt_ReconcilesWithTheCostReport: the receipt reads the same
// ledger as the cost report, so for one scope its total is CostTotal and its
// tokens are TokenTotals, and every breakdown adds up to the total.
func TestBuildReceipt_ReconcilesWithTheCostReport(t *testing.T) {
	store := seedReceiptFixture(t)
	ctx := context.Background()
	r, err := BuildReceipt(ctx, store, ReceiptScope{AgentID: "bench", From: receiptFrom, To: receiptTo}, "USD")
	require.NoError(t, err)

	total, err := store.CostTotal(ctx, "default", "bench", receiptFrom, receiptTo)
	require.NoError(t, err)
	assert.InDelta(t, total, *r.Total, eps)
	tokens, err := store.TokenTotals(ctx, "default", "bench", receiptFrom, receiptTo)
	require.NoError(t, err)
	assert.Equal(t, tokens, r.Tokens)

	sum := func(figs []Figures) (int, float64) {
		n, v := 0, 0.0
		for _, f := range figs {
			n += f.Records
			v += f.Amounts["USD"]
		}
		return n, v
	}
	var bySource, byRole, byModel []Figures
	for _, f := range r.BySource {
		bySource = append(bySource, f)
	}
	for _, f := range r.ByRole {
		byRole = append(byRole, f)
	}
	for _, m := range r.Models {
		byModel = append(byModel, Figures{Records: m.Records, Amounts: m.Amounts})
	}
	for name, figs := range map[string][]Figures{"by_source": bySource, "by_role": byRole, "models": byModel} {
		n, v := sum(figs)
		assert.Equal(t, r.Records, n, name)
		assert.InDelta(t, *r.Total, v, eps, name)
	}
}

// TestBuildReceipt_FailedAttemptAndRetryCountedOnce: a run with a failed
// provider attempt, its fallback and a declared retry books each record's
// own cost once; the session narrows the use case's records.
func TestBuildReceipt_FailedAttemptAndRetryCountedOnce(t *testing.T) {
	store := seedReceiptFixture(t)
	r, err := BuildReceipt(context.Background(), store, ReceiptScope{AgentID: "bench", SessionID: "run-1", From: receiptFrom, To: receiptTo}, "USD")
	require.NoError(t, err)
	assert.Equal(t, 3, r.Records) // ok, retry, failed
	assert.InDelta(t, 0.0025, *r.Total, eps)
	assert.Equal(t, 1, r.ByRole[RoleRetry].Records)
	assert.Equal(t, 1, r.ByRole[RoleFailedProviderAttempt].Records)
	assertAmounts(t, usd(0.0004), r.BySource[SourceEstimate].Amounts, "the failed attempt stays an estimate")
	// Cache reads are their own category, never also fresh input.
	assert.Equal(t, int64(2000), r.Tokens.Input)
	assert.Equal(t, int64(500), r.Tokens.CacheRead)
}

func TestBuildReceipt_ForeignCurrencyIsNeverAdded(t *testing.T) {
	store := seedReceiptFixture(t)
	ctx := context.Background()
	require.NoError(t, store.Store(ctx, &evidence.Evidence{
		ID: "eur", CorrelationID: "corr_eur", TenantID: "default", AgentID: "bench",
		Timestamp: receiptFrom.Add(time.Hour), InvocationType: "gateway",
		PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow"},
		Execution:      evidence.Execution{ModelUsed: "gpt-4o-mini", Cost: 0.5, Currency: "EUR", Tokens: evidence.TokenUsage{Input: 10, Output: 10}, PricingBasis: "table", PricingKnown: true},
	}))
	// An unstamped record (written before the currency field) counts as the
	// table currency, as in the cost report.
	require.NoError(t, store.Store(ctx, &evidence.Evidence{
		ID: "legacy", CorrelationID: "corr_legacy", TenantID: "default", AgentID: "bench",
		Timestamp: receiptFrom.Add(time.Hour), InvocationType: "gateway",
		PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow"},
		Execution:      evidence.Execution{ModelUsed: "gpt-4o-mini", Cost: 0.001, Tokens: evidence.TokenUsage{Input: 10, Output: 10}, PricingKnown: true},
	}))
	r, err := BuildReceipt(ctx, store, ReceiptScope{AgentID: "bench", From: receiptFrom, To: receiptTo}, "USD")
	require.NoError(t, err)
	assert.Nil(t, r.Total, "dollars and euros are not one total")
	assertAmounts(t, map[string]float64{"USD": 0.00526, "EUR": 0.5}, r.Amounts, "amounts")
	assertAmounts(t, map[string]float64{"USD": 0.0039, "EUR": 0.5}, r.BySource[SourceReportedUsage].Amounts, "reported usage")
	var foreign *Unknown
	for i := range r.Unknowns {
		if r.Unknowns[i].Code == UnknownForeignCurrency {
			foreign = &r.Unknowns[i]
		}
	}
	require.NotNil(t, foreign)
	assert.Equal(t, 1, foreign.Records)
}

func TestBuildReceipt_EmptyWorkloadIsNotAMeasurementOfUsage(t *testing.T) {
	store := seedReceiptFixture(t)
	r, err := BuildReceipt(context.Background(), store, ReceiptScope{AgentID: "nobody", From: receiptFrom, To: receiptTo}, "USD")
	require.NoError(t, err)
	assert.Equal(t, 0, r.Records)
	require.NotNil(t, r.Total)
	assert.Zero(t, *r.Total, "nothing recorded on Talon's route")
	assert.Equal(t, []Unknown{{Code: UnknownNoRecords, Detail: r.Unknowns[0].Detail}}, r.Unknowns)
	assert.Nil(t, r.Latency)
}

func TestBuildReceipt_RefusesUnboundedOrUnscopedReads(t *testing.T) {
	store := seedReceiptFixture(t)
	ctx := context.Background()
	for name, scope := range map[string]ReceiptScope{
		"no use case":  {From: receiptFrom, To: receiptTo},
		"no start":     {AgentID: "bench", To: receiptTo},
		"no end":       {AgentID: "bench", From: receiptFrom},
		"reversed":     {AgentID: "bench", From: receiptTo, To: receiptFrom},
		"empty":        {AgentID: "bench", From: receiptFrom, To: receiptFrom},
		"over 31 days": {AgentID: "bench", From: receiptFrom, To: receiptFrom.Add(MaxReceiptWindow + time.Second)},
	} {
		_, err := BuildReceipt(ctx, store, scope, "USD")
		assert.Error(t, err, name)
	}
	_, err := BuildReceipt(ctx, store, ReceiptScope{AgentID: "bench", From: receiptFrom, To: receiptFrom.Add(MaxReceiptWindow)}, "USD")
	assert.NoError(t, err, "exactly 31 days is allowed")
}

func TestClassifySource_PricingKnownFalseIsNotUnpricedByItself(t *testing.T) {
	for _, tc := range []struct {
		name string
		g    evidence.ReceiptGroup
		want CostSource
	}{
		{"refused pricing_unavailable spent nothing", evidence.ReceiptGroup{InvocationType: "gateway", PricingBasis: "default_estimate"}, SourceNoCharge},
		{"placeholder for an unknown model", evidence.ReceiptGroup{InvocationType: "gateway", Allowed: true, PricingBasis: "default_estimate", HasUsage: true, Cost: 0.1}, SourceUnpriced},
		{"failed attempt estimate", evidence.ReceiptGroup{InvocationType: "gateway_failover_attempt", Allowed: true, Cost: 0.1}, SourceEstimate},
		{"response without usage", evidence.ReceiptGroup{InvocationType: "gateway_response", Allowed: true, PricingBasis: "estimate_no_usage", Cost: 0.1}, SourceEstimate},
		{"native record priced from reported usage", evidence.ReceiptGroup{InvocationType: "agent_run", Allowed: true, PricingKnown: true, HasUsage: true, Cost: 0.1}, SourceReportedUsage},
		{"usage without a known price or amount", evidence.ReceiptGroup{InvocationType: "agent_run", Allowed: true, HasUsage: true}, SourceUnpriced},
		{"cache priced at the input rate", evidence.ReceiptGroup{InvocationType: "gateway", Allowed: true, PricingKnown: true, HasUsage: true, PricingBasis: "cache_fallback_input_rate", Cost: 0.1}, SourceCacheAtInputRate},
		{"count_tokens is not consumption", evidence.ReceiptGroup{InvocationType: "gateway_count_tokens", Allowed: true}, SourceNoCharge},
	} {
		assert.Equal(t, tc.want, classifySource(&tc.g), tc.name)
	}
}
