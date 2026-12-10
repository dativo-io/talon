package costs

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/economics"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/requestctx"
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
//	ok            gateway                  yes     gpt-4o-mini/openai    1000/200/500      0.0010   table               session run-1, 800 ms, revision 2026-12-08.1
//	retry         gateway                  yes     gpt-4o-mini/openai    1000/200/-        0.0011   table               retry_attempt 1, run-1, 1200 ms, revision 2026-12-08.1
//	failed        gateway_failover_attempt yes     claude-x/anthropic    -                 0.0004   (none)              estimate, run-1
//	fallback      gateway                  yes     gpt-4o-mini/openai    500/100/-         0.0005   table               fallback_decision, run-2, 1000 ms, digest only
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
		ev.Consumer = receiptFixtureConsumers[id]
		require.NoError(t, store.Store(ctx, ev))
	}
	session := func(s string, ms int64) func(*evidence.Evidence) {
		return func(ev *evidence.Evidence) { ev.SessionID, ev.Execution.DurationMS = s, ms }
	}
	none := evidence.TokenUsage{}
	stamp := func(ev *evidence.Evidence, rev, digest string) {
		ev.Execution.PricingRevision, ev.Execution.PricingDigest = rev, digest
	}
	put("ok", "default", "bench", "gateway", true, "gpt-4o-mini", "openai", evidence.TokenUsage{Input: 1000, Output: 200, CacheRead: 500}, 0.0010, "table", true, func(ev *evidence.Evidence) {
		session("run-1", 800)(ev)
		stamp(ev, "2026-12-08.1", "sha256:d1")
	})
	put("retry", "default", "bench", "gateway", true, "gpt-4o-mini", "openai", evidence.TokenUsage{Input: 1000, Output: 200}, 0.0011, "table", true, func(ev *evidence.Evidence) {
		session("run-1", 1200)(ev)
		ev.RetryAttempt = "1"
		stamp(ev, "2026-12-08.1", "sha256:d1")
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
		stamp(ev, "", "sha256:d2") // a pricing file without a revision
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

// receiptFixtureConsumers says who consumed which fixture record (#644). The
// delegated records (decision, unsettled, late) and everything outside the
// receipt have no consumer: unknown.
var receiptFixtureConsumers = map[string]*requestctx.Consumer{
	"ok": fixtureAlice, "retry": fixtureAlice, "failed": fixtureAlice, "refused_post": fixtureAlice, "cache": fixtureAlice,
	"fallback": fixtureBob, "refused_pre": fixtureBob,
	"unpriced": fixtureBatch, "local": fixtureBatch,
}

var (
	fixtureAlice = &requestctx.Consumer{PrincipalID: "p-alice", PrincipalType: requestctx.ConsumerHuman, Department: "engineering", CredentialRef: "bench-alice"}
	fixtureBob   = &requestctx.Consumer{PrincipalID: "p-bob", PrincipalType: requestctx.ConsumerHuman, Department: "finance", CredentialRef: "bench-bob"}
	fixtureBatch = &requestctx.Consumer{PrincipalID: "svc-batch", PrincipalType: requestctx.ConsumerService, Department: "operations", CredentialRef: "bench-batch"}
)

// TestReceiptByConsumer_PartitionsTheReceipt (#644 on #583): the per-consumer
// split is the receipt's own records, classification and amounts with one
// more key. Each consumer's share is a receipt of the same vocabulary, and
// the shares add up to the use case's receipt in every dimension, so nothing
// is lost, counted twice or reclassified by attributing it.
func TestReceiptByConsumer_PartitionsTheReceipt(t *testing.T) {
	store := seedReceiptFixture(t)
	ctx := context.Background()
	scope := ReceiptScope{TenantID: "default", AgentID: "bench", From: receiptFrom, To: receiptTo}
	whole, err := BuildReceipt(ctx, store, scope, "USD")
	require.NoError(t, err)
	groups, err := store.CostReceiptGroups(ctx, evidence.ReceiptScope{TenantID: "default", AgentID: "bench", From: receiptFrom, To: receiptTo, ByConsumer: true})
	require.NoError(t, err)
	by := map[string][]evidence.ReceiptGroup{}
	departments := map[string]string{}
	for i := range groups {
		c := groups[i].Consumer
		by[c.PrincipalID] = append(by[c.PrincipalID], groups[i])
		departments[c.PrincipalID] = c.Department
	}
	assert.Equal(t, map[string]string{"p-alice": "engineering", "p-bob": "finance", "svc-batch": "operations", "": ""}, departments)
	share := map[string]*Receipt{}
	for principal, g := range by {
		share[principal] = assembleReceipt(scope, "USD", g, 0)
	}

	// alice: an answered request, its declared retry, a failed attempt that
	// was still charged, a refusal after the provider answered, a cache hit.
	alice := share["p-alice"]
	assert.Equal(t, 5, alice.Records)
	assertAmounts(t, usd(0.0027), alice.Amounts, "alice")
	assert.Equal(t, 1, alice.BySequence[economics.SequenceDeclaredRetry].Records, "a retry is one more attempt of hers, counted once")
	assert.Equal(t, Figures{Records: 1, Amounts: usd(0.0004)}, alice.BySource[economics.SourceEstimated], "the failed attempt is charged to its consumer, as an estimate")
	// bob: a fallback decision and a request refused before dispatch.
	assert.Equal(t, 2, share["p-bob"].Records)
	assertAmounts(t, usd(0.0005), share["p-bob"].Amounts, "bob")
	// The service: an unpriced model and a zero-cost provider. Unknown cost
	// is not zero cost.
	batch := share["svc-batch"]
	assert.Equal(t, 1, batch.ByPricing[economics.PricingUnpriced].Records)
	assert.Equal(t, 1, batch.ByPricing[economics.PricingExplicitZeroCost].Records)
	assertAmounts(t, usd(0.00066), batch.Amounts, "batch")
	// Unknown consumer: the delegated decision and its settlements. It is a
	// share of its own, never added to a principal.
	unknown := share[""]
	assert.Equal(t, 3, unknown.Records)
	assertAmounts(t, usd(0.0004), unknown.Amounts, "unknown consumer")
	assert.Equal(t, 1, unknown.BySettlement[economics.SettlementAdjustment].Records, "the late reconciliation of a delegated decision")

	// The shares add up to the receipt, dimension by dimension and currency
	// by currency.
	records, amounts := 0, map[string]float64{}
	var tokens evidence.TokenTotals
	for _, r := range share {
		records += r.Records
		for cur, v := range r.Amounts {
			amounts[cur] += v
		}
		tokens.Input += r.Tokens.Input
		tokens.Output += r.Tokens.Output
		tokens.CacheRead += r.Tokens.CacheRead
		tokens.CacheWrite += r.Tokens.CacheWrite
	}
	assert.Equal(t, whole.Records, records)
	assertAmounts(t, whole.Amounts, amounts, "sum of the shares")
	assert.Equal(t, whole.Tokens.Input, tokens.Input)
	assert.Equal(t, whole.Tokens.Output, tokens.Output)
	assert.Equal(t, whole.Tokens.CacheRead, tokens.CacheRead)
	assertFigures(t, "by_source", whole.BySource, sumShares(share, func(r *Receipt) map[economics.CostSource]Figures { return r.BySource }))
	assertFigures(t, "by_pricing", whole.ByPricing, sumShares(share, func(r *Receipt) map[economics.Pricing]Figures { return r.ByPricing }))
	assertFigures(t, "by_settlement", whole.BySettlement, sumShares(share, func(r *Receipt) map[economics.Settlement]Figures { return r.BySettlement }))
	assertFigures(t, "by_outcome", whole.ByOutcome, sumShares(share, func(r *Receipt) map[economics.AttemptOutcome]Figures { return r.ByOutcome }))
	assertFigures(t, "by_sequence", whole.BySequence, sumShares(share, func(r *Receipt) map[economics.AttemptSequence]Figures { return r.BySequence }))

	// The session receipt splits the same way: run-1 is alice's alone.
	run1, err := store.CostReceiptGroups(ctx, evidence.ReceiptScope{TenantID: "default", AgentID: "bench", SessionID: "run-1", From: receiptFrom, To: receiptTo, ByConsumer: true})
	require.NoError(t, err)
	for i := range run1 {
		assert.Equal(t, "p-alice", run1[i].Consumer.PrincipalID)
	}
}

func sumShares[K ~string](share map[string]*Receipt, dim func(*Receipt) map[K]Figures) map[K]Figures {
	out := map[K]Figures{}
	for _, r := range share {
		for k, f := range dim(r) {
			cur := out[k]
			cur.Records += f.Records
			for c, v := range f.Amounts {
				if cur.Amounts == nil {
					cur.Amounts = map[string]float64{}
				}
				cur.Amounts[c] += v
			}
			out[k] = cur
		}
	}
	return out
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
	assert.Equal(t, economics.AmountTalonCalculated, r.AmountBasis)
	assert.Equal(t, economics.CategoryMeteredInference, r.CostCategory)
	assert.Equal(t, 12, r.Records, "the config reload, other use cases, tenants and the record before the window are not in it")
	require.NotNil(t, r.Total)
	assert.InDelta(t, 0.00426, *r.Total, eps)
	assertAmounts(t, usd(0.00426), r.Amounts, "amounts")

	assertFigures(t, "by_source", map[economics.CostSource]Figures{
		economics.SourceCalculatedFromUsage: {Records: 6, Amounts: usd(0.0029)}, // ok, retry, fallback, refused_post, late, local
		economics.SourceEstimated:           {Records: 2, Amounts: usd(0.0007)}, // failed, unsettled
		economics.SourceUnpriced:            {Records: 1, Amounts: usd(0.00066)},
		economics.SourceNoCharge:            {Records: 3}, // refused_pre, decision, cache
	}, r.BySource)
	assertFigures(t, "by_pricing", map[economics.Pricing]Figures{
		economics.PricingPriced:           {Records: 5, Amounts: usd(0.0029)},  // ok, retry, fallback, refused_post, late
		economics.PricingExplicitZeroCost: {Records: 1},                        // local
		economics.PricingNotRecorded:      {Records: 2, Amounts: usd(0.0007)},  // failed, unsettled
		economics.PricingUnpriced:         {Records: 2, Amounts: usd(0.00066)}, // refused_pre (spent nothing), unpriced
		economics.PricingNotApplicable:    {Records: 2},                        // decision, cache
	}, r.ByPricing)
	assertFigures(t, "by_settlement", map[economics.Settlement]Figures{
		economics.SettlementSettled:       {Records: 8, Amounts: usd(0.00416)},
		economics.SettlementAdjustment:    {Records: 1, Amounts: usd(0.0001)}, // late: the increment over its booked estimate
		economics.SettlementPending:       {Records: 1},                       // decision
		economics.SettlementNotApplicable: {Records: 2},                       // refused_pre, cache
	}, r.BySettlement)
	assertFigures(t, "by_outcome", map[economics.AttemptOutcome]Figures{
		economics.OutcomeAnswered:        {Records: 6, Amounts: usd(0.00336)}, // ok, retry, fallback, unpriced, late, local
		economics.OutcomeFailed:          {Records: 1, Amounts: usd(0.0004)},
		economics.OutcomeRefused:         {Records: 2, Amounts: usd(0.0002)}, // refused_pre spent nothing; refused_post was billed
		economics.OutcomeDelegated:       {Records: 1},
		economics.OutcomeNotObserved:     {Records: 1, Amounts: usd(0.0003)}, // unsettled
		economics.OutcomeServedFromCache: {Records: 1},
	}, r.ByOutcome)
	assertFigures(t, "by_sequence", map[economics.AttemptSequence]Figures{
		economics.SequenceInitial:       {Records: 11, Amounts: usd(0.00316)},
		economics.SequenceDeclaredRetry: {Records: 1, Amounts: usd(0.0011)},
	}, r.BySequence)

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

	assert.Equal(t, map[economics.Completeness]int{
		economics.IncompleteUnpricedUsage: 1, economics.IncompleteEstimatedAmounts: 2, economics.IncompleteCacheCounts: 6,
		economics.IncompletePendingSettlement: 1, economics.IncompleteRevisionUnknown: 6, economics.IncompleteRevisionNotDeclared: 1,
		economics.IncompleteInvoiceNotReconciled: 0,
	}, gapCodes(t, r), "provenance is asked of the 9 records that carry or consumed something")

	// Pricing identities: never repriced, never merged.
	require.Len(t, r.Pricing, 3)
	assert.Equal(t, PricingFigures{Provenance: economics.ProvenanceUnknown, Records: 9}, withoutAmounts(r.Pricing[0]))
	assertAmounts(t, usd(0.00166), r.Pricing[0].Amounts, "unknown pricing")
	assert.Equal(t, PricingFigures{Digest: "sha256:d2", Provenance: economics.ProvenanceDigestOnly, Records: 1}, withoutAmounts(r.Pricing[1]))
	assert.Equal(t, PricingFigures{Revision: "2026-12-08.1", Digest: "sha256:d1", Provenance: economics.ProvenanceRevisionRecorded, Records: 2}, withoutAmounts(r.Pricing[2]))
	assertAmounts(t, usd(0.0021), r.Pricing[2].Amounts, "revision 2026-12-08.1")
}

func withoutAmounts(p PricingFigures) PricingFigures {
	p.Amounts = nil
	return p
}

func assertFigures[K ~string](t *testing.T, name string, want, got map[K]Figures) {
	t.Helper()
	require.Len(t, got, len(want), "%s: %v", name, got)
	for k, f := range want {
		assert.Equal(t, f.Records, got[k].Records, "%s %s", name, k)
		assertAmounts(t, f.Amounts, got[k].Amounts, name+" "+string(k))
	}
}

func gapCodes(t *testing.T, r *Receipt) map[economics.Completeness]int {
	t.Helper()
	codes := map[economics.Completeness]int{}
	for _, g := range r.Completeness {
		codes[g.Code] = g.Records
		assert.NotEmpty(t, g.Detail, g.Code)
	}
	return codes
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
	var byModel, byPricing []Figures
	for _, m := range r.Models {
		byModel = append(byModel, Figures{Records: m.Records, Amounts: m.Amounts})
	}
	for _, p := range r.Pricing {
		byPricing = append(byPricing, Figures{Records: p.Records, Amounts: p.Amounts})
	}
	for name, figs := range map[string][]Figures{
		"by_source": values(r.BySource), "by_pricing": values(r.ByPricing), "by_settlement": values(r.BySettlement),
		"by_outcome": values(r.ByOutcome), "by_sequence": values(r.BySequence), "models": byModel, "pricing": byPricing,
	} {
		n, v := sum(figs)
		assert.Equal(t, r.Records, n, name)
		assert.InDelta(t, *r.Total, v, eps, name)
	}
}

func values[K comparable](m map[K]Figures) []Figures {
	out := make([]Figures, 0, len(m))
	for _, f := range m {
		out = append(out, f)
	}
	return out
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
	assert.Equal(t, 1, r.BySequence[economics.SequenceDeclaredRetry].Records)
	assert.Equal(t, 1, r.ByOutcome[economics.OutcomeFailed].Records)
	assertAmounts(t, usd(0.0004), r.BySource[economics.SourceEstimated].Amounts, "the failed attempt stays an estimate")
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
	// An unstamped record (no recorded currency) is attributed none.
	require.NoError(t, store.Store(ctx, &evidence.Evidence{
		ID: "legacy", CorrelationID: "corr_legacy", TenantID: "default", AgentID: "bench",
		Timestamp: receiptFrom.Add(time.Hour), InvocationType: "gateway",
		PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow"},
		Execution:      evidence.Execution{ModelUsed: "gpt-4o-mini", Cost: 0.001, Tokens: evidence.TokenUsage{Input: 10, Output: 10}, PricingKnown: true},
	}))
	r, err := BuildReceipt(ctx, store, ReceiptScope{AgentID: "bench", From: receiptFrom, To: receiptTo}, "USD")
	require.NoError(t, err)
	assert.Nil(t, r.Total, "dollars and euros are not one total")
	assertAmounts(t, map[string]float64{"USD": 0.00426, "EUR": 0.5}, r.Amounts, "amounts")
	assertAmounts(t, map[string]float64{"USD": 0.0029, "EUR": 0.5}, r.BySource[economics.SourceCalculatedFromUsage].Amounts, "reported usage")
	assert.InDelta(t, 0.001, r.BySource[economics.SourceCalculatedFromUsage].UnknownCurrencyAmount, eps)
	assert.Equal(t, 1, gapCodes(t, r)[economics.IncompleteForeignCurrency])
	assert.Equal(t, &UnknownCurrency{Records: 1, Amount: 0.001}, r.UnknownCurrency)
}

func TestBuildReceipt_EmptyWorkloadIsNotAMeasurementOfUsage(t *testing.T) {
	store := seedReceiptFixture(t)
	r, err := BuildReceipt(context.Background(), store, ReceiptScope{AgentID: "nobody", From: receiptFrom, To: receiptTo}, "USD")
	require.NoError(t, err)
	assert.Equal(t, 0, r.Records)
	require.NotNil(t, r.Total)
	assert.Zero(t, *r.Total, "nothing recorded on Talon's route")
	assert.Equal(t, map[economics.Completeness]int{economics.IncompleteNoRecords: 0}, gapCodes(t, r))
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

// TestBuildReceipt_UnstampedCurrencyIsNeverAssumed (#583 re-review): a
// charged record without a recorded currency (native runs before this
// release did not stamp one, whatever the table's currency) is attributed
// none: not today's currency, not USD. Its amount is listed apart, excluded
// from every known-currency total, and the receipt says why.
func TestBuildReceipt_UnstampedCurrencyIsNeverAssumed(t *testing.T) {
	store := seedReceiptFixture(t)
	ctx := context.Background()
	require.NoError(t, store.Store(ctx, &evidence.Evidence{
		ID: "legacy", CorrelationID: "corr_legacy", TenantID: "default", AgentID: "bench",
		Timestamp: receiptFrom.Add(time.Hour), InvocationType: "gateway",
		PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow"},
		Execution:      evidence.Execution{ModelUsed: "gpt-4o-mini", Cost: 0.001, Tokens: evidence.TokenUsage{Input: 10, Output: 10}, PricingKnown: true},
	}))
	for _, table := range []string{"USD", "EUR"} {
		r, err := BuildReceipt(ctx, store, ReceiptScope{AgentID: "bench", From: receiptFrom, To: receiptTo}, table)
		require.NoError(t, err)
		assert.InDelta(t, 0.00426, r.Amounts["USD"], eps, "%s table: only stamped USD amounts are USD", table)
		assert.NotContains(t, r.Amounts, "EUR")
		assert.NotContains(t, r.Amounts, "")
		assert.Equal(t, &UnknownCurrency{Records: 1, Amount: 0.001}, r.UnknownCurrency)
		assert.Equal(t, 1, gapCodes(t, r)[economics.IncompleteCurrencyNotRecorded])
		if table == "USD" {
			require.NotNil(t, r.Total)
			assert.InDelta(t, 0.00426, *r.Total, eps, "the known-currency total excludes the unknown amount")
		} else {
			assert.Nil(t, r.Total, "USD amounts are not euros")
		}
		// Breakdowns still add up: known amounts per currency, unknown apart.
		unknown := 0.0
		for _, f := range r.ByOutcome {
			unknown += f.UnknownCurrencyAmount
		}
		assert.InDelta(t, 0.001, unknown, eps)
	}
}

// TestBuildReceipt_PendingCountsOnlyUnresolvedDecisions (#583 review): a
// delegated decision whose settlement record is in the window is resolved;
// only one without it is reported pending.
func TestBuildReceipt_PendingCountsOnlyUnresolvedDecisions(t *testing.T) {
	store := seedReceiptFixture(t)
	ctx := context.Background()
	at := receiptFrom.Add(time.Hour)
	require.NoError(t, store.Store(ctx, &evidence.Evidence{
		ID: "decision2", CorrelationID: "corr_d2", TenantID: "default", AgentID: "bench", Timestamp: at, InvocationType: "gateway",
		PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow"},
		Execution:      evidence.Execution{ModelUsed: "gpt-4o-mini", Currency: "USD", PricingBasis: economics.BasisAwaitingSettlement},
	}))
	require.NoError(t, store.Store(ctx, &evidence.Evidence{
		ID: "settled2", CorrelationID: "corr_d2", TenantID: "default", AgentID: "bench", Timestamp: at.Add(time.Second), InvocationType: "gateway_response",
		PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow"},
		Execution: evidence.Execution{
			ModelUsed: "gpt-4o-mini", Cost: 0.0002, Currency: "USD", Tokens: evidence.TokenUsage{Input: 100, Output: 10},
			PricingBasis: economics.BasisTable, PricingKnown: true,
		},
	}))
	r, err := BuildReceipt(ctx, store, ReceiptScope{AgentID: "bench", From: receiptFrom, To: receiptTo}, "USD")
	require.NoError(t, err)
	assert.Equal(t, 2, r.BySettlement[economics.SettlementPending].Records, "both decision records say pending")
	assert.Equal(t, 1, gapCodes(t, r)[economics.IncompletePendingSettlement], "only the fixture's decision has no settlement")

	// A window that ends before the settlement leaves the decision unresolved.
	r, err = BuildReceipt(ctx, store, ReceiptScope{AgentID: "bench", From: receiptFrom, To: at.Add(time.Second)}, "USD")
	require.NoError(t, err)
	assert.Equal(t, 2, gapCodes(t, r)[economics.IncompletePendingSettlement])
}

// TestBuildReceipt_UnknownOnlyExpenditureHasNoKnownZeroTotal (#583 final
// review): when every charged amount has no recorded currency, the receipt
// has no total at all, never a known zero.
func TestBuildReceipt_UnknownOnlyExpenditureHasNoKnownZeroTotal(t *testing.T) {
	store := seedReceiptFixture(t)
	ctx := context.Background()
	require.NoError(t, store.Store(ctx, &evidence.Evidence{
		ID: "native-old", CorrelationID: "corr_native_old", TenantID: "default", AgentID: "legacy-only",
		Timestamp: receiptFrom.Add(time.Hour), InvocationType: "manual",
		PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow"},
		Execution:      evidence.Execution{ModelUsed: "gpt-4o-mini", Cost: 0.002, Tokens: evidence.TokenUsage{Input: 100, Output: 10}},
	}))
	r, err := BuildReceipt(ctx, store, ReceiptScope{AgentID: "legacy-only", From: receiptFrom, To: receiptTo}, "USD")
	require.NoError(t, err)
	assert.Nil(t, r.Total, "unknown-only expenditure is not a known zero")
	assert.Empty(t, r.Amounts)
	assert.Equal(t, &UnknownCurrency{Records: 1, Amount: 0.002}, r.UnknownCurrency)

	// A use case without any charged amount still totals a true zero.
	r, err = BuildReceipt(ctx, store, ReceiptScope{AgentID: "nobody", From: receiptFrom, To: receiptTo}, "USD")
	require.NoError(t, err)
	require.NotNil(t, r.Total)
	assert.Zero(t, *r.Total)
}
