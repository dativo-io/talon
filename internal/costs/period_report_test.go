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

func utc(month time.Month, day, hour int) time.Time {
	return time.Date(2026, month, day, hour, 0, 0, 0, time.UTC)
}

// TestResolvePeriod (#645, D33–D42): a preset is exact UTC bounds ending at
// the read time, and its previous period has the same elapsed length. A
// month-to-date longer than the whole previous month is the one case where
// it cannot.
func TestResolvePeriod(t *testing.T) {
	cases := []struct {
		name           string
		preset         Preset
		asOf           time.Time
		from, to       time.Time
		prevFrom, prev time.Time
		bucket         string
		equal          bool
	}{
		{"today", PresetToday, utc(3, 15, 12), utc(3, 15, 0), utc(3, 15, 12), utc(3, 14, 0), utc(3, 14, 12), BucketHour, true},
		{"seven days include today", Preset7Days, utc(3, 15, 12), utc(3, 9, 0), utc(3, 15, 12), utc(3, 2, 0), utc(3, 8, 12), BucketDay, true},
		{"thirty days", Preset30Days, utc(3, 15, 12), utc(2, 14, 0), utc(3, 15, 12), utc(1, 15, 0), utc(2, 13, 12), BucketDay, true},
		{"month to date against the same elapsed part", PresetMonth, utc(3, 15, 12), utc(3, 1, 0), utc(3, 15, 12), utc(2, 1, 0), utc(2, 15, 12), BucketDay, true},
		{"month longer than the previous month", PresetMonth, utc(3, 30, 12), utc(3, 1, 0), utc(3, 30, 12), utc(2, 1, 0), utc(3, 1, 0), BucketDay, false},
		{"exactly the previous month's length", PresetMonth, utc(3, 29, 0), utc(3, 1, 0), utc(3, 29, 0), utc(2, 1, 0), utc(3, 1, 0), BucketDay, true},
		{"january against december", PresetMonth, utc(1, 10, 6), utc(1, 1, 0), utc(1, 10, 6), time.Date(2025, 12, 1, 0, 0, 0, 0, time.UTC), time.Date(2025, 12, 10, 6, 0, 0, 0, time.UTC), BucketDay, true},
		{"a read at midnight is not an empty period", PresetToday, utc(3, 15, 0), utc(3, 15, 0), utc(3, 15, 0).Add(time.Second), utc(3, 14, 0), utc(3, 14, 0).Add(time.Second), BucketHour, true},
		// The end is the read time rounded up to a whole second, so a record
		// written a moment before the read is inside the period.
		{"a read inside a second ends after it", Preset7Days, utc(3, 15, 12).Add(700 * time.Millisecond), utc(3, 9, 0), utc(3, 15, 12).Add(time.Second), utc(3, 2, 0), utc(3, 8, 12).Add(time.Second), BucketDay, true},
		{"a read in the last second of a day stays that day", PresetToday, utc(3, 16, 0).Add(-300 * time.Millisecond), utc(3, 15, 0), utc(3, 16, 0), utc(3, 14, 0), utc(3, 15, 0), BucketHour, true},
		{"and that month", PresetMonth, utc(4, 1, 0).Add(-300 * time.Millisecond), utc(3, 1, 0), utc(4, 1, 0), utc(2, 1, 0), utc(3, 1, 0), BucketDay, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cur, prev, err := ResolvePeriod(c.preset, c.asOf.In(time.FixedZone("x", 3600)))
			require.NoError(t, err)
			assert.Equal(t, PeriodBounds{Preset: c.preset, From: c.from, To: c.to, Bucket: c.bucket}, cur)
			assert.Equal(t, PreviousBounds{From: c.prevFrom, To: c.prev, EqualLength: c.equal}, prev)
		})
	}
	_, _, err := ResolvePeriod("quarter", utc(3, 15, 12))
	assert.ErrorContains(t, err, `unknown period "quarter"`)
}

// Rates of the period fixture, per 1M tokens.
var (
	ratesGPTOld = &evidence.PricingRates{InputPer1M: 1, OutputPer1M: 4}
	ratesGPTNew = &evidence.PricingRates{InputPer1M: 2, OutputPer1M: 4}
	ratesSmall  = &evidence.PricingRates{InputPer1M: 0.5, OutputPer1M: 1}
	ratesBig    = &evidence.PricingRates{InputPer1M: 10, OutputPer1M: 30}

	periodAlice = &requestctx.Consumer{PrincipalID: "p-alice", PrincipalType: requestctx.ConsumerHuman, Department: "cs", Team: "tier-1", CredentialRef: "k-alice"}
	periodBob   = &requestctx.Consumer{PrincipalID: "p-bob", PrincipalType: requestctx.ConsumerHuman, Department: "cs", CredentialRef: "k-bob"}
	periodCarol = &requestctx.Consumer{PrincipalID: "p-carol", PrincipalType: requestctx.ConsumerHuman, Department: "sales", CredentialRef: "k-carol"}
	periodDave  = &requestctx.Consumer{PrincipalID: "p-dave", PrincipalType: requestctx.ConsumerHuman, Department: "sales", CredentialRef: "k-dave"}
	periodSvc   = &requestctx.Consumer{PrincipalID: "svc-index", PrincipalType: requestctx.ConsumerService, CredentialRef: "k-svc"}
)

const million = 1_000_000

// periodRecord is one evidence record of a period fixture.
type periodRecord struct {
	id, tenant, agent, typ string // typ defaults to "gateway", tenant to "acme"
	at                     time.Time
	model, provider        string
	in, out                int
	cw, cwe                int  // cache-write tokens, and the extended-retention part of them
	cr                     int  // cache-read tokens
	rep                    bool // the provider reported its cache counts (a zero is known)
	rates                  *evidence.PricingRates
	cost                   float64
	currency               string // "" = USD, "none" = no recorded currency
	basis                  string // "" = table
	consumer               *requestctx.Consumer
	session, corr, team    string
	denied, failed         bool
	reason                 string // a denial reason, "<code>: ..."
}

func storePeriodRecords(t *testing.T, store *evidence.Store, recs ...periodRecord) {
	t.Helper()
	for i := range recs {
		r := &recs[i]
		ev := &evidence.Evidence{
			ID: r.id, CorrelationID: "corr_" + r.id, TenantID: "acme", AgentID: r.agent, InvocationType: "gateway",
			Timestamp: r.at, SessionID: r.session, Team: r.team, Consumer: r.consumer,
			PolicyDecision: evidence.PolicyDecision{Allowed: !r.denied, Action: map[bool]string{false: "allow", true: "deny"}[r.denied]},
			Execution: evidence.Execution{
				ModelUsed: r.model, Cost: r.cost, Currency: "USD", PricingBasis: economics.BasisTable, PricingKnown: true,
				Tokens: evidence.TokenUsage{Input: r.in, Output: r.out, CacheRead: r.cr, CacheWrite: r.cw, CacheWriteExtended: r.cwe, CacheReported: r.rep}, PricingRates: r.rates,
			},
		}
		if r.reason != "" {
			ev.PolicyDecision.Allowed, ev.PolicyDecision.Action, ev.PolicyDecision.Reasons = false, "deny", []string{r.reason}
		}
		if r.provider != "" {
			ev.RoutingDecision = &evidence.RoutingDecision{SelectedProvider: r.provider}
		}
		if r.tenant != "" {
			ev.TenantID = r.tenant
		}
		if r.typ != "" {
			ev.InvocationType = r.typ
		}
		if r.corr != "" {
			ev.CorrelationID = r.corr
		}
		if r.basis != "" {
			ev.Execution.PricingBasis = r.basis
			ev.Execution.PricingKnown = r.basis != economics.BasisDefaultEstimate
		}
		switch r.currency {
		case "":
		case "none":
			ev.Execution.Currency = ""
		default:
			ev.Execution.Currency = r.currency
		}
		if r.failed {
			ev.Status = "failed"
			ev.Execution.PricingBasis, ev.Execution.PricingKnown = "", false
			ev.Failover = &evidence.FailoverContext{Role: evidence.FailoverRoleFailedAttempt, Provider: r.provider, Model: r.model}
		}
		require.NoError(t, store.Store(context.Background(), ev))
	}
}

// periodAsOf is the read time of the period fixture: a 7-day read covers
// [9 March, 15 March 12:00) against [2 March, 8 March 12:00).
var periodAsOf = utc(3, 15, 12)

// seedPeriodFixture stores two weeks of tenant acme. Expected figures in the
// tests are derived from this table by hand. Tokens are in millions.
//
//	previous period                                        in/out   rates      cost
//	p1  3 Mar  support  gpt/openai    alice  session s1    1/0.5    1, 4       3.00
//	p2  3 Mar  support  gpt/openai    bob                  1/0.5    1, 4       3.00
//	p3  4 Mar  search   small/openai  svc                  1/0      0.5, 1     0.50
//	                                                    3 requests             6.50
//	current period
//	c1 10 Mar  support  gpt/openai    alice  session s1    1/0.5    2, 4       4.00
//	c2 11 Mar  support  gpt/openai    alice  session s1    2/0.5    2, 4       6.00
//	c3 11 Mar  support  gpt/openai    carol                1/0.5    2, 4       4.00
//	c4 15 Mar  search   small/openai  svc                  1/0      0.5, 1     0.50
//	c5 12 Mar  search   big/anthropic (none) session s2    1/0      10, 30    10.00
//	c6 13 Mar  support  MCP tool call (none) names s1                          0.25
//	c7 13 Mar  support  gpt/openai    dave   refused                           0
//	c8 13 Mar  support  claude/anthropic failed attempt, estimate              0.10
//	                                                    5 requests            24.85
//
// Outside: tenant other on 11 March (100.00) and acme on 1 March (50.00).
func seedPeriodFixture(t *testing.T, extra ...periodRecord) *evidence.Store {
	t.Helper()
	store, err := evidence.NewStore(filepath.Join(t.TempDir(), "evidence.db"), "costs-period-test-signing-key-0001")
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	gpt := func(id string, at time.Time, who *requestctx.Consumer, session string, in int, rates *evidence.PricingRates, cost float64) periodRecord {
		return periodRecord{id: id, agent: "support", at: at, model: "gpt", provider: "openai", in: in, out: million / 2, rates: rates, cost: cost, consumer: who, session: session, team: "care"}
	}
	storePeriodRecords(t, store,
		gpt("p1", utc(3, 3, 9), periodAlice, "s1", million, ratesGPTOld, 3),
		gpt("p2", utc(3, 3, 10), periodBob, "", million, ratesGPTOld, 3),
		periodRecord{id: "p3", agent: "search", at: utc(3, 4, 9), model: "small", provider: "openai", in: million, rates: ratesSmall, cost: 0.5, consumer: periodSvc},
		gpt("c1", utc(3, 10, 9), periodAlice, "s1", million, ratesGPTNew, 4),
		gpt("c2", utc(3, 11, 9), periodAlice, "s1", 2*million, ratesGPTNew, 6),
		gpt("c3", utc(3, 11, 10), periodCarol, "", million, ratesGPTNew, 4),
		periodRecord{id: "c4", agent: "search", at: utc(3, 15, 9), model: "small", provider: "openai", in: million, rates: ratesSmall, cost: 0.5, consumer: periodSvc},
		periodRecord{id: "c5", agent: "search", at: utc(3, 12, 9), model: "big", provider: "anthropic", in: million, rates: ratesBig, cost: 10, session: "s2"},
		periodRecord{id: "c6", agent: "support", typ: "mcp", at: utc(3, 13, 9), cost: 0.25, session: "s1", team: "care"},
		periodRecord{id: "c7", agent: "support", at: utc(3, 13, 10), model: "gpt", provider: "openai", consumer: periodDave, denied: true, team: "care"},
		periodRecord{id: "c8", agent: "support", typ: "gateway_failover_attempt", at: utc(3, 13, 11), model: "claude", provider: "anthropic", cost: 0.1, failed: true, team: "care"},
		periodRecord{id: "o1", tenant: "other", agent: "support", at: utc(3, 11, 9), model: "gpt", provider: "openai", in: million, rates: ratesGPTNew, cost: 100, consumer: periodAlice},
		periodRecord{id: "o2", agent: "support", at: utc(3, 1, 9), model: "gpt", provider: "openai", in: million, rates: ratesGPTOld, cost: 50, consumer: periodBob},
	)
	storePeriodRecords(t, store, extra...)
	return store
}

func buildPeriod(t *testing.T, store *evidence.Store, q PeriodQuery) *PeriodReport {
	t.Helper()
	if q.AsOf.IsZero() {
		q.AsOf = periodAsOf
	}
	if q.Preset == "" {
		q.Preset = Preset7Days
	}
	if q.TenantID == "" && !q.AllTenants {
		q.TenantID = "acme"
	}
	rep, err := BuildPeriodReport(context.Background(), store, q, "USD")
	require.NoError(t, err)
	return rep
}

func assertValue(t *testing.T, want float64, got *float64, msg string) {
	t.Helper()
	if assert.NotNil(t, got, msg) {
		assert.InDelta(t, want, *got, eps, msg)
	}
}

func assertChange(t *testing.T, absolute, relative float64, got Change, msg string) {
	t.Helper()
	assertValue(t, absolute, got.Absolute, msg+": absolute")
	assertValue(t, relative, got.Relative, msg+": relative")
	assert.Empty(t, got.Reasons, msg)
}

// TestPeriodReport_FiguresAndChange (#645): the period's figures and their
// change against the previous period of equal length.
func TestPeriodReport_FiguresAndChange(t *testing.T) {
	rep := buildPeriod(t, seedPeriodFixture(t), PeriodQuery{})

	assert.Equal(t, PeriodReportVersion, rep.ReportVersion)
	assert.Equal(t, PeriodScope{TenantScope: TenantScopeTenant, TenantID: "acme"}, rep.Scope)
	assert.Equal(t, utc(3, 9, 0), rep.Period.From)
	assert.Equal(t, utc(3, 2, 0), rep.PreviousPeriod.From)

	cur, prev := rep.Current, rep.Previous
	assertAmounts(t, usd(24.85), cur.Receipt.Amounts, "current spend")
	assertAmounts(t, usd(6.5), prev.Receipt.Amounts, "previous spend")
	assertValue(t, 24.85, cur.Receipt.Total, "current total")
	assert.Equal(t, 8, cur.Receipt.Records)

	// c7 was refused and c8 is an attempt of a request, not one; the tool
	// call is not a model request.
	assert.Equal(t, 5, cur.ModelRequests)
	assert.Equal(t, 1, cur.RefusedRequests)
	assert.Equal(t, 3, prev.ModelRequests)
	assertAmounts(t, usd(24.6), cur.RequestCost.Amounts, "request cost holds the failed attempt, once")
	assertAmounts(t, usd(0.25), cur.OtherCost.Amounts, "the tool call")
	assertValue(t, 24.6/5, cur.CostPerRequest.Value, "cost per request")
	assert.Equal(t, "USD", cur.CostPerRequest.Currency)
	assertValue(t, 6.5/3, prev.CostPerRequest.Value, "previous cost per request")

	// Dave's refused request is his activity; the service is not a person.
	// Seven governed requests (the failed attempt is not one); c5 and the
	// tool call c6 establish no consumer.
	assert.Equal(t, evidence.ActiveConsumers{Humans: 3, Services: 1, Requests: 7, Unidentified: 2}, cur.ActiveConsumers)
	assert.Equal(t, evidence.ActiveConsumers{Humans: 2, Services: 1, Requests: 3}, prev.ActiveConsumers)

	assertChange(t, 18.35, 18.35/6.5, rep.Change.Spend["USD"], "spend")
	assert.Len(t, rep.Change.Spend, 1)
	assertChange(t, 2, 2.0/3, rep.Change.ModelRequests, "model requests")
	assertChange(t, 24.6/5-6.5/3, (24.6/5-6.5/3)/(6.5/3), rep.Change.CostPerRequest, "cost per request")
	assertChange(t, 1, 0.5, rep.Change.ActiveHumans, "active people")
	assert.Equal(t, PricingUnknown, rep.Change.PricingIdentity, "no pricing identity was recorded")

	// No cache counts were reported: a share of cached input is unknown, not 0.
	assert.Nil(t, cur.CacheReadShare.Value)
}

// TestPeriodReport_Trend (#645): one bucket per UTC day of the period, also
// the empty ones; amounts and requests add up to the period's, people do not.
func TestPeriodReport_Trend(t *testing.T) {
	rep := buildPeriod(t, seedPeriodFixture(t), PeriodQuery{})
	type day struct {
		start            time.Time
		amount           float64
		requests         int
		humans, services int
		provisional      bool
	}
	got := func(buckets []TrendBucket) []day {
		var out []day
		for _, b := range buckets {
			out = append(out, day{b.Start, b.Amounts["USD"], b.ModelRequests, b.ActiveHumans, b.ActiveServices, b.Provisional})
		}
		return out
	}
	round := func(days []day) []day {
		for i := range days {
			days[i].amount = float64(int64(days[i].amount*1e6+0.5)) / 1e6
		}
		return days
	}
	assert.Equal(t, []day{
		{start: utc(3, 9, 0)},
		{utc(3, 10, 0), 4, 1, 1, 0, false},
		{utc(3, 11, 0), 10, 2, 2, 0, false},
		{utc(3, 12, 0), 10, 1, 0, 0, false},
		{utc(3, 13, 0), 0.35, 0, 1, 0, false},
		{start: utc(3, 14, 0)},
		{utc(3, 15, 0), 0.5, 1, 0, 1, true},
	}, round(got(rep.Trend)))
	assert.Equal(t, []day{
		{start: utc(3, 2, 0)},
		{utc(3, 3, 0), 6, 2, 2, 0, false},
		{utc(3, 4, 0), 0.5, 1, 0, 1, false},
		{start: utc(3, 5, 0)},
		{start: utc(3, 6, 0)},
		{start: utc(3, 7, 0)},
		{start: utc(3, 8, 0)},
	}, round(got(rep.PreviousTrend)))
	assert.Equal(t, TokenCounts{Input: 3 * million, Output: million}, rep.Trend[2].Tokens)

	// Today is read by the hour, against yesterday up to the same hour.
	today := buildPeriod(t, seedPeriodFixture(t), PeriodQuery{Preset: PresetToday})
	require.Len(t, today.Trend, 12)
	require.Len(t, today.PreviousTrend, 12)
	assert.InDelta(t, 0.5, today.Trend[9].Amounts["USD"], eps)
	assert.True(t, today.Trend[11].Provisional)
	assert.False(t, today.Trend[10].Provisional)
}

func rowByKey(t *testing.T, rep *PeriodReport, key string, unknown bool) BreakdownRow {
	t.Helper()
	for i := range rep.Breakdown.Rows {
		if r := &rep.Breakdown.Rows[i]; r.Key == key && r.UnknownConsumer == unknown {
			return *r
		}
	}
	require.Failf(t, "no row", "%q (unknown consumer %v) in %+v", key, unknown, rep.Breakdown.Rows)
	return BreakdownRow{}
}

func rowKeys(rep *PeriodReport) []string {
	var out []string
	for i := range rep.Breakdown.Rows {
		k := rep.Breakdown.Rows[i].Key
		if rep.Breakdown.Rows[i].UnknownConsumer {
			k = "(unknown)"
		}
		out = append(out, k)
	}
	return out
}

// TestPeriodReport_Breakdown (#645): every dimension partitions the period's
// records, ranks them by amount and compares each row with its own previous
// period. The application team and the consumer's team are different facts.
func TestPeriodReport_Breakdown(t *testing.T) {
	store := seedPeriodFixture(t)
	for _, d := range Dimensions() {
		t.Run("partition/"+string(d), func(t *testing.T) {
			rep := buildPeriod(t, store, PeriodQuery{Dimension: d})
			var spend, previous, share float64
			requests, previousRequests := 0, 0
			for _, r := range rep.Breakdown.Rows {
				spend += r.Spend.Amounts["USD"]
				previous += r.PreviousSpend.Amounts["USD"]
				requests += r.ModelRequests
				previousRequests += r.PreviousModelRequests
				if r.Share != nil {
					share += *r.Share
				}
			}
			assert.InDelta(t, 24.85, spend, eps)
			assert.InDelta(t, 6.5, previous, eps)
			assert.Equal(t, 5, requests)
			assert.Equal(t, 3, previousRequests)
			assert.InDelta(t, 1, share, eps)
		})
	}

	t.Run("application", func(t *testing.T) {
		rep := buildPeriod(t, store, PeriodQuery{})
		assert.Equal(t, []string{"support", "search"}, rowKeys(rep))
		support := rowByKey(t, rep, "support", false)
		assert.Equal(t, "acme", support.TenantID)
		assertAmounts(t, usd(14.35), support.Spend.Amounts, "support")
		assertValue(t, 14.35/24.85, support.Share, "share")
		assert.Equal(t, 3, support.ModelRequests)
		assertValue(t, 14.1/3, support.CostPerRequest.Value, "the tool call is not request cost")
		assertValue(t, 3, ptrFloat(support.ActiveHumans), "alice, carol and dave")
		assertChange(t, 8.35, 8.35/6, support.SpendChange["USD"], "support change")
		search := rowByKey(t, rep, "search", false)
		assertValue(t, 0, ptrFloat(search.ActiveHumans), "a service and an unknown consumer are not people")
		assertChange(t, 10, 20, search.SpendChange["USD"], "search change")
	})

	t.Run("model", func(t *testing.T) {
		rep := buildPeriod(t, store, PeriodQuery{Dimension: DimensionModel})
		// "" is the tool call, which has no model.
		assert.Equal(t, []string{"gpt", "big", "small", "", "claude"}, rowKeys(rep))
		big := rowByKey(t, rep, "big", false)
		assert.Nil(t, big.ActiveHumans, "people are not counted per model")
		// A model new in the period has an absolute change and no percentage.
		c := big.SpendChange["USD"]
		assertValue(t, 10, c.Absolute, "new model")
		assert.Nil(t, c.Relative)
		assert.Equal(t, []economics.NotComparableReason{economics.ReasonZeroBaseline}, c.Reasons)
		claude := rowByKey(t, rep, "claude", false)
		assert.Equal(t, []economics.Unavailable{economics.UnavailableZeroDenominator}, claude.CostPerRequest.Unavailable,
			"an attempt without an admitted request has no cost per request")
	})

	t.Run("consumer department", func(t *testing.T) {
		rep := buildPeriod(t, store, PeriodQuery{Dimension: DimensionConsumerDepartment})
		assert.Equal(t, []string{"(unknown)", "cs", "sales", ""}, rowKeys(rep))
		unknown := rowByKey(t, rep, "", true)
		assertAmounts(t, usd(10.35), unknown.Spend.Amounts, "no consumer was established: c5, c6, c8")
		assert.Nil(t, unknown.ActiveHumans)
		cs := rowByKey(t, rep, "cs", false)
		assertAmounts(t, usd(10), cs.Spend.Amounts, "alice")
		assertAmounts(t, usd(6), cs.PreviousSpend.Amounts, "alice and bob")
		assertValue(t, 1, ptrFloat(cs.ActiveHumans), "bob was not active in the period")
		sales := rowByKey(t, rep, "sales", false)
		assert.Equal(t, 1, sales.ModelRequests)
		assertValue(t, 2, ptrFloat(sales.ActiveHumans), "carol, and dave whose request was refused")
		// The service has no department; that is not an unknown consumer.
		assertAmounts(t, usd(0.5), rowByKey(t, rep, "", false).Spend.Amounts, "service without a department")
	})

	t.Run("consumer", func(t *testing.T) {
		rep := buildPeriod(t, store, PeriodQuery{Dimension: DimensionConsumer})
		assert.Equal(t, []string{"(unknown)", "p-alice", "p-carol", "svc-index", "p-bob", "p-dave"}, rowKeys(rep))
		alice := rowByKey(t, rep, "p-alice", false)
		assert.Equal(t, "human", alice.PrincipalType)
		assertChange(t, 7, 7.0/3, alice.SpendChange["USD"], "alice")
		assert.Equal(t, "service", rowByKey(t, rep, "svc-index", false).PrincipalType)
		// Bob was active before the period only: he keeps his history.
		bob := rowByKey(t, rep, "p-bob", false)
		assert.Empty(t, bob.Spend.Amounts)
		assertChange(t, -3, -1, bob.SpendChange["USD"], "bob")
	})

	t.Run("application team is not the consumer's team", func(t *testing.T) {
		app := buildPeriod(t, store, PeriodQuery{Dimension: DimensionApplicationTeam})
		assert.Equal(t, []string{"care", ""}, rowKeys(app))
		assertAmounts(t, usd(14.35), rowByKey(t, app, "care", false).Spend.Amounts, "every record of the use case owned by care")
		consumer := buildPeriod(t, store, PeriodQuery{Dimension: DimensionConsumerTeam})
		assertAmounts(t, usd(10), rowByKey(t, consumer, "tier-1", false).Spend.Amounts, "alice's team")
		assertAmounts(t, usd(4.5), rowByKey(t, consumer, "", false).Spend.Amounts, "carol and the service have no team")
	})
}

func ptrFloat(v *int) *float64 {
	if v == nil {
		return nil
	}
	return ptr(float64(*v))
}

// TestPeriodReport_Sessions (#645, D43–D54): the period's cost is in
// identified sessions or in ungrouped activity, and the two add up to it. A
// tool record that names a session id is correlation, not membership.
func TestPeriodReport_Sessions(t *testing.T) {
	rep := buildPeriod(t, seedPeriodFixture(t), PeriodQuery{})
	s := rep.Sessions
	assert.Equal(t, 2, s.Sessions)
	assert.Equal(t, 3, s.Identified.Records)
	assertAmounts(t, usd(20), s.Identified.Spend.Amounts, "c1, c2 and c5")
	assert.Equal(t, 5, s.Ungrouped.Records)
	assertAmounts(t, usd(4.85), s.Ungrouped.Spend.Amounts, "ungrouped")
	assertAmounts(t, usd(4.6), s.Ungrouped.RequestOnly.Spend.Amounts, "c3, c4, c8")
	assert.Equal(t, 4, s.Ungrouped.RequestOnly.Records)
	assertAmounts(t, usd(0.25), s.Ungrouped.ExternalCorrelation.Spend.Amounts, "the tool call that names s1")
	assert.Zero(t, s.Ungrouped.AmbiguousIdentifier.Records)
	assertValue(t, 10, s.CostPerSession.Value, "cost per session, in the period")
	assertValue(t, 20/24.85, s.Coverage.Value, "coverage")

	assert.Nil(t, s.List, "the list is read only when asked for")

	t.Run("the list is the counted sessions, with figures of the period", func(t *testing.T) {
		list := buildPeriod(t, seedPeriodFixture(t), PeriodQuery{SessionList: true}).Sessions.List
		require.Len(t, list, 2)
		assert.Equal(t, SessionRow{
			TenantID: "acme", AgentID: "search", SessionID: "s2", Requests: 1,
			Spend: Amount{Amounts: usd(10)}, FirstActivity: utc(3, 12, 9), LastActivity: utc(3, 12, 9),
		}, list[0], "most recently active first; no consumer on its records is the unknown owner")
		assert.Equal(t, SessionRow{
			TenantID: "acme", AgentID: "support", SessionID: "s1", OwnerPrincipalID: "p-alice", OwnerType: "human", Requests: 2,
			Spend: Amount{Amounts: usd(10)}, FirstActivity: utc(3, 10, 9), LastActivity: utc(3, 11, 9), BeganEarlier: true,
		}, list[1], "c1 and c2 only: p1 is before the period and marks it; the tool call that names s1 is not a member")
	})

	t.Run("no identified session is not a measured zero", func(t *testing.T) {
		rep := buildPeriod(t, seedPeriodFixture(t), PeriodQuery{Preset: PresetToday})
		assert.Zero(t, rep.Sessions.Sessions)
		none := []economics.Unavailable{economics.UnavailableNoIdentifiedSessions}
		assert.Equal(t, Ratio{Unavailable: none}, rep.Sessions.CostPerSession)
		assert.Equal(t, Ratio{Unavailable: none}, rep.Sessions.Coverage)
		assertAmounts(t, usd(0.5), rep.Sessions.Ungrouped.Spend.Amounts, "all of today is ungrouped")
	})

	t.Run("an identifier with two owners is not a session", func(t *testing.T) {
		store := seedPeriodFixture(t,
			periodRecord{id: "x1", agent: "support", at: utc(3, 12, 10), model: "gpt", provider: "openai", in: million, rates: ratesGPTNew, cost: 2, consumer: periodAlice, session: "shared"},
			periodRecord{id: "x2", agent: "support", at: utc(3, 12, 11), model: "gpt", provider: "openai", in: million, rates: ratesGPTNew, cost: 2, consumer: periodCarol, session: "shared"},
		)
		s := buildPeriod(t, store, PeriodQuery{}).Sessions
		assert.Equal(t, 2, s.Sessions, "s1 and s2; the shared identifier is not counted or divided")
		assert.Equal(t, 1, s.AmbiguousIdentifiers)
		assertAmounts(t, usd(20), s.Identified.Spend.Amounts, "identified")
		assert.Equal(t, 2, s.Ungrouped.AmbiguousIdentifier.Records)
		assertAmounts(t, usd(4), s.Ungrouped.AmbiguousIdentifier.Spend.Amounts, "ambiguous")
		assertAmounts(t, usd(8.85), s.Ungrouped.Spend.Amounts, "ungrouped holds it: nothing leaves the period")
		assertValue(t, 10, s.CostPerSession.Value, "the same records on both sides")
	})
}

// TestPeriodReport_Consumers (#645 on #644): who consumed, from the consumer
// recorded on each record. Three windows of distinct consumers, never sums.
func TestPeriodReport_Consumers(t *testing.T) {
	rep := buildPeriod(t, seedPeriodFixture(t), PeriodQuery{})
	c := rep.Consumers
	require.Len(t, c.ByType, 3)
	human, service, unknown := c.ByType[0], c.ByType[1], c.ByType[2]
	assert.Equal(t, []string{"human", "service", "unknown"}, []string{human.Type, service.Type, unknown.Type})
	assert.Equal(t, 4, human.Records)
	assert.Equal(t, 3, human.ModelRequests)
	assertAmounts(t, usd(14), human.Spend.Amounts, "people")
	assertAmounts(t, usd(0.5), service.Spend.Amounts, "services")
	assert.Equal(t, 3, unknown.Records)
	assertAmounts(t, usd(10.35), unknown.Spend.Amounts, "no consumer established")
	assertValue(t, 14.5/24.85, c.AttributionCoverage.Value, "attributed part of the amount")

	require.Len(t, c.ActiveWindows, 3)
	assert.Equal(t, ActiveWindow{Window: "1d", From: utc(3, 15, 0), To: periodAsOf, ActiveConsumers: evidence.ActiveConsumers{Services: 1, Requests: 1}}, c.ActiveWindows[0])
	assert.Equal(t, ActiveWindow{Window: "7d", From: utc(3, 9, 0), To: periodAsOf, ActiveConsumers: evidence.ActiveConsumers{Humans: 3, Services: 1, Requests: 7, Unidentified: 2}}, c.ActiveWindows[1])
	// Bob was last active on 3 March (and 1 March): inside 30 days, not 7.
	assert.Equal(t, ActiveWindow{Window: "30d", From: utc(2, 14, 0), To: periodAsOf, ActiveConsumers: evidence.ActiveConsumers{Humans: 4, Services: 1, Requests: 11, Unidentified: 2}}, c.ActiveWindows[2])

	// The windows do not depend on the preset that was asked for.
	today := buildPeriod(t, seedPeriodFixture(t), PeriodQuery{Preset: PresetToday})
	assert.Equal(t, c.ActiveWindows, today.Consumers.ActiveWindows)
}

// TestPeriodReport_Drivers (#645, D77): the change in spend is split into
// measured contributions that add up to it exactly. Hand calculation:
//
//	average cost per request before   6.50 / 3
//	request volume   (5 − 3) × 6.50/3                               =  4.3333
//	model mix        3×3.00 (gpt) + 1×0.50 (small) + 10.00 (big, new)
//	                 − 5 × 6.50/3                                   =  8.6667
//	gpt within       14.00 − 3×3.00                                 =  5.00
//	  recorded prices   4M input tokens × (2 − 1) per 1M            =  4.00
//	  tokens/request    (4M×1 + 1.5M×4) − 3/2 × (2M×1 + 1M×4)       =  1.00
//	other activity   the tool call                                  =  0.25
//	not explained    the failed attempt on a model without requests =  0.10
//	total                                                             18.35
func TestPeriodReport_Drivers(t *testing.T) {
	d := buildPeriod(t, seedPeriodFixture(t), PeriodQuery{}).Drivers
	assert.Empty(t, d.Unavailable)
	assert.Equal(t, "USD", d.Currency)
	assertValue(t, 18.35, d.Total, "total")
	assertValue(t, 2*6.5/3, d.RequestVolume, "request volume")
	assertValue(t, 19.5-5*6.5/3, d.ModelMix, "model mix")
	assertValue(t, 4, d.RecordedPrices, "recorded prices")
	assertValue(t, 1, d.TokensPerRequest, "tokens per request")
	assertValue(t, 0, d.WithinModelNotSeparated, "nothing left inside a model")
	assertValue(t, 0.25, d.OtherActivity, "other activity")
	assertValue(t, 0.1, d.NotExplained, "not explained")
	assert.Equal(t, 2, d.ModelsSeparated)
	assert.Zero(t, d.ModelsNotSeparated)
	assert.InDelta(t, *d.Total, *d.RequestVolume+*d.ModelMix+*d.RecordedPrices+*d.TokensPerRequest+*d.WithinModelNotSeparated+*d.OtherActivity+*d.NotExplained, eps,
		"the contributions are the whole difference")

	t.Run("a model without recorded rates is not split into prices and usage", func(t *testing.T) {
		// The same traffic for use case search, with no rates on the previous
		// period's record: the 0.50 rise inside the model is reported, and
		// none of it is called a usage change.
		store := seedPeriodFixture(t,
			periodRecord{id: "n0", agent: "legacy", at: utc(3, 3, 9), model: "old", provider: "openai", in: million, cost: 1},
			periodRecord{id: "n1", agent: "legacy", at: utc(3, 10, 9), model: "old", provider: "openai", in: million, rates: ratesGPTNew, cost: 1.5},
		)
		d := buildPeriod(t, store, PeriodQuery{AgentID: "legacy"}).Drivers
		assertValue(t, 0.5, d.Total, "total")
		assertValue(t, 0, d.RequestVolume, "one request each")
		assertValue(t, 0, d.ModelMix, "one model")
		assert.Nil(t, d.RecordedPrices)
		assert.Nil(t, d.TokensPerRequest)
		assertValue(t, 0.5, d.WithinModelNotSeparated, "within the model, not separated")
		assert.Equal(t, 1, d.ModelsNotSeparated)
	})

	t.Run("a cost that the recorded rates do not reproduce stays unseparated", func(t *testing.T) {
		// 1M input tokens at 2 per 1M is 2.00; the record says 2.30.
		store := seedPeriodFixture(t,
			periodRecord{id: "r0", agent: "adj", at: utc(3, 3, 9), model: "gpt", provider: "openai", in: million, rates: ratesGPTOld, cost: 1},
			periodRecord{id: "r1", agent: "adj", at: utc(3, 10, 9), model: "gpt", provider: "openai", in: million, rates: ratesGPTNew, cost: 2.3},
		)
		d := buildPeriod(t, store, PeriodQuery{AgentID: "adj"}).Drivers
		assertValue(t, 1.3, d.Total, "total")
		assertValue(t, 1, d.RecordedPrices, "the recorded rate change")
		assertValue(t, 0, d.TokensPerRequest, "same tokens per request")
		assertValue(t, 0.3, d.WithinModelNotSeparated, "the rest is not attributed")
	})

	t.Run("extended cache writes are priced at their own recorded rate", func(t *testing.T) {
		// #584. One request each side, 1M cache-write tokens, rates unchanged.
		// Before: all standard, 1M × 3.75 = 3.75. Now: half extended,
		// 0.5M × 3.75 + 0.5M × 6 = 4.875. The 1.125 rise is a change in what
		// was used, at unchanged recorded prices.
		rates := &evidence.PricingRates{InputPer1M: 3, OutputPer1M: 15, CacheReadPer1M: 0.3, CacheWritePer1M: 3.75, CacheWriteExtendedPer1M: 6}
		store := seedPeriodFixture(t,
			periodRecord{id: "w0", agent: "writes", at: utc(3, 3, 9), model: "claude", provider: "anthropic", cw: million, rates: rates, cost: 3.75},
			periodRecord{id: "w1", agent: "writes", at: utc(3, 10, 9), model: "claude", provider: "anthropic", cw: million, cwe: million / 2, rates: rates, cost: 4.875},
		)
		rep := buildPeriod(t, store, PeriodQuery{AgentID: "writes"})
		d := rep.Drivers
		assertValue(t, 1.125, d.Total, "total")
		assertValue(t, 0, d.RecordedPrices, "the recorded rates did not change")
		assertValue(t, 1.125, d.TokensPerRequest, "the extended part at the extended rate")
		assertValue(t, 0, d.WithinModelNotSeparated, "the recorded rates reproduce the cost")
		assert.Equal(t, int64(million), rep.Current.Receipt.Tokens.CacheWrite)
		assert.Equal(t, int64(million/2), rep.Current.Receipt.Tokens.CacheWriteExtended, "the extended part is a part of the write total")
	})

	t.Run("a cache-write estimate is not split into prices and usage", func(t *testing.T) {
		// The extended part had no extended rate: the recorded cost is an
		// estimate, so the rise inside the model is reported unseparated.
		rates := &evidence.PricingRates{InputPer1M: 3, OutputPer1M: 15, CacheReadPer1M: 0.3, CacheWritePer1M: 3.75}
		store := seedPeriodFixture(t,
			periodRecord{id: "x0", agent: "est", at: utc(3, 3, 9), model: "claude", provider: "anthropic", cw: million, rates: rates, cost: 3.75},
			periodRecord{id: "x1", agent: "est", at: utc(3, 10, 9), model: "claude", provider: "anthropic", cw: 2 * million, cwe: million, rates: rates, cost: 7.5, basis: economics.BasisCacheWriteEstimate},
		)
		d := buildPeriod(t, store, PeriodQuery{AgentID: "est"}).Drivers
		assertValue(t, 3.75, d.Total, "total")
		assert.Nil(t, d.RecordedPrices)
		assert.Nil(t, d.TokensPerRequest)
		assertValue(t, 3.75, d.WithinModelNotSeparated, "within the model, not separated")
		assert.Equal(t, 1, d.ModelsNotSeparated)

		// The receipt says its amount contains a cache-write estimate.
		r := buildPeriod(t, store, PeriodQuery{AgentID: "est"}).Current.Receipt
		assert.Equal(t, 1, r.ByPricing[economics.PricingCacheWriteEstimate].Records)
		assert.Equal(t, 1, r.ByPricingBasis[economics.BasisCacheWriteEstimate])
		var gap *Gap
		for i := range r.Completeness {
			if r.Completeness[i].Code == economics.IncompleteCacheWriteEstimate {
				gap = &r.Completeness[i]
			}
		}
		require.NotNil(t, gap, "an estimated cache-write amount is a stated gap, not a complete priced measurement")
		assert.Equal(t, 1, gap.Records)
	})

	t.Run("a cache-write estimate beside cache tokens at the input rate keeps both statements", func(t *testing.T) {
		// No read rate, and a write of an unknown class: 1M read at the
		// input rate (3) and 1M written at the highest write rate (6) were
		// recorded as 9. Tokens at the recorded rates would give 3 + 3.75.
		rates := &evidence.PricingRates{InputPer1M: 3, OutputPer1M: 15, CacheWritePer1M: 3.75, CacheWriteExtendedPer1M: 6}
		store := seedPeriodFixture(t,
			periodRecord{id: "b0", agent: "both", at: utc(3, 3, 9), model: "claude", provider: "anthropic", cr: million, rates: rates, cost: 3, basis: economics.BasisCacheFallback},
			periodRecord{id: "b1", agent: "both", at: utc(3, 10, 9), model: "claude", provider: "anthropic", cr: million, cw: million, rates: rates, cost: 9, basis: economics.BasisCacheFallbackWriteEstimate},
		)
		rep := buildPeriod(t, store, PeriodQuery{AgentID: "both"})
		d := rep.Drivers
		assertValue(t, 6, d.Total, "total")
		assert.Nil(t, d.RecordedPrices, "9 is not the tokens at the recorded rates: nothing is reconstructed as 6.75")
		assert.Nil(t, d.TokensPerRequest)
		assertValue(t, 6, d.WithinModelNotSeparated, "within the model, not separated")

		r := rep.Current.Receipt
		assertValue(t, 9, r.Total, "the recorded cost")
		assert.Equal(t, 1, r.ByPricingBasis[economics.BasisCacheFallbackWriteEstimate], "the recorded basis names both")
		assert.Equal(t, 1, r.ByPricing[economics.PricingCacheWriteEstimate].Records)
		var gap *Gap
		for i := range r.Completeness {
			if r.Completeness[i].Code == economics.IncompleteCacheWriteEstimate {
				gap = &r.Completeness[i]
			}
		}
		require.NotNil(t, gap)
		assert.Equal(t, 1, gap.Records)
	})

	t.Run("rates of a highest prompt-length tier are a stated upper estimate", func(t *testing.T) {
		// The recorded cost is the tokens at the recorded rates, so the
		// drivers separate it; what the receipt adds is that those rates
		// are the model's highest tier, for the records that carry a cost.
		rates := &evidence.PricingRates{InputPer1M: 10, OutputPer1M: 45, CacheReadPer1M: 1, HighestPromptTier: true}
		store := seedPeriodFixture(t,
			periodRecord{id: "t0", agent: "tier", at: utc(3, 3, 9), model: "gpt-tiered", provider: "openai", in: million, rates: rates, cost: 10},
			periodRecord{id: "t1", agent: "tier", at: utc(3, 10, 9), model: "gpt-tiered", provider: "openai", in: 2 * million, rates: rates, cost: 20},
			periodRecord{id: "t2", agent: "tier", at: utc(3, 10, 10), model: "gpt", provider: "openai", in: million, rates: ratesGPTNew, cost: 2},
		)
		rep := buildPeriod(t, store, PeriodQuery{AgentID: "tier"})
		r := rep.Current.Receipt
		assertValue(t, 22, r.Total, "the recorded cost is unchanged")
		assert.Equal(t, 2, r.ByPricing[economics.PricingPriced].Records)
		var gap *Gap
		for i := range r.Completeness {
			if r.Completeness[i].Code == economics.IncompletePromptTierEstimate {
				gap = &r.Completeness[i]
			}
		}
		require.NotNil(t, gap, "an amount at a highest-tier rate is not a complete priced measurement")
		assert.Equal(t, 1, gap.Records, "the record priced at the tiered model's rates, not the other one")
	})

	t.Run("no baseline", func(t *testing.T) {
		store := seedPeriodFixture(t, periodRecord{id: "f1", agent: "fresh", at: utc(3, 10, 9), model: "gpt", provider: "openai", in: million, rates: ratesGPTNew, cost: 2})
		rep := buildPeriod(t, store, PeriodQuery{AgentID: "fresh"})
		assert.Equal(t, Drivers{Unavailable: []economics.Unavailable{economics.UnavailableNoBaselineRequests}}, rep.Drivers)
		c := rep.Change.Spend["USD"]
		assertValue(t, 2, c.Absolute, "the absolute change stays")
		assert.Nil(t, c.Relative, "no percentage over a zero baseline")
		assert.Equal(t, []economics.NotComparableReason{economics.ReasonZeroBaseline}, c.Reasons)
		assert.Equal(t, []economics.NotComparableReason{economics.ReasonEmptySide}, rep.Change.CostPerRequest.Reasons)
	})
}

// TestPeriodReport_CurrenciesAreNeverCombined (#645, D31): amounts stay in
// their recorded currency, an amount without one has no unit, and nothing
// that needs one amount is derived from several.
func TestPeriodReport_CurrenciesAreNeverCombined(t *testing.T) {
	store := seedPeriodFixture(t,
		periodRecord{id: "e1", agent: "emea", at: utc(3, 11, 12), model: "gpt", provider: "openai", in: million, rates: ratesGPTNew, cost: 7, currency: "EUR"},
		periodRecord{id: "u1", agent: "old", at: utc(3, 11, 13), model: "gpt", provider: "openai", in: million, cost: 0.75, currency: "none"},
	)
	rep := buildPeriod(t, store, PeriodQuery{})
	assertAmounts(t, map[string]float64{"USD": 24.85, "EUR": 7}, rep.Current.Receipt.Amounts, "per currency")
	assert.Nil(t, rep.Current.Receipt.Total, "no single total")
	require.NotNil(t, rep.Current.Receipt.UnknownCurrency)
	assert.InDelta(t, 0.75, rep.Current.Receipt.UnknownCurrency.Amount, eps)

	assertChange(t, 18.35, 18.35/6.5, rep.Change.Spend["USD"], "USD against USD")
	eur := rep.Change.Spend["EUR"]
	assertValue(t, 7, eur.Absolute, "EUR against no EUR")
	assert.Nil(t, eur.Relative)
	assert.Len(t, rep.Change.Spend, 2, "an amount without a currency is compared with nothing")

	noSingle := []economics.Unavailable{economics.UnavailableNoSingleCurrency}
	assert.Equal(t, noSingle, rep.Current.CostPerRequest.Unavailable)
	assert.Equal(t, []economics.NotComparableReason{economics.ReasonCurrencyMismatch}, rep.Change.CostPerRequest.Reasons)
	assert.Equal(t, Drivers{Unavailable: noSingle}, rep.Drivers)
	assert.Equal(t, noSingle, rep.Sessions.Coverage.Unavailable)
	assert.Equal(t, noSingle, rep.Consumers.AttributionCoverage.Unavailable)

	// Ranked in the report's currency; the others follow and are not ranked
	// against it. The unknown-currency row keeps its amount without a unit.
	assert.Equal(t, []string{"support", "search", "emea", "old"}, rowKeys(rep))
	emea := rowByKey(t, rep, "emea", false)
	assertAmounts(t, map[string]float64{"EUR": 7}, emea.Spend.Amounts, "emea")
	assert.Nil(t, emea.Share, "a row without a USD amount has no share of the USD amount")
	assertValue(t, 7, emea.CostPerRequest.Value, "one currency inside the row")
	assert.Equal(t, "EUR", emea.CostPerRequest.Currency)
	old := rowByKey(t, rep, "old", false)
	assert.Empty(t, old.Spend.Amounts)
	require.NotNil(t, old.Spend.UnknownCurrency)
	assert.Equal(t, UnknownCurrency{Records: 1, Amount: 0.75}, *old.Spend.UnknownCurrency)
	assert.Equal(t, noSingle, old.CostPerRequest.Unavailable)
	assert.InDelta(t, 0.75, rep.Trend[2].UnknownCurrencyAmount, eps)
	assert.InDelta(t, 7, rep.Trend[2].Amounts["EUR"], eps)
}

// TestPeriodReport_BreakdownCurrency (#645, review): with several recorded
// currencies the breakdown is ranked and shared in the one the reader
// names. No amount is converted, and a row without an amount in it follows
// every row that has one, never ranked against them.
func TestPeriodReport_BreakdownCurrency(t *testing.T) {
	store := seedPeriodFixture(t,
		periodRecord{id: "e1", agent: "emea", at: utc(3, 11, 12), model: "gpt", provider: "openai", in: million, rates: ratesGPTNew, cost: 7, currency: "EUR"},
		periodRecord{id: "e2", agent: "search", at: utc(3, 11, 13), model: "small", provider: "openai", in: million, rates: ratesSmall, cost: 1, currency: "EUR"},
	)
	usdRep := buildPeriod(t, store, PeriodQuery{})
	assert.Equal(t, "USD", usdRep.Breakdown.Currency)
	assert.Equal(t, []string{"support", "search", "emea"}, rowKeys(usdRep))

	rep := buildPeriod(t, store, PeriodQuery{Currency: "EUR"})
	assert.Equal(t, "USD", rep.Currency, "the report's currency is the pricing table's")
	assert.Equal(t, "EUR", rep.Breakdown.Currency)
	assert.Equal(t, []string{"emea", "search", "support"}, rowKeys(rep), "7 EUR, 1 EUR, then the row with USD only, whatever its 14.35 USD")
	assertValue(t, 7.0/8, rowByKey(t, rep, "emea", false).Share, "emea's part of the EUR amount")
	assertValue(t, 1.0/8, rowByKey(t, rep, "search", false).Share, "search's part of the EUR amount")
	assert.Nil(t, rowByKey(t, rep, "support", false).Share, "support has no EUR amount")
	// The same rows and amounts either way: only rank and share differ.
	for _, key := range rowKeys(rep) {
		assert.Equal(t, rowByKey(t, usdRep, key, false).Spend, rowByKey(t, rep, key, false).Spend, key)
	}
	assert.Equal(t, usdRep.Current.Receipt.Amounts, rep.Current.Receipt.Amounts)
	assert.Equal(t, usdRep.Current.CostPerRequest, rep.Current.CostPerRequest)

	// A currency nothing was recorded in ranks nothing.
	none := buildPeriod(t, store, PeriodQuery{Currency: "GBP"})
	for i := range none.Breakdown.Rows {
		assert.Nil(t, none.Breakdown.Rows[i].Share)
	}
	_, err := BuildPeriodReport(context.Background(), store, PeriodQuery{TenantID: "acme", Currency: "eur"}, "USD")
	assert.ErrorContains(t, err, "three-letter code")
}

// TestPeriodReport_NegativeAdjustmentsSuppressShares (#645, review): an
// adjustment below zero in one part makes the other parts add up to more
// than the whole. No share above 100% is shown and none is clamped: the
// percentage is absent and every amount stays.
func TestPeriodReport_NegativeAdjustmentsSuppressShares(t *testing.T) {
	negative := []economics.Unavailable{economics.UnavailableNonPositiveAmount}
	// Identified sessions hold 20.00 (s1 10.00, s2 10.00), the rest 4.85.
	// An adjustment of -6.00 outside any session, by nobody, on a use case
	// of its own: the rest is -1.15 and the period 18.85.
	store := seedPeriodFixture(t, periodRecord{id: "adj", agent: "ledger", at: utc(3, 14, 9), model: "gpt", provider: "openai", cost: -6})
	rep := buildPeriod(t, store, PeriodQuery{})
	assertAmounts(t, usd(18.85), rep.Current.Receipt.Amounts, "the period keeps the adjustment")

	s := rep.Sessions
	assertAmounts(t, usd(20), s.Identified.Spend.Amounts, "identified")
	assertAmounts(t, usd(-1.15), s.Ungrouped.Spend.Amounts, "ungrouped")
	assert.Equal(t, Ratio{Unavailable: negative}, s.Coverage, "20.00 of 18.85 is not a share")
	assertValue(t, 10, s.CostPerSession.Value, "the sessions' own amount is not adjusted")

	c := rep.Consumers
	assertAmounts(t, usd(14), c.ByType[0].Spend.Amounts, "people")
	assertAmounts(t, usd(4.35), c.ByType[2].Spend.Amounts, "no consumer: 10.35 less the adjustment")
	assertValue(t, 14.5/18.85, c.AttributionCoverage.Value, "people and services, both parts positive: a share")

	assert.Equal(t, []string{"support", "search", "ledger"}, rowKeys(rep))
	for i := range rep.Breakdown.Rows {
		assert.Nil(t, rep.Breakdown.Rows[i].Share, "%s: 14.35 and 10.50 of 18.85 would add up to 132%%", rep.Breakdown.Rows[i].Key)
	}
	assertAmounts(t, usd(-6), rowByKey(t, rep, "ledger", false).Spend.Amounts, "the row keeps its amount")
	// The trend of that use case keeps the sign: a reader that draws bars
	// from zero must not take the day for one without spend.
	ledger := buildPeriod(t, store, PeriodQuery{AgentID: "ledger"})
	var adjusted []float64
	for _, b := range ledger.Trend {
		if v := b.Amounts["USD"]; v != 0 {
			adjusted = append(adjusted, v)
		}
	}
	assert.Equal(t, []float64{-6}, adjusted, "one bucket, below zero")

	// The adjustment larger than what no consumer was recorded for.
	store = seedPeriodFixture(t, periodRecord{id: "adj", agent: "ledger", at: utc(3, 14, 9), model: "gpt", provider: "openai", cost: -12})
	rep = buildPeriod(t, store, PeriodQuery{})
	assert.Equal(t, Ratio{Unavailable: negative}, rep.Consumers.AttributionCoverage, "14.50 of 12.85 is not a share")
	assertAmounts(t, usd(12.85), rep.Current.Receipt.Amounts, "the period")

	// An adjustment inside the sessions below zero.
	store = seedPeriodFixture(t, periodRecord{id: "adj", agent: "search", at: utc(3, 14, 9), model: "big", provider: "anthropic", cost: -25, session: "s2"})
	rep = buildPeriod(t, store, PeriodQuery{})
	assertAmounts(t, usd(-5), rep.Sessions.Identified.Spend.Amounts, "identified")
	assert.Equal(t, Ratio{Unavailable: negative}, rep.Sessions.Coverage)
	assert.Equal(t, Ratio{Unavailable: negative}, rep.Sessions.CostPerSession)
}

// TestPeriodReport_ConsumerAttribution (#645, review): a count of people is
// a measurement only of the requests that identify their consumer. The
// report says how many governed requests did not, so that no reader takes
// requests through a shared key for an absence of people.
func TestPeriodReport_ConsumerAttribution(t *testing.T) {
	request := func(id string, day int, who *requestctx.Consumer) periodRecord {
		return periodRecord{id: id, agent: "support", at: utc(3, day, 9), model: "gpt", provider: "openai", in: million, rates: ratesGPTNew, cost: 2, consumer: who}
	}
	build := func(recs ...periodRecord) *PeriodReport {
		store, err := evidence.NewStore(filepath.Join(t.TempDir(), "evidence.db"), "costs-period-test-signing-key-0001")
		require.NoError(t, err)
		t.Cleanup(func() { _ = store.Close() })
		storePeriodRecords(t, store, recs...)
		return buildPeriod(t, store, PeriodQuery{})
	}
	unidentified := Change{Reasons: []economics.NotComparableReason{economics.ReasonConsumerUnidentified}}

	t.Run("none: shared keys only", func(t *testing.T) {
		rep := build(request("a", 10, nil), request("b", 11, nil), request("p", 3, nil))
		assert.Equal(t, evidence.ActiveConsumers{Requests: 2, Unidentified: 2}, rep.Current.ActiveConsumers, "nobody could be counted: not a measured zero")
		assert.Equal(t, unidentified, rep.Change.ActiveHumans)
		assert.Equal(t, 2, rep.Consumers.ByType[2].ModelRequests)
		assertValue(t, 0, rep.Consumers.AttributionCoverage.Value, "none of the 4.00 has a consumer")
		// The same holds per application and per day: a zero there would
		// read as nobody having used it.
		assert.True(t, rowByKey(t, rep, "support", false).ConsumersUnidentified, "the row's people are not measured")
		var unmeasured, quiet int
		for _, b := range rep.Trend {
			switch {
			case b.ConsumersUnidentified:
				unmeasured++
			case b.ModelRequests == 0:
				quiet++
			}
		}
		assert.Equal(t, 2, unmeasured, "the two days with shared-key requests")
		assert.Equal(t, len(rep.Trend)-2, quiet, "a day without a request is a measured zero, not flagged")
	})
	t.Run("partial", func(t *testing.T) {
		rep := build(request("a", 10, periodAlice), request("b", 11, nil), request("c", 11, nil), request("p", 3, periodAlice))
		assert.Equal(t, evidence.ActiveConsumers{Humans: 1, Requests: 3, Unidentified: 2}, rep.Current.ActiveConsumers)
		assertChange(t, 0, 0, rep.Change.ActiveHumans, "both periods identify someone")
		assertValue(t, 2.0/6, rep.Consumers.AttributionCoverage.Value, "attributed amount")
		support := rowByKey(t, rep, "support", false)
		assertValue(t, 1, ptrFloat(support.ActiveHumans), "alice")
		assert.False(t, support.ConsumersUnidentified, "someone is identified: a count")
		for _, b := range rep.Trend {
			assert.Equal(t, b.Start.Equal(utc(3, 11, 0)), b.ConsumersUnidentified, "%s: only the day of the two shared-key requests", b.Start)
		}
	})
	t.Run("full", func(t *testing.T) {
		rep := build(request("a", 10, periodAlice), request("b", 11, periodCarol), request("p", 3, periodAlice))
		assert.Equal(t, evidence.ActiveConsumers{Humans: 2, Requests: 2}, rep.Current.ActiveConsumers)
		assertChange(t, 1, 1, rep.Change.ActiveHumans, "one more person")
		assertValue(t, 1, rep.Consumers.AttributionCoverage.Value, "every amount has a consumer")
	})
	t.Run("identified, and no person among them", func(t *testing.T) {
		rep := build(request("a", 10, periodSvc), request("p", 3, periodSvc))
		assert.Equal(t, evidence.ActiveConsumers{Services: 1, Requests: 1}, rep.Current.ActiveConsumers, "a measured zero of people")
		assert.Equal(t, []economics.NotComparableReason{economics.ReasonZeroBaseline}, rep.Change.ActiveHumans.Reasons)
		assertValue(t, 0, rep.Change.ActiveHumans.Absolute, "no change")
	})
	t.Run("attribution began in this period", func(t *testing.T) {
		rep := build(request("a", 10, periodAlice), request("p", 3, nil))
		assert.Equal(t, unidentified, rep.Change.ActiveHumans, "one person now is not one more than an unmeasured period")
	})
}

// TestPeriodReport_Views (#645, review): a view is a part of the same
// report, from fewer reads. Every section it holds equals that section of
// the whole report, and the sections outside it hold nothing.
func TestPeriodReport_Views(t *testing.T) {
	store := seedPeriodFixture(t)
	full := buildPeriod(t, store, PeriodQuery{SessionList: true})
	assert.Empty(t, full.View)

	summary := buildPeriod(t, store, PeriodQuery{View: ViewSummary})
	assert.Equal(t, ViewSummary, summary.View)
	summary.Current.Receipt.GeneratedAt, summary.Previous.Receipt.GeneratedAt = full.Current.Receipt.GeneratedAt, full.Previous.Receipt.GeneratedAt
	assert.Equal(t, full.Current, summary.Current)
	assert.Equal(t, full.Previous, summary.Previous)
	assert.Equal(t, full.Change, summary.Change)
	assert.Equal(t, full.Trend, summary.Trend)
	assert.Equal(t, full.PreviousTrend, summary.PreviousTrend)
	assert.Equal(t, full.Consumers.ActiveWindows, summary.Consumers.ActiveWindows)
	assert.Empty(t, summary.Breakdown.Rows)
	assert.Empty(t, summary.Consumers.ByType)
	assert.Equal(t, SessionEconomics{}, summary.Sessions)
	assert.Equal(t, Drivers{}, summary.Drivers)
	assert.Nil(t, summary.BudgetDenials)

	sessions := buildPeriod(t, store, PeriodQuery{View: ViewSessions, SessionList: true})
	assert.Equal(t, ViewSessions, sessions.View)
	assert.Equal(t, full.Sessions, sessions.Sessions)
	assert.Len(t, sessions.Sessions.List, 2)
	assert.Equal(t, full.Period, sessions.Period)
	assert.Nil(t, sessions.Current.Receipt)
	assert.Empty(t, sessions.Trend)
	assert.Empty(t, sessions.Breakdown.Rows)

	// Every tenant, and one use case.
	all := buildPeriod(t, store, PeriodQuery{AllTenants: true, View: ViewSessions, SessionList: true})
	assert.Equal(t, buildPeriod(t, store, PeriodQuery{AllTenants: true, SessionList: true}).Sessions, all.Sessions)
	one := buildPeriod(t, store, PeriodQuery{AgentID: "support", View: ViewSummary})
	whole := buildPeriod(t, store, PeriodQuery{AgentID: "support"})
	assert.Equal(t, whole.Change, one.Change)
	assert.Equal(t, whole.Current.ModelRequests, one.Current.ModelRequests)

	_, err := BuildPeriodReport(context.Background(), store, PeriodQuery{TenantID: "acme", View: "trend"}, "USD")
	assert.ErrorContains(t, err, `unknown view "trend"`)
}

// TestPeriodReport_UnequalMonthsAreNotCompared (#645, D42): from the 29th
// of March the month has run for longer than all of February.
func TestPeriodReport_UnequalMonthsAreNotCompared(t *testing.T) {
	store := seedPeriodFixture(t, periodRecord{id: "feb", agent: "support", at: utc(2, 20, 9), model: "gpt", provider: "openai", in: million, rates: ratesGPTOld, cost: 5})
	rep := buildPeriod(t, store, PeriodQuery{Preset: PresetMonth, AsOf: utc(3, 30, 12)})
	assert.Equal(t, utc(2, 1, 0), rep.PreviousPeriod.From)
	assert.Equal(t, utc(3, 1, 0), rep.PreviousPeriod.To, "all of February, which is shorter")
	assert.False(t, rep.PreviousPeriod.EqualLength)
	unequal := []economics.NotComparableReason{economics.ReasonUnequalPeriodLength}
	assert.Equal(t, Change{Reasons: unequal}, rep.Change.Spend["USD"])
	assert.Equal(t, Change{Reasons: unequal}, rep.Change.ModelRequests)
	assert.Equal(t, Change{Reasons: unequal}, rep.Change.ActiveHumans)
	assert.Equal(t, unequal, rep.Change.CostPerRequest.Reasons)
	assert.Equal(t, Drivers{Unavailable: []economics.Unavailable{economics.UnavailableNotComparable}}, rep.Drivers)
	// Both months are still reported in full.
	assertAmounts(t, usd(81.35), rep.Current.Receipt.Amounts, "march: 6.50 + 24.85 and the 50.00 of 1 March")
	assertAmounts(t, usd(5), rep.Previous.Receipt.Amounts, "february")
	assert.Len(t, rep.PreviousTrend, 28)
}

// TestPeriodReport_SettlementAcrossThePeriod (#645, D76; review P0-1): a
// delegated request is decided on one record and its cost is booked on a
// later settlement record. Amounts stay in the period of the record that
// carries them and requests in the period of their decision. When the two
// fall in different periods, the period's request cost and its admitted
// requests are not the same requests: no cost per request is derived, for
// the period, for a row or for a driver, and every recorded amount stays.
func TestPeriodReport_SettlementAcrossThePeriod(t *testing.T) {
	delegated := func(id string, at time.Time) periodRecord {
		return periodRecord{id: id, agent: "support", at: at, model: "gpt", provider: "openai", basis: economics.BasisAwaitingSettlement, corr: "corr_" + id}
	}
	settled := func(id string, at time.Time, cost float64) periodRecord {
		return periodRecord{id: id + "_s", agent: "support", typ: evidence.InvocationTypeSettlement, at: at, model: "gpt", provider: "openai", in: million, rates: ratesGPTNew, cost: cost, corr: "corr_" + id}
	}
	crosses := []economics.Unavailable{economics.UnavailableSettlementCrosses}
	notCompared := Change{Reasons: []economics.NotComparableReason{economics.ReasonSettlementCrosses}}

	t.Run("carried in", func(t *testing.T) {
		// Decided on 8 March 23:00, settled on 9 March: the amount is in the
		// period, the request is not.
		store := seedPeriodFixture(t, delegated("d1", utc(3, 8, 23)), settled("d1", utc(3, 9, 1), 2))
		rep := buildPeriod(t, store, PeriodQuery{})
		assert.Equal(t, 5, rep.Current.ModelRequests, "a settlement record is not a second request")
		assert.Equal(t, SettlementFigures{CarriedIn: 1, CarriedInAmount: Amount{Amounts: usd(2)}}, rep.Current.Settlement)
		assertAmounts(t, usd(26.85), rep.Current.Receipt.Amounts, "the carried-in amount is recorded spend of the period")
		assertAmounts(t, usd(26.6), rep.Current.RequestCost.Amounts, "and request cost")
		assert.Equal(t, Ratio{Unavailable: crosses}, rep.Current.CostPerRequest, "26.60 over 5 requests would divide six requests' cost by five")
		assert.Equal(t, notCompared, rep.Change.CostPerRequest)
		assert.Equal(t, Drivers{Unavailable: crosses}, rep.Drivers, "every contribution is built on cost per request")
		support := rowByKey(t, rep, "support", false)
		assertAmounts(t, usd(16.35), support.Spend.Amounts, "the row keeps its amount")
		assert.Equal(t, Ratio{Unavailable: crosses}, support.CostPerRequest)
		assert.Equal(t, Ratio{Unavailable: crosses}, rowByKey(t, rep, "search", false).CostPerRequest, "the boundary is the scope's: no row is shown to be free of it")
		// Recorded spend is still compared: both amounts are complete.
		assertChange(t, 20.35, 20.35/6.5, rep.Change.Spend["USD"], "spend")
		// The decision was after 8 March 12:00, so it is in neither period.
		assert.Equal(t, 3, rep.Previous.ModelRequests)
		assertValue(t, 6.5/3, rep.Previous.CostPerRequest.Value, "the previous period is not crossed")
	})

	t.Run("carried into the previous period", func(t *testing.T) {
		store := seedPeriodFixture(t, delegated("d0", utc(3, 1, 23)), settled("d0", utc(3, 2, 1), 2))
		rep := buildPeriod(t, store, PeriodQuery{})
		assertValue(t, 24.6/5, rep.Current.CostPerRequest.Value, "the current period is not crossed")
		assert.Equal(t, Ratio{Unavailable: crosses}, rep.Previous.CostPerRequest)
		assert.Equal(t, notCompared, rep.Change.CostPerRequest)
		assert.Equal(t, Drivers{Unavailable: crosses}, rep.Drivers)
		assertValue(t, 14.1/3, rowByKey(t, rep, "support", false).CostPerRequest.Value, "a row of the current period")
	})

	t.Run("settled inside the period", func(t *testing.T) {
		store := seedPeriodFixture(t, delegated("d2", utc(3, 12, 10)), settled("d2", utc(3, 12, 11), 2))
		rep := buildPeriod(t, store, PeriodQuery{})
		assert.Equal(t, 6, rep.Current.ModelRequests, "the decision is the request")
		assert.Equal(t, SettlementFigures{CarriedInAmount: Amount{Amounts: map[string]float64{}}}, rep.Current.Settlement)
		assertValue(t, 26.6/6, rep.Current.CostPerRequest.Value, "request and cost in the same period")
		assert.NotNil(t, rep.Drivers.Total)
	})

	t.Run("pending", func(t *testing.T) {
		store := seedPeriodFixture(t, delegated("d3", utc(3, 15, 11)))
		rep := buildPeriod(t, store, PeriodQuery{})
		assert.Equal(t, 1, rep.Current.Settlement.Pending)
		assert.Equal(t, 6, rep.Current.ModelRequests, "the request is counted where it was decided")
		assertAmounts(t, usd(24.85), rep.Current.Receipt.Amounts, "its cost is not recorded yet")
		assert.Equal(t, Ratio{Unavailable: crosses}, rep.Current.CostPerRequest, "24.60 over 6 requests would count a request without its cost")
		assert.Equal(t, Change{Reasons: []economics.NotComparableReason{economics.ReasonPendingSettlement}}, rep.Change.Spend["USD"])
		assert.Equal(t, Drivers{Unavailable: crosses}, rep.Drivers)
		assert.Equal(t, Ratio{Unavailable: crosses}, rep.Sessions.CostPerSession, "a session's amount may still rise")
		assertAmounts(t, usd(20), rep.Sessions.Identified.Spend.Amounts, "the sessions keep their amount")
		assert.Equal(t, 1, gapCodes(t, rep.Current.Receipt)[economics.IncompletePendingSettlement])
	})
}

// TestPeriodReport_UnpricedUsageBlocksDerivedFigures (#645, D32): with
// unpriced usage in scope the recorded amount is a floor. It is reported,
// and nothing is divided by or compared with it.
func TestPeriodReport_UnpricedUsageBlocksDerivedFigures(t *testing.T) {
	store := seedPeriodFixture(t, periodRecord{id: "m1", agent: "support", at: utc(3, 12, 12), model: "mystery", provider: "openai", in: 300, cost: 0.00066, basis: economics.BasisDefaultEstimate})
	rep := buildPeriod(t, store, PeriodQuery{})
	require.Equal(t, 1, gapCodes(t, rep.Current.Receipt)[economics.IncompleteUnpricedUsage])
	unpriced := []economics.Unavailable{economics.UnavailableUnpricedUsage}
	assert.Equal(t, unpriced, rep.Current.CostPerRequest.Unavailable)
	assert.Equal(t, Change{Reasons: []economics.NotComparableReason{economics.ReasonUnpricedUsage}}, rep.Change.Spend["USD"])
	assert.Equal(t, Drivers{Unavailable: unpriced}, rep.Drivers)
	assertAmounts(t, usd(24.85066), rep.Current.Receipt.Amounts, "the recorded amount is still reported")
	// A row without unpriced usage keeps its figures.
	assertValue(t, 10.5/2, rowByKey(t, rep, "search", false).CostPerRequest.Value, "search")
}

// TestPeriodReport_ScopeIsTheReceiptOfTheSameWindow (#645 on #583): for one
// use case the period's figures are that use case's receipt of the same
// window. One projection, one classification.
func TestPeriodReport_ScopeIsTheReceiptOfTheSameWindow(t *testing.T) {
	store := seedReceiptFixture(t)
	ctx := context.Background()
	rep, err := BuildPeriodReport(ctx, store, PeriodQuery{AgentID: "bench", Preset: PresetToday, AsOf: receiptTo}, "USD")
	require.NoError(t, err)
	receipt, err := BuildReceipt(ctx, store, ReceiptScope{AgentID: "bench", From: rep.Period.From, To: rep.Period.To}, "USD")
	require.NoError(t, err)
	receipt.GeneratedAt = rep.Current.Receipt.GeneratedAt
	assert.Equal(t, receipt, rep.Current.Receipt)

	// From the fixture's table: ok, retry, fallback, unpriced, decision,
	// cache, local and the record before the receipt window were admitted;
	// two were refused; the failed attempt and the two settlement records
	// are not requests.
	assert.Equal(t, 8, rep.Current.ModelRequests)
	assert.Equal(t, 2, rep.Current.RefusedRequests)
	assertAmounts(t, usd(1.00426), rep.Current.RequestCost.Amounts, "request cost")
	assert.Equal(t, 1, rep.Current.Settlement.Pending)
	assert.Contains(t, rep.Current.CostPerRequest.Unavailable, economics.UnavailableUnpricedUsage)
	// 500 cache-read tokens of 3,900 input tokens, but most records
	// reported no cache count: the share is not derived.
	assert.Equal(t, []economics.Unavailable{economics.UnavailableCacheCountsUnknown}, rep.Current.CacheReadShare.Unavailable)
}

// TestPeriodReport_ARecordOfTheReadsSecondIsInThePeriod (#645): a report
// read a moment after a request holds that request, in the period, in the
// trend and in the day's and the month's cap usage. A period that ended at
// the start of the read's second left it out until the next second, and in
// the last second of a day the caps must stay that day's.
func TestPeriodReport_ARecordOfTheReadsSecondIsInThePeriod(t *testing.T) {
	for _, c := range []struct {
		name     string
		at       time.Time
		dayStart time.Time
	}{
		{"mid-day", utc(3, 15, 12).Add(300 * time.Millisecond), utc(3, 15, 0)},
		{"the last second of the day", utc(3, 16, 0).Add(-800 * time.Millisecond), utc(3, 15, 0)},
	} {
		t.Run(c.name, func(t *testing.T) {
			store, err := evidence.NewStore(filepath.Join(t.TempDir(), "evidence.db"), "costs-period-test-signing-key-0001")
			require.NoError(t, err)
			t.Cleanup(func() { _ = store.Close() })
			storePeriodRecords(t, store, periodRecord{id: "now", agent: "support", at: c.at, model: "gpt", provider: "openai", in: million, rates: ratesGPTNew, cost: 3})
			for _, preset := range Presets() {
				rep, err := BuildPeriodReport(context.Background(), store, PeriodQuery{
					TenantID: "acme", Preset: preset, AsOf: c.at.Add(400 * time.Millisecond), Budgets: fixedCaps{daily: 10, monthly: 100},
				}, "USD")
				require.NoError(t, err, preset)
				assertAmounts(t, usd(3), rep.Current.Receipt.Amounts, string(preset))
				assert.Equal(t, 1, rep.Current.ModelRequests, preset)
				var inTrend float64
				for i := range rep.Trend {
					inTrend += rep.Trend[i].Amounts["USD"]
				}
				assert.InDelta(t, 3, inTrend, eps, "%s: the trend adds up to the period", preset)
				require.NotNil(t, rep.Budgets, preset)
				assert.Equal(t, c.dayStart, rep.Budgets.DayStart, preset)
				assert.Equal(t, utc(3, 1, 0), rep.Budgets.MonthStart, preset)
				require.NotNil(t, rep.Budgets.Daily, preset)
				assert.InDelta(t, 3, rep.Budgets.Daily.UsedEUR, eps, preset)
				assert.InDelta(t, 3, rep.Budgets.Monthly.UsedEUR, eps, preset)
			}
		})
	}
}

// TestPeriodReport_BudgetsAndDenials (#645): a cap is compared with the
// spend of its own window, the UTC day and the calendar month, whatever
// period is asked for; requests a cap denied are counted in the period, and
// they are not spend. From the fixture: 0.50 on 15 March, 81.35 in March.
func TestPeriodReport_BudgetsAndDenials(t *testing.T) {
	denied := func(id string, at time.Time, reason string) periodRecord {
		return periodRecord{id: id, agent: "support", at: at, model: "gpt", provider: "openai", reason: reason}
	}
	store := seedPeriodFixture(t,
		denied("b1", utc(3, 12, 9), "budget_exceeded: request would exceed agent daily cost limit (5)"),
		denied("b2", utc(3, 14, 9), "session_budget_exceeded: session spend 0.9 + estimate 0.2 exceeds limit 1"),
		denied("b0", utc(3, 5, 9), "budget_exceeded: request would exceed agent daily cost limit (5)"), // previous period
		denied("b3", utc(3, 13, 9), "pricing_unavailable: no price for the model"),                     // another condition
	)
	rep := buildPeriod(t, store, PeriodQuery{Budgets: fixedCaps{daily: 2, monthly: 100}})
	at := utc(3, 14, 9)
	assert.Equal(t, &BudgetDenials{Total: 2, ByCode: map[string]int{"budget_exceeded": 1, "session_budget_exceeded": 1}, NewestEvidenceID: "b2", NewestAt: &at}, rep.BudgetDenials)
	assertAmounts(t, usd(24.85), rep.Current.Receipt.Amounts, "a denied request is not spend")
	assert.Equal(t, 4, rep.Current.RefusedRequests, "c7 and the three denials")

	require.NotNil(t, rep.Budgets)
	assert.Equal(t, utc(3, 15, 0), rep.Budgets.DayStart)
	assert.Equal(t, utc(3, 1, 0), rep.Budgets.MonthStart)
	require.NotNil(t, rep.Budgets.Daily)
	assert.InDelta(t, 0.5, rep.Budgets.Daily.UsedEUR, eps, "today, not the seven days of the report")
	assert.InDelta(t, 25, rep.Budgets.Daily.Percent, eps)
	require.NotNil(t, rep.Budgets.Monthly)
	assert.InDelta(t, 81.35, rep.Budgets.Monthly.UsedEUR, eps, "the calendar month")
	assert.Equal(t, "WARNING", rep.Budgets.Monthly.StatusWord)

	// No resolver, or every tenant: no cap is reported, never a zero cap.
	assert.Nil(t, buildPeriod(t, store, PeriodQuery{}).Budgets)
	assert.Nil(t, buildPeriod(t, store, PeriodQuery{AllTenants: true, Budgets: fixedCaps{daily: 2}}).Budgets)
	assert.Equal(t, 0, buildPeriod(t, store, PeriodQuery{Preset: PresetToday}).BudgetDenials.Total)

	// A window with another currency has no utilization at all.
	mixed := seedPeriodFixture(t, periodRecord{id: "e1", agent: "emea", at: utc(3, 11, 12), model: "gpt", provider: "openai", in: million, rates: ratesGPTNew, cost: 7, currency: "EUR"})
	b := buildPeriod(t, mixed, PeriodQuery{Budgets: fixedCaps{daily: 2, monthly: 100}}).Budgets
	require.NotNil(t, b)
	assert.Nil(t, b.Daily)
	assert.Nil(t, b.Monthly)
	assert.Equal(t, []economics.Unavailable{economics.UnavailableNoSingleCurrency}, b.Unavailable)

	_, err := BuildPeriodReport(context.Background(), store, PeriodQuery{TenantID: "acme", Preset: Preset7Days, AsOf: periodAsOf, Budgets: failingCaps{}}, "USD")
	assert.ErrorContains(t, err, "budget server refused")
}

// TestPeriodReport_Scopes (#645): a tenant's report holds no other tenant,
// the installation's holds every tenant apart, and names that only mean
// something inside one tenant are refused across tenants.
func TestPeriodReport_Scopes(t *testing.T) {
	store := seedPeriodFixture(t)
	ctx := context.Background()

	all := buildPeriod(t, store, PeriodQuery{AllTenants: true})
	assert.Equal(t, PeriodScope{TenantScope: TenantScopeAllTenants}, all.Scope)
	assertAmounts(t, usd(124.85), all.Current.Receipt.Amounts, "both tenants")
	require.Len(t, all.Breakdown.Rows, 3)
	assert.Equal(t, [2]string{"other", "support"}, [2]string{all.Breakdown.Rows[0].TenantID, all.Breakdown.Rows[0].Key})
	assert.Equal(t, [2]string{"acme", "support"}, [2]string{all.Breakdown.Rows[1].TenantID, all.Breakdown.Rows[1].Key},
		"the same use-case name in two tenants is two applications")
	// Alice of tenant acme and the principal of the same id in tenant other
	// are two consumers.
	assert.Equal(t, 4, all.Current.ActiveConsumers.Humans)
	assertValue(t, 1, ptrFloat(all.Breakdown.Rows[0].ActiveHumans), "people of tenant other only")

	one := buildPeriod(t, store, PeriodQuery{AgentID: "search"})
	assertAmounts(t, usd(10.5), one.Current.Receipt.Amounts, "one use case")
	assert.Equal(t, []string{"search"}, rowKeys(one))

	for _, q := range []PeriodQuery{
		{AllTenants: true, Dimension: DimensionConsumer},
		{AllTenants: true, Dimension: DimensionConsumerDepartment},
		{AllTenants: true, Dimension: DimensionApplicationTeam},
		{AllTenants: true, TenantID: "acme"},
		{AllTenants: true, AgentID: "support"},
		{Dimension: "leaderboard"},
		{Preset: "year"},
	} {
		if q.Preset == "" {
			q.Preset = Preset7Days
		}
		_, err := BuildPeriodReport(ctx, store, q, "USD")
		assert.Error(t, err, "%+v", q)
	}

	// No tenant given means the default tenant, as everywhere in the CLI.
	def, err := BuildPeriodReport(ctx, store, PeriodQuery{Preset: Preset7Days, AsOf: periodAsOf}, "USD")
	require.NoError(t, err)
	assert.Equal(t, "default", def.Scope.TenantID)
	assert.Zero(t, def.Current.Receipt.Records)
	assert.Empty(t, def.Breakdown.Rows)
	assert.Len(t, def.Trend, 7, "an empty period still has its buckets")
	assert.Contains(t, gapCodes(t, def.Current.Receipt), economics.IncompleteNoRecords)
	assert.Equal(t, []economics.Unavailable{economics.UnavailableZeroDenominator}, def.Current.CostPerRequest.Unavailable)
}
