package gateway

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/costs"
	"github.com/dativo-io/talon/internal/economics"
	"github.com/dativo-io/talon/internal/evidence"
)

// Spend reconciliation against a ledger kept outside Talon (#580, #643).
//
// The test drives one use case through every settlement shape on the real
// handler, writes down what each request must have cost from the story
// alone (which fake provider was called, what usage it reported, the price
// list below), and then requires every projection that reports money to
// equal that ledger: the installation, the tenant, the use case, the model
// and provider views, the session, the day / 7-day / month windows, the
// daily series, the admission read, and the estimate and pricing coverage
// counters. Requests, denials and tokens are checked against their own
// columns of the ledger, because a failed provider attempt is money without
// being a request. The CLI and the Console read these same projections
// (TestConsoleParity_ChargedFailedAttempt compares the two against a hand
// ledger of their own).

// Price list of the two fake providers, per 1M tokens.
const (
	ledgerPrimaryIn, ledgerPrimaryOut = 2.00, 8.00
	ledgerBackupIn, ledgerBackupOut   = 1.00, 4.00
	// The fake providers report 5 prompt and 2 completion tokens per answer;
	// Talon's pre-request estimate is 500 in + 500 out.
	ledgerPrimaryAnswer   = (5*ledgerPrimaryIn + 2*ledgerPrimaryOut) / 1e6     // 0.000026
	ledgerBackupAnswer    = (5*ledgerBackupIn + 2*ledgerBackupOut) / 1e6       // 0.000013
	ledgerPrimaryEstimate = (500*ledgerPrimaryIn + 500*ledgerPrimaryOut) / 1e6 // 0.005
	ledgerBackupEstimate  = (500*ledgerBackupIn + 500*ledgerBackupOut) / 1e6   // 0.0025
)

func ledgerPriceList(provider, _ string, u Usage) CostResult {
	in, out := ledgerPrimaryIn, ledgerPrimaryOut
	if provider == "backup" {
		in, out = ledgerBackupIn, ledgerBackupOut
	}
	return CostResult{Amount: (float64(u.Input)*in + float64(u.Output)*out) / 1e6, PricingKnown: true, PricingBasis: PricingBasisTable}
}

// ledgerLine is one thing that cost money or was a request, as the test
// knows it from the story. Talon is not consulted to write it.
type ledgerLine struct {
	note             string
	tenant, useCase  string
	provider, model  string
	currency         string
	day              time.Time // UTC calendar day
	cost             float64
	request          bool // a client request (false: a failed provider attempt)
	denied           bool
	in, out          int64 // provider-reported tokens
	estimateNotUsage bool  // carries a cost without reported usage
	session          string
}

type spendLedger []ledgerLine

func (l spendLedger) sum(keep func(ledgerLine) bool) float64 {
	var s float64
	for i := range l {
		if keep(l[i]) {
			s += l[i].cost
		}
	}
	return s
}

func (l spendLedger) count(keep func(ledgerLine) bool) int {
	n := 0
	for i := range l {
		if keep(l[i]) {
			n++
		}
	}
	return n
}

// byKey sums the cost of the kept lines per key, leaving out keys without
// any line (a key whose lines all cost nothing is present at 0).
func (l spendLedger) byKey(key func(ledgerLine) string, keep func(ledgerLine) bool) map[string]float64 {
	out := map[string]float64{}
	for i := range l {
		if keep(l[i]) {
			out[key(l[i])] += l[i].cost
		}
	}
	return out
}

func assertAmounts(t *testing.T, want, got map[string]float64, msg string) {
	t.Helper()
	for k, v := range want {
		assert.InDelta(t, v, got[k], 1e-12, "%s[%s]", msg, k)
	}
	for k, v := range got {
		if _, ok := want[k]; !ok {
			assert.Zero(t, v, "%s[%s] is in no ledger line", msg, k)
		}
	}
}

//nolint:gocyclo // one story told once, then checked against each projection in turn
func TestSpend_EveryProjectionReconcilesWithAnIndependentLedger(t *testing.T) {
	now := time.Now().UTC()
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	if now.Sub(today) < time.Minute || today.Add(24*time.Hour).Sub(now) < 2*time.Minute {
		t.Skip("too close to the UTC midnight boundary: the requests below must all land in one day")
	}
	w := costs.WindowAt(now)
	ctx := context.Background()
	const (
		tenant, useCase = "test-tenant", "failover-bot"
		sessionID       = "sess-ledger"
		primaryModel    = "gpt-4o-mini" // failoverTestBody's model; the fallback keeps it
	)

	primary := newFailoverUpstream(t, http.StatusOK)
	backup := newFailoverUpstream(t, http.StatusOK)
	gw, store, sessStore := attemptChargeGateway(t, primary, backup, func(*PolicyOverride) {})
	gw.costEstimate = ledgerPriceList
	gw.SetPricingCurrency("USD")
	agent := failoverAgent(gw)

	var ledger spendLedger
	var wantPrimaryCalls, wantBackupCalls int64
	line := func(note, provider string, cost float64, mut func(*ledgerLine)) {
		e := ledgerLine{note: note, tenant: tenant, useCase: useCase, provider: provider, model: primaryModel, currency: "USD", day: today, cost: cost, session: sessionID}
		mut(&e)
		ledger = append(ledger, e)
	}
	answered := func(e *ledgerLine) { e.request, e.in, e.out = true, 5, 2 }
	attempt := func(e *ledgerLine) { e.estimateNotUsage = e.cost > 0 }
	failedRequest := func(e *ledgerLine) { e.request = true }
	send := func(wantStatus int, note string) {
		t.Helper()
		rec := sendOnSession(gw, sessionID)
		require.Equal(t, wantStatus, rec.Code, "%s: %s", note, rec.Body.String())
		require.Equal(t, wantPrimaryCalls, primary.calls.Load(), "%s: dispatches to the primary", note)
		require.Equal(t, wantBackupCalls, backup.calls.Load(), "%s: dispatches to the backup", note)
	}

	// 1. The primary answers.
	wantPrimaryCalls++
	send(http.StatusOK, "answered")
	line("answered by the primary", "openai", ledgerPrimaryAnswer, answered)

	// 2. The primary drops the connection after the request; the backup answers.
	primary.status.Store(0)
	wantPrimaryCalls++
	wantBackupCalls++
	send(http.StatusOK, "ambiguous primary, fallback answers")
	line("dropped by the primary: its estimate", "openai", ledgerPrimaryEstimate, attempt)
	line("answered by the backup", "backup", ledgerBackupAnswer, answered)

	// 3. Same-provider retries: two dropped attempts, the third answers.
	enableRetries(gw, 2)
	primary.recoverAfter.Store(primary.calls.Load() + 2)
	wantPrimaryCalls += 3
	send(http.StatusOK, "two retries")
	line("dropped, first attempt", "openai", ledgerPrimaryEstimate, attempt)
	line("dropped, first retry", "openai", ledgerPrimaryEstimate, attempt)
	line("answered on the second retry", "openai", ledgerPrimaryAnswer, answered)
	agent.Override.Retry = nil
	primary.recoverAfter.Store(0)

	// 4. An exhausted chain: both providers drop the connection.
	backup.status.Store(0)
	wantPrimaryCalls++
	wantBackupCalls++
	send(http.StatusBadGateway, "exhausted chain")
	line("dropped by the primary", "openai", ledgerPrimaryEstimate, attempt)
	line("dropped by the backup", "backup", ledgerBackupEstimate, attempt)
	line("the failed request adds nothing", "", 0, failedRequest)

	// 5. Provider errors: both answer 503, which bills nothing.
	primary.status.Store(http.StatusServiceUnavailable)
	backup.status.Store(http.StatusServiceUnavailable)
	wantPrimaryCalls++
	wantBackupCalls++
	send(http.StatusServiceUnavailable, "provider errors")
	line("503 from the primary", "openai", 0, attempt)
	line("503 from the backup", "backup", 0, attempt)
	line("the failed request adds nothing", "", 0, failedRequest)

	// 6. Not dispatched: neither provider can be reached (refused dial).
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	providers := gw.config.Providers
	openaiCfg, backupCfg := providers["openai"], providers["backup"]
	unreachable := func(p ProviderConfig) ProviderConfig { p.BaseURL = closed.URL; return p }
	providers["openai"], providers["backup"] = unreachable(openaiCfg), unreachable(backupCfg)
	send(http.StatusBadGateway, "not dispatched")
	line("no connection to the primary", "openai", 0, attempt)
	line("no connection to the backup", "backup", 0, attempt)
	line("the request reached no provider", "", 0, failedRequest)
	providers["openai"], providers["backup"] = openaiCfg, backupCfg

	// 7. A policy denial: the daily cap refuses the request before dispatch.
	primary.status.Store(http.StatusOK)
	backup.status.Store(http.StatusOK)
	agent.Override.MaxDailyCost = 0.000001
	send(http.StatusForbidden, "denied by the cap")
	line("denied by the daily cap: its estimate is not spend", "", 0, func(e *ledgerLine) { e.request, e.denied = true, true })
	agent.Override.MaxDailyCost = 100

	// Records the gateway did not write today: earlier days of this use
	// case, and a use case of another tenant that no configuration names.
	insert := func(id, tenantID, agentID, typ, provider, currency string, at time.Time, cost float64, e ledgerLine) {
		require.NoError(t, store.Store(ctx, &evidence.Evidence{
			ID: id, CorrelationID: "corr_" + id, TenantID: tenantID, AgentID: agentID, Timestamp: at, InvocationType: typ,
			PolicyDecision:  evidence.PolicyDecision{Allowed: true, Action: "allow"},
			RoutingDecision: &evidence.RoutingDecision{SelectedProvider: provider},
			Execution:       evidence.Execution{ModelUsed: primaryModel, Cost: cost, EstimatedCost: cost, Currency: currency, PricingKnown: typ == "gateway"},
		}))
		e.tenant, e.useCase, e.provider, e.model, e.currency, e.cost = tenantID, agentID, provider, primaryModel, currency, cost
		e.day = time.Date(at.Year(), at.Month(), at.Day(), 0, 0, 0, 0, time.UTC)
		ledger = append(ledger, e)
	}
	insert("three_days_ago", tenant, useCase, "gateway_failover_attempt", "openai", "USD", today.AddDate(0, 0, -3).Add(9*time.Hour), 0.007,
		ledgerLine{note: "a dropped attempt three days ago", estimateNotUsage: true})
	insert("ten_days_ago", tenant, useCase, "gateway", "backup", "USD", today.AddDate(0, 0, -10).Add(9*time.Hour), 0.011,
		ledgerLine{note: "a request ten days ago, booked at its estimate", request: true, estimateNotUsage: true})
	insert("retired_today", "other-co", "retired-bot", "gateway", "openai", "USD", today.Add(30*time.Second), 0.5,
		ledgerLine{note: "a use case no configuration names", request: true, estimateNotUsage: true})

	// ---- ledger selectors -------------------------------------------------
	inTenant := func(e ledgerLine) bool { return e.tenant == tenant }
	since := func(from time.Time, keep func(ledgerLine) bool) func(ledgerLine) bool {
		return func(e ledgerLine) bool { return keep(e) && !e.day.Before(from) }
	}
	everything := func(ledgerLine) bool { return true }
	isToday := func(keep func(ledgerLine) bool) func(ledgerLine) bool { return since(today, keep) }
	weekStart, monthStart := w.WeekStart, w.MonthStart

	// The story's own total for today, written out: nothing but arithmetic.
	const todayByHand = ledgerPrimaryAnswer + // 1
		ledgerPrimaryEstimate + ledgerBackupAnswer + // 2
		2*ledgerPrimaryEstimate + ledgerPrimaryAnswer + // 3
		ledgerPrimaryEstimate + ledgerBackupEstimate // 4; 5, 6 and 7 cost nothing
	require.InDelta(t, todayByHand, ledger.sum(isToday(inTenant)), 1e-15, "the ledger is the story")
	require.InDelta(t, 0.022565, todayByHand, 1e-12)

	// ---- every stored record, once ----------------------------------------
	assert.InDelta(t, ledger.sum(everything), recordedSpend(t, store), 1e-12, "the stored records carry the ledger's money, no more and no less")

	// ---- the period projection ---------------------------------------------
	// A period ends at its read time, to the second: read one second after
	// the last request, so every record is before it.
	asOf := time.Now().UTC().Add(time.Second)
	require.True(t, asOf.Before(w.DayEnd), "the requests and the read are in one UTC day")
	report := func(q costs.PeriodQuery) *costs.PeriodReport {
		t.Helper()
		q.AsOf = asOf
		r, err := costs.BuildPeriodReport(ctx, store, q, "USD")
		require.NoError(t, err)
		return r
	}
	usd := func(r *costs.PeriodReport) float64 {
		t.Helper()
		assert.Nil(t, r.Current.Receipt.UnknownCurrency)
		assert.LessOrEqual(t, len(r.Current.Receipt.Amounts), 1, "one recorded currency")
		return r.Current.Receipt.Amounts["USD"]
	}
	rowsOf := func(r *costs.PeriodReport) map[string]float64 {
		out := map[string]float64{}
		for i := range r.Breakdown.Rows {
			row := &r.Breakdown.Rows[i]
			key := row.Key
			if r.Scope.TenantScope == costs.TenantScopeAllTenants {
				key = row.TenantID + "/" + row.Key
			}
			out[key] = row.Spend.Amounts["USD"]
		}
		return out
	}

	// ---- tenant ----------------------------------------------------------
	tenantDay := report(costs.PeriodQuery{TenantID: tenant, Preset: costs.PresetToday})
	tenantWeek := report(costs.PeriodQuery{TenantID: tenant, Preset: costs.Preset7Days})
	tenantMonth := report(costs.PeriodQuery{TenantID: tenant, Preset: costs.PresetMonth})
	require.True(t, tenantDay.Period.From.Equal(today))
	require.True(t, tenantWeek.Period.From.Equal(weekStart))
	require.True(t, tenantMonth.Period.From.Equal(monthStart))
	assert.InDelta(t, ledger.sum(isToday(inTenant)), usd(tenantDay), 1e-12, "tenant, day")
	assert.InDelta(t, ledger.sum(since(weekStart, inTenant)), usd(tenantWeek), 1e-12, "tenant, 7 days")
	assert.InDelta(t, ledger.sum(since(monthStart, inTenant)), usd(tenantMonth), 1e-12, "tenant, month")
	require.NotNil(t, tenantDay.Current.Receipt.Total, "one currency: the period has one total")
	assert.InDelta(t, ledger.sum(isToday(inTenant)), *tenantDay.Current.Receipt.Total, 1e-12)
	assert.InDelta(t, ledger.sum(isToday(inTenant)), rowsOf(tenantDay)[useCase], 1e-12)
	stamped, err := store.CurrencyAmountsInRange(ctx, tenant, "", w.DayStart, w.DayEnd)
	require.NoError(t, err)
	assert.Equal(t, ledger.count(isToday(func(e ledgerLine) bool { return inTenant(e) && e.cost != 0 })), stamped["USD"].Records, "priced records today")
	assert.InDelta(t, usd(tenantDay), stamped["USD"].Amount, 1e-12)
	assert.NotContains(t, tenantDay.Current.CostPerRequest.Unavailable, economics.UnavailableUnpricedUsage, "every model call was priced from the list")

	// ---- requests and their cost (D76) -------------------------------------
	isRequest := func(e ledgerLine) bool { return inTenant(e) && e.request }
	assert.Equal(t, 7, ledger.count(isToday(isRequest)), "by hand: seven client requests")
	assert.Equal(t, 6, tenantDay.Current.ModelRequests, "by hand: seven requests, one refused by a spending cap")
	assert.Equal(t, 1, tenantDay.Current.RefusedRequests)
	assert.InDelta(t, usd(tenantDay), tenantDay.Current.RequestCost.Amounts["USD"], 1e-12, "the requests carry their charged attempts; nothing else was recorded")
	assert.Empty(t, tenantDay.Current.OtherCost.Amounts)
	require.NotNil(t, tenantDay.Current.CostPerRequest.Value)
	assert.InDelta(t, todayByHand/6, *tenantDay.Current.CostPerRequest.Value, 1e-12)

	// ---- use case --------------------------------------------------------
	useCaseDay := report(costs.PeriodQuery{TenantID: tenant, AgentID: useCase, Preset: costs.PresetToday})
	assert.InDelta(t, usd(tenantDay), usd(useCaseDay), 1e-12, "the tenant has one use case")
	assert.InDelta(t, ledger.sum(since(monthStart, inTenant)), usd(report(costs.PeriodQuery{TenantID: tenant, AgentID: useCase, Preset: costs.PresetMonth})), 1e-12)

	// ---- model and provider ----------------------------------------------
	sum := func(m map[string]float64) (v float64) {
		for _, x := range m {
			v += x
		}
		return v
	}
	byModel := rowsOf(report(costs.PeriodQuery{TenantID: tenant, Preset: costs.PresetToday, Dimension: costs.DimensionModel}))
	assertAmounts(t, ledger.byKey(func(e ledgerLine) string { return e.model }, isToday(func(e ledgerLine) bool { return inTenant(e) && e.model != "" })), byModel, "by model, day")
	assert.InDelta(t, usd(tenantDay), sum(byModel), 1e-12, "the model rows add up to the tenant's day")
	assert.InDelta(t, usd(tenantMonth), sum(rowsOf(report(costs.PeriodQuery{TenantID: tenant, Preset: costs.PresetMonth, Dimension: costs.DimensionModel}))), 1e-12, "and to its month")
	hasProvider := func(e ledgerLine) bool { return inTenant(e) && e.provider != "" }
	byProvider := rowsOf(report(costs.PeriodQuery{TenantID: tenant, Preset: costs.PresetToday, Dimension: costs.DimensionProvider}))
	assertAmounts(t, ledger.byKey(func(e ledgerLine) string { return e.provider }, isToday(hasProvider)), byProvider, "by provider, day")
	assertAmounts(t, ledger.byKey(func(e ledgerLine) string { return e.provider }, since(monthStart, hasProvider)),
		rowsOf(report(costs.PeriodQuery{TenantID: tenant, Preset: costs.PresetMonth, Dimension: costs.DimensionProvider})), "by provider, month")
	assert.InDelta(t, 4*ledgerPrimaryEstimate+2*ledgerPrimaryAnswer, byProvider["openai"], 1e-12, "by hand: four dropped attempts and two answers")
	assert.InDelta(t, ledgerBackupEstimate+ledgerBackupAnswer, byProvider["backup"], 1e-12, "by hand: one dropped attempt and one answer")
	assert.InDelta(t, usd(tenantDay), sum(byProvider), 1e-12, "the provider rows add up to the tenant's day")

	// ---- tokens, and the two coverage counters ----------------------------
	tokens := tenantDay.Current.Receipt.Tokens
	var wantIn, wantOut int64
	for i := range ledger {
		if isToday(inTenant)(ledger[i]) {
			wantIn, wantOut = wantIn+ledger[i].in, wantOut+ledger[i].out
		}
	}
	assert.Equal(t, wantIn, tokens.Input, "tokens are what the providers reported: attempts report none")
	assert.Equal(t, wantOut, tokens.Output)
	assert.Equal(t, int64(15), tokens.Input, "by hand: three answers of 5 prompt tokens")
	assert.Equal(t, ledger.count(isToday(func(e ledgerLine) bool { return inTenant(e) && e.in > 0 })), tokens.RecordsWithUsage)
	assert.Equal(t, ledger.count(isToday(func(e ledgerLine) bool { return inTenant(e) && e.estimateNotUsage })), tokens.RecordsCostWithoutUsage,
		"every charged attempt is counted as booked at an estimate")
	assert.Equal(t, 5, tokens.RecordsCostWithoutUsage, "by hand: the five dropped attempts")
	assert.Equal(t, ledger.count(since(monthStart, func(e ledgerLine) bool { return inTenant(e) && e.estimateNotUsage })), tenantMonth.Current.Receipt.Tokens.RecordsCostWithoutUsage)

	// ---- requests and denials are not money --------------------------------
	traffic, err := store.AgentTrafficStats(ctx, tenant, w.DayStart, w.DayEnd)
	require.NoError(t, err)
	assert.Equal(t, ledger.count(isToday(isRequest)), traffic[useCase].Requests, "nine failed attempts are not requests")
	assert.Equal(t, 1, traffic[useCase].Denied)
	require.NotNil(t, tenantDay.BudgetDenials)
	assert.Equal(t, 1, tenantDay.BudgetDenials.Total, "one request denied by a spending cap")
	series, err := store.ActivityBuckets(ctx, tenant, "", w.DayStart, w.DayEnd, 24*time.Hour)
	require.NoError(t, err)
	require.Len(t, series.Buckets, 1)
	assert.Equal(t, traffic[useCase].Requests, series.Buckets[0].Requests)
	assert.Equal(t, 1, series.Buckets[0].Denied)
	assert.InDelta(t, usd(tenantDay), series.Buckets[0].Cost, 1e-12, "the day's activity bucket carries the day's recorded spend")

	// ---- the trend ----------------------------------------------------------
	// Each period's buckets add up to it; the daily buckets of the week and
	// the month are the ledger's days.
	wantDays := ledger.byKey(func(e ledgerLine) string { return e.day.Format("2006-01-02") }, func(e ledgerLine) bool { return inTenant(e) && e.cost != 0 })
	for _, r := range []*costs.PeriodReport{tenantDay, tenantWeek, tenantMonth} {
		preset := string(r.Period.Preset)
		require.NotEmpty(t, r.Trend, preset)
		var total float64
		requests := 0
		gotDays := map[string]float64{}
		for i := range r.Trend {
			b := &r.Trend[i]
			assert.LessOrEqual(t, len(b.Amounts), 1, "%s %s", preset, b.Start)
			total += b.Amounts["USD"]
			requests += b.ModelRequests
			if v, ok := b.Amounts["USD"]; ok && v != 0 {
				gotDays[b.Start.Format("2006-01-02")] += v
			}
		}
		assert.InDelta(t, usd(r), total, 1e-12, "%s: the buckets add up to the period", preset)
		assert.Equal(t, r.Current.ModelRequests, requests, "%s: and so do their requests", preset)
		from := r.Period.From.Format("2006-01-02")
		for day, v := range wantDays {
			if day >= from {
				assert.InDelta(t, v, gotDays[day], 1e-12, "%s trend[%s]", preset, day)
			}
		}
		for day := range gotDays {
			assert.Contains(t, wantDays, day, "%s: a day with spend that is in no ledger line", preset)
		}
	}
	assert.True(t, tenantWeek.Trend[len(tenantWeek.Trend)-1].Start.Equal(today), "the week's last bucket is today")

	// ---- the session, twice: its records and its settled total -------------
	inSession := func(e ledgerLine) bool { return e.session == sessionID }
	summary, err := store.SummarizeSession(ctx, sessionID, tenant, useCase)
	require.NoError(t, err)
	assert.InDelta(t, ledger.sum(inSession), summary.TotalCost, 1e-12, "the session's records")
	assert.Equal(t, ledger.count(func(e ledgerLine) bool { return inSession(e) && e.request }), summary.Requests)
	assert.Equal(t, 9, summary.FailedAttempts, "by hand: 1 + 2 + 2 + 2 + 2 failed attempts")
	assert.Equal(t, ledger.count(func(e ledgerLine) bool { return inSession(e) && !e.request }), summary.FailedAttempts)
	sess := sessionSpend(t, gw, sessStore, sessionID)
	assert.InDelta(t, ledger.sum(inSession), sess.TotalCost, 1e-12, "the session store settled the same money")
	assert.InDelta(t, 0, sess.ReservedCost, 1e-12)

	// ---- what admission reads ---------------------------------------------
	day, monthSpend, err := store.CostDayAndMonth(ctx, tenant, useCase, w.DayStart, w.MonthStart, now.Add(time.Minute))
	require.NoError(t, err)
	assert.InDelta(t, ledger.sum(isToday(inTenant)), day, 1e-12, "the daily cap counts every charge once")
	assert.InDelta(t, ledger.sum(since(monthStart, inTenant)), monthSpend, 1e-12, "the monthly cap too")
	assert.Zero(t, gw.agentInflight.pending(agentInflightKey(agent)), "nothing is left in flight")

	// ---- the installation: every tenant, and a retired use case ------------
	installation := report(costs.PeriodQuery{AllTenants: true, Preset: costs.PresetToday})
	assert.InDelta(t, ledger.sum(isToday(everything)), usd(installation), 1e-12, "installation, day")
	assert.InDelta(t, ledger.sum(since(monthStart, everything)), usd(report(costs.PeriodQuery{AllTenants: true, Preset: costs.PresetMonth})), 1e-12, "installation, month")
	assert.InDelta(t, ledger.sum(since(weekStart, everything)), usd(report(costs.PeriodQuery{AllTenants: true, Preset: costs.Preset7Days})), 1e-12, "installation, 7 days")
	rows := rowsOf(installation)
	assertAmounts(t, ledger.byKey(func(e ledgerLine) string { return e.tenant + "/" + e.useCase }, isToday(everything)), rows, "installation, per use case")
	assert.InDelta(t, 0.5, rows["other-co/retired-bot"], 1e-12, "a use case no configuration names stays in the installation")
	assert.InDelta(t, usd(installation), rows[tenant+"/"+useCase]+rows["other-co/retired-bot"], 1e-12, "the rows add up to the installation")

	// ---- two currencies are two amounts ------------------------------------
	// The same use case now records in EUR: the primary drops the connection,
	// the backup answers. Nothing is added across the two currencies.
	gw.SetPricingCurrency("EUR")
	primary.status.Store(0)
	wantPrimaryCalls++
	wantBackupCalls++
	send(http.StatusOK, "EUR: ambiguous primary, fallback answers")
	eur := spendLedger{
		{note: "EUR: dropped by the primary", tenant: tenant, useCase: useCase, provider: "openai", currency: "EUR", day: today, cost: ledgerPrimaryEstimate, estimateNotUsage: true},
		{note: "EUR: answered by the backup", tenant: tenant, useCase: useCase, provider: "backup", currency: "EUR", day: today, cost: ledgerBackupAnswer, request: true, in: 5, out: 2},
	}
	asOf = time.Now().UTC().Add(time.Second)
	for _, preset := range []costs.Preset{costs.PresetToday, costs.Preset7Days, costs.PresetMonth} {
		mixed := report(costs.PeriodQuery{TenantID: tenant, Preset: preset})
		amounts := mixed.Current.Receipt.Amounts
		assert.Len(t, amounts, 2, preset)
		assert.InDelta(t, ledger.sum(since(mixed.Period.From, inTenant)), amounts["USD"], 1e-12, "%s: the USD amount is unchanged", preset)
		assert.InDelta(t, eur.sum(everything), amounts["EUR"], 1e-12, "%s: the EUR amount is the attempt's estimate and the answer", preset)
		assert.InDelta(t, ledgerPrimaryEstimate+ledgerBackupAnswer, amounts["EUR"], 1e-12, "by hand")
		assert.Nil(t, mixed.Current.Receipt.Total, "%s: a period holding two currencies is not reported as one sum", preset)
		assert.Nil(t, mixed.Current.CostPerRequest.Value, "%s: nor as one cost per request", preset)
		assert.Contains(t, mixed.Current.CostPerRequest.Unavailable, economics.UnavailableNoSingleCurrency)
		var trendUSD, trendEUR float64
		for i := range mixed.Trend {
			trendUSD, trendEUR = trendUSD+mixed.Trend[i].Amounts["USD"], trendEUR+mixed.Trend[i].Amounts["EUR"]
		}
		assert.InDelta(t, amounts["USD"], trendUSD, 1e-12, "%s trend, USD", preset)
		assert.InDelta(t, amounts["EUR"], trendEUR, 1e-12, "%s trend, EUR", preset)
	}
	mixedSummary, err := store.SummarizeSession(ctx, sessionID, tenant, useCase)
	require.NoError(t, err)
	assert.False(t, mixedSummary.CostComparable, "the session says its total is not one sum")
	assert.Equal(t, ledger.count(func(e ledgerLine) bool { return inSession(e) && e.cost != 0 }), mixedSummary.Currencies["USD"])
	assert.Equal(t, 2, mixedSummary.Currencies["EUR"])
}
