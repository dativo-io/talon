package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"html"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/agent"
	"github.com/dativo-io/talon/internal/compliance"
	"github.com/dativo-io/talon/internal/economics"
	"github.com/dativo-io/talon/internal/events"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/metrics"
	talonsession "github.com/dativo-io/talon/internal/session"
)

// costCase is one recorded charge and the text a person must read for it:
// in the currency of the record, never rounded to zero, and never a price
// when the record says there was none (#751).
type costCase struct {
	name string
	exec evidence.Execution
	run  string // `talon run`, `talon audit show`
	html string // `talon audit export --format html`: the exact amount
}

func costCases() []costCase {
	used := evidence.TokenUsage{Input: 1000, Output: 100}
	priced := func(currency string, cost float64) evidence.Execution {
		return evidence.Execution{ModelUsed: "m", Cost: cost, Currency: currency, Tokens: used, PricingBasis: economics.BasisTable, PricingKnown: true}
	}
	return []costCase{
		{"USD", priced("USD", 0.0018), "$0.001800", "$0.001800"},
		{"EUR", priced("EUR", 0.0018), "€0.001800", "€0.001800"},
		{"a currency without a symbol", priced("CHF", 0.0018), "CHF 0.001800", "CHF 0.001800"},
		{"a tiny USD charge", priced("USD", 4e-7), "$< 0.0001", "$0.0000004"},
		{"a tiny EUR charge", priced("EUR", 4e-7), "€< 0.0001", "€0.0000004"},
		{"a free model", priced("EUR", 0), "€0.000000", "€0.000000"},
		{
			"no price for the model",
			evidence.Execution{ModelUsed: "m", Currency: "EUR", Tokens: used},
			"unknown (no price for the model)", "unknown (no price for the model)",
		},
		{
			"an estimate: the provider reported no usage",
			evidence.Execution{ModelUsed: "m", Cost: 0.0018, Currency: "EUR", PricingBasis: economics.BasisEstimateNoUsage},
			"€0.001800 (estimate)", "€0.001800 (estimate)",
		},
		{
			"a run of v1.18.6: no currency and no basis recorded",
			evidence.Execution{ModelUsed: "m", Cost: 0.0018, Tokens: used},
			"0.001800 (no currency, no pricing basis)", "0.001800 (no currency, no pricing basis)",
		},
		{
			// A free model or one without a price: that release recorded both alike.
			"a run of v1.18.6 that cost nothing",
			evidence.Execution{ModelUsed: "m", Tokens: used},
			"0.000000 (no pricing basis)", "0.000000 (no pricing basis)",
		},
		{
			"no price for the model and no usage reported",
			evidence.Execution{ModelUsed: "m", Currency: "EUR"},
			"unknown (no price for the model)", "unknown (no price for the model)",
		},
	}
}

func (c costCase) record(id string) *evidence.Evidence {
	return &evidence.Evidence{
		ID: id, CorrelationID: "c_" + id, TenantID: "default", AgentID: "a", InvocationType: "manual",
		Timestamp:      time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC),
		PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow"},
		Execution:      c.exec,
	}
}

func TestCostText_IsWhatTheRecordSays(t *testing.T) {
	for _, tt := range costCases() {
		t.Run(tt.name, func(t *testing.T) {
			var run bytes.Buffer
			printRunResult(&run, &agent.RunResponse{
				Response: "hi", EvidenceID: "e", PolicyAllow: true, ModelUsed: "m", DurationMS: 12,
				Cost: tt.exec.Cost, Currency: tt.exec.Currency, PricingBasis: tt.exec.PricingBasis, PricingKnown: tt.exec.PricingKnown,
				InputTokens: tt.exec.Tokens.Input, OutputTokens: tt.exec.Tokens.Output,
			})
			assert.Contains(t, run.String(), "✓ Cost: "+tt.run+" | Duration: 12ms\n")

			ev := tt.record("req_1")
			var show bytes.Buffer
			renderAuditShow(&show, ev, true)
			assert.Contains(t, show.String(), "Cost:          "+tt.run+"\n")

			var page bytes.Buffer
			require.NoError(t, renderAuditExportHTML(&page, toExportRecords([]evidence.Evidence{*ev})))
			assert.Contains(t, page.String(), "<th>Cost</th>")
			assert.Contains(t, page.String(), "<td>"+tt.html+"</td>")
			assert.NotContains(t, page.String(), "EUR", "the unit is the record's, not the column's")
		})
	}
}

// Every row of an export states its own unit: records of two currencies are
// never read as one.
func TestAuditExportHTML_EachRowInItsOwnCurrency(t *testing.T) {
	var list []evidence.Evidence
	for i, c := range costCases() {
		list = append(list, *c.record("req_" + string(rune('a'+i))))
	}
	var page bytes.Buffer
	require.NoError(t, renderAuditExportHTML(&page, toExportRecords(list)))
	for _, c := range costCases() {
		assert.Contains(t, page.String(), "<td>"+c.html+"</td>", c.name)
	}
}

// The machine-readable exports keep their columns and their numbers: only the
// text a person reads changed.
func TestCostExports_NumbersAreUnchanged(t *testing.T) {
	c := costCases()[4]
	records := toExportRecords([]evidence.Evidence{*c.record("req_1")})
	var audit, costs bytes.Buffer
	require.NoError(t, renderAuditExportCSV(&audit, records))
	require.NoError(t, renderCostsExportCSV(&costs, records))
	assert.Contains(t, audit.String(), ",0.0000004,")
	assert.Contains(t, costs.String(), ",0.0000004,EUR,")
	raw, err := json.Marshal(records[0])
	require.NoError(t, err)
	assert.NotContains(t, strings.ToLower(string(raw)), "source", "the reading of the record adds no export field")
}

func TestComplianceHTML_TotalPerCurrency(t *testing.T) {
	total := func(cases ...costCase) string {
		var list []evidence.Evidence
		for _, c := range cases {
			list = append(list, *c.record("req_1"))
		}
		page, err := compliance.RenderHTML(compliance.BuildReport("", "", "", "", "", list))
		require.NoError(t, err)
		require.NotContains(t, string(page), "(EUR)")
		_, rest, ok := strings.Cut(html.UnescapeString(string(page)), `<div class="label">Recorded Cost</div><div class="value">`)
		require.True(t, ok, "%s", page)
		value, _, _ := strings.Cut(rest, "</div></div>")
		return value
	}
	all := costCases()
	assert.Equal(t, "€0.0018", total(all[1]))
	assert.Equal(t, "$0.0036", total(all[0], all[0]))
	assert.Equal(t, "€0.0018 + $0.0018", total(all[0], all[1]), "two currencies are never one sum")
	assert.Equal(t, "€0.0000004", total(all[4]), "a small charge is not zero")
	assert.Equal(t, "€0.0000", total(all[5]))
	assert.Equal(t, "0.0018 (no currency)", total(all[8]))
	assert.Equal(t, "€0.0018 + 0.0018 (no currency)", total(all[8], all[1]))
	assert.Equal(t, `€0.0018</div><div class="label">without 2 model calls that have no recorded price`, total(all[1], all[6], all[6]))
	failed := costCase{exec: evidence.Execution{ModelUsed: "m", Error: "the provider answered 500"}}
	assert.Equal(t, "€0.0018", total(all[1], failed), "a call that failed used nothing a price could apply to")
	assert.Equal(t, "none", total())
}

// An answer from Talon's cache cost nothing, which its record and the run say
// alike; a call without a price has no cost to state.
func TestCostText_ACachedAnswerCostsNothing(t *testing.T) {
	for want, resp := range map[string]*agent.RunResponse{
		"€0.000000":                        {CacheHit: true, Currency: "EUR"},
		"unknown (no price for the model)": {Currency: "EUR"},
	} {
		resp.PolicyAllow, resp.ModelUsed = true, "m"
		assert.Equal(t, want, runCost(resp))
		ev := costCase{exec: evidence.Execution{ModelUsed: "m", Currency: "EUR"}}.record("req_1")
		ev.CacheHit = resp.CacheHit
		assert.Equal(t, want, evidenceCost(ev))
	}
}

func TestEventsText_CostInTheRecordsCurrency(t *testing.T) {
	for _, tt := range costCases() {
		var out bytes.Buffer
		printOperationalEvent(&out, events.FromEvidence(tt.record("req_1")))
		want := map[string]string{
			"no price for the model": "€0.000000", "an estimate: the provider reported no usage": "€0.001800",
			"a run of v1.18.6: no currency and no basis recorded": "0.001800 (no currency)", "a run of v1.18.6 that cost nothing": "0.000000", "no price for the model and no usage reported": "€0.000000",
		}[tt.name]
		if want == "" {
			want = tt.run
		}
		assert.Contains(t, out.String(), " | cost="+want+" | ", tt.name)
	}
}

func TestMetricsText_SmallAmountsAndBudgetsCarryTheCurrency(t *testing.T) {
	snap := metrics.Snapshot{Currency: "EUR", BudgetStatus: &metrics.BudgetStatus{DailyUsed: 4e-7, DailyLimit: 0.5, DailyPercent: 1, MonthlyUsed: 2, MonthlyLimit: 10, MonthlyPercent: 20}}
	agents := []metrics.AgentStat{{Agent: "a", Requests: 1, Successful: 1, CostEUR: 4e-7, CostPerSuccess: 4e-7}}
	var sum, detail bytes.Buffer
	renderMetricsSummary(&sum, agents, snap)
	assert.Contains(t, sum.String(), "COST(EUR)")
	assert.Contains(t, sum.String(), " 0.0000004 ")
	assert.Contains(t, sum.String(), "| €0.0000004 | success rate")
	require.NoError(t, renderMetricsAgentDetail(&detail, "a", agents, snap))
	assert.Contains(t, detail.String(), "Cost: €0.0000004\nCost per success: €0.0000004\n")
	assert.Contains(t, detail.String(), "Budget daily: 1.0% (€0.0000004 / €0.5000)\nBudget monthly: 20.0% (€2.0000 / €10.0000)\n")
}

// chargeWindow is a group of records and the texts that state its cost: no
// amount is given a currency its record does not have, whatever the others
// have, what they cost, and in which order they are read (#751).
type chargeWindow struct {
	name     string
	cases    []int // of costCases
	currency string
	single   bool
	cost     string // six decimals: sessions
	metrics  string // four decimals: offline metrics
	tracked  string // of a session counted against a cap in EUR
}

func chargeWindows() []chargeWindow {
	const usd, eur, tinyEUR, freeEUR, none, noneFree = 0, 1, 4, 5, 8, 9
	return []chargeWindow{
		{"one known currency", []int{eur, eur}, "EUR", true, "€0.003600", "€0.0036", "€0.003600"},
		{"another than the installation's", []int{usd, usd}, "USD", true, "$0.003600", "$0.0036", "0.003600 (not all recorded in EUR)"},
		{"no currency", []int{none, none}, "", true, "0.003600 (no currency)", "0.0036 (no currency)", "0.003600 (not all recorded in EUR)"},
		{"known and none", []int{eur, none}, "", false, "€0.001800 + 0.001800 (no currency)", "€0.0018 + 0.0018 (no currency)", "0.003600 (not all recorded in EUR)"},
		{"two known", []int{eur, usd}, "", false, "€0.001800 + $0.001800", "€0.0018 + $0.0018", "0.003600 (not all recorded in EUR)"},
		{"two known and none", []int{usd, none, eur, eur}, "", false, "€0.003600 + $0.001800 + 0.001800 (no currency)", "€0.0036 + $0.0018 + 0.0018 (no currency)", "0.007200 (not all recorded in EUR)"},
		{"a tiny amount beside another", []int{tinyEUR, usd}, "", false, "€< 0.0001 + $0.001800", "€0.0000004 + $0.0018", "0.001800 (not all recorded in EUR)"},
		{"a free call beside a charge without a currency", []int{freeEUR, none}, "", true, "0.001800 (no currency)", "0.0018 (no currency)", "0.001800 (not all recorded in EUR)"},
		{"zero, in a known currency", []int{freeEUR, freeEUR}, "EUR", true, "€0.000000", "€0.0000", "€0.000000"},
		{"zero, without a currency", []int{noneFree}, "", true, "0.000000", "0.0000", "€0.000000"},
	}
}

// records are those of the window in the order given or in the reverse.
func (c chargeWindow) records(reversed bool) []*evidence.Evidence {
	var out []*evidence.Evidence
	for i, n := range c.cases {
		ev := costCases()[n].record("req_" + string(rune('a'+i)))
		ev.SessionID = "s"
		out = append(out, ev)
	}
	if reversed {
		slices.Reverse(out)
	}
	return out
}

func forEachChargeWindow(t *testing.T, check func(t *testing.T, c chargeWindow, records []*evidence.Evidence)) {
	for _, c := range chargeWindows() {
		for order, reversed := range map[string]bool{"in order": false, "reversed": true} {
			t.Run(c.name+"/"+order, func(t *testing.T) { check(t, c, c.records(reversed)) })
		}
	}
}

func TestSessionText_NeverOneSumOfTwoCurrencies(t *testing.T) {
	forEachChargeWindow(t, func(t *testing.T, c chargeWindow, records []*evidence.Evidence) {
		sum := evidence.BuildSessionSummary("s", records)
		var out bytes.Buffer
		renderSessionDetail(&out, "s", &sessionDetail{Session: &talonsession.Session{ID: "s", MaxCost: 0.5, TotalCost: sum.TotalCost}, Summary: sum}, "EUR")
		assert.Contains(t, out.String(), "  Cost:      "+c.cost+"\n")
		assert.Contains(t, out.String(), "  Budget:    session cap €0.500000, tracked spend "+c.tracked+"\n", "a cap is in the installation's currency")

		// The JSON keeps its fields. Its total is a plain number, which the
		// others say is an amount in a currency only where it is one.
		raw, err := json.Marshal(sum)
		require.NoError(t, err)
		var got struct {
			Total      float64        `json:"total_cost"`
			Currency   *string        `json:"currency"`
			Comparable bool           `json:"cost_comparable"`
			Currencies map[string]int `json:"currencies"`
		}
		require.NoError(t, json.Unmarshal(raw, &got))
		counts, total := map[string]int{}, 0.0
		for _, ev := range records {
			total += ev.Execution.Cost
			if ev.Execution.Cost != 0 {
				counts[ev.Execution.Currency]++
			}
		}
		if len(counts) == 0 {
			counts = nil
		}
		assert.Equal(t, total, got.Total)
		assert.Equal(t, counts, got.Currencies)
		assert.Equal(t, c.single, got.Comparable)
		if c.currency == "" {
			assert.Nil(t, got.Currency)
		} else if assert.NotNil(t, got.Currency) {
			assert.Equal(t, c.currency, *got.Currency)
		}
		assert.NotContains(t, string(raw), "harges", "no new field")
	})

	var out bytes.Buffer
	renderSessionDetail(&out, "s", &sessionDetail{Session: &talonsession.Session{ID: "s", MaxCost: 0.5}, Summary: evidence.BuildSessionSummary("s", nil)}, "EUR")
	assert.Contains(t, out.String(), "session cap €0.500000, tracked spend €0.000000\n  (no evidence records)\n")
}

// `talon report` and `talon session list` on an installation priced in EUR.
func TestReportAndSessionList_InstallationInEUR(t *testing.T) {
	dir := sessionTestEnv(t)
	t.Chdir(dir)
	require.NoError(t, os.MkdirAll("pricing", 0o750))
	require.NoError(t, os.WriteFile(filepath.Join("pricing", "models.yaml"), []byte("version: \"1\"\ncurrency: EUR\nproviders:\n  openai:\n    models:\n      m: {input_per_1m: 1, output_per_1m: 1}\n"), 0o600))
	run := func(args ...string) string {
		var out bytes.Buffer
		rootCmd.SetOut(&out)
		rootCmd.SetArgs(args)
		t.Cleanup(func() { rootCmd.SetOut(nil); rootCmd.SetArgs(nil) })
		require.NoError(t, rootCmd.Execute())
		return out.String()
	}
	assert.Contains(t, run("report", "--tenant", "default"), "Cost today:              €0.0000\n", "nothing recorded yet")

	ctx := context.Background()
	store, err := evidence.NewStore(filepath.Join(dir, "evidence.db"), sessTestSigningKey)
	require.NoError(t, err)
	for i, c := range []costCase{costCases()[4], costCases()[0]} {
		ev := c.record("req_" + string(rune('a'+i)))
		ev.Timestamp = time.Now().UTC()
		require.NoError(t, store.Store(ctx, ev))
	}
	require.NoError(t, store.Close())
	sessions, err := talonsession.NewStore(filepath.Join(dir, "evidence.db"))
	require.NoError(t, err)
	store, err = evidence.NewStore(filepath.Join(dir, "evidence.db"), sessTestSigningKey)
	require.NoError(t, err)
	listed := map[string]string{} // session -> its cost in the list
	for i, c := range []struct {
		want    string
		tokens  int
		records []int
	}{
		{"€0.0000004", 3, []int{4}},
		{"$0.0036", 4, []int{0, 0}},
		{"€0.0018 + 0.0018 (no currency)", 5, []int{8, 1}},
		{"0.0018 (no currency)", 6, []int{8, 5}},
		{"0.0018 (no currency)", 7, nil}, // its records are not in this store
		{"0.0000", 8, []int{5}},
	} {
		sess, err := sessions.Create(ctx, "default", "a", "", 0.5)
		require.NoError(t, err)
		listed[sess.ID] = c.want + "  " + strconv.Itoa(c.tokens) + " "
		total := 0.0
		for j, n := range c.records {
			ev := costCases()[n].record("req_s" + strconv.Itoa(i) + strconv.Itoa(j))
			ev.SessionID, ev.Timestamp = sess.ID, time.Now().UTC().AddDate(0, -2, 0)
			total += ev.Execution.Cost
			require.NoError(t, store.Store(ctx, ev))
		}
		if c.records == nil {
			total = 0.0018
		}
		// The same session id of another use case is another session.
		other := costCases()[2].record("req_other" + strconv.Itoa(i))
		other.SessionID, other.AgentID, other.Timestamp = sess.ID, "b", time.Now().UTC().AddDate(0, -2, 0)
		require.NoError(t, store.Store(ctx, other))
		require.NoError(t, sessions.AddUsage(ctx, sess.ID, total, c.tokens))
	}
	require.NoError(t, store.Close())
	require.NoError(t, sessions.Close())

	report := run("report", "--tenant", "default")
	assert.Contains(t, report, "Cost today:              €0.0000004 + $0.0018\n")
	assert.Contains(t, report, "Cost this month:         €0.0000004 + $0.0018\n")
	list := run("session", "list")
	for id, want := range listed {
		i := strings.Index(list, id)
		require.GreaterOrEqual(t, i, 0, id)
		line, _, _ := strings.Cut(list[i:], "\n")
		assert.Contains(t, strings.Join(strings.Fields(line), " "), " a "+strings.Join(strings.Fields(want), " ")+" ")
	}
}

// The offline metrics read stored records: their currency is that of the
// records, never the one of today's price list, here EUR, nor of the first
// record.
func TestMetricsOffline_CurrencyOfTheRecords(t *testing.T) {
	forEachChargeWindow(t, func(t *testing.T, c chargeWindow, records []*evidence.Evidence) {
		snap := offlineSnapshot(t, records)
		assert.Equal(t, c.currency, snap.Currency)
		raw, err := json.Marshal(snap)
		require.NoError(t, err)
		assert.Equal(t, c.currency != "", strings.Contains(string(raw), `"currency":`))
		assert.NotContains(t, string(raw), "harges", "no new field")

		var sum, detail, note bytes.Buffer
		renderMetricsSummary(&sum, snap.AgentStats, snap)
		assert.Contains(t, sum.String(), "0 denied | "+c.metrics+" | success rate 100.0%\n")
		header, cell := "COST COST/SUCCESS", c.metrics
		if c.currency != "" {
			header, cell = "COST("+c.currency+") "+c.currency+"/SUCCESS", strings.TrimLeft(c.metrics, "€$")
		}
		lines := strings.Split(sum.String(), "\n")
		assert.Contains(t, strings.Join(strings.Fields(lines[2]), " "), "RATE "+header+" VIOLATIONS")
		assert.Contains(t, strings.Join(strings.Fields(lines[3]), " "), "100.0% "+cell+" ")
		assert.Equal(t, utf8.RuneCountInString(lines[2]), utf8.RuneCountInString(lines[3])+1, "columns stay aligned: the last header is one wider than its column")

		require.NoError(t, renderMetricsAgentDetail(&detail, "a", snap.AgentStats, snap))
		assert.Contains(t, detail.String(), "\nCost: "+c.metrics+"\nCost per success: ")

		noteMixedCosts(&note, snap.AgentStats)
		switch {
		case c.currency != "" || !strings.ContainsAny(c.metrics, "123456789"):
			assert.Empty(t, note.String())
		default:
			assert.Contains(t, note.String(), "not amounts in one known currency; the records charge "+c.metrics+"\n")
		}
	})
	t.Run("no records", func(t *testing.T) {
		snap := offlineSnapshot(t, nil)
		assert.Empty(t, snap.Currency)
		var sum bytes.Buffer
		renderMetricsSummary(&sum, snap.AgentStats, snap)
		assert.Contains(t, sum.String(), "0 denied | 0.0000\n")
	})
}

// Each agent has the amounts of its own records, and a cost per success of
// each currency over all its successful runs.
func TestMetricsOffline_EachAgentsOwnCurrencies(t *testing.T) {
	var records []*evidence.Evidence
	for i, c := range []struct {
		agent string
		n     int
	}{{"a", 1}, {"a", 1}, {"b", 8}, {"c", 1}, {"c", 0}} {
		ev := costCases()[c.n].record("req_" + string(rune('a'+i)))
		ev.AgentID = c.agent
		records = append(records, ev)
	}
	snap := offlineSnapshot(t, records)
	for agent, want := range map[string]string{
		"a": "Cost: €0.0036\nCost per success: €0.0018\n",
		"b": "Cost: 0.0018 (no currency)\nCost per success: 0.0018 (no currency)\n",
		"c": "Cost: €0.0018 + $0.0018\nCost per success: €0.0009 + $0.0009\n",
	} {
		var out bytes.Buffer
		require.NoError(t, renderMetricsAgentDetail(&out, agent, filterAgents(snap.AgentStats, agent), snap))
		assert.Contains(t, out.String(), want)
	}
}

// offlineSnapshot is what `talon metrics --url ""` reads from a store with
// the records, on an installation priced in EUR.
func offlineSnapshot(t *testing.T, records []*evidence.Evidence) metrics.Snapshot {
	t.Helper()
	dir := sessionTestEnv(t)
	t.Chdir(dir)
	require.NoError(t, os.MkdirAll("pricing", 0o750))
	require.NoError(t, os.WriteFile(filepath.Join("pricing", "models.yaml"), []byte("version: \"1\"\ncurrency: EUR\nproviders:\n  openai:\n    models:\n      m: {input_per_1m: 1, output_per_1m: 2}\n"), 0o600))
	store, err := evidence.NewStore(filepath.Join(dir, "evidence.db"), sessTestSigningKey)
	require.NoError(t, err)
	for i, ev := range records {
		ev.Timestamp = time.Now().UTC().Add(-time.Hour + time.Duration(i)*time.Second)
		require.NoError(t, store.Store(context.Background(), ev))
	}
	require.NoError(t, store.Close())
	snap, err := buildSnapshotFromEvidence(context.Background())
	require.NoError(t, err)
	return snap
}

// An agent's part of a session is in the currencies of its own records.
func TestSessionText_AnAgentsPartIsInItsOwnCurrency(t *testing.T) {
	all := costCases()
	part := func(cases ...costCase) string {
		var records []*evidence.Evidence
		for i, c := range cases {
			ev := c.record("req_" + string(rune('a'+i)))
			ev.AgentID = "agent-" + string(rune('a'+i))
			records = append(records, ev)
		}
		var out bytes.Buffer
		renderSessionSummary(&out, evidence.BuildSessionSummary("s", records))
		_, rest, ok := strings.Cut(out.String(), "Per-agent:\n")
		require.True(t, ok, out.String())
		return rest
	}
	same := part(all[1], all[1])
	assert.Equal(t, 2, strings.Count(same, "  €0.001800  "), same)
	mixed := part(all[1], all[8])
	assert.Regexp(t, `agent-a +1 req  €0.001800  `, mixed)
	assert.Regexp(t, `agent-b +1 req  0.001800 \(no currency\)  `, mixed)
}
