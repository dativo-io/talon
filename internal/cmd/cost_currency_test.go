package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"html"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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

func TestSessionText_NeverOneSumOfTwoCurrencies(t *testing.T) {
	show := func(currency string, cases ...costCase) string {
		var records []*evidence.Evidence
		for _, c := range cases {
			records = append(records, c.record("req_1"))
		}
		var out bytes.Buffer
		renderSessionDetail(&out, "s", &sessionDetail{
			Session: &talonsession.Session{ID: "s", MaxCost: 0.5, TotalCost: 0.0018}, Summary: evidence.BuildSessionSummary("s", records),
		}, currency)
		return out.String()
	}
	all := costCases()
	eur := show("EUR", all[1])
	assert.Contains(t, eur, "  Budget:    session cap €0.500000, tracked spend €0.001800\n", "the cap is in the installation's currency")
	assert.Contains(t, eur, "  Cost:      €0.001800\n")
	assert.Contains(t, show("EUR", all[0], all[1]), "  Cost:      no single sum: records in EUR and USD\n")
	assert.Contains(t, show("EUR", all[1], all[8]), "  Cost:      €0.003600, of which 1 record has no currency\n")
	assert.Contains(t, show("EUR", all[8]), "  Cost:      0.001800 (no currency)\n")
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
	sess, err := sessions.Create(ctx, "default", "a", "", 0.5)
	require.NoError(t, err)
	require.NoError(t, sessions.AddUsage(ctx, sess.ID, 4e-7, 3))
	require.NoError(t, sessions.Close())

	report := run("report", "--tenant", "default")
	assert.Contains(t, report, "Cost today:              €0.0000004 + $0.0018\n")
	assert.Contains(t, report, "Cost this month:         €0.0000004 + $0.0018\n")
	assert.Contains(t, run("session", "list"), "  €0.0000004  3 ")
}

// Without a single record that carries a currency, the offline metrics are in
// that of the price list: graph runtimes and earlier releases record none.
func TestMetricsOffline_CurrencyOfThePriceList(t *testing.T) {
	dir := sessionTestEnv(t)
	t.Chdir(dir)
	require.NoError(t, os.MkdirAll("pricing", 0o750))
	require.NoError(t, os.WriteFile(filepath.Join("pricing", "models.yaml"), []byte("version: \"1\"\ncurrency: EUR\nproviders:\n  openai:\n    models:\n      m: {input_per_1m: 1, output_per_1m: 1}\n"), 0o600))
	store, err := evidence.NewStore(filepath.Join(dir, "evidence.db"), sessTestSigningKey)
	require.NoError(t, err)
	ev := costCases()[8].record("req_a")
	ev.Timestamp = time.Now().UTC().Add(-time.Minute)
	require.NoError(t, store.Store(context.Background(), ev))
	require.NoError(t, store.Close())
	snap, err := buildSnapshotFromEvidence(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "EUR", snap.Currency)
}

// The summary counts currencies per session, not per agent: an agent's part is
// given one only when every record of the session has it.
func TestSessionText_AnAgentsPartClaimsNoCurrencyItMayNotHave(t *testing.T) {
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
	assert.Equal(t, 2, strings.Count(mixed, "  0.001800 (currency not known per agent)  "), mixed)
	assert.NotContains(t, mixed, "€")
}
