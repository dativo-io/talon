package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/costs"
	"github.com/dativo-io/talon/internal/economics"
)

func runCostsPeriodCLI(t *testing.T, args ...string) (string, error) {
	t.Helper()
	// cobra keeps flag values between Execute calls in one process.
	costsAgent, costsTenant, costsSession, costsPeriod, costsBy, costsSessions, costsCurrency = "", "", "", "", "", false, ""
	costsByModel, costsByProvider, costsByTeam, costsJSON, costsAllTenants = false, false, false, false, false
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs(append([]string{"costs"}, args...))
	err := rootCmd.Execute()
	return buf.String(), err
}

// samePeriodReport compares two period reports apart from their read-time
// markers, as JSON: the contract a consumer sees.
func samePeriodReport(t *testing.T, want, got *costs.PeriodReport) {
	t.Helper()
	want.GeneratedAt = got.GeneratedAt
	want.Current.Receipt.GeneratedAt = got.Current.Receipt.GeneratedAt
	want.Previous.Receipt.GeneratedAt = got.Previous.Receipt.GeneratedAt
	want.Budgets = got.Budgets // resolved by the caller's cap resolver
	w, err := json.Marshal(want)
	require.NoError(t, err)
	g, err := json.Marshal(got)
	require.NoError(t, err)
	assert.JSONEq(t, string(w), string(g))
}

// TestCostsPeriodCLI_JSONIsTheSharedProjection (#645): `talon costs --period
// --json` is costs.BuildPeriodReport over the same store, scope and read
// time; the flags choose the query and add nothing. The fixture table gives
// the independent expectations for today in tenant default: today_a 0.10
// and today_b 0.05 admitted, unpriced_b refused.
func TestCostsPeriodCLI_JSONIsTheSharedProjection(t *testing.T) {
	store := costsParityEnv(t)
	seedCostsParityFixture(t, store)
	ctx := context.Background()

	cases := []struct {
		name  string
		args  []string
		query costs.PeriodQuery
	}{
		{"tenant by application", []string{"--period", "today"}, costs.PeriodQuery{TenantID: "default", Preset: costs.PresetToday}},
		{"no period is the last seven days", nil, costs.PeriodQuery{TenantID: "default", Preset: costs.Preset7Days}},
		{"a grouping without a period", []string{"--by", "provider"}, costs.PeriodQuery{TenantID: "default", Preset: costs.Preset7Days, Dimension: costs.DimensionProvider}},
		{"one use case by model", []string{"--period", "7d", "--agent", "a", "--by-model"}, costs.PeriodQuery{TenantID: "default", AgentID: "a", Preset: costs.Preset7Days, Dimension: costs.DimensionModel}},
		{"--by-team stays the team of the use case", []string{"--period", "30d", "--by-team"}, costs.PeriodQuery{TenantID: "default", Preset: costs.Preset30Days, Dimension: costs.DimensionApplicationTeam}},
		{"consumer department of another tenant", []string{"--period", "month", "--tenant", "acme", "--by", "consumer_department"}, costs.PeriodQuery{TenantID: "acme", Preset: costs.PresetMonth, Dimension: costs.DimensionConsumerDepartment}},
		{"every tenant by provider", []string{"--period", "today", "--all-tenants", "--by", "provider"}, costs.PeriodQuery{AllTenants: true, Preset: costs.PresetToday, Dimension: costs.DimensionProvider}},
		{"with the period's sessions", []string{"--period", "7d", "--sessions"}, costs.PeriodQuery{TenantID: "default", Preset: costs.Preset7Days, SessionList: true}},
		{"ranked in another recorded currency", []string{"--by-model", "--currency", "EUR"}, costs.PeriodQuery{TenantID: "default", Preset: costs.Preset7Days, Dimension: costs.DimensionModel, Currency: "EUR"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out, err := runCostsPeriodCLI(t, append(c.args, "--json")...)
			require.NoError(t, err, out)
			var got costs.PeriodReport
			require.NoError(t, json.Unmarshal([]byte(out), &got), out)
			assert.Equal(t, costs.PeriodReportVersion, got.ReportVersion)
			c.query.AsOf = got.Period.To
			want, err := costs.BuildPeriodReport(ctx, store, c.query, "USD")
			require.NoError(t, err)
			samePeriodReport(t, want, &got)
		})
	}

	out, err := runCostsPeriodCLI(t, "--period", "today", "--json")
	require.NoError(t, err, out)
	var today costs.PeriodReport
	require.NoError(t, json.Unmarshal([]byte(out), &today))
	assert.InDelta(t, 0.15, today.Current.Receipt.Amounts["USD"], 1e-9)
	assert.Equal(t, 2, today.Current.ModelRequests)
	assert.Equal(t, 1, today.Current.RefusedRequests)
	require.Len(t, today.Breakdown.Rows, 2)
	assert.Equal(t, "a", today.Breakdown.Rows[0].Key, "highest spend first")
	assert.InDelta(t, 0.10, today.Breakdown.Rows[0].Spend.Amounts["USD"], 1e-9)
	// Nothing was recorded yesterday before this time of day: the change is
	// an amount, never a percentage over zero.
	change := today.Change.Spend["USD"]
	require.NotNil(t, change.Absolute)
	assert.Nil(t, change.Relative)
	assert.Equal(t, []economics.NotComparableReason{economics.ReasonZeroBaseline}, change.Reasons)
}

// TestCostsPeriodCLI_Text (#645): the text view names the period, the four
// figures and the ranked rows, and says why a figure is absent.
func TestCostsPeriodCLI_Text(t *testing.T) {
	store := costsParityEnv(t)
	seedCostsParityFixture(t, store)
	out, err := runCostsPeriodCLI(t, "--period", "today")
	require.NoError(t, err, out)
	for _, want := range []string{
		"Today: tenant default,", "not an invoice",
		"Observed spend     $0.150000   +$0.150000", "Model requests     2", "Cost per request   $0.075000",
		// Every request of the fixture came through a use-case key with no
		// principal mapping: nobody could be counted, which is not a count
		// of zero.
		"Active people      not measured   not compared (consumer_unidentified)", "3 of 3 governed requests identify no individual consumer (use-case key, no principal mapping)", "distinct people to now: 1d 0, 7d 0, 30d 0",
		"By application", "$0.100000", "no identified session in this period",
		"Spending change: not decomposed (no_baseline_requests)",
	} {
		assert.Contains(t, out, want)
	}
	assert.NotContains(t, out, "%)", "no percentage over a zero baseline")
	// #721: the use cases have keys of their own; nothing says they share one.
	assert.NotContains(t, out, "shared key")

	// The wording is the text view's only: --json keeps its field names and
	// values for the same figures.
	js, err := runCostsPeriodCLI(t, "--period", "today", "--json")
	require.NoError(t, err, js)
	var doc struct {
		Current struct {
			ActiveConsumers map[string]int `json:"active_consumers"`
		} `json:"current"`
	}
	require.NoError(t, json.Unmarshal([]byte(js), &doc), js)
	assert.Equal(t, map[string]int{"humans": 0, "services": 0, "requests": 3, "unidentified_requests": 3}, doc.Current.ActiveConsumers)
}

// TestCostsPeriodCLI_RefusesWhatItCannotAnswer (#645).
func TestCostsPeriodCLI_RefusesWhatItCannotAnswer(t *testing.T) {
	costsParityEnv(t)
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--period", "quarter"}, `unknown period "quarter"`},
		{[]string{"--period", "7d", "--by", "leaderboard"}, `unknown dimension "leaderboard"`},
		{[]string{"--period", "7d", "--all-tenants", "--by", "consumer"}, "needs one tenant"},
		{[]string{"--period", "7d", "--all-tenants", "--by-team"}, "needs one tenant"},
		{[]string{"--period", "7d", "--by", "model", "--by-provider"}, "choose one grouping"},
		{[]string{"--period", "7d", "--session", "s1"}, "does not combine with --session"},
		{[]string{"--currency", "euro"}, "three-letter code"},
	} {
		out, err := runCostsPeriodCLI(t, c.args...)
		require.Error(t, err, "%v: %s", c.args, out)
		assert.Contains(t, err.Error(), c.want, "%v", c.args)
	}
}
