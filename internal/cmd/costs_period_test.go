package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/costs"
	"github.com/dativo-io/talon/internal/economics"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/pricing"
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

// runCostsCapturingLogs runs `talon costs args...` in dir and returns its
// stdout and what reached the process's stderr, where the CLI's logger
// writes (setupLogging binds it to os.Stderr at the start of each command).
func runCostsCapturingLogs(t *testing.T, dir string, args ...string) (stdout, logs string) {
	t.Helper()
	prevWd, err := os.Getwd()
	require.NoError(t, err)
	require.NoError(t, os.Chdir(dir))
	t.Cleanup(func() { _ = os.Chdir(prevWd) })
	f, err := os.Create(filepath.Join(t.TempDir(), "stderr"))
	require.NoError(t, err)
	prevStderr, prevLogger := os.Stderr, log.Logger
	os.Stderr = f
	var out bytes.Buffer
	costsCmd.SetOut(&out)
	costsCmd.SetErr(f)
	rootCmd.SetArgs(append([]string{"costs"}, args...))
	execErr := rootCmd.Execute()
	os.Stderr, log.Logger = prevStderr, prevLogger
	costsCmd.SetOut(nil)
	costsCmd.SetErr(nil)
	require.NoError(t, f.Close())
	b, err := os.ReadFile(f.Name())
	require.NoError(t, err)
	require.NoError(t, execErr, string(b))
	return out.String(), string(b)
}

// TestCostsCLI_PricingFileLogLines (#721, #681): no pricing file is the
// supported setup (the fleet quickstart writes none), so the report is not
// preceded by a log line about it, and the source stays in the provenance
// `talon costs pricing --json` reports. A file that exists but cannot be
// used is still a warning.
func TestCostsCLI_PricingFileLogLines(t *testing.T) {
	for _, c := range []struct {
		name    string
		setup   func(t *testing.T, dir string)
		want    string
		notWant string
	}{
		{name: "missing file: no log line", notWant: "pricing file"},
		{name: "invalid file: a warning", want: "pricing file invalid; embedded default pricing is active instead of the configured file", setup: func(t *testing.T, dir string) {
			require.NoError(t, os.MkdirAll(filepath.Join(dir, "pricing"), 0o700))
			require.NoError(t, os.WriteFile(filepath.Join(dir, "pricing", "models.yaml"), []byte("providers: [not, a, map"), 0o600))
		}},
		{name: "unreadable file: a warning", want: "pricing file unreadable; embedded default pricing is active instead of the configured file", setup: func(t *testing.T, dir string) {
			require.NoError(t, os.MkdirAll(filepath.Join(dir, "pricing", "models.yaml"), 0o700)) // a directory
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			costsParityEnv(t)
			dir := t.TempDir()
			if c.setup != nil {
				c.setup(t, dir)
			}
			out, logs := runCostsCapturingLogs(t, dir, "--period", "today", "--url", "")
			assert.Contains(t, out, "Today: tenant default,")
			if c.want != "" {
				assert.Contains(t, logs, c.want)
				assert.Contains(t, logs, "WRN")
			}
			if c.notWant != "" {
				assert.NotContains(t, logs, c.notWant)
			}
		})
	}

	t.Run("missing file: the source stays in the pricing provenance", func(t *testing.T) {
		costsParityEnv(t)
		t.Cleanup(func() { costsPricingJSON = false })
		out, _ := runCostsCapturingLogs(t, t.TempDir(), "pricing", "--json")
		var st PricingStatus
		require.NoError(t, json.Unmarshal([]byte(out), &st), out)
		assert.Equal(t, pricing.SourceEmbedded, st.OnDisk.Source)
		assert.Equal(t, "missing", st.OnDisk.FallbackReason)
	})
}

// pluralFixture is a period report whose counted things are n of total:
// unidentified requests and records included in input cost of total, every
// other count n.
func pluralFixture(n, total int) *costs.PeriodReport {
	r := &costs.PeriodReport{
		Scope:    costs.PeriodScope{TenantScope: costs.TenantScopeTenant, TenantID: "default"},
		Period:   costs.PeriodBounds{Preset: costs.PresetToday},
		Currency: "USD",
	}
	r.Current.Receipt = &costs.Receipt{Tokens: evidence.TokenTotals{Input: 10, RecordsWithUsage: n}}
	r.Current.ActiveConsumers = evidence.ActiveConsumers{Requests: total, Unidentified: n}
	r.Current.Settlement.CarriedIn = n
	r.Current.CacheEconomics.Coverage = costs.CacheCoverage{RecordsWithUsage: total, RecordsIncluded: n}
	r.BudgetDenials = &costs.BudgetDenials{Total: n, NewestEvidenceID: "gw_1"}
	r.Breakdown = costs.PeriodBreakdown{Dimension: costs.DimensionApplication, Currency: "USD", Rows: []costs.BreakdownRow{{Key: "a", ModelRequests: n}}}
	r.Sessions = costs.SessionEconomics{
		Sessions: total, AmbiguousIdentifiers: n,
		Ungrouped: costs.UngroupedActivity{SessionCohort: costs.SessionCohort{Records: n}},
		List:      []costs.SessionRow{{SessionID: "s1", TenantID: "default", AgentID: "a", Requests: n, Denied: n, Failed: n}},
	}
	return r
}

// TestRenderPeriodReport_SingularAndPlural (#721): a count of one takes the
// singular ("1 request", "1 of 1 record"); a noun after "of" agrees with the
// total, a verb with the count.
func TestRenderPeriodReport_SingularAndPlural(t *testing.T) {
	for _, c := range []struct {
		name     string
		n, total int
		want     []string
	}{
		{name: "one of one", n: 1, total: 1, want: []string{
			"1 of 1 governed request identifies no individual consumer",
			"(1 record with usage)",
			"(1 of 1 record with usage in input cost)",
			"! 1 request denied by a spending cap before dispatch",
			"! 1 settlement record of an earlier request is in this period",
			"none recorded  1 request\n",
			"over 1 record\n",
			"1 identifier with more than one owner is not counted as a session\n",
			"1 request, 1 denied, 1 failed",
		}},
		{name: "one of two", n: 1, total: 2, want: []string{
			"1 of 2 governed requests identifies no individual consumer",
			"(1 of 2 records with usage in input cost)",
		}},
		{name: "two of two", n: 2, total: 2, want: []string{
			"2 of 2 governed requests identify no individual consumer",
			"(2 records with usage)",
			"(2 of 2 records with usage in input cost)",
			"! 2 requests denied by a spending cap before dispatch",
			"! 2 settlement records of earlier requests are in this period",
			"  2 requests\n",
			"over 2 records\n",
			"2 identifiers with more than one owner are not counted as sessions\n",
			"2 requests, 2 denied, 2 failed",
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			var buf bytes.Buffer
			renderPeriodReport(&buf, pluralFixture(c.n, c.total))
			out := buf.String()
			for _, want := range c.want {
				assert.Contains(t, out, want)
			}
			assert.NotRegexp(t, `\b1 (requests|records|identifiers|settlement records)\b`, out)
		})
	}
}
