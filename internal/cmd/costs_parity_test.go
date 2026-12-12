package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/costs"
	"github.com/dativo-io/talon/internal/evidence"
)

// costsParityEnv points the CLI at a temp data dir, disables the server budget
// probe (hermetic local resolution) and resets the package flag globals that
// persist across Execute calls.
func costsParityEnv(t *testing.T) *evidence.Store {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("TALON_DATA_DIR", dir)
	t.Setenv("TALON_SIGNING_KEY", sessTestSigningKey)
	disableServerBudgetProbe(t)
	costsAgent, costsTenant, costsSession, costsPeriod, costsBy, costsSessions, costsCurrency = "", "", "", "", "", false, ""
	costsByModel, costsByProvider, costsByTeam, costsJSON, costsAllTenants = false, false, false, false, false
	t.Cleanup(func() {
		costsAgent, costsTenant, costsSession, costsPeriod, costsBy, costsSessions, costsCurrency = "", "", "", "", "", false, ""
		costsByModel, costsByProvider, costsByTeam, costsJSON, costsAllTenants = false, false, false, false, false
	})
	store, err := evidence.NewStore(filepath.Join(dir, "evidence.db"), sessTestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	return store
}

// seedCostsParityFixture writes records at instants fixed relative to the
// current UTC day so the CLI's time.Now() windows and the hand expectations
// agree. Table (tenant default unless noted):
//
//	id          agent model provider team  when                 cost
//	today_a     a     m1    p1       t1    dayStart+1h          0.10
//	today_b     b     m2    p2       t2    dayStart+2h          0.05
//	yday_a      a     m1    p1       t1    dayStart-1s          0.20   (7d + month unless month boundary, see below)
//	acme_a      a     m1    p1       t1    dayStart+1h (acme)   1.00
//	unpriced_b  b     m9    p2       -     dayStart+30m         0      pricing_known=false, denied
//	retired_ok  retired-bot m1 p1  -     dayStart+3h (globex) 0.02   #580: a use case no configuration names
//	retired_cap retired-bot m1 -   -     dayStart+4h (globex) 0      #580: denied budget_exceeded (estimate 0.01)
//
// today_a carries 1000 input / 100 output / 200 cache-read tokens and
// retired_ok 100 / 10; no other record carries usage.
//
// The test skips on the first day of a UTC month, when yday_a would fall
// outside the month window and the expectations would need a second table.
func seedCostsParityFixture(t *testing.T, store *evidence.Store) costs.Window {
	t.Helper()
	w := costs.WindowAt(time.Now().UTC())
	if w.DayStart.Day() == 1 {
		t.Skip("fixture expectations assume yesterday is in the current UTC month")
	}
	if w.Now.Sub(w.DayStart) < 10*time.Second || w.DayEnd.Sub(w.Now) < 10*time.Second {
		t.Skip("too close to the UTC midnight boundary for a time.Now() window to be stable")
	}
	ctx := context.Background()
	// A period ends at the read time, so today's records are stamped inside
	// the part of the day that has passed, in a fixed order, at any hour.
	today := func(n int) time.Time { return w.DayStart.Add(w.Now.Sub(w.DayStart) * time.Duration(n) / 8) }
	put := func(id, tenant, agent, model, provider, team string, ts time.Time, cost float64, priced bool, mut ...func(*evidence.Evidence)) {
		ev := &evidence.Evidence{
			ID: id, CorrelationID: "corr_" + id, TenantID: tenant, AgentID: agent, Team: team,
			Timestamp: ts, InvocationType: "gateway",
			PolicyDecision:  evidence.PolicyDecision{Allowed: priced, Action: map[bool]string{true: "allow", false: "deny"}[priced]},
			RoutingDecision: &evidence.RoutingDecision{SelectedProvider: provider},
			Execution:       evidence.Execution{ModelUsed: model, Cost: cost, Currency: "USD", PricingKnown: priced},
		}
		for _, m := range mut {
			m(ev)
		}
		require.NoError(t, store.Store(ctx, ev))
	}
	put("today_a", "default", "a", "m1", "p1", "t1", today(2), 0.10, true, func(ev *evidence.Evidence) {
		ev.Execution.Tokens = evidence.TokenUsage{Input: 1000, Output: 100, CacheRead: 200}
	})
	put("today_b", "default", "b", "m2", "p2", "t2", today(3), 0.05, true)
	put("yday_a", "default", "a", "m1", "p1", "t1", w.DayStart.Add(-time.Second), 0.20, true)
	put("acme_a", "acme", "a", "m1", "p1", "t1", today(2), 1.00, true)
	put("unpriced_b", "default", "b", "m9", "p2", "", today(1), 0, false)
	put("retired_ok", "globex", "retired-bot", "m1", "p1", "", today(4), 0.02, true, func(ev *evidence.Evidence) {
		ev.Execution.Tokens = evidence.TokenUsage{Input: 100, Output: 10}
	})
	put("retired_cap", "globex", "retired-bot", "m1", "", "", today(5), 0, false, func(ev *evidence.Evidence) {
		ev.RoutingDecision = nil
		ev.PolicyDecision.Reasons = []string{"budget_exceeded: request would exceed agent daily cost limit (0.02)"}
		ev.Execution.EstimatedCost = 0.01
	})
	return w
}

func runCostsJSON(t *testing.T, args ...string) costs.PeriodReport {
	t.Helper()
	// cobra keeps flag values between Execute calls in one process: reset
	// every costs flag so each run sees only the flags it was given.
	costsAgent, costsTenant, costsSession, costsPeriod, costsBy, costsSessions, costsCurrency = "", "", "", "", "", false, ""
	costsByModel, costsByProvider, costsByTeam, costsJSON, costsAllTenants = false, false, false, false, false
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs(append([]string{"costs", "--json"}, args...))
	require.NoError(t, rootCmd.Execute(), buf.String())
	var r costs.PeriodReport
	require.NoError(t, json.Unmarshal(buf.Bytes(), &r), buf.String())
	return r
}

// TestCostsCLI_WithoutAPeriodIsTheLastSevenDays (#645, D74): `talon costs
// --json` is the period report of the last seven days; the historical
// grouping flags choose its dimension and --all-tenants its scope. The
// hand-written expectations are the independent oracle; parity with
// costs.BuildPeriodReport is TestCostsPeriodCLI_JSONIsTheSharedProjection.
func TestCostsCLI_WithoutAPeriodIsTheLastSevenDays(t *testing.T) {
	store := costsParityEnv(t)
	seedCostsParityFixture(t, store)
	const eps = 1e-9
	spend := func(r *costs.PeriodReport, tenant, key string) float64 {
		for i := range r.Breakdown.Rows {
			if row := &r.Breakdown.Rows[i]; row.Key == key && row.TenantID == tenant {
				return row.Spend.Amounts["USD"]
			}
		}
		t.Fatalf("no row %s/%s in %+v", tenant, key, r.Breakdown.Rows)
		return 0
	}

	t.Run("tenant view", func(t *testing.T) {
		got := runCostsJSON(t, "--tenant", "default", "--url", "")
		assert.Equal(t, costs.PeriodReportVersion, got.ReportVersion)
		assert.Equal(t, costs.Preset7Days, got.Period.Preset)
		assert.Equal(t, costs.PeriodScope{TenantScope: costs.TenantScopeTenant, TenantID: "default"}, got.Scope)
		assert.Equal(t, "USD", got.Currency, "the default pricing table's currency")
		// today_a 0.10, today_b 0.05 and yesterday's 0.20.
		assert.InDelta(t, 0.35, got.Current.Receipt.Amounts["USD"], eps)
		assert.Equal(t, 3, got.Current.ModelRequests)
		assert.Equal(t, 1, got.Current.RefusedRequests, "the denied request is not a model request")
		assert.Equal(t, costs.DimensionApplication, got.Breakdown.Dimension)
		assert.InDelta(t, 0.30, spend(&got, "default", "a"), eps)
		assert.InDelta(t, 0.05, spend(&got, "default", "b"), eps)
		assert.Equal(t, 0, got.BudgetDenials.Total, "globex's denial is not default's")
	})

	t.Run("one use case", func(t *testing.T) {
		got := runCostsJSON(t, "--tenant", "default", "--agent", "a", "--url", "")
		assert.Equal(t, "a", got.Scope.AgentID)
		assert.InDelta(t, 0.30, got.Current.Receipt.Amounts["USD"], eps)
		assert.Equal(t, int64(1000), got.Current.Receipt.Tokens.Input)
		assert.Equal(t, int64(200), got.Current.Receipt.Tokens.CacheRead)
	})

	t.Run("the grouping flags choose the dimension", func(t *testing.T) {
		byModel := runCostsJSON(t, "--tenant", "default", "--by-model", "--url", "")
		assert.Equal(t, costs.DimensionModel, byModel.Breakdown.Dimension)
		assert.InDelta(t, 0.30, spend(&byModel, "", "m1"), eps)
		assert.InDelta(t, 0.05, spend(&byModel, "", "m2"), eps)
		byProvider := runCostsJSON(t, "--tenant", "default", "--by-provider", "--url", "")
		assert.Equal(t, costs.DimensionProvider, byProvider.Breakdown.Dimension)
		assert.InDelta(t, 0.30, spend(&byProvider, "", "p1"), eps)
		byTeam := runCostsJSON(t, "--tenant", "default", "--by-team", "--url", "")
		assert.Equal(t, costs.DimensionApplicationTeam, byTeam.Breakdown.Dimension, "--by-team stays the team configured on the use case")
		assert.InDelta(t, 0.30, spend(&byTeam, "", "t1"), eps)
		assert.InDelta(t, 0.05, spend(&byTeam, "", "t2"), eps)
	})

	// globex, which no configuration names, is in the totals and the rows.
	t.Run("all tenants", func(t *testing.T) {
		got := runCostsJSON(t, "--all-tenants", "--url", "")
		assert.Equal(t, costs.PeriodScope{TenantScope: costs.TenantScopeAllTenants}, got.Scope)
		assert.InDelta(t, 0.10+0.05+0.20+1.00+0.02, got.Current.Receipt.Amounts["USD"], eps, "the budget denial's 0.01 estimate is not spend")
		require.Len(t, got.Breakdown.Rows, 4)
		assert.InDelta(t, 1.00, spend(&got, "acme", "a"), eps, "acme/a and default/a stay two rows")
		assert.InDelta(t, 0.30, spend(&got, "default", "a"), eps)
		assert.InDelta(t, 0.02, spend(&got, "globex", "retired-bot"), eps)
		assert.Equal(t, "acme", got.Breakdown.Rows[0].TenantID, "highest spend first")
		assert.Nil(t, got.Budgets, "no cap for the installation")
		// today_a and retired_ok carry usage (retired_ok no cache count);
		// today_b, acme_a and yesterday's record carry a cost without usage.
		assert.Equal(t, evidence.TokenTotals{Input: 1100, Output: 110, CacheRead: 200, RecordsWithUsage: 2, RecordsWithoutCacheCount: 1, RecordsCostWithoutUsage: 3}, got.Current.Receipt.Tokens)
		require.NotNil(t, got.BudgetDenials)
		assert.Equal(t, 1, got.BudgetDenials.Total)
		assert.Equal(t, "retired_cap", got.BudgetDenials.NewestEvidenceID)

		byModel := runCostsJSON(t, "--all-tenants", "--by-model", "--url", "")
		assert.InDelta(t, 0.10+0.20+1.00+0.02, byModel.Breakdown.Rows[0].Spend.Amounts["USD"], eps)
		assert.Equal(t, "m1", byModel.Breakdown.Rows[0].Key)
	})

	t.Run("all tenants refuses a tenant, an agent or the team view", func(t *testing.T) {
		for _, args := range [][]string{{"--tenant", "acme"}, {"--agent", "a"}, {"--by-team"}, {"--session", "s1"}} {
			costsAgent, costsTenant, costsSession, costsPeriod, costsBy, costsSessions, costsCurrency = "", "", "", "", "", false, ""
			costsByModel, costsByProvider, costsByTeam, costsJSON, costsAllTenants = false, false, false, false, false
			buf := new(bytes.Buffer)
			rootCmd.SetOut(buf)
			rootCmd.SetErr(buf)
			rootCmd.SetArgs(append([]string{"costs", "--json", "--all-tenants", "--url", ""}, args...))
			require.Error(t, rootCmd.Execute(), "%v", args)
		}
	})
}

// TestCostsCmd_TextNeverPrintsAMixedSum (#580 review D4): in a period that
// holds USD and EUR records, `talon costs` text prints each amount in its
// recorded currency (totals, rows, one use case, the model view, every
// tenant) and never a cross-currency sum or one currency's amount under
// another's symbol; a figure that needs one currency says why it is absent.
func TestCostsCmd_TextNeverPrintsAMixedSum(t *testing.T) {
	store := costsParityEnv(t)
	w := costs.WindowAt(time.Now().UTC())
	if w.DayEnd.Sub(w.Now) < 10*time.Second || w.Now.Sub(w.DayStart) < 10*time.Second {
		t.Skip("too close to the UTC midnight boundary")
	}
	ctx := context.Background()
	for _, r := range []struct {
		id, agent, currency string
		cost                float64
	}{{"usd_a", "a", "USD", 0.10}, {"eur_b", "b", "EUR", 2.50}} {
		require.NoError(t, store.Store(ctx, &evidence.Evidence{
			ID: r.id, CorrelationID: "corr_" + r.id, TenantID: "default", AgentID: r.agent, Timestamp: w.DayStart.Add(w.Now.Sub(w.DayStart) / 2),
			InvocationType: "gateway", PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow"},
			Execution: evidence.Execution{ModelUsed: "m1", Cost: r.cost, Currency: r.currency, PricingKnown: true},
		}))
	}
	run := func(args ...string) string {
		costsAgent, costsTenant, costsSession, costsPeriod, costsBy, costsSessions, costsCurrency = "", "", "", "", "", false, ""
		costsByModel, costsByProvider, costsByTeam, costsJSON, costsAllTenants = false, false, false, false, false
		buf := new(bytes.Buffer)
		rootCmd.SetOut(buf)
		rootCmd.SetErr(new(bytes.Buffer))
		rootCmd.SetArgs(append([]string{"costs", "--url", ""}, args...))
		require.NoError(t, rootCmd.Execute())
		return buf.String()
	}
	for _, args := range [][]string{{"--tenant", "default"}, {"--tenant", "default", "--by-model"}, {"--all-tenants"}} {
		out := run(args...)
		assert.NotContains(t, out, "2.6", "%v printed the USD+EUR sum:\n%s", args, out)
		assert.NotContains(t, out, "$2.5", "%v printed the EUR amount as USD:\n%s", args, out)
		assert.Contains(t, out, "€2.500000", "%v:\n%s", args, out)
		assert.Contains(t, out, "$0.100000", "%v:\n%s", args, out)
		assert.Contains(t, out, "no_single_currency", "%v: cost per request needs one currency:\n%s", args, out)
	}
	one := run("--tenant", "default", "--agent", "b")
	assert.Contains(t, one, "€2.500000")
	assert.NotContains(t, one, "$2.5")
	all := run("--all-tenants")
	assert.Regexp(t, `a\s+\$0\.100000`, all, "a row in one currency is an amount")
	assert.Regexp(t, `b\s+€2\.500000`, all)
}
