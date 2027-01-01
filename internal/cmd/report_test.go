package cmd

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/agent"
	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/evidence"
)

func TestReportCmd_Flags(t *testing.T) {
	flag := reportCmd.Flags().Lookup("tenant")
	require.NotNil(t, flag)
	assert.Equal(t, "default", flag.DefValue)
}

func TestReportCmd_RunSuccess(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TALON_DATA_DIR", dir)

	var buf bytes.Buffer
	reportCmd.SetOut(&buf)
	reportCmd.SetErr(&buf)
	reportCmd.SetArgs(nil)
	rootCmd.SetArgs([]string{"report"})

	err := rootCmd.Execute()
	require.NoError(t, err)

	out := buf.String()
	assert.Contains(t, out, "Evidence and spend summary")
	assert.Contains(t, out, "Evidence records today")
	assert.Contains(t, out, "Evidence records (7d)")
	// Nothing recorded: zero in the pricing table's currency, the shipped USD (#216, #751).
	assert.Contains(t, out, "Cost today:              $0.0000\n")
	assert.Contains(t, out, "Cost this month:         $0.0000\n")
	assert.Contains(t, out, "Plans pending")
	assert.Contains(t, out, "Plans approved")
	assert.Contains(t, out, "Plan dispatch failures")
}

// TestReportCmd_EnrichedOutput runs report with pre-populated evidence to cover
// PII summary, error rate, policy denials, and model breakdown.
// TestReportCmd_HeadingIsNeutral (#724): the output heading names what the
// command summarizes, evidence records and spend, as its help does; it is not
// a "compliance summary".
func TestReportCmd_HeadingIsNeutral(t *testing.T) {
	t.Setenv("TALON_DATA_DIR", t.TempDir())
	reportTenant = "default"
	t.Cleanup(func() { reportTenant = "default" })

	var buf bytes.Buffer
	reportCmd.SetOut(&buf)
	reportCmd.SetErr(&buf)
	rootCmd.SetArgs([]string{"report", "--tenant", "acme"})
	require.NoError(t, rootCmd.Execute())

	out := buf.String()
	assert.True(t, strings.HasPrefix(out, "Evidence and spend summary — tenant acme\n"), "heading: %q", out)
	assert.NotContains(t, strings.ToLower(out), "compliance")
}

func TestReportCmd_EnrichedOutput(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TALON_DATA_DIR", dir)

	cfg, err := config.Load()
	require.NoError(t, err)
	require.NoError(t, cfg.EnsureDataDir())

	store, err := evidence.NewStore(cfg.EvidenceDBPath(), cfg.SigningKey)
	require.NoError(t, err)
	gen := evidence.NewGenerator(store)
	ctx := context.Background()

	// Record 1: allowed, PII (email), no error, gpt-4o
	_, err = gen.Generate(ctx, evidence.GenerateParams{
		CorrelationID:  "corr_1",
		TenantID:       "default",
		AgentID:        "agent",
		InvocationType: "manual",
		PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow"},
		Classification: evidence.Classification{InputTier: 1, PIIDetected: []string{"email"}},
		ModelUsed:      "gpt-4o",
		Cost:           0.001,
		Tokens:         evidence.TokenUsage{Input: 10, Output: 20},
		DurationMS:     100,
		InputPrompt:    "test",
		OutputResponse: "ok",
		Compliance:     evidence.Compliance{},
	})
	require.NoError(t, err)

	// Record 2: denied
	_, err = gen.Generate(ctx, evidence.GenerateParams{
		CorrelationID:  "corr_2",
		TenantID:       "default",
		AgentID:        "agent",
		InvocationType: "manual",
		PolicyDecision: evidence.PolicyDecision{Allowed: false, Action: "deny", Reasons: []string{"budget_exceeded"}},
		Classification: evidence.Classification{},
		ModelUsed:      "",
		Cost:           0,
		Tokens:         evidence.TokenUsage{},
		DurationMS:     0,
		InputPrompt:    "test",
		OutputResponse: "",
		Compliance:     evidence.Compliance{},
	})
	require.NoError(t, err)

	// Record 3: error, different model
	_, err = gen.Generate(ctx, evidence.GenerateParams{
		CorrelationID:  "corr_3",
		TenantID:       "default",
		AgentID:        "agent",
		InvocationType: "manual",
		PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow"},
		Classification: evidence.Classification{},
		ModelUsed:      "gpt-4o-mini",
		Cost:           0.0005,
		Tokens:         evidence.TokenUsage{Input: 5, Output: 10},
		DurationMS:     50,
		Error:          "context deadline exceeded",
		InputPrompt:    "test",
		OutputResponse: "",
		Compliance:     evidence.Compliance{},
	})
	require.NoError(t, err)

	require.NoError(t, store.Close())

	var buf bytes.Buffer
	reportCmd.SetOut(&buf)
	reportCmd.SetErr(&buf)
	reportTenant = "default"
	reportCmd.SetArgs(nil)
	rootCmd.SetArgs([]string{"report", "--tenant", "default"})

	err = rootCmd.Execute()
	require.NoError(t, err)

	out := buf.String()
	require.Contains(t, out, "Evidence and spend summary")
	require.Contains(t, out, "Evidence records (7d)")
	// Enriched stats
	require.Contains(t, out, "Policy denials (7d)")
	require.Contains(t, out, "Error rate (7d)")
	require.Contains(t, out, "Records with PII (7d)")
	require.Contains(t, out, "email")
	require.Contains(t, out, "Model breakdown (7d)")
	require.Contains(t, out, "gpt-4o")
	require.Contains(t, out, "gpt-4o-mini")
}

func TestReportCmd_PlanStats(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TALON_DATA_DIR", dir)

	cfg, err := config.Load()
	require.NoError(t, err)
	require.NoError(t, cfg.EnsureDataDir())

	db, err := sql.Open("sqlite3", cfg.EvidenceDBPath()+"?_journal_mode=WAL&_busy_timeout=5000")
	require.NoError(t, err)
	defer db.Close()

	planStore, err := agent.NewPlanReviewStore(db)
	require.NoError(t, err)

	ctx := context.Background()
	pending := agent.GenerateExecutionPlan("r_pending", "default", "agent", "gpt-4", 0, nil, 0.01, "allow", "", "", 30)
	approved := agent.GenerateExecutionPlan("r_approved", "default", "agent", "gpt-4", 0, nil, 0.01, "allow", "", "", 30)
	rejected := agent.GenerateExecutionPlan("r_rejected", "default", "agent", "gpt-4", 0, nil, 0.01, "allow", "", "", 30)
	modified := agent.GenerateExecutionPlan("r_modified", "default", "agent", "gpt-4", 0, nil, 0.01, "allow", "", "", 30)

	require.NoError(t, planStore.Save(ctx, pending))
	require.NoError(t, planStore.Save(ctx, approved))
	require.NoError(t, planStore.Save(ctx, rejected))
	require.NoError(t, planStore.Save(ctx, modified))
	require.NoError(t, planStore.Approve(ctx, approved.ID, "default", "reviewer"))
	require.NoError(t, planStore.MarkDispatched(ctx, approved.ID, "default", ""))
	require.NoError(t, planStore.Reject(ctx, rejected.ID, "default", "reviewer", "no"))
	require.NoError(t, planStore.Modify(ctx, modified.ID, "default", "reviewer", []agent.Annotation{{ID: "a1", Type: "note", Content: "ok"}}))

	var buf bytes.Buffer
	reportCmd.SetOut(&buf)
	reportCmd.SetErr(&buf)
	reportTenant = "default"
	reportCmd.SetArgs(nil)
	rootCmd.SetArgs([]string{"report", "--tenant", "default"})

	err = rootCmd.Execute()
	require.NoError(t, err)

	out := buf.String()
	require.Contains(t, out, "Plans pending:           1")
	require.Contains(t, out, "Plans approved:          1")
	require.Contains(t, out, "Plans rejected:          1")
	require.Contains(t, out, "Plans modified:          1")
	require.Contains(t, out, "Plans dispatched:        1")
	require.Contains(t, out, "Plan dispatch failures:  0")
}

// What the cache saved is stated in the currency of each hit's record, never
// as one sum of two and never in today's (#751): real store, real command.
func TestReportCmd_CacheSavings(t *testing.T) {
	type hit struct {
		currency string
		saved    float64
	}
	const eur, usd, none = "EUR", "USD", ""
	for name, tc := range map[string]struct {
		hits []hit
		want string // "" for no line
	}{
		"EUR, then none":        {[]hit{{eur, 0.0018}, {none, 0.0018}}, "2 from cache, €0.0018 + 0.0018 (no currency) saved, 66.7% hit rate"},
		"none, then EUR":        {[]hit{{none, 0.0018}, {eur, 0.0018}}, "2 from cache, €0.0018 + 0.0018 (no currency) saved, 66.7% hit rate"},
		"EUR and USD":           {[]hit{{usd, 0.25}, {eur, 1.5}}, "2 from cache, €1.50 + $0.25 saved, 66.7% hit rate"},
		"one currency is added": {[]hit{{eur, 0.0018}, {eur, 0.0018}}, "2 from cache, €0.0036 saved, 66.7% hit rate"},
		"not today's currency":  {[]hit{{usd, 0.0018}}, "1 from cache, $0.0018 saved, 50.0% hit rate"},
		"none only":             {[]hit{{none, 0.0018}, {none, 0.0018}}, "2 from cache, 0.0036 (no currency) saved, 66.7% hit rate"},
		"tiny":                  {[]hit{{eur, 0.0000004}, {none, 0.0000004}}, "2 from cache, €0.0000004 + 0.0000004 (no currency) saved, 66.7% hit rate"},
		"zero":                  {[]hit{{eur, 0}}, "1 from cache, €0.00 saved, 50.0% hit rate"},
		"zero of none":          {[]hit{{none, 0}}, "1 from cache, 0.00 saved, 50.0% hit rate"},
		"zero of two":           {[]hit{{usd, 0}, {eur, 0}}, "2 from cache, 0.00 saved, 66.7% hit rate"},
		"a hit that saved zero": {[]hit{{eur, 0.0018}, {none, 0}, {usd, 0}}, "3 from cache, €0.0018 saved, 75.0% hit rate"},
		"no hit":                {nil, ""},
	} {
		t.Run(name, func(t *testing.T) {
			store, run := reportInEUR(t)
			now := time.Now().UTC()
			// One more record of the tenant: not a hit, and what it claims to
			// have saved does not count.
			store(cacheRecord("miss", "default", now, false, eur, 7))
			for i, h := range tc.hits {
				store(cacheRecord("hit"+strconv.Itoa(i), "default", now, true, h.currency, h.saved))
			}
			store(cacheRecord("other", "acme", now, true, eur, 9))

			out := run("report", "--tenant", "default")
			if tc.want == "" {
				assert.NotContains(t, out, "Cache (")
			} else {
				assert.Contains(t, out, "  Cache (7d):   "+tc.want+"\n")
				assert.Contains(t, out, "  Cache (this month): "+tc.want+"\n")
			}
			assert.NotContains(t, out, "30d")
			assert.Contains(t, run("report", "--tenant", "acme"), "  Cache (7d):   1 from cache, €9.00 saved, 100.0% hit rate\n")
		})
	}
}

// The windows are the last seven days and the calendar month, in UTC. Each
// record saved a different amount, so that the sum names the records it has.
func TestReportCmd_CacheWindows(t *testing.T) {
	store, run := reportInEUR(t)
	now := time.Now().UTC()
	day := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	week, tomorrow := day.AddDate(0, 0, -6), day.AddDate(0, 0, 1)
	month := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	nextMonth := month.AddDate(0, 1, 0)

	var inWeek, inMonth, weekHits, monthHits int
	for i, at := range []time.Time{
		now,
		week.Add(-time.Second), week,
		month.Add(-time.Second), month,
		nextMonth.Add(-time.Second), nextMonth,
	} {
		saved := 1 << i
		// The same instant on a clock ahead of UTC, where the first two hours
		// of a month are still the month before.
		store(cacheRecord("r"+strconv.Itoa(i), "default", at.In(time.FixedZone("", 2*60*60)), true, "EUR", float64(saved)))
		store(cacheRecord("o"+strconv.Itoa(i), "acme", at, true, "EUR", 1000))
		if !at.Before(week) && at.Before(tomorrow) {
			inWeek, weekHits = inWeek+saved, weekHits+1
		}
		if !at.Before(month) && at.Before(nextMonth) {
			inMonth, monthHits = inMonth+saved, monthHits+1
		}
	}
	out := run("report", "--tenant", "default")
	assert.Contains(t, out, fmt.Sprintf("  Cache (7d):   %d from cache, €%d.00 saved, 100.0%% hit rate\n", weekHits, inWeek))
	assert.Contains(t, out, fmt.Sprintf("  Cache (this month): %d from cache, €%d.00 saved, 100.0%% hit rate\n", monthHits, inMonth))
}

// reportInEUR is an empty installation priced in EUR: a function that signs
// and stores a record, and one that runs the command.
func reportInEUR(t *testing.T) (store func(*evidence.Evidence), run func(args ...string) string) {
	t.Helper()
	dir := sessionTestEnv(t)
	t.Chdir(dir)
	require.NoError(t, os.MkdirAll("pricing", 0o750))
	require.NoError(t, os.WriteFile(filepath.Join("pricing", "models.yaml"), []byte("version: \"1\"\ncurrency: EUR\nproviders:\n  openai:\n    models:\n      m: {input_per_1m: 1, output_per_1m: 1}\n"), 0o600))
	db, err := evidence.NewStore(filepath.Join(dir, "evidence.db"), sessTestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	t.Cleanup(func() { reportTenant = "default"; reportCmd.SetOut(nil); rootCmd.SetArgs(nil) })
	return func(ev *evidence.Evidence) {
			t.Helper()
			require.NoError(t, db.Store(context.Background(), ev))
		}, func(args ...string) string {
			t.Helper()
			var out bytes.Buffer
			reportCmd.SetOut(&out)
			rootCmd.SetArgs(args)
			require.NoError(t, rootCmd.Execute())
			return out.String()
		}
}

func cacheRecord(id, tenant string, at time.Time, hit bool, currency string, saved float64) *evidence.Evidence {
	return &evidence.Evidence{
		ID: "req_" + tenant + id, CorrelationID: "corr_" + tenant + id, TenantID: tenant, AgentID: "a", Timestamp: at, InvocationType: "manual",
		PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow"},
		CacheHit:       hit, CostSaved: saved, Execution: evidence.Execution{ModelUsed: "m", Currency: currency},
	}
}
