package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/costs"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRenderCostReportSingleAgent(t *testing.T) {
	var buf bytes.Buffer
	renderCostReportSingleAgent(&buf, &costs.Report{Currency: "USD", TodayEUR: 1.5, MonthEUR: 42.0}, "acme", "sales-agent")
	out := buf.String()
	assert.Contains(t, out, "Tenant: acme")
	assert.Contains(t, out, "Agent: sales-agent")
	assert.Contains(t, out, "Today:")
	assert.Contains(t, out, "Month:")
	assert.Contains(t, out, "1.500000")
	assert.Contains(t, out, "42.000000")
}

func TestRenderCostReportSingleAgent_SubCent(t *testing.T) {
	var buf bytes.Buffer
	renderCostReportSingleAgent(&buf, &costs.Report{Currency: "USD", TodayEUR: 0.0003, MonthEUR: 0.0005}, "acme", "agent")
	out := buf.String()
	assert.Contains(t, out, "0.000300")
	assert.Contains(t, out, "0.000500")
}

func TestRenderCostReportAllAgents(t *testing.T) {
	var buf bytes.Buffer
	byDaily := map[string]float64{"agent-a": 0.5, "agent-b": 1.0}
	byMonthly := map[string]float64{"agent-a": 10.0, "agent-b": 20.0}
	renderCostTable(&buf, &costs.Report{Currency: "USD", TodayEUR: 1.5, MonthEUR: 30}, "Tenant: tenant1", "Agent", 24, byDaily, byMonthly, "by_agent_eur", "by_agent_month_eur")
	out := buf.String()
	assert.Contains(t, out, "Tenant: tenant1")
	assert.Contains(t, out, "Agent")
	assert.Contains(t, out, "Today")
	assert.Contains(t, out, "Month")
	assert.Contains(t, out, "agent-a")
	assert.Contains(t, out, "agent-b")
	assert.Contains(t, out, "Total")
	assert.Contains(t, out, "30.000000") // the report's month total (10+20)
}

// TestRenderCostReportAllTenants (#580): one line per (tenant, use case); a
// row's period that is not a sum carries no amount and prints n/a; the
// totals are the report's, n/a where it says so; no installation cap.
func TestRenderCostReportAllTenants(t *testing.T) {
	var buf bytes.Buffer
	day, month := 0.10, 0.30
	renderCostReportAllTenants(&buf, &costs.Report{Currency: "USD", TodayEUR: 2.6, MonthEUR: 2.8, UnavailableFields: []string{"today_eur", "month_eur"}, ByUseCase: []costs.UseCaseSpend{
		{TenantID: "acme", AgentID: "bot", UnavailableFields: []string{"spend_day", "spend_month"}},
		{TenantID: "default", AgentID: "bot", SpendDay: &day, SpendMonth: &month},
	}})
	out := buf.String()
	assert.Regexp(t, `default\s+bot\s+\$0\.10*\s+\$0\.30*`, out)
	assert.Regexp(t, `acme\s+bot\s+n/a`, out)
	assert.Regexp(t, `Total\s+n/a`, out, "the report's total, not re-added rows")
	assert.Contains(t, out, "No cap is shown")
	assert.NotContains(t, out, "2.6")
}

// TestCostCell_NotASumIsNotPrinted (#580): an amount the report lists as
// unavailable prints n/a, never the mixed sum it keeps for JSON
// compatibility.
func TestCostCell_NotASumIsNotPrinted(t *testing.T) {
	assert.Equal(t, "$0.300000", costCell(&costs.Report{Currency: "USD", SevenDaysEUR: 0.3}, "seven_days_eur", 0.3))
	got := costCell(&costs.Report{Currency: "USD", SevenDaysEUR: 2.518918, UnavailableFields: []string{"seven_days_eur"}}, "seven_days_eur", 2.518918)
	assert.Equal(t, notASum, got)
	assert.NotContains(t, got, "2.5")
}

func TestRenderCostReportAllAgents_EmptyMaps(t *testing.T) {
	var buf bytes.Buffer
	renderCostTable(&buf, &costs.Report{Currency: "USD"}, "Tenant: tenant1", "Agent", 24, nil, nil, "by_agent_eur", "by_agent_month_eur")
	out := buf.String()
	require.Contains(t, out, "Tenant: tenant1")
	require.Contains(t, out, "Total")
	// Totals are 0 so formatCost must show "0.000000", not "< 0.0001" (compliance/financial)
	require.Contains(t, out, "0.000000")
	require.NotContains(t, out, "< 0.0001", "zero cost must not display as tiny positive in cost report")
	// No duplicate separator when no agents (single "----" then Total)
	require.NotRegexp(t, `----\s*\n\s*----\s*\n\s*Total`, out)
}

func TestRenderCostByModel(t *testing.T) {
	var buf bytes.Buffer
	byDaily := map[string]float64{"gpt-4o": 0.5, "gpt-4o-mini": 1.0}
	byMonthly := map[string]float64{"gpt-4o": 10.0, "gpt-4o-mini": 20.0}
	renderCostTable(&buf, &costs.Report{Currency: "USD", TodayEUR: 1.5, MonthEUR: 30}, "Tenant: acme (by model)", "Model", 32, byDaily, byMonthly, "by_model_eur", "by_model_month_eur")
	out := buf.String()
	assert.Contains(t, out, "Tenant: acme (by model)")
	assert.Contains(t, out, "Model")
	assert.Contains(t, out, "Today")
	assert.Contains(t, out, "Month")
	assert.Contains(t, out, "gpt-4o")
	assert.Contains(t, out, "gpt-4o-mini")
	assert.Contains(t, out, "Total")
	assert.Contains(t, out, "30.000000")
}

func TestRenderCostByModel_EmptyMaps(t *testing.T) {
	var buf bytes.Buffer
	renderCostTable(&buf, &costs.Report{Currency: "USD"}, "Tenant: tenant1 (by model)", "Model", 32, nil, nil, "by_model_eur", "by_model_month_eur")
	out := buf.String()
	require.Contains(t, out, "Tenant: tenant1 (by model)")
	require.Contains(t, out, "Total")
	require.Contains(t, out, "0.000000") // zero total shows as 0.000000 (not "< 0.0001")
	require.NotContains(t, out, "< 0.0001", "zero cost must not display as tiny positive")
}

func TestRenderCostByModel_OneModelOnlyInMonthly(t *testing.T) {
	var buf bytes.Buffer
	byDaily := map[string]float64{}
	byMonthly := map[string]float64{"gpt-4o": 5.0}
	renderCostTable(&buf, &costs.Report{Currency: "USD", MonthEUR: 5}, "Tenant: acme (by model)", "Model", 32, byDaily, byMonthly, "by_model_eur", "by_model_month_eur")
	out := buf.String()
	assert.Contains(t, out, "gpt-4o")
	assert.Contains(t, out, "0.000000") // daily is 0
	assert.Contains(t, out, "5.000000") // monthly
	assert.Contains(t, out, "Total")
}

func TestRenderCostByModel_WithAgent(t *testing.T) {
	var buf bytes.Buffer
	byDaily := map[string]float64{"gpt-4o-mini": 0.5}
	byMonthly := map[string]float64{"gpt-4o-mini": 5.0}
	renderCostTable(&buf, &costs.Report{Currency: "USD"}, tableTitle("acme", "sales-bot", "by model"), "Model", 32, byDaily, byMonthly, "by_model_eur", "by_model_month_eur")
	out := buf.String()
	require.Contains(t, out, "Tenant: acme | Agent: sales-bot (by model)")
	require.Contains(t, out, "gpt-4o-mini")
	require.Contains(t, out, "Total")
}

// TestCostsCmd_ShowsBudgetUtilization runs costs with a policy that has cost_limits
// so printBudgetUtilization outputs Daily/Monthly budget lines.
func TestCostsCmd_ShowsBudgetUtilization(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TALON_DATA_DIR", dir)
	disableServerBudgetProbe(t) // hermetic: this test exercises LOCAL resolution

	policyPath := filepath.Join(dir, "agent.talon.yaml")
	policyYAML := `
agent:
  name: test
  description: test
  version: "1.0.0"
  model_tier: 0
policies:
  cost_limits:
    per_request: 1.0
    daily: 100.0
    monthly: 500.0
  model_routing:
    tier_0: { primary: gpt-4o-mini, location: any }
    tier_1: { primary: gpt-4o-mini, location: any }
    tier_2: { primary: gpt-4o-mini, location: eu-west-1, bedrock_only: true }
audit: { log_level: detailed, retention_days: 2555 }
compliance: { frameworks: [gdpr], data_residency: eu }
metadata: { owner: "", tags: [] }
`
	require.NoError(t, os.WriteFile(policyPath, []byte(policyYAML), 0o600))

	prevWd, _ := os.Getwd()
	require.NoError(t, os.Chdir(dir))
	t.Cleanup(func() { _ = os.Chdir(prevWd) })

	var buf bytes.Buffer
	costsCmd.SetOut(&buf)
	costsCmd.SetErr(&buf)
	rootCmd.SetArgs([]string{"costs", "--tenant", "default"})

	err := rootCmd.Execute()
	require.NoError(t, err)

	out := buf.String()
	require.Contains(t, out, "Tenant: default")
	require.Contains(t, out, "Daily budget:")
	require.Contains(t, out, "Monthly budget:")
	require.Contains(t, out, "0.0%") // no spend yet
}

// TestPrintBudgetUtilization_SubCentCapKeepsPrecision (#323): used and limit
// share one formatter. A $0.001 daily cap used to render through a hard-coded
// %.2f as "42.1% ($0.000421 / $0.00)" — a non-zero percent of a zero-looking
// budget. Sub-cent caps are real at per-request LLM cost scale.
func TestPrintBudgetUtilization_SubCentCapKeepsPrecision(t *testing.T) {
	var buf bytes.Buffer
	printBudgetUtilization(&buf, "USD",
		&budgetUsage{UsedEUR: 0.000421, LimitEUR: 0.001, Percent: 42.1, Source: "policy_cost_limits"},
		&budgetUsage{UsedEUR: 0.000421, LimitEUR: 50, Percent: 0.0, Source: "policy_cost_limits"},
	)
	out := buf.String()
	require.Contains(t, out, "Daily budget:   42.1% ($0.000421 / $0.001000) [policy_cost_limits]")
	require.Contains(t, out, "Monthly budget: 0.0% ($0.000421 / $50.000000) [policy_cost_limits]")
	require.NotContains(t, out, "/ $0.00)", "a non-zero cap must never render as $0.00")

	// Boundary: caps below $0.0001 follow the repo-wide tiny-money convention
	// ("< 0.0001") — an inequality, but never the misleading "$0.00"; the
	// percent beside it stays exact.
	buf.Reset()
	printBudgetUtilization(&buf, "USD",
		&budgetUsage{UsedEUR: 0.00003, LimitEUR: 0.00005, Percent: 60.0, Source: "policy_cost_limits"}, nil)
	require.Contains(t, buf.String(), "Daily budget:   60.0% ($< 0.0001 / $< 0.0001) [policy_cost_limits]")
}

// The cost-control contract's operator status (#144): utilization maps to the
// same vocabulary the gateway's threshold evidence fires on, and the output
// names the thresholds and the hard stop so "clear status" needs no docs.
func TestPrintBudgetUtilization_StatusAndThresholds(t *testing.T) {
	var buf bytes.Buffer
	printBudgetUtilization(&buf, "USD",
		&budgetUsage{UsedEUR: 8.5, LimitEUR: 10, Percent: 85.0, Source: "server_effective_cap"},
		&budgetUsage{UsedEUR: 210, LimitEUR: 200, Percent: 105.0, Source: "server_effective_cap"},
	)
	out := buf.String()
	require.Contains(t, out, "Daily budget:   85.0% ($8.500000 / $10.000000) [server_effective_cap] — WARNING")
	require.Contains(t, out, "Monthly budget: 105.0% ($210.000000 / $200.000000) [server_effective_cap] — BLOCKED")
	require.Contains(t, out, "warn at 80% and 95% (signed evidence + org webhook), hard stop at 100%")

	require.Equal(t, "OK", budgetStatusWord(0))
	require.Equal(t, "OK", budgetStatusWord(79.9))
	require.Equal(t, "WARNING", budgetStatusWord(80))
	require.Equal(t, "CRITICAL", budgetStatusWord(95))
	require.Equal(t, "BLOCKED", budgetStatusWord(100))
}

func TestRenderCostsExportCSV_IncludesProviderAndDeniedReason(t *testing.T) {
	var buf bytes.Buffer
	records := []evidence.ExportRecord{
		{
			ID:           "gw_1",
			TenantID:     "default",
			AgentID:      "support-slack-bot",
			Timestamp:    time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC),
			ModelUsed:    "gpt-4o-mini",
			Provider:     "openai",
			Cost:         0,
			InputTokens:  0,
			OutputTokens: 0,
			Allowed:      false,
			PolicyAction: "deny",
			PolicyReasons: []string{
				"budget_exceeded: daily limit",
			},
		},
	}

	err := renderCostsExportCSV(&buf, records)
	require.NoError(t, err)
	out := buf.String()
	assert.Contains(t, out, "evidence_id,tenant_id,agent_id")
	assert.Contains(t, out, "openai")
	assert.Contains(t, out, "budget_exceeded")
	assert.Contains(t, out, ",0.000000,")
}

func TestCostsExportCmd_JSONIncludesProviderAndDeniedRow(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TALON_DATA_DIR", dir)

	cfg, err := config.Load()
	require.NoError(t, err)
	store, err := evidence.NewStore(cfg.EvidenceDBPath(), cfg.SigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	ctx := context.Background()
	ev := &evidence.Evidence{
		ID:             "gw_export_1",
		CorrelationID:  "corr-export-1",
		Timestamp:      time.Now().UTC(),
		TenantID:       "default",
		AgentID:        "support-slack-bot",
		InvocationType: "gateway",
		PolicyDecision: evidence.PolicyDecision{
			Allowed: false,
			Action:  "deny",
			Reasons: []string{"budget_exceeded: daily limit"},
		},
		Classification: evidence.Classification{},
		Execution: evidence.Execution{
			ModelUsed:     "gpt-4o-mini",
			Cost:          0,
			EstimatedCost: 0.02,
			Tokens:        evidence.TokenUsage{},
		},
		RoutingDecision: &evidence.RoutingDecision{
			SelectedProvider: "openai",
			SelectedModel:    "gpt-4o-mini",
		},
		AuditTrail: evidence.AuditTrail{},
		Compliance: evidence.Compliance{},
	}
	require.NoError(t, store.Store(ctx, ev))

	var buf bytes.Buffer
	costsCmd.SetOut(&buf)
	costsCmd.SetErr(&buf)
	rootCmd.SetArgs([]string{"costs", "export", "--tenant", "default", "--agent", "support-slack-bot", "--format", "json"})
	require.NoError(t, rootCmd.Execute())

	var rows []map[string]interface{}
	require.NoError(t, json.Unmarshal(buf.Bytes(), &rows))
	require.Len(t, rows, 1)
	assert.Equal(t, "gw_export_1", rows[0]["id"])
	assert.Equal(t, "openai", rows[0]["provider"])
	assert.Equal(t, "deny", rows[0]["policy_action"])
	assert.EqualValues(t, 0, rows[0]["cost"])
}

// `talon costs --session` without --tenant must be UNSCOPED, not silently
// scoped to the "default" tenant: the calendar rollups' tenant defaulting
// emptied session summaries for any other tenant (found live in the #203
// demo, tenant "demo" → record_count 0 while audit list showed the session).
func TestCostsCmd_SessionRollup_NonDefaultTenantWithoutFlag(t *testing.T) {
	resetAuditCostFlags()
	t.Cleanup(resetAuditCostFlags)
	dir := t.TempDir()
	t.Setenv("TALON_DATA_DIR", dir)
	t.Setenv("TALON_SIGNING_KEY", "test-signing-key-1234567890123456")

	store, err := evidence.NewStore(filepath.Join(dir, "evidence.db"), "test-signing-key-1234567890123456")
	require.NoError(t, err)
	gen := evidence.NewGenerator(store)
	_, err = gen.Generate(context.Background(), evidence.GenerateParams{
		CorrelationID: "c1", SessionID: "sess-demo-tenant", TenantID: "demo", AgentID: "claude-code",
		InvocationType: "gateway", ModelUsed: "claude-sonnet-5", Cost: 0.05,
		PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow"},
		InputPrompt:    "a", OutputResponse: "b",
	})
	require.NoError(t, err)
	store.Close()

	// Set the writer on costsCmd itself: earlier tests SetOut the package-
	// global costsCmd, and a subcommand's own writer shadows rootCmd's.
	var buf bytes.Buffer
	costsCmd.SetOut(&buf)
	costsCmd.SetErr(&buf)
	rootCmd.SetArgs([]string{"costs", "--session", "sess-demo-tenant", "--json"})
	require.NoError(t, rootCmd.Execute())

	var sum evidence.SessionSummary
	require.NoError(t, json.Unmarshal(buf.Bytes(), &sum))
	assert.Equal(t, 1, sum.RecordCount, "no --tenant flag → unscoped, tenant 'demo' session must be visible")
	assert.Equal(t, "demo", sum.TenantID)
	assert.InDelta(t, 0.05, sum.TotalCost, 1e-9)

	// An explicit mismatching --tenant still scopes (and empties) correctly.
	var buf2 bytes.Buffer
	costsCmd.SetOut(&buf2)
	costsCmd.SetErr(&buf2)
	rootCmd.SetArgs([]string{"costs", "--session", "sess-demo-tenant", "--tenant", "other", "--json"})
	require.NoError(t, rootCmd.Execute())
	var sum2 evidence.SessionSummary
	require.NoError(t, json.Unmarshal(buf2.Bytes(), &sum2))
	assert.Equal(t, 0, sum2.RecordCount, "explicit foreign tenant → scoped out")
}
