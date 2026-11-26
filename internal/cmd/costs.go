package cmd

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/costs"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/gateway"
	"github.com/dativo-io/talon/internal/policy"
)

var (
	costsAgent string
	// costsServerURL is the running server queried for authoritative budget
	// caps (#288). costsServerURLExplicit records whether the operator set
	// --url themselves — that decides whether a reachable-but-failing server
	// is a terminal error or a loud warning (#291 review tri-state).
	costsServerURL         string
	costsServerURLExplicit bool
	costsTenant            string
	costsAllTenants        bool
	costsByModel           bool
	costsByProvider        bool
	costsByTeam            bool
	costsSession           string
	costsJSON              bool
	costsExportFmt         string
	costsExportFrom        string
	costsExportTo          string
	costsExportTenant      string
	costsExportAgent       string
	costsExportOutput      string
	costsExportLimit       int
)

var costsExportCmd = &cobra.Command{
	Use:   "export",
	Short: "Export cost evidence rows",
	RunE:  costsExport,
}

// The payload, budget and cache shapes are the shared cost projection
// (internal/costs, #535): `talon costs --json` and the operations console
// emit the same struct built by the same function. The aliases keep the
// renderers and their tests on their historical names.
type (
	costsPayload = costs.Report
	budgetUsage  = costs.BudgetUsage
	cacheUsage   = costs.CacheUsage
)

// cliBudgetResolver adapts the CLI's server-first tri-state cap resolution
// (resolveBudgetUsage) to the shared report builder.
type cliBudgetResolver struct{ cfg *config.Config }

func (r cliBudgetResolver) Resolve(ctx context.Context, tenantID, agentID string, daily, monthly float64) (dailyBudget, monthlyBudget *costs.BudgetUsage, err error) {
	return resolveBudgetUsage(ctx, r.cfg, tenantID, agentID, daily, monthly)
}

var costsCmd = &cobra.Command{
	Use:   "costs",
	Short: "Show cost and budget usage",
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx, span := tracer.Start(cmd.Context(), "costs")
		defer span.End()

		// An explicit --url is a statement of intent: failures against it
		// are terminal. The DEFAULT url is a best-effort probe — an
		// unrelated service on :8080 must not brick offline `talon costs`
		// (see resolveBudgetUsage).
		costsServerURLExplicit = cmd.Flags().Changed("url")

		cfg, err := config.Load()
		if err != nil {
			return fmt.Errorf("loading config: %w", err)
		}

		store, err := evidence.NewStore(cfg.EvidenceDBPath(), cfg.SigningKey)
		if err != nil {
			return fmt.Errorf("opening evidence store: %w", err)
		}
		defer store.Close()

		costCurrency := loadPricingTable(cfg, "").CurrencyCode()

		tenantID := costsTenant
		if tenantID == "" {
			tenantID = "default"
		}
		if costsAllTenants && costsSession != "" {
			return fmt.Errorf("--all-tenants does not combine with --session: a session belongs to one tenant")
		}

		if costsSession != "" {
			sessionOut := cmd.OutOrStdout()
			records, err := store.ListBySessionID(ctx, costsSession)
			if err != nil {
				return fmt.Errorf("querying session %s: %w", costsSession, err)
			}
			// Scope by the tenant the user actually passed — NOT the "default"
			// fallback used by the calendar rollups below. Defaulting here
			// silently emptied the summary for any session owned by another
			// tenant (bit the coding-agents demo, tenant "demo").
			records = scopeSessionRecords(records, costsTenant, costsAgent)
			sum := evidence.BuildSessionSummary(costsSession, records)
			if costsJSON {
				enc := json.NewEncoder(sessionOut)
				enc.SetIndent("", "  ")
				return enc.Encode(sum)
			}
			renderSessionSummary(sessionOut, sum)
			return nil
		}

		// One shared projection for every view (#535): windows, maps, budgets
		// and cache figures come from costs.Build; this command only chooses
		// the view and renders it.
		scope := costs.Scope{TenantID: tenantID, AgentID: costsAgent, Breakdown: costs.BreakdownAgents}
		switch {
		case costsByModel:
			scope.Breakdown = costs.BreakdownModel
		case costsByProvider:
			scope.Breakdown = costs.BreakdownProvider
		case costsByTeam:
			scope.Breakdown = costs.BreakdownTeam
		}
		var budgets costs.BudgetResolver = cliBudgetResolver{cfg: cfg}
		if costsAllTenants {
			// Every tenant of the installation (#580). Caps are per AI use
			// case: the installation has none, so no resolver is asked.
			if costsTenant != "" || costsAgent != "" || costsByTeam {
				return fmt.Errorf("--all-tenants covers every tenant: it does not combine with --tenant, --agent or --by-team")
			}
			scope.TenantID, scope.AllTenants, budgets = "", true, nil
			tenantID = "all tenants"
		}
		report, err := costs.Build(ctx, store, scope, costs.WindowAt(time.Now().UTC()), costCurrency, budgets)
		if err != nil {
			return err
		}
		for _, warn := range report.Warnings {
			fmt.Fprintf(os.Stderr, "warning: %s\n", warn)
		}
		out := cmd.OutOrStdout()
		if costsJSON {
			return writeCostsJSON(out, costCurrency, *report)
		}
		sevenDayLine := func() {
			fmt.Fprintf(out, "  7d total: %s\n", sevenDayTotal(costCurrency, report))
		}
		switch scope.Breakdown {
		case costs.BreakdownModel:
			renderCostByModel(out, costCurrency, tenantID, costsAgent, report.ByModelEUR, report.ByModelMonthEUR)
			sevenDayLine()
		case costs.BreakdownProvider:
			renderCostByProvider(out, costCurrency, tenantID, costsAgent, report.ByProviderEUR, report.ByProviderMonthEUR)
			sevenDayLine()
		case costs.BreakdownTeam:
			renderCostByTeam(out, costCurrency, tenantID, report.ByTeamEUR, report.ByTeamMonthEUR)
		default:
			switch {
			case costsAgent != "":
				renderCostReportSingleAgent(out, costCurrency, tenantID, costsAgent, report.TodayEUR, report.MonthEUR)
				sevenDayLine()
				printBudgetUtilization(out, costCurrency, report.DailyBudget, report.MonthlyBudget)
			case costsAllTenants:
				renderCostReportAllTenants(out, costCurrency, report.ByUseCase)
				sevenDayLine()
			default:
				renderCostReportAllAgents(out, costCurrency, tenantID, report.ByAgentEUR, report.ByAgentMonthEUR)
				sevenDayLine()
				printBudgetUtilization(out, costCurrency, report.DailyBudget, report.MonthlyBudget)
				printCacheSavings(out, costCurrency, report.CacheSevenDays, report.CacheMonth)
			}
		}
		printUsage(out, report)
		return nil
	},
}

// sevenDayTotal is the 7-day amount, or n/a when the report says it is not a
// measurement (records in another currency, or a failed query): the warning
// on stderr says which, and a mixed sum is never printed as a total (#580).
func sevenDayTotal(currency string, r *costs.Report) string {
	for _, f := range r.UnavailableFields {
		if f == "seven_days_eur" {
			return "n/a (not a sum in " + currency + "; see the warnings)"
		}
	}
	return formatMoney(currency, r.SevenDaysEUR)
}

// printUsage states the month's provider-reported token categories and the
// requests a spending cap denied before dispatch (#580), from the same
// report as --json. Counts that could not be read are not printed as zero:
// their warning is on stderr.
func printUsage(w io.Writer, r *costs.Report) {
	if t := r.Tokens["month"]; t != nil {
		fmt.Fprintf(w, "  Tokens (month, provider-reported): input %d · cache read %d · cache write %d · output %d (%d records with usage", t.Input, t.CacheRead, t.CacheWrite, t.Output, t.RecordsWithUsage)
		if t.RecordsWithoutCacheCount > 0 {
			fmt.Fprintf(w, "; %d without a cache count: unknown, not zero", t.RecordsWithoutCacheCount)
		}
		if t.RecordsCostWithoutUsage > 0 {
			fmt.Fprintf(w, "; %d with a cost but no usage: the pre-request estimate", t.RecordsCostWithoutUsage)
		}
		fmt.Fprintln(w, ")")
	}
	if d := r.BudgetDenials["month"]; d != nil {
		fmt.Fprintf(w, "  Budget denials (month): %d requests denied before dispatch by a spending cap", d.Total)
		if d.Total > 0 {
			codes := make([]string, 0, len(d.ByCode))
			for _, c := range []string{costs.CodeBudgetExceeded, costs.CodeSessionBudgetExceeded} {
				if n := d.ByCode[c]; n > 0 {
					codes = append(codes, fmt.Sprintf("%s %d", c, n))
				}
			}
			fmt.Fprintf(w, " (%s); newest: talon audit show %s", strings.Join(codes, ", "), d.NewestEvidenceID)
		}
		fmt.Fprintln(w)
	}
}

func printCacheSavings(w io.Writer, currency string, cache7d, cache30d *cacheUsage) {
	if cache7d != nil && (cache7d.Hits > 0 || cache7d.SavedEUR > 0) {
		fmt.Fprintf(w, "  Cache (7d):   %d requests from cache, %s saved, %.1f%% hit rate\n", cache7d.Hits, formatMoney(currency, cache7d.SavedEUR), cache7d.HitRate)
	}
	if cache30d != nil && (cache30d.Hits > 0 || cache30d.SavedEUR > 0) {
		fmt.Fprintf(w, "  Cache (30d):  %d requests from cache, %s saved, %.1f%% hit rate\n", cache30d.Hits, formatMoney(currency, cache30d.SavedEUR), cache30d.HitRate)
	}
}

func printBudgetUtilization(w io.Writer, currency string, dailyBudget, monthlyBudget *budgetUsage) {
	// The source is part of the human output (#291 review): an operator must
	// see WHERE a denominator came from — the running server's effective
	// caps (server_*) or a local file — without reaching for --json.
	//
	// Used and limit share ONE formatter (#323): a hard-coded %.2f rendered a
	// $0.001 cap as "42.1% ($0.000421 / $0.00)" — a non-zero percent of a
	// zero-looking budget. Sub-cent caps are real at per-request LLM cost scale.
	if dailyBudget != nil && dailyBudget.LimitEUR > 0 {
		fmt.Fprintf(w, "  Daily budget:   %.1f%% (%s / %s) [%s] — %s\n", dailyBudget.Percent, formatMoney(currency, dailyBudget.UsedEUR), formatMoney(currency, dailyBudget.LimitEUR), dailyBudget.Source, budgetStatusWord(dailyBudget.Percent))
	}
	if monthlyBudget != nil && monthlyBudget.LimitEUR > 0 {
		fmt.Fprintf(w, "  Monthly budget: %.1f%% (%s / %s) [%s] — %s\n", monthlyBudget.Percent, formatMoney(currency, monthlyBudget.UsedEUR), formatMoney(currency, monthlyBudget.LimitEUR), monthlyBudget.Source, budgetStatusWord(monthlyBudget.Percent))
	}
	if (dailyBudget != nil && dailyBudget.LimitEUR > 0) || (monthlyBudget != nil && monthlyBudget.LimitEUR > 0) {
		warns := make([]string, 0, len(gateway.BudgetWarnThresholds))
		for _, t := range gateway.BudgetWarnThresholds {
			warns = append(warns, fmt.Sprintf("%.0f%%", t))
		}
		fmt.Fprintf(w, "  Thresholds:     warn at %s (signed evidence + org webhook), hard stop at 100%% (denied before the provider)\n", strings.Join(warns, " and "))
	}
}

// budgetStatusWord is the shared status vocabulary (costs.StatusWord).
func budgetStatusWord(pct float64) string { return costs.StatusWord(pct) }

func resolveBudgetUsage(
	ctx context.Context,
	cfg *config.Config,
	tenantID, agentID string,
	daily, monthly float64,
) (dailyBudget, monthlyBudget *budgetUsage, err error) {
	// The RUNNING server is authoritative when reachable (#288): its
	// /v1/costs/budget answers with the caps the gateway actually enforces
	// (registry + ResolveEffectivePolicy + org ceilings). Tri-state (#291
	// review, P1):
	//   - answered: return the answer as-is — INCLUDING answers without
	//     caps (unknown_agent, unresolved_multi_agent, uncapped). Falling
	//     back to local files after an authoritative "no caps for that
	//     agent" would reintroduce the guessed-denominator defect.
	//   - unreachable: the CLI must work offline — local resolution below.
	//   - reachable but failed (auth, unexpected shape): an explicit error,
	//     never a silent local answer that may describe a different
	//     deployment than the one that rejected us.
	res, outcome, err := fetchServerBudget(ctx, costsServerURL, tenantID, agentID)
	switch outcome {
	case serverBudgetAnswered:
		if res.note != "" {
			fmt.Fprintf(os.Stderr, "note (server %s): %s\n", res.source, res.note)
		}
		return res.daily, res.monthly, nil
	case serverBudgetFailed:
		if haltErr := budgetProbeFailure(ctx, err); haltErr != nil {
			return nil, nil, haltErr
		}
	case serverBudgetUnavailable:
		// An operator who EXPLICITLY named a server asked for THAT runtime's
		// caps — a wrong hostname, TLS failure, or an outage must surface as
		// an error, never as local development-policy numbers dressed up as
		// an answer (#291 review round 2, P1). Only the implicit localhost
		// probe may fall back (offline use is supported). The preserved
		// network error distinguishes DNS / refused / timeout / TLS.
		if costsServerURLExplicit && trimRightSlash(costsServerURL) != "" {
			return nil, nil, fmt.Errorf("budget server %s is unreachable: %w — refusing local fallback because --url was explicitly supplied (the running server is authoritative for budget caps, #288); fix the URL or drop --url for local resolution", costsServerURL, err)
		}
	}
	// serverBudgetUnavailable: offline — resolve locally.
	if agentID != "" {
		if dailyLimit, monthlyLimit, ok := loadAgentEffectiveCaps(ctx, cfg, tenantID, agentID); ok {
			return toBudgetUsage(daily, dailyLimit, "agent_effective_cap"), toBudgetUsage(monthly, monthlyLimit, "agent_effective_cap"), nil
		}
	}
	pol, polErr := policy.LoadPolicy(ctx, cfg.DefaultPolicy, false, ".")
	if polErr != nil || pol == nil || pol.Policies.CostLimits == nil {
		return nil, nil, nil
	}
	// The default agent FILE's cost_limits apply only to THAT agent (or the
	// tenant-wide view). Reporting them as another agent's budget was the
	// #288 defect: `talon costs --agent other` silently showed the default
	// agent's caps. Offline resolution covers only the default agent policy
	// (fleet-wide offline caps via agents_dir is #314), so an unknown agent
	// gets NO denominator rather than a wrong one.
	if agentID != "" && agentID != pol.Agent.Name {
		fmt.Fprintf(os.Stderr, "note: agent %q is not the loaded default agent policy (%q) — no budget caps reported; offline resolution covers only the default agent, so start `talon serve` and use --url for the runtime-resolved caps\n", agentID, pol.Agent.Name)
		return nil, nil, nil
	}
	cl := pol.Policies.CostLimits
	return toBudgetUsage(daily, cl.Daily, "policy_cost_limits"), toBudgetUsage(monthly, cl.Monthly, "policy_cost_limits"), nil
}

// serverBudgetOutcome classifies one /v1/costs/budget attempt (#291 review):
// the three states demand three different behaviors — trust, offline
// fallback, or explicit failure.
type serverBudgetOutcome int

const (
	// serverBudgetUnavailable: could not reach the server at all — the CLI
	// may fall back to local resolution (offline use is supported).
	serverBudgetUnavailable serverBudgetOutcome = iota
	// serverBudgetAnswered: the server gave an authoritative answer (with
	// or without caps) — use it verbatim, never fall back.
	serverBudgetAnswered
	// serverBudgetFailed: the server is up but rejected or garbled the
	// request (auth, wrong deployment, incompatible shape) — surface an
	// error instead of silently answering from local guesses.
	serverBudgetFailed
)

// serverBudget is one authoritative /v1/costs/budget answer. daily/monthly
// are nil when the answer carries no cap (unknown agent, uncapped, ...).
type serverBudget struct {
	daily, monthly *budgetUsage
	source         string // budget_source verbatim, or "no_caps" when absent
	note           string // server-provided diagnosis, if any
}

// fetchServerBudget queries the running server's /v1/costs/budget (#288),
// mirroring `talon metrics` conventions: TALON_ADMIN_KEY authenticates when
// set; an empty base URL disables the server path entirely.
func fetchServerBudget(ctx context.Context, baseURL, tenantID, agentID string) (*serverBudget, serverBudgetOutcome, error) {
	trimmed := trimRightSlash(baseURL)
	if trimmed == "" {
		return nil, serverBudgetUnavailable, nil
	}
	u := trimmed + "/v1/costs/budget?tenant_id=" + url.QueryEscape(tenantID)
	if agentID != "" {
		u += "&agent_id=" + url.QueryEscape(agentID)
	}
	reqCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, u, nil)
	if err != nil {
		return nil, serverBudgetFailed, err
	}
	if adminKey := os.Getenv("TALON_ADMIN_KEY"); adminKey != "" {
		req.Header.Set("X-Talon-Admin-Key", adminKey)
	}
	resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
	if err != nil {
		// Connection-level failure: server not running / not reachable.
		// The error is PRESERVED (not discarded) so an explicit --url can
		// report WHY — DNS, connection refused, timeout, TLS — instead of a
		// bare "unreachable" (#291 review round 2).
		return nil, serverBudgetUnavailable, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, serverBudgetFailed, fmt.Errorf("HTTP %d from /v1/costs/budget", resp.StatusCode)
	}
	var body struct {
		DailyUsed    float64 `json:"daily_used"`
		MonthlyUsed  float64 `json:"monthly_used"`
		DailyLimit   float64 `json:"daily_limit"`
		MonthlyLimit float64 `json:"monthly_limit"`
		BudgetSource string  `json:"budget_source"`
		Note         string  `json:"note"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body); err != nil {
		return nil, serverBudgetFailed, fmt.Errorf("unexpected /v1/costs/budget response shape: %w", err)
	}
	res := &serverBudget{source: body.BudgetSource, note: body.Note}
	if res.source == "" {
		res.source = "no_caps"
	}
	label := "server_" + res.source
	if body.DailyLimit > 0 {
		res.daily = toBudgetUsage(body.DailyUsed, body.DailyLimit, label)
	}
	if body.MonthlyLimit > 0 {
		res.monthly = toBudgetUsage(body.MonthlyUsed, body.MonthlyLimit, label)
	}
	return res, serverBudgetAnswered, nil
}

// budgetProbeFailure decides what a reachable-but-failing budget query means.
// A non-nil return halts resolution with that error; nil permits the warned
// local fallback. An explicit --url is always authoritative. For the DEFAULT
// probe, identify WHAT answered before deciding (#293): a real Talon server
// rejecting us (auth, incompatible shape) is authoritative — its refusal must
// not end in local numbers that may describe a different deployment. Only a
// non-Talon port squatter permits the fallback, so offline `talon costs`
// keeps working.
func budgetProbeFailure(ctx context.Context, err error) error {
	if costsServerURLExplicit {
		return fmt.Errorf("budget query to %s failed: %w — the running server is authoritative for budget caps; fix the URL/TALON_ADMIN_KEY or stop the server to use local resolution", costsServerURL, err)
	}
	if isTalonServer(ctx, costsServerURL) {
		return fmt.Errorf("budget query to %s failed: %w — the server identifies itself as Talon (/health marker), so the running server is authoritative for budget caps (#288); set TALON_ADMIN_KEY for the runtime-resolved caps, or pass --url \"\" for local resolution", costsServerURL, err)
	}
	fmt.Fprintf(os.Stderr, "warning: budget query to %s failed (%v) and the responder does not identify as Talon; falling back to LOCAL resolution, which may disagree with any running server — set --url and TALON_ADMIN_KEY for the authoritative caps\n", costsServerURL, err)
	return nil
}

// isTalonServer reports whether the responder at baseURL identifies itself as
// a Talon server via the /health product marker (#293). Used ONLY to classify
// a reachable-but-failing DEFAULT budget probe: Talon rejected us → its
// refusal is authoritative (hard error); anything else on the port → local
// fallback is safe. Any probe failure (unreachable, non-200, no marker)
// counts as "not Talon" so this can never brick offline use.
func isTalonServer(ctx context.Context, baseURL string) bool {
	trimmed := trimRightSlash(baseURL)
	if trimmed == "" {
		return false
	}
	reqCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, trimmed+"/health", nil)
	if err != nil {
		return false
	}
	resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == http.StatusOK && resp.Header.Get("X-Talon-Service") == "talon"
}

// loadAgentEffectiveCaps reports the agent's effective daily/monthly caps via
// the SAME computation enforcement uses: organization baseline → the agent's
// one override (ResolveEffectivePolicy). `talon costs` must never disagree
// with what runtime gated on (#216, #266). Caps are provider-independent, so
// the destination constraints are empty.
func loadAgentEffectiveCaps(ctx context.Context, cfg *config.Config, tenantID, agentID string) (dailyLimit float64, monthlyLimit float64, ok bool) {
	path := strings.TrimSpace(os.Getenv("TALON_GATEWAY_CONFIG"))
	if path == "" {
		path = "talon.config.yaml"
	}
	gwCfg, err := gateway.LoadGatewayConfig(path)
	if err != nil {
		return 0, 0, false
	}
	pol, err := policy.LoadPolicy(ctx, cfg.DefaultPolicy, false, ".")
	if err != nil || pol == nil {
		return 0, 0, false
	}
	la := LoadedAgentFromPolicy(pol, cfg.DefaultPolicy)
	agentTenant := la.TenantID
	if agentTenant == "" {
		agentTenant = "default"
	}
	if la.Name != agentID || agentTenant != tenantID {
		return 0, 0, false
	}
	eff := gateway.ResolveEffectivePolicy(gwCfg.OrganizationPolicy, gateway.ProviderConfig{}, la.Override)
	// Binding caps: an org ceiling (constraints.max_*) tighter than the
	// agent's own cap is what enforcement gates on (#287).
	daily, monthly := eff.BindingDailyCap(), eff.BindingMonthlyCap()
	return daily, monthly, daily > 0 || monthly > 0
}

func toBudgetUsage(used, limit float64, source string) *budgetUsage {
	return costs.NewBudgetUsage(used, limit, source)
}

func writeCostsJSON(w io.Writer, currency string, payload costsPayload) error {
	payload.Currency = currency
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(payload); err != nil {
		return fmt.Errorf("encoding costs json: %w", err)
	}
	return nil
}

func costsExport(cmd *cobra.Command, _ []string) error {
	ctx, cancel := context.WithTimeout(cmd.Context(), 5*time.Minute)
	defer cancel()

	store, err := openEvidenceStore()
	if err != nil {
		return fmt.Errorf("initializing evidence store: %w", err)
	}
	defer store.Close()

	from, to, err := parseAuditDateRange(costsExportFrom, costsExportTo)
	if err != nil {
		return err
	}
	agentID := strings.TrimSpace(costsExportAgent)
	tenantID := strings.TrimSpace(costsExportTenant)
	if tenantID == "" {
		tenantID = "default"
	}
	limit := costsExportLimit
	if limit <= 0 {
		limit = 10000
	}
	list, err := store.List(ctx, tenantID, agentID, from, to, limit)
	if err != nil {
		return fmt.Errorf("querying evidence: %w", err)
	}
	records := toExportRecords(list)

	out, cleanup, err := resolveExportOutput(cmd, costsExportOutput)
	if err != nil {
		return err
	}
	if cleanup != nil {
		defer cleanup()
	}

	switch costsExportFmt {
	case "csv":
		return renderCostsExportCSV(out, records)
	case "json":
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(records)
	default:
		return fmt.Errorf("unsupported --format %q; use csv or json", costsExportFmt)
	}
}

func renderCostsExportCSV(w io.Writer, records []evidence.ExportRecord) error {
	writer := csv.NewWriter(w)
	header := []string{
		"evidence_id", "tenant_id", "agent_id", "timestamp", "model", "provider",
		"cost", "currency", "input_tokens", "output_tokens", "policy_decision", "policy_reason",
	}
	if err := writer.Write(header); err != nil {
		return err
	}
	for i := range records {
		rec := &records[i]
		decision := rec.PolicyAction
		if decision == "" {
			if rec.Allowed {
				decision = "allow"
			} else {
				decision = "deny"
			}
		}
		row := []string{
			rec.ID,
			rec.TenantID,
			rec.AgentID,
			rec.Timestamp.Format(time.RFC3339),
			rec.ModelUsed,
			rec.Provider,
			formatCostNumeric(rec.Cost),
			exportCurrency(rec.Currency),
			strconv.Itoa(rec.InputTokens),
			strconv.Itoa(rec.OutputTokens),
			decision,
			rec.PolicyReasonsCSV(),
		}
		if err := writer.Write(row); err != nil {
			return err
		}
	}
	writer.Flush()
	return writer.Error()
}

// renderCostReportSingleAgent writes single-agent cost output to w (testable).
func renderCostReportSingleAgent(w io.Writer, currency, tenantID, agentID string, daily, monthly float64) {
	fmt.Fprintf(w, "Tenant: %s | Agent: %s\n", tenantID, agentID)
	fmt.Fprintf(w, "  Today:   %s\n", formatMoney(currency, daily))
	fmt.Fprintf(w, "  Month:   %s\n", formatMoney(currency, monthly))
}

// renderCostByModel writes per-model cost table to w. If agentID is non-empty, the header shows tenant and agent.
//
//nolint:dupl // similar to renderCostReportAllAgents but for model grouping; keeping separate for clarity
func renderCostByModel(w io.Writer, currency, tenantID, agentID string, byModelDaily, byModelMonthly map[string]float64) {
	models := make(map[string]bool)
	for m := range byModelDaily {
		models[m] = true
	}
	for m := range byModelMonthly {
		models[m] = true
	}
	var list []string
	for m := range models {
		list = append(list, m)
	}
	sort.Strings(list)
	if agentID != "" {
		fmt.Fprintf(w, "Tenant: %s | Agent: %s (by model)\n", tenantID, agentID)
	} else {
		fmt.Fprintf(w, "Tenant: %s (by model)\n", tenantID)
	}
	fmt.Fprintf(w, "%-32s %14s %14s\n", "Model", "Today", "Month")
	fmt.Fprintf(w, "%-32s %14s %14s\n", "-----", "-----", "-----")
	var dailyTotal, monthlyTotal float64
	for _, model := range list {
		d := byModelDaily[model]
		m := byModelMonthly[model]
		dailyTotal += d
		monthlyTotal += m
		fmt.Fprintf(w, "%-32s %14s %14s\n", model, formatMoney(currency, d), formatMoney(currency, m))
	}
	if len(list) > 0 {
		fmt.Fprintf(w, "%-32s %14s %14s\n", "-----", "-----", "-----")
	}
	fmt.Fprintf(w, "%-32s %14s %14s\n", "Total", formatMoney(currency, dailyTotal), formatMoney(currency, monthlyTotal))
}

// renderCostByProvider writes per-provider cost table to w.
//
//nolint:dupl // parallel to model/team renderers by design for readability in CLI output
func renderCostByProvider(w io.Writer, currency, tenantID, agentID string, byProviderDaily, byProviderMonthly map[string]float64) {
	providers := make(map[string]bool)
	for p := range byProviderDaily {
		providers[p] = true
	}
	for p := range byProviderMonthly {
		providers[p] = true
	}
	var list []string
	for p := range providers {
		list = append(list, p)
	}
	sort.Strings(list)
	if agentID != "" {
		fmt.Fprintf(w, "Tenant: %s | Agent: %s (by provider)\n", tenantID, agentID)
	} else {
		fmt.Fprintf(w, "Tenant: %s (by provider)\n", tenantID)
	}
	fmt.Fprintf(w, "%-20s %14s %14s\n", "Provider", "Today", "Month")
	fmt.Fprintf(w, "%-20s %14s %14s\n", "--------", "-----", "-----")
	var dailyTotal, monthlyTotal float64
	for _, provider := range list {
		d := byProviderDaily[provider]
		m := byProviderMonthly[provider]
		dailyTotal += d
		monthlyTotal += m
		fmt.Fprintf(w, "%-20s %14s %14s\n", provider, formatMoney(currency, d), formatMoney(currency, m))
	}
	if len(list) > 0 {
		fmt.Fprintf(w, "%-20s %14s %14s\n", "--------", "-----", "-----")
	}
	fmt.Fprintf(w, "%-20s %14s %14s\n", "Total", formatMoney(currency, dailyTotal), formatMoney(currency, monthlyTotal))
}

// renderCostByTeam writes per-team cost table to w (testable).
//
//nolint:dupl // similar to renderCostByModel but for team grouping; keeping separate for clarity
func renderCostByTeam(w io.Writer, currency, tenantID string, byTeamDaily, byTeamMonthly map[string]float64) {
	teams := make(map[string]bool)
	for t := range byTeamDaily {
		teams[t] = true
	}
	for t := range byTeamMonthly {
		teams[t] = true
	}
	var list []string
	for t := range teams {
		list = append(list, t)
	}
	sort.Strings(list)
	fmt.Fprintf(w, "Tenant: %s (by team)\n", tenantID)
	fmt.Fprintf(w, "%-32s %14s %14s\n", "Team", "Today", "Month")
	fmt.Fprintf(w, "%-32s %14s %14s\n", "-----", "-----", "-----")
	var dailyTotal, monthlyTotal float64
	for _, team := range list {
		d := byTeamDaily[team]
		m := byTeamMonthly[team]
		dailyTotal += d
		monthlyTotal += m
		fmt.Fprintf(w, "%-32s %14s %14s\n", team, formatMoney(currency, d), formatMoney(currency, m))
	}
	if len(list) > 0 {
		fmt.Fprintf(w, "%-32s %14s %14s\n", "-----", "-----", "-----")
	}
	fmt.Fprintf(w, "%-32s %14s %14s\n", "Total", formatMoney(currency, dailyTotal), formatMoney(currency, monthlyTotal))
}

// renderCostReportAllTenants writes the all-tenants table (#580): one row
// per (tenant, AI use case), configured or not, in the report's order
// (tenant, then use case). A period whose priced records are not all in the
// report currency prints n/a, as `talon agents` does, and so does its total.
func renderCostReportAllTenants(w io.Writer, currency string, rows []costs.UseCaseSpend) {
	fmt.Fprintln(w, "All tenants (every AI use case with recorded spend or traffic)")
	fmt.Fprintf(w, "%-16s %-24s %14s %14s\n", "Tenant", "AI use case", "Today", "Month")
	fmt.Fprintf(w, "%-16s %-24s %14s %14s\n", "------", "-----------", "-----", "-----")
	const na = "n/a (currencies differ)"
	var dailyTotal, monthlyTotal float64
	dayOK, monthOK := true, true
	cell := func(v float64, field string, unavailable []string, ok *bool) string {
		for _, f := range unavailable {
			if f == field {
				*ok = false
				return na
			}
		}
		return formatMoney(currency, v)
	}
	for _, r := range rows {
		dailyTotal += r.SpendDay
		monthlyTotal += r.SpendMonth
		day := cell(r.SpendDay, "spend_day", r.UnavailableFields, &dayOK)
		month := cell(r.SpendMonth, "spend_month", r.UnavailableFields, &monthOK)
		fmt.Fprintf(w, "%-16s %-24s %14s %14s\n", r.TenantID, r.AgentID, day, month)
	}
	if len(rows) > 0 {
		fmt.Fprintf(w, "%-16s %-24s %14s %14s\n", "------", "-----------", "-----", "-----")
	}
	totalDay, totalMonth := formatMoney(currency, dailyTotal), formatMoney(currency, monthlyTotal)
	if !dayOK {
		totalDay = na
	}
	if !monthOK {
		totalMonth = na
	}
	fmt.Fprintf(w, "%-16s %-24s %14s %14s\n", "Total", "", totalDay, totalMonth)
	fmt.Fprintln(w, "  No cap is shown: caps are per AI use case, and their sum is not a cap Talon enforces.")
}

// renderCostReportAllAgents writes per-agent cost table to w (testable).
//
//nolint:dupl // similar to renderCostByModel but for agent grouping; keeping separate for clarity
func renderCostReportAllAgents(w io.Writer, currency, tenantID string, byAgentDaily, byAgentMonthly map[string]float64) {
	agents := make(map[string]bool)
	for a := range byAgentDaily {
		agents[a] = true
	}
	for a := range byAgentMonthly {
		agents[a] = true
	}
	var list []string
	for a := range agents {
		list = append(list, a)
	}
	sort.Strings(list)
	fmt.Fprintf(w, "Tenant: %s\n", tenantID)
	fmt.Fprintf(w, "%-24s %14s %14s\n", "Agent", "Today", "Month")
	fmt.Fprintf(w, "%-24s %14s %14s\n", "----", "-----", "-----")
	var dailyTotal, monthlyTotal float64
	for _, agentID := range list {
		d := byAgentDaily[agentID]
		m := byAgentMonthly[agentID]
		dailyTotal += d
		monthlyTotal += m
		fmt.Fprintf(w, "%-24s %14s %14s\n", agentID, formatMoney(currency, d), formatMoney(currency, m))
	}
	if len(list) > 0 {
		fmt.Fprintf(w, "%-24s %14s %14s\n", "----", "-----", "-----")
	}
	fmt.Fprintf(w, "%-24s %14s %14s\n", "Total", formatMoney(currency, dailyTotal), formatMoney(currency, monthlyTotal))
}

func init() {
	rootCmd.AddCommand(costsCmd)
	costsCmd.AddCommand(costsExportCmd)
	costsCmd.Flags().StringVar(&costsAgent, "agent", "", "filter by agent name (budget caps resolve via the running server when reachable; the local fallback resolves the default agent policy file only)")
	costsCmd.Flags().StringVar(&costsServerURL, "url", "http://localhost:8080", "base URL of the running talon server for runtime-resolved budget caps (#288); unreachable = local resolution, empty (\"\") = skip the server entirely")
	costsCmd.Flags().StringVar(&costsTenant, "tenant", "", "tenant ID (default: default)")
	costsCmd.Flags().BoolVar(&costsAllTenants, "all-tenants", false, "every tenant of the installation: spend per (tenant, AI use case), configured or not; with --by-model or --by-provider; no cap is reported")
	costsCmd.Flags().BoolVar(&costsByModel, "by-model", false, "group output by model")
	costsCmd.Flags().BoolVar(&costsByProvider, "by-provider", false, "group output by provider")
	costsCmd.Flags().BoolVar(&costsByTeam, "by-team", false, "group output by agent team")
	costsCmd.Flags().StringVar(&costsSession, "session", "", "show a per-session cost rollup (session_id)")
	costsCmd.Flags().BoolVar(&costsJSON, "json", false, "output results as JSON")
	costsExportCmd.Flags().StringVar(&costsExportFmt, "format", "csv", "output format: csv or json")
	costsExportCmd.Flags().StringVar(&costsExportFrom, "from", "", "start date (YYYY-MM-DD)")
	costsExportCmd.Flags().StringVar(&costsExportTo, "to", "", "end date (YYYY-MM-DD)")
	costsExportCmd.Flags().StringVar(&costsExportTenant, "tenant", "", "tenant ID (default: default)")
	costsExportCmd.Flags().StringVar(&costsExportAgent, "agent", "", "filter by agent name")
	costsExportCmd.Flags().StringVar(&costsExportOutput, "output", "", "write to file instead of stdout")
	costsExportCmd.Flags().IntVar(&costsExportLimit, "limit", 10000, "maximum records to export")
}
