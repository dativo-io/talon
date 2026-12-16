package cmd

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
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

// budgetUsage is the shared cap utilization shape (internal/costs); the
// alias keeps the cap resolution and its tests on their historical name.
type budgetUsage = costs.BudgetUsage

// cliBudgetResolver adapts the CLI's server-first tri-state cap resolution
// (resolveBudgetUsage) to the shared report builder. notes receives what
// the resolution tells the operator (the command's stderr).
type cliBudgetResolver struct {
	cfg   *config.Config
	notes io.Writer
}

func (r cliBudgetResolver) Resolve(ctx context.Context, tenantID, agentID string, daily, monthly float64) (dailyBudget, monthlyBudget *costs.BudgetUsage, err error) {
	return resolveBudgetUsage(ctx, r.cfg, r.notes, tenantID, agentID, daily, monthly)
}

var costsCmd = &cobra.Command{
	Use:   "costs",
	Short: "Show cost and budget usage",
	Long: `Show what Talon recorded for a period: observed spend per recorded currency,
model requests, cost per request and active people, each against the previous
period of equal length, with a ranked breakdown, sessions and budget usage.

Without --period the report covers the last seven days. Amounts are
Talon-calculated from recorded traffic, not an invoice; amounts of different
currencies are never added.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx, span := tracer.Start(cmd.Context(), "costs")
		defer span.End()

		// An explicit --url is a statement of intent: failures against it
		// are terminal. The DEFAULT url is a best-effort probe — an
		// unrelated service on :8080 must not brick offline `talon costs`
		// (see resolveBudgetUsage).
		costsServerURLExplicit = cmd.Flags().Changed("url")
		// A report, not a server log: which pricing table is active (no
		// file is the supported setup, #721) is in its provenance, not an
		// info line ahead of it. Warnings, such as an unusable pricing
		// file (#681), still print.
		quietOperatorLogs(cmd)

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

		if costsAllTenants && costsSession != "" {
			return fmt.Errorf("--all-tenants does not combine with --session: a session belongs to one tenant")
		}
		if costsSession != "" {
			if costsPeriod != "" {
				return fmt.Errorf("--period does not combine with --session: use `talon costs receipt --session` for one session")
			}
			sessionOut := cmd.OutOrStdout()
			records, err := store.ListBySessionID(ctx, costsSession)
			if err != nil {
				return fmt.Errorf("querying session %s: %w", costsSession, err)
			}
			// Scope by the tenant the user actually passed, not a "default"
			// fallback: defaulting silently emptied the summary of a session
			// owned by another tenant (bit the coding-agents demo, tenant
			// "demo").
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

		// One projection for every view (#645, D74): the period report.
		// Without --period it covers the last seven days.
		return costsPeriodReport(ctx, cmd, cfg, store, costCurrency)
	},
}

// printTokens states the period's provider-reported token categories, from
// the same report as --json. A count the records do not carry is said to be
// unknown, never printed as zero.
// cacheWriteText is the cache-write count, naming its extended-retention
// part when there is one: that part is priced at another rate (#584).
func cacheWriteText(t *evidence.TokenTotals) string {
	if t.CacheWriteExtended == 0 {
		return strconv.FormatInt(t.CacheWrite, 10)
	}
	return fmt.Sprintf("%d (%d extended retention)", t.CacheWrite, t.CacheWriteExtended)
}

func printTokens(w io.Writer, t *evidence.TokenTotals) {
	if t.RecordsWithUsage == 0 && t.RecordsCostWithoutUsage == 0 {
		return
	}
	fmt.Fprintf(w, "  Tokens (provider-reported): input %d · cache read %d · cache write %s · output %d (%s with usage", t.Input, t.CacheRead, cacheWriteText(t), t.Output, countNoun(t.RecordsWithUsage, "record", "records"))
	if t.RecordsWithoutCacheCount > 0 {
		fmt.Fprintf(w, "; %d without a complete cache count: unknown, not zero", t.RecordsWithoutCacheCount)
	}
	if t.RecordsCostWithoutUsage > 0 {
		fmt.Fprintf(w, "; %d with a cost but no usage: the pre-request estimate", t.RecordsCostWithoutUsage)
	}
	fmt.Fprintln(w, ")")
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
	notes io.Writer,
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
			fmt.Fprintf(notes, "note (server %s): %s\n", res.source, res.note)
		}
		return res.daily, res.monthly, nil
	case serverBudgetFailed:
		if haltErr := budgetProbeFailure(ctx, notes, err); haltErr != nil {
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
	dailyBudget, monthlyBudget, why := resolveLocalBudget(ctx, cfg, tenantID, agentID, daily, monthly)
	if outcome == serverBudgetUnavailable && trimRightSlash(costsServerURL) != "" {
		// The implicit probe found no server. The answer below is local, and
		// the operator must be told so (#721): a gateway on another port than
		// the default (the fleet quickstart's 18080) is reached only with --url.
		fmt.Fprintln(notes, implicitProbeFallbackNote(costsServerURL, err, dailyBudget, monthlyBudget, why))
	} else if why != "" {
		fmt.Fprintf(notes, "note: %s — no budget caps reported; start `talon serve` and use --url for the runtime-resolved caps\n", why)
	}
	return dailyBudget, monthlyBudget, nil
}

// implicitProbeFallbackNote says that no server answered the implicit probe
// and what the report's caps are instead: resolved locally, from which
// source, or unavailable.
func implicitProbeFallbackNote(probed string, probeErr error, dailyBudget, monthlyBudget *budgetUsage, why string) string {
	head := fmt.Sprintf("note: no Talon server answered at %s", probed)
	if probeErr != nil {
		var ue *url.Error // the probed URL is already named
		if errors.As(probeErr, &ue) {
			probeErr = ue.Err
		}
		head += fmt.Sprintf(" (%v)", probeErr)
	}
	const reach = "For the caps a running gateway enforces, pass its address: talon costs --url http://<host>:<port>"
	source := ""
	for _, b := range []*budgetUsage{dailyBudget, monthlyBudget} {
		if b != nil && b.LimitEUR > 0 {
			source = b.Source
			break
		}
	}
	if source != "" {
		return fmt.Sprintf("%s; budget caps were resolved locally (%s) and may differ from a running gateway's. %s", head, source, reach)
	}
	if why == "" {
		why = "local resolution found none for this scope"
	}
	return fmt.Sprintf("%s; budget caps are unavailable (%s). %s", head, why, reach)
}

// resolveLocalBudget is the offline cap resolution from this directory's
// files. why explains an absent answer that has a specific cause.
func resolveLocalBudget(ctx context.Context, cfg *config.Config, tenantID, agentID string, daily, monthly float64) (dailyBudget, monthlyBudget *budgetUsage, why string) {
	if agentID != "" {
		if dailyLimit, monthlyLimit, ok := loadAgentEffectiveCaps(ctx, cfg, tenantID, agentID); ok {
			return toBudgetUsage(daily, dailyLimit, "agent_effective_cap"), toBudgetUsage(monthly, monthlyLimit, "agent_effective_cap"), ""
		}
	}
	pol, polErr := policy.LoadPolicy(ctx, cfg.DefaultPolicy, false, ".")
	if polErr != nil || pol == nil || pol.Policies.CostLimits == nil {
		return nil, nil, ""
	}
	// The default agent FILE's cost_limits apply only to THAT agent (or the
	// tenant-wide view). Reporting them as another agent's budget was the
	// #288 defect: `talon costs --agent other` silently showed the default
	// agent's caps. Offline resolution covers only the default agent policy
	// (fleet-wide offline caps via agents_dir is #314), so an unknown agent
	// gets NO denominator rather than a wrong one.
	if agentID != "" && agentID != pol.Agent.Name {
		return nil, nil, fmt.Sprintf("agent %q is not the loaded default agent policy (%q); offline resolution covers only the default agent", agentID, pol.Agent.Name)
	}
	cl := pol.Policies.CostLimits
	return toBudgetUsage(daily, cl.Daily, "policy_cost_limits"), toBudgetUsage(monthly, cl.Monthly, "policy_cost_limits"), ""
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
func budgetProbeFailure(ctx context.Context, notes io.Writer, err error) error {
	if costsServerURLExplicit {
		return fmt.Errorf("budget query to %s failed: %w — the running server is authoritative for budget caps; fix the URL/TALON_ADMIN_KEY or stop the server to use local resolution", costsServerURL, err)
	}
	if isTalonServer(ctx, costsServerURL) {
		return fmt.Errorf("budget query to %s failed: %w — the server identifies itself as Talon (/health marker), so the running server is authoritative for budget caps (#288); set TALON_ADMIN_KEY for the runtime-resolved caps, or pass --url \"\" for local resolution", costsServerURL, err)
	}
	fmt.Fprintf(notes, "warning: budget query to %s failed (%v) and the responder does not identify as Talon; falling back to LOCAL resolution, which may disagree with any running server — set --url and TALON_ADMIN_KEY for the authoritative caps\n", costsServerURL, err)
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

// renderCostReportSingleAgent writes one use case's day and month amounts.
func init() {
	rootCmd.AddCommand(costsCmd)
	costsCmd.AddCommand(costsExportCmd)
	costsCmd.Flags().StringVar(&costsAgent, "agent", "", "filter by agent name (budget caps resolve via the running server when reachable; the local fallback resolves the default agent policy file only)")
	costsCmd.Flags().StringVar(&costsServerURL, "url", "http://localhost:8080", "base URL of the running talon server for runtime-resolved budget caps (#288); a gateway on another port needs it (fleet quickstart: http://127.0.0.1:18080); default unreachable = local resolution, said on stderr; empty (\"\") = skip the server entirely")
	costsCmd.Flags().StringVar(&costsTenant, "tenant", "", "tenant ID (default: default)")
	costsCmd.Flags().BoolVar(&costsAllTenants, "all-tenants", false, "every tenant of the installation: spend per (tenant, AI use case), configured or not; also by model or provider; no cap is reported")
	costsCmd.Flags().BoolVar(&costsByModel, "by-model", false, "rank by model (same as --by model)")
	costsCmd.Flags().BoolVar(&costsByProvider, "by-provider", false, "rank by provider (same as --by provider)")
	costsCmd.Flags().BoolVar(&costsByTeam, "by-team", false, "rank by the team configured on the AI use case (same as --by application_team)")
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
