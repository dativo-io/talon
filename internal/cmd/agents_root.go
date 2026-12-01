package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/dativo-io/talon/internal/agentcatalog"
	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/fleet"
	"github.com/dativo-io/talon/internal/fleetview"
	"github.com/dativo-io/talon/internal/gateway"
	talonsession "github.com/dativo-io/talon/internal/session"
)

// `talon agents` is the operator ATTENTION QUEUE (#270): every discovered agent
// with STATE (configured enabled/stopped) and HEALTH (evaluated), plus COST and
// WHY. It is server-first — the RUNNING gateway is the source of truth — with an
// honestly-labeled offline config view when no Talon server is reachable. The
// health/budget/session math is fleet.Project, the SAME code path the server
// uses, so the CLI and the API can never disagree (#270 parity).

var (
	agentsQueueURL    string
	agentsQueueTenant string
	agentsQueueJSON   bool
)

// offlineFleetLabel marks rows that were projected from the local files and
// stores because no Talon server answered (the `offline` field of --json).
// The human views do not use it: they show this machine's installation from
// its own sources, or a named server's facts alone (humanFleet).
const offlineFleetLabel = "OFFLINE — CONFIG VIEW (no running gateway found; runtime state may differ)"

func init() {
	agentsCmd.Args = cobra.NoArgs
	agentsCmd.RunE = runAgentsList
	bindAgentsQueueFlags(agentsCmd)

	agentsCmd.AddCommand(agentsShowCmd)
	bindAgentsQueueFlags(agentsShowCmd)
}

func bindAgentsQueueFlags(cmd *cobra.Command) {
	cmd.Flags().StringVar(&agentsQueueURL, "url", "http://localhost:8080", "Talon server URL (explicit value is authoritative — no offline fallback)")
	cmd.Flags().StringVar(&agentsQueueTenant, "tenant", "", "Filter to one tenant (default: all discovered agents)")
	cmd.Flags().BoolVar(&agentsQueueJSON, "json", false, "Emit the typed rows as JSON")
}

var agentsShowCmd = &cobra.Command{
	Use:   "show <name>",
	Short: "Show one AI use case: what is happening with it and what to do next (--effective: the full report)",
	Args:  cobra.ExactArgs(1),
	RunE:  runAgentShow,
}

// fleetResponse decodes GET /v1/agents/fleet (fleet.AgentRow and
// agentcatalog.FleetIssue are exported, so the CLI decodes the rows directly).
type fleetResponse struct {
	Generation  string                    `json:"generation"`
	Source      string                    `json:"source"`
	Agents      []fleet.AgentRow          `json:"agents"`
	FleetIssues []agentcatalog.FleetIssue `json:"fleet_issues"`
}

func runAgentsList(cmd *cobra.Command, _ []string) error {
	quietOperatorLogs(cmd)
	ctx, cancel := context.WithTimeout(cmd.Context(), 30*time.Second)
	defer cancel()
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}
	if agentsQueueJSON {
		rows, issues, label, err := resolveFleet(ctx, cmd, cfg, agentsQueueTenant)
		if err != nil {
			return err
		}
		return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]any{
			"offline": label != "", "agents": rows, "fleet_issues": issues,
		})
	}
	rows, issues, serverURL, err := humanFleet(ctx, cmd, cfg, agentsQueueTenant)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	if serverURL != "" {
		// A server's rows: this machine's runtime records say nothing about
		// them, so the RUNTIME column is not filled from them.
		renderAgentsOverview(cmd.OutOrStdout(), rows, issues, serverViewNote(serverURL), nil, false, now)
		return nil
	}
	view, readable := installationRuntime(cfg, now)
	renderAgentsOverview(cmd.OutOrStdout(), rows, issues, localViewNote(&view, readable), &view, readable, now)
	return nil
}

func runAgentShow(cmd *cobra.Command, args []string) error {
	quietOperatorLogs(cmd)
	ctx, cancel := context.WithTimeout(cmd.Context(), 30*time.Second)
	defer cancel()
	name := args[0]
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}
	if agentsShowEffective {
		if err := refuseEffectiveFromServer(cmd); err != nil {
			return err
		}
		return runAgentShowEffective(ctx, cmd, cfg, name)
	}
	return showUseCase(ctx, cmd, cfg, name)
}

// showUseCase is `talon agents show <name>` for a loaded configuration.
func showUseCase(ctx context.Context, cmd *cobra.Command, cfg *config.Config, name string) error {
	if agentsQueueJSON {
		rows, _, label, err := resolveFleet(ctx, cmd, cfg, agentsQueueTenant)
		if err != nil {
			return err
		}
		for i := range rows {
			if rows[i].Name == name {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(rows[i])
			}
		}
		if label == "" {
			// The rows are a running server's fleet (an empty label): a use
			// case registered after its last re-scan is not in it yet. That
			// does not make the name unknown, and nothing here says whether
			// it is registered in this installation's files.
			served := "no use case"
			if len(rows) > 0 {
				served = strings.Join(agentRowNames(rows), ", ")
			}
			return fmt.Errorf("use case %q is not in the fleet of the Talon server at %s, which serves %s: a use case registered after the server's last re-scan of agents_dir is not loaded yet. Without --json, talon agents show %s reads this installation's own files and runtime records", name, agentsQueueURL, served, name)
		}
		return fmt.Errorf("unknown agent %q: discovered agents: %s", name, strings.Join(agentRowNames(rows), ", "))
	}
	rows, _, serverURL, err := humanFleet(ctx, cmd, cfg, agentsQueueTenant)
	if err != nil {
		return err
	}
	for i := range rows {
		if rows[i].Name != name {
			continue
		}
		now := time.Now().UTC()
		if serverURL != "" {
			// A server's row is shown as what it is. Nothing of this
			// machine's policy, evidence or runtime records is put next to it.
			renderServerUseCase(cmd.OutOrStdout(), &rows[i], serverURL, now)
			return nil
		}
		// This machine's installation: the row, and what the fleet row does
		// not hold (whether a running process loaded the use case, the
		// newest request, the next step), all from its own files, evidence
		// and runtime records.
		report, rerr := buildUseCaseReport(ctx, cfg, name, agentsQueueTenant)
		renderUseCase(cmd.OutOrStdout(), &rows[i], report, rerr, now)
		return nil
	}
	return fmt.Errorf("unknown agent %q: discovered agents: %s", name, strings.Join(agentRowNames(rows), ", "))
}

// resolveFleet returns the attention-queue rows + fleet issues, server-first,
// under the SAME authority contract as `talon costs` (#288/#293) — a running
// Talon server's answer, or its refusal, is authoritative; the offline config
// view is used ONLY when no Talon server is actually there:
//   - an EXPLICIT --url is authoritative — a reachable-but-failing server is a
//     hard error, never a silent fall back to a possibly-divergent local view
//     (--url "" forces the offline view);
//   - an implicitly-detected localhost Talon server (the #293 /health marker) is
//     likewise authoritative: if it is present but the fleet query fails (401,
//     403, 500, malformed), that is a HARD ERROR carrying the original reason —
//     NOT a silent offline view under a "no server found" banner (#270 review
//     round 1, P1);
//   - only when NO Talon server is reachable (unreachable, or a non-Talon port
//     occupant) does the local config project offline, prominently labeled.
func resolveFleet(ctx context.Context, cmd *cobra.Command, cfg *config.Config, tenant string) (rows []fleet.AgentRow, issues []agentcatalog.FleetIssue, label string, err error) {
	explicit := cmd.Flags().Changed("url")
	// Explicit --url "" forces the offline config view (skip the server path
	// entirely), matching `talon costs`.
	if explicit && strings.TrimSpace(agentsQueueURL) == "" {
		return offlineWithLabel(ctx, cfg, tenant)
	}
	if explicit {
		fr, ferr := fetchServerFleet(ctx, agentsQueueURL, tenant)
		if ferr != nil {
			return nil, nil, "", fmt.Errorf("querying %s: %w (an explicit --url is authoritative; not falling back to a local config view — pass --url \"\" to force the offline view)", agentsQueueURL, ferr)
		}
		return fr.Agents, fr.FleetIssues, "", nil
	}
	if isTalonServer(ctx, agentsQueueURL) {
		fr, ferr := fetchServerFleet(ctx, agentsQueueURL, tenant)
		if ferr != nil {
			// A Talon server IS running here but the fleet query failed: its
			// refusal is authoritative — never present a possibly-divergent local
			// view under a "no running gateway found" banner (the #293 defect).
			return nil, nil, "", fmt.Errorf("a Talon server at %s rejected the fleet query: %w (set TALON_ADMIN_KEY or fix the server; not falling back to a local config view — pass --url \"\" to force it)", agentsQueueURL, ferr)
		}
		return fr.Agents, fr.FleetIssues, "", nil
	}
	// No Talon server reachable (unreachable or a non-Talon port occupant).
	return offlineWithLabel(ctx, cfg, tenant)
}

// humanFleet returns the rows a HUMAN view shows, and the server they came
// from ("" = this machine's installation).
//
// A human view puts the rows next to operational facts: which process has
// loaded a use case, its policy, its newest request. Those facts are read
// from this machine's files, evidence store and runtime records. A server's
// rows describe the server's installation, and nothing in an existing read
// contract says whether that is this machine's: a fleet generation is a
// digest of configuration content, so two installations with the same
// configuration share it. The two sources are therefore never combined
// (#567 review):
//
//   - an explicit --url <server>: that server's rows, shown alone, with the
//     statement that nothing was verified;
//   - otherwise: this machine's installation, projected from its own files
//     and evidence. A server that answers at the default address is not
//     asked.
//
// The machine contract (--json) is unchanged: resolveFleet, server-first.
func humanFleet(ctx context.Context, cmd *cobra.Command, cfg *config.Config, tenant string) (rows []fleet.AgentRow, issues []agentcatalog.FleetIssue, serverURL string, err error) {
	if explicitServerURL(cmd) != "" {
		fr, ferr := fetchServerFleet(ctx, agentsQueueURL, tenant)
		if ferr != nil {
			return nil, nil, "", fmt.Errorf("querying %s: %w (an explicit --url is authoritative; run the command without --url for this machine's installation)", agentsQueueURL, ferr)
		}
		return fr.Agents, fr.FleetIssues, agentsQueueURL, nil
	}
	rows, issues, err = offlineFleet(ctx, cfg, tenant)
	return rows, issues, "", err
}

// refuseEffectiveFromServer refuses `--effective --url <server>`. The
// effective report is built from this machine's files, evidence and runtime
// records; printed for a command that names a server, it would read as that
// server's report.
func refuseEffectiveFromServer(cmd *cobra.Command) error {
	if u := explicitServerURL(cmd); u != "" {
		return fmt.Errorf("--effective reports this machine's installation (its files, evidence and runtime records) and cannot be read from a server: --url %s is not used by it. Run it without --url here, or on the host of that server's installation", u)
	}
	return nil
}

// explicitServerURL is the server the caller named with --url ("" when the
// flag was not given, or was given empty to ask for the local view).
func explicitServerURL(cmd *cobra.Command) string {
	if !cmd.Flags().Changed("url") {
		return ""
	}
	return strings.TrimSpace(agentsQueueURL)
}

// offlineWithLabel projects the local config and attaches the offline banner.
func offlineWithLabel(ctx context.Context, cfg *config.Config, tenant string) ([]fleet.AgentRow, []agentcatalog.FleetIssue, string, error) {
	rows, issues, err := offlineFleet(ctx, cfg, tenant)
	if err != nil {
		return nil, nil, "", err
	}
	return rows, issues, offlineFleetLabel, nil
}

func fetchServerFleet(ctx context.Context, baseURL, tenant string) (*fleetResponse, error) {
	u := strings.TrimRight(baseURL, "/") + "/v1/agents/fleet"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	if k := os.Getenv("TALON_ADMIN_KEY"); k != "" {
		req.Header.Set("X-Talon-Admin-Key", k)
	}
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("server returned %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var fr fleetResponse
	if err := json.NewDecoder(resp.Body).Decode(&fr); err != nil {
		return nil, fmt.Errorf("decoding fleet response: %w", err)
	}
	if tenant != "" {
		fr.Agents = filterRowsByTenant(fr.Agents, tenant)
	}
	return &fr, nil
}

// offlineFleet projects the LOCAL config (no running server): scan the fleet
// source, resolve each agent's effective caps from its own policy + the gateway
// org baseline, and run the SAME fleet.Project over the local evidence/session
// stores. Runtime state (active generation, last-known-good divergence) is
// unavailable offline — the caller labels the output accordingly.
// offlineFleet is the config-file view of the attention queue: the shared
// fleetview.ProjectOffline over the local scan, gateway baseline and stores
// (#535) — the same function the operations console uses, so `talon agents`
// offline and the console cannot disagree.
func offlineFleet(ctx context.Context, cfg *config.Config, tenant string) ([]fleet.AgentRow, []agentcatalog.FleetIssue, error) {
	scan, err := fleetview.Scan(ctx, cfg.AgentsDir, cfg.DefaultPolicy)
	if err != nil {
		return nil, nil, err
	}
	org, providers, err := loadOfflineGatewayContext()
	if err != nil {
		return nil, nil, err
	}
	ev, err := evidence.NewStore(cfg.EvidenceDBPath(), cfg.SigningKey)
	if err != nil {
		return nil, nil, fmt.Errorf("opening evidence store: %w", err)
	}
	defer ev.Close()
	ss, err := talonsession.NewStore(cfg.EvidenceDBPath())
	if err != nil {
		return nil, nil, fmt.Errorf("opening session store: %w", err)
	}
	defer ss.Close()

	res, err := fleetview.ProjectOffline(ctx, fleetview.Inputs{
		Scan: scan, Org: org, Providers: providers, Tenant: tenant,
		Currency: loadPricingTable(cfg, "").CurrencyCode(),
		Evidence: ev, Sessions: ss, Now: time.Now().UTC(),
	})
	if err != nil {
		return nil, nil, err
	}
	return res.Rows, res.Issues, nil
}

func loadOfflineGatewayContext() (org gateway.OrganizationPolicy, providers map[string]gateway.ProviderConfig, err error) {
	path := offlineGatewayConfigPath()
	gwCfg, loadErr := gateway.LoadGatewayConfig(path)
	if loadErr != nil {
		if errors.Is(loadErr, os.ErrNotExist) {
			return gateway.OrganizationPolicy{}, nil, nil // no gateway config: agent-only view
		}
		return gateway.OrganizationPolicy{}, nil, fmt.Errorf("gateway config %s is present but invalid: %w — fix it, or unset TALON_GATEWAY_CONFIG for a config-only view without an org baseline", path, loadErr)
	}
	return gwCfg.OrganizationPolicy, gwCfg.Providers, nil
}

func filterRowsByTenant(rows []fleet.AgentRow, tenant string) []fleet.AgentRow {
	out := rows[:0]
	for i := range rows {
		if rows[i].TenantID == tenant {
			out = append(out, rows[i])
		}
	}
	return out
}

func agentRowNames(rows []fleet.AgentRow) []string {
	names := make([]string, len(rows))
	for i := range rows {
		names[i] = rows[i].Name
	}
	return names
}

// notComparable is the cost text when the row says the period's spend is
// not a measurement (priced records in another currency, #553 review).
func notComparable(r fleet.AgentRow, field string) bool {
	for _, f := range r.UnavailableFields {
		if f == field {
			return true
		}
	}
	return false
}

func monthCostLine(r fleet.AgentRow) string {
	if notComparable(r, "spend_month") {
		return "n/a (currencies differ) / " + fleet.FormatMoney(r.Currency, r.MonthlyCap)
	}
	if r.MonthlyCap > 0 {
		return fleet.FormatMoney(r.Currency, r.SpendMonth) + " / " + fleet.FormatMoney(r.Currency, r.MonthlyCap)
	}
	return fleet.FormatMoney(r.Currency, r.SpendMonth) + " / (no monthly cap)"
}

func dayCostLine(r fleet.AgentRow) string {
	if notComparable(r, "spend_day") {
		return "n/a (currencies differ) / " + fleet.FormatMoney(r.Currency, r.DailyCap)
	}
	if r.DailyCap > 0 {
		return fleet.FormatMoney(r.Currency, r.SpendDay) + " / " + fleet.FormatMoney(r.Currency, r.DailyCap)
	}
	return fleet.FormatMoney(r.Currency, r.SpendDay) + " / (no daily cap)"
}
