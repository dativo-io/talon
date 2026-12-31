package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"time"

	"github.com/spf13/cobra"

	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/evidence"
	metricsapi "github.com/dativo-io/talon/internal/metrics"
	"github.com/dativo-io/talon/internal/pricing"
)

var (
	metricsAgent string
	metricsJSON  bool
	metricsURL   string
	// metricsURLExplicit records whether the operator set --url themselves:
	// an explicit server is authoritative and never silently replaced by
	// the offline projection (#535, mirrors `talon costs`).
	metricsURLExplicit bool
)

var metricsCmd = &cobra.Command{
	Use:   "metrics",
	Short: "Show enhanced gateway metrics",
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx, span := tracer.Start(cmd.Context(), "metrics")
		defer span.End()

		metricsURLExplicit = cmd.Flags().Changed("url")
		snap, offline, err := fetchMetricsSnapshot(ctx, metricsURL, metricsURLExplicit, cmd.ErrOrStderr())
		if err != nil {
			return err
		}
		if !metricsJSON && !offline {
			warnIfDegraded(ctx, cmd.OutOrStdout(), metricsURL)
		}

		agents := snap.AgentStats
		sort.Slice(agents, func(i, j int) bool { return agents[i].Requests > agents[j].Requests })
		if metricsAgent != "" {
			agents = filterAgents(agents, metricsAgent)
		}

		out := cmd.OutOrStdout()
		if metricsJSON {
			return json.NewEncoder(out).Encode(agents)
		}

		if metricsAgent != "" {
			return renderMetricsAgentDetail(out, metricsAgent, agents, snap)
		}
		renderMetricsSummary(out, agents, snap)
		return nil
	},
}

// offlineProjectionNote names what the offline projection is and is not, so
// no reader mistakes it for the running server's snapshot.
const offlineProjectionNote = "OFFLINE projection built from the local evidence store (last 24h, up to 100000 records; no budget, session, cache or model breakdown, no live counters)"

// fetchMetricsSnapshot returns the running server's snapshot, or the offline
// projection when that is what the operator asked for or the only thing
// available. The outcome is never silent (#535):
//   - --url "" asks for the offline projection explicitly (noted on stderr);
//   - an unreachable DEFAULT server falls back with a warning on stderr;
//   - an unreachable EXPLICIT --url is an error;
//   - a reachable server that rejects (401/403) or fails the request is an
//     error naming the cause — never local numbers dressed up as the server's.
//
// The bool reports whether the snapshot is the offline projection.
func fetchMetricsSnapshot(ctx context.Context, baseURL string, explicit bool, warn io.Writer) (metricsapi.Snapshot, bool, error) {
	trimmed := trimRightSlash(baseURL)
	if trimmed == "" {
		fmt.Fprintf(warn, "note: --url \"\" — %s\n", offlineProjectionNote)
		snap, err := buildSnapshotFromEvidence(ctx)
		return snap, true, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, trimmed+"/api/v1/metrics", nil)
	if err != nil {
		return metricsapi.Snapshot{}, false, fmt.Errorf("building metrics request: %w", err)
	}
	if adminKey := os.Getenv("TALON_ADMIN_KEY"); adminKey != "" {
		req.Header.Set("X-Talon-Admin-Key", adminKey)
	}

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		if explicit {
			return metricsapi.Snapshot{}, false, fmt.Errorf("metrics server %s is unreachable: %w — refusing the offline fallback because --url was explicitly supplied; fix the URL, or pass --url \"\" for the offline projection", baseURL, err)
		}
		fmt.Fprintf(warn, "warning: no Talon server answered at %s (%v); showing the %s\n", baseURL, err, offlineProjectionNote)
		snap, err := buildSnapshotFromEvidence(ctx)
		return snap, true, err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return metricsapi.Snapshot{}, false, fmt.Errorf("metrics request to %s rejected (HTTP %d): the server requires the admin key — set TALON_ADMIN_KEY, or pass --url \"\" for the offline projection", baseURL, resp.StatusCode)
	case resp.StatusCode != http.StatusOK:
		return metricsapi.Snapshot{}, false, fmt.Errorf("metrics request to %s failed: HTTP %d from /api/v1/metrics", baseURL, resp.StatusCode)
	}

	var snap metricsapi.Snapshot
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&snap); err != nil {
		return metricsapi.Snapshot{}, false, fmt.Errorf("unexpected /api/v1/metrics response from %s: %w", baseURL, err)
	}
	return snap, false, nil
}

func buildSnapshotFromEvidence(ctx context.Context) (metricsapi.Snapshot, error) {
	cfg, err := config.Load()
	if err != nil {
		return metricsapi.Snapshot{}, fmt.Errorf("loading config for standalone metrics mode: %w", err)
	}
	store, err := evidence.NewStore(cfg.EvidenceDBPath(), cfg.SigningKey)
	if err != nil {
		return metricsapi.Snapshot{}, fmt.Errorf("opening evidence store for standalone metrics mode: %w", err)
	}
	defer store.Close()

	now := time.Now().UTC()
	from := now.Add(-24 * time.Hour)
	records, err := store.ListActivity(ctx, "", "", from, now, 100000)
	if err != nil {
		return metricsapi.Snapshot{}, fmt.Errorf("querying evidence for standalone metrics mode: %w", err)
	}
	snap := metricsapi.SnapshotFromEvidenceRecords(records, now)
	if snap.Currency == "" { // no record of the window carries one
		snap.Currency = servedPricingTable(cfg).CurrencyCode()
	}
	return snap, nil
}

func aggregateStandaloneSnapshot(records []evidence.Evidence, now time.Time) metricsapi.Snapshot {
	return metricsapi.SnapshotFromEvidenceRecords(records, now)
}

func filterAgents(in []metricsapi.AgentStat, agent string) []metricsapi.AgentStat {
	filtered := make([]metricsapi.AgentStat, 0, len(in))
	for i := range in {
		c := in[i]
		if c.Agent == agent {
			filtered = append(filtered, c)
		}
	}
	return filtered
}

func renderMetricsSummary(w io.Writer, agents []metricsapi.AgentStat, snap metricsapi.Snapshot) {
	cur := exportCurrency(snap.Currency)
	fmt.Fprintln(w, "Agent Metrics (last 24h)")
	fmt.Fprintln(w)
	fmt.Fprintf(w, "%-20s %8s %8s %8s %8s %8s %8s %10s %11s %13s\n",
		"AGENT", "REQUESTS", "SUCCESS", "FAILED", "TIMEOUT", "DENIED", "RATE", "COST("+cur+")", cur+"/SUCCESS", "VIOLATIONS(7d)")

	var totalReq, totalSuccess, totalFailed, totalTimeout, totalDenied int
	var totalCost float64
	for i := range agents {
		c := agents[i]
		totalReq += c.Requests
		totalSuccess += c.Successful
		totalFailed += c.Failed
		totalTimeout += c.TimedOut
		totalDenied += c.Denied
		totalCost += c.CostEUR

		values := make([]int, 0, len(c.ViolationTrend))
		for _, d := range c.ViolationTrend {
			values = append(values, d.Count)
		}
		fmt.Fprintf(w, "%-20s %8d %8d %8d %8d %8d %7.1f%% %10s %11s %13s\n",
			c.Agent, c.Requests, c.Successful, c.Failed, c.TimedOut, c.Denied, c.SuccessRate*100,
			pricing.DetailNumber(c.CostEUR), pricing.DetailNumber(c.CostPerSuccess), sparkline(values))
	}
	if len(agents) == 0 {
		fmt.Fprintln(w, "(no agent data)")
	}

	fmt.Fprintln(w)
	if totalReq == 0 {
		fmt.Fprintf(w, "Totals: 0 requests | 0 successful | 0 failed | 0 timeouts | 0 denied | %s\n", detailMoney(cur, 0))
		return
	}
	successRate := (float64(totalSuccess) / float64(totalReq)) * 100
	fmt.Fprintf(w, "Totals: %d requests | %d successful | %d failed | %d timeouts | %d denied | %s | success rate %.1f%%\n",
		totalReq, totalSuccess, totalFailed, totalTimeout, totalDenied, detailMoney(cur, totalCost), successRate)
	_ = snap
}

func renderMetricsAgentDetail(w io.Writer, requested string, agents []metricsapi.AgentStat, snap metricsapi.Snapshot) error {
	if len(agents) == 0 {
		return fmt.Errorf("agent %q not found in metrics snapshot", requested)
	}
	c := agents[0]
	fmt.Fprintf(w, "Agent Metrics: %s\n\n", c.Agent)
	fmt.Fprintf(w, "Requests: %d\n", c.Requests)
	fmt.Fprintf(w, "Successful: %d\n", c.Successful)
	fmt.Fprintf(w, "Failed: %d\n", c.Failed)
	fmt.Fprintf(w, "Timed out: %d\n", c.TimedOut)
	fmt.Fprintf(w, "Denied: %d\n", c.Denied)
	fmt.Fprintf(w, "Success rate: %.1f%%\n", c.SuccessRate*100)
	cur := exportCurrency(snap.Currency)
	fmt.Fprintf(w, "Cost: %s\n", detailMoney(cur, c.CostEUR))
	fmt.Fprintf(w, "Cost per success: %s\n", detailMoney(cur, c.CostPerSuccess))
	fmt.Fprintf(w, "Avg latency: %dms\n", c.AvgLatencyMS)
	fmt.Fprintf(w, "Global P99 latency: %dms\n", snap.Summary.P99LatencyMS)
	if snap.BudgetStatus != nil {
		fmt.Fprintf(w, "Budget daily: %.1f%% (%s / %s)\n", snap.BudgetStatus.DailyPercent, detailMoney(cur, snap.BudgetStatus.DailyUsed), detailMoney(cur, snap.BudgetStatus.DailyLimit))
		fmt.Fprintf(w, "Budget monthly: %.1f%% (%s / %s)\n", snap.BudgetStatus.MonthlyPercent, detailMoney(cur, snap.BudgetStatus.MonthlyUsed), detailMoney(cur, snap.BudgetStatus.MonthlyLimit))
	}

	fmt.Fprintln(w)
	fmt.Fprintln(w, "Violation trend (7d):")
	for _, d := range c.ViolationTrend {
		fmt.Fprintf(w, "  %s  %d\n", d.Date, d.Count)
	}
	return nil
}

func sparkline(values []int) string {
	blocks := []rune{'▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'}
	if len(values) == 0 {
		return ""
	}
	max := 0
	for _, v := range values {
		if v > max {
			max = v
		}
	}
	result := make([]rune, len(values))
	for i, v := range values {
		if max == 0 {
			result[i] = blocks[0]
			continue
		}
		idx := (v * (len(blocks) - 1)) / max
		result[i] = blocks[idx]
	}
	return string(result)
}

func trimRightSlash(url string) string {
	for url != "" && url[len(url)-1] == '/' {
		url = url[:len(url)-1]
	}
	return url
}

func init() {
	rootCmd.AddCommand(metricsCmd)
	metricsCmd.Flags().StringVar(&metricsAgent, "agent", "", "show detailed metrics for a single agent")
	metricsCmd.Flags().BoolVar(&metricsJSON, "json", false, "emit agent metrics as JSON")
	metricsCmd.Flags().StringVar(&metricsURL, "url", "http://localhost:8080", "base URL for talon server")
}
