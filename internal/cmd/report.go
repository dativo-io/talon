package cmd

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"sort"
	"time"

	_ "github.com/mattn/go-sqlite3"
	"github.com/spf13/cobra"

	"github.com/dativo-io/talon/internal/agent"
	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/pricing"
)

var reportTenant string

var reportCmd = &cobra.Command{
	Use:   "report",
	Short: "Summarize the evidence records and spend of one tenant (counts, cost, denials)",
	Long: `Summarizes the evidence records and spend Talon recorded for one tenant
(--tenant): record counts, cost, cache use, latency, policy denials, detected
PII and plan reviews. The summary is supporting evidence for reviews, not a
compliance determination.`,
	RunE: runReport,
}

func init() {
	reportCmd.Flags().StringVar(&reportTenant, "tenant", "default", "Tenant ID to summarize")
	rootCmd.AddCommand(reportCmd)
}

//nolint:gocyclo // report aggregates multiple evidence dimensions in one pass
func runReport(cmd *cobra.Command, args []string) error {
	ctx, cancel := context.WithTimeout(cmd.Context(), 30*time.Second)
	defer cancel()

	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}
	if err := cfg.EnsureDataDir(); err != nil {
		return fmt.Errorf("creating data directory: %w", err)
	}

	store, err := evidence.NewStore(cfg.EvidenceDBPath(), cfg.SigningKey)
	if err != nil {
		return fmt.Errorf("initializing evidence store: %w", err)
	}
	defer store.Close()

	now := time.Now().UTC()
	todayStart := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	todayEnd := todayStart.Add(24 * time.Hour)
	weekStart := todayStart.AddDate(0, 0, -6) // 7-day window
	monthStart := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	monthEnd := monthStart.AddDate(0, 1, 0)

	countToday, _ := store.CountInRange(ctx, reportTenant, "", todayStart, todayEnd)
	countWeek, _ := store.CountInRange(ctx, reportTenant, "", weekStart, todayEnd)

	out := cmd.OutOrStdout()
	reportCurrency := servedPricingTable(cfg).CurrencyCode()
	fmt.Fprintf(out, "Evidence and spend summary — tenant %s\n", reportTenant)
	fmt.Fprintf(out, "  Evidence records today:  %d\n", countToday)
	fmt.Fprintf(out, "  Evidence records (7d):   %d\n", countWeek)
	fmt.Fprintf(out, "  Cost today:              %s\n", recordedInRange(ctx, store, reportCurrency, todayStart, todayEnd))
	fmt.Fprintf(out, "  Cost this month:         %s\n", recordedInRange(ctx, store, reportCurrency, monthStart, monthEnd))

	printCacheLine(ctx, out, store, "Cache (7d):  ", weekStart, todayEnd)
	printCacheLine(ctx, out, store, "Cache (this month):", monthStart, monthEnd)

	if avgTTFT, err := store.AvgTTFT(ctx, reportTenant, "", weekStart, todayEnd); err == nil && avgTTFT > 0 {
		fmt.Fprintf(out, "  Avg time to first token (7d): %.0f ms\n", avgTTFT)
	}
	if avgTPOT, err := store.AvgTPOT(ctx, reportTenant, "", weekStart, todayEnd); err == nil && avgTPOT > 0 {
		fmt.Fprintf(out, "  Avg time per output token (7d): %.2f ms\n", avgTPOT)
	}

	// Enriched stats over 7-day window
	list, err := store.ListActivity(ctx, reportTenant, "", weekStart, todayEnd, 10000)
	if err == nil && len(list) > 0 {
		var denied, withError, withPII int
		piiTypes := make(map[string]int)
		modelCount := make(map[string]int)
		for i := range list {
			ev := &list[i]
			if !ev.PolicyDecision.Allowed {
				denied++
			}
			if ev.Execution.Error != "" {
				withError++
			}
			if len(ev.Classification.PIIDetected) > 0 {
				withPII++
				for _, t := range ev.Classification.PIIDetected {
					piiTypes[t]++
				}
			}
			if ev.Execution.ModelUsed != "" {
				modelCount[ev.Execution.ModelUsed]++
			}
		}
		total := len(list)
		fmt.Fprintf(out, "  Policy denials (7d):     %d (%.1f%%)\n", denied, pct(denied, total))
		fmt.Fprintf(out, "  Error rate (7d):         %d / %d (%.1f%%)\n", withError, total, pct(withError, total))
		if withPII > 0 {
			fmt.Fprintf(out, "  Records with PII (7d):   %d\n", withPII)
			var types []string
			for t := range piiTypes {
				types = append(types, t)
			}
			sort.Strings(types)
			for _, t := range types {
				fmt.Fprintf(out, "    - %s: %d\n", t, piiTypes[t])
			}
		}
		if len(modelCount) > 0 {
			fmt.Fprintf(out, "  Model breakdown (7d):\n")
			var models []string
			for m := range modelCount {
				models = append(models, m)
			}
			sort.Strings(models)
			for _, m := range models {
				fmt.Fprintf(out, "    - %s: %d\n", m, modelCount[m])
			}
		}
	}

	planDB, err := sql.Open("sqlite3", cfg.EvidenceDBPath()+"?_journal_mode=WAL&_busy_timeout=5000")
	if err == nil {
		defer planDB.Close()
		planStore, planErr := agent.NewPlanReviewStore(planDB)
		if planErr == nil {
			if stats, statsErr := planStore.Stats(ctx, reportTenant); statsErr == nil {
				fmt.Fprintf(out, "  Plans pending:           %d\n", stats.Pending)
				fmt.Fprintf(out, "  Plans approved:          %d\n", stats.Approved)
				fmt.Fprintf(out, "  Plans rejected:          %d\n", stats.Rejected)
				fmt.Fprintf(out, "  Plans modified:          %d\n", stats.Modified)
				fmt.Fprintf(out, "  Plans dispatched:        %d\n", stats.Dispatched)
				fmt.Fprintf(out, "  Plan dispatch failures:  %d\n", stats.DispatchFailures)
			}
		}
	}

	fmt.Fprintln(out)
	return nil
}

func pct(n, total int) float64 {
	if total == 0 {
		return 0
	}
	return 100 * float64(n) / float64(total)
}

// recordedInRange renders what a window's records cost, per recorded currency
// and never as one sum of two; zero is in the installation's currency.
func recordedInRange(ctx context.Context, store *evidence.Store, currency string, from, to time.Time) string {
	byCurrency, err := store.CurrencyAmountsInRange(ctx, reportTenant, "", from, to)
	if err != nil {
		return "unavailable"
	}
	amounts := make(map[string]float64, len(byCurrency))
	for code, a := range byCurrency {
		amounts[code] = a.Amount
	}
	if len(amounts) == 0 {
		return pricing.FormatAmount(currency, pricing.DetailNumber(0))
	}
	return pricing.FormatByCurrency(amounts, pricing.DetailNumber)
}

// printCacheLine states what a window's answers from the cache saved, per
// currency of their records; nothing for a window without one. A saving of
// zero has the currency that all of them carry, if one.
func printCacheLine(ctx context.Context, out io.Writer, store *evidence.Store, label string, from, to time.Time) {
	saved, err := store.CacheSavingsByCurrency(ctx, reportTenant, from, to)
	if err != nil {
		fmt.Fprintf(out, "  %s unavailable\n", label)
		return
	}
	if len(saved) == 0 {
		return
	}
	hits, currency, single := 0, "", len(saved) == 1
	for code, a := range saved {
		hits += a.Records
		if single {
			currency = code
		}
		if a.Amount == 0 {
			delete(saved, code)
		}
	}
	total, _ := store.CountInRange(ctx, reportTenant, "", from, to)
	fmt.Fprintf(out, "  %s %d from cache, %s saved, %.1f%% hit rate\n", label, hits, chargesMoney(saved, currency, pricing.DisplayNumber), pct(hits, total))
}
