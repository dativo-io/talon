package cmd

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/costs"
	"github.com/dativo-io/talon/internal/evidence"
)

var (
	receiptAgent   string
	receiptTenant  string
	receiptSession string
	receiptFrom    string
	receiptTo      string
	receiptJSON    bool
)

var costsReceiptCmd = &cobra.Command{
	Use:   "receipt",
	Short: "Cost receipt of one AI use case over an exact window",
	Long: `A workload cost receipt (#583): what Talon recorded for one AI use case over
an exact window, optionally one session. It splits the recorded cost by how
each amount was derived (priced from provider-reported tokens, an estimate,
unpriced) and by what each record was (request, declared retry, refusal,
failed provider attempt), with the provider-reported token categories, the
models used, the latency Talon measured and the reasons the receipt is
incomplete. Every breakdown adds up to the same total, and each record is
counted once.

Amounts are Talon-calculated from the pricing table: not a provider invoice,
a subscription fee or a hosting cost. Traffic outside Talon is not included.

--from and --to take an RFC 3339 instant or a UTC date (YYYY-MM-DD); a date
for --to includes that whole day. The window is at most 31 days.`,
	Example: `  talon costs receipt --agent support-bot --from 2026-12-07T12:00:00Z --to 2026-12-07T16:00:00Z --json
  talon costs receipt --agent support-bot --session run-42 --from 2026-12-07 --to 2026-12-07`,
	RunE: costsReceipt,
}

func costsReceipt(cmd *cobra.Command, _ []string) error {
	ctx := cmd.Context()
	from, err := parseReceiptBound("--from", receiptFrom, false)
	if err != nil {
		return err
	}
	to, err := parseReceiptBound("--to", receiptTo, true)
	if err != nil {
		return err
	}
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}
	store, err := evidence.NewStore(cfg.EvidenceDBPath(), cfg.SigningKey)
	if err != nil {
		return fmt.Errorf("opening evidence store: %w", err)
	}
	defer store.Close()
	currency := loadPricingTable(cfg, "").CurrencyCode()
	r, err := costs.BuildReceipt(ctx, store, costs.ReceiptScope{
		TenantID: strings.TrimSpace(receiptTenant), AgentID: strings.TrimSpace(receiptAgent),
		SessionID: strings.TrimSpace(receiptSession), From: from, To: to,
	}, currency)
	if err != nil {
		return err
	}
	out := cmd.OutOrStdout()
	if receiptJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(r)
	}
	renderReceipt(out, r)
	return nil
}

// parseReceiptBound reads an RFC 3339 instant or a UTC date. A date as the
// end of the window includes that day, as `talon costs export --to` does.
func parseReceiptBound(flag, s string, end bool) (time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, fmt.Errorf("%s is required: an RFC 3339 instant or a UTC date (YYYY-MM-DD)", flag)
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC(), nil
	}
	d, err := time.ParseInLocation("2006-01-02", s, time.UTC)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid %s %q: an RFC 3339 instant or a UTC date (YYYY-MM-DD)", flag, s)
	}
	if end {
		d = d.Add(24 * time.Hour)
	}
	return d, nil
}

// receiptAmounts prints per-currency amounts, never added across units.
func receiptAmounts(m map[string]float64) string {
	if len(m) == 0 {
		return "none charged"
	}
	curs := make([]string, 0, len(m))
	for c := range m {
		curs = append(curs, c)
	}
	sort.Strings(curs)
	parts := make([]string, 0, len(curs))
	for _, c := range curs {
		parts = append(parts, formatMoney(c, m[c]))
	}
	return strings.Join(parts, " + ")
}

func renderReceipt(w io.Writer, r *costs.Receipt) {
	scope := r.Scope.TenantID + "/" + r.Scope.AgentID
	if r.Scope.SessionID != "" {
		scope += " session " + r.Scope.SessionID
	}
	fmt.Fprintf(w, "Cost receipt: %s, %s to %s (UTC, end exclusive)\n", scope, r.Scope.From.Format(time.RFC3339), r.Scope.To.Format(time.RFC3339))
	if r.Total != nil {
		fmt.Fprintf(w, "  Recorded cost: %s over %d records (Talon-calculated, not an invoice)\n", formatMoney(r.Currency, *r.Total), r.Records)
	} else {
		fmt.Fprintf(w, "  Recorded cost: %s over %d records: currencies listed separately, not a total\n", receiptAmounts(r.Amounts), r.Records)
	}
	fmt.Fprintln(w, "  By source:")
	for _, s := range []costs.CostSource{costs.SourceReportedUsage, costs.SourceCacheAtInputRate, costs.SourceZeroCostProvider, costs.SourceEstimate, costs.SourceUnpriced, costs.SourceNoCharge} {
		if f, ok := r.BySource[s]; ok {
			fmt.Fprintf(w, "    %-36s %5d records  %s\n", s, f.Records, receiptAmounts(f.Amounts))
		}
	}
	fmt.Fprintln(w, "  By role:")
	for _, role := range []costs.AttemptRole{costs.RoleRequest, costs.RoleRetry, costs.RoleRefused, costs.RoleFailedProviderAttempt, costs.RoleAwaitingSettlement, costs.RoleCacheHit, costs.RoleToolCall, costs.RoleOther} {
		if f, ok := r.ByRole[role]; ok {
			fmt.Fprintf(w, "    %-36s %5d records  %s\n", role, f.Records, receiptAmounts(f.Amounts))
		}
	}
	t := r.Tokens
	fmt.Fprintf(w, "  Tokens (provider-reported): input %d · cache read %d · cache write %d · output %d (%d records with usage)\n", t.Input, t.CacheRead, t.CacheWrite, t.Output, t.RecordsWithUsage)
	if len(r.Models) > 0 {
		fmt.Fprintln(w, "  Models:")
		for _, m := range r.Models {
			fmt.Fprintf(w, "    %-36s %5d records  %s\n", m.Provider+"/"+m.Model, m.Records, receiptAmounts(m.Amounts))
		}
	}
	if r.Latency != nil {
		fmt.Fprintf(w, "  Latency at Talon's boundary: mean %.0f ms, min %d ms, max %d ms over %d answered requests\n", r.Latency.MeanMS, r.Latency.MinMS, r.Latency.MaxMS, r.Latency.Records)
	}
	if len(r.Unknowns) > 0 {
		fmt.Fprintln(w, "  Unknown:")
		for _, u := range r.Unknowns {
			fmt.Fprintf(w, "    - %s: %s\n", u.Code, u.Detail)
		}
	}
}

func init() {
	costsCmd.AddCommand(costsReceiptCmd)
	costsReceiptCmd.Flags().StringVar(&receiptAgent, "agent", "", "AI use case (required)")
	costsReceiptCmd.Flags().StringVar(&receiptTenant, "tenant", "", "tenant ID (default: default)")
	costsReceiptCmd.Flags().StringVar(&receiptSession, "session", "", "narrow to one session (X-Talon-Session-ID, client-asserted attribution)")
	costsReceiptCmd.Flags().StringVar(&receiptFrom, "from", "", "window start: RFC 3339 instant or UTC date (required)")
	costsReceiptCmd.Flags().StringVar(&receiptTo, "to", "", "window end: RFC 3339 instant (exclusive) or UTC date (inclusive) (required)")
	costsReceiptCmd.Flags().BoolVar(&receiptJSON, "json", false, "output the receipt as JSON")
}
