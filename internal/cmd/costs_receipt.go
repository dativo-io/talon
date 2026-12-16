package cmd

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/costs"
	"github.com/dativo-io/talon/internal/economics"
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
an exact window, optionally one session. It splits the recorded cost along
each independent dimension of Talon's financial vocabulary: how each amount
was derived (calculated from provider-reported usage, an estimate, unpriced),
whether a price applied, whether it is settled, what happened to the attempt
(answered, failed, refused) and whether the caller declared it a retry. It
adds the provider-reported token categories, the models used, the latency
Talon measured and the reasons the receipt is incomplete. Every breakdown
adds up to the same total, and each record is counted once.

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

// receiptRows is a table row's record count, the noun padded so the
// amounts column stays aligned for "1 record" and "2 records" (#721).
func receiptRows(n int) string {
	return fmt.Sprintf("%5d %-7s", n, agree(n, "record", "records"))
}

func renderReceipt(w io.Writer, r *costs.Receipt) {
	scope := r.Scope.TenantID + "/" + r.Scope.AgentID
	if r.Scope.SessionID != "" {
		scope += " session " + r.Scope.SessionID
	}
	fmt.Fprintf(w, "Cost receipt: %s, %s to %s (UTC, end exclusive)\n", scope, r.Scope.From.Format(time.RFC3339), r.Scope.To.Format(time.RFC3339))
	switch {
	case r.Total != nil:
		fmt.Fprintf(w, "  Recorded cost: %s over %s (Talon-calculated, not an invoice)\n", formatMoney(r.Currency, *r.Total), countNoun(r.Records, "record", "records"))
	case len(r.Amounts) == 0 && r.UnknownCurrency != nil:
		fmt.Fprintf(w, "  Recorded cost: no known-currency total over %s: every charged amount has no recorded currency (below)\n", countNoun(r.Records, "record", "records"))
	default:
		fmt.Fprintf(w, "  Recorded cost: %s over %s: currencies listed separately, not a total\n", receiptAmounts(r.Amounts), countNoun(r.Records, "record", "records"))
	}
	receiptBreakdown(w, "By cost source", "cost_source", r.BySource)
	receiptBreakdown(w, "By pricing", "pricing", r.ByPricing)
	receiptBreakdown(w, "By settlement", "settlement", r.BySettlement)
	receiptBreakdown(w, "By attempt outcome", "attempt_outcome", r.ByOutcome)
	receiptBreakdown(w, "By attempt sequence", "attempt_sequence", r.BySequence)
	if u := r.UnknownCurrency; u != nil {
		fmt.Fprintf(w, "  Not in any total: %s without a recorded currency, amount %s (unit unknown)\n", countNoun(u.Records, "record", "records"), strconv.FormatFloat(u.Amount, 'g', -1, 64))
	}
	fmt.Fprintln(w, "  Pricing (identity each amount was calculated with):")
	for _, p := range r.Pricing {
		id := "unknown (recorded before pricing provenance)"
		switch p.Provenance {
		case economics.ProvenanceRevisionRecorded:
			id = "revision " + p.Revision + " " + p.Digest
		case economics.ProvenanceDigestOnly:
			id = "no revision declared, " + p.Digest
		}
		fmt.Fprintf(w, "    %-36s %s  %s\n", id, receiptRows(p.Records), receiptAmounts(p.Amounts))
	}
	t := r.Tokens
	fmt.Fprintf(w, "  Tokens (provider-reported): input %d · cache read %d · cache write %s · output %d (%s with usage)\n", t.Input, t.CacheRead, cacheWriteText(&t), t.Output, countNoun(t.RecordsWithUsage, "record", "records"))
	if len(r.Models) > 0 {
		fmt.Fprintln(w, "  Models:")
		for _, m := range r.Models {
			fmt.Fprintf(w, "    %-36s %s  %s\n", m.Provider+"/"+m.Model, receiptRows(m.Records), receiptAmounts(m.Amounts))
		}
	}
	if r.Latency != nil {
		fmt.Fprintf(w, "  Latency at Talon's boundary: mean %.0f ms, min %d ms, max %d ms over %s\n", r.Latency.MeanMS, r.Latency.MinMS, r.Latency.MaxMS, countNoun(r.Latency.Records, "answered request", "answered requests"))
	}
	if len(r.Completeness) > 0 {
		fmt.Fprintln(w, "  Incomplete:")
		for _, g := range r.Completeness {
			fmt.Fprintf(w, "    - %s: %s\n", g.Code, g.Detail)
		}
	}
}

// receiptBreakdown prints one dimension in the vocabulary's order (every
// canonical value present), then any value the vocabulary does not list, so
// no record of the receipt is left out of the text.
func receiptBreakdown[K ~string](w io.Writer, title, dimension string, m map[K]costs.Figures) {
	fmt.Fprintf(w, "  %s:\n", title)
	order := make([]K, 0, len(m))
	listed := map[K]bool{}
	for _, v := range economics.Terms(dimension) {
		order = append(order, K(v))
		listed[K(v)] = true
	}
	var extra []string
	for k := range m {
		if !listed[k] {
			extra = append(extra, string(k))
		}
	}
	sort.Strings(extra)
	for _, k := range extra {
		order = append(order, K(k))
	}
	for _, k := range order {
		if f, ok := m[k]; ok {
			amounts := receiptAmounts(f.Amounts)
			if f.UnknownCurrencyAmount != 0 {
				amounts += " (+ " + strconv.FormatFloat(f.UnknownCurrencyAmount, 'g', -1, 64) + " in an unknown currency)"
			}
			fmt.Fprintf(w, "    %-36s %s  %s\n", k, receiptRows(f.Records), amounts)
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
