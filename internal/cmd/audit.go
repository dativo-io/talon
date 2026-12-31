package cmd

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/dativo-io/talon/internal/action"
	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/evidence"
	talonsession "github.com/dativo-io/talon/internal/session"
)

var (
	auditTenant          string
	auditAgent           string
	auditLimit           int // list: max records to show
	auditExportLimit     int // export: max records to export
	auditExportFmt       string
	auditFrom            string
	auditTo              string
	auditViolationsOnly  bool
	auditOutputFile      string
	auditVerifyFile      string
	auditVerifyFailover  bool
	auditVerifyOperation string
	auditVerifyTenant    string
	auditSession         string
	auditJSON            bool
	auditRuntimeRef      string
	auditOffset          int
	auditReport          bool
)

var auditCmd = &cobra.Command{
	Use:   "audit",
	Short: "Query and export audit trail (evidence)",
}

var auditListCmd = &cobra.Command{
	Use:   "list",
	Short: "List evidence records",
	RunE:  auditList,
}

var auditShowCmd = &cobra.Command{
	Use:   "show [evidence-id]",
	Short: "Show full evidence record (HMAC-verified); with no ID, shows latest",
	Args:  cobra.MaximumNArgs(1),
	RunE:  auditShow,
}

var auditVerifyCmd = &cobra.Command{
	Use:   "verify [evidence-id]",
	Short: "Verify HMAC signature of an evidence record (--failover: semantic fallback-chain verification)",
	Args:  cobra.MaximumNArgs(1),
	RunE:  auditVerify,
}

var auditExportCmd = &cobra.Command{
	Use:   "export",
	Short: "Export evidence records as CSV, JSON, NDJSON, signed JSON, signed NDJSON, or HTML",
	RunE:  auditExport,
}

func init() {
	auditListCmd.Flags().StringVar(&auditTenant, "tenant", "", "Filter by tenant ID")
	auditListCmd.Flags().StringVar(&auditAgent, "agent", "", "Filter by agent ID")
	auditListCmd.Flags().IntVar(&auditLimit, "limit", 20, "Maximum records to show")
	auditListCmd.Flags().StringVar(&auditSession, "session", "", "Show a per-session summary and the session's records (session_id)")
	auditListCmd.Flags().StringVar(&auditRuntimeRef, "runtime-ref", "", "Show every record attributed to one external-runtime workload reference (e.g. an OpenShell sandbox id): delegated decisions, response settlements, action lifecycle and imported containment events (#482). Indexed and complete over the store; paged by --limit/--offset, newest first, and the header states the total")
	auditListCmd.Flags().IntVar(&auditOffset, "offset", 0, "Skip this many records (paging for --runtime-ref)")
	auditListCmd.Flags().BoolVar(&auditJSON, "json", false, "Emit JSON: the index rows; with --session the shared session timeline {summary, records}; with --runtime-ref the page {runtime_ref, total, offset, records}")
	auditShowCmd.Flags().BoolVar(&auditJSON, "json", false, "Emit JSON: {record, verification{state, checked_at}}")
	auditListCmd.Flags().BoolVar(&auditReport, "report", false, "With --runtime-ref: render the operator walkthrough (identity, model requests with their settlements, action lifecycles with the human decision and the downstream result, imported runtime events kept apart as external assertions, verification status) instead of the flat record list")

	auditVerifyCmd.Flags().StringVar(&auditVerifyFile, "file", "", "Verify all records from a signed export file")
	auditVerifyCmd.Flags().StringVar(&auditSession, "session", "", "Verify every record in a session (session_id)")
	auditVerifyCmd.Flags().StringVar(&auditVerifyOperation, "operation", "", "Verify one governed action operation's full lifecycle (operation_id): every record's signature AND lifecycle consistency (#458)")
	auditVerifyCmd.Flags().StringVar(&auditVerifyTenant, "tenant", "", "Tenant scope for --operation when the operation_id exists in more than one tenant")
	auditVerifyCmd.Flags().StringVar(&auditAgent, "agent", "", "Use case (agent id) for --operation when the operation_id exists in more than one use case")
	auditVerifyCmd.Flags().BoolVar(&auditVerifyFailover, "failover", false, "Verify provider fallback chains: with a correlation ID argument verifies that chain; without, verifies all failover evidence")
	auditExportCmd.Flags().StringVar(&auditExportFmt, "format", "csv", "Output format: csv, json, ndjson, signed-json, signed-ndjson, or html")
	auditExportCmd.Flags().StringVar(&auditFrom, "from", "", "Start date (YYYY-MM-DD)")
	auditExportCmd.Flags().StringVar(&auditTo, "to", "", "End date (YYYY-MM-DD)")
	auditExportCmd.Flags().StringVar(&auditTenant, "tenant", "", "Filter by tenant ID")
	auditExportCmd.Flags().StringVar(&auditAgent, "agent", "", "Filter by agent ID")
	auditExportCmd.Flags().BoolVar(&auditViolationsOnly, "violations-only", false, "Only export records with policy violations (or legacy shadow violations, #442)")
	auditExportCmd.Flags().StringVar(&auditOutputFile, "output", "", "Write to file instead of stdout")
	auditExportCmd.Flags().IntVar(&auditExportLimit, "limit", 10000, "Maximum records to export")
	auditExportCmd.Flags().StringVar(&auditSession, "session", "", "Export only records for this session (session_id)")

	auditCmd.AddCommand(auditListCmd)
	auditCmd.AddCommand(auditShowCmd)
	auditCmd.AddCommand(auditVerifyCmd)
	auditCmd.AddCommand(auditExportCmd)
	rootCmd.AddCommand(auditCmd)
}

func openEvidenceStore() (*evidence.Store, error) {
	cfg, err := config.Load()
	if err != nil {
		return nil, err
	}
	if err := cfg.EnsureDataDir(); err != nil {
		return nil, fmt.Errorf("creating data directory: %w", err)
	}

	return evidence.NewStore(cfg.EvidenceDBPath(), cfg.SigningKey)
}

// openAuditStoreForRead is the evidence store of the audit read commands
// (list, show, verify, export): read-only, and nothing is created when the
// installation has no store yet (#723).
func openAuditStoreForRead() (*evidence.Store, func(), error) {
	cfg, err := config.Load()
	if err != nil {
		return nil, nil, err
	}
	return openEvidenceForRead(cfg, os.Stderr)
}

func auditList(cmd *cobra.Command, args []string) error {
	ctx, cancel := context.WithTimeout(cmd.Context(), 30*time.Second)
	defer cancel()

	store, release, err := openAuditStoreForRead()
	if err != nil {
		return fmt.Errorf("initializing evidence store: %w", err)
	}
	defer release()

	if auditSession != "" {
		return auditListSession(ctx, cmd, store)
	}
	if auditRuntimeRef != "" {
		return auditListRuntimeRef(ctx, cmd, store)
	}

	index, err := store.ListIndex(ctx, auditTenant, auditAgent, time.Time{}, time.Time{}, auditLimit, "", "", "")
	if err != nil {
		return fmt.Errorf("querying evidence: %w", err)
	}
	if auditJSON {
		if index == nil {
			index = []evidence.Index{}
		}
		return writeJSONTo(cmd.OutOrStdout(), index)
	}

	if len(index) == 0 {
		fmt.Println("No evidence records found.")
		return nil
	}
	renderAuditList(os.Stdout, index)
	return nil
}

// auditListSession is `audit list --session`: the shared summary and the
// session's records (JSON: the shared Timeline).
func auditListSession(ctx context.Context, cmd *cobra.Command, store *evidence.Store) error {
	records, err := fetchSessionRecords(ctx, store, auditSession, auditTenant, auditAgent)
	if err != nil {
		return err
	}
	if auditJSON {
		return writeJSONTo(cmd.OutOrStdout(), talonsession.BuildTimeline(auditSession, records))
	}
	if len(records) == 0 {
		fmt.Printf("No evidence records found for session %s.\n", auditSession)
		return nil
	}
	renderSessionSummary(os.Stdout, evidence.BuildSessionSummary(auditSession, records))
	fmt.Fprintln(os.Stdout)
	renderSessionRecords(os.Stdout, records)
	return nil
}

// auditListRuntimeRef is `audit list --runtime-ref`: one external-runtime
// workload's records, paged (JSON: {runtime_ref, total, offset, records}).
func auditListRuntimeRef(ctx context.Context, cmd *cobra.Command, store *evidence.Store) error {
	page, err := store.ListByRuntimeRef(ctx, auditTenant, auditAgent, auditRuntimeRef, auditLimit, auditOffset)
	if err != nil {
		return fmt.Errorf("querying evidence: %w", err)
	}
	if auditJSON {
		rows := make([]evidence.Index, 0, len(page.Records))
		for _, rec := range page.Records {
			rows = append(rows, evidence.IndexOf(rec))
		}
		return writeJSONTo(cmd.OutOrStdout(), map[string]interface{}{
			"runtime_ref": auditRuntimeRef, "total": page.Total, "offset": auditOffset, "records": rows,
		})
	}
	if page.Total == 0 {
		fmt.Printf("No evidence records found for runtime reference %s.\n", auditRuntimeRef)
		return nil
	}
	fmt.Fprintf(os.Stdout, "Runtime reference %s: showing %d of %d record(s) (newest first, offset %d; decisions, settlements, action lifecycle and imported containment events)\n", auditRuntimeRef, len(page.Records), page.Total, auditOffset)
	if auditOffset+len(page.Records) < page.Total {
		fmt.Fprintf(os.Stdout, "More records exist: rerun with --offset %d (or a larger --limit) to continue.\n", auditOffset+len(page.Records))
	}
	fmt.Fprintln(os.Stdout)
	if auditReport {
		renderRuntimeReport(os.Stdout, store, page.Records)
		return nil
	}
	renderSessionRecords(os.Stdout, page.Records)
	return nil
}

// writeJSONTo is the structured-output encoder shared by the audit
// subcommands: indented, one document, trailing newline.
func writeJSONTo(w io.Writer, v interface{}) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func auditShow(cmd *cobra.Command, args []string) error {
	ctx, cancel := context.WithTimeout(cmd.Context(), 30*time.Second)
	defer cancel()

	store, release, err := openAuditStoreForRead()
	if err != nil {
		return fmt.Errorf("initializing evidence store: %w", err)
	}
	defer release()

	var evidenceID string
	if len(args) > 0 {
		evidenceID = args[0]
	} else {
		index, err := store.ListIndex(ctx, "", "", time.Time{}, time.Time{}, 1, "", "", "")
		if err != nil {
			return fmt.Errorf("listing evidence: %w", err)
		}
		if len(index) == 0 {
			if auditJSON {
				return writeJSONTo(cmd.OutOrStdout(), nil)
			}
			fmt.Println("No evidence records found.")
			return nil
		}
		evidenceID = index[0].ID
		fmt.Fprintf(os.Stderr, "Showing latest: %s\n", evidenceID)
	}

	detail, err := store.Detail(ctx, evidenceID)
	if err != nil {
		return fmt.Errorf("fetching evidence: %w", err)
	}
	if auditJSON {
		return writeJSONTo(cmd.OutOrStdout(), detail)
	}
	renderAuditShow(os.Stdout, detail.Record, detail.Valid())
	return nil
}

func auditVerify(cmd *cobra.Command, args []string) error {
	ctx, cancel := context.WithTimeout(cmd.Context(), 30*time.Second)
	defer cancel()

	if err := auditVerifyModeConflict(args); err != nil {
		return err
	}
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("initializing evidence store: %w", err)
	}
	// A verification result must never come from a read that missed a
	// writer: readEvidenceConsistently reads again when one started (#723).
	return readEvidenceConsistently(cfg, os.Stderr, cmd.OutOrStdout(), func(store *evidence.Store, out io.Writer) error {
		return auditVerifyStore(ctx, store, args, out)
	})
}

// auditVerifyStore runs the verification the flags select over store.
func auditVerifyStore(ctx context.Context, store *evidence.Store, args []string, out io.Writer) error {
	switch {
	case auditVerifyFailover:
		return auditVerifyFailoverChains(ctx, store, args, out)
	case auditVerifyOperation != "":
		return auditVerifyOperationLifecycle(ctx, store, auditVerifyOperation, auditVerifyTenant, auditAgent, out)
	case auditSession != "":
		return auditVerifySession(ctx, store, auditSession, out)
	case auditVerifyFile != "":
		return auditVerifyFromFile(store, auditVerifyFile, out)
	}
	if len(args) == 0 {
		return fmt.Errorf("evidence id is required when --file is not provided")
	}
	evidenceID := args[0]
	ev, err := store.Get(ctx, evidenceID)
	if err != nil {
		return fmt.Errorf("verifying evidence: %w", err)
	}
	valid := store.VerifyRecord(ev)
	renderVerifyResult(out, evidenceID, valid, ev)
	if !valid {
		return fmt.Errorf("signature verification failed for %s", evidenceID)
	}
	return nil
}

// auditVerifyModeConflict rejects combinations of the mutually exclusive
// verify modes (--failover, --operation, --session, --file, evidence id).
func auditVerifyModeConflict(args []string) error {
	modes := 0
	for _, on := range []bool{auditVerifyFailover, auditVerifyOperation != "", auditSession != "", auditVerifyFile != ""} {
		if on {
			modes++
		}
	}
	if modes > 1 {
		return fmt.Errorf("use only one of --failover, --operation, --session or --file")
	}
	if len(args) > 0 && (auditVerifyOperation != "" || auditSession != "" || auditVerifyFile != "") {
		return fmt.Errorf("an evidence ID cannot be combined with --operation, --session or --file")
	}
	return nil
}

// auditVerifyFromFile verifies every record in a signed export file and returns
// a non-nil error if any record fails.
func auditVerifyFromFile(store *evidence.Store, path string, out io.Writer) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("reading verify file: %w", err)
	}
	report, verifyErr := store.VerifyExport(data)
	renderVerifyFileReport(out, path, report)
	if report.HasFailures() {
		if verifyErr != nil {
			return fmt.Errorf("file verification failed: %w", verifyErr)
		}
		return fmt.Errorf("file verification failed")
	}
	if verifyErr != nil {
		return fmt.Errorf("verifying file: %w", verifyErr)
	}
	return nil
}

// auditVerifyFailoverChains runs the semantic failover verifier: with an
// argument, over that correlation ID; without, over all correlation IDs that
// carry failover evidence. Non-zero exit when any chain is invalid or
// insufficient.
func auditVerifyFailoverChains(ctx context.Context, store *evidence.Store, args []string, out io.Writer) error {
	var correlationIDs []string
	if len(args) > 0 {
		correlationIDs = []string{args[0]}
	} else {
		ids, err := store.ListFailoverCorrelationIDs(ctx, 1000)
		if err != nil {
			return fmt.Errorf("listing failover evidence: %w", err)
		}
		correlationIDs = ids
	}
	if len(correlationIDs) == 0 {
		fmt.Fprintln(out, "No failover evidence found.")
		return nil
	}
	failed := 0
	checked := 0
	for _, id := range correlationIDs {
		finding, err := store.VerifyFailoverChain(ctx, id)
		if err != nil {
			return fmt.Errorf("verifying failover chain %s: %w", id, err)
		}
		if finding == nil {
			continue
		}
		checked++
		renderFailoverFinding(out, finding)
		if !finding.OK() {
			failed++
		}
	}
	fmt.Fprintf(out, "\nFailover chains checked: %d, failed: %d\n", checked, failed)
	if failed > 0 {
		return fmt.Errorf("%d failover chain(s) failed verification", failed)
	}
	return nil
}

func renderFailoverFinding(w io.Writer, f *evidence.FailoverFinding) {
	status := "PASS"
	if !f.OK() {
		status = "FAIL"
	}
	fmt.Fprintf(w, "[%s] %s  verdict=%s  records=%s\n", status, f.CorrelationID, f.Verdict, strings.Join(f.EvidenceIDs, ","))
	for _, d := range f.Details {
		fmt.Fprintf(w, "       - %s\n", d)
	}
}

func auditExport(cmd *cobra.Command, _ []string) error {
	ctx, cancel := context.WithTimeout(cmd.Context(), 5*time.Minute)
	defer cancel()

	store, release, err := openAuditStoreForRead()
	if err != nil {
		return fmt.Errorf("initializing evidence store: %w", err)
	}
	defer release()

	from, to, err := parseAuditDateRange(auditFrom, auditTo)
	if err != nil {
		return err
	}
	agentFilter := auditAgent

	var list []evidence.Evidence
	if auditSession != "" {
		records, ferr := fetchSessionRecords(ctx, store, auditSession, auditTenant, agentFilter)
		if ferr != nil {
			return ferr
		}
		list = derefEvidence(records)
	} else {
		list, err = store.List(ctx, auditTenant, agentFilter, from, to, auditExportLimit)
		if err != nil {
			return fmt.Errorf("querying evidence: %w", err)
		}
	}
	filteredEvidence := filterEvidenceForExport(list, auditViolationsOnly)
	records := toExportRecords(filteredEvidence)

	out, cleanup, err := resolveExportOutput(cmd, auditOutputFile)
	if err != nil {
		return err
	}
	if cleanup != nil {
		defer cleanup()
	}

	switch auditExportFmt {
	case "csv":
		return renderAuditExportCSV(out, records)
	case "json":
		return renderAuditExportJSONWrapped(out, records)
	case "ndjson":
		return renderAuditExportNDJSON(out, records)
	case "signed-json":
		return renderAuditExportSignedJSON(out, filteredEvidence)
	case "signed-ndjson":
		return renderAuditExportSignedNDJSON(out, filteredEvidence)
	case "html":
		return renderAuditExportHTML(out, records)
	default:
		return fmt.Errorf("unsupported --format %q; use csv, json, ndjson, signed-json, signed-ndjson, or html", auditExportFmt)
	}
}

func parseAuditDateRange(fromStr, toStr string) (from, to time.Time, err error) {
	if fromStr != "" {
		from, err = time.ParseInLocation("2006-01-02", fromStr, time.UTC)
		if err != nil {
			return time.Time{}, time.Time{}, fmt.Errorf("invalid --from: %w", err)
		}
	}
	if toStr != "" {
		to, err = time.ParseInLocation("2006-01-02", toStr, time.UTC)
		if err != nil {
			return time.Time{}, time.Time{}, fmt.Errorf("invalid --to: %w", err)
		}
		if !to.IsZero() {
			to = to.Add(24 * time.Hour)
		}
	}
	return from, to, nil
}

func filterEvidenceForExport(list []evidence.Evidence, violationsOnly bool) []evidence.Evidence {
	if !violationsOnly {
		return append([]evidence.Evidence(nil), list...)
	}
	filtered := make([]evidence.Evidence, 0, len(list))
	for i := range list {
		ev := list[i]
		if !ev.ObservationModeOverride && ev.PolicyDecision.Allowed {
			continue
		}
		filtered = append(filtered, ev)
	}
	return filtered
}

// fetchSessionRecords loads a session's evidence (newest first) and applies
// caller-scoping: records whose tenant/agent do not match the (optional)
// filters are dropped so one caller cannot read another caller's session.
func fetchSessionRecords(ctx context.Context, store *evidence.Store, sessionID, tenant, agent string) ([]*evidence.Evidence, error) {
	records, err := store.ListBySessionID(ctx, sessionID)
	if err != nil {
		return nil, fmt.Errorf("querying session %s: %w", sessionID, err)
	}
	return scopeSessionRecords(records, tenant, agent), nil
}

// scopeSessionRecords is the shared scoping rule (session.ScopeRecords).
func scopeSessionRecords(records []*evidence.Evidence, tenant, agent string) []*evidence.Evidence {
	return talonsession.ScopeRecords(records, tenant, agent)
}

// derefEvidence copies a slice of evidence pointers into values (the shape the
// export path expects).
func derefEvidence(records []*evidence.Evidence) []evidence.Evidence {
	out := make([]evidence.Evidence, 0, len(records))
	for _, ev := range records {
		if ev != nil {
			out = append(out, *ev)
		}
	}
	return out
}

// auditVerifySession verifies the HMAC signature of every record in a session
// and prints a per-record + aggregate report. Returns a non-nil error (non-zero
// exit) if any record fails or the session is empty.
func auditVerifySession(ctx context.Context, store *evidence.Store, sessionID string, out io.Writer) error {
	records, err := fetchSessionRecords(ctx, store, sessionID, auditTenant, auditAgent)
	if err != nil {
		return err
	}
	if len(records) == 0 {
		return fmt.Errorf("no evidence records found for session %s", sessionID)
	}
	invalid := 0
	for _, ev := range records {
		valid := store.VerifyRecord(ev)
		mark := "✓"
		if !valid {
			mark = "✗"
			invalid++
		}
		fmt.Fprintf(out, "  %s %s | %s | %s\n", mark, ev.ID,
			ev.Timestamp.Format("2006-01-02 15:04:05"), formatMoney(ev.Execution.Currency, ev.Execution.Cost))
	}
	fmt.Fprintf(out, "\nSession %s: %d record(s), %d valid, %d invalid\n",
		sessionID, len(records), len(records)-invalid, invalid)
	if invalid > 0 {
		return fmt.Errorf("%d record(s) in session %s failed signature verification", invalid, sessionID)
	}
	return nil
}

// renderSessionSummary prints the caller-scoped session rollup produced by
// evidence.BuildSessionSummary.
func renderSessionSummary(w io.Writer, sum evidence.SessionSummary) {
	fmt.Fprintf(w, "Session %s\n", sum.SessionID)
	if sum.RecordCount == 0 {
		fmt.Fprintln(w, "  (no records)")
		return
	}
	renderSessionSummaryBody(w, sum)
}

// renderSessionSummaryBody prints the summary lines below the header — shared
// by `talon audit --session` and `talon session show` (#271) so the two
// commands can never describe the same session differently.
func renderSessionSummaryBody(w io.Writer, sum evidence.SessionSummary) {
	fmt.Fprintf(w, "  Tenant:    %s\n", sum.TenantID)
	if len(sum.AgentIDs) > 0 {
		fmt.Fprintf(w, "  Agent:     %s\n", strings.Join(sum.AgentIDs, ", "))
	}
	if sum.Client != "" || sum.SessionSource != "" {
		fmt.Fprintf(w, "  Source:    %s (%s)\n", sum.Client, sum.SessionSource)
	}
	fmt.Fprintf(w, "  Window:    %s → %s (%s)\n",
		sum.FirstSeen.Format(time.RFC3339), sum.LastSeen.Format(time.RFC3339),
		formatSessionDuration(sum.DurationMS))
	fmt.Fprintf(w, "  Requests:  %d LLM", sum.Requests)
	if sum.ToolCalls > 0 {
		fmt.Fprintf(w, " · %d tool calls", sum.ToolCalls)
	}
	fmt.Fprintf(w, " · %d records (%d allowed, %d denied, %d error)\n",
		sum.RecordCount, sum.Allowed, sum.Denied, sum.Errors)
	renderSessionReliability(w, sum)
	if len(sum.ProviderPath) > 0 {
		fmt.Fprintf(w, "  Path:      %s\n", strings.Join(sum.ProviderPath, " → "))
	}
	if len(sum.Providers) > 0 {
		fmt.Fprintf(w, "  Providers: %s\n", strings.Join(sum.Providers, ", "))
	}
	if len(sum.Models) > 0 {
		fmt.Fprintf(w, "  Models:    %s\n", strings.Join(sum.Models, ", "))
	}
	fmt.Fprintf(w, "  Tokens:    in %d / out %d / cache-read %d / cache-write %d\n",
		sum.InputTokens, sum.OutputTokens, sum.CacheReadTokens, sum.CacheWriteTokens)
	fmt.Fprintf(w, "  Cost:      %s\n", sessionCost(sum, sum.TotalCost))
	renderSessionDenials(w, sum)
	renderSessionInterventions(w, sum)
	renderSessionToolCalls(w, sum)
	if sum.LastFailure != nil {
		fmt.Fprintf(w, "  Failure:   [%s] %s", sum.LastFailure.At.Format(time.RFC3339), sum.LastFailure.Code)
		// Gateway deny reasons carry the machine-code prefix by convention;
		// the code is already printed, so strip it from the detail rather
		// than printing "code: code: detail" (#415). Renderer-side only —
		// --json keeps the raw reason, and the shared summary is not mutated.
		detail := strings.TrimSpace(strings.TrimPrefix(sum.LastFailure.Detail, sum.LastFailure.Code+":"))
		if detail != "" && detail != sum.LastFailure.Code {
			fmt.Fprintf(w, ": %s", detail)
		}
		fmt.Fprintln(w)
	}
	if sessionHasAgentBreakdown(sum) {
		fmt.Fprintln(w, "\n  Per-agent:")
		for i := range sum.Subagents {
			a := &sum.Subagents[i]
			id := a.AgentID
			if id == "" {
				id = "(unattributed)"
			}
			parent := ""
			if a.ParentAgentID != "" {
				parent = " ←" + a.ParentAgentID
			}
			fmt.Fprintf(w, "    %-24s%s  %d req  %s  (in %d / out %d)\n",
				id, parent, a.RecordCount, sessionAgentCost(sum, a.TotalCost), a.InputTokens, a.OutputTokens)
		}
	}
}

// renderSessionReliability prints the retry/fallback line when the session saw
// any reliability event.
func renderSessionReliability(w io.Writer, sum evidence.SessionSummary) {
	if sum.Retries == 0 && sum.FailedAttempts == 0 && sum.Fallbacks == 0 && sum.FailClosed == 0 {
		return
	}
	parts := []string{}
	if sum.Retries > 0 {
		parts = append(parts, fmt.Sprintf("retries %d", sum.Retries))
	}
	if sum.FailedAttempts > 0 {
		parts = append(parts, fmt.Sprintf("failed attempts %d", sum.FailedAttempts))
	}
	if sum.Fallbacks > 0 {
		parts = append(parts, fmt.Sprintf("fallbacks %d", sum.Fallbacks))
	}
	if sum.FailClosed > 0 {
		parts = append(parts, fmt.Sprintf("fail-closed %d", sum.FailClosed))
	}
	fmt.Fprintf(w, "  Reliability: %s\n", strings.Join(parts, " · "))
}

// renderSessionDenials prints denial counts bucketed by machine reason code,
// most frequent first (ties by code for a stable line).
func renderSessionDenials(w io.Writer, sum evidence.SessionSummary) {
	if len(sum.DeniedByReason) == 0 {
		return
	}
	codes := make([]string, 0, len(sum.DeniedByReason))
	for code := range sum.DeniedByReason {
		codes = append(codes, code)
	}
	sort.Slice(codes, func(i, j int) bool {
		if sum.DeniedByReason[codes[i]] != sum.DeniedByReason[codes[j]] {
			return sum.DeniedByReason[codes[i]] > sum.DeniedByReason[codes[j]]
		}
		return codes[i] < codes[j]
	})
	parts := make([]string, 0, len(codes))
	for _, code := range codes {
		parts = append(parts, fmt.Sprintf("%s ×%d", code, sum.DeniedByReason[code]))
	}
	fmt.Fprintf(w, "  Denials:   %s\n", strings.Join(parts, ", "))
}

// renderSessionInterventions prints the policy-intervention line: PII
// redactions, tool filtering, and legacy shadow violations (#442).
func renderSessionInterventions(w io.Writer, sum evidence.SessionSummary) {
	parts := []string{}
	if sum.PIIRedactions > 0 {
		p := fmt.Sprintf("PII redacted ×%d", sum.PIIRedactions)
		if len(sum.PIITypes) > 0 {
			p += " (" + strings.Join(sum.PIITypes, ", ") + ")"
		}
		parts = append(parts, p)
	} else if len(sum.PIITypes) > 0 {
		parts = append(parts, "PII detected ("+strings.Join(sum.PIITypes, ", ")+")")
	}
	if sum.ToolFilterEvents > 0 {
		p := fmt.Sprintf("tools filtered ×%d", sum.ToolFilterEvents)
		if len(sum.ToolsFiltered) > 0 {
			p += " (" + strings.Join(sum.ToolsFiltered, ", ") + ")"
		}
		parts = append(parts, p)
	}
	if sum.ShadowViolations > 0 {
		parts = append(parts, fmt.Sprintf("legacy shadow violations ×%d", sum.ShadowViolations))
	}
	if len(parts) == 0 {
		return
	}
	fmt.Fprintf(w, "  Interventions: %s\n", strings.Join(parts, " · "))
}

// renderSessionToolCalls prints the intercepted-MCP line. The count covers
// only calls Talon intercepted — local actions that bypass Talon are invisible
// by design and never implied.
func renderSessionToolCalls(w io.Writer, sum evidence.SessionSummary) {
	if sum.ToolCalls == 0 {
		return
	}
	allowed := sum.ToolCalls - sum.ToolCallsDenied - sum.ToolCallsFailed - sum.ToolCallsUnknown
	line := fmt.Sprintf("  Tool calls: %d intercepted (%d allowed", sum.ToolCalls, allowed)
	if sum.ToolCallsDenied > 0 {
		line += fmt.Sprintf(", %d denied", sum.ToolCallsDenied)
	}
	if sum.ToolCallsFailed > 0 {
		line += fmt.Sprintf(", %d failed upstream", sum.ToolCallsFailed)
	}
	if sum.ToolCallsUnknown > 0 {
		line += fmt.Sprintf(", %d outcome unknown", sum.ToolCallsUnknown)
	}
	line += ")"
	if len(sum.ToolNames) > 0 {
		line += " — " + strings.Join(sum.ToolNames, ", ")
	}
	fmt.Fprintln(w, line)
}

// sessionAgentCost is one agent's part of a session. The summary counts
// currencies for the session, so the part has a known one only when every
// record has the same.
func sessionAgentCost(sum evidence.SessionSummary, amount float64) string {
	if amount != 0 && (!sum.CostComparable || sum.Currencies[""] > 0) {
		return formatCost(amount) + " (currency not known per agent)"
	}
	return formatMoney(sum.Currency, amount)
}

// sessionCost renders an amount summed over a session. Records of two
// currencies have no sum, and a sum that includes records without a currency
// says how many.
func sessionCost(sum evidence.SessionSummary, amount float64) string {
	if !sum.CostComparable {
		codes := make([]string, 0, len(sum.Currencies))
		for c := range sum.Currencies {
			if c != "" {
				codes = append(codes, c)
			}
		}
		slices.Sort(codes)
		return "no single sum: records in " + strings.Join(codes, " and ")
	}
	s := formatMoney(sum.Currency, amount)
	switch n := sum.Currencies[""]; {
	case sum.Currency == "" || n == 0:
		return s
	case n == 1:
		return s + ", of which 1 record has no currency"
	default:
		return fmt.Sprintf("%s, of which %d records have no currency", s, n)
	}
}

// formatSessionDuration renders the observed window compactly (e.g. "4m12s");
// sub-second windows render as "<1s" so a one-record session isn't "0s".
func formatSessionDuration(ms int64) string {
	if ms <= 0 {
		return "single record"
	}
	if ms < 1000 {
		return "<1s"
	}
	d := time.Duration(ms) * time.Millisecond
	return d.Round(time.Second).String()
}

// sessionHasAgentBreakdown reports whether the per-agent table adds information
// beyond the session totals (more than one agent, or a single named subagent).
func sessionHasAgentBreakdown(sum evidence.SessionSummary) bool {
	if len(sum.Subagents) > 1 {
		return true
	}
	return len(sum.Subagents) == 1 && sum.Subagents[0].AgentID != "" &&
		(len(sum.AgentIDs) != 1 || sum.Subagents[0].AgentID != sum.AgentIDs[0])
}

// renderSessionRecords prints a compact per-record line list for a session
// (newest first, as returned by ListBySessionID).
func renderSessionRecords(w io.Writer, records []*evidence.Evidence) {
	fmt.Fprintf(w, "Records (%d, newest first):\n", len(records))
	for _, ev := range records {
		o := evidence.OutcomeOf(ev)
		status := decisionMark(ev.PolicyDecision.Allowed, &o)
		errMark := ""
		if ev.Execution.Error != "" {
			errMark = " [ERROR]"
		}
		agent := ""
		if ev.Orchestration != nil && ev.Orchestration.AgentID != "" {
			agent = " | agent=" + ev.Orchestration.AgentID
		}
		fmt.Fprintf(w, "  %s %s | %s | %s | %s | %dms%s%s\n",
			status, ev.ID, ev.Timestamp.Format("2006-01-02 15:04:05"),
			ev.Execution.ModelUsed, evidenceCost(ev),
			ev.Execution.DurationMS, agent, errMark)
	}
}

func toExportRecords(list []evidence.Evidence) []evidence.ExportRecord {
	records := make([]evidence.ExportRecord, 0, len(list))
	for i := range list {
		records = append(records, evidence.ToExportRecord(&list[i]))
	}
	return records
}

func resolveExportOutput(cmd *cobra.Command, outputFile string) (io.Writer, func(), error) {
	if outputFile == "" {
		return cmd.OutOrStdout(), nil, nil
	}
	f, err := os.Create(outputFile)
	if err != nil {
		return nil, nil, fmt.Errorf("creating output file: %w", err)
	}
	return f, func() { _ = f.Close() }, nil
}

func renderAuditExportCSV(w io.Writer, records []evidence.ExportRecord) error {
	writer := csv.NewWriter(w)
	header := []string{
		"id", "session_id", "timestamp", "tenant_id", "agent_id", "invocation_type", "allowed", "policy_action", "cost", "model_used", "provider", "input_tokens", "output_tokens", "duration_ms", "has_error",
		"input_tier", "output_tier", "pii_detected", "pii_redacted", "policy_reasons", "tools_called", "input_hash", "output_hash",
		"observation_mode_override", "shadow_violation_types",
		"cache_hit", "cache_entry_id", "cost_saved",
		"upstream_auth_mode", "upstream_key_source", "upstream_key_fingerprint", "gateway_annotations",
		"primary_explanation_code", "primary_explanation_reason", "primary_version_identity",
		"flow_destinations", "flow_regions", "flow_entity_types",
	}
	if err := writer.Write(header); err != nil {
		return err
	}
	for i := range records {
		r := &records[i]
		row := []string{
			r.ID,
			r.SessionID,
			r.Timestamp.Format(time.RFC3339),
			r.TenantID,
			r.AgentID,
			r.InvocationType,
			strconv.FormatBool(r.Allowed),
			r.PolicyAction,
			formatCostNumeric(r.Cost),
			r.ModelUsed,
			r.Provider,
			strconv.Itoa(r.InputTokens),
			strconv.Itoa(r.OutputTokens),
			strconv.FormatInt(r.DurationMS, 10),
			strconv.FormatBool(r.HasError),
			strconv.Itoa(r.InputTier),
			strconv.Itoa(r.OutputTier),
			r.PIIDetectedCSV(),
			strconv.FormatBool(r.PIIRedacted),
			r.PolicyReasonsCSV(),
			r.ToolsCalledCSV(),
			r.InputHash,
			r.OutputHash,
			strconv.FormatBool(r.ObservationModeOverride),
			r.ShadowViolationTypesCSV(),
			strconv.FormatBool(r.CacheHit),
			r.CacheEntryID,
			formatCostNumeric(r.CostSaved),
			r.UpstreamAuthMode,
			r.UpstreamKeySource,
			r.UpstreamKeyFingerprint,
			r.GatewayAnnotationsCSV(),
			r.PrimaryExplanationCode,
			r.PrimaryExplanationReason,
			r.PrimaryVersionIdentity,
			r.FlowDestinationsCSV(),
			r.FlowRegionsCSV(),
			r.FlowEntityTypesCSV(),
		}
		if err := writer.Write(row); err != nil {
			return err
		}
	}
	writer.Flush()
	return writer.Error()
}

func renderAuditExportJSONWrapped(w io.Writer, records []evidence.ExportRecord) error {
	envelope := evidence.ExportEnvelope{
		ExportMetadata: evidence.ExportMetadata{
			GeneratedAt:  time.Now().UTC(),
			TalonVersion: resolvedVersion(),
			Filter: evidence.ExportFilter{
				From:   auditFrom,
				To:     auditTo,
				Tenant: auditTenant,
				Agent:  auditAgent,
			},
			TotalRecords: len(records),
		},
		Records: records,
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(envelope)
}

func renderAuditExportSignedJSON(w io.Writer, records []evidence.Evidence) error {
	envelope := evidence.SignedExportEnvelope{
		ExportMetadata: evidence.ExportMetadata{
			GeneratedAt:  time.Now().UTC(),
			TalonVersion: resolvedVersion(),
			Filter: evidence.ExportFilter{
				From:   auditFrom,
				To:     auditTo,
				Tenant: auditTenant,
				Agent:  auditAgent,
			},
			TotalRecords: len(records),
			Algorithm:    evidence.SignedExportAlgorithm,
			Signed:       true,
		},
		Records: records,
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(envelope)
}

func renderAuditExportSignedNDJSON(w io.Writer, records []evidence.Evidence) error {
	enc := json.NewEncoder(w)
	for i := range records {
		if err := enc.Encode(&records[i]); err != nil {
			return fmt.Errorf("encoding record %s: %w", records[i].ID, err)
		}
	}
	return nil
}

func renderAuditExportNDJSON(w io.Writer, records []evidence.ExportRecord) error {
	enc := json.NewEncoder(w)
	for i := range records {
		if err := enc.Encode(&records[i]); err != nil {
			return fmt.Errorf("encoding record %s: %w", records[i].ID, err)
		}
	}
	return nil
}

func renderAuditExportHTML(w io.Writer, records []evidence.ExportRecord) error {
	const exportTpl = `<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <title>Talon Audit Export</title>
  <style>
    body{font-family:ui-sans-serif,-apple-system,Segoe UI,sans-serif;margin:24px;color:#111}
    table{border-collapse:collapse;width:100%}
    th,td{border:1px solid #ddd;padding:8px;font-size:13px}
    th{background:#f4f4f4}
    code{background:#f5f5f5;padding:1px 4px;border-radius:3px}
    .meta{color:#555}
  </style>
</head>
<body>
  <h1>Talon Audit Export</h1>
  <p class="meta">Generated: {{ .Generated }} | Records: {{ .RecordCount }}</p>
  <table>
    <thead>
      <tr>
        <th>ID</th>
        <th>Timestamp</th>
        <th>Tenant</th>
        <th>Agent</th>
        <th>Allowed</th>
        <th>Cost</th>
        <th>Model</th>
        <th>Duration(ms)</th>
      </tr>
    </thead>
    <tbody>
      {{- range .Rows }}
      <tr>
        <td><code>{{ .ID }}</code></td>
        <td>{{ .Timestamp }}</td>
        <td>{{ .TenantID }}</td>
        <td>{{ .AgentID }}</td>
        <td>{{ .Allowed }}</td>
        <td>{{ .Cost }}</td>
        <td>{{ .ModelUsed }}</td>
        <td>{{ .DurationMS }}</td>
      </tr>
      {{- end }}
    </tbody>
  </table>
</body>
</html>`

	type row struct {
		ID         string
		Timestamp  string
		TenantID   string
		AgentID    string
		Allowed    bool
		Cost       string
		ModelUsed  string
		DurationMS int64
	}
	type viewData struct {
		Generated   string
		RecordCount int
		Rows        []row
	}

	rows := make([]row, 0, len(records))
	for i := range records {
		r := records[i]
		rows = append(rows, row{
			ID:         r.ID,
			Timestamp:  r.Timestamp.Format(time.RFC3339),
			TenantID:   r.TenantID,
			AgentID:    r.AgentID,
			Allowed:    r.Allowed,
			Cost:       recordedCost(r.EconomicFacts(), r.Currency, r.Cost, formatCostNumeric(r.Cost)),
			ModelUsed:  r.ModelUsed,
			DurationMS: r.DurationMS,
		})
	}

	tpl, err := template.New("audit_export").Parse(exportTpl)
	if err != nil {
		return fmt.Errorf("parsing audit export html template: %w", err)
	}

	data := viewData{
		Generated:   time.Now().UTC().Format(time.RFC3339),
		RecordCount: len(records),
		Rows:        rows,
	}
	if err := tpl.Execute(w, data); err != nil {
		return fmt.Errorf("rendering audit export html: %w", err)
	}
	return nil
}

// renderAuditList writes evidence index lines to w (testable).
func renderAuditList(w io.Writer, index []evidence.Index) {
	fmt.Fprintf(w, "Evidence Records (showing %d):\n\n", len(index))
	for i := range index {
		entry := &index[i]
		status := decisionMark(entry.Allowed, entry.Outcome)
		errorMark := ""
		if entry.HasError {
			errorMark = " [ERROR]"
		}
		cacheMark := ""
		if entry.CacheHit {
			cacheMark = " [CACHE]"
		}
		explanationMark := ""
		if entry.PrimaryExplanationCode != "" {
			explanationMark = " [" + entry.PrimaryExplanationCode + "]"
		}
		fmt.Fprintf(w, "  %s %s | %s | %s/%s | %s | %s | %dms%s%s%s\n",
			status,
			entry.ID,
			entry.Timestamp.Format("2006-01-02 15:04:05"),
			entry.TenantID,
			entry.AgentID,
			entry.ModelUsed,
			formatMoney(entry.Currency, entry.Cost),
			entry.DurationMS,
			errorMark,
			cacheMark,
			explanationMark,
		)
	}
}

// renderResponseScan prints the response-side PII control facts (#476) so an
// operator reading `audit show` can tell a post-delivery observation from a
// preventive redact/block at a glance, and an incomplete scan from a clean
// one. Nothing is printed for records without a response scan.
func renderResponseScan(w io.Writer, ev *evidence.Evidence) {
	rs := ev.Classification.ResponseScan
	if rs == nil {
		return
	}
	outTypes := strings.Join(ev.Classification.OutputPIITypes, ", ")
	if outTypes == "" {
		outTypes = "(none)"
	}
	var enforcement string
	switch rs.Enforcement {
	case evidence.ResponseScanEnforcementPostDelivery:
		enforcement = "observed after delivery (not preventive)"
	case evidence.ResponseScanEnforcementObservation:
		enforcement = "observed, response unchanged (not preventive)"
	default:
		enforcement = rs.Enforcement
	}
	line := fmt.Sprintf("Response Scan: action=%s | %s | %s", rs.Action, enforcement, rs.Status)
	if rs.IncompleteReason != "" {
		line += " (" + rs.IncompleteReason + ")"
	}
	if rs.CaptureLimit > 0 {
		line += fmt.Sprintf(" | observed %d of max %d bytes", rs.BytesObserved, rs.CaptureLimit)
	}
	fmt.Fprintln(w, line)
	fmt.Fprintf(w, "Output PII:    %s\n", outTypes)
}

// renderVerifyResult writes verify outcome and optional compact summary to w (testable).
func columnMismatch(ev *evidence.Evidence) string {
	if ev == nil {
		return ""
	}
	return ev.ColumnMismatch()
}

func renderVerifyResult(w io.Writer, evidenceID string, valid bool, ev *evidence.Evidence) {
	if valid {
		fmt.Fprintf(w, "\u2713 Evidence %s: signature VALID (HMAC-SHA256 intact)\n", evidenceID)
	} else if c := columnMismatch(ev); c != "" {
		fmt.Fprintf(w, "\u2717 Evidence %s: INVALID — stored column(s) %s differ from the signed record (the row was changed after signing)\n", evidenceID, c)
		fmt.Fprintln(w, "(record contents shown for reference only — do not trust)")
	} else {
		fmt.Fprintf(w, "\u2717 Evidence %s: signature INVALID — record may have been tampered\n", evidenceID)
		if ev != nil {
			fmt.Fprintln(w, "(record contents shown for reference only — do not trust)")
		}
	}
	if ev != nil {
		piiStr := strings.Join(ev.Classification.PIIDetected, ", ")
		if piiStr == "" {
			piiStr = "(none)"
		}
		policyStatus := "ALLOWED"
		if !ev.PolicyDecision.Allowed {
			policyStatus = "DENIED"
		}
		fmt.Fprintf(w, "%s | %s/%s | %s | %s | %dms\n",
			ev.Timestamp.Format(time.RFC3339),
			ev.TenantID,
			ev.AgentID,
			ev.Execution.ModelUsed,
			evidenceCost(ev),
			ev.Execution.DurationMS,
		)
		fmt.Fprintf(w, "Policy: %s | Tier: %d→%d | PII: %s | Redacted: %t\n",
			policyStatus,
			ev.Classification.InputTier,
			ev.Classification.OutputTier,
			piiStr,
			ev.Classification.PIIRedacted,
		)
	}
}

func renderVerifyFileReport(w io.Writer, path string, report evidence.FileVerifyReport) {
	fmt.Fprintf(w, "File: %s\n", path)
	fmt.Fprintf(w, "Total records: %d\n", report.Total)
	fmt.Fprintf(w, "Valid records: %d\n", report.Valid)
	fmt.Fprintf(w, "Invalid records: %d\n", report.Invalid)
	fmt.Fprintf(w, "Missing signature: %d\n", report.MissingSignature)
	fmt.Fprintf(w, "Could not parse: %d\n", report.Unparseable)
	fmt.Fprintf(w, "Unsupported: %d\n", report.Unsupported)
	if report.Hint != "" {
		fmt.Fprintf(w, "Hint: %s\n", report.Hint)
	}
	if len(report.Records) == 0 {
		return
	}
	fmt.Fprintln(w, "Record results:")
	for i := range report.Records {
		rec := report.Records[i]
		id := rec.ID
		if id == "" {
			id = "(unknown)"
		}
		detail := rec.Detail
		if detail == "" {
			detail = "-"
		}
		fmt.Fprintf(w, "  - %s: %s (%s)\n", id, rec.Status, detail)
	}
}

// renderAuditShow writes a full evidence record (Layer 3) to w. HMAC status is shown prominently.
//
//nolint:gocyclo // display logic for all evidence fields including cache, tool gov, memory
func renderAuditShow(w io.Writer, ev *evidence.Evidence, valid bool) {
	const sep = "─────────────────────────────────────────────────────"
	fmt.Fprintf(w, "Evidence: %s\n", ev.ID)
	fmt.Fprintln(w, sep)
	fmt.Fprintf(w, "Timestamp:       %s\n", ev.Timestamp.Format(time.RFC3339))
	fmt.Fprintf(w, "Tenant / Agent:  %s / %s\n", ev.TenantID, ev.AgentID)
	fmt.Fprintf(w, "Invocation:      %s\n", ev.InvocationType)
	if valid {
		fmt.Fprintf(w, "HMAC Signature:  ✓ VALID\n")
	} else {
		fmt.Fprintf(w, "HMAC Signature:  ✗ INVALID (tampered)\n")
	}
	fmt.Fprintln(w, "Policy Decision")
	fmt.Fprintf(w, "Allowed:       %t\n", ev.PolicyDecision.Allowed)
	fmt.Fprintf(w, "Action:        %s\n", ev.PolicyDecision.Action)
	if ev.PolicyDecision.PolicyVersion != "" {
		fmt.Fprintf(w, "Policy Ver:    %s\n", ev.PolicyDecision.PolicyVersion)
	}
	if !ev.PolicyDecision.Allowed && len(ev.PolicyDecision.Reasons) > 0 {
		for _, r := range ev.PolicyDecision.Reasons {
			fmt.Fprintf(w, "  Reason:      %s\n", r)
		}
	}
	renderActionLifecycle(w, ev)
	fmt.Fprintln(w, "Classification")
	fmt.Fprintf(w, "Input Tier:    %d\n", ev.Classification.InputTier)
	fmt.Fprintf(w, "Output Tier:   %d\n", ev.Classification.OutputTier)
	piiStr := strings.Join(ev.Classification.PIIDetected, ", ")
	if piiStr == "" {
		piiStr = "(none)"
	}
	fmt.Fprintf(w, "PII Detected:  %s\n", piiStr)
	// Input-path redaction only: the gateway/runner records whether the request
	// was masked before egress (InputPIIRedacted). There is no output-redaction
	// flag, so we do not print a misleading output= value (#307).
	fmt.Fprintf(w, "PII Redacted:  input=%t\n", ev.Classification.InputPIIRedacted)
	renderResponseScan(w, ev)
	fmt.Fprintln(w, "Execution")
	modelLine := ev.Execution.ModelUsed
	if original := ev.Execution.OriginalModel; original != "" && original != modelLine {
		modelLine += " (requested: " + original + ")"
	}
	fmt.Fprintf(w, "Model:         %s\n", modelLine)
	fmt.Fprintf(w, "Cost:          %s\n", evidenceCost(ev))
	fmt.Fprintf(w, "Duration:      %dms\n", ev.Execution.DurationMS)
	tokensLine := fmt.Sprintf("in=%d out=%d", ev.Execution.Tokens.Input, ev.Execution.Tokens.Output)
	if ev.Execution.Tokens.CacheRead > 0 || ev.Execution.Tokens.CacheWrite > 0 {
		tokensLine += fmt.Sprintf(" cache_read=%d cache_write=%d",
			ev.Execution.Tokens.CacheRead, ev.Execution.Tokens.CacheWrite)
	}
	fmt.Fprintf(w, "Tokens:        %s\n", tokensLine)
	if ev.Execution.PricingBasis != "" {
		fmt.Fprintf(w, "Pricing Basis: %s\n", ev.Execution.PricingBasis)
	}
	toolsStr := strings.Join(ev.Execution.ToolsCalled, ", ")
	if toolsStr == "" {
		toolsStr = "(none)"
	}
	fmt.Fprintf(w, "Tools Called:  %s\n", toolsStr)
	if ev.ToolGovernance != nil {
		fmt.Fprintln(w, "Tool Governance (gateway)")
		req := strings.Join(ev.ToolGovernance.ToolsRequested, ", ")
		if req == "" {
			req = "(none)"
		}
		filt := strings.Join(ev.ToolGovernance.ToolsFiltered, ", ")
		if filt == "" {
			filt = "(none)"
		}
		fwd := strings.Join(ev.ToolGovernance.ToolsForwarded, ", ")
		if fwd == "" {
			fwd = "(none)"
		}
		fmt.Fprintf(w, "  Requested:  %s\n", req)
		fmt.Fprintf(w, "  Filtered:   %s\n", filt)
		fmt.Fprintf(w, "  Forwarded:  %s\n", fwd)
	}
	if rd := ev.RoutingDecision; rd != nil && (rd.SelectedProvider != "" || len(rd.RejectedCandidates) > 0) {
		fmt.Fprintln(w, "Routing Decision (sovereignty-aware)")
		if rd.SelectedProvider != "" {
			fmt.Fprintf(w, "  Selected:   %s / %s\n", rd.SelectedProvider, rd.SelectedModel)
		}
		// Group by provider so a provider rejected under several policy rules
		// prints once with its reasons as sub-bullets — a single provider was
		// refused, not dispatched twice. Preserve first-seen provider order.
		order := make([]string, 0, len(rd.RejectedCandidates))
		reasons := make(map[string][]string)
		for _, rc := range rd.RejectedCandidates {
			if _, seen := reasons[rc.ProviderID]; !seen {
				order = append(order, rc.ProviderID)
			}
			reasons[rc.ProviderID] = append(reasons[rc.ProviderID], rc.Reason)
		}
		for _, provider := range order {
			rs := reasons[provider]
			if len(rs) == 1 {
				fmt.Fprintf(w, "  Rejected:   %s (%s)\n", provider, rs[0])
				continue
			}
			fmt.Fprintf(w, "  Rejected:   %s\n", provider)
			for _, r := range rs {
				fmt.Fprintf(w, "                • %s\n", r)
			}
		}
	}
	if ev.UpstreamAuthMode != "" || ev.UpstreamKeySource != "" || ev.UpstreamKeyFingerprint != "" {
		fmt.Fprintln(w, "Upstream Auth")
		fmt.Fprintf(w, "  Mode:        %s\n", ev.UpstreamAuthMode)
		fmt.Fprintf(w, "  Key Source:  %s\n", ev.UpstreamKeySource)
		fmt.Fprintf(w, "  Key FP:      %s\n", ev.UpstreamKeyFingerprint)
	}
	if len(ev.GatewayAnnotations) > 0 {
		fmt.Fprintf(w, "Gateway Annotations: %s\n", strings.Join(ev.GatewayAnnotations, ", "))
	}
	if wi := ev.WorkloadIdentity; wi != nil {
		fmt.Fprintf(w, "Workload Identity: %s", wi.Status)
		if wi.Runtime != "" {
			fmt.Fprintf(w, " | runtime=%s", wi.Runtime)
		}
		if wi.Subject != "" {
			fmt.Fprintf(w, " | subject=%s", wi.Subject)
		}
		if wi.Issuer != "" {
			fmt.Fprintf(w, " | issuer=%s", wi.Issuer)
		}
		if wi.AuthMethod != "" {
			fmt.Fprintf(w, " | method=%s", wi.AuthMethod)
		}
		if wi.Binding != "" {
			fmt.Fprintf(w, " | binding=%s", wi.Binding)
		}
		if wi.FailureCode != "" {
			fmt.Fprintf(w, " | failure=%s", wi.FailureCode)
		}
		fmt.Fprintln(w)
	}
	if e := ev.Enforcement; e != nil {
		fmt.Fprintf(w, "Enforcement: %s | mechanism=%s | boundary=%s | decided_by=%s", e.Provenance, e.Mechanism, e.Boundary, e.DecisionAuthority)
		if e.DecisionReturnedVia != "" {
			fmt.Fprintf(w, " | decision_returned_via=%s", e.DecisionReturnedVia)
		}
		if r := e.Runtime; r != nil {
			fmt.Fprintf(w, " | runtime=%s", r.Type)
			if r.ID != "" {
				fmt.Fprintf(w, "(%s)", r.ID)
			}
			if r.PolicyRef != "" {
				fmt.Fprintf(w, " | runtime_policy=%s", r.PolicyRef)
			}
			if r.Reference != "" {
				fmt.Fprintf(w, " | runtime_ref=%s", r.Reference)
			}
		}
		if rc := e.Receipt; rc != nil {
			fmt.Fprintf(w, " | receipt=%s verified=%t", rc.Kind, rc.Verified)
		}
		fmt.Fprintln(w)
	} else if ev.InvocationType == "gateway" || ev.InvocationType == "gateway_count_tokens" {
		fmt.Fprintln(w, "Enforcement: talon_enforced | mechanism=intercept | boundary=talon | decided_by=talon (default)")
	}
	if o := ev.Orchestration; o != nil {
		fmt.Fprintln(w, "Orchestration (client-asserted)")
		if o.AgentID != "" {
			fmt.Fprintf(w, "  Agent:       %s\n", o.AgentID)
		}
		if o.ParentAgentID != "" {
			fmt.Fprintf(w, "  Parent:      %s\n", o.ParentAgentID)
		}
		if o.Client != "" {
			fmt.Fprintf(w, "  Client:      %s\n", o.Client)
		}
		fmt.Fprintf(w, "  Session Src: %s\n", o.SessionSource)
		fmt.Fprintf(w, "  Provenance:  %s\n", o.Provenance)
	}
	if ev.CacheHit {
		fmt.Fprintln(w, "Cache")
		fmt.Fprintf(w, "  Hit:         true\n")
		fmt.Fprintf(w, "  Entry ID:    %s\n", ev.CacheEntryID)
		fmt.Fprintf(w, "  Similarity:  %.2f\n", ev.CacheSimilarity)
		fmt.Fprintf(w, "  Cost Saved:  %s\n", formatMoney(ev.Execution.Currency, ev.CostSaved))
	}
	if ev.Execution.MemoryTokens > 0 {
		fmt.Fprintf(w, "Memory Tokens: %d (injected into prompt)\n", ev.Execution.MemoryTokens)
	}
	if len(ev.MemoryReads) > 0 {
		fmt.Fprintln(w, "Memory Reads (injected into prompt)")
		for _, r := range ev.MemoryReads {
			fmt.Fprintf(w, "  Entry: %s  TrustScore: %d\n", r.EntryID, r.TrustScore)
		}
	}
	if ev.DataFlow != nil && len(ev.DataFlow.Items) > 0 {
		fmt.Fprintln(w, "Data Flow")
		if ev.DataFlow.Detector != "" {
			fmt.Fprintf(w, "  Detector:    %s\n", ev.DataFlow.Detector)
		}
		for i := range ev.DataFlow.Items {
			item := &ev.DataFlow.Items[i]
			dest := item.Destination.Kind + ":" + item.Destination.Name
			if item.Destination.Model != "" {
				dest += " model=" + item.Destination.Model
			}
			if item.Destination.Region != "" {
				dest += " region=" + item.Destination.Region
			}
			types := strings.Join(item.EntityTypes, ", ")
			if types == "" {
				types = "no classified data"
			}
			fmt.Fprintf(w, "  %s -> %s | %s | tier %d | %s\n",
				item.Source, dest, item.Disposition, item.Tier, types)
		}
	}
	fmt.Fprintln(w, "Audit Trail")
	fmt.Fprintf(w, "Input Hash:    %s\n", ev.AuditTrail.InputHash)
	fmt.Fprintf(w, "Output Hash:   %s\n", ev.AuditTrail.OutputHash)
	fmt.Fprintln(w, "Compliance")
	fmt.Fprintf(w, "Frameworks:    %s\n", strings.Join(ev.Compliance.Frameworks, ", "))
	fmt.Fprintf(w, "Data Residency: %s\n", ev.Compliance.DataLocation)
	if len(ev.Explanations) > 0 {
		fmt.Fprintln(w, "Explanations")
		for i := range ev.Explanations {
			ex := ev.Explanations[i]
			fmt.Fprintf(w, "  [%d] %s | %s | %s\n", i+1, ex.Code, ex.Decision, ex.Reason)
			if ex.Stage != "" {
				fmt.Fprintf(w, "      Stage: %s\n", ex.Stage)
			}
			if ex.Trigger != "" {
				fmt.Fprintf(w, "      Trigger: %s\n", ex.Trigger)
			}
			if ex.Fix != "" {
				fmt.Fprintf(w, "      Fix: %s\n", ex.Fix)
			}
			if ex.PolicyRef != "" {
				fmt.Fprintf(w, "      Policy Ref: %s\n", ex.PolicyRef)
			}
			if ex.VersionIdentity != "" {
				fmt.Fprintf(w, "      Version: %s\n", ex.VersionIdentity)
			}
		}
	}
	fmt.Fprintln(w, sep)
}

func auditVerifyOperationLifecycle(ctx context.Context, store *evidence.Store, operationID, tenant, agent string, out io.Writer) error {
	// A read command neither creates nor migrates the action tables (#723):
	// it reads them when they hold every column the lookup reads.
	reader := action.NewReader(store.DB())
	schema, err := reader.Schema(ctx)
	if err != nil {
		return fmt.Errorf("reading the action schema: %w", err)
	}
	switch schema.State {
	case action.SchemaAbsent:
		return fmt.Errorf("no operation with operation_id %q", operationID)
	case action.SchemaIncomplete:
		return errStoreNeedsUpgrade
	}
	op, err := selectOperation(ctx, reader, operationID, tenant, agent)
	if err != nil {
		return err
	}
	records, err := store.ListByCorrelationID(ctx, op.Ref)
	if err != nil {
		return fmt.Errorf("listing lifecycle records: %w", err)
	}
	// One signature check per record, shared by the verifier and the lines.
	sigs := map[string]bool{}
	verify := func(r *evidence.Evidence) bool {
		ok, seen := sigs[r.ID]
		if !seen {
			ok = store.VerifyRecord(r)
			sigs[r.ID] = ok
		}
		return ok
	}
	f := action.VerifyLifecycle(records, verify)
	fmt.Fprintf(out, "Operation %s (%s/%s, action %s, ref %s)\n", op.OperationID, op.TenantID, op.AgentID, op.Action, op.Ref)
	// The investigation (#577) reads the same records and finding: what was
	// decided, by which rule, who reviewed, claim and dispatch, the
	// destination's answer, and the next step.
	renderInvestigation(out, action.Investigate(records, f, false, action.DiscloseInstallation, time.Now()))
	fmt.Fprintf(out, "  Stored status: %s | attempts: %d | digest: %s\n", op.Status, op.AttemptCount, op.Digest)
	for _, r := range records {
		if r.ActionLifecycle != nil {
			renderLifecycleRecord(out, r, verify(r))
		}
	}
	fmt.Fprintf(out, "Lifecycle: %s\n", strings.ToUpper(f.Verdict))
	for _, d := range f.Details {
		fmt.Fprintf(out, "  - %s\n", d)
	}
	if f.Verdict == action.LifecycleInvalid {
		return fmt.Errorf("lifecycle verification failed for operation %s", operationID)
	}
	return nil
}

// selectOperation resolves an external operation id, unique per tenant and
// use case: --tenant and --agent narrow it when it is not unique.
func selectOperation(ctx context.Context, reader *action.Reader, operationID, tenant, agent string) (*action.Operation, error) {
	ops, err := reader.FindByOperationID(ctx, operationID)
	if err != nil {
		return nil, fmt.Errorf("looking up operation: %w", err)
	}
	filtered := ops[:0]
	for _, op := range ops {
		if (tenant == "" || op.TenantID == tenant) && (agent == "" || op.AgentID == agent) {
			filtered = append(filtered, op)
		}
	}
	switch {
	case len(filtered) == 0:
		return nil, fmt.Errorf("no operation with operation_id %q", operationID)
	case len(filtered) > 1:
		names := make([]string, 0, len(filtered))
		for _, op := range filtered {
			names = append(names, op.TenantID+"/"+op.AgentID)
		}
		sort.Strings(names)
		return nil, fmt.Errorf("operation_id %q exists in %d use cases (%s); pass --tenant and --agent", operationID, len(filtered), strings.Join(names, ", "))
	}
	return filtered[0], nil
}

// renderLifecycleRecord prints one lifecycle record line (never raw
// arguments: only identities, statuses and observation facts).
func renderLifecycleRecord(out io.Writer, r *evidence.Evidence, sigOK bool) {
	l := r.ActionLifecycle
	mark := "✓"
	if !sigOK {
		mark = "✗"
	}
	extra := ""
	switch l.Event {
	case evidence.ActionEventApprovalDecided:
		extra = fmt.Sprintf(" approval=%s by %s (%s)", l.ApprovalStatus, l.ReviewerPrincipal, l.ReviewerGroup)
	case evidence.ActionEventAttemptClaimed, evidence.ActionEventAttemptArmed:
		extra = fmt.Sprintf(" attempt=%s#%d", l.AttemptID, l.AttemptOrdinal)
	case evidence.ActionEventAttemptCompleted:
		extra = fmt.Sprintf(" attempt=%s#%d status=%s result=%s request_written=%t response_observed=%t", l.AttemptID, l.AttemptOrdinal, l.AttemptStatus, l.ResultProvenance, l.RequestWritten, l.ResponseObserved)
		if l.HTTPStatus > 0 {
			extra += fmt.Sprintf(" http=%d", l.HTTPStatus)
		}
	case evidence.ActionEventAuthorizationRefused, evidence.ActionEventOperationConflict:
		extra = " code=" + l.RefusalCode
	}
	fmt.Fprintf(out, "  %s #%d %-24s %s op_status=%s%s\n", mark, l.Sequence, l.Event, r.ID, l.OperationStatus, extra)
}

// renderRuntimeReport is the operator walkthrough of one external-runtime
// reference (an OpenShell sandbox): what happened, who asked, which policy
// decided, what was prevented, what happened downstream, and whether the
// claim verifies. It renders ONLY what the records carry, in deterministic
// order (oldest first within each section), keeps Talon-observed records
// and imported external assertions in separate sections, and never prints
// credentials or payload values.
//
//nolint:gocyclo // one report over several record classes; the branches are its sections
func renderRuntimeReport(w io.Writer, store *evidence.Store, records []*evidence.Evidence) {
	// Oldest first for narrative order.
	ordered := make([]*evidence.Evidence, 0, len(records))
	for i := len(records) - 1; i >= 0; i-- {
		ordered = append(ordered, records[i])
	}
	verified := 0
	verify := func(ev *evidence.Evidence) string {
		if store != nil && store.VerifyRecord(ev) {
			verified++
			return "verified"
		}
		return "UNVERIFIED"
	}
	// Identity: the first Talon-observed record that carries a verified identity.
	fmt.Fprintln(w, "IDENTITY")
	identity := false
	for _, ev := range ordered {
		if wi := ev.WorkloadIdentity; wi != nil && wi.Status == evidence.WorkloadIdentityVerified && (ev.Enforcement == nil || ev.Enforcement.Provenance != evidence.ProvenanceExternalAsserted) {
			fmt.Fprintf(w, "  runtime=%s issuer=%s subject=%s auth=%s (verified by Talon)\n", wi.Runtime, wi.Issuer, wi.Subject, wi.AuthMethod)
			fmt.Fprintf(w, "  tenant=%s use_case=%s\n", ev.TenantID, ev.AgentID)
			identity = true
			break
		}
	}
	if !identity {
		fmt.Fprintln(w, "  no Talon-verified identity record in this page")
	}

	// Model requests: decision + settlement(s) per correlation id.
	type modelExchange struct {
		decision    *evidence.Evidence
		settlements []*evidence.Evidence
	}
	exchanges := map[string]*modelExchange{}
	var order []string
	var actions map[string][]*evidence.Evidence
	var actionOrder []string
	var external []*evidence.Evidence
	for _, ev := range ordered {
		switch {
		case ev.Enforcement != nil && ev.Enforcement.Provenance == evidence.ProvenanceExternalAsserted:
			external = append(external, ev)
		case ev.InvocationType == "gateway" || ev.InvocationType == "gateway_count_tokens":
			x, ok := exchanges[ev.CorrelationID]
			if !ok {
				x = &modelExchange{}
				exchanges[ev.CorrelationID] = x
				order = append(order, ev.CorrelationID)
			}
			x.decision = ev
		case ev.InvocationType == "gateway_response":
			x, ok := exchanges[ev.CorrelationID]
			if !ok {
				x = &modelExchange{}
				exchanges[ev.CorrelationID] = x
				order = append(order, ev.CorrelationID)
			}
			x.settlements = append(x.settlements, ev)
		case ev.ActionLifecycle != nil:
			if actions == nil {
				actions = map[string][]*evidence.Evidence{}
			}
			key := ev.ActionLifecycle.OperationID
			if _, ok := actions[key]; !ok {
				actionOrder = append(actionOrder, key)
			}
			actions[key] = append(actions[key], ev)
		}
	}
	fmt.Fprintf(w, "\nMODEL REQUESTS (%d)\n", len(order))
	for _, cid := range order {
		x := exchanges[cid]
		if d := x.decision; d != nil {
			verdict := "ALLOW"
			if !d.PolicyDecision.Allowed {
				verdict = "DENY"
			}
			line := fmt.Sprintf("  %s %s %s model=%s verdict=%s", d.Timestamp.UTC().Format(time.RFC3339), cid, d.ID, d.Execution.ModelUsed, verdict)
			if d.Classification.InputPIIRedacted {
				line += " request_pii=redacted"
			} else if len(d.Classification.PIIDetected) > 0 {
				line += " request_pii=detected"
			}
			if tg := d.ToolGovernance; tg != nil && len(tg.ToolsFiltered) > 0 {
				line += fmt.Sprintf(" tools_removed=%v", tg.ToolsFiltered)
			}
			if d.Execution.PricingBasis != "" {
				line += " pricing=" + d.Execution.PricingBasis
			}
			if d.Enforcement != nil {
				line += " provenance=" + d.Enforcement.Provenance
			}
			fmt.Fprintf(w, "%s [%s]\n", line, verify(d))
		} else {
			fmt.Fprintf(w, "  %s (decision record not in this page)\n", cid)
		}
		for _, s := range x.settlements {
			line := fmt.Sprintf("    settlement %s tokens=%d/%d cost=%s basis=%s", s.ID, s.Execution.Tokens.Input, s.Execution.Tokens.Output, formatMoney(s.Execution.Currency, s.Execution.Cost), s.Execution.PricingBasis)
			if s.Status != "" {
				line += " status=" + s.Status
			}
			if s.FailureReason != "" {
				line += " failure=" + s.FailureReason
			}
			if rs := s.Classification.ResponseScan; rs != nil {
				line += fmt.Sprintf(" response_scan=%s/%s", rs.Enforcement, rs.Status)
				if rs.IncompleteReason != "" {
					line += "(" + rs.IncompleteReason + ")"
				}
			}
			if s.Classification.OutputPIIDetected {
				line += fmt.Sprintf(" response_pii=%v", s.Classification.OutputPIITypes)
			}
			if !s.PolicyDecision.Allowed {
				line += " delivery=BLOCKED"
			}
			fmt.Fprintf(w, "%s [%s]\n", line, verify(s))
		}
	}

	fmt.Fprintf(w, "\nACTIONS (%d operations)\n", len(actionOrder))
	for _, opID := range actionOrder {
		evs := actions[opID]
		first := evs[0].ActionLifecycle
		fmt.Fprintf(w, "  %s action=%s verdict=%s", opID, first.Action, first.Verdict)
		if first.MatchedRuleID != "" {
			fmt.Fprintf(w, " rule=%s", first.MatchedRuleID)
		}
		fmt.Fprintln(w)
		for _, ev := range evs {
			al := ev.ActionLifecycle
			line := fmt.Sprintf("    %s %s %s", ev.Timestamp.UTC().Format(time.RFC3339), al.Event, ev.ID)
			switch {
			case al.ReviewerPrincipal != "":
				line += fmt.Sprintf(" reviewer=%s group=%s approval=%s", al.ReviewerPrincipal, al.ReviewerGroup, al.ApprovalStatus)
			case al.AttemptStatus != "":
				line += " attempt=" + al.AttemptStatus
				if al.DispatchArmed {
					line += " dispatch=armed"
				}
			}
			if al.OperationStatus != "" {
				line += " operation=" + al.OperationStatus
			}
			if ev.Enforcement != nil {
				line += " provenance=" + ev.Enforcement.Provenance
			}
			if !ev.PolicyDecision.Allowed {
				line += " (refused)"
			}
			fmt.Fprintf(w, "%s [%s]\n", line, verify(ev))
		}
	}

	fmt.Fprintf(w, "\nIMPORTED RUNTIME EVENTS (%d) — external assertions recorded by Talon, NOT verified by Talon\n", len(external))
	for _, ev := range external {
		line := fmt.Sprintf("  %s %s %s", ev.Timestamp.UTC().Format(time.RFC3339), ev.InvocationType, ev.ID)
		if ev.Enforcement != nil {
			line += " boundary=" + ev.Enforcement.Boundary + " provenance=" + ev.Enforcement.Provenance
		}
		if !ev.PolicyDecision.Allowed {
			line += " action=denied"
		}
		fmt.Fprintf(w, "%s [signature %s]\n", line, verify(ev))
	}
	fmt.Fprintf(w, "\nVERIFICATION: %d of %d records on this page carry a valid Talon signature (a valid signature proves Talon recorded the fact; for imported events it does not prove the runtime enforced it)\n", verified, len(ordered))
}

// decisionMark is a record's mark in a listing: "?" when the canonical
// outcome says dispatch is unknown (#577: an Action Gateway attempt whose
// result is unknown is signed with policy_decision.allowed=false and is
// neither a denial nor a failure), otherwise the record's own decision:
// "✗" when not allowed (a denial, or an attempt that failed), "✓" when
// allowed.
func decisionMark(allowed bool, o *evidence.Outcome) string {
	switch {
	case o != nil && o.Dispatch == evidence.DispatchUnknown:
		return "?"
	case !allowed:
		return "\u2717"
	}
	return "\u2713"
}
