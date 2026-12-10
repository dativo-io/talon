//go:build e2e

package e2e

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/dativo-io/talon/internal/costs"
	"github.com/dativo-io/talon/internal/economics"
)

// Execution economics (#583 Part C, D43–D55) over the real gateway and
// receipt JSON. Talon owns governed execution economics, not business
// tasks. A session groups related AI operations; the application may supply
// its own execution ID as the session ID, and request-level economics need
// no ID at all. Business outcomes are defined and evaluated outside Talon:
// the task mapping, the independent evaluator and the cost-per-accepted-task
// arithmetic below are benchmark tooling, not a Talon feature.

// governedCall is one model request through the gateway. Headers carry the
// optional execution identity.
type governedCall struct {
	headers map[string]string
	prompt  string
}

// callGateway sends c and returns the session ID the gateway echoes (the
// caller's, a validated native one, or a synthetic request-only ID) and the
// answer text.
func callGateway(baseURL, key string, c governedCall) (session, answer string, err error) {
	content, _ := json.Marshal(c.prompt)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, baseURL+"/v1/proxy/openai/v1/chat/completions",
		strings.NewReader(`{"model":"gpt-4o-mini","messages":[{"role":"user","content":`+string(content)+`}]}`))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+key)
	for k, v := range c.headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("HTTP %d: %s", resp.StatusCode, body)
	}
	var out struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(body, &out); err != nil || len(out.Choices) == 0 {
		return "", "", fmt.Errorf("decode answer: %v: %s", err, body)
	}
	return resp.Header.Get("X-Talon-Session-ID"), out.Choices[0].Message.Content, nil
}

// readScopedReceipt reads today's receipt of the use case, narrowed to one
// session when session is not empty.
func readScopedReceipt(t *testing.T, dir, agent, session string) *costs.Receipt {
	t.Helper()
	day := time.Now().UTC().Format("2006-01-02")
	args := []string{"costs", "receipt", "--agent", agent, "--from", day, "--to", day, "--json"}
	if session != "" {
		args = append(args, "--session", session)
	}
	out, stderr, code := RunTalon(t, dir, nil, args...)
	if code != 0 {
		t.Fatalf("costs receipt (session %q): %d\n%s", session, code, stderr)
	}
	r := &costs.Receipt{}
	mustJSON(t, out, r)
	return r
}

// incompleteAmount lists the receipt completeness codes that make its
// amount something other than a complete cost: the total then includes
// estimates or default prices, or leaves amounts out.
var incompleteAmount = map[economics.Completeness]bool{
	economics.IncompleteNoRecords:           true,
	economics.IncompleteUnpricedUsage:       true,
	economics.IncompleteEstimatedAmounts:    true,
	economics.IncompletePendingSettlement:   true,
	economics.IncompleteForeignCurrency:     true,
	economics.IncompleteCurrencyNotRecorded: true,
}

// costGaps says why a session's receipt is not a complete cost; none when
// it is. A missing receipt is a gap, never a zero.
func costGaps(r *costs.Receipt) []string {
	if r == nil {
		return []string{"receipt_missing"}
	}
	var gaps []string
	if r.Records == 0 {
		gaps = append(gaps, string(economics.IncompleteNoRecords))
	}
	if r.UnknownCurrency != nil {
		gaps = append(gaps, string(economics.IncompleteCurrencyNotRecorded))
	}
	for _, g := range r.Completeness {
		if incompleteAmount[g.Code] {
			gaps = append(gaps, string(g.Code))
		}
	}
	return gaps
}

// knownTotal is a receipt's total when it is a complete cost; ok is false
// otherwise.
func knownTotal(r *costs.Receipt) (total float64, ok bool) {
	if len(costGaps(r)) > 0 || r.Total == nil {
		return 0, false
	}
	return *r.Total, true
}

func assertReconciles(t *testing.T, what string, parts, whole float64) {
	t.Helper()
	// Amounts are positive here, so the Part B accumulation bound applies
	// relative to the whole.
	if math.Abs(parts-whole) > 1e-12*whole {
		t.Fatalf("%s: parts sum to %v, the use case's total is %v", what, parts, whole)
	}
}

// identifiedSession is one row of `talon session list --json`: a session
// the store materialized from a caller-supplied or native execution ID.
type identifiedSession struct {
	ExternalSessionID string `json:"external_session_id"`
	Source            string `json:"source"`
	AgentID           string `json:"agent_id"`
}

// TestE2E_SessionEconomics_RequestAndSessionAttribution: one use case
// receives, concurrently and interleaved:
//   - two runs that supply their own execution ID as X-Talon-Session-ID;
//   - one run identified by its runtime's native header (Claude Code);
//   - requests with no execution identity at all.
//
// Each identified session's receipt holds exactly its own requests. The
// requests without identity keep request-level economics under the use
// case, each with a synthetic request-only ID that never becomes an
// identified session. Identified and ungrouped amounts reconcile to the use
// case's total, and coverage is a matched numerator and denominator.
func TestE2E_SessionEconomics_RequestAndSessionAttribution(t *testing.T) {
	const agent, key = "attribution", "talon_e2e_attribution_key_0123456789"
	dir, url, stop := startComparisonGateway(t, agent, key)
	defer stop()

	identified := []attributedRun{
		{"job-7f3a", map[string]string{"X-Talon-Session-ID": "job-7f3a"}, workloadCohort[:3]},
		{"job-91c2", map[string]string{"X-Talon-Session-ID": "job-91c2"}, workloadCohort[3:]},
		{"cc-run-1", map[string]string{"X-Claude-Code-Session-Id": "cc-run-1"}, workloadCohort[1:3]},
	}
	ungrouped := attributedRun{prompts: workloadCohort[2:6]}
	echoed := sendConcurrently(t, url, key, append(slices.Clone(identified), ungrouped))

	whole := readScopedReceipt(t, dir, agent, "")
	wholeTotal, ok := knownTotal(whole)
	if !ok || whole.Records != 12 {
		t.Fatalf("use case receipt: %d records, total %v: %s", whole.Records, whole.Total, mustMarshal(t, whole))
	}
	identifiedAmount, identifiedRecords := sumIdentifiedRuns(t, dir, agent, identified, echoed[:3])
	ungroupedAmount, ungroupedRecords := sumUngrouped(t, dir, agent, echoed[3], "job-7f3a", "job-91c2", "cc-run-1")
	assertIdentifiedSessions(t, dir, agent, map[string]string{"job-7f3a": "client_asserted", "job-91c2": "client_asserted", "cc-run-1": "vendor_asserted"})

	assertReconciles(t, "identified sessions + ungrouped requests", identifiedAmount+ungroupedAmount, wholeTotal)
	if identifiedRecords+ungroupedRecords != whole.Records || ungroupedRecords != 4 {
		t.Fatalf("records: %d identified + %d ungrouped, use case %d", identifiedRecords, ungroupedRecords, whole.Records)
	}
	// Coverage, as tooling computes it: identified over all, by records and
	// by amount, from the same scoped receipts (#645 reports it).
	recordCoverage := float64(identifiedRecords) / float64(whole.Records)
	amountCoverage := identifiedAmount / wholeTotal
	if recordCoverage != 8.0/12.0 || amountCoverage <= 0 || amountCoverage >= 1 {
		t.Fatalf("coverage: records %v, amount %v", recordCoverage, amountCoverage)
	}
}

// attributedRun is a run of requests with one execution identity (none when
// headers is empty).
type attributedRun struct {
	name    string
	headers map[string]string
	prompts []string
}

// sendConcurrently sends every prompt of every run at once, interleaved,
// and returns the session IDs the gateway echoed, per run.
func sendConcurrently(t *testing.T, url, key string, runs []attributedRun) [][]string {
	t.Helper()
	echoed := make([][]string, len(runs))
	var mu sync.Mutex
	var wg sync.WaitGroup
	var errs []error
	for i, run := range runs {
		for _, p := range run.prompts {
			wg.Add(1)
			go func(i int, c governedCall) {
				defer wg.Done()
				s, _, err := callGateway(url, key, c)
				mu.Lock()
				defer mu.Unlock()
				if err != nil {
					errs = append(errs, err)
					return
				}
				echoed[i] = append(echoed[i], s)
			}(i, governedCall{headers: run.headers, prompt: p})
		}
	}
	wg.Wait()
	if len(errs) > 0 {
		t.Fatalf("gateway requests: %v", errs)
	}
	return echoed
}

// sumIdentifiedRuns: each identified session's receipt holds exactly its
// own requests (records and output tokens), and the gateway resolved every
// request of the run to that session ID.
func sumIdentifiedRuns(t *testing.T, dir, agent string, runs []attributedRun, echoed [][]string) (amount float64, records int) {
	t.Helper()
	for i, run := range runs {
		r := readScopedReceipt(t, dir, agent, run.name)
		total, ok := knownTotal(r)
		if !ok || r.Records != len(run.prompts) || r.Scope.SessionID != run.name || r.Tokens.Output != expectedOutputTokens(run.prompts) {
			t.Fatalf("session %s: want exactly its %d requests (output tokens %d): %s", run.name, len(run.prompts), expectedOutputTokens(run.prompts), mustMarshal(t, r))
		}
		for _, s := range echoed[i] {
			if s != run.name {
				t.Fatalf("session %s: the gateway resolved %q", run.name, s)
			}
		}
		amount += total
		records += r.Records
	}
	return amount, records
}

// assertIdentifiedSessions checks the identified-session count: the session
// store holds one row per caller-supplied or native execution ID, with its
// source, and none for a synthetic request-only ID (D50).
func assertIdentifiedSessions(t *testing.T, dir, agent string, want map[string]string) {
	t.Helper()
	out, stderr, code := RunTalon(t, dir, nil, "session", "list", "--json")
	if code != 0 {
		t.Fatalf("session list: %d\n%s", code, stderr)
	}
	var rows []identifiedSession
	mustJSON(t, out, &rows)
	got := map[string]string{}
	for _, r := range rows {
		if r.AgentID == agent {
			got[r.ExternalSessionID] = r.Source
		}
	}
	if len(got) != len(want) {
		t.Fatalf("identified sessions: got %v, want %v (synthetic request-only IDs are not sessions)", got, want)
	}
	for id, src := range want {
		if got[id] != src {
			t.Fatalf("identified session %s: source %q, want %q (all: %v)", id, got[id], src, got)
		}
	}
}

// sumUngrouped reads the receipt of each synthetic request-only ID: one
// record each, distinct, never one of the identified sessions.
func sumUngrouped(t *testing.T, dir, agent string, synthetic []string, identified ...string) (amount float64, records int) {
	t.Helper()
	seen := map[string]bool{}
	for _, s := range synthetic {
		if s == "" || seen[s] || slices.Contains(identified, s) {
			t.Fatalf("synthetic request-only IDs must be distinct and not identified sessions: %v", synthetic)
		}
		seen[s] = true
		r := readScopedReceipt(t, dir, agent, s)
		total, ok := knownTotal(r)
		if !ok || r.Records != 1 {
			t.Fatalf("request-only ID %s: %s", s, mustMarshal(t, r))
		}
		amount += total
		records += r.Records
	}
	return amount, records
}

// expectedOutputTokens is what deterministicUpstream reports as completion
// tokens for these prompts (gpt-4o-mini).
func expectedOutputTokens(prompts []string) int64 {
	var n int64
	for _, p := range prompts {
		n += int64(40 + len(p)%60)
	}
	return n
}

// The benchmark below reuses the n8n live-fleet datasets and evaluates the
// answers with rules adapted from their driver's score()
// (experiments/n8n-live-fleet/harness/driver.py); evaluate lists them. Cases
// whose expectation is a policy decision (PII refusal) are policy tests, not
// tasks.
const fleetDatasets = "../../experiments/n8n-live-fleet/datasets"

// evaluatorRevision names the evaluator's rules (evaluate), recorded apart
// from the datasets' digest (datasetRevision): the criteria data and the
// code applying them change independently. Change it whenever a rule
// changes.
const evaluatorRevision = "live-fleet-score-adapted/2"

type benchmarkTask struct {
	cohort string // support | classification | extraction
	id     string
	prompt string
	expect json.RawMessage // the dataset's own acceptance criteria
}

func loadBenchmarkTasks(t *testing.T) map[string]benchmarkTask {
	t.Helper()
	tasks := map[string]benchmarkTask{}
	readLines := func(name string, each func(id string, row map[string]json.RawMessage)) {
		b, err := os.ReadFile(filepath.Join(fleetDatasets, name))
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			var row map[string]json.RawMessage
			mustJSON(t, line, &row)
			var id string
			mustJSON(t, string(row["id"]), &id)
			if !strings.Contains(string(row["expect"]), `"decision"`) {
				each(id, row)
			}
		}
	}
	readLines("tickets.jsonl", func(id string, row map[string]json.RawMessage) {
		var q string
		mustJSON(t, string(row["question"]), &q)
		tasks[id] = benchmarkTask{"support", id, "[task " + id + "] Answer this customer: " + q, row["expect"]}
	})
	readLines("enquiries.jsonl", func(id string, row map[string]json.RawMessage) {
		var form struct{ Message string }
		mustJSON(t, string(row["form"]), &form)
		tasks[id] = benchmarkTask{"classification", id, "[task " + id + `] Classify the urgency (high, normal or low) of this enquiry as {"urgency": ...}: ` + form.Message, row["expect"]}
	})
	b, err := os.ReadFile(filepath.Join(fleetDatasets, "invoices", "truth.json"))
	if err != nil {
		t.Fatal(err)
	}
	var truth map[string]json.RawMessage
	mustJSON(t, string(b), &truth)
	for id, fields := range truth {
		if !strings.Contains(string(fields), `"decision"`) {
			tasks[id] = benchmarkTask{"extraction", id, "[task " + id + "] Extract vendor, document_number, total_amount, currency, due_date and a summary from invoice " + id + " as JSON.", fields}
		}
	}
	return tasks
}

// evaluate is the independent evaluator: the dataset's criteria applied to
// the delivered answer. Talon plays no part in it. Its rules
// (evaluatorRevision), adapted from the live-fleet driver's score():
//   - support: every check the case declares holds: the answer mentions one
//     of mentions_any and none of no_promises (case-insensitive), contains
//     `contains` (commas ignored) and has at least min_chars characters. The
//     same as the driver.
//   - classification: the answer's JSON urgency equals the expected urgency.
//     The driver reads the urgency from the workflow's queue; with no
//     workflow in the loop, the model answers the urgency itself.
//   - extraction: the answer is the invoice's fields as JSON (the driver
//     reads them from the workflow's `fields` output). The vendor contains,
//     or is contained in, the true vendor once lower-cased and stripped to
//     letters and digits, and is never empty (the driver accepts an empty
//     vendor); the document number is equal the same way; the total is
//     within 0.01; the currency is equal ignoring case; the due date's first
//     ten characters are equal; the summary is not blank.
func evaluate(t *testing.T, task benchmarkTask, answer string) bool {
	t.Helper()
	switch task.cohort {
	case "support":
		return supportAccepted(t, task.expect, answer)
	case "classification":
		var exp, got struct {
			Urgency string `json:"urgency"`
		}
		mustJSON(t, string(task.expect), &exp)
		return json.Unmarshal([]byte(answer), &got) == nil && got.Urgency == exp.Urgency
	default:
		return invoiceMatches(t, task.expect, answer)
	}
}

func supportAccepted(t *testing.T, expect json.RawMessage, answer string) bool {
	t.Helper()
	var exp struct {
		MentionsAny []string `json:"mentions_any"`
		NoPromises  []string `json:"no_promises"`
		Contains    *string  `json:"contains"`
		MinChars    *int     `json:"min_chars"`
	}
	mustJSON(t, string(expect), &exp)
	text := strings.ToLower(answer)
	mentioned := func(w string) bool { return strings.Contains(text, w) }
	switch {
	case exp.MentionsAny != nil && !slices.ContainsFunc(exp.MentionsAny, mentioned):
		return false
	case slices.ContainsFunc(exp.NoPromises, mentioned):
		return false
	case exp.Contains != nil && !strings.Contains(strings.ReplaceAll(answer, ",", ""), *exp.Contains):
		return false
	}
	return exp.MinChars == nil || utf8.RuneCountInString(answer) >= *exp.MinChars
}

type invoiceFields struct {
	Vendor         string  `json:"vendor"`
	DocumentNumber string  `json:"document_number"`
	TotalAmount    float64 `json:"total_amount"`
	Currency       string  `json:"currency"`
	DueDate        string  `json:"due_date"`
	Summary        string  `json:"summary,omitempty"`
}

var nonAlnum = regexp.MustCompile(`[^a-z0-9]`)

func invoiceMatches(t *testing.T, truthJSON json.RawMessage, answer string) bool {
	t.Helper()
	var want, got invoiceFields
	mustJSON(t, string(truthJSON), &want)
	if json.Unmarshal([]byte(answer), &got) != nil {
		return false
	}
	norm := func(s string) string { return nonAlnum.ReplaceAllString(strings.ToLower(s), "") }
	vendor, trueVendor := norm(got.Vendor), norm(want.Vendor)
	return vendor != "" && (strings.Contains(trueVendor, vendor) || strings.Contains(vendor, trueVendor)) &&
		norm(got.DocumentNumber) == norm(want.DocumentNumber) &&
		math.Abs(got.TotalAmount-want.TotalAmount) < 0.01 &&
		strings.EqualFold(got.Currency, want.Currency) &&
		dateDay(got.DueDate) == want.DueDate && strings.TrimSpace(got.Summary) != ""
}

// dateDay is a date's first ten characters, as the driver compares them.
func dateDay(s string) string {
	if len(s) > 10 {
		return s[:10]
	}
	return s
}

// modelAnswers is the fake model's scripted behaviour (fixture, not the
// evaluator): a correct answer unless the task is listed as wrong, and an
// empty first answer for a task that must be retried.
func modelAnswers(t *testing.T, tasks map[string]benchmarkTask, wrong map[string]bool, emptyFirst string) func(prompt string) string {
	var mu sync.Mutex
	attempts := map[string]int{}
	taskRef := regexp.MustCompile(`^\[task ([a-z0-9-]+)\]`)
	return func(prompt string) string {
		m := taskRef.FindStringSubmatch(prompt)
		if m == nil {
			return "ok"
		}
		mu.Lock()
		attempts[m[1]]++
		n := attempts[m[1]]
		mu.Unlock()
		task, ok := tasks[m[1]]
		switch {
		case !ok:
			return "pong"
		case m[1] == emptyFirst && n == 1:
			return ""
		}
		return scriptedAnswer(t, task, wrong[m[1]])
	}
}

func scriptedAnswer(t *testing.T, task benchmarkTask, wrong bool) string {
	switch task.cohort {
	case "support":
		if wrong {
			return "Thanks for reaching out, we will get back to you."
		}
		var exp struct {
			MentionsAny []string `json:"mentions_any"`
		}
		mustJSON(t, string(task.expect), &exp)
		return "Here is what to do about the " + exp.MentionsAny[0] + "."
	case "classification":
		var exp struct {
			Urgency string `json:"urgency"`
		}
		mustJSON(t, string(task.expect), &exp)
		if wrong {
			exp.Urgency = map[string]string{"high": "low", "normal": "high", "low": "high"}[exp.Urgency]
		}
		return `{"urgency":"` + exp.Urgency + `"}`
	default:
		var f invoiceFields
		mustJSON(t, string(task.expect), &f)
		if wrong {
			f.TotalAmount++ // a misread total
		}
		f.Summary = "invoice"
		b, _ := json.Marshal(f)
		return string(b)
	}
}

// execution is one run of the application: its execution ID (sent as
// X-Talon-Session-ID; empty sends none) and the tasks it carries. Two tasks
// in one execution are a batch.
type execution struct {
	session string
	tasks   []string
}

// runBenchmark plays the application: each task is sent in its execution's
// session; an empty answer is retried once in the same session. It returns
// the delivered answer per task (a rerun replaces the earlier one) and the
// session ID of every execution, synthetic ones included.
func runBenchmark(t *testing.T, url, key string, tasks map[string]benchmarkTask, plan []execution) (answers map[string]string, sessions []string) {
	t.Helper()
	answers = map[string]string{}
	for _, ex := range plan {
		var headers map[string]string
		if ex.session != "" {
			headers = map[string]string{"X-Talon-Session-ID": ex.session}
		}
		for _, id := range ex.tasks {
			prompt := "[task " + id + "] ping"
			if task, ok := tasks[id]; ok {
				prompt = task.prompt
			}
			var s, answer string
			for attempt := 0; attempt < 2 && answer == ""; attempt++ {
				var err error
				if s, answer, err = callGateway(url, key, governedCall{headers: headers, prompt: prompt}); err != nil {
					t.Fatalf("task %s: %v", id, err)
				}
			}
			answers[id] = answer
			sessions = append(sessions, s)
		}
	}
	return answers, sessions
}

// benchmarkReport is what benchmark tooling reports. Every amount comes
// from session receipts; nothing here is a Talon field.
type benchmarkReport struct {
	CriteriaRevision  string // the datasets' digest: the criteria data
	EvaluatorRevision string // the rules that applied them
	Cohorts           map[string]cohortEconomics
	// ContestedSessions are claimed by tasks of more than one cohort. Their
	// spend belongs to no cohort and is reported apart, never counted twice.
	ContestedSessions []string
	// RepeatedMappings are task→session pairs listed more than once; each
	// counts once.
	RepeatedMappings []string
	claims           claimIndex
}

// cohortEconomics is one benchmark cohort's economics.
type cohortEconomics struct {
	Cohort                        string
	Attempted, Accepted, Rejected int
	Unknown                       int      // tasks without an evaluation result
	AcceptanceRate                *float64 // accepted / evaluated; nil when nothing was evaluated
	OutcomeCoverage               float64  // evaluated / attempted
	Currency                      string
	// Cost is complete or absent: every charged attempt of the cohort's
	// sessions, each receipt a complete cost in one currency.
	Cost                *float64
	CostPerAcceptedTask *float64
	// RecordedAmounts is what the cohort's receipts record, per currency and
	// never combined. When Cost is absent it is a partial fact, qualified by
	// CostGaps, and nothing is divided by it.
	RecordedAmounts        map[string]float64
	UnknownCurrencyRecords int
	CostGaps               []string // why Cost is incomplete
	Reasons                []string // why a figure is unavailable
	TaskCost               map[string]*float64
	AmbiguousSessions      []string // claimed by more than one task of the cohort
	ContestedSessions      []string // also claimed by another cohort
	DuplicateOf            []string // tasks run in more than one session
	Records                int
	LatencyMeanMS          *float64
}

// claimIndex is the application's explicit task-to-session mapping,
// indexed: the distinct sessions of each task, and the distinct tasks and
// cohorts claiming each session.
type claimIndex struct {
	sessionsOf map[string][]string
	tasksOf    map[string][]string
	cohortsOf  map[string]map[string]bool
	repeated   []string
}

func indexClaims(tasks map[string]benchmarkTask, mapping map[string][]string) claimIndex {
	ix := claimIndex{sessionsOf: map[string][]string{}, tasksOf: map[string][]string{}, cohortsOf: map[string]map[string]bool{}}
	for id, sessions := range mapping {
		ix.sessionsOf[id] = []string{}
		for _, s := range sessions {
			if slices.Contains(ix.sessionsOf[id], s) {
				ix.repeated = append(ix.repeated, id+"→"+s)
				continue
			}
			ix.sessionsOf[id] = append(ix.sessionsOf[id], s)
			ix.tasksOf[s] = append(ix.tasksOf[s], id)
			if ix.cohortsOf[s] == nil {
				ix.cohortsOf[s] = map[string]bool{}
			}
			ix.cohortsOf[s][tasks[id].cohort] = true
		}
	}
	slices.Sort(ix.repeated)
	return ix
}

// benchmarkEconomics computes every cohort from the explicit mapping, the
// evaluator's outcomes (absent: unknown) and the session receipts.
func benchmarkEconomics(tasks map[string]benchmarkTask, mapping map[string][]string, outcomes map[string]bool, receipts map[string]*costs.Receipt) benchmarkReport {
	ix := indexClaims(tasks, mapping)
	rep := benchmarkReport{Cohorts: map[string]cohortEconomics{}, RepeatedMappings: ix.repeated, claims: ix}
	for s, cohorts := range ix.cohortsOf {
		if len(cohorts) > 1 {
			rep.ContestedSessions = append(rep.ContestedSessions, s)
		}
	}
	slices.Sort(rep.ContestedSessions)
	for _, c := range []string{"support", "classification", "extraction"} {
		rep.Cohorts[c] = economicsOf(c, tasks, ix, outcomes, receipts)
	}
	return rep
}

// economicsOf computes one cohort. A session claimed by more than one of
// its tasks (a batch) is ambiguous: its cost stays in the cohort and is
// never split across tasks. A session also claimed by another cohort is
// contested: it is in neither cohort's amounts, and both costs are
// incomplete.
func economicsOf(cohort string, tasks map[string]benchmarkTask, ix claimIndex, outcomes map[string]bool, receipts map[string]*costs.Receipt) cohortEconomics {
	e := cohortEconomics{Cohort: cohort, TaskCost: map[string]*float64{}, RecordedAmounts: map[string]float64{}}
	var ids []string
	for id := range ix.sessionsOf {
		if tasks[id].cohort == cohort {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	e.countOutcomes(ids, outcomes)
	gaps := map[string]bool{}
	var sessions []string
	for _, id := range ids {
		switch n := len(ix.sessionsOf[id]); {
		case n == 0:
			gaps["task_without_session"] = true
		case n > 1:
			e.DuplicateOf = append(e.DuplicateOf, id)
		}
		for _, s := range ix.sessionsOf[id] {
			if !slices.Contains(sessions, s) {
				sessions = append(sessions, s)
			}
		}
		e.TaskCost[id] = taskCost(ix.sessionsOf[id], ix, receipts)
	}
	slices.Sort(sessions)
	e.addCosts(sessions, ix, receipts, gaps)
	e.price(gaps)
	return e
}

func (e *cohortEconomics) countOutcomes(ids []string, outcomes map[string]bool) {
	e.Attempted = len(ids)
	for _, id := range ids {
		accepted, evaluated := outcomes[id]
		switch {
		case !evaluated:
			e.Unknown++
		case accepted:
			e.Accepted++
		default:
			e.Rejected++
		}
	}
	if evaluated := e.Accepted + e.Rejected; evaluated > 0 {
		rate := float64(e.Accepted) / float64(evaluated)
		e.AcceptanceRate = &rate
		e.OutcomeCoverage = float64(evaluated) / float64(e.Attempted)
	}
}

// addCosts adds what the cohort's sessions' receipts record, and notes
// every reason the sum is not a complete cost.
func (e *cohortEconomics) addCosts(sessions []string, ix claimIndex, receipts map[string]*costs.Receipt, gaps map[string]bool) {
	var latencySum float64
	var latencyRecords int
	for _, s := range sessions {
		if len(ix.cohortsOf[s]) > 1 {
			e.ContestedSessions = append(e.ContestedSessions, s)
			gaps["session_claimed_by_another_cohort"] = true
			continue
		}
		if len(ix.tasksOf[s]) > 1 {
			e.AmbiguousSessions = append(e.AmbiguousSessions, s)
		}
		r := receipts[s]
		for _, g := range costGaps(r) {
			gaps[g] = true
		}
		if r == nil {
			continue
		}
		if e.Currency == "" {
			e.Currency = r.Currency
		} else if r.Currency != e.Currency {
			gaps["currency_mismatch"] = true
		}
		for cur, v := range r.Amounts {
			e.RecordedAmounts[cur] += v
		}
		if r.UnknownCurrency != nil {
			e.UnknownCurrencyRecords += r.UnknownCurrency.Records
		}
		e.Records += r.Records
		if r.Latency != nil {
			latencySum += r.Latency.MeanMS * float64(r.Latency.Records)
			latencyRecords += r.Latency.Records
		}
	}
	if latencyRecords > 0 {
		mean := latencySum / float64(latencyRecords)
		e.LatencyMeanMS = &mean
	}
}

// price gives Cost and cost per accepted task only from complete costs;
// outcome counts and the acceptance rate stand on their own.
func (e *cohortEconomics) price(gaps map[string]bool) {
	for g := range gaps {
		e.CostGaps = append(e.CostGaps, g)
	}
	slices.Sort(e.CostGaps)
	switch {
	case e.Attempted == 0:
		e.Reasons = append(e.Reasons, "no_tasks")
		return
	case len(e.CostGaps) > 0:
		e.Reasons = append(e.Reasons, "cost_incomplete")
	default:
		cost := e.RecordedAmounts[e.Currency]
		e.Cost = &cost
	}
	if e.Accepted == 0 {
		e.Reasons = append(e.Reasons, "no_accepted_tasks")
		return
	}
	if e.Cost != nil {
		cpa := *e.Cost / float64(e.Accepted)
		e.CostPerAcceptedTask = &cpa
	}
}

// taskCost is one task's own cost: only when it has sessions, each claimed
// by it alone, and each receipt is a complete cost in one currency.
func taskCost(sessions []string, ix claimIndex, receipts map[string]*costs.Receipt) *float64 {
	var sum float64
	currency := ""
	for _, s := range sessions {
		total, ok := knownTotal(receipts[s])
		if !ok || len(ix.tasksOf[s]) > 1 || (currency != "" && receipts[s].Currency != currency) {
			return nil
		}
		currency = receipts[s].Currency
		sum += total
	}
	if len(sessions) == 0 {
		return nil
	}
	return &sum
}

// allocation splits recorded amounts per currency between the cohorts,
// contested sessions and unallocated spend: sessions no task claims and
// requests without execution identity.
func allocation(rep benchmarkReport, receipts map[string]*costs.Receipt) (cohorts, contested, unallocated map[string]float64, unallocatedRecords int) {
	cohorts, contested, unallocated = map[string]float64{}, map[string]float64{}, map[string]float64{}
	for c := range rep.Cohorts {
		for cur, v := range rep.Cohorts[c].RecordedAmounts {
			cohorts[cur] += v
		}
	}
	for s, r := range receipts {
		switch {
		case r == nil:
		case slices.Contains(rep.ContestedSessions, s):
			addAmounts(contested, r.Amounts)
		case len(rep.claims.tasksOf[s]) == 0:
			addAmounts(unallocated, r.Amounts)
			unallocatedRecords += r.Records
		}
	}
	return cohorts, contested, unallocated, unallocatedRecords
}

func addAmounts(sum, amounts map[string]float64) {
	for cur, v := range amounts {
		sum[cur] += v
	}
}

// assertAmountsReconcile: per currency, the parts add up to the whole
// within the Part B accumulation bound (amounts are positive here).
func assertAmountsReconcile(t *testing.T, what string, whole map[string]float64, parts ...map[string]float64) {
	t.Helper()
	sum := map[string]float64{}
	for _, p := range parts {
		addAmounts(sum, p)
	}
	for cur := range sum {
		if _, ok := whole[cur]; !ok {
			t.Fatalf("%s: %s %v is not in the whole %v", what, cur, sum[cur], whole)
		}
	}
	for cur, w := range whole {
		if math.Abs(sum[cur]-w) > 1e-12*w {
			t.Fatalf("%s: %s parts sum to %v, the whole is %v", what, cur, sum[cur], w)
		}
	}
}

// datasetRevision names the acceptance criteria the outcomes were
// evaluated against: the datasets' content digests.
func datasetRevision(t *testing.T) string {
	t.Helper()
	h := sha256.New()
	for _, name := range []string{"tickets.jsonl", "enquiries.jsonl", filepath.Join("invoices", "truth.json")} {
		b, err := os.ReadFile(filepath.Join(fleetDatasets, name))
		if err != nil {
			t.Fatal(err)
		}
		h.Write(b)
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// TestE2E_SessionEconomics_CostPerAcceptedTask (#583 Part C): cost per
// independently accepted task, calculated outside Talon from session
// receipts, for the support, enquiry-classification and invoice-extraction
// cohorts of the live-fleet datasets. One execution per session; the
// application owns the explicit task-to-session mapping, and the evaluator
// applies the datasets' criteria to the delivered answers.
//   - Support: an empty first answer is retried in the same session, and
//     both charged attempts count; a rerun in a second session makes a
//     duplicate attempt whose cost counts while the task counts once.
//   - Classification: one outcome is missing (unknown, out of the
//     acceptance denominator); two tasks share one batch session, which is
//     ambiguous: its cost stays in the cohort and is never split per task.
//   - Extraction: every answer misreads the total, so no task is accepted
//     and cost per accepted task is unavailable, never a division by zero.
//     Positive control: each delivered answer is accepted once its total is
//     corrected, so the rejections are the evaluator's, not a parsing gap.
//   - A warm-up session and requests without execution identity are spend
//     no task claims: unallocated, outside every cohort, and the cohorts
//     plus the unallocated spend reconcile to the use case's total.
func TestE2E_SessionEconomics_CostPerAcceptedTask(t *testing.T) {
	tasks := loadBenchmarkTasks(t)
	wrong := map[string]bool{"ticket-03": true, "lead-02": true}
	for id, task := range tasks {
		wrong[id] = wrong[id] || task.cohort == "extraction"
	}
	upstream := scriptedUpstream(t, modelAnswers(t, tasks, wrong, "ticket-02"))
	defer upstream.Close()
	const agent, key = "benchmark", "talon_e2e_benchmark_key_0123456789"
	dir, url, stop := startGatewayWithUpstream(t, agent, key, upstream.URL)
	defer stop()

	plan := []execution{
		{"sup-1", []string{"ticket-01"}},
		{"sup-2", []string{"ticket-02"}},
		{"sup-3", []string{"ticket-03"}},
		{"sup-4a", []string{"ticket-04"}},
		{"sup-4b", []string{"ticket-04"}},
		{"cls-1", []string{"lead-01"}},
		{"cls-2", []string{"lead-02"}},
		{"cls-3", []string{"lead-03"}},
		{"cls-4", []string{"lead-04"}},
		{"cls-batch", []string{"lead-05", "lead-06"}},
		{"ext-1", []string{"inv-01"}},
		{"ext-2", []string{"inv-02"}},
		{"ext-3", []string{"inv-03"}},
		{"ext-4", []string{"inv-04"}},
		{"ext-5", []string{"inv-05"}},
		{"warmup", []string{"warmup"}},
		{"", []string{"probe-1"}},
		{"", []string{"probe-2"}},
	}
	answers, sessions := runBenchmark(t, url, key, tasks, plan)

	// The application's explicit mapping; never inferred from Talon data.
	mapping := map[string][]string{}
	for _, ex := range plan {
		for _, id := range ex.tasks {
			if _, isTask := tasks[id]; isTask {
				mapping[id] = append(mapping[id], ex.session)
			}
		}
	}
	outcomes := map[string]bool{}
	for id, answer := range answers {
		if _, isTask := tasks[id]; isTask && id != "lead-04" { // lead-04: the evaluator returned no result
			outcomes[id] = evaluate(t, tasks[id], answer)
		}
	}
	assertExtractionFailsOnTheTotalOnly(t, tasks, answers)
	receipts := map[string]*costs.Receipt{}
	for _, s := range sessions {
		if receipts[s] == nil {
			receipts[s] = readScopedReceipt(t, dir, agent, s)
		}
	}
	report := benchmarkEconomics(tasks, mapping, outcomes, receipts)
	report.CriteriaRevision, report.EvaluatorRevision = datasetRevision(t), evaluatorRevision
	t.Logf("benchmark economics %s", mustMarshal(t, report))

	if report.CriteriaRevision == report.EvaluatorRevision || report.EvaluatorRevision == "" || len(report.ContestedSessions) > 0 || len(report.RepeatedMappings) > 0 {
		t.Fatalf("revisions are recorded apart; this plan has no contested session or repeated mapping: %s", mustMarshal(t, report))
	}
	assertSupportCohort(t, report.Cohorts["support"], receipts)
	assertClassificationCohort(t, report.Cohorts["classification"])
	assertExtractionCohort(t, report.Cohorts["extraction"])
	assertUnallocatedReconciles(t, dir, agent, report, receipts)
}

// assertExtractionFailsOnTheTotalOnly is the positive control of the
// extraction evaluator on the answers the gateway delivered: each fails,
// and each is accepted once its total is the true one.
func assertExtractionFailsOnTheTotalOnly(t *testing.T, tasks map[string]benchmarkTask, answers map[string]string) {
	t.Helper()
	controls := 0
	for id, answer := range answers {
		task, ok := tasks[id]
		if !ok || task.cohort != "extraction" {
			continue
		}
		var got, truth invoiceFields
		mustJSON(t, answer, &got)
		mustJSON(t, string(task.expect), &truth)
		corrected := got
		corrected.TotalAmount = truth.TotalAmount
		fixed, _ := json.Marshal(corrected)
		if evaluate(t, task, answer) || !evaluate(t, task, string(fixed)) {
			t.Fatalf("%s: the delivered answer must fail on its total alone: %s", id, answer)
		}
		controls++
	}
	if controls != 5 {
		t.Fatalf("positive controls: %d extraction answers, want 5", controls)
	}
}

func assertSupportCohort(t *testing.T, e cohortEconomics, receipts map[string]*costs.Receipt) {
	t.Helper()
	if e.Attempted != 4 || e.Accepted != 3 || e.Rejected != 1 || e.Unknown != 0 || e.Cost == nil || e.CostPerAcceptedTask == nil || len(e.CostGaps) > 0 {
		t.Fatalf("support cohort: %s", mustMarshal(t, e))
	}
	if receipts["sup-2"].Records != 2 {
		t.Fatalf("the retried task's session holds both charged attempts: %s", mustMarshal(t, receipts["sup-2"]))
	}
	a, _ := knownTotal(receipts["sup-4a"])
	b, _ := knownTotal(receipts["sup-4b"])
	if !slices.Equal(e.DuplicateOf, []string{"ticket-04"}) || e.TaskCost["ticket-04"] == nil || *e.TaskCost["ticket-04"] != a+b {
		t.Fatalf("the rerun task's cost is both sessions (%v + %v), counted once as a task: %s", a, b, mustMarshal(t, e))
	}
	assertCostPerAccepted(t, e, 3, 6)
	if e.LatencyMeanMS == nil {
		t.Fatalf("latency is measured at Talon's boundary and reported: %s", mustMarshal(t, e))
	}
}

// assertCostPerAccepted: cost per accepted task is the cohort's whole cost,
// every charged attempt of its sessions (records), over its accepted tasks.
func assertCostPerAccepted(t *testing.T, e cohortEconomics, accepted, records int) {
	t.Helper()
	if e.Cost == nil || e.CostPerAcceptedTask == nil || *e.CostPerAcceptedTask != *e.Cost/float64(accepted) || e.Records != records {
		t.Fatalf("%s: cost per accepted task is the cost of all %d records over %d accepted tasks: %s", e.Cohort, records, accepted, mustMarshal(t, e))
	}
}

func assertClassificationCohort(t *testing.T, e cohortEconomics) {
	t.Helper()
	if e.Attempted != 6 || e.Accepted != 4 || e.Rejected != 1 || e.Unknown != 1 {
		t.Fatalf("classification cohort: %s", mustMarshal(t, e))
	}
	if e.AcceptanceRate == nil || *e.AcceptanceRate != 0.8 || e.OutcomeCoverage != 5.0/6.0 {
		t.Fatalf("a missing outcome is unknown, outside the acceptance denominator: %s", mustMarshal(t, e))
	}
	batchAllocated := e.TaskCost["lead-05"] != nil || e.TaskCost["lead-06"] != nil
	if !slices.Equal(e.AmbiguousSessions, []string{"cls-batch"}) || batchAllocated || e.TaskCost["lead-01"] == nil {
		t.Fatalf("a batch session is ambiguous: no per-task cost for its tasks: %s", mustMarshal(t, e))
	}
	assertCostPerAccepted(t, e, 4, 6) // the batch session's cost stays in the cohort
}

func assertExtractionCohort(t *testing.T, e cohortEconomics) {
	t.Helper()
	if e.Attempted != 5 || e.Accepted != 0 || e.Rejected != 5 || e.Cost == nil || *e.Cost <= 0 || e.CostPerAcceptedTask != nil || !slices.Equal(e.Reasons, []string{"no_accepted_tasks"}) {
		t.Fatalf("no accepted task: the spend is real and cost per accepted task is unavailable: %s", mustMarshal(t, e))
	}
}

// assertUnallocatedReconciles: spend in sessions no task claims (the
// warm-up and the requests without execution identity) is unallocated, in
// no cohort, and cohorts plus unallocated spend equal the use case's
// recorded amounts.
func assertUnallocatedReconciles(t *testing.T, dir, agent string, report benchmarkReport, receipts map[string]*costs.Receipt) {
	t.Helper()
	cohorts, contested, unallocated, unallocatedRecords := allocation(report, receipts)
	whole := readScopedReceipt(t, dir, agent, "")
	if _, ok := knownTotal(whole); !ok || unallocatedRecords != 3 || unallocated[whole.Currency] <= 0 || len(contested) > 0 {
		t.Fatalf("unallocated: %d records, %v; use case %s", unallocatedRecords, unallocated, mustMarshal(t, whole))
	}
	assertAmountsReconcile(t, "cohorts + unallocated", whole.Amounts, cohorts, unallocated)
}
