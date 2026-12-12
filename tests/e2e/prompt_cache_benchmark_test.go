//go:build e2e

package e2e

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dativo-io/talon/internal/costs"
	"github.com/dativo-io/talon/internal/pricing"
)

// Provider prompt-cache benchmark (#584). Benchmark tooling outside the
// runtime: it drives the built binary as a client would, reads the usage
// the provider returned and Talon's receipts, and compares them.
//
//   - TestE2E_PromptCacheBenchmark_Deterministic always runs, against a
//     local provider that simulates a prompt cache. Its rows are MOCKED:
//     they prove Talon's accounting of what a provider reports, and say
//     nothing about any provider's real cache behaviour or prices.
//   - TestE2E_PromptCacheBenchmark_Live runs only when explicitly enabled,
//     with real credentials and an existing spend ledger. Without them it
//     is NOT RUN.
//
// Talon forwards the client's cache settings unchanged in every row: the
// harness is the client, and it is the harness that sends them.

// ---- Aggregate spend ledger ------------------------------------------------

// spendLedger is the aggregate limit of the whole experiment: one
// append-only file across providers, workloads, retries and days. Talon's
// budgets are per use case and admit on a flat estimate, so they are not
// this limit. Every call reserves its worst case before it is sent and is
// refused when the ledger would pass the cap; a call whose outcome is
// unknown keeps its worst case.
type spendLedger struct {
	path   string
	capUSD float64
}

type ledgerLine struct {
	At     string  `json:"at"`
	ID     string  `json:"id"`
	Kind   string  `json:"kind"` // reserve | settle
	Target string  `json:"target,omitempty"`
	USD    float64 `json:"usd"`
}

var errLedgerCap = errors.New("spend ledger: the reservation would exceed the cap")

// openSpendLedger opens an existing ledger. A missing, unreadable or
// inconsistent ledger stops the run: it is never created or reset here.
func openSpendLedger(path string, capUSD float64) (*spendLedger, error) {
	l := &spendLedger{path: path, capUSD: capUSD}
	if _, err := l.committed(); err != nil {
		return nil, err
	}
	return l, nil
}

// committed is what the experiment has spent or may have spent: the settled
// amount of each call, or its reservation while no outcome is recorded.
func (l *spendLedger) committed() (float64, error) {
	f, err := os.Open(l.path)
	if err != nil {
		return 0, fmt.Errorf("spend ledger: %w (create it once with an empty file; it is never reset)", err)
	}
	defer f.Close()
	reserved, settled := map[string]float64{}, map[string]float64{}
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		if strings.TrimSpace(sc.Text()) == "" {
			continue
		}
		var line ledgerLine
		dec := json.NewDecoder(strings.NewReader(sc.Text()))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&line); err != nil {
			return 0, fmt.Errorf("spend ledger: line %d is not a ledger entry: %w", n, err)
		}
		_, known := reserved[line.ID]
		switch {
		case line.ID == "" || math.IsNaN(line.USD) || math.IsInf(line.USD, 0) || line.USD < 0:
			return 0, fmt.Errorf("spend ledger: line %d has no id or an invalid amount", n)
		case line.Kind == "reserve" && !known:
			reserved[line.ID] = line.USD
		case line.Kind == "settle" && known:
			settled[line.ID] = line.USD
		default:
			return 0, fmt.Errorf("spend ledger: line %d (%s %s) does not follow from the lines before it", n, line.Kind, line.ID)
		}
	}
	if err := sc.Err(); err != nil {
		return 0, fmt.Errorf("spend ledger: %w", err)
	}
	total := 0.0
	for id, worst := range reserved {
		if final, ok := settled[id]; ok {
			total += final
		} else {
			total += worst
		}
	}
	return total, nil
}

// exclusive runs fn while holding the ledger's lock file. A lock left by
// another or a crashed run stops this one; it is removed by hand.
func (l *spendLedger) exclusive(fn func() error) error {
	lock := l.path + ".lock"
	f, err := os.OpenFile(lock, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("spend ledger: locked (%s): %w", lock, err)
	}
	_ = f.Close()
	defer os.Remove(lock)
	return fn()
}

func (l *spendLedger) append(line ledgerLine) error {
	line.At = time.Now().UTC().Format(time.RFC3339)
	b, err := json.Marshal(line)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(l.path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("spend ledger: %w", err)
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		_ = f.Close()
		return fmt.Errorf("spend ledger: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("spend ledger: %w", err)
	}
	return f.Close()
}

// reserve records a call's worst case before the call is sent.
func (l *spendLedger) reserve(id, target string, worstUSD float64) error {
	return l.exclusive(func() error {
		spent, err := l.committed()
		if err != nil {
			return err
		}
		if spent+worstUSD > l.capUSD {
			return fmt.Errorf("%w: %.6f committed + %.6f reserved > %.2f", errLedgerCap, spent, worstUSD, l.capUSD)
		}
		return l.append(ledgerLine{ID: id, Kind: "reserve", Target: target, USD: worstUSD})
	})
}

// settle replaces a reservation by the highest of the costs observed for
// the call (Talon's recorded cost, the cost hand-priced from raw usage).
func (l *spendLedger) settle(id string, observedUSD ...float64) error {
	final := 0.0
	for _, c := range observedUSD {
		final = math.Max(final, c)
	}
	return l.exclusive(func() error {
		if _, err := l.committed(); err != nil {
			return err
		}
		return l.append(ledgerLine{ID: id, Kind: "settle", USD: final})
	})
}

func TestE2E_PromptCacheBenchmark_Ledger(t *testing.T) {
	dir := t.TempDir()
	if _, err := openSpendLedger(filepath.Join(dir, "absent.jsonl"), 10); err == nil {
		t.Fatal("a missing ledger must stop the run")
	}
	path := filepath.Join(dir, "ledger.jsonl")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := openSpendLedger(path, 1.00)
	if err != nil {
		t.Fatal(err)
	}
	committed := func(want float64, what string) {
		t.Helper()
		got, err := l.committed()
		if err != nil || math.Abs(got-want) > 1e-12 {
			t.Fatalf("%s: committed %.6f (%v), want %.6f", what, got, err, want)
		}
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(l.reserve("a", "x", 0.40))
	committed(0.40, "a reservation counts in full")
	must(l.settle("a", 0.05, 0.07))
	committed(0.07, "settled at the higher of the observed costs")
	must(l.reserve("b", "x", 0.50))
	committed(0.57, "an unknown outcome keeps its worst case")
	if err := l.reserve("c", "x", 0.44); !errors.Is(err, errLedgerCap) {
		t.Fatalf("0.57 + 0.44 exceeds 1.00: want the cap error, got %v", err)
	}
	committed(0.57, "a refused reservation is not recorded")
	must(l.reserve("c", "x", 0.43))
	committed(1.00, "exactly the cap is admitted")

	// Another run, another day: the same file, the same total.
	again, err := openSpendLedger(path, 1.00)
	must(err)
	if err := again.reserve("d", "x", 0.01); !errors.Is(err, errLedgerCap) {
		t.Fatalf("the cap holds across runs: got %v", err)
	}

	// A lock held by another run stops this one, and nothing is written.
	must(os.WriteFile(path+".lock", nil, 0o600))
	if err := l.settle("b", 0.01); err == nil {
		t.Fatal("a held lock must stop the run")
	}
	must(os.Remove(path + ".lock"))
	committed(1.00, "nothing was written under a foreign lock")

	// A ledger that does not parse, or settles a call it never reserved, is
	// not trusted.
	for _, bad := range []string{"not json\n", `{"id":"z","kind":"settle","usd":1}` + "\n", `{"id":"z","kind":"reserve","usd":-1}` + "\n"} {
		p := filepath.Join(dir, "bad.jsonl")
		must(os.WriteFile(p, []byte(bad), 0o600))
		if _, err := openSpendLedger(p, 10); err == nil {
			t.Fatalf("ledger %q must be refused", bad)
		}
	}
}

// ---- Targets, requests, raw usage ------------------------------------------

const (
	apiMessages  = "anthropic-messages"
	apiChat      = "openai-chat"
	apiResponses = "openai-responses"

	cacheNone     = "none"      // the client sends no cache setting
	cacheAuto     = "auto"      // Anthropic top-level automatic control
	cacheSystem   = "system"    // Anthropic breakpoint at the end of the system prompt
	cacheSystem1h = "system-1h" // the same, 1-hour retention
)

// benchTarget is one provider API and model, with the rates the harness
// prices raw usage with. They are written out here, not read from Talon:
// the comparison is against an independent calculation.
type benchTarget struct {
	Name, Provider, API, Model string
	Rates                      pricing.ModelPricing
}

type benchRequest struct {
	System, User string
	History      []string // earlier turns of a Messages conversation: user, assistant, user, ...
	Cache        string
	Stream       bool
	MaxTokens    int
}

// rawUsage is what the provider reported to the client, by class.
// CacheFields is false when the response carried no cache telemetry.
type rawUsage struct {
	Fresh, Read, Write, WriteExtended, Output int
	CacheFields                               bool
}

func (u rawUsage) plus(o rawUsage) rawUsage {
	return rawUsage{u.Fresh + o.Fresh, u.Read + o.Read, u.Write + o.Write, u.WriteExtended + o.WriteExtended, u.Output + o.Output, u.CacheFields || o.CacheFields}
}

// handPrice is tokens × rate by class, written out.
func handPrice(r pricing.ModelPricing, u rawUsage) float64 {
	return (float64(u.Fresh)*r.InputPer1M + float64(u.Read)*r.CacheReadPer1M +
		float64(u.Write-u.WriteExtended)*r.CacheWritePer1M + float64(u.WriteExtended)*r.CacheWriteExtendedPer1M +
		float64(u.Output)*r.OutputPer1M) / 1e6
}

// worstCase bounds a call before it is sent: every byte pair of the request
// as a token at the model's highest input-side rate, plus the output cap.
func worstCase(r pricing.ModelPricing, body []byte, maxTokens int) float64 {
	rate := math.Max(math.Max(r.InputPer1M, r.CacheWritePer1M), r.CacheWriteExtendedPer1M)
	return (float64(len(body)/2+256)*rate + float64(maxTokens)*r.OutputPer1M) / 1e6
}

func (q benchRequest) body(tg benchTarget) []byte {
	m := map[string]any{"model": tg.Model}
	if q.Stream {
		m["stream"] = true
	}
	switch tg.API {
	case apiMessages:
		m["max_tokens"] = q.MaxTokens
		var messages []any
		for i, text := range append(append([]string{}, q.History...), q.User) {
			messages = append(messages, map[string]any{"role": []string{"user", "assistant"}[i%2], "content": text})
		}
		m["messages"] = messages
		block := map[string]any{"type": "text", "text": q.System}
		switch q.Cache {
		case cacheAuto:
			m["cache_control"] = map[string]any{"type": "ephemeral"}
		case cacheSystem:
			block["cache_control"] = map[string]any{"type": "ephemeral"}
		case cacheSystem1h:
			block["cache_control"] = map[string]any{"type": "ephemeral", "ttl": "1h"}
		}
		m["system"] = []any{block}
	case apiChat:
		m["max_completion_tokens"] = q.MaxTokens
		m["messages"] = []any{map[string]any{"role": "system", "content": q.System}, map[string]any{"role": "user", "content": q.User}}
		if q.Stream {
			m["stream_options"] = map[string]any{"include_usage": true}
		}
	case apiResponses:
		m["max_output_tokens"] = q.MaxTokens
		m["instructions"] = q.System
		m["input"] = q.User
	}
	b, _ := json.Marshal(m)
	return b
}

func (tg benchTarget) path() string {
	switch tg.API {
	case apiMessages:
		return "/v1/proxy/anthropic/v1/messages"
	case apiChat:
		return "/v1/proxy/" + tg.Provider + "/v1/chat/completions"
	default:
		return "/v1/proxy/" + tg.Provider + "/v1/responses"
	}
}

// usageOf reads the usage block a provider API returns, as the client sees
// it. ok is false when there is none, or when a count is not a whole number
// in range: the outcome of that call is then unknown to the harness.
func usageOf(api string, u map[string]any) (out rawUsage, ok bool) {
	valid := true
	n := func(m map[string]any, k string) (int, bool) {
		f, has := m[k].(float64)
		if has && (f < 0 || f > pricing.MaxTokenCount || f != math.Trunc(f)) {
			valid = false
			return 0, true
		}
		return int(f), has
	}
	sub := func(m map[string]any, k string) map[string]any { s, _ := m[k].(map[string]any); return s }
	if u == nil {
		return out, false
	}
	switch api {
	case apiMessages:
		var hasRead, hasWrite bool
		out.Fresh, _ = n(u, "input_tokens")
		out.Output, _ = n(u, "output_tokens")
		out.Read, hasRead = n(u, "cache_read_input_tokens")
		out.Write, hasWrite = n(u, "cache_creation_input_tokens")
		out.WriteExtended, _ = n(sub(u, "cache_creation"), "ephemeral_1h_input_tokens")
		out.CacheFields = hasRead && hasWrite
	default:
		total, details := "prompt_tokens", "prompt_tokens_details"
		outKey := "completion_tokens"
		if api == apiResponses {
			total, details, outKey = "input_tokens", "input_tokens_details", "output_tokens"
		}
		prompt, _ := n(u, total)
		out.Output, _ = n(u, outKey)
		d := sub(u, details)
		out.Read, out.CacheFields = n(d, "cached_tokens")
		out.Write, _ = n(d, "cache_write_tokens")
		out.WriteExtended, _ = n(sub(d, "cache_write_tokens_details"), "ttl_12h_tokens")
		out.Fresh = prompt - out.Read - out.Write
	}
	return out, valid && out.Fresh >= 0
}

// readResponse extracts the usage and, for a whole-body response, the
// answer text from what the client received.
func readResponse(api string, stream bool, body []byte) (usage rawUsage, answer string, ok bool) {
	if !stream {
		var doc map[string]any
		if json.Unmarshal(body, &doc) != nil {
			return usage, "", false
		}
		u, _ := doc["usage"].(map[string]any)
		usage, ok = usageOf(api, u)
		return usage, answerOf(api, doc), ok
	}
	for _, line := range strings.Split(string(body), "\n") {
		payload, isData := strings.CutPrefix(line, "data: ")
		var ev map[string]any
		if !isData || json.Unmarshal([]byte(payload), &ev) != nil {
			continue
		}
		u, _ := ev["usage"].(map[string]any)
		if m, _ := ev["message"].(map[string]any); m != nil && u == nil {
			u, _ = m["usage"].(map[string]any)
		}
		if r, _ := ev["response"].(map[string]any); r != nil && u == nil {
			u, _ = r["usage"].(map[string]any)
		}
		got, has := usageOf(api, u)
		if !has {
			continue
		}
		if api == apiMessages && ok {
			// message_delta carries the final output count only.
			usage.Output = got.Output
			continue
		}
		usage, ok = got, true
	}
	return usage, "", ok
}

func answerOf(api string, doc map[string]any) string {
	first := func(v any) map[string]any {
		a, _ := v.([]any)
		if len(a) == 0 {
			return nil
		}
		m, _ := a[len(a)-1].(map[string]any)
		return m
	}
	switch api {
	case apiMessages:
		s, _ := first(doc["content"])["text"].(string)
		return s
	case apiChat:
		m, _ := first(doc["choices"])["message"].(map[string]any)
		s, _ := m["content"].(string)
		return s
	default:
		s, _ := first(first(doc["output"])["content"])["text"].(string)
		return s
	}
}

// ---- Driver ------------------------------------------------------------------

type benchRow struct {
	Scenario, Target, Model, Cache string
	Stream                         bool
	Calls                          int
	Raw                            rawUsage
	HandUSD, TalonUSD              float64
	TalonTokens                    rawUsage
	Accepted, Evaluated            int
	TTFBms                         []int64
}

type benchDriver struct {
	t                 *testing.T
	dir, url, agent   string
	key               string
	ledger            *spendLedger
	run               string
	seq               int
	rows              []benchRow
	byModel           map[string]rawUsage
	requireEveryUsage bool
	// stopOnFailure ends a provider's run at its first call without a 200:
	// each such call leaves its worst case in the ledger, so a rejected
	// credential or an outage must not be repeated request after request.
	stopOnFailure bool
	blocked       map[string]string // provider → why its run ended
}

// notSent is the status of a call that was neither reserved nor sent.
const notSent = -1

// errorClass is the machine-readable part of an error body (type and code),
// bounded; the message text is not logged.
func errorClass(body []byte) string {
	var doc struct {
		Type  string `json:"type"`
		Error struct {
			Type string `json:"type"`
			Code any    `json:"code"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &doc) != nil {
		return "body is not JSON"
	}
	class := strings.TrimSpace(fmt.Sprintf("%s %s", doc.Error.Type, doc.Type))
	if doc.Error.Code != nil {
		class += fmt.Sprintf(" code=%v", doc.Error.Code)
	}
	if len(class) > 120 {
		class = class[:120]
	}
	return class
}

// call sends one request through the gateway under the ledger and returns
// what the client received. usageOK is false when no usage came back.
func (d *benchDriver) call(tg benchTarget, q benchRequest) (session string, usage rawUsage, answer string, ttfb time.Duration, status int, usageOK bool) {
	d.t.Helper()
	if d.blocked[tg.Provider] != "" {
		return "", usage, "", 0, notSent, false
	}
	d.seq++
	session = fmt.Sprintf("%s-%03d", d.run, d.seq)
	body := q.body(tg)
	if err := d.ledger.reserve(session, tg.Name, worstCase(tg.Rates, body, q.MaxTokens)); err != nil {
		d.t.Fatalf("call %s not sent: %v", session, err)
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, d.url+tg.path(), bytes.NewReader(body))
	if err != nil {
		d.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+d.key)
	req.Header.Set("X-Talon-Session-ID", session)
	if tg.API == apiMessages {
		req.Header.Set("anthropic-version", "2023-06-01")
	}
	start := time.Now()
	resp, err := (&http.Client{Timeout: 5 * time.Minute}).Do(req)
	if err != nil {
		d.t.Logf("call %s: %v (outcome unknown: its worst case stays in the ledger)", session, err)
		if d.stopOnFailure {
			d.blocked[tg.Provider] = "no response"
		}
		return session, usage, "", 0, 0, false
	}
	defer resp.Body.Close()
	ttfb = time.Since(start)
	got, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		why := fmt.Sprintf("HTTP %d [%s]", resp.StatusCode, errorClass(got))
		d.t.Logf("call %s: %s (its worst case stays in the ledger)", session, why)
		if d.stopOnFailure {
			d.blocked[tg.Provider] = why
		}
		return session, usage, "", ttfb, resp.StatusCode, false
	}
	usage, answer, usageOK = readResponse(tg.API, q.Stream, got)
	return session, usage, answer, ttfb, resp.StatusCode, usageOK
}

// scenario runs requests against one target and records the row: the raw
// usage, its hand-priced cost, and what Talon recorded for the same calls.
func (d *benchDriver) scenario(name string, tg benchTarget, accept func(answer string) bool, reqs ...benchRequest) benchRow {
	d.t.Helper()
	row := benchRow{Scenario: name, Target: tg.Name, Model: tg.Model, Cache: reqs[0].Cache, Stream: reqs[0].Stream}
	for _, q := range reqs {
		d.one(&row, tg, q, accept)
	}
	if row.Calls > 0 {
		d.rows = append(d.rows, row)
	}
	return row
}

// conversation runs one multi-turn exchange as a single row: every turn
// resends the turns before it, with the answers the model gave.
func (d *benchDriver) conversation(name string, tg benchTarget, first benchRequest, laterUsers ...string) benchRow {
	d.t.Helper()
	row := benchRow{Scenario: name, Target: tg.Name, Model: tg.Model, Cache: first.Cache}
	q := first
	for i := 0; ; i++ {
		answer, ok := d.one(&row, tg, q, nil)
		if !ok || answer == "" || i == len(laterUsers) {
			break
		}
		q.History = append(q.History, q.User, answer)
		q.User = laterUsers[i]
	}
	if row.Calls > 0 {
		d.rows = append(d.rows, row)
	}
	return row
}

// one sends a request and adds it to the row. ok is false when the call
// has no known outcome; its worst case then stays in the ledger.
func (d *benchDriver) one(row *benchRow, tg benchTarget, q benchRequest, accept func(answer string) bool) (answer string, ok bool) {
	d.t.Helper()
	session, usage, answer, ttfb, status, ok := d.call(tg, q)
	if status == notSent {
		return "", false
	}
	row.Calls++
	if status != http.StatusOK {
		return "", false
	}
	row.TTFBms = append(row.TTFBms, ttfb.Milliseconds())
	r := readScopedReceipt(d.t, d.dir, d.agent, session)
	talon := 0.0
	for _, a := range r.Amounts {
		talon += a
	}
	row.TalonUSD += talon
	tt := r.Tokens
	row.TalonTokens = row.TalonTokens.plus(rawUsage{int(tt.Input), int(tt.CacheRead), int(tt.CacheWrite), int(tt.CacheWriteExtended), int(tt.Output), tt.RecordsWithUsage > tt.RecordsWithoutCacheCount})
	if !ok {
		if d.requireEveryUsage {
			d.t.Errorf("%s: call %s returned no usage", row.Scenario, session)
		}
		return "", false
	}
	hand := handPrice(tg.Rates, usage)
	if err := d.ledger.settle(session, hand, talon); err != nil {
		d.t.Fatalf("ledger: %v", err)
	}
	row.Raw = row.Raw.plus(usage)
	row.HandUSD += hand
	d.byModel[tg.Model] = d.byModel[tg.Model].plus(usage)
	if accept != nil && !q.Stream {
		row.Evaluated++
		if accept(answer) {
			row.Accepted++
		}
	}
	return answer, true
}

// agrees asserts that Talon recorded what the provider reported, and priced
// it as the hand calculation does.
func (d *benchDriver) agrees(row benchRow) {
	d.t.Helper()
	raw, got := row.Raw, row.TalonTokens
	raw.CacheFields, got.CacheFields = false, false
	if raw != got {
		d.t.Errorf("%s (%s): Talon recorded tokens %+v, the provider reported %+v", row.Scenario, row.Target, got, raw)
	}
	if math.Abs(row.HandUSD-row.TalonUSD) > 1e-9 {
		d.t.Errorf("%s (%s): Talon recorded %.9f, raw usage at the listed rates is %.9f", row.Scenario, row.Target, row.TalonUSD, row.HandUSD)
	}
}

func (d *benchDriver) report(label string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "\nPrompt-cache benchmark, %s\n%-34s %-18s %-7s %5s %8s %8s %8s %8s %7s %13s %13s %9s\n", label,
		"scenario", "target", "cache", "calls", "fresh", "read", "write", "ext", "output", "hand USD", "Talon USD", "accepted")
	for _, r := range d.rows {
		accepted := "n/a"
		if r.Evaluated > 0 {
			accepted = fmt.Sprintf("%d/%d", r.Accepted, r.Evaluated)
		}
		cache := r.Cache
		if r.Stream {
			cache += "+sse"
		}
		fmt.Fprintf(&b, "%-34s %-18s %-7s %5d %8d %8d %8d %8d %7d %13.9f %13.9f %9s\n", r.Scenario, r.Target, cache, r.Calls,
			r.Raw.Fresh, r.Raw.Read, r.Raw.Write, r.Raw.WriteExtended, r.Raw.Output, r.HandUSD, r.TalonUSD, accepted)
	}
	return b.String()
}

// periodEconomics reads the cache economics of the use case today, per model.
func (d *benchDriver) periodEconomics() map[string]costs.ModelCacheEconomics {
	d.t.Helper()
	out, stderr, code := RunTalon(d.t, d.dir, nil, "costs", "--json", "--period", "today", "--agent", d.agent)
	if code != 0 {
		d.t.Fatalf("costs --period: %d\n%s", code, stderr)
	}
	var rep costs.PeriodReport
	mustJSON(d.t, out, &rep)
	byModel := map[string]costs.ModelCacheEconomics{}
	for _, m := range rep.Current.CacheEconomicsByModel {
		byModel[m.Model] = m
	}
	return byModel
}

// syntheticPrefix is a stable instruction text of about n tokens (4
// characters each), unique per seed. Synthetic and public by construction.
func syntheticPrefix(seed string, tokens int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Reference handbook %s for a fictional office-supplies company. Classify enquiries by urgency. ", seed)
	for i := 1; b.Len() < tokens*4; i++ {
		fmt.Fprintf(&b, "Rule %s-%d: an enquiry that names a deadline within one week is high urgency; one that says there is no rush is low; anything else is normal. ", seed, i)
	}
	return b.String()[:tokens*4]
}

// urgencyTasks are public synthetic enquiries with their expected urgency,
// and the independent acceptance check (evaluate) over the answer.
func urgencyTasks(t *testing.T) (tasks []benchmarkTask) {
	t.Helper()
	for _, task := range loadBenchmarkTasks(t) {
		if task.cohort == "classification" {
			tasks = append(tasks, task)
		}
	}
	sort.Slice(tasks, func(i, j int) bool { return tasks[i].id < tasks[j].id })
	if len(tasks) < 4 {
		t.Fatalf("need at least 4 classification tasks, have %d", len(tasks))
	}
	return tasks
}

const urgencyInstruction = ` Answer with JSON only, exactly {"urgency":"high"}, {"urgency":"normal"} or {"urgency":"low"}.`

// startBenchGateway scaffolds one use case behind the gateway. dailyUSD,
// when set, replaces the use case's daily budget: a second line behind the
// ledger, not the limit itself.
func startBenchGateway(t *testing.T, agent, key string, baseURLs, secrets map[string]string, pricingYAML string, dailyUSD float64) (dir, url string, stop func()) {
	t.Helper()
	dir = t.TempDir()
	if _, stderr, code := RunTalon(t, dir, nil, "init", "--scaffold", "--name", agent); code != 0 {
		t.Fatalf("talon init: %d\n%s", code, stderr)
	}
	if dailyUSD > 0 {
		agentPath := filepath.Join(dir, "agent.talon.yaml")
		agentYAML, err := os.ReadFile(agentPath)
		dailyRe := regexp.MustCompile(`(?m)^(\s*daily:\s*)[0-9.]+`)
		if err != nil || !dailyRe.Match(agentYAML) {
			t.Fatalf("scaffold changed; expected a cost_limits.daily line (%v)", err)
		}
		if err := os.WriteFile(agentPath, dailyRe.ReplaceAll(agentYAML, []byte(fmt.Sprintf("${1}%.2f", dailyUSD))), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfgPath := filepath.Join(dir, "talon.config.yaml")
	cfg, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	block := "\ngateway:\n  enabled: true\n  listen_prefix: \"/v1/proxy\"\n  providers:\n"
	for _, p := range []string{"anthropic", "openai"} {
		if baseURLs[p] != "" {
			block += fmt.Sprintf("    %s:\n      enabled: true\n      secret_name: \"%s-api-key\"\n      base_url: %q\n", p, p, baseURLs[p])
		}
	}
	if err := os.WriteFile(cfgPath, append(cfg, []byte(block)...), 0o600); err != nil {
		t.Fatal(err)
	}
	if pricingYAML != "" {
		if err := os.WriteFile(filepath.Join(dir, "pricing", "models.yaml"), []byte(pricingYAML), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	secrets[agent+"-talon-key"] = key
	for name, value := range secrets {
		// The value goes in on stdin, never in the argument list.
		cmd := exec.Command(binaryPath, "secrets", "set", name)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "TALON_DATA_DIR="+dir, "TALON_SECRETS_KEY="+testSecretsKey, "TALON_SIGNING_KEY="+testSigningKey)
		cmd.Stdin = strings.NewReader(value)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("secrets set %s: %v\n%s", name, err, bytes.ReplaceAll(out, []byte(value), []byte("[redacted]")))
		}
	}
	port := freePort(t)
	stop = startConsoleServe(t, dir, port, nil)
	return dir, fmt.Sprintf("http://127.0.0.1:%d", port), stop
}

// ---- A local provider that simulates a prompt cache -----------------------

// cachingProvider answers the three APIs and reports usage as a provider
// with a prompt cache would: a cacheable prefix that was stored before is
// read, the rest of it is written, and a prefix below the minimum length is
// not cached. One token is four characters. It keeps every request as it
// arrived and every usage block it returned.
type cachingProvider struct {
	mu        sync.Mutex
	stored    map[string]bool
	minTokens int
	received  [][]byte
	returned  []rawUsage
	answer    func(user string) string
}

func tok(s string) int { return (len(s) + 3) / 4 }

func (p *cachingProvider) lookup(api, prefix string) (read, write int) {
	if tok(prefix) < p.minTokens {
		return 0, 0
	}
	longest := 0
	for k := range p.stored {
		s, same := strings.CutPrefix(k, api+"\x00")
		if same && strings.HasPrefix(prefix, s) && len(s) > longest {
			longest = len(s)
		}
	}
	p.stored[api+"\x00"+prefix] = true
	read = tok(prefix[:longest])
	return read, tok(prefix) - read
}

func (p *cachingProvider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var req struct {
		Model        string          `json:"model"`
		Stream       bool            `json:"stream"`
		CacheControl json.RawMessage `json:"cache_control"`
		System       []struct {
			Text         string `json:"text"`
			CacheControl *struct {
				TTL string `json:"ttl"`
			} `json:"cache_control"`
		} `json:"system"`
		Messages []struct {
			Role, Content string
		} `json:"messages"`
		Instructions, Input string
	}
	_ = json.Unmarshal(body, &req)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.received = append(p.received, body)
	if strings.HasSuffix(req.Model, "-unauthorized") {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key"}}`)
		return
	}
	if strings.HasSuffix(req.Model, "-fail") {
		http.Error(w, `{"error":{"type":"overloaded_error","message":"simulated"}}`, http.StatusInternalServerError)
		return
	}

	var api, system, user, convo, prefix string
	extended, writesBilled := false, strings.Contains(req.Model, "writes")
	switch {
	case strings.HasSuffix(r.URL.Path, "/messages"):
		api = apiMessages
		for _, m := range req.Messages {
			convo += m.Content
		}
		user = req.Messages[len(req.Messages)-1].Content
		if len(req.System) > 0 {
			system = req.System[0].Text
		}
		switch {
		case len(req.System) > 0 && req.System[0].CacheControl != nil:
			prefix, extended = system, req.System[0].CacheControl.TTL == "1h"
		case len(req.CacheControl) > 0:
			prefix = system + convo // the breakpoint is on the last block
		}
	case strings.HasSuffix(r.URL.Path, "/chat/completions"):
		api, system, user = apiChat, req.Messages[0].Content, req.Messages[len(req.Messages)-1].Content
		convo, prefix = user, system
	default:
		api, system, user, convo, prefix = apiResponses, req.Instructions, req.Input, req.Input, req.Instructions
	}
	total := tok(system + convo)
	read, write := p.lookup(api, prefix)
	if api != apiMessages && !writesBilled {
		write = 0 // a model without a write charge reports no write count
	}
	text := p.answer(user)
	usage := rawUsage{Fresh: total - read - write, Read: read, Write: write, Output: tok(text), CacheFields: true}
	if extended {
		usage.WriteExtended = write
	}
	textJSON, _ := json.Marshal(text)

	var u string
	switch {
	case strings.HasSuffix(req.Model, "-invalid"):
		u, usage = `{"input_tokens":1e300,"output_tokens":5}`, rawUsage{}
	case strings.HasSuffix(req.Model, "-notelemetry"):
		usage = rawUsage{Fresh: total, Output: tok(text)}
		u = fmt.Sprintf(`{"input_tokens":%d,"output_tokens":%d}`, total, usage.Output)
	case api == apiMessages:
		u = fmt.Sprintf(`{"input_tokens":%d,"output_tokens":%d,"cache_read_input_tokens":%d,"cache_creation_input_tokens":%d,"cache_creation":{"ephemeral_5m_input_tokens":%d,"ephemeral_1h_input_tokens":%d}}`,
			usage.Fresh, usage.Output, read, write, write-usage.WriteExtended, usage.WriteExtended)
	case api == apiChat && writesBilled:
		u = fmt.Sprintf(`{"prompt_tokens":%d,"completion_tokens":%d,"prompt_tokens_details":{"cached_tokens":%d,"cache_write_tokens":%d}}`, total, usage.Output, read, write)
	case api == apiChat:
		u = fmt.Sprintf(`{"prompt_tokens":%d,"completion_tokens":%d,"prompt_tokens_details":{"cached_tokens":%d}}`, total, usage.Output, read)
	case writesBilled:
		u = fmt.Sprintf(`{"input_tokens":%d,"output_tokens":%d,"input_tokens_details":{"cached_tokens":%d,"cache_write_tokens":%d,"cache_write_tokens_details":{"ttl_30m_tokens":%d,"ttl_12h_tokens":0}}}`, total, usage.Output, read, write, write)
	default:
		u = fmt.Sprintf(`{"input_tokens":%d,"output_tokens":%d,"input_tokens_details":{"cached_tokens":%d}}`, total, usage.Output, read)
	}
	p.returned = append(p.returned, usage)

	if !req.Stream {
		w.Header().Set("Content-Type", "application/json")
		switch api {
		case apiMessages:
			fmt.Fprintf(w, `{"id":"msg_b","type":"message","role":"assistant","model":%q,"content":[{"type":"text","text":%s}],"stop_reason":"end_turn","usage":%s}`, req.Model, textJSON, u)
		case apiChat:
			fmt.Fprintf(w, `{"id":"chatcmpl_b","object":"chat.completion","model":%q,"choices":[{"index":0,"message":{"role":"assistant","content":%s},"finish_reason":"stop"}],"usage":%s}`, req.Model, textJSON, u)
		default:
			fmt.Fprintf(w, `{"id":"resp_b","object":"response","status":"completed","model":%q,"output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":%s}]}],"usage":%s}`, req.Model, textJSON, u)
		}
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	switch api {
	case apiMessages:
		start := strings.Replace(u, fmt.Sprintf(`"output_tokens":%d`, usage.Output), `"output_tokens":1`, 1)
		fmt.Fprintf(w, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_b\",\"type\":\"message\",\"role\":\"assistant\",\"model\":%q,\"usage\":%s}}\n\n", req.Model, start)
		fmt.Fprintf(w, "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":%s}}\n\n", textJSON)
		fmt.Fprintf(w, "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":%d}}\n\n", usage.Output)
		fmt.Fprint(w, "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
	case apiChat:
		fmt.Fprintf(w, "data: {\"id\":\"chatcmpl_b\",\"object\":\"chat.completion.chunk\",\"model\":%q,\"choices\":[{\"index\":0,\"delta\":{\"content\":%s}}]}\n\n", req.Model, textJSON)
		fmt.Fprintf(w, "data: {\"id\":\"chatcmpl_b\",\"object\":\"chat.completion.chunk\",\"model\":%q,\"choices\":[],\"usage\":%s}\n\ndata: [DONE]\n\n", req.Model, u)
	default:
		fmt.Fprintf(w, "data: {\"type\":\"response.output_text.delta\",\"delta\":%s}\n\n", textJSON)
		fmt.Fprintf(w, "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_b\",\"status\":\"completed\",\"usage\":%s}}\n\n", u)
	}
}

// ---- Deterministic leg (mocked) --------------------------------------------

const benchPricing = `version: "1"
revision: "bench-584.1"
currency: USD
providers:
  anthropic:
    models:
      bench-claude: &claude {input_per_1m: 3.00, output_per_1m: 15.00, cache_read_per_1m: 0.30, cache_write_per_1m: 3.75, cache_write_extended_per_1m: 6.00}
      bench-claude-oneshot: *claude
      bench-claude-multiturn: *claude
      bench-claude-notelemetry: *claude
      bench-claude-invalid: *claude
      bench-claude-fail: *claude
      bench-claude-unauthorized: *claude
  openai:
    models:
      bench-gpt: {input_per_1m: 2.00, output_per_1m: 10.00, cache_read_per_1m: 0.20}
      bench-gpt-writes: {input_per_1m: 2.00, output_per_1m: 10.00, cache_read_per_1m: 0.20, cache_write_per_1m: 2.50, cache_write_extended_per_1m: 5.00}
`

func TestE2E_PromptCacheBenchmark_Deterministic(t *testing.T) {
	tasks := urgencyTasks(t)
	expected := map[string]benchmarkTask{}
	for _, task := range tasks {
		expected[task.prompt+urgencyInstruction] = task
	}
	provider := &cachingProvider{stored: map[string]bool{}, minTokens: 256, answer: func(user string) string {
		// The scripted model answers each task with its expected urgency.
		var exp struct {
			Urgency string `json:"urgency"`
		}
		_ = json.Unmarshal(expected[user].expect, &exp)
		return fmt.Sprintf(`{"urgency":%q}`, exp.Urgency)
	}}
	upstream := httptest.NewServer(provider)
	defer upstream.Close()

	const agent, key = "cache-bench", "talon-e2e-cache-bench-key-0001"
	dir, url, stop := startBenchGateway(t, agent, key, map[string]string{"anthropic": upstream.URL, "openai": upstream.URL},
		map[string]string{"anthropic-api-key": "sk-fake-e2e-anthropic", "openai-api-key": "sk-fake-e2e-openai"}, benchPricing, 0)
	defer stop()

	ledgerPath := filepath.Join(t.TempDir(), "ledger.jsonl")
	if err := os.WriteFile(ledgerPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	ledger, err := openSpendLedger(ledgerPath, 10)
	if err != nil {
		t.Fatal(err)
	}
	d := &benchDriver{t: t, dir: dir, url: url, agent: agent, key: key, ledger: ledger, run: "mock", byModel: map[string]rawUsage{}, blocked: map[string]string{}, requireEveryUsage: true}

	claudeRates := pricing.ModelPricing{InputPer1M: 3, OutputPer1M: 15, CacheReadPer1M: 0.3, CacheWritePer1M: 3.75, CacheWriteExtendedPer1M: 6}
	claude := benchTarget{"anthropic messages", "anthropic", apiMessages, "bench-claude", claudeRates}
	oneshot := benchTarget{"anthropic messages", "anthropic", apiMessages, "bench-claude-oneshot", claudeRates}
	gptChat := benchTarget{"openai chat", "openai", apiChat, "bench-gpt", pricing.ModelPricing{InputPer1M: 2, OutputPer1M: 10, CacheReadPer1M: 0.2}}
	gptWrites := pricing.ModelPricing{InputPer1M: 2, OutputPer1M: 10, CacheReadPer1M: 0.2, CacheWritePer1M: 2.5, CacheWriteExtendedPer1M: 5}
	gptResponses := benchTarget{"openai responses", "openai", apiResponses, "bench-gpt-writes", gptWrites}
	gptChatWrites := benchTarget{"openai chat", "openai", apiChat, "bench-gpt-writes", gptWrites}

	next := 0
	req := func(system, cache string, stream bool) (benchRequest, benchmarkTask) {
		task := tasks[next%len(tasks)]
		next++
		return benchRequest{System: system, User: task.prompt + urgencyInstruction, Cache: cache, Stream: stream, MaxTokens: 64}, task
	}
	run := func(name string, tg benchTarget, system, cache string, stream bool, calls int) benchRow {
		t.Helper()
		var reqs []benchRequest
		var last benchmarkTask
		for i := 0; i < calls; i++ {
			q, task := req(system, cache, stream)
			reqs, last = append(reqs, q), task
		}
		accept := func(answer string) bool { return evaluate(t, last, answer) }
		if calls != 1 {
			accept = func(answer string) bool { return strings.Contains(answer, `"urgency"`) }
		}
		row := d.scenario(name, tg, accept, reqs...)
		d.agrees(row)
		if row.Evaluated != row.Accepted {
			t.Errorf("%s: %d of %d answers accepted", name, row.Accepted, row.Evaluated)
		}
		return row
	}
	want := func(row benchRow, what string, ok bool) {
		t.Helper()
		if !ok {
			t.Errorf("%s: %s; raw usage %+v", row.Scenario, what, row.Raw)
		}
	}

	// Anthropic Messages, breakpoint at the end of the system prompt.
	large, other := syntheticPrefix("A", 3000), syntheticPrefix("B", 3000)
	row := run("uncached baseline", claude, syntheticPrefix("U", 3000), cacheNone, false, 1)
	want(row, "no cache setting: nothing read or written", row.Raw.Read == 0 && row.Raw.Write == 0 && row.Raw.Fresh > 3000)
	row = run("cache creation", claude, large, cacheSystem, false, 1)
	want(row, "the prefix is written at the standard class", row.Raw.Write == 3000 && row.Raw.WriteExtended == 0 && row.Raw.Read == 0)
	row = run("warm repeats", claude, large, cacheSystem, false, 3)
	want(row, "the prefix is read on every repeat", row.Raw.Read == 9000 && row.Raw.Write == 0)
	row = run("warm repeat, streaming", claude, large, cacheSystem, true, 1)
	want(row, "the streamed usage carries the read", row.Raw.Read == 3000 && row.Raw.Write == 0)
	row = run("changed prefix", claude, other, cacheSystem, false, 1)
	want(row, "another prefix is written again", row.Raw.Write == 3000 && row.Raw.Read == 0)
	row = run("1-hour retention, creation", claude, syntheticPrefix("H", 3000), cacheSystem1h, false, 1)
	want(row, "the write is in the extended class", row.Raw.Write == 3000 && row.Raw.WriteExtended == 3000)
	row = run("below the minimum length", claude, syntheticPrefix("S", 150), cacheSystem, false, 1)
	want(row, "a short prefix is not cached: a reported zero", row.Raw.Read == 0 && row.Raw.Write == 0 && row.Raw.CacheFields && row.TalonTokens.CacheFields)

	// Low reuse: the top-level automatic control on one-shot requests puts
	// the breakpoint after the varying user message, so every call writes
	// the whole prompt and none reads.
	row = run("one-shot, automatic control", oneshot, syntheticPrefix("O", 3000), cacheAuto, false, 4)
	want(row, "every call writes, none reads", row.Raw.Read == 0 && row.Raw.Write > 4*3000 && row.Raw.Fresh == 0)

	// The same control on a conversation: each turn reads what the turn
	// before it wrote, and writes only what was added.
	multiturn := benchTarget{"anthropic messages", "anthropic", apiMessages, "bench-claude-multiturn", claudeRates}
	q1, _ := req(syntheticPrefix("M", 3000), cacheAuto, false)
	q2, _ := req("", "", false)
	q3, _ := req("", "", false)
	row = d.conversation("3 turns, automatic control", multiturn, q1, q2.User, q3.User)
	d.agrees(row)
	want(row, "turns 2 and 3 read the turns before them", row.Calls == 3 && row.Raw.Read > 2*3000 && row.Raw.Write < 3000+600 && row.Raw.Fresh == 0)

	// OpenAI: caching is automatic; a model without a write charge reports
	// reads only, one with a write charge reports the write subset.
	gptPrefix := syntheticPrefix("G", 3000)
	row = run("first call (chat)", gptChat, gptPrefix, cacheNone, false, 1)
	want(row, "nothing cached yet, and a reported zero", row.Raw.Read == 0 && row.Raw.CacheFields && row.TalonTokens.CacheFields)
	row = run("warm repeats (chat)", gptChat, gptPrefix, cacheNone, false, 2)
	want(row, "cached tokens are a subset of the prompt", row.Raw.Read == 6000)
	row = run("warm repeat, streaming (chat)", gptChat, gptPrefix, cacheNone, true, 1)
	want(row, "the streamed usage carries the read", row.Raw.Read == 3000)
	respPrefix := syntheticPrefix("R", 3000)
	row = run("cache creation (responses)", gptResponses, respPrefix, cacheNone, false, 1)
	want(row, "the write subset with its retention class", row.Raw.Write == 3000 && row.Raw.Read == 0)
	row = run("warm repeat, streaming (responses)", gptResponses, respPrefix, cacheNone, true, 1)
	want(row, "the terminal event carries the read", row.Raw.Read == 3000 && row.Raw.Write == 0)
	row = run("cache creation (chat, write charge)", gptChatWrites, syntheticPrefix("W", 3000), cacheNone, false, 1)
	want(row, "the chat write count is a standard-class write", row.Raw.Write == 3000 && row.Raw.WriteExtended == 0)

	// The client's cache settings reach the provider exactly as sent, and
	// Talon adds none: three client-side configurations (#584 D85).
	for _, cache := range []string{cacheNone, cacheAuto, cacheSystem} {
		q, _ := req(syntheticPrefix("F-"+cache, 600), cache, false)
		before := len(provider.received)
		d.scenario("forwarding: "+cache, claude, nil, q)
		var sent, got map[string]json.RawMessage
		mustJSON(t, string(q.body(claude)), &sent)
		mustJSON(t, string(provider.received[before]), &got)
		for _, field := range []string{"cache_control", "system", "messages"} {
			if !jsonEqual(sent[field], got[field]) {
				t.Errorf("cache setting %q: %s was not forwarded unchanged\n sent %s\n got  %s", cache, field, sent[field], got[field])
			}
		}
		if cache == cacheNone && bytes.Contains(provider.received[before], []byte("cache_control")) {
			t.Errorf("Talon added a cache control the client did not send")
		}
	}

	// Deterministic only: what Talon records when the provider's answer is
	// not what the benchmark assumes.
	noTelemetry := benchTarget{"anthropic messages", "anthropic", apiMessages, "bench-claude-notelemetry", claudeRates}
	q, _ := req(large, cacheSystem, false)
	row = d.scenario("no cache telemetry", noTelemetry, nil, q)
	d.agrees(row)
	want(row, "the cache count is unknown, not zero", !row.Raw.CacheFields && !row.TalonTokens.CacheFields)

	invalid := benchTarget{"anthropic messages", "anthropic", apiMessages, "bench-claude-invalid", claudeRates}
	q, _ = req(large, cacheSystem, false)
	d.requireEveryUsage = false // the next two calls have no usable outcome by design
	row = d.scenario("invalid usage", invalid, nil, q)
	want(row, "no token count is recorded and the estimate is booked", row.TalonTokens == rawUsage{} && row.TalonUSD > 0)

	failing := benchTarget{"anthropic messages", "anthropic", apiMessages, "bench-claude-fail", claudeRates}
	spentBefore, _ := ledger.committed()
	q, _ = req(large, cacheSystem, false)
	row = d.scenario("failed attempt", failing, nil, q)
	spentAfter, _ := ledger.committed()
	if worst := worstCase(claudeRates, q.body(failing), q.MaxTokens); math.Abs(spentAfter-spentBefore-worst) > 1e-12 {
		t.Errorf("a failed call keeps its worst case in the ledger: %.6f, want %.6f", spentAfter-spentBefore, worst)
	}

	// A live run ends a provider at its first call without a 200: the next
	// request is neither reserved nor sent. Last, because it ends this
	// driver's Anthropic calls.
	unauthorized := benchTarget{"anthropic messages", "anthropic", apiMessages, "bench-claude-unauthorized", claudeRates}
	d.stopOnFailure = true
	spentBefore, _ = ledger.committed()
	receivedBefore := len(provider.received)
	qa, _ := req(large, cacheSystem, false)
	qb, _ := req(large, cacheSystem, false)
	row = d.scenario("rejected credential", unauthorized, nil, qa, qb)
	spentAfter, _ = ledger.committed()
	if row.Calls != 1 || len(provider.received) != receivedBefore+1 || !strings.Contains(d.blocked["anthropic"], "401") {
		t.Errorf("after a 401 the provider's run ends: %d calls counted, %d reached the provider, blocked %q", row.Calls, len(provider.received)-receivedBefore, d.blocked["anthropic"])
	}
	if worst := worstCase(claudeRates, qa.body(unauthorized), qa.MaxTokens); math.Abs(spentAfter-spentBefore-worst) > 1e-12 {
		t.Errorf("one rejected call leaves one worst case in the ledger: %.6f, want %.6f", spentAfter-spentBefore, worst)
	}
	d.stopOnFailure = false

	// Talon's cache economics per model, against the raw usage.
	econ := d.periodEconomics()
	check := func(model string, rates pricing.ModelPricing, sign float64) {
		t.Helper()
		u := d.byModel[model]
		input := handPrice(rates, rawUsage{Fresh: u.Fresh, Read: u.Read, Write: u.Write, WriteExtended: u.WriteExtended})
		uncached := float64(u.Fresh+u.Read+u.Write) * rates.InputPer1M / 1e6
		e := econ[model]
		if e.InputCost.Value == nil || e.DifferenceEstimate.Value == nil {
			t.Fatalf("%s: cache economics unavailable: %+v", model, e)
		}
		if math.Abs(*e.InputCost.Value-input) > 1e-9 || math.Abs(*e.DifferenceEstimate.Value-(uncached-input)) > 1e-9 {
			t.Errorf("%s: input cost %.9f, difference %.9f; raw usage gives %.9f and %.9f", model, *e.InputCost.Value, *e.DifferenceEstimate.Value, input, uncached-input)
		}
		if *e.DifferenceEstimate.Value*sign <= 0 {
			t.Errorf("%s: difference %.9f has the wrong sign", model, *e.DifferenceEstimate.Value)
		}
	}
	check("bench-claude", claudeRates, +1)         // reads repaid the writes
	check("bench-claude-oneshot", claudeRates, -1) // writes that were never read cost more
	check("bench-claude-multiturn", claudeRates, +1)
	check("bench-gpt", gptChat.Rates, +1)

	// The mock's own record of what it returned agrees with what the client
	// read, and the ledger holds every call.
	var returned, seen rawUsage
	for _, u := range provider.returned {
		returned = returned.plus(u)
	}
	for _, r := range d.rows {
		seen = seen.plus(r.Raw)
	}
	returned.CacheFields, seen.CacheFields = false, false
	if returned != seen {
		t.Errorf("client-side usage %+v differs from what the provider returned %+v", seen, returned)
	}
	if n := len(provider.received); n != d.seq {
		t.Errorf("%d calls passed the ledger, the provider received %d", d.seq, n)
	}
	t.Log(d.report("MOCKED provider (deterministic leg): accounting proof, not provider behaviour or prices"))
}

func jsonEqual(a, b json.RawMessage) bool {
	var x, y any
	if len(a) == 0 || len(b) == 0 {
		return len(a) == len(b)
	}
	return json.Unmarshal(a, &x) == nil && json.Unmarshal(b, &y) == nil && fmt.Sprint(x) == fmt.Sprint(y)
}

// ---- Live leg ----------------------------------------------------------------

// liveTargets are the provider APIs and models of the live leg, with the
// rates the harness prices their raw usage with.
func liveTargets() []benchTarget {
	mini := pricing.ModelPricing{InputPer1M: 0.75, OutputPer1M: 4.5, CacheReadPer1M: 0.075}
	return []benchTarget{
		{"anthropic messages", "anthropic", apiMessages, "claude-haiku-4-5", pricing.ModelPricing{InputPer1M: 1, OutputPer1M: 5, CacheReadPer1M: 0.1, CacheWritePer1M: 1.25, CacheWriteExtendedPer1M: 2}},
		{"openai chat", "openai", apiChat, "gpt-5.4-mini", mini},
		{"openai responses", "openai", apiResponses, "gpt-5.4-mini", mini},
	}
}

// ratesMatchCatalogue fails when a rate the harness prices with differs
// from the pricing table's: one of the two is then out of date.
func ratesMatchCatalogue(table *pricing.PricingTable, targets []benchTarget) error {
	const m = 1_000_000
	for _, tg := range targets {
		classes := map[string]pricing.Tokens{"input": {Input: m}, "output": {Output: m}, "cache read": {CacheRead: m}}
		if tg.Rates.CacheWritePer1M > 0 {
			classes["cache write"] = pricing.Tokens{CacheWrite: m}
			classes["extended cache write"] = pricing.Tokens{CacheWrite: m, CacheWriteExtended: m}
		}
		for what, tokens := range classes {
			got, known, _, _ := table.EstimateTokens(tg.Provider, tg.Model, tokens)
			want := handPrice(tg.Rates, rawUsage{Fresh: tokens.Input, Read: tokens.CacheRead, Write: tokens.CacheWrite, WriteExtended: tokens.CacheWriteExtended, Output: tokens.Output})
			if !known || math.Abs(got-want) > 1e-9 {
				return fmt.Errorf("%s %s rate is %.4f in the catalogue, %.4f in the harness: confirm the current price and update both", tg.Model, what, got, want)
			}
		}
	}
	return nil
}

// The live leg's rates stay equal to the shipped pricing table.
func TestE2E_PromptCacheBenchmark_LiveRatesMatchCatalogue(t *testing.T) {
	table, err := pricing.Load("../../pricing/models.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := ratesMatchCatalogue(table, liveTargets()); err != nil {
		t.Fatal(err)
	}
	stale := liveTargets()[:1]
	stale[0].Rates.CacheWriteExtendedPer1M = 1.25
	if err := ratesMatchCatalogue(table, stale); err == nil {
		t.Fatal("a harness rate that differs from the catalogue must be refused")
	}
}

// TestE2E_PromptCacheBenchmark_Live sends real requests to real providers
// and costs money. It runs only when all of these hold, and is NOT RUN
// otherwise:
//
//	TALON_CACHE_BENCH_LIVE=1
//	TALON_CACHE_BENCH_LEDGER=<absolute path of the experiment's ledger file,
//	                          created once by the owner and never reset>
//	ANTHROPIC_API_KEY and/or OPENAI_API_KEY in the environment (a provider
//	                          without a key is reported NOT RUN)
//
// TALON_CACHE_BENCH_CAP_USD lowers the cap (default and maximum 10).
// TALON_CACHE_BENCH_OUT names a directory for the results document.
//
// The cap is enforced by the ledger before every call; the rates below are
// the catalogue's and must be confirmed against the providers' pricing
// pages on the day of the run. Prompts are synthetic and public.
func TestE2E_PromptCacheBenchmark_Live(t *testing.T) {
	if os.Getenv("TALON_CACHE_BENCH_LIVE") != "1" {
		t.Skip("NOT RUN: live provider leg not enabled (TALON_CACHE_BENCH_LIVE=1, an existing TALON_CACHE_BENCH_LEDGER and provider keys are required)")
	}
	capUSD := 10.0
	if v := os.Getenv("TALON_CACHE_BENCH_CAP_USD"); v != "" {
		if _, err := fmt.Sscanf(v, "%f", &capUSD); err != nil || capUSD <= 0 || capUSD > 10 {
			t.Fatalf("TALON_CACHE_BENCH_CAP_USD must be above 0 and at most 10, got %q", v)
		}
	}
	ledger, err := openSpendLedger(os.Getenv("TALON_CACHE_BENCH_LEDGER"), capUSD)
	if err != nil {
		t.Fatalf("BLOCKED: %v", err)
	}
	table, err := pricing.Load("../../pricing/models.yaml")
	if err != nil {
		t.Fatal(err)
	}
	targets := liveTargets()
	if err := ratesMatchCatalogue(table, targets); err != nil {
		t.Fatalf("BLOCKED: %v", err)
	}
	baseURLs, secrets := map[string]string{}, map[string]string{}
	for provider, env := range map[string]string{"anthropic": "ANTHROPIC_API_KEY", "openai": "OPENAI_API_KEY"} {
		if v := os.Getenv(env); v != "" {
			baseURLs[provider], secrets[provider+"-api-key"] = "https://api."+provider+".com", v
		} else {
			t.Logf("NOT RUN: %s (no %s)", provider, env)
		}
	}
	if len(secrets) == 0 {
		t.Skip("NOT RUN: no provider credentials")
	}
	const agent, key = "cache-bench", "talon-e2e-cache-bench-key-0001"
	dir, url, stop := startBenchGateway(t, agent, key, baseURLs, secrets, "", capUSD)
	defer stop()
	run := "live-" + time.Now().UTC().Format("20060102T150405")
	d := &benchDriver{t: t, dir: dir, url: url, agent: agent, key: key, ledger: ledger, run: run, byModel: map[string]rawUsage{}, blocked: map[string]string{}, requireEveryUsage: true, stopOnFailure: true}
	tasks := urgencyTasks(t)
	next := 0
	req := func(system, cache string, stream bool) (benchRequest, func(string) bool) {
		task := tasks[next%len(tasks)]
		next++
		return benchRequest{System: system, User: task.prompt + urgencyInstruction, Cache: cache, Stream: stream, MaxTokens: 512},
			func(answer string) bool { return evaluate(t, task, answer) }
	}
	for _, tg := range targets {
		if baseURLs[tg.Provider] == "" {
			continue
		}
		cache := cacheNone
		if tg.API == apiMessages {
			cache = cacheSystem
		}
		// Prefix sizes bracket the documented minimum cacheable lengths; what
		// is cached is measured, not assumed.
		for _, size := range []int{600, 3000, 6000} {
			label := fmt.Sprintf("%d-token prefix: ", size)
			stable, unique := syntheticPrefix(run+tg.API+fmt.Sprint(size), size), syntheticPrefix(run+tg.API+"u"+fmt.Sprint(size), size)
			one := func(name, system, cache string, stream bool, calls int) {
				for i := 0; i < calls; i++ {
					q, accept := req(system, cache, stream)
					d.agrees(d.scenario(label+name, tg, accept, q))
				}
			}
			one("uncached baseline", unique, cacheNone, false, 1)
			one("cache creation", stable, cache, false, 1)
			one("warm repeat", stable, cache, false, 2)
			one("warm repeat, streaming", stable, cache, true, 1)
			one("changed prefix", syntheticPrefix(run+tg.API+"c"+fmt.Sprint(size), size), cache, false, 1)
		}
		if tg.API == apiMessages {
			// The three client-side cache configurations (#584 D85), on
			// one-shot requests and on a conversation.
			for _, c := range []string{cacheNone, cacheAuto, cacheSystem} {
				arm := syntheticPrefix(run+"arm"+c, 6000)
				for i := 0; i < 3; i++ {
					q, accept := req(arm, c, false)
					d.agrees(d.scenario("one-shot arm: "+c, tg, accept, q))
				}
				q1, _ := req(syntheticPrefix(run+"turns"+c, 6000), c, false)
				q2, _ := req("", "", false)
				q3, _ := req("", "", false)
				d.agrees(d.conversation("3-turn arm: "+c, tg, q1, q2.User, q3.User))
			}
			q, accept := req(syntheticPrefix(run+"1h", 6000), cacheSystem1h, false)
			d.agrees(d.scenario("1-hour retention, creation", tg, accept, q))
		}
	}
	for provider, why := range d.blocked {
		t.Errorf("BLOCKED: %s: %s. Its run ended at that call; no result for it", provider, why)
	}
	spent, _ := ledger.committed()
	out := d.report("LIVE providers") + fmt.Sprintf("\nLedger: %.6f USD committed of %.2f (worst cases of calls without a known outcome included)\n", spent, capUSD)
	for model, e := range d.periodEconomics() {
		b, _ := json.Marshal(e)
		out += fmt.Sprintf("cache economics, %s: %s\n", model, b)
	}
	t.Log(out)
	if dirOut := os.Getenv("TALON_CACHE_BENCH_OUT"); dirOut != "" {
		fixtures := sha256.New()
		for _, task := range tasks {
			fmt.Fprintf(fixtures, "%s\x00%s\x00%s\n", task.id, task.prompt, task.expect)
		}
		version, _, _ := RunTalon(t, dir, nil, "version")
		binary, _ := os.ReadFile(binaryPath)
		commit, _ := exec.Command("git", "rev-parse", "HEAD").Output()
		doc, _ := json.MarshalIndent(map[string]any{
			"run": run, "rows": d.rows, "ledger_committed_usd": spent, "cap_usd": capUSD,
			"pricing": table.Provenance(), "talon_version": strings.TrimSpace(version), "talon_commit": strings.TrimSpace(string(commit)),
			"talon_binary_sha256": fmt.Sprintf("%x", sha256.Sum256(binary)), "fixtures_sha256": fmt.Sprintf("%x", fixtures.Sum(nil)),
			"anthropic_version": "2023-06-01", "prefix": "synthetic, 4 characters per nominal token; sizes are in the scenario names",
		}, "", "  ")
		if err := os.WriteFile(filepath.Join(dirOut, run+".json"), doc, 0o600); err != nil {
			t.Errorf("writing results: %v", err)
		}
	}
}
