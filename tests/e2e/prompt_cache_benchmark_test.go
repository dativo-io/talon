//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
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
	"reflect"
	"regexp"
	"slices"
	"sort"
	numconv "strconv"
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
//   - _Ledger, _Bound, _UsageReader and _Status prove, without any provider,
//     the spending limit, the bound reserved before each call and the
//     acceptance logic that decides PASS, FAIL, NOT RUN and BLOCKED.
//   - _Deterministic proves Talon's accounting of every cache class against
//     a local provider that simulates a prompt cache. Its rows are MOCKED.
//   - _PlanSimulated runs the live plan itself, unchanged, against that
//     simulated provider with a simulated clock: matched arms, statuses,
//     settlements within their reservations. Its rows are MOCKED too: they
//     say nothing about any provider's real cache behaviour or prices.
//   - _Live sends the same plan to real providers, only when explicitly
//     enabled, with credentials and an existing spend ledger. Without them
//     it is NOT RUN.
//
// Talon forwards the client's cache settings unchanged in every row: the
// harness is the client, and it is the harness that sends them.

// ---- Aggregate spend ledger ------------------------------------------------

// maxExperimentCapUSD is the experiment's total limit (#584 D82).
const maxExperimentCapUSD = 10.0

// spendLedger is the aggregate limit of the whole experiment: one
// append-only file across providers, workloads, retries and days. Talon's
// budgets are per use case and admit on a flat estimate, so they are not
// this limit. Every call reserves its bound before it is sent and is
// refused when the ledger would pass the cap; a call whose outcome is
// unknown keeps its reservation.
//
// One run holds the ledger at a time: opening it takes a lock file next to
// its canonical path (symbolic links resolved), and every write checks that
// the lock is still this run's. A lock left by a crashed run is removed by
// hand. The ledger is never created or reset here.
type spendLedger struct {
	path, lock, token string
	capUSD            float64
	torn              string // a final line without its newline, dropped when opened
}

type ledgerLine struct {
	At     string   `json:"at"`
	ID     string   `json:"id"`
	Kind   string   `json:"kind"` // reserve | settle | bound_exceeded
	Target string   `json:"target,omitempty"`
	USD    *float64 `json:"usd"`
	// Reason says why a bound_exceeded line was written.
	Reason string `json:"reason,omitempty"`
}

var (
	errLedgerCap     = errors.New("spend ledger: the reservation would exceed the cap")
	errLedgerOverrun = errors.New("spend ledger: a call cost more than its reservation")
	// errBoundExceeded: a call reported more tokens than its bound allows.
	// Its amount may still be below the reservation, but the bound that
	// made every reservation is shown to be wrong.
	errBoundExceeded = errors.New("spend ledger: a call exceeded its token bound")
)

// validCap is a finite cap above zero and within the experiment's limit.
func validCap(c float64) bool { return c > 0 && c <= maxExperimentCapUSD }

func openSpendLedger(path string, capUSD float64) (*spendLedger, error) {
	if !validCap(capUSD) {
		return nil, fmt.Errorf("spend ledger: the cap must be above 0 and at most %.2f USD, got %v", maxExperimentCapUSD, capUSD)
	}
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("spend ledger: %q is not an absolute path", path)
	}
	canonical, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, fmt.Errorf("spend ledger: %w (create it once with an empty file; it is never reset)", err)
	}
	if fi, err := os.Lstat(canonical); err != nil || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("spend ledger: %s is not a regular file", canonical)
	}
	l := &spendLedger{
		path: canonical, lock: canonical + ".lock", capUSD: capUSD,
		token: fmt.Sprintf("pid %d since %s", os.Getpid(), time.Now().UTC().Format(time.RFC3339Nano)),
	}
	f, err := os.OpenFile(l.lock, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("spend ledger: held by another run, or left by one that crashed (%s); remove it by hand once no run is active: %w", l.lock, err)
	}
	_, err = f.WriteString(l.token)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = l.dropTornTail()
	}
	var st ledgerState
	if err == nil {
		st, err = l.read()
	}
	switch {
	case err != nil:
	case len(st.exceeded) > 0:
		err = fmt.Errorf("%w: %s. The bound was wrong: no further paid call is made on this ledger before its owner has reviewed it", errBoundExceeded, strings.Join(append(st.exceeded, st.overruns...), "; "))
	case len(st.overruns) > 0:
		err = fmt.Errorf("%w: %s. The bound was wrong: no further paid call is made on this ledger before its owner has reviewed it", errLedgerOverrun, strings.Join(st.overruns, "; "))
	}
	if err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

// Close releases the run's lock, if it still holds it.
func (l *spendLedger) Close() {
	if b, err := os.ReadFile(l.lock); err == nil && string(b) == l.token {
		_ = os.Remove(l.lock)
	}
}

func (l *spendLedger) held() error {
	if b, err := os.ReadFile(l.lock); err != nil || string(b) != l.token {
		return fmt.Errorf("spend ledger: this run no longer holds %s", l.lock)
	}
	return nil
}

// dropTornTail removes a final line without its newline: a write cut short
// by a crash. A reservation is written and synced before its call is sent,
// so a torn reservation belongs to a call that was never sent; a torn
// settlement leaves its call at its full reservation. Either way the ledger
// stays an upper bound.
func (l *spendLedger) dropTornTail() error {
	b, err := os.ReadFile(l.path)
	if err != nil {
		return fmt.Errorf("spend ledger: %w", err)
	}
	if len(b) == 0 || b[len(b)-1] == '\n' {
		return nil
	}
	keep := bytes.LastIndexByte(b, '\n') + 1
	f, err := os.OpenFile(l.path, os.O_WRONLY, 0)
	if err != nil {
		return fmt.Errorf("spend ledger: %w", err)
	}
	defer f.Close()
	if err := f.Truncate(int64(keep)); err != nil {
		return fmt.Errorf("spend ledger: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("spend ledger: %w", err)
	}
	l.torn = string(b[keep:])
	return nil
}

type ledgerState struct {
	reserved, settled map[string]float64
	overruns          []string
	exceeded          []string // calls recorded above their token bound
	flagged           map[string]bool
}

// committed is what the experiment has spent or may have spent: the settled
// amount of each call, or its reservation while no outcome is recorded.
func (s ledgerState) committed() float64 {
	ids := make([]string, 0, len(s.reserved))
	for id := range s.reserved {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	total := 0.0
	for _, id := range ids {
		if final, ok := s.settled[id]; ok {
			total += final
		} else {
			total += s.reserved[id]
		}
	}
	return total
}

func parseLedgerLine(text string) (ledgerLine, error) {
	var line ledgerLine
	dec := json.NewDecoder(strings.NewReader(text))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&line); err != nil {
		return line, fmt.Errorf("not a ledger entry: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return line, errors.New("more than one entry on the line")
	}
	_, timeErr := time.Parse(time.RFC3339, line.At)
	switch {
	case line.ID == "" || len(line.ID) > 200:
		return line, errors.New("no id, or an id longer than 200 characters")
	case line.Kind != "reserve" && line.Kind != "settle" && line.Kind != "bound_exceeded":
		return line, fmt.Errorf("unknown kind %q", line.Kind)
	case (line.Kind == "bound_exceeded") != (line.Reason != ""):
		return line, errors.New("a reason belongs to a bound_exceeded line, and only there")
	case line.USD == nil || math.IsInf(*line.USD, 0) || !(*line.USD >= 0):
		return line, errors.New("no amount, or an amount that is not a finite non-negative number")
	case timeErr != nil:
		return line, errors.New("no RFC 3339 time")
	}
	return line, nil
}

// read parses the whole ledger. A line that does not parse, or that does
// not follow from the lines before it (a second reservation of one call, a
// settlement without a reservation, a second settlement), makes the ledger
// untrusted: the run stops and its owner inspects the file.
func (l *spendLedger) read() (ledgerState, error) {
	st := ledgerState{reserved: map[string]float64{}, settled: map[string]float64{}, flagged: map[string]bool{}}
	b, err := os.ReadFile(l.path)
	if err != nil {
		return st, fmt.Errorf("spend ledger: %w", err)
	}
	if len(b) > 0 && b[len(b)-1] != '\n' {
		return st, errors.New("spend ledger: its last line is incomplete")
	}
	for n, text := range strings.Split(string(b), "\n") {
		if strings.TrimSpace(text) == "" {
			continue
		}
		line, err := parseLedgerLine(text)
		if err != nil {
			return st, fmt.Errorf("spend ledger: line %d: %w", n+1, err)
		}
		usd := *line.USD
		_, reserved := st.reserved[line.ID]
		_, settled := st.settled[line.ID]
		switch {
		case line.Kind == "reserve" && !reserved && usd > 0:
			st.reserved[line.ID] = usd
		case line.Kind == "settle" && reserved && !settled:
			st.settled[line.ID] = usd
			if usd > st.reserved[line.ID] {
				st.overruns = append(st.overruns, fmt.Sprintf("call %s settled at %.9f USD, reserved %.9f", line.ID, usd, st.reserved[line.ID]))
			}
		case line.Kind == "bound_exceeded" && reserved && !st.flagged[line.ID]:
			// Written before the call's settlement, so that a crash between
			// the two still leaves the ledger refusing further runs.
			st.flagged[line.ID] = true
			st.exceeded = append(st.exceeded, fmt.Sprintf("call %s: %s", line.ID, line.Reason))
		default:
			return st, fmt.Errorf("spend ledger: line %d (%s %s) does not follow from the lines before it", n+1, line.Kind, line.ID)
		}
	}
	return st, nil
}

func (l *spendLedger) committed() (float64, error) {
	st, err := l.read()
	return st.committed(), err
}

func (l *spendLedger) append(line ledgerLine) error {
	if err := l.held(); err != nil {
		return err
	}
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

// reserve records a call's bound before the call is sent.
func (l *spendLedger) reserve(id, target string, boundUSD float64) error {
	if math.IsInf(boundUSD, 0) || !(boundUSD > 0) {
		return fmt.Errorf("spend ledger: the reservation of %s is not a finite amount above zero: %v", id, boundUSD)
	}
	if err := l.held(); err != nil {
		return err
	}
	st, err := l.read()
	if err != nil {
		return err
	}
	if _, dup := st.reserved[id]; dup {
		return fmt.Errorf("spend ledger: call %s is in the ledger already", id)
	}
	if bad := append(append([]string{}, st.exceeded...), st.overruns...); len(bad) > 0 {
		return fmt.Errorf("%w: %s: no further call is reserved", errBoundExceeded, strings.Join(bad, "; "))
	}
	if spent := st.committed(); spent+boundUSD > l.capUSD {
		return fmt.Errorf("%w: %.6f committed + %.6f reserved > %.2f", errLedgerCap, spent, boundUSD, l.capUSD)
	}
	return l.append(ledgerLine{ID: id, Kind: "reserve", Target: target, USD: &boundUSD})
}

// settle replaces a reservation by the highest of the costs observed for
// the call (Talon's recorded cost, the cost hand-priced from raw usage). A
// cost above the reservation is recorded as it is and returned as
// errLedgerOverrun: the bound was wrong and the run stops.
func (l *spendLedger) settle(id string, observedUSD ...float64) error {
	if len(observedUSD) == 0 {
		return fmt.Errorf("spend ledger: no observed cost to settle %s with", id)
	}
	final := 0.0
	for _, c := range observedUSD {
		if math.IsInf(c, 0) || !(c >= 0) {
			return fmt.Errorf("spend ledger: an observed cost of %s is not a finite non-negative amount: %v", id, c)
		}
		final = math.Max(final, c)
	}
	if err := l.held(); err != nil {
		return err
	}
	st, err := l.read()
	if err != nil {
		return err
	}
	worst, ok := st.reserved[id]
	switch _, done := st.settled[id]; {
	case !ok:
		return fmt.Errorf("spend ledger: call %s was never reserved", id)
	case done:
		return fmt.Errorf("spend ledger: call %s is settled already", id)
	}
	if err := l.append(ledgerLine{ID: id, Kind: "settle", USD: &final}); err != nil {
		return err
	}
	if final > worst {
		return fmt.Errorf("%w: call %s cost %.9f USD, reserved %.9f", errLedgerOverrun, id, final, worst)
	}
	return nil
}

// boundExceeded records, durably and before the call's settlement, that a
// call reported more tokens than its bound: every later open of the ledger
// is refused until its owner has reviewed it, whatever the call cost.
func (l *spendLedger) boundExceeded(id, reason string, observedUSD float64) error {
	if reason == "" {
		return errors.New("spend ledger: a bound_exceeded line needs its reason")
	}
	if math.IsInf(observedUSD, 0) || !(observedUSD >= 0) {
		observedUSD = 0
	}
	if err := l.held(); err != nil {
		return err
	}
	st, err := l.read()
	if err != nil {
		return err
	}
	switch {
	case st.reserved[id] == 0:
		return fmt.Errorf("spend ledger: call %s was never reserved", id)
	case st.flagged[id]:
		return fmt.Errorf("spend ledger: call %s is flagged already", id)
	}
	return l.append(ledgerLine{ID: id, Kind: "bound_exceeded", USD: &observedUSD, Reason: reason})
}

// overBound names the token counts of a call that exceed its bound, by
// either count: the provider's, as the harness read it, or Talon's.
func overBound(b requestBound, counts ...rawUsage) string {
	for _, u := range counts {
		if in := u.Fresh + u.Read + u.Write; in > b.InputTokens || u.Output > b.Output {
			return fmt.Sprintf("%d input and %d output tokens reported, bound %d and %d", in, u.Output, b.InputTokens, b.Output)
		}
	}
	return ""
}

// settleCall settles a call with a known outcome. A call above its token
// bound is first recorded as such, then settled, and the run stops with
// errBoundExceeded even when its amount is within the reservation: the
// bound behind every other reservation is wrong.
func settleCall(l *spendLedger, id string, b requestBound, observedUSD []float64, counts ...rawUsage) error {
	if why := overBound(b, counts...); why != "" {
		worst := 0.0
		for _, c := range observedUSD {
			worst = math.Max(worst, c)
		}
		if err := l.boundExceeded(id, why, worst); err != nil {
			return err
		}
		if err := l.settle(id, observedUSD...); err != nil {
			return errors.Join(fmt.Errorf("%w: call %s: %s", errBoundExceeded, id, why), err)
		}
		return fmt.Errorf("%w: call %s: %s", errBoundExceeded, id, why)
	}
	return l.settle(id, observedUSD...)
}

func TestE2E_PromptCacheBenchmark_Ledger(t *testing.T) {
	dir := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	newLedger := func(name, content string) string {
		t.Helper()
		p := filepath.Join(dir, name)
		must(os.WriteFile(p, []byte(content), 0o600))
		return p
	}
	path := newLedger("ledger.jsonl", "")

	// The cap is finite, above zero and within the experiment's limit; the
	// path is absolute and names an existing file.
	for _, c := range []float64{0, -1, math.NaN(), math.Inf(1), 10.01} {
		if l, err := openSpendLedger(path, c); err == nil {
			l.Close()
			t.Fatalf("cap %v must be refused", c)
		}
	}
	if _, err := openSpendLedger(filepath.Join(dir, "absent.jsonl"), 10); err == nil {
		t.Fatal("a missing ledger must stop the run")
	}
	if _, err := openSpendLedger("ledger.jsonl", 10); err == nil {
		t.Fatal("a relative path must be refused")
	}

	l, err := openSpendLedger(path, 1.00)
	must(err)
	committed := func(want float64, what string) {
		t.Helper()
		got, err := l.committed()
		if err != nil || math.Abs(got-want) > 1e-12 {
			t.Fatalf("%s: committed %.6f (%v), want %.6f", what, got, err, want)
		}
	}
	must(l.reserve("a", "x", 0.40))
	committed(0.40, "a reservation counts in full")
	must(l.settle("a", 0.05, 0.07))
	committed(0.07, "settled at the higher of the observed costs")
	must(l.reserve("b", "x", 0.50))
	committed(0.57, "an unknown outcome keeps its reservation")
	if err := l.reserve("c", "x", 0.44); !errors.Is(err, errLedgerCap) {
		t.Fatalf("0.57 + 0.44 exceeds 1.00: want the cap error, got %v", err)
	}
	committed(0.57, "a refused reservation is not recorded")

	// Invalid transitions and amounts are refused and leave no line.
	for what, err := range map[string]error{
		"a second reservation of one call": l.reserve("a", "x", 0.01),
		"a reservation of zero":            l.reserve("z0", "x", 0),
		"a reservation that is not finite": l.reserve("z1", "x", math.NaN()),
		"a negative reservation":           l.reserve("z2", "x", -0.01),
		"a settlement without reservation": l.settle("never", 0.01),
		"a second settlement":              l.settle("a", 0.01),
		"a settlement that is not finite":  l.settle("b", math.Inf(1)),
		"a settlement without any cost":    l.settle("b"),
		"a negative observed cost":         l.settle("b", -0.01),
	} {
		if err == nil {
			t.Errorf("%s must be refused", what)
		}
	}
	committed(0.57, "refused operations wrote nothing")

	// One run at a time, under one identity: a second open, directly or
	// through a symbolic link, is refused while the first holds the ledger.
	link := filepath.Join(dir, "link.jsonl")
	must(os.Symlink(path, link))
	for _, p := range []string{path, link} {
		if other, err := openSpendLedger(p, 1.00); err == nil {
			other.Close()
			t.Fatalf("a second run on %s must be refused while the first holds the ledger", p)
		}
	}
	must(l.reserve("c", "x", 0.43))
	committed(1.00, "exactly the cap is admitted")
	l.Close()

	// Another run, another day: the same file, the same total, opened
	// through the link (one canonical identity).
	again, err := openSpendLedger(link, 1.00)
	must(err)
	if err := again.reserve("d", "x", 0.01); !errors.Is(err, errLedgerCap) {
		t.Fatalf("the cap holds across runs: got %v", err)
	}
	// A run whose lock was taken away writes nothing.
	must(os.WriteFile(path+".lock", []byte("someone else"), 0o600))
	if err := again.settle("b", 0.01); err == nil {
		t.Fatal("a run that no longer holds the lock must stop")
	}
	must(os.Remove(path + ".lock"))
	again.Close()

	// A settlement above its reservation is recorded as observed, stops the
	// run, and keeps every later run out until the owner has reviewed it.
	over := newLedger("over.jsonl", "")
	lo, err := openSpendLedger(over, 1.00)
	must(err)
	must(lo.reserve("e", "x", 0.10))
	if err := lo.settle("e", 0.12); !errors.Is(err, errLedgerOverrun) {
		t.Fatalf("a cost above the reservation must stop the run: got %v", err)
	}
	if got, _ := lo.committed(); math.Abs(got-0.12) > 1e-12 {
		t.Fatalf("the observed cost is what the ledger keeps: %.6f", got)
	}
	lo.Close()
	if _, err := openSpendLedger(over, 1.00); !errors.Is(err, errLedgerOverrun) {
		t.Fatalf("a ledger with an overrun must not be opened for more calls: got %v", err)
	}

	// A call above its token bound, at an amount below its reservation, is
	// recorded as such before its settlement: the run stops, no further
	// call is reserved, and every later run is refused.
	breach := newLedger("breach.jsonl", "")
	lb, err := openSpendLedger(breach, 1.00)
	must(err)
	bound := requestBound{USD: 0.10, InputTokens: 1000, Output: 100}
	must(lb.reserve("g", "x", bound.USD))
	if err := settleCall(lb, "g", bound, []float64{0.01, 0.01}, rawUsage{Fresh: 900, Output: 50}, rawUsage{Fresh: 1200, Output: 50}); !errors.Is(err, errBoundExceeded) {
		t.Fatalf("Talon's count above the bound must stop the run: got %v", err)
	}
	if got, _ := lb.committed(); math.Abs(got-0.01) > 1e-12 {
		t.Fatalf("the call is settled at its observed cost: %.6f", got)
	}
	if err := lb.reserve("h", "x", 0.01); !errors.Is(err, errBoundExceeded) {
		t.Fatalf("no call is reserved after a bound was exceeded: got %v", err)
	}
	lb.Close()
	if _, err := openSpendLedger(breach, 1.00); !errors.Is(err, errBoundExceeded) {
		t.Fatalf("a ledger with an exceeded bound must not be opened for more calls: got %v", err)
	}
	// The flag is written before the settlement: a crash between the two
	// still keeps every later run out, with the call at its reservation.
	crashed := newLedger("crashed.jsonl", `{"at":"2026-12-12T10:00:00Z","id":"k","kind":"reserve","target":"x","usd":0.2}`+"\n"+
		`{"at":"2026-12-12T10:00:01Z","id":"k","kind":"bound_exceeded","usd":0.01,"reason":"1200 input tokens reported, bound 1000"}`+"\n")
	if _, err := openSpendLedger(crashed, 1.00); !errors.Is(err, errBoundExceeded) {
		t.Fatalf("a flag without its settlement must keep the ledger closed: got %v", err)
	}
	// Within the bound, both counts: settled as before.
	within := newLedger("within.jsonl", "")
	lw, err := openSpendLedger(within, 1.00)
	must(err)
	must(lw.reserve("m", "x", bound.USD))
	must(settleCall(lw, "m", bound, []float64{0.02}, rawUsage{Fresh: 1000, Output: 100}, rawUsage{Fresh: 1000, Output: 100}))
	lw.Close()
	// A flag line is strict: a reason, a reserved call, only once.
	for name, content := range map[string]string{
		"flag without reason": `{"at":"2026-12-12T10:00:00Z","id":"n","kind":"reserve","usd":0.2}` + "\n" + `{"at":"2026-12-12T10:00:01Z","id":"n","kind":"bound_exceeded","usd":0}` + "\n",
		"reason on a reserve": `{"at":"2026-12-12T10:00:00Z","id":"n","kind":"reserve","usd":0.2,"reason":"x"}` + "\n",
		"flag before reserve": `{"at":"2026-12-12T10:00:01Z","id":"n","kind":"bound_exceeded","usd":0,"reason":"x"}` + "\n",
		"flag twice":          `{"at":"2026-12-12T10:00:00Z","id":"n","kind":"reserve","usd":0.2}` + "\n" + `{"at":"2026-12-12T10:00:01Z","id":"n","kind":"bound_exceeded","usd":0,"reason":"x"}` + "\n" + `{"at":"2026-12-12T10:00:02Z","id":"n","kind":"bound_exceeded","usd":0,"reason":"x"}` + "\n",
	} {
		if l, err := openSpendLedger(newLedger(strings.ReplaceAll(name, " ", "-")+".jsonl", content), 1.00); err == nil {
			l.Close()
			t.Errorf("%s: the ledger must be refused", name)
		}
	}

	// Crash recovery: a final line cut short is dropped, with the
	// reservation's call never sent; a torn settlement leaves the call at
	// its reservation.
	torn := newLedger("torn.jsonl", `{"at":"2026-12-12T10:00:00Z","id":"f","kind":"reserve","target":"x","usd":0.2}`+"\n"+`{"at":"2026-12-12T10:00:01Z","id":"f","kind":"set`)
	lt, err := openSpendLedger(torn, 1.00)
	must(err)
	if lt.torn == "" {
		t.Fatal("the torn line must be reported")
	}
	if got, err := lt.committed(); err != nil || math.Abs(got-0.2) > 1e-12 {
		t.Fatalf("a torn settlement leaves the reservation: %.6f (%v)", got, err)
	}
	must(lt.settle("f", 0.03))
	lt.Close()

	// The format of ledgers written before this change is read unchanged.
	old := newLedger("old.jsonl", `{"at":"2026-12-12T18:34:03Z","id":"live-1","kind":"reserve","target":"openai chat","usd":0.0064}`+"\n"+
		`{"at":"2026-12-12T18:34:05Z","id":"live-1","kind":"settle","usd":0.0021}`+"\n"+
		`{"at":"2026-12-12T18:34:06Z","id":"live-2","kind":"reserve","target":"anthropic messages","usd":0.02}`+"\n")
	lold, err := openSpendLedger(old, 10)
	must(err)
	if got, _ := lold.committed(); math.Abs(got-0.0221) > 1e-12 {
		t.Fatalf("earlier ledger: committed %.6f, want 0.0221", got)
	}
	lold.Close()

	// A ledger that does not parse, or whose lines do not follow from each
	// other, is not trusted.
	at := `"at":"2026-12-12T10:00:00Z",`
	for _, bad := range []string{
		"not json\n",
		`{` + at + `"id":"z","kind":"settle","usd":1}` + "\n",
		`{` + at + `"id":"z","kind":"reserve","usd":-1}` + "\n",
		`{` + at + `"id":"z","kind":"reserve","usd":0}` + "\n",
		`{` + at + `"id":"z","kind":"reserve"}` + "\n",
		`{` + at + `"id":"z","kind":"refund","usd":1}` + "\n",
		`{` + at + `"id":"z","kind":"reserve","usd":1,"note":"x"}` + "\n",
		`{` + at + `"id":"z","kind":"reserve","usd":1} {"x":1}` + "\n",
		`{"id":"z","kind":"reserve","usd":1}` + "\n",
		`{` + at + `"id":"z","kind":"reserve","usd":1}` + "\n" + `{` + at + `"id":"z","kind":"reserve","usd":1}` + "\n",
		`{` + at + `"id":"z","kind":"reserve","usd":1}` + "\n" + `{` + at + `"id":"z","kind":"settle","usd":1}` + "\n" + `{` + at + `"id":"z","kind":"settle","usd":0.5}` + "\n",
		`{` + at + `"id":"z","kind":"reserve","usd":1e999}` + "\n",
		"garbage\n" + `{` + at + `"id":"z","kind":"reserve","usd":1}` + "\n",
	} {
		p := newLedger("bad.jsonl", bad)
		if lb, err := openSpendLedger(p, 10); err == nil {
			lb.Close()
			t.Errorf("ledger %q must be refused", bad)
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
	History      []string // earlier turns: user, assistant, user, ...
	Cache        string
	Stream       bool
	MaxTokens    int
	Task         *benchmarkTask // evaluated against the answer; not sent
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

func (q benchRequest) body(tg benchTarget) []byte {
	// The standard tier, asked for explicitly: by default Anthropic uses
	// Priority capacity where available and OpenAI the project's configured
	// tier, neither priced at the rates the bound uses.
	m := map[string]any{"model": tg.Model, "service_tier": standardTier[tg.API]}
	if q.Stream {
		m["stream"] = true
	}
	turns := append(append([]string{}, q.History...), q.User)
	role := func(i int) string { return []string{"user", "assistant"}[i%2] }
	switch tg.API {
	case apiMessages:
		m["max_tokens"] = q.MaxTokens
		var messages []any
		for i, text := range turns {
			messages = append(messages, map[string]any{"role": role(i), "content": text})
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
		messages := []any{map[string]any{"role": "system", "content": q.System}}
		for i, text := range turns {
			messages = append(messages, map[string]any{"role": role(i), "content": text})
		}
		m["messages"] = messages
		if q.Stream {
			m["stream_options"] = map[string]any{"include_usage": true}
		}
	case apiResponses:
		m["max_output_tokens"] = q.MaxTokens
		m["instructions"] = q.System
		if len(q.History) == 0 {
			m["input"] = q.User
		} else {
			var input []any
			for i, text := range turns {
				input = append(input, map[string]any{"role": role(i), "content": text})
			}
			m["input"] = input
		}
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

// ---- The bound reserved before a call --------------------------------------

// standardTier is the service tier each API is asked for, and reportedTier
// the tier a response must report when it reports one.
var (
	standardTier = map[string]string{apiMessages: "standard_only", apiChat: "default", apiResponses: "default"}
	reportedTier = map[string]string{apiMessages: "standard", apiChat: "default", apiResponses: "default"}
)

// framingTokens covers what a provider adds to a request as a whole.
const framingTokens = 256

// requestBound is the most a request can cost: InputTokens at the model's
// highest input-side rate and Output tokens, the request's own cap, at the
// output rate.
type requestBound struct {
	USD                 float64
	InputTokens, Output int
}

// worstCase bounds what a request can cost before it is sent, or refuses it.
//
// Input: at most len(body)+framingTokens tokens. The providers' tokenizers
// are byte-level: every token they count for a text covers at least one
// byte of it, so a text has at most as many tokens as UTF-8 bytes, and the
// JSON body holds each text in at least that many bytes. What a provider
// adds per message (role markers, separators: a few tokens) is fewer tokens
// than the JSON bytes of the message's own structure; framingTokens covers
// what it adds once per request. This holds for text only: a body with a
// field or a content part this function does not know (tools, images,
// files, a previous response) is refused, because its token count is not
// bounded by its bytes. Every call compares the bound with the usage the
// provider reports, and the run stops at the first call above it.
//
// Each input token is priced at the model's highest input-side rate (the
// extended cache-write rate where one is declared), and the output cap,
// which includes reasoning or thinking tokens on all three APIs, at the
// output rate. The rates are the standard tier's, which the request asks
// for explicitly; a response that reports another tier has an unknown cost
// (usageOf). A model without an input or an output rate is not bounded.
func worstCase(tg benchTarget, body []byte) (requestBound, error) {
	r := tg.Rates
	inputRate := math.Max(math.Max(r.InputPer1M, r.CacheReadPer1M), math.Max(r.CacheWritePer1M, r.CacheWriteExtendedPer1M))
	if !(r.InputPer1M > 0) || !(r.OutputPer1M > 0) || math.IsInf(inputRate, 0) || math.IsInf(r.OutputPer1M, 0) {
		return requestBound{}, fmt.Errorf("%s: no finite input and output rate to bound a call with", tg.Model)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(body, &doc); err != nil {
		return requestBound{}, fmt.Errorf("the request is not a JSON object: %w", err)
	}
	var fields []string
	var capKey string
	switch tg.API {
	case apiMessages:
		fields, capKey = []string{"model", "service_tier", "max_tokens", "messages", "system", "cache_control", "stream"}, "max_tokens"
	case apiChat:
		fields, capKey = []string{"model", "service_tier", "max_completion_tokens", "messages", "stream", "stream_options"}, "max_completion_tokens"
	case apiResponses:
		fields, capKey = []string{"model", "service_tier", "max_output_tokens", "instructions", "input", "stream"}, "max_output_tokens"
	default:
		return requestBound{}, fmt.Errorf("unknown API %q", tg.API)
	}
	for k := range doc {
		if !slices.Contains(fields, k) {
			return requestBound{}, fmt.Errorf("the request field %q is not bounded by its bytes", k)
		}
	}
	maxOut, err := numconv.Atoi(string(bytes.TrimSpace(doc[capKey])))
	if err != nil || maxOut <= 0 || maxOut > 1<<17 {
		return requestBound{}, fmt.Errorf("the request has no output cap (%s) between 1 and %d", capKey, 1<<17)
	}
	if string(doc["service_tier"]) != `"`+standardTier[tg.API]+`"` {
		return requestBound{}, fmt.Errorf("the request does not ask for the standard service tier (%q)", standardTier[tg.API])
	}
	if err := textOnly(tg.API, doc); err != nil {
		return requestBound{}, fmt.Errorf("the request is not text only: %w", err)
	}
	in := len(body) + framingTokens
	return requestBound{USD: (float64(in)*inputRate + float64(maxOut)*r.OutputPer1M) / 1e6, InputTokens: in, Output: maxOut}, nil
}

func isJSONString(raw json.RawMessage) bool {
	var s string
	return bytes.HasPrefix(bytes.TrimSpace(raw), []byte(`"`)) && json.Unmarshal(raw, &s) == nil
}

func onlyKeys(raw json.RawMessage, allowed ...string) (map[string]json.RawMessage, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	for k := range m {
		if !slices.Contains(allowed, k) {
			return nil, fmt.Errorf("field %q", k)
		}
	}
	return m, nil
}

// textMessages accepts a list of {role, content} whose content is a string.
func textMessages(raw json.RawMessage) error {
	var list []json.RawMessage
	if err := json.Unmarshal(raw, &list); err != nil {
		return err
	}
	for _, item := range list {
		m, err := onlyKeys(item, "role", "content")
		if err != nil {
			return err
		}
		if !isJSONString(m["role"]) || !isJSONString(m["content"]) {
			return errors.New("a message whose role or content is not text")
		}
	}
	return nil
}

func textOnly(api string, doc map[string]json.RawMessage) error {
	if !isJSONString(doc["model"]) {
		return errors.New("no model")
	}
	switch api {
	case apiMessages:
		if err := textMessages(doc["messages"]); err != nil {
			return err
		}
		if raw, ok := doc["cache_control"]; ok {
			if _, err := onlyKeys(raw, "type", "ttl"); err != nil {
				return err
			}
		}
		if raw, ok := doc["system"]; ok {
			var blocks []json.RawMessage
			if err := json.Unmarshal(raw, &blocks); err != nil {
				return err
			}
			for _, block := range blocks {
				m, err := onlyKeys(block, "type", "text", "cache_control")
				if err != nil {
					return err
				}
				if string(m["type"]) != `"text"` || !isJSONString(m["text"]) {
					return errors.New("a system block that is not text")
				}
				if cc, ok := m["cache_control"]; ok {
					if _, err := onlyKeys(cc, "type", "ttl"); err != nil {
						return err
					}
				}
			}
		}
	case apiChat:
		if err := textMessages(doc["messages"]); err != nil {
			return err
		}
		if raw, ok := doc["stream_options"]; ok {
			if _, err := onlyKeys(raw, "include_usage"); err != nil {
				return err
			}
		}
	case apiResponses:
		if raw, ok := doc["instructions"]; ok && !isJSONString(raw) {
			return errors.New("instructions that are not text")
		}
		if raw := doc["input"]; !isJSONString(raw) {
			if err := textMessages(raw); err != nil {
				return err
			}
		}
	}
	return nil
}

func TestE2E_PromptCacheBenchmark_Bound(t *testing.T) {
	rates := pricing.ModelPricing{InputPer1M: 1, OutputPer1M: 5, CacheReadPer1M: 0.1, CacheWritePer1M: 1.25, CacheWriteExtendedPer1M: 2}
	targets := []benchTarget{
		{"anthropic messages", "anthropic", apiMessages, "m", rates},
		{"openai chat", "openai", apiChat, "m", pricing.ModelPricing{InputPer1M: 0.75, OutputPer1M: 4.5, CacheReadPer1M: 0.075}},
		{"openai responses", "openai", apiResponses, "m", pricing.ModelPricing{InputPer1M: 0.75, OutputPer1M: 4.5, CacheReadPer1M: 0.075}},
	}
	// Every request shape the plan sends is bounded: one-shot, streamed,
	// each cache setting, a conversation, and text outside ASCII.
	for _, tg := range targets {
		for _, q := range []benchRequest{
			{System: "Handbook € ü 漢字", User: "[task x] question", MaxTokens: 600},
			{System: "Handbook", User: "u3", History: []string{"u1", "a1", "u2", "a2"}, Cache: cacheAuto, Stream: true, MaxTokens: 400},
			{System: "Handbook", User: "u", Cache: cacheSystem1h, MaxTokens: 1},
			{System: "Handbook", User: "u", Cache: cacheSystem, MaxTokens: 1 << 17},
		} {
			body := q.body(tg)
			b, err := worstCase(tg, body)
			if err != nil {
				t.Fatalf("%s %+v: %v", tg.Name, q, err)
			}
			text := len(q.System) + len(q.User)
			for _, h := range q.History {
				text += len(h)
			}
			rate := math.Max(math.Max(tg.Rates.InputPer1M, tg.Rates.CacheWritePer1M), tg.Rates.CacheWriteExtendedPer1M)
			want := (float64(len(body)+framingTokens)*rate + float64(q.MaxTokens)*tg.Rates.OutputPer1M) / 1e6
			switch {
			case b.InputTokens < text+framingTokens:
				t.Errorf("%s: input bound %d below the text's %d UTF-8 bytes plus framing", tg.Name, b.InputTokens, text)
			case b.Output != q.MaxTokens:
				t.Errorf("%s: output bound %d, the request caps output at %d", tg.Name, b.Output, q.MaxTokens)
			case math.Abs(b.USD-want) > 1e-15:
				t.Errorf("%s: bound %.12f USD, want %.12f", tg.Name, b.USD, want)
			}
		}
	}
	// What the bound cannot cover is refused, never estimated.
	refused := map[string]struct {
		tg   benchTarget
		body string
	}{
		"a tool definition":            {targets[0], `{"model":"m","service_tier":"standard_only","max_tokens":10,"messages":[{"role":"user","content":"x"}],"tools":[{"name":"t"}]}`},
		"an image content part":        {targets[0], `{"model":"m","service_tier":"standard_only","max_tokens":10,"messages":[{"role":"user","content":[{"type":"image","source":{}}]}]}`},
		"a system block not text":      {targets[0], `{"model":"m","service_tier":"standard_only","max_tokens":10,"messages":[],"system":[{"type":"document","text":"x"}]}`},
		"no output cap":                {targets[0], `{"model":"m","service_tier":"standard_only","messages":[{"role":"user","content":"x"}]}`},
		"no service tier":              {targets[0], `{"model":"m","max_tokens":10,"messages":[{"role":"user","content":"x"}]}`},
		"the default tier (auto)":      {targets[0], `{"model":"m","service_tier":"auto","max_tokens":10,"messages":[{"role":"user","content":"x"}]}`},
		"an output cap of zero":        {targets[1], `{"model":"m","service_tier":"default","max_completion_tokens":0,"messages":[]}`},
		"an output cap as a string":    {targets[1], `{"model":"m","service_tier":"default","max_completion_tokens":"10","messages":[]}`},
		"an unbounded output cap":      {targets[1], `{"model":"m","service_tier":"default","max_completion_tokens":1000000,"messages":[]}`},
		"an unknown stream option":     {targets[1], `{"model":"m","service_tier":"default","max_completion_tokens":5,"messages":[],"stream_options":{"x":1}}`},
		"the priority tier":            {targets[1], `{"model":"m","service_tier":"priority","max_completion_tokens":5,"messages":[]}`},
		"a previous response":          {targets[2], `{"model":"m","service_tier":"default","max_output_tokens":5,"input":"x","previous_response_id":"r"}`},
		"an input file part":           {targets[2], `{"model":"m","service_tier":"default","max_output_tokens":5,"input":[{"role":"user","content":[{"type":"input_file"}]}]}`},
		"a null content":               {targets[1], `{"model":"m","service_tier":"default","max_completion_tokens":5,"messages":[{"role":"user","content":null}]}`},
		"a body that is not an object": {targets[2], `[1]`},
	}
	for what, c := range refused {
		if _, err := worstCase(c.tg, []byte(c.body)); err == nil {
			t.Errorf("%s must be refused", what)
		}
	}
	noRate := targets[0]
	noRate.Rates.OutputPer1M = 0
	if _, err := worstCase(noRate, benchRequest{User: "u", MaxTokens: 5}.body(noRate)); err == nil {
		t.Error("a model without an output rate must be refused")
	}
}

// ---- What the client received -----------------------------------------------

// tokenLiteral is a whole token count as JSON writes it: no sign, fraction
// or exponent.
var tokenLiteral = regexp.MustCompile(`^(0|[1-9][0-9]{0,9})$`)

// usageReader collects the first problem of a usage block.
type usageReader struct{ err error }

func (r *usageReader) fail(format string, a ...any) {
	if r.err == nil {
		r.err = fmt.Errorf(format, a...)
	}
}

// count reads a token count. present is false for an absent key or a null;
// any other value that is not a whole count within range is a problem.
func (r *usageReader) count(m map[string]any, key string) (n int, present bool) {
	v, has := m[key]
	if !has || v == nil {
		return 0, false
	}
	num, isNum := v.(json.Number)
	if !isNum || !tokenLiteral.MatchString(string(num)) {
		r.fail("%s is not a whole token count: %v", key, v)
		return 0, true
	}
	x, err := numconv.ParseInt(string(num), 10, 64)
	if err != nil || x > pricing.MaxTokenCount {
		r.fail("%s is out of range: %v", key, v)
		return 0, true
	}
	return int(x), true
}

func (r *usageReader) required(m map[string]any, key string) int {
	n, ok := r.count(m, key)
	if !ok {
		r.fail("%s is missing", key)
	}
	return n
}

func (r *usageReader) object(m map[string]any, key string) (map[string]any, bool) {
	v, has := m[key]
	if !has || v == nil {
		return nil, false
	}
	o, ok := v.(map[string]any)
	if !ok {
		r.fail("%s is not an object", key)
	}
	return o, ok
}

// usageOf reads the usage block a provider API returns, as the client sees
// it. It is stricter than what the gateway accepts on purpose: any count
// that is missing, not a whole number, out of range or inconsistent with
// the others makes the call's outcome unknown to the harness, and the call
// keeps its reservation. writesCharged says the model has a cache-write
// rate, so an OpenAI response that reports reads must report writes too.
func usageOf(api string, u map[string]any, writesCharged bool) (rawUsage, error) {
	r := &usageReader{}
	var out rawUsage
	if u == nil {
		return out, errors.New("no usage block")
	}
	switch api {
	case apiMessages:
		if tier, has := u["service_tier"]; has && tier != reportedTier[api] {
			r.fail("served at service tier %v, not %s: its price is not the bound's", tier, reportedTier[api])
		}
		out.Fresh = r.required(u, "input_tokens")
		out.Output = r.required(u, "output_tokens")
		read, hasRead := r.count(u, "cache_read_input_tokens")
		write, hasWrite := r.count(u, "cache_creation_input_tokens")
		switch {
		case hasRead && hasWrite:
			out.Read, out.Write, out.CacheFields = read, write, true
		case hasRead || hasWrite:
			r.fail("one of the two cache counts is missing")
		}
		if classes, ok := r.object(u, "cache_creation"); ok {
			standard, s := r.count(classes, "ephemeral_5m_input_tokens")
			extended, e := r.count(classes, "ephemeral_1h_input_tokens")
			if !s || !e || standard+extended != out.Write {
				r.fail("the write classes (%d + %d) are not the write count %d", standard, extended, out.Write)
			}
			out.WriteExtended = extended
		} else if out.Write > 0 {
			r.fail("a cache write without its retention class")
		}
	default:
		total, details, outKey := "prompt_tokens", "prompt_tokens_details", "completion_tokens"
		if api == apiResponses {
			total, details, outKey = "input_tokens", "input_tokens_details", "output_tokens"
		}
		prompt := r.required(u, total)
		out.Output = r.required(u, outKey)
		if sum, ok := r.count(u, "total_tokens"); ok && sum != prompt+out.Output {
			r.fail("total_tokens %d is not input %d plus output %d", sum, prompt, out.Output)
		}
		if d, ok := r.object(u, details); ok {
			out.Read, out.CacheFields = r.count(d, "cached_tokens")
			write, hasWrite := r.count(d, "cache_write_tokens")
			if writesCharged && out.CacheFields && !hasWrite {
				r.fail("a model with a write charge reported reads without a write count")
			}
			out.Write = write
			if classes, ok := r.object(d, "cache_write_tokens_details"); ok {
				standard, s := r.count(classes, "ttl_30m_tokens")
				extended, e := r.count(classes, "ttl_12h_tokens")
				if !s || !e || standard+extended != write {
					r.fail("the write classes (%d + %d) are not the write count %d", standard, extended, write)
				}
				out.WriteExtended = extended
			}
		}
		out.Fresh = prompt - out.Read - out.Write
		if out.Fresh < 0 {
			r.fail("cached tokens %d exceed the input count %d", out.Read+out.Write, prompt)
		}
	}
	return out, r.err
}

func decodeObject(b []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("data after the JSON object")
	}
	return m, nil
}

// openAITier checks the service tier an OpenAI response object reports.
func openAITier(api string, obj map[string]any) error {
	if tier, has := obj["service_tier"]; has && tier != nil && api != apiMessages && tier != reportedTier[api] {
		return fmt.Errorf("served at service tier %v, not %s: its price is not the bound's", tier, reportedTier[api])
	}
	return nil
}

// readResponse extracts the usage and the answer text from what the client
// received, whole or streamed. A stream must carry exactly one usage block
// with the input side (and, on Messages, the final output count). A
// response served at another tier than the standard one has an unknown
// cost. A response must also say that the generation finished: a stop
// reason (Messages), a finish reason (Chat Completions) or a completed
// status (Responses), and a stream must end with its API's terminal event
// with no error event before it. Usage without that is not a known
// outcome: the provider may have been cut off and may bill differently, so
// the call keeps its reservation.
func readResponse(api string, stream, writesCharged bool, body []byte) (usage rawUsage, answer string, err error) {
	if !stream {
		doc, err := decodeObject(body)
		if err != nil {
			return usage, "", fmt.Errorf("the body is not a JSON object: %w", err)
		}
		if err := openAITier(api, doc); err != nil {
			return usage, answerOf(api, doc), err
		}
		if err := finished(api, doc); err != nil {
			return usage, answerOf(api, doc), err
		}
		u, _ := doc["usage"].(map[string]any)
		usage, err = usageOf(api, u, writesCharged)
		return usage, answerOf(api, doc), err
	}
	var text strings.Builder
	var full map[string]any
	finalOutput, outputs := 0, 0
	terminal, stopped := false, false
	for _, line := range strings.Split(string(body), "\n") {
		payload, isData := strings.CutPrefix(strings.TrimRight(line, "\r"), "data:")
		if payload = strings.TrimSpace(payload); !isData {
			continue
		}
		if terminal {
			return usage, "", errors.New("an event after the stream's terminal event")
		}
		if payload == "[DONE]" {
			if api != apiChat {
				return usage, "", errors.New("[DONE] is not this API's terminal event")
			}
			terminal = true
			continue
		}
		ev, err := decodeObject([]byte(payload))
		if err != nil {
			return usage, "", fmt.Errorf("an event is not a JSON object: %w", err)
		}
		if _, isErr := ev["error"]; isErr || ev["type"] == "error" {
			return usage, "", fmt.Errorf("the stream carried an error event [%s]", errorClass([]byte(payload)))
		}
		twice := errors.New("more than one usage block")
		switch api {
		case apiMessages:
			switch ev["type"] {
			case "message_stop":
				terminal = true
			case "message_start":
				m, _ := ev["message"].(map[string]any)
				u, _ := m["usage"].(map[string]any)
				if full != nil {
					return usage, "", twice
				}
				if full = u; u == nil {
					return usage, "", errors.New("message_start without usage")
				}
			case "content_block_delta":
				d, _ := ev["delta"].(map[string]any)
				s, _ := d["text"].(string)
				text.WriteString(s)
			case "message_delta":
				u, _ := ev["usage"].(map[string]any)
				r := &usageReader{}
				n := r.required(u, "output_tokens")
				if r.err != nil {
					return usage, "", fmt.Errorf("message_delta: %w", r.err)
				}
				finalOutput, outputs = n, outputs+1
				d, _ := ev["delta"].(map[string]any)
				if reason, _ := d["stop_reason"].(string); reason != "" {
					stopped = true
				}
			}
		case apiChat:
			if err := openAITier(api, ev); err != nil {
				return usage, "", err
			}
			if choices, _ := ev["choices"].([]any); len(choices) > 0 {
				c, _ := choices[0].(map[string]any)
				d, _ := c["delta"].(map[string]any)
				s, _ := d["content"].(string)
				text.WriteString(s)
				if reason, _ := c["finish_reason"].(string); reason != "" {
					stopped = true
				}
			}
			if u, _ := ev["usage"].(map[string]any); u != nil {
				if full != nil {
					return usage, "", twice
				}
				full = u
			}
		default:
			switch ev["type"] {
			case "response.output_text.delta":
				s, _ := ev["delta"].(string)
				text.WriteString(s)
			case "response.failed", "response.incomplete":
				return usage, "", fmt.Errorf("the response ended with %s", ev["type"])
			case "response.completed":
				terminal = true
				r, _ := ev["response"].(map[string]any)
				if err := openAITier(api, r); err != nil {
					return usage, "", err
				}
				if err := finished(api, r); err != nil {
					return usage, "", err
				}
				stopped = true
				u, _ := r["usage"].(map[string]any)
				if full != nil {
					return usage, "", twice
				}
				if full = u; u == nil {
					return usage, "", errors.New("response.completed without usage")
				}
			}
		}
	}
	switch {
	case !terminal:
		return usage, text.String(), errors.New("the stream ended without its terminal event")
	case !stopped:
		return usage, text.String(), errors.New("the stream did not say that the generation finished")
	case full == nil:
		return usage, text.String(), errors.New("the stream carried no usage")
	}
	usage, err = usageOf(api, full, writesCharged)
	if api == apiMessages {
		if outputs != 1 {
			err = errors.Join(err, fmt.Errorf("%d message_delta events with the output count, want one", outputs))
		}
		usage.Output = finalOutput
	}
	return usage, text.String(), err
}

// finished checks that a whole response says its generation finished.
func finished(api string, doc map[string]any) error {
	if _, isErr := doc["error"]; isErr && doc["error"] != nil {
		return errors.New("the response carries an error")
	}
	switch api {
	case apiMessages:
		if reason, _ := doc["stop_reason"].(string); reason == "" {
			return errors.New("the response has no stop reason")
		}
	case apiChat:
		choices, _ := doc["choices"].([]any)
		if len(choices) == 0 {
			return errors.New("the response has no choice")
		}
		c, _ := choices[0].(map[string]any)
		if reason, _ := c["finish_reason"].(string); reason == "" {
			return errors.New("the response has no finish reason")
		}
	default:
		if status, _ := doc["status"].(string); status != "completed" {
			return fmt.Errorf("the response's status is %q, not completed", status)
		}
	}
	return nil
}

func answerOf(api string, doc map[string]any) string {
	last := func(v any) map[string]any {
		a, _ := v.([]any)
		if len(a) == 0 {
			return nil
		}
		m, _ := a[len(a)-1].(map[string]any)
		return m
	}
	switch api {
	case apiMessages:
		s, _ := last(doc["content"])["text"].(string)
		return s
	case apiChat:
		m, _ := last(doc["choices"])["message"].(map[string]any)
		s, _ := m["content"].(string)
		return s
	default:
		s, _ := last(last(doc["output"])["content"])["text"].(string)
		return s
	}
}

func TestE2E_PromptCacheBenchmark_UsageReader(t *testing.T) {
	cases := []struct {
		name, api string
		writes    bool
		usage     string
		want      rawUsage
		bad       bool
	}{
		{"messages, every class", apiMessages, true, `{"input_tokens":10,"output_tokens":5,"cache_read_input_tokens":100,"cache_creation_input_tokens":30,"cache_creation":{"ephemeral_5m_input_tokens":20,"ephemeral_1h_input_tokens":10}}`, rawUsage{10, 100, 30, 10, 5, true}, false},
		{"messages, no cache telemetry", apiMessages, true, `{"input_tokens":10,"output_tokens":5}`, rawUsage{Fresh: 10, Output: 5}, false},
		{"messages, a reported zero", apiMessages, true, `{"input_tokens":10,"output_tokens":5,"cache_read_input_tokens":0,"cache_creation_input_tokens":0}`, rawUsage{Fresh: 10, Output: 5, CacheFields: true}, false},
		{"messages, one cache count only", apiMessages, true, `{"input_tokens":10,"output_tokens":5,"cache_read_input_tokens":3}`, rawUsage{}, true},
		{"messages, a write without its class", apiMessages, true, `{"input_tokens":10,"output_tokens":5,"cache_read_input_tokens":0,"cache_creation_input_tokens":4}`, rawUsage{}, true},
		{"messages, classes that do not add up", apiMessages, true, `{"input_tokens":1,"output_tokens":5,"cache_read_input_tokens":0,"cache_creation_input_tokens":4,"cache_creation":{"ephemeral_5m_input_tokens":1,"ephemeral_1h_input_tokens":1}}`, rawUsage{}, true},
		{"messages, no output count", apiMessages, true, `{"input_tokens":10}`, rawUsage{}, true},
		{"a count as a string", apiMessages, true, `{"input_tokens":"10","output_tokens":5}`, rawUsage{}, true},
		{"a count with a fraction", apiMessages, true, `{"input_tokens":10.0,"output_tokens":5}`, rawUsage{}, true},
		{"a count with an exponent", apiMessages, true, `{"input_tokens":1e300,"output_tokens":5}`, rawUsage{}, true},
		{"a negative count", apiMessages, true, `{"input_tokens":-1,"output_tokens":5}`, rawUsage{}, true},
		{"a count out of range", apiMessages, true, `{"input_tokens":9999999999,"output_tokens":5}`, rawUsage{}, true},
		{"chat, reads", apiChat, false, `{"prompt_tokens":100,"completion_tokens":9,"total_tokens":109,"prompt_tokens_details":{"cached_tokens":64}}`, rawUsage{36, 64, 0, 0, 9, true}, false},
		{"chat, null details", apiChat, false, `{"prompt_tokens":100,"completion_tokens":9,"prompt_tokens_details":null}`, rawUsage{Fresh: 100, Output: 9}, false},
		{"chat, a total that is not the sum", apiChat, false, `{"prompt_tokens":100,"completion_tokens":9,"total_tokens":100}`, rawUsage{}, true},
		{"chat, reads above the prompt", apiChat, false, `{"prompt_tokens":10,"completion_tokens":9,"prompt_tokens_details":{"cached_tokens":64}}`, rawUsage{}, true},
		{"chat, a write-charged model without a write count", apiChat, true, `{"prompt_tokens":100,"completion_tokens":9,"prompt_tokens_details":{"cached_tokens":64}}`, rawUsage{}, true},
		{"chat, writes", apiChat, true, `{"prompt_tokens":100,"completion_tokens":9,"prompt_tokens_details":{"cached_tokens":0,"cache_write_tokens":64}}`, rawUsage{36, 0, 64, 0, 9, true}, false},
		{"responses, write classes", apiResponses, true, `{"input_tokens":100,"output_tokens":9,"input_tokens_details":{"cached_tokens":10,"cache_write_tokens":64,"cache_write_tokens_details":{"ttl_30m_tokens":60,"ttl_12h_tokens":4}}}`, rawUsage{26, 10, 64, 4, 9, true}, false},
		{"responses, classes that do not add up", apiResponses, true, `{"input_tokens":100,"output_tokens":9,"input_tokens_details":{"cached_tokens":10,"cache_write_tokens":64,"cache_write_tokens_details":{"ttl_30m_tokens":60}}}`, rawUsage{}, true},
		{"responses, details not an object", apiResponses, false, `{"input_tokens":100,"output_tokens":9,"input_tokens_details":[1]}`, rawUsage{}, true},
		{"messages, the standard tier", apiMessages, true, `{"input_tokens":10,"output_tokens":5,"service_tier":"standard"}`, rawUsage{Fresh: 10, Output: 5}, false},
		{"messages, the priority tier", apiMessages, true, `{"input_tokens":10,"output_tokens":5,"service_tier":"priority"}`, rawUsage{}, true},
	}
	for _, c := range cases {
		u, err := decodeObject([]byte(c.usage))
		if err != nil {
			t.Fatalf("%s: fixture: %v", c.name, err)
		}
		got, err := usageOf(c.api, u, c.writes)
		switch {
		case c.bad && err == nil:
			t.Errorf("%s: must be refused, read %+v", c.name, got)
		case !c.bad && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case !c.bad && got != c.want:
			t.Errorf("%s: read %+v, want %+v", c.name, got, c.want)
		}
	}
	// Streams: exactly one usage block, and on Messages one final output
	// count; the text of the answer is collected.
	streams := []struct {
		name, api, body string
		output          int
		answer          string
		bad             bool
	}{
		{"messages", apiMessages, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":3,\"output_tokens\":1,\"cache_read_input_tokens\":0,\"cache_creation_input_tokens\":0}}}\n\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"Hel\"}}\n\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"lo\"}}\n\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":7}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n", 7, "Hello", false},
		{"messages without its terminal event", apiMessages, "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":3,\"output_tokens\":1,\"cache_read_input_tokens\":0,\"cache_creation_input_tokens\":0}}}\n\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":7}}\n\n", 0, "", true},
		{"messages with an error event", apiMessages, "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":3,\"output_tokens\":1,\"cache_read_input_tokens\":0,\"cache_creation_input_tokens\":0}}}\n\nevent: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\"}}\n\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":7}}\n\ndata: {\"type\":\"message_stop\"}\n\n", 0, "", true},
		{"messages without a stop reason", apiMessages, "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":3,\"output_tokens\":1,\"cache_read_input_tokens\":0,\"cache_creation_input_tokens\":0}}}\n\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":null},\"usage\":{\"output_tokens\":7}}\n\ndata: {\"type\":\"message_stop\"}\n\n", 0, "", true},
		{"messages with an event after its end", apiMessages, "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":3,\"output_tokens\":1,\"cache_read_input_tokens\":0,\"cache_creation_input_tokens\":0}}}\n\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":7}}\n\ndata: {\"type\":\"message_stop\"}\n\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":9}}\n\n", 0, "", true},
		{"messages without the final count", apiMessages, "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":3,\"output_tokens\":1}}}\n\n", 0, "", true},
		{"chat", apiChat, "data: {\"choices\":[{\"delta\":{\"content\":\"Hi\"},\"finish_reason\":null}],\"usage\":null}\n\ndata: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":null}\n\ndata: {\"choices\":[],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":2}}\n\ndata: [DONE]\n\n", 2, "Hi", false},
		{"chat without [DONE]", apiChat, "data: {\"choices\":[{\"delta\":{\"content\":\"Hi\"},\"finish_reason\":\"stop\"}]}\n\ndata: {\"choices\":[],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":2}}\n\n", 0, "", true},
		{"chat without a finish reason", apiChat, "data: {\"choices\":[{\"delta\":{\"content\":\"Hi\"},\"finish_reason\":null}]}\n\ndata: {\"choices\":[],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":2}}\n\ndata: [DONE]\n\n", 0, "", true},
		{"chat with an error chunk", apiChat, "data: {\"choices\":[{\"delta\":{\"content\":\"Hi\"},\"finish_reason\":\"stop\"}]}\n\ndata: {\"error\":{\"type\":\"server_error\"}}\n\ndata: {\"choices\":[],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":2}}\n\ndata: [DONE]\n\n", 0, "", true},
		{"chat with two usage blocks", apiChat, "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":2}}\n\ndata: {\"choices\":[],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":2}}\n\n", 0, "", true},
		{"chat without usage", apiChat, "data: {\"choices\":[{\"delta\":{\"content\":\"Hi\"}}]}\n\ndata: [DONE]\n\n", 0, "", true},
		{"responses", apiResponses, "data: {\"type\":\"response.created\",\"response\":{\"usage\":null}}\n\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"Ok\"}\n\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"usage\":{\"input_tokens\":3,\"output_tokens\":1}}}\n\n", 1, "Ok", false},
		{"responses that failed", apiResponses, "data: {\"type\":\"response.output_text.delta\",\"delta\":\"Ok\"}\n\ndata: {\"type\":\"response.failed\",\"response\":{\"status\":\"failed\",\"usage\":{\"input_tokens\":3,\"output_tokens\":1}}}\n\n", 0, "", true},
		{"responses cut short", apiResponses, "data: {\"type\":\"response.output_text.delta\",\"delta\":\"Ok\"}\n\ndata: {\"type\":\"response.incomplete\",\"response\":{\"status\":\"incomplete\",\"usage\":{\"input_tokens\":3,\"output_tokens\":1}}}\n\n", 0, "", true},
		{"responses with an error event", apiResponses, "data: {\"type\":\"error\",\"code\":\"server_error\"}\n\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"usage\":{\"input_tokens\":3,\"output_tokens\":1}}}\n\n", 0, "", true},
		{"responses completed without the completed status", apiResponses, "data: {\"type\":\"response.completed\",\"response\":{\"status\":\"in_progress\",\"usage\":{\"input_tokens\":3,\"output_tokens\":1}}}\n\n", 0, "", true},
		{"responses without its terminal event", apiResponses, "data: {\"type\":\"response.output_text.delta\",\"delta\":\"Ok\"}\n\n", 0, "", true},
		{"an event that is not JSON", apiResponses, "data: {oops\n\n", 0, "", true},
		{"chat served at another tier", apiChat, "data: {\"service_tier\":\"priority\",\"choices\":[],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":2}}\n\n", 0, "", true},
		{"responses at the standard tier", apiResponses, "data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"service_tier\":\"default\",\"usage\":{\"input_tokens\":3,\"output_tokens\":1}}}\n\n", 1, "", false},
		{"responses at another tier", apiResponses, "data: {\"type\":\"response.completed\",\"response\":{\"service_tier\":\"priority\",\"usage\":{\"input_tokens\":3,\"output_tokens\":1}}}\n\n", 0, "", true},
	}
	// Whole responses say that the generation finished, without an error.
	wholes := []struct {
		name, api, body string
		bad             bool
	}{
		{"messages", apiMessages, `{"type":"message","stop_reason":"end_turn","content":[{"type":"text","text":"x"}],"usage":{"input_tokens":3,"output_tokens":1}}`, false},
		{"messages without a stop reason", apiMessages, `{"type":"message","stop_reason":null,"usage":{"input_tokens":3,"output_tokens":1}}`, true},
		{"chat", apiChat, `{"choices":[{"message":{"content":"x"},"finish_reason":"stop"}],"usage":{"prompt_tokens":3,"completion_tokens":1}}`, false},
		{"chat without a finish reason", apiChat, `{"choices":[{"message":{"content":"x"}}],"usage":{"prompt_tokens":3,"completion_tokens":1}}`, true},
		{"responses", apiResponses, `{"status":"completed","usage":{"input_tokens":3,"output_tokens":1}}`, false},
		{"responses incomplete", apiResponses, `{"status":"incomplete","usage":{"input_tokens":3,"output_tokens":1}}`, true},
		{"responses with an error", apiResponses, `{"status":"completed","error":{"code":"server_error"},"usage":{"input_tokens":3,"output_tokens":1}}`, true},
	}
	for _, w := range wholes {
		_, _, err := readResponse(w.api, false, false, []byte(w.body))
		if (err != nil) != w.bad {
			t.Errorf("whole %s: err %v, want refused %v", w.name, err, w.bad)
		}
	}
	for _, s := range streams {
		u, answer, err := readResponse(s.api, true, false, []byte(s.body))
		switch {
		case s.bad && err == nil:
			t.Errorf("stream %s: must be refused", s.name)
		case !s.bad && (err != nil || u.Output != s.output || answer != s.answer):
			t.Errorf("stream %s: output %d, answer %q, err %v", s.name, u.Output, answer, err)
		}
	}
}

// ---- Driver ------------------------------------------------------------------

const (
	statusPass    = "PASS"
	statusFail    = "FAIL"
	statusNotRun  = "NOT RUN"
	statusBlocked = "BLOCKED"
)

// benchRow is one scenario: a workload under one cache arm on one target.
// Attempts counts every call sent, each chargeable until settled.
type benchRow struct {
	Workload, Arm, Target, Provider, Model string
	// Status is the accounting result: Talon's record of the calls against
	// the provider's reported usage. Tasks and Cache are separate results:
	// a row can reconcile exactly and still fail its tasks, or show that
	// caching cost more. Neither of them is implied by Status.
	Status, Reason, Observation            string
	Tasks, Cache                           string
	Planned, Attempts, WithUsage, Streamed int
	Rejected                               int
	Raw                                    rawUsage
	HandUSD, TalonUSD                      float64
	UnsettledUSD                           float64 // reservations of calls without a known outcome
	TalonTokens                            rawUsage
	Accepted, Evaluated                    int
	TaskIDs                                []string
	EndToEndMs                             []int64 // request sent to whole response read, through the gateway
	HeadersMs                              []int64 // request sent to response headers: not task latency

	problems, rejections []string
}

type benchDriver struct {
	t               *testing.T
	dir, url, agent string
	key             string
	ledger          *spendLedger
	run             string
	seq             int
	rows            []*benchRow
	sent            [][]byte // every body reserved and sent, in order
	byModel         map[string]rawUsage
	// stopOnFailure ends a provider's run at its first call without a known
	// outcome: each such call keeps its reservation, so a rejected
	// credential, an outage or a changed response shape must not be
	// repeated request after request.
	stopOnFailure bool
	blocked       map[string]string // provider → why its run ended
}

func newBenchDriver(t *testing.T, dir, url, agent, key string, ledger *spendLedger, run string) *benchDriver {
	return &benchDriver{t: t, dir: dir, url: url, agent: agent, key: key, ledger: ledger, run: run, byModel: map[string]rawUsage{}, blocked: map[string]string{}}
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

type benchCall struct {
	session           string
	status            int
	usage             rawUsage
	usageErr          error
	answer            string
	headers, endToEnd time.Duration
	talonUSD          float64
	talonTokens       rawUsage
	bound             requestBound
}

func (d *benchDriver) stop(provider, why string) {
	if d.stopOnFailure && d.blocked[provider] == "" {
		d.blocked[provider] = why
	}
}

// call sends one request through the gateway under the ledger. It reserves
// the request's bound first and settles it with the observed cost when the
// outcome is known; a request that cannot be bounded is never sent.
func (d *benchDriver) call(tg benchTarget, q benchRequest) benchCall {
	d.t.Helper()
	if d.blocked[tg.Provider] != "" {
		return benchCall{status: notSent}
	}
	body := q.body(tg)
	bound, err := worstCase(tg, body)
	if err != nil {
		d.t.Fatalf("BLOCKED: a %s request cannot be bounded, so it is not sent: %v", tg.Name, err)
	}
	d.seq++
	c := benchCall{session: fmt.Sprintf("%s-%03d", d.run, d.seq), bound: bound}
	if err := d.ledger.reserve(c.session, tg.Name, bound.USD); err != nil {
		d.t.Fatalf("BLOCKED: call %s not sent: %v", c.session, err)
	}
	d.sent = append(d.sent, body)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, d.url+tg.path(), bytes.NewReader(body))
	if err != nil {
		d.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+d.key)
	req.Header.Set("X-Talon-Session-ID", c.session)
	if tg.API == apiMessages {
		req.Header.Set("anthropic-version", "2023-06-01")
	}
	start := time.Now()
	resp, err := (&http.Client{Timeout: 5 * time.Minute}).Do(req)
	if err != nil {
		d.t.Logf("call %s: %v (outcome unknown: its reservation stays in the ledger)", c.session, err)
		d.stop(tg.Provider, "no response")
		return c
	}
	c.headers = time.Since(start)
	got, readErr := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	c.endToEnd = time.Since(start)
	_ = resp.Body.Close()
	c.status = resp.StatusCode
	if c.status != http.StatusOK {
		why := fmt.Sprintf("HTTP %d [%s]", c.status, errorClass(got))
		d.t.Logf("call %s: %s (its reservation stays in the ledger)", c.session, why)
		d.stop(tg.Provider, why)
		return c
	}
	r := readScopedReceipt(d.t, d.dir, d.agent, c.session)
	for _, a := range r.Amounts {
		c.talonUSD += a
	}
	tt := r.Tokens
	c.talonTokens = rawUsage{int(tt.Input), int(tt.CacheRead), int(tt.CacheWrite), int(tt.CacheWriteExtended), int(tt.Output), tt.RecordsWithUsage > tt.RecordsWithoutCacheCount}
	if readErr != nil {
		c.usageErr = fmt.Errorf("reading the response: %w", readErr)
	} else {
		c.usage, c.answer, c.usageErr = readResponse(tg.API, q.Stream, tg.Rates.CacheWritePer1M > 0, got)
	}
	if c.usageErr != nil {
		d.t.Logf("call %s: %v (outcome unknown to the harness: its reservation stays in the ledger)", c.session, c.usageErr)
		d.stop(tg.Provider, "a response without usable usage")
		return c
	}
	if err := settleCall(d.ledger, c.session, bound, []float64{handPrice(tg.Rates, c.usage), c.talonUSD}, c.usage, c.talonTokens); err != nil {
		d.t.Fatalf("STOP: %v", err)
	}
	return c
}

// newRow starts a scenario's row; it is reported whether or not a call is
// made.
func (d *benchDriver) newRow(workload, arm string, tg benchTarget, planned int) *benchRow {
	row := &benchRow{Workload: workload, Arm: arm, Target: tg.Name, Provider: tg.Provider, Model: tg.Model, Planned: planned}
	d.rows = append(d.rows, row)
	return row
}

// one sends a request and adds it to the row. ok is false when the call was
// not sent or has no known outcome.
func (d *benchDriver) one(row *benchRow, tg benchTarget, q benchRequest) (answer string, ok bool) {
	d.t.Helper()
	c := d.call(tg, q)
	if c.status == notSent {
		return "", false
	}
	row.Attempts++
	if q.Stream {
		row.Streamed++
	}
	if c.status != http.StatusOK {
		row.Rejected++
		row.UnsettledUSD += c.bound.USD
		why := "no response"
		if c.status > 0 {
			why = fmt.Sprintf("HTTP %d", c.status)
		}
		row.rejections = append(row.rejections, fmt.Sprintf("call %s: %s", c.session, why))
		return "", false
	}
	row.EndToEndMs = append(row.EndToEndMs, c.endToEnd.Milliseconds())
	row.HeadersMs = append(row.HeadersMs, c.headers.Milliseconds())
	row.TalonUSD += c.talonUSD
	row.TalonTokens = row.TalonTokens.plus(c.talonTokens)
	if c.usageErr != nil {
		row.UnsettledUSD += c.bound.USD
		row.problems = append(row.problems, fmt.Sprintf("call %s: %v", c.session, c.usageErr))
		return "", false
	}
	row.WithUsage++
	row.Raw = row.Raw.plus(c.usage)
	row.HandUSD += handPrice(tg.Rates, c.usage)
	d.byModel[tg.Model] = d.byModel[tg.Model].plus(c.usage)
	if q.Task != nil {
		row.Evaluated++
		row.TaskIDs = append(row.TaskIDs, q.Task.id)
		if evaluate(d.t, *q.Task, c.answer) {
			row.Accepted++
		}
	}
	return c.answer, true
}

// scenario runs requests against one target as one row.
func (d *benchDriver) scenario(workload, arm string, tg benchTarget, reqs ...benchRequest) *benchRow {
	d.t.Helper()
	row := d.newRow(workload, arm, tg, len(reqs))
	for _, q := range reqs {
		d.one(row, tg, q)
	}
	return row
}

// conversation runs one multi-turn exchange as a single row: every turn
// resends the turns before it, with the answers the model gave.
func (d *benchDriver) conversation(workload, arm string, tg benchTarget, turns ...benchRequest) *benchRow {
	d.t.Helper()
	row := d.newRow(workload, arm, tg, len(turns))
	q := turns[0]
	for i := range turns {
		if i > 0 {
			q.User, q.Task = turns[i].User, turns[i].Task
		}
		answer, ok := d.one(row, tg, q)
		if !ok {
			break
		}
		if answer == "" {
			if i < len(turns)-1 {
				row.problems = append(row.problems, fmt.Sprintf("turn %d gave no answer to continue from", i+1))
			}
			break
		}
		q.History = append(q.History, q.User, answer)
	}
	return row
}

// finish decides a row's status. A row passes only when every planned call
// was made, every call returned usage the harness could read, the usage is
// not empty, and Talon recorded the same tokens and priced them as the hand
// calculation does: two zeros are never an agreement.
func (d *benchDriver) finish(row *benchRow) {
	why := d.blocked[row.Provider]
	raw, got := row.Raw, row.TalonTokens
	raw.CacheFields, got.CacheFields = false, false
	problems := append([]string{}, row.problems...)
	if row.WithUsage > 0 && raw != got {
		problems = append(problems, fmt.Sprintf("Talon recorded tokens %+v, the provider reported %+v", got, raw))
	}
	if row.WithUsage > 0 && math.Abs(row.HandUSD-row.TalonUSD) > 1e-9 {
		problems = append(problems, fmt.Sprintf("Talon recorded %.9f USD, the reported usage at the listed rates is %.9f", row.TalonUSD, row.HandUSD))
	}
	row.Status, row.Reason = statusPass, ""
	row.Tasks, row.Cache = taskResult(row), cacheResult(row)
	switch {
	case row.Attempts == 0 && why != "":
		row.Status, row.Reason = statusBlocked, "not sent: the provider is blocked ("+why+")"
	case row.Attempts == 0:
		row.Status, row.Reason = statusNotRun, "not sent"
		if row.problems != nil {
			row.Reason = strings.Join(row.problems, "; ")
		}
	case len(problems) > 0:
		row.Status, row.Reason = statusFail, strings.Join(problems, "; ")
	case row.Rejected > 0 && why != "":
		row.Status, row.Reason = statusBlocked, fmt.Sprintf("ended after %d of %d planned calls: %s (%s)", row.Attempts, row.Planned, why, strings.Join(row.rejections, "; "))
	case row.Rejected > 0:
		row.Status, row.Reason = statusFail, strings.Join(row.rejections, "; ")
	case row.Attempts < row.Planned && why != "":
		row.Status, row.Reason = statusBlocked, fmt.Sprintf("ended after %d of %d planned calls: the provider's run ended (%s)", row.Attempts, row.Planned, why)
	case raw.Fresh+raw.Read+raw.Write == 0 || raw.Output == 0:
		row.Status, row.Reason = statusFail, "the provider reported no input or no output tokens: a zero is not compared with a zero"
	case row.Attempts < row.Planned:
		row.Status, row.Reason = statusFail, fmt.Sprintf("%d of %d planned calls made", row.Attempts, row.Planned)
	}
}

// taskResult: the accepted-task result of a row, apart from its accounting.
func taskResult(row *benchRow) string {
	switch {
	case row.Evaluated == 0:
		return "n/a"
	case row.Accepted == row.Evaluated:
		return fmt.Sprintf("PASS %d/%d", row.Accepted, row.Evaluated)
	default:
		return fmt.Sprintf("FAIL %d/%d", row.Accepted, row.Evaluated)
	}
}

// cacheResult: what the provider reported about its cache for a row. It is
// an observation, not a verdict; whether caching paid is the matched-arm
// comparison, and a higher cost is a valid result.
func cacheResult(row *benchRow) string {
	switch {
	case row.WithUsage == 0:
		return "not observed"
	case row.Arm == cacheNone:
		if row.Raw.Read+row.Raw.Write > 0 {
			return "baseline, cache activity reported"
		}
		return "baseline"
	case row.Raw.Read > 0:
		return "reads reported"
	case row.Raw.Write > 0:
		return "writes only"
	default:
		return "no cache activity"
	}
}

// notRun records a planned row that is not sent, with the reason.
func (d *benchDriver) notRun(workload, arm string, tg benchTarget, planned int, why string) {
	row := d.newRow(workload, arm, tg, planned)
	row.problems = []string{why}
}

// agrees asserts that a row passed.
func (d *benchDriver) agrees(row *benchRow) {
	d.t.Helper()
	d.finish(row)
	if row.Status != statusPass {
		d.t.Errorf("%s / %s (%s): %s: %s", row.Workload, row.Arm, row.Target, row.Status, row.Reason)
	}
}

func TestE2E_PromptCacheBenchmark_Status(t *testing.T) {
	usage := rawUsage{Fresh: 100, Read: 50, Output: 9, CacheFields: true}
	ok := func(r benchRow) benchRow {
		r.Planned, r.Attempts, r.WithUsage, r.Raw, r.TalonTokens, r.HandUSD, r.TalonUSD = 2, 2, 2, usage, usage, 0.001, 0.001
		return r
	}
	cases := []struct {
		name    string
		row     benchRow
		blocked string
		want    string
	}{
		{"agreement on real usage", ok(benchRow{}), "", statusPass},
		{"two zeros", benchRow{Planned: 1, Attempts: 1, WithUsage: 1}, "", statusFail},
		{"zero output", benchRow{Planned: 1, Attempts: 1, WithUsage: 1, Raw: rawUsage{Fresh: 5}, TalonTokens: rawUsage{Fresh: 5}}, "", statusFail},
		{"tokens differ", func() benchRow { r := ok(benchRow{}); r.TalonTokens.Read = 49; return r }(), "", statusFail},
		{"amounts differ", func() benchRow { r := ok(benchRow{}); r.TalonUSD = 0.0011; return r }(), "", statusFail},
		{"a call without usable usage", func() benchRow { r := ok(benchRow{}); r.problems = []string{"call x: no usage block"}; return r }(), "", statusFail},
		{"a failed call, the run going on", func() benchRow {
			r := ok(benchRow{})
			r.Rejected, r.rejections = 1, []string{"call x: HTTP 500"}
			return r
		}(), "", statusFail},
		{"a rejected credential", benchRow{Provider: "p", Planned: 4, Attempts: 1, Rejected: 1, rejections: []string{"call x: HTTP 401"}}, "HTTP 401 [authentication_error]", statusBlocked},
		{"not reached after the provider's run ended", benchRow{Provider: "p", Planned: 4}, "HTTP 401", statusBlocked},
		{"ended part way", func() benchRow { r := ok(benchRow{Provider: "p"}); r.Planned = 4; return r }(), "HTTP 529", statusBlocked},
		{"no credential", benchRow{Planned: 4, problems: []string{"no OPENAI_API_KEY"}}, "", statusNotRun},
		{"fewer calls than planned", func() benchRow { r := ok(benchRow{}); r.Planned = 3; return r }(), "", statusFail},
	}
	for _, c := range cases {
		d := &benchDriver{blocked: map[string]string{}}
		if c.blocked != "" {
			d.blocked["p"] = c.blocked
		}
		row := c.row
		d.finish(&row)
		if row.Status != c.want {
			t.Errorf("%s: %s (%s), want %s", c.name, row.Status, row.Reason, c.want)
		}
		if row.Status != statusPass && row.Reason == "" {
			t.Errorf("%s: a %s row must say why", c.name, row.Status)
		}
	}

	// Accounting, tasks and cache are three results: exact accounting
	// with a rejected answer, or with no cache read, stays an accounting
	// PASS and is reported as what it is.
	d := &benchDriver{blocked: map[string]string{}}
	rejected := ok(benchRow{Workload: "support", Arm: cacheSystem, Target: "t", Evaluated: 2, Accepted: 1})
	rejected.Raw.Read, rejected.TalonTokens.Read = 0, 0
	d.rows = []*benchRow{&rejected}
	d.finish(&rejected)
	if rejected.Status != statusPass || rejected.Tasks != "FAIL 1/2" || rejected.Cache != "no cache activity" {
		t.Errorf("accounting %s, tasks %q, cache %q", rejected.Status, rejected.Tasks, rejected.Cache)
	}
	report := d.report("status")
	for _, want := range []string{"tasks 1 of 2 accepted (1 rows with a rejected answer)", "cache reads reported in 0 of 1 rows", "it says nothing about the answers"} {
		if !strings.Contains(report, want) {
			t.Errorf("the report must say %q:\n%s", want, report)
		}
	}
	none := ok(benchRow{Arm: cacheNone})
	d.finish(&none)
	if none.Tasks != "n/a" || none.Cache != "baseline, cache activity reported" {
		t.Errorf("a baseline row: tasks %q, cache %q", none.Tasks, none.Cache)
	}
}

// ---- Before any paid call --------------------------------------------------

// preflightRequest is a request of the plan the preflight checks.
type preflightRequest struct {
	tg   benchTarget
	body []byte
}

// preflight checks each provider before any paid call, and without one. It
// returns, per provider, why the provider is BLOCKED, and what it measured.
//
//   - Anthropic: the plan's largest requests are counted by
//     /v1/messages/count_tokens, which Anthropic documents as free; a
//     rejected credential shows there. The bound must be at least twice the
//     counted input tokens, or the provider is not run.
//   - OpenAI: the credential is checked by listing models, an endpoint the
//     pricing page does not price, and the plan's model must be listed. The
//     bound's headroom for gpt-5.4-mini is the measured one of the earlier
//     live run (in the PR), not counted here: OpenAI documents no free count.
//
// On Anthropic the count also proves that the exact model is served: the
// endpoint refuses an unknown model.
func preflight(client *http.Client, baseURLs, keys map[string]string, reqs []preflightRequest) (blocked map[string]string, notes []string) {
	blocked = map[string]string{}
	checked := map[string]bool{}
	for i := range reqs {
		r := &reqs[i]
		p := r.tg.Provider
		if blocked[p] != "" || baseURLs[p] == "" {
			continue
		}
		if r.tg.API != apiMessages {
			if !checked[p] {
				checked[p] = true
				if why := listModels(client, baseURLs[p], keys[p], r.tg.Model); why != "" {
					blocked[p] = why
				} else {
					notes = append(notes, fmt.Sprintf("%s: the credential lists %s (not billed)", p, r.tg.Model))
				}
			}
			continue
		}
		bound, err := worstCase(r.tg, r.body)
		if err != nil {
			blocked[p] = "a request of the plan cannot be bounded: " + err.Error()
			continue
		}
		n, why := countTokens(client, baseURLs[p], keys[p], r.body)
		switch {
		case why != "":
			blocked[p] = why
		case 2*n > bound.InputTokens:
			blocked[p] = fmt.Sprintf("the bound is not qualified: a %d-byte request counts %d input tokens against a bound of %d, less than twice that", len(r.body), n, bound.InputTokens)
		default:
			notes = append(notes, fmt.Sprintf("%s: a %d-byte request counts %d input tokens; its bound is %d (%.1f times)", r.tg.Name, len(r.body), n, bound.InputTokens, float64(bound.InputTokens)/float64(n)))
		}
	}
	return blocked, notes
}

func listModels(client *http.Client, base, key, model string) string {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, base+"/v1/models", nil)
	if err != nil {
		return err.Error()
	}
	req.Header.Set("Authorization", "Bearer "+key)
	resp, err := client.Do(req)
	if err != nil {
		return "listing models (not billed): no response"
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Sprintf("listing models (not billed) answered HTTP %d [%s]", resp.StatusCode, errorClass(body))
	}
	var list struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return "listing models: the answer is not a model list"
	}
	for _, m := range list.Data {
		if m.ID == model {
			return ""
		}
	}
	return fmt.Sprintf("listing models: %s is not available to this credential", model)
}

// countTokens asks Anthropic's free count endpoint for a Messages request's
// input tokens: the request without the fields the endpoint does not take.
func countTokens(client *http.Client, base, key string, body []byte) (int, string) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(body, &doc); err != nil {
		return 0, err.Error()
	}
	for _, k := range []string{"max_tokens", "stream", "service_tier"} {
		delete(doc, k)
	}
	b, _ := json.Marshal(doc)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, base+"/v1/messages/count_tokens", bytes.NewReader(b))
	if err != nil {
		return 0, err.Error()
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-api-key", key)
	req.Header.Set("anthropic-version", "2023-06-01")
	resp, err := client.Do(req)
	if err != nil {
		return 0, "counting tokens (not billed): no response"
	}
	got, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Sprintf("counting tokens (not billed) answered HTTP %d [%s]", resp.StatusCode, errorClass(got))
	}
	doc2, err := decodeObject(got)
	if err != nil {
		return 0, "counting tokens: the answer is not a JSON object"
	}
	r := &usageReader{}
	n := r.required(doc2, "input_tokens")
	if r.err != nil || n == 0 {
		return 0, fmt.Sprintf("counting tokens: no usable count (%v)", r.err)
	}
	return n, ""
}

// largestRequests are, per target, the largest one-shot request of each
// stable context under the arm with the most cache settings.
func (p benchPlan) largestRequests(targets []benchTarget) []preflightRequest {
	var out []preflightRequest
	for _, tg := range targets {
		arm := armProvider
		if tg.API == apiMessages {
			arm = cacheSystem1h
		}
		for _, set := range []struct {
			workload, text string
			tasks          []benchmarkTask
			maxTokens      int
		}{{workloadSupport, p.fx.handbook, p.fx.support, supportMaxTokens}, {workloadDocuments, p.fx.guide, p.fx.invoices, extractionMaxTokens}} {
			var largest []byte
			for i := range set.tasks {
				q := benchRequest{System: p.context(tg, set.workload, arm, set.text), User: set.tasks[i].prompt, Cache: cacheOf(arm), MaxTokens: set.maxTokens}
				if b := q.body(tg); len(b) > len(largest) {
					largest = b
				}
			}
			out = append(out, preflightRequest{tg, largest})
		}
	}
	return out
}

func TestE2E_PromptCacheBenchmark_Preflight(t *testing.T) {
	var mu sync.Mutex
	var paths []string
	tokensPerByte := 0.3
	listed := "gpt-5.4-mini"
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		good := r.Header.Get("x-api-key") == "good" || r.Header.Get("Authorization") == "Bearer good"
		switch {
		case !good:
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"type":"error","error":{"type":"authentication_error"}}`)
		case r.URL.Path == "/v1/models":
			fmt.Fprintf(w, `{"data":[{"id":"gpt-4o"},{"id":%q}]}`, listed)
		case r.URL.Path == "/v1/messages/count_tokens":
			var doc map[string]json.RawMessage
			_ = json.Unmarshal(body, &doc)
			for _, k := range []string{"max_tokens", "stream", "service_tier"} {
				if _, has := doc[k]; has {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
			}
			fmt.Fprintf(w, `{"input_tokens":%d}`, int(tokensPerByte*float64(len(body))))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer provider.Close()
	plan := benchPlan{fx: loadBenchFixtures(t), run: "preflight"}
	targets := liveTargets()
	reqs := plan.largestRequests(targets)
	base := map[string]string{"anthropic": provider.URL, "openai": provider.URL}
	client := &http.Client{Timeout: 10 * time.Second}

	blocked, notes := preflight(client, base, map[string]string{"anthropic": "good", "openai": "good"}, reqs)
	if len(blocked) != 0 || len(notes) != 3 {
		t.Fatalf("accepted credentials and a qualified bound: blocked %v, notes %v", blocked, notes)
	}
	t.Log(strings.Join(notes, "\n"))
	blocked, _ = preflight(client, base, map[string]string{"anthropic": "rejected", "openai": "good"}, reqs)
	if !strings.Contains(blocked["anthropic"], "HTTP 401") || blocked["openai"] != "" {
		t.Errorf("a rejected Anthropic credential blocks Anthropic only: %v", blocked)
	}
	blocked, _ = preflight(client, base, map[string]string{"anthropic": "good", "openai": "rejected"}, reqs)
	if !strings.Contains(blocked["openai"], "HTTP 401") || blocked["anthropic"] != "" {
		t.Errorf("a rejected OpenAI credential blocks OpenAI only: %v", blocked)
	}
	listed = "gpt-5.4"
	blocked, _ = preflight(client, base, map[string]string{"anthropic": "good", "openai": "good"}, reqs)
	if !strings.Contains(blocked["openai"], "gpt-5.4-mini is not available") || blocked["anthropic"] != "" {
		t.Errorf("a model the credential does not list blocks its provider: %v", blocked)
	}
	listed = "gpt-5.4-mini"
	tokensPerByte = 0.6
	blocked, _ = preflight(client, base, map[string]string{"anthropic": "good", "openai": "good"}, reqs)
	if !strings.Contains(blocked["anthropic"], "not qualified") {
		t.Errorf("a count above half the bound blocks the provider: %v", blocked)
	}
	for _, p := range paths {
		if p != "/v1/models" && p != "/v1/messages/count_tokens" {
			t.Errorf("the preflight called %s: only the two unbilled endpoints may be called", p)
		}
	}
}

// preflightRecord is what the run checked before its first paid call, kept
// with its results: the exact models, the rates and their catalogue, the
// tier, the bound of the largest request of each workload, and what each
// provider's unbilled endpoint answered.
// fixturesDigest identifies the tasks and contexts a run sent, so that a
// recorded run can be matched to the fixtures in the tree.
func fixturesDigest(fx benchFixtures) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s\x00%s\x00", fx.handbook, fx.guide)
	for _, task := range append(append([]benchmarkTask{}, fx.support...), fx.invoices...) {
		fmt.Fprintf(h, "%s\x00%s\x00%s\n", task.id, task.prompt, task.expect)
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

func preflightRecord(run string, table *pricing.PricingTable, reqs []preflightRequest, blocked map[string]string, notes []string, committedUSD, capUSD float64) (map[string]any, error) {
	type largest struct {
		Target, Model, API string
		Rates              pricing.ModelPricing
		ServiceTier        string
		Bytes              int
		Bound              requestBound
	}
	var rows []largest
	for _, r := range reqs {
		b, err := worstCase(r.tg, r.body)
		if err != nil {
			return nil, err
		}
		rows = append(rows, largest{r.tg.Name, r.tg.Model, r.tg.API, r.tg.Rates, standardTier[r.tg.API], len(r.body), b})
	}
	return map[string]any{
		"run": run, "at": time.Now().UTC().Format(time.RFC3339),
		"pricing": table.Provenance(), "rates_match_catalogue": true,
		"input_bound":      fmt.Sprintf("one token per request byte plus %d for framing, priced at the highest input-side rate of the model", framingTokens),
		"output_bound":     "the request's own output cap, priced at the output rate. Anthropic: no thinking parameter is sent and max_tokens caps all output. OpenAI: max_completion_tokens and max_output_tokens include reasoning tokens.",
		"largest_requests": rows, "blocked": blocked, "unbilled_checks": notes,
		"ledger_committed_before_usd": committedUSD, "cap_usd": capUSD,
	}, nil
}

// ---- Report ----------------------------------------------------------------

func median(ms []int64) int64 {
	if len(ms) == 0 {
		return 0
	}
	s := slices.Clone(ms)
	slices.Sort(s)
	return s[len(s)/2]
}

func (d *benchDriver) finishAll() {
	for _, r := range d.rows {
		d.finish(r)
	}
}

func (d *benchDriver) report(label string) string {
	d.finishAll()
	var b strings.Builder
	fmt.Fprintf(&b, "\nPrompt-cache benchmark, %s\n", label)
	fmt.Fprintf(&b, "%-20s %-16s %-18s %-10s %-9s %-18s %5s %7s %7s %7s %7s %6s %11s %11s %10s %12s %13s\n",
		"workload", "arm", "target", "accounting", "tasks", "cache", "calls", "fresh", "read", "write", "ext", "output",
		"hand USD", "Talon USD", "unsettled", "USD/accepted", "e2e p50/max")
	for _, r := range d.rows {
		perTask := "n/a"
		if r.Accepted > 0 {
			perTask = fmt.Sprintf("%.7f", r.HandUSD/float64(r.Accepted))
			if r.UnsettledUSD > 0 {
				perTask += "+"
			}
		}
		latency := "n/a"
		if len(r.EndToEndMs) > 0 {
			latency = fmt.Sprintf("%d/%d ms", median(r.EndToEndMs), slices.Max(r.EndToEndMs))
		}
		fmt.Fprintf(&b, "%-20s %-16s %-18s %-10s %-9s %-18s %2d/%-2d %7d %7d %7d %7d %6d %11.7f %11.7f %10.6f %12s %13s\n",
			r.Workload, r.Arm, r.Target, r.Status, r.Tasks, r.Cache, r.Attempts, r.Planned, r.Raw.Fresh, r.Raw.Read, r.Raw.Write, r.Raw.WriteExtended, r.Raw.Output,
			r.HandUSD, r.TalonUSD, r.UnsettledUSD, perTask, latency)
	}
	for _, r := range d.rows {
		if r.Reason != "" || r.Observation != "" {
			fmt.Fprintf(&b, "  %s / %s / %s: %s %s %s\n", r.Workload, r.Arm, r.Target, r.Status, r.Reason, r.Observation)
		}
	}
	type tally struct {
		status                     map[string]int
		accepted, evaluated, reads int
		cachedRows, failedTaskRows int
	}
	counts := map[string]*tally{}
	var targets []string
	for _, r := range d.rows {
		c := counts[r.Target]
		if c == nil {
			c = &tally{status: map[string]int{}}
			counts[r.Target] = c
			targets = append(targets, r.Target)
		}
		c.status[r.Status]++
		c.accepted, c.evaluated = c.accepted+r.Accepted, c.evaluated+r.Evaluated
		if r.Accepted < r.Evaluated {
			c.failedTaskRows++
		}
		if r.Arm != cacheNone && r.WithUsage > 0 {
			c.cachedRows++
			if r.Raw.Read > 0 {
				c.reads++
			}
		}
	}
	for _, tg := range targets {
		c := counts[tg]
		fmt.Fprintf(&b, "%s: accounting %d PASS, %d FAIL, %d BLOCKED, %d NOT RUN; tasks %d of %d accepted (%d rows with a rejected answer); cache reads reported in %d of %d rows with cache settings\n",
			tg, c.status[statusPass], c.status[statusFail], c.status[statusBlocked], c.status[statusNotRun], c.accepted, c.evaluated, c.failedTaskRows, c.reads, c.cachedRows)
	}
	b.WriteString(d.matchedArms())
	b.WriteString("Three separate results. Accounting PASS: Talon recorded the tokens the provider reported and priced them as the hand calculation does; it says nothing about the answers. Tasks: answers the evaluator accepted. Cache: what the provider reported, and, in the matched arms, whether the same tasks cost more or less; a higher cost with caching is a valid result, not a failure.\n")
	b.WriteString("USD/accepted is the settled cost of the scenario's calls per accepted task (+: calls without a known outcome are not in it). e2e is the time from sending a request to reading the whole response through the gateway on the benchmark host. Amounts are list prices applied to reported usage, not a provider invoice.\n")
	return b.String()
}

// matchedArms compares the three client-side cache arms of each workload:
// the same tasks in the same order, each arm under its own cache namespace.
func (d *benchDriver) matchedArms() string {
	var b strings.Builder
	type key struct{ target, workload string }
	arms := map[key]map[string]*benchRow{}
	var order []key
	for _, r := range d.rows {
		if !slices.Contains([]string{cacheNone, cacheAuto, cacheSystem}, r.Arm) || r.Workload == workloadExpiry {
			continue
		}
		k := key{r.Target, r.Workload}
		if arms[k] == nil {
			arms[k] = map[string]*benchRow{}
			order = append(order, k)
		}
		arms[k][r.Arm] = r
	}
	for _, k := range order {
		m := arms[k]
		base := m[cacheNone]
		line := fmt.Sprintf("matched arms (cache effect, a research result), %s, %s: ", k.target, k.workload)
		var missing []string
		for _, arm := range []string{cacheNone, cacheAuto, cacheSystem} {
			if r := m[arm]; r == nil || r.Status != statusPass {
				status := "absent"
				if r != nil {
					status = r.Status
				}
				missing = append(missing, arm+" is "+status)
			} else if base != nil && !slices.Equal(r.TaskIDs, base.TaskIDs) {
				missing = append(missing, arm+" ran other tasks")
			}
		}
		if len(missing) > 0 {
			b.WriteString(line + "not compared: " + strings.Join(missing, ", ") + "\n")
			continue
		}
		var parts []string
		for _, arm := range []string{cacheNone, cacheAuto, cacheSystem} {
			r := m[arm]
			delta := r.HandUSD - base.HandUSD
			parts = append(parts, fmt.Sprintf("%s %.7f USD (%+.7f, %+.1f%%), %d/%d accepted", arm, r.HandUSD, delta, 100*delta/base.HandUSD, r.Accepted, r.Evaluated))
		}
		b.WriteString(line + strings.Join(parts, "; ") + "\n")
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
	for i := range rep.Current.CacheEconomicsByModel {
		m := &rep.Current.CacheEconomicsByModel[i]
		byModel[m.Model] = *m
	}
	return byModel
}

// ---- Workloads -------------------------------------------------------------

// promptCacheFixtures holds the two stable contexts of the representative
// workloads, synthetic and public: a support handbook and an invoice
// extraction guide, each above the longest documented minimum cacheable
// prefix of the live models. The tasks and their acceptance criteria are
// the live-fleet datasets' (fleetDatasets), evaluated by evaluate.
const promptCacheFixtures = "testdata/prompt-cache"

type benchFixtures struct {
	handbook, guide   string
	support, invoices []benchmarkTask
}

func loadBenchFixtures(t *testing.T) benchFixtures {
	t.Helper()
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(promptCacheFixtures, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	fx := benchFixtures{handbook: read("support-handbook.md"), guide: read("extraction-guide.md")}
	for _, task := range loadBenchmarkTasks(t) {
		switch task.cohort {
		case "support":
			fx.support = append(fx.support, task)
		case "extraction":
			task.prompt += " Return the JSON object only.\n\nInvoice text:\n" + invoiceText(t, task.id)
			fx.invoices = append(fx.invoices, task)
		}
	}
	byID := func(a, b benchmarkTask) int { return strings.Compare(a.id, b.id) }
	slices.SortFunc(fx.support, byID)
	slices.SortFunc(fx.invoices, byID)
	if len(fx.support) < 4 || len(fx.invoices) < 5 {
		t.Fatalf("need 4 support and 5 extraction tasks, have %d and %d", len(fx.support), len(fx.invoices))
	}
	return fx
}

// pdfTextLine is a text line of the sample invoices' uncompressed content
// stream: (text) followed by the ' operator.
var pdfTextLine = regexp.MustCompile(`\(((?:\\.|[^\\)])*)\)\s*'`)

func invoiceText(t *testing.T, id string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(fleetDatasets, "invoices", id+".pdf"))
	if err != nil {
		t.Fatal(err)
	}
	unescape := strings.NewReplacer(`\(`, "(", `\)`, ")", `\\`, `\`)
	var lines []string
	for _, m := range pdfTextLine.FindAllSubmatch(b, -1) {
		lines = append(lines, unescape.Replace(string(m[1])))
	}
	if len(lines) < 3 {
		t.Fatalf("invoice %s: no text found", id)
	}
	return strings.Join(lines, "\n")
}

const (
	workloadSupport      = "customer support"
	workloadDocuments    = "document processing"
	workloadConversation = "growing conversation"
	workloadExpiry       = "cache expiry"

	// armProvider is OpenAI's: the client sends no cache setting and the
	// provider caches by itself.
	armProvider = "provider default"
)

// benchPlan is the representative benchmark (#584 D93), the same for the
// simulated and the live providers.
//
// On Anthropic Messages each workload runs under three matched client-side
// arms (#584 D85): no cache control, the top-level automatic control, and a
// breakpoint at the end of the system prompt. The arms send the same tasks
// in the same order with the same stable context; each arm's context starts
// with its own tag, so no arm reads what another wrote. OpenAI caches
// without a client setting: one arm, the provider's default.
//
//   - customer support: the four support tickets, one-shot, against the
//     support handbook; the last one streamed.
//   - document processing: the five invoices, one-shot, against the
//     extraction guide.
//   - growing conversation: the four tickets asked in one conversation,
//     each turn resending the turns before it.
//   - cache expiry: one call writes a context, the plan waits `expiry`, and
//     the same call is repeated. On Anthropic with standard (5-minute) and
//     extended (1-hour) retention; on OpenAI with the provider's default.
//     What is read or written again is measured, not assumed.
type benchPlan struct {
	fx     benchFixtures
	run    string
	expiry time.Duration
	now    func() time.Time
	sleep  func(time.Duration)
}

const (
	supportMaxTokens    = 600
	extractionMaxTokens = 400
)

func planArms(tg benchTarget) []string {
	if tg.API == apiMessages {
		return []string{cacheNone, cacheAuto, cacheSystem}
	}
	return []string{armProvider}
}

func expiryArms(tg benchTarget) []string {
	if tg.API == apiMessages {
		return []string{cacheSystem, cacheSystem1h}
	}
	return []string{armProvider}
}

func cacheOf(arm string) string {
	if arm == armProvider {
		return cacheNone
	}
	return arm
}

// context tags a stable context with the scenario's cache namespace: the
// same length for every scenario, different for each.
func (p benchPlan) context(tg benchTarget, workload, arm, text string) string {
	ns := sha256.Sum256([]byte(p.run + "\x00" + tg.API + "\x00" + workload + "\x00" + arm))
	return "[benchmark context " + hex.EncodeToString(ns[:6]) + "]\n\n" + text
}

// plannedCalls is how many calls a workload makes under one arm.
func (p benchPlan) plannedCalls(workload string) int {
	switch workload {
	case workloadDocuments:
		return len(p.fx.invoices)
	case workloadExpiry:
		return 2
	default:
		return len(p.fx.support)
	}
}

// runPlan sends the plan to every target. notRun names, per provider, why
// it is not run; its scenarios are reported NOT RUN.
func (p benchPlan) runPlan(d *benchDriver, targets []benchTarget, notRun map[string]string) {
	d.t.Helper()
	type repeat struct {
		row     *benchRow
		tg      benchTarget
		q       benchRequest
		written time.Time
	}
	var repeats []repeat
	ticket := &p.fx.support[0]
	for _, tg := range targets {
		for _, arm := range expiryArms(tg) {
			if why := notRun[tg.Provider]; why != "" {
				d.notRun(workloadExpiry, arm, tg, 2, why)
				continue
			}
			row := d.newRow(workloadExpiry, arm, tg, 2)
			q := benchRequest{System: p.context(tg, workloadExpiry, arm, p.fx.handbook), User: ticket.prompt, Cache: cacheOf(arm), MaxTokens: supportMaxTokens, Task: ticket}
			written := p.now()
			if _, ok := d.one(row, tg, q); ok {
				repeats = append(repeats, repeat{row, tg, q, written})
			}
		}
	}
	for _, tg := range targets {
		for _, arm := range planArms(tg) {
			for _, workload := range []string{workloadSupport, workloadDocuments, workloadConversation} {
				if why := notRun[tg.Provider]; why != "" {
					d.notRun(workload, arm, tg, p.plannedCalls(workload), why)
					continue
				}
				p.workload(d, tg, workload, arm)
			}
		}
	}
	for i := range repeats {
		r := &repeats[i]
		if wait := p.expiry - p.now().Sub(r.written); wait > 0 {
			p.sleep(wait)
		}
		before := r.row.Raw
		elapsed := p.now().Sub(r.written)
		if _, ok := d.one(r.row, r.tg, r.q); ok {
			again := r.row.Raw
			r.row.Observation = fmt.Sprintf("repeated %s after the write: read %d, wrote %d (%d extended)",
				elapsed.Round(time.Second), again.Read-before.Read, again.Write-before.Write, again.WriteExtended-before.WriteExtended)
		}
	}
}

func (p benchPlan) workload(d *benchDriver, tg benchTarget, workload, arm string) {
	d.t.Helper()
	cache := cacheOf(arm)
	switch workload {
	case workloadSupport:
		system := p.context(tg, workload, arm, p.fx.handbook)
		var reqs []benchRequest
		for i := range p.fx.support {
			reqs = append(reqs, benchRequest{System: system, User: p.fx.support[i].prompt, Cache: cache, Stream: i == len(p.fx.support)-1, MaxTokens: supportMaxTokens, Task: &p.fx.support[i]})
		}
		d.scenario(workload, arm, tg, reqs...)
	case workloadDocuments:
		system := p.context(tg, workload, arm, p.fx.guide)
		var reqs []benchRequest
		for i := range p.fx.invoices {
			reqs = append(reqs, benchRequest{System: system, User: p.fx.invoices[i].prompt, Cache: cache, MaxTokens: extractionMaxTokens, Task: &p.fx.invoices[i]})
		}
		d.scenario(workload, arm, tg, reqs...)
	case workloadConversation:
		system := p.context(tg, workload, arm, p.fx.handbook)
		var turns []benchRequest
		for i := range p.fx.support {
			turns = append(turns, benchRequest{System: system, User: p.fx.support[i].prompt, Cache: cache, MaxTokens: supportMaxTokens, Task: &p.fx.support[i]})
		}
		d.conversation(workload, arm, tg, turns...)
	}
}

// syntheticPrefix is a stable instruction text of about n tokens (4
// characters each), unique per seed. Synthetic and public by construction.
// The deterministic leg's accounting cases use it; the representative plan
// uses the fixtures.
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
	// The simulated plan sends its calls faster than the default 60 a
	// minute per use case; the benchmark measures cache accounting, not the
	// rate limit.
	block := "\ngateway:\n  enabled: true\n  listen_prefix: \"/v1/proxy\"\n  rate_limits:\n    global_requests_per_min: 600\n    per_agent_requests_per_min: 600\n  providers:\n"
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
// with a prompt cache would: a cacheable prefix stored before and not
// expired is read, the rest of it is written, and a prefix below the
// minimum length is not cached. A read renews the entry's retention.
// Anthropic entries live 5 minutes, or 1 hour when the request asks for it;
// OpenAI entries 10 minutes, a choice of this simulator only. One token is
// four characters. It keeps every request as it arrived and every usage
// block it returned.
type cachingProvider struct {
	mu        sync.Mutex
	stored    map[string]cacheEntry
	minTokens int
	clock     func() time.Time
	received  [][]byte
	returned  []rawUsage
	// interrupted: usage sent in streams cut before their terminal event
	interrupted []rawUsage
	answer      func(user string) string
}

type cacheEntry struct {
	expires time.Time
	ttl     time.Duration
}

func tok(s string) int { return (len(s) + 3) / 4 }

func (p *cachingProvider) now() time.Time {
	if p.clock != nil {
		return p.clock()
	}
	return time.Now()
}

// lookup reads the longest stored prefix of prefix and stores prefix (and
// the extra prefixes given, which OpenAI's automatic cache also keeps).
func (p *cachingProvider) lookup(api, prefix string, ttl time.Duration, extra ...string) (read, write int) {
	if tok(prefix) < p.minTokens {
		return 0, 0
	}
	now := p.now()
	longest := ""
	for k, e := range p.stored {
		s, same := strings.CutPrefix(k, api+"\x00")
		if same && e.expires.After(now) && strings.HasPrefix(prefix, s) && len(s) > len(longest) {
			longest = s
		}
	}
	if longest != "" {
		e := p.stored[api+"\x00"+longest]
		e.expires = now.Add(e.ttl)
		p.stored[api+"\x00"+longest] = e
	}
	for _, k := range append(extra, prefix) {
		if tok(k) >= p.minTokens {
			p.stored[api+"\x00"+k] = cacheEntry{now.Add(ttl), ttl}
		}
	}
	read = tok(prefix[:len(longest)])
	return read, tok(prefix) - read
}

type simMessage struct {
	Role, Content string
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
		Messages     []simMessage    `json:"messages"`
		Instructions string          `json:"instructions"`
		Input        json.RawMessage `json:"input"`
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
	joined := func(ms []simMessage) (all string) {
		for _, m := range ms {
			all += m.Content
		}
		return all
	}

	var api, system, user, convo, prefix string
	var extra []string
	ttl, extended, writesBilled := 5*time.Minute, false, strings.Contains(req.Model, "writes")
	switch {
	case strings.HasSuffix(r.URL.Path, "/messages"):
		api = apiMessages
		convo, user = joined(req.Messages), req.Messages[len(req.Messages)-1].Content
		if len(req.System) > 0 {
			system = req.System[0].Text
		}
		switch {
		case len(req.System) > 0 && req.System[0].CacheControl != nil:
			prefix, extended = system, req.System[0].CacheControl.TTL == "1h"
		case len(req.CacheControl) > 0:
			prefix = system + convo // the breakpoint is on the last block
		}
		if extended {
			ttl = time.Hour
		}
	case strings.HasSuffix(r.URL.Path, "/chat/completions"):
		api, system = apiChat, req.Messages[0].Content
		convo, user = joined(req.Messages[1:]), req.Messages[len(req.Messages)-1].Content
		prefix, extra, ttl = system+convo, []string{system}, 10*time.Minute
	default:
		api, system = apiResponses, req.Instructions
		var turns []simMessage
		if json.Unmarshal(req.Input, &user) != nil {
			_ = json.Unmarshal(req.Input, &turns)
			user = turns[len(turns)-1].Content
		} else {
			turns = []simMessage{{"user", user}}
		}
		convo = joined(turns)
		prefix, extra, ttl = system+convo, []string{system}, 10*time.Minute
	}
	total := tok(system + convo)
	read, write := 0, 0
	if prefix != "" {
		read, write = p.lookup(api, prefix, ttl, extra...)
	}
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
		u = fmt.Sprintf(`{"prompt_tokens":%d,"completion_tokens":%d,"total_tokens":%d,"prompt_tokens_details":{"cached_tokens":%d,"cache_write_tokens":%d}}`, total, usage.Output, total+usage.Output, read, write)
	case api == apiChat:
		u = fmt.Sprintf(`{"prompt_tokens":%d,"completion_tokens":%d,"total_tokens":%d,"prompt_tokens_details":{"cached_tokens":%d}}`, total, usage.Output, total+usage.Output, read)
	case writesBilled:
		u = fmt.Sprintf(`{"input_tokens":%d,"output_tokens":%d,"total_tokens":%d,"input_tokens_details":{"cached_tokens":%d,"cache_write_tokens":%d,"cache_write_tokens_details":{"ttl_30m_tokens":%d,"ttl_12h_tokens":0}}}`, total, usage.Output, total+usage.Output, read, write, write)
	default:
		u = fmt.Sprintf(`{"input_tokens":%d,"output_tokens":%d,"total_tokens":%d,"input_tokens_details":{"cached_tokens":%d}}`, total, usage.Output, total+usage.Output, read)
	}
	// A "-truncated" model's stream carries its usage and then stops before
	// the API's terminal event: an interrupted response, whose usage the
	// client does not take as an outcome.
	truncated := req.Stream && strings.HasSuffix(req.Model, "-truncated")
	if truncated {
		p.interrupted = append(p.interrupted, usage)
	} else {
		p.returned = append(p.returned, usage)
	}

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
		if !truncated {
			fmt.Fprint(w, "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
		}
	case apiChat:
		fmt.Fprintf(w, "data: {\"id\":\"chatcmpl_b\",\"object\":\"chat.completion.chunk\",\"model\":%q,\"choices\":[{\"index\":0,\"delta\":{\"content\":%s},\"finish_reason\":null}],\"usage\":null}\n\n", req.Model, textJSON)
		fmt.Fprintf(w, "data: {\"id\":\"chatcmpl_b\",\"object\":\"chat.completion.chunk\",\"model\":%q,\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":null}\n\n", req.Model)
		fmt.Fprintf(w, "data: {\"id\":\"chatcmpl_b\",\"object\":\"chat.completion.chunk\",\"model\":%q,\"choices\":[],\"usage\":%s}\n\n", req.Model, u)
		if !truncated {
			fmt.Fprint(w, "data: [DONE]\n\n")
		}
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
      bench-claude-truncated: *claude
  openai:
    models:
      bench-gpt: {input_per_1m: 2.00, output_per_1m: 10.00, cache_read_per_1m: 0.20}
      bench-gpt-writes: {input_per_1m: 2.00, output_per_1m: 10.00, cache_read_per_1m: 0.20, cache_write_per_1m: 2.50, cache_write_extended_per_1m: 5.00}
`

var (
	benchClaudeRates = pricing.ModelPricing{InputPer1M: 3, OutputPer1M: 15, CacheReadPer1M: 0.3, CacheWritePer1M: 3.75, CacheWriteExtendedPer1M: 6}
	benchGPTRates    = pricing.ModelPricing{InputPer1M: 2, OutputPer1M: 10, CacheReadPer1M: 0.2}
)

// emptyLedger is a new ledger for one test, released when the test ends.
func emptyLedger(t *testing.T) *spendLedger {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	ledger, err := openSpendLedger(path, maxExperimentCapUSD)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ledger.Close)
	return ledger
}

func TestE2E_PromptCacheBenchmark_Deterministic(t *testing.T) {
	tasks := urgencyTasks(t)
	expected := map[string]benchmarkTask{}
	for _, task := range tasks {
		expected[task.prompt+urgencyInstruction] = task
	}
	provider := &cachingProvider{stored: map[string]cacheEntry{}, minTokens: 256, answer: func(user string) string {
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

	ledger := emptyLedger(t)
	d := newBenchDriver(t, dir, url, agent, key, ledger, "mock")

	claude := benchTarget{"anthropic messages", "anthropic", apiMessages, "bench-claude", benchClaudeRates}
	oneshot := benchTarget{"anthropic messages", "anthropic", apiMessages, "bench-claude-oneshot", benchClaudeRates}
	gptChat := benchTarget{"openai chat", "openai", apiChat, "bench-gpt", benchGPTRates}
	gptWrites := pricing.ModelPricing{InputPer1M: 2, OutputPer1M: 10, CacheReadPer1M: 0.2, CacheWritePer1M: 2.5, CacheWriteExtendedPer1M: 5}
	gptResponses := benchTarget{"openai responses", "openai", apiResponses, "bench-gpt-writes", gptWrites}
	gptChatWrites := benchTarget{"openai chat", "openai", apiChat, "bench-gpt-writes", gptWrites}

	next := 0
	req := func(system, cache string, stream bool) benchRequest {
		task := &tasks[next%len(tasks)]
		next++
		return benchRequest{System: system, User: task.prompt + urgencyInstruction, Cache: cache, Stream: stream, MaxTokens: 64, Task: task}
	}
	const accounting = "accounting"
	run := func(name string, tg benchTarget, system, cache string, stream bool, calls int) *benchRow {
		t.Helper()
		var reqs []benchRequest
		for i := 0; i < calls; i++ {
			reqs = append(reqs, req(system, cache, stream))
		}
		row := d.scenario(accounting, name, tg, reqs...)
		d.agrees(row)
		if row.Evaluated != calls || row.Accepted != calls {
			t.Errorf("%s: %d of %d answers evaluated, %d accepted", name, row.Evaluated, calls, row.Accepted)
		}
		return row
	}
	want := func(row *benchRow, what string, ok bool) {
		t.Helper()
		if !ok {
			t.Errorf("%s: %s; raw usage %+v", row.Arm, what, row.Raw)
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
	multiturn := benchTarget{"anthropic messages", "anthropic", apiMessages, "bench-claude-multiturn", benchClaudeRates}
	row = d.conversation(accounting, "3 turns, automatic control", multiturn, req(syntheticPrefix("M", 3000), cacheAuto, false), req("", "", false), req("", "", false))
	d.agrees(row)
	want(row, "turns 2 and 3 read the turns before them", row.Attempts == 3 && row.Raw.Read > 2*3000 && row.Raw.Write < 3000+600 && row.Raw.Fresh == 0)

	// OpenAI: caching is automatic; a model without a write charge reports
	// reads only, one with a write charge reports the write subset.
	gptPrefix := syntheticPrefix("G", 3000)
	row = run("first call (chat)", gptChat, gptPrefix, cacheNone, false, 1)
	want(row, "nothing cached yet, and a reported zero", row.Raw.Read == 0 && row.Raw.CacheFields && row.TalonTokens.CacheFields)
	row = run("warm repeats (chat)", gptChat, gptPrefix, cacheNone, false, 2)
	want(row, "the system prompt is read on each repeat", row.Raw.Read >= 6000)
	row = run("warm repeat, streaming (chat)", gptChat, gptPrefix, cacheNone, true, 1)
	want(row, "the streamed usage carries the read", row.Raw.Read >= 3000)
	respPrefix := syntheticPrefix("R", 3000)
	row = run("cache creation (responses)", gptResponses, respPrefix, cacheNone, false, 1)
	want(row, "the write subset with its retention class", row.Raw.Write > 3000 && row.Raw.Read == 0)
	row = run("warm repeat, streaming (responses)", gptResponses, respPrefix, cacheNone, true, 1)
	want(row, "the terminal event carries the read", row.Raw.Read >= 3000)
	row = run("cache creation (chat, write charge)", gptChatWrites, syntheticPrefix("W", 3000), cacheNone, false, 1)
	want(row, "the chat write count is a standard-class write", row.Raw.Write > 3000 && row.Raw.WriteExtended == 0)

	// The client's cache settings reach the provider exactly as sent, and
	// Talon adds none: three client-side configurations (#584 D85).
	for _, cache := range []string{cacheNone, cacheAuto, cacheSystem} {
		q := req(syntheticPrefix("F-"+cache, 600), cache, false)
		before := len(provider.received)
		d.scenario("forwarding", cache, claude, q)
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
	noTelemetry := benchTarget{"anthropic messages", "anthropic", apiMessages, "bench-claude-notelemetry", benchClaudeRates}
	row = d.scenario(accounting, "no cache telemetry", noTelemetry, req(large, cacheSystem, false))
	d.agrees(row)
	want(row, "the cache count is unknown, not zero", !row.Raw.CacheFields && !row.TalonTokens.CacheFields)

	invalid := benchTarget{"anthropic messages", "anthropic", apiMessages, "bench-claude-invalid", benchClaudeRates}
	spentBefore, _ := ledger.committed()
	q := req(large, cacheSystem, false)
	row = d.scenario(accounting, "invalid usage", invalid, q)
	d.finish(row)
	spentAfter, _ := ledger.committed()
	bound, _ := worstCase(invalid, q.body(invalid))
	want(row, "no token count is recorded and the estimate is booked", row.TalonTokens == rawUsage{} && row.TalonUSD > 0)
	if row.Status != statusFail || math.Abs(spentAfter-spentBefore-bound.USD) > 1e-12 {
		t.Errorf("unreadable usage: %s (%s); the ledger keeps the reservation: %.6f, want %.6f", row.Status, row.Reason, spentAfter-spentBefore, bound.USD)
	}

	failing := benchTarget{"anthropic messages", "anthropic", apiMessages, "bench-claude-fail", benchClaudeRates}
	spentBefore, _ = ledger.committed()
	q = req(large, cacheSystem, false)
	row = d.scenario(accounting, "failed attempt", failing, q)
	d.finish(row)
	spentAfter, _ = ledger.committed()
	bound, _ = worstCase(failing, q.body(failing))
	if row.Status != statusFail || math.Abs(spentAfter-spentBefore-bound.USD) > 1e-12 {
		t.Errorf("a failed call: %s (%s); it keeps its reservation in the ledger: %.6f, want %.6f", row.Status, row.Reason, spentAfter-spentBefore, bound.USD)
	}

	// A stream that carries plausible usage and then ends without its
	// terminal event is not a known outcome: the call keeps its
	// reservation and the row fails, although Talon recorded the usage.
	truncated := benchTarget{"anthropic messages", "anthropic", apiMessages, "bench-claude-truncated", benchClaudeRates}
	spentBefore, _ = ledger.committed()
	q = req(large, cacheSystem, true)
	row = d.scenario(accounting, "interrupted stream", truncated, q)
	d.finish(row)
	spentAfter, _ = ledger.committed()
	bound, _ = worstCase(truncated, q.body(truncated))
	interrupted := strings.Contains(row.Reason, "terminal event") || strings.Contains(row.Reason, "error event")
	if row.Status != statusFail || row.WithUsage != 0 || !interrupted || math.Abs(spentAfter-spentBefore-bound.USD) > 1e-12 {
		t.Errorf("an interrupted stream: %s (%s), %d with usage; it keeps its reservation: %.6f, want %.6f", row.Status, row.Reason, row.WithUsage, spentAfter-spentBefore, bound.USD)
	}

	// A live run ends a provider at its first call without a 200: the next
	// request is neither reserved nor sent. Last, because it ends this
	// driver's Anthropic calls.
	unauthorized := benchTarget{"anthropic messages", "anthropic", apiMessages, "bench-claude-unauthorized", benchClaudeRates}
	d.stopOnFailure = true
	spentBefore, _ = ledger.committed()
	receivedBefore := len(provider.received)
	qa, qb := req(large, cacheSystem, false), req(large, cacheSystem, false)
	row = d.scenario(accounting, "rejected credential", unauthorized, qa, qb)
	d.finish(row)
	spentAfter, _ = ledger.committed()
	if row.Status != statusBlocked || row.Attempts != 1 || len(provider.received) != receivedBefore+1 || !strings.Contains(d.blocked["anthropic"], "401") {
		t.Errorf("after a 401 the provider's run ends: %s, %d calls counted, %d reached the provider, blocked %q", row.Status, row.Attempts, len(provider.received)-receivedBefore, d.blocked["anthropic"])
	}
	bound, _ = worstCase(unauthorized, qa.body(unauthorized))
	if math.Abs(spentAfter-spentBefore-bound.USD) > 1e-12 {
		t.Errorf("one rejected call leaves one reservation in the ledger: %.6f, want %.6f", spentAfter-spentBefore, bound.USD)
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
	check("bench-claude", benchClaudeRates, +1)         // reads repaid the writes
	check("bench-claude-oneshot", benchClaudeRates, -1) // writes that were never read cost more
	check("bench-claude-multiturn", benchClaudeRates, +1)
	check("bench-gpt", benchGPTRates, +1)

	// The mock's own record of what it returned agrees with what the client
	// read, and every call that reached the provider passed the ledger.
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
	if len(provider.interrupted) != 1 {
		t.Errorf("one interrupted stream was sent, and its usage taken as no outcome: %d", len(provider.interrupted))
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

// simClock is the simulated provider's clock: the plan's wait advances it.
type simClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *simClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *simClock) Sleep(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// The live plan, unchanged, against the simulated provider: every row
// passes, the arms are matched, the outcomes the plan is built to show
// appear, and every call settles within its reservation. Then a provider
// without credentials is NOT RUN and one whose credential is refused is
// BLOCKED after one call.
func TestE2E_PromptCacheBenchmark_PlanSimulated(t *testing.T) {
	fx := loadBenchFixtures(t)
	clock := &simClock{t: time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)}
	provider := &cachingProvider{stored: map[string]cacheEntry{}, minTokens: 1024, clock: clock.Now, answer: modelAnswers(t, loadBenchmarkTasks(t), nil, "")}
	upstream := httptest.NewServer(provider)
	defer upstream.Close()
	const agent, key = "cache-bench", "talon-e2e-cache-bench-key-0001"
	dir, url, stop := startBenchGateway(t, agent, key, map[string]string{"anthropic": upstream.URL, "openai": upstream.URL},
		map[string]string{"anthropic-api-key": "sk-fake-e2e-anthropic", "openai-api-key": "sk-fake-e2e-openai"}, benchPricing, 0)
	defer stop()

	ledger := emptyLedger(t)
	d := newBenchDriver(t, dir, url, agent, key, ledger, "sim")
	d.stopOnFailure = true
	claude := benchTarget{"anthropic messages", "anthropic", apiMessages, "bench-claude", benchClaudeRates}
	targets := []benchTarget{
		claude,
		{"openai chat", "openai", apiChat, "bench-gpt", benchGPTRates},
		{"openai responses", "openai", apiResponses, "bench-gpt", benchGPTRates},
	}
	plan := benchPlan{fx: fx, run: "sim", expiry: 6 * time.Minute, now: clock.Now, sleep: clock.Sleep}
	plan.runPlan(d, targets, nil)
	report := d.report("MOCKED provider (the live plan): acceptance logic, not provider behaviour or prices")
	t.Log(report)

	rows := map[string]*benchRow{}
	settled := 0.0
	for _, r := range d.rows {
		rows[r.Target+"|"+r.Workload+"|"+r.Arm] = r
		settled += r.HandUSD
		if r.Status != statusPass {
			t.Errorf("%s / %s / %s: %s: %s", r.Workload, r.Arm, r.Target, r.Status, r.Reason)
		}
		if r.Evaluated != r.Attempts || r.Accepted != r.Evaluated {
			t.Errorf("%s / %s / %s: %d calls, %d evaluated, %d accepted", r.Workload, r.Arm, r.Target, r.Attempts, r.Evaluated, r.Accepted)
		}
		if len(r.EndToEndMs) != r.Attempts {
			t.Errorf("%s / %s: %d latencies for %d calls", r.Workload, r.Arm, len(r.EndToEndMs), r.Attempts)
		}
	}
	// Anthropic: two expiry rows and three arms of three workloads; each
	// OpenAI API: one expiry row and three workloads.
	if rowsWant, callsWant := 2+3*3+2*(1+3), 2*2+3*(4+5+4)+2*(2+4+5+4); len(d.rows) != rowsWant || d.seq != callsWant {
		t.Fatalf("%d rows and %d calls; the plan has %d rows and %d calls", len(d.rows), d.seq, rowsWant, callsWant)
	}
	// Matched arms: the same tasks in the same order under every arm.
	for _, workload := range []string{workloadSupport, workloadDocuments, workloadConversation} {
		base := rows[claude.Name+"|"+workload+"|"+cacheNone]
		for _, arm := range []string{cacheAuto, cacheSystem} {
			if r := rows[claude.Name+"|"+workload+"|"+arm]; !slices.Equal(r.TaskIDs, base.TaskIDs) || len(base.TaskIDs) != plan.plannedCalls(workload) {
				t.Errorf("%s: arm %s ran %v, arm none %v", workload, arm, r.TaskIDs, base.TaskIDs)
			}
		}
	}
	cost := func(workload, arm string) float64 { return rows[claude.Name+"|"+workload+"|"+arm].HandUSD }
	for _, c := range []struct {
		what string
		ok   bool
	}{
		{"a breakpoint after the stable context repays its write (support)", cost(workloadSupport, cacheSystem) < cost(workloadSupport, cacheNone)},
		{"a breakpoint after the stable context repays its write (documents)", cost(workloadDocuments, cacheSystem) < cost(workloadDocuments, cacheNone)},
		{"the automatic control on one-shot requests writes what is never read", cost(workloadSupport, cacheAuto) > cost(workloadSupport, cacheNone)},
		{"the automatic control on a conversation reads each turn's history", cost(workloadConversation, cacheAuto) < cost(workloadConversation, cacheNone)},
	} {
		if !c.ok {
			t.Errorf("expected outcome missing: %s", c.what)
		}
	}
	if !strings.Contains(report, "matched arms (cache effect, a research result), anthropic messages, customer support: none") {
		t.Error("the report compares the matched arms")
	}
	// Expiry: after six minutes the standard entry is gone and written
	// again; the extended one is read.
	standard, extended := rows[claude.Name+"|"+workloadExpiry+"|"+cacheSystem], rows[claude.Name+"|"+workloadExpiry+"|"+cacheSystem1h]
	if standard.Raw.Read != 0 || standard.Raw.Write == 0 || !strings.Contains(standard.Observation, "read 0") {
		t.Errorf("standard retention after the wait: %+v, %q", standard.Raw, standard.Observation)
	}
	if extended.Raw.Read == 0 || extended.Raw.WriteExtended != extended.Raw.Write || !strings.Contains(extended.Observation, "wrote 0") {
		t.Errorf("extended retention after the wait: %+v, %q", extended.Raw, extended.Observation)
	}
	// Every call settled within its reservation (the ledger stops the run
	// otherwise), and the ledger holds exactly the settled costs.
	if spent, err := ledger.committed(); err != nil || math.Abs(spent-settled) > 1e-9 {
		t.Errorf("ledger %.9f (%v), settled costs %.9f", spent, err, settled)
	}
	if len(provider.received) != d.seq {
		t.Errorf("%d calls passed the ledger, the provider received %d", d.seq, len(provider.received))
	}
	// The bound is computed on the body the harness sends; the gateway
	// forwards that body unchanged, so it is the body the provider counts.
	for i, got := range provider.received {
		var a, b map[string]any
		if json.Unmarshal(d.sent[i], &a) != nil || json.Unmarshal(got, &b) != nil || !reflect.DeepEqual(a, b) {
			t.Errorf("call %d: the provider received another body than the one bounded\n sent %.300s\n got  %.300s", i+1, d.sent[i], got)
			break
		}
	}

	// A provider without credentials is NOT RUN; one whose credential is
	// refused ends at its first call, and every later scenario is BLOCKED.
	before := len(provider.received)
	d2 := newBenchDriver(t, dir, url, agent, key, emptyLedger(t), "sim-blocked")
	d2.stopOnFailure = true
	refused := benchTarget{"anthropic messages", "anthropic", apiMessages, "bench-claude-unauthorized", benchClaudeRates}
	plan.run = "sim-blocked"
	plan.runPlan(d2, []benchTarget{refused, targets[1]}, map[string]string{"openai": "no OPENAI_API_KEY"})
	d2.finishAll()
	if got := len(provider.received) - before; got != 1 {
		t.Errorf("a refused credential: %d calls reached the provider, want 1", got)
	}
	for i, r := range d2.rows {
		want := statusBlocked
		if r.Provider == "openai" {
			want = statusNotRun
		}
		if r.Status != want || (r.Attempts != 0) != (i == 0) {
			t.Errorf("%s / %s / %s: %s with %d calls (%s), want %s", r.Workload, r.Arm, r.Target, r.Status, r.Attempts, r.Reason, want)
		}
	}
	t.Log(d2.report("MOCKED provider: a refused credential and a provider without one"))
}

// ---- Live leg ----------------------------------------------------------------

// liveTargets are the provider APIs and models of the live leg, with the
// rates the harness prices with: the catalogue's, which ratesMatchCatalogue
// keeps equal.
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

// TestE2E_PromptCacheBenchmark_Live sends the representative plan to real
// providers and costs money. It runs only when all of these hold, and is
// NOT RUN otherwise:
//
//	TALON_CACHE_BENCH_LIVE=1
//	TALON_CACHE_BENCH_LEDGER=<absolute path of the experiment's ledger file,
//	                          created once by the owner and never reset>
//	ANTHROPIC_API_KEY and/or OPENAI_API_KEY in the environment (a provider
//	                          without a key is reported NOT RUN)
//	TALON_CACHE_BENCH_OUT=<an existing directory for the evidence>
//	go test -timeout 60m     (the plan waits between a cache write and its
//	                          repeat)
//
// TALON_CACHE_BENCH_CAP_USD lowers the cap (default and maximum 10).
// TALON_CACHE_BENCH_EXPIRY_WAIT sets the wait (default 6m; above 5m, at
// most 55m). TALON_CACHE_BENCH_OUT names an existing directory: the
// preflight evidence is written there before the first paid call, and the
// results document after the run.
//
// The cap is enforced by the ledger before every call; the rates are the
// catalogue's and must be confirmed against the providers' pricing pages
// on the day of the run. Prompts are synthetic and public.
func TestE2E_PromptCacheBenchmark_Live(t *testing.T) {
	if os.Getenv("TALON_CACHE_BENCH_LIVE") != "1" {
		t.Skip("NOT RUN: live provider leg not enabled (TALON_CACHE_BENCH_LIVE=1, an existing TALON_CACHE_BENCH_LEDGER and provider keys are required)")
	}
	capUSD := maxExperimentCapUSD
	if v := os.Getenv("TALON_CACHE_BENCH_CAP_USD"); v != "" {
		c, err := numconv.ParseFloat(v, 64)
		if err != nil || !validCap(c) {
			t.Fatalf("BLOCKED: TALON_CACHE_BENCH_CAP_USD must be a number above 0 and at most %.0f, got %q", maxExperimentCapUSD, v)
		}
		capUSD = c
	}
	expiry := 6 * time.Minute
	if v := os.Getenv("TALON_CACHE_BENCH_EXPIRY_WAIT"); v != "" {
		w, err := time.ParseDuration(v)
		if err != nil || w <= 5*time.Minute || w > 55*time.Minute {
			t.Fatalf("BLOCKED: TALON_CACHE_BENCH_EXPIRY_WAIT must be above 5m and at most 55m, got %q", v)
		}
		expiry = w
	}
	if deadline, ok := t.Deadline(); ok && time.Until(deadline) < expiry+20*time.Minute {
		t.Fatalf("BLOCKED: the plan waits %s between a cache write and its repeat; run with -timeout 60m", expiry)
	}
	dirOut := os.Getenv("TALON_CACHE_BENCH_OUT")
	if fi, err := os.Stat(dirOut); dirOut == "" || err != nil || !fi.IsDir() {
		t.Fatalf("BLOCKED: TALON_CACHE_BENCH_OUT must name a directory: the preflight evidence is written there before the first paid call")
	}
	ledger, err := openSpendLedger(os.Getenv("TALON_CACHE_BENCH_LEDGER"), capUSD)
	if err != nil {
		t.Fatalf("BLOCKED: %v", err)
	}
	defer ledger.Close()
	if ledger.torn != "" {
		t.Logf("spend ledger: dropped a final line cut short by an earlier crash: %q", ledger.torn)
	}
	table, err := pricing.Load("../../pricing/models.yaml")
	if err != nil {
		t.Fatal(err)
	}
	targets := liveTargets()
	if err := ratesMatchCatalogue(table, targets); err != nil {
		t.Fatalf("BLOCKED: %v", err)
	}
	baseURLs, secrets, notRun := map[string]string{}, map[string]string{}, map[string]string{}
	for provider, env := range map[string]string{"anthropic": "ANTHROPIC_API_KEY", "openai": "OPENAI_API_KEY"} {
		if v := os.Getenv(env); v != "" {
			baseURLs[provider], secrets[provider+"-api-key"] = "https://api."+provider+".com", v
		} else {
			notRun[provider] = "no " + env
		}
	}
	if len(secrets) == 0 {
		t.Skip("NOT RUN: no provider credentials")
	}
	run := "live-" + time.Now().UTC().Format("20060102T150405")
	fx := loadBenchFixtures(t)
	plan := benchPlan{fx: fx, run: run, expiry: expiry, now: time.Now, sleep: time.Sleep}
	// Before any paid call: credentials and the bound, without a billed
	// request. A provider that fails is BLOCKED and receives nothing more.
	keys := map[string]string{"anthropic": secrets["anthropic-api-key"], "openai": secrets["openai-api-key"]}
	largest := plan.largestRequests(targets)
	blocked, notes := preflight(&http.Client{Timeout: time.Minute}, baseURLs, keys, largest)
	for _, n := range notes {
		t.Log("preflight: " + n)
	}
	before, err := ledger.committed()
	if err != nil {
		t.Fatalf("BLOCKED: %v", err)
	}
	record, err := preflightRecord(run, table, largest, blocked, notes, before, capUSD)
	if err != nil {
		t.Fatalf("BLOCKED: %v", err)
	}
	if b, err := json.MarshalIndent(record, "", "  "); err != nil {
		t.Fatalf("BLOCKED: %v", err)
	} else if err := os.WriteFile(filepath.Join(dirOut, run+"-preflight.json"), b, 0o600); err != nil {
		t.Fatalf("BLOCKED: the preflight evidence was not written, so no paid call is made: %v", err)
	}
	const agent, key = "cache-bench", "talon-e2e-cache-bench-key-0001"
	dir, url, stop := startBenchGateway(t, agent, key, baseURLs, secrets, "", capUSD)
	defer stop()
	d := newBenchDriver(t, dir, url, agent, key, ledger, run)
	d.stopOnFailure = true
	for p, why := range blocked {
		t.Logf("preflight: %s BLOCKED before any paid call: %s", p, why)
		d.blocked[p] = "preflight: " + why
	}
	plan.runPlan(d, targets, notRun)

	spent, _ := ledger.committed()
	out := d.report("LIVE providers") + fmt.Sprintf("Ledger: %.6f USD committed of %.2f (reservations of calls without a known outcome included)\n", spent, capUSD)
	for model, e := range d.periodEconomics() {
		b, _ := json.Marshal(e)
		out += fmt.Sprintf("cache economics, %s: %s\n", model, b)
	}
	t.Log(out)
	for _, r := range d.rows {
		if r.Status == statusFail || r.Status == statusBlocked {
			t.Errorf("%s: %s / %s / %s: %s", r.Status, r.Workload, r.Arm, r.Target, r.Reason)
		}
	}
	{
		version, _, _ := RunTalon(t, dir, nil, "version")
		binary, _ := os.ReadFile(binaryPath)
		commit, _ := exec.Command("git", "rev-parse", "HEAD").Output()
		doc, _ := json.MarshalIndent(map[string]any{
			"run": run, "rows": d.rows, "ledger_committed_usd": spent, "cap_usd": capUSD, "preflight": record,
			"expiry_wait": expiry.String(), "evaluator_revision": evaluatorRevision,
			"pricing": table.Provenance(), "talon_version": strings.TrimSpace(version), "talon_commit": strings.TrimSpace(string(commit)),
			"talon_binary_sha256": fmt.Sprintf("%x", sha256.Sum256(binary)), "fixtures_sha256": fixturesDigest(fx),
			"anthropic_version": "2023-06-01",
			"latency":           "EndToEndMs: request sent to whole response read, through the gateway on the benchmark host. HeadersMs: to response headers only, not task latency.",
			"amounts":           "list prices from the pricing catalogue applied to the usage each provider reported; not reconciled with a provider invoice",
		}, "", "  ")
		if err := os.WriteFile(filepath.Join(dirOut, run+".json"), doc, 0o600); err != nil {
			t.Errorf("writing results: %v", err)
		}
	}
}

// recordedRun is the live run of 2026-12-13, committed with its preflight
// evidence and the aggregate spend ledger (paths made relative, nothing
// else changed).
const (
	recordedRun      = "live-20261213T152252"
	recordedEvidence = "../../experiments/prompt-cache-benchmark/" + recordedRun
)

// TestE2E_PromptCacheBenchmark_RecordedEvidence re-checks the committed live
// run from its files alone, without a provider: provenance, the mandatory
// scenarios, the recorded rates, Talon against the hand calculation, the
// ledger and its cap, and the tasks. It pins the run's results, the negative
// Anthropic document-processing result included: accounting PASS on a row
// says nothing about its answers.
func TestE2E_PromptCacheBenchmark_RecordedEvidence(t *testing.T) {
	type provenance struct{ Revision, Digest string }
	var res struct {
		Run       string     `json:"run"`
		Rows      []benchRow `json:"rows"`
		Committed float64    `json:"ledger_committed_usd"`
		Cap       float64    `json:"cap_usd"`
		Evaluator string     `json:"evaluator_revision"`
		Fixtures  string     `json:"fixtures_sha256"`
		Commit    string     `json:"talon_commit"`
		Pricing   provenance `json:"pricing"`
		Preflight struct {
			Run     string            `json:"run"`
			Pricing provenance        `json:"pricing"`
			Blocked map[string]string `json:"blocked"`
			Before  float64           `json:"ledger_committed_before_usd"`
			Largest []struct {
				Model string
				Rates pricing.ModelPricing
			} `json:"largest_requests"`
		} `json:"preflight"`
	}
	read := func(name string, v any) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(recordedEvidence, name))
		if err != nil {
			t.Fatal(err)
		}
		if v != nil {
			if err := json.Unmarshal(b, v); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		}
		return b
	}
	read(recordedRun+".json", &res)
	var standalone, embedded any
	read(recordedRun+"-preflight.json", &standalone)
	var whole map[string]json.RawMessage
	read(recordedRun+".json", &whole)
	if err := json.Unmarshal(whole["preflight"], &embedded); err != nil {
		t.Fatal(err)
	}

	// Provenance: one run, the preflight written before it equal to the one
	// it carries, the fixtures and evaluator in this tree, one pricing.
	if res.Run != recordedRun || res.Preflight.Run != recordedRun {
		t.Fatalf("run ids %q and %q, want %q", res.Run, res.Preflight.Run, recordedRun)
	}
	if !reflect.DeepEqual(standalone, embedded) {
		t.Error("the preflight file differs from the preflight the results carry")
	}
	if got := fixturesDigest(loadBenchFixtures(t)); res.Fixtures != got {
		t.Errorf("fixtures: the run used %s, the tree has %s", res.Fixtures, got)
	}
	if res.Evaluator != evaluatorRevision {
		t.Errorf("evaluator %q, the tree has %q", res.Evaluator, evaluatorRevision)
	}
	if !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(res.Commit) {
		t.Errorf("talon_commit %q is not a commit id", res.Commit)
	}
	if res.Pricing != res.Preflight.Pricing || res.Pricing.Revision != "2026-12-12.2" {
		t.Errorf("pricing %+v, preflight %+v", res.Pricing, res.Preflight.Pricing)
	}
	if len(res.Preflight.Blocked) != 0 {
		t.Errorf("preflight blocked %v", res.Preflight.Blocked)
	}

	// Rates: what the run priced with, per model; equal to the catalogue
	// when the tree's catalogue is still that revision.
	rates := map[string]pricing.ModelPricing{}
	for _, l := range res.Preflight.Largest {
		if r, ok := rates[l.Model]; ok && !r.Equal(l.Rates) {
			t.Errorf("%s: two rates recorded", l.Model)
		}
		rates[l.Model] = l.Rates
	}
	table, err := pricing.Load("../../pricing/models.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if p := table.Provenance(); p.Revision == res.Pricing.Revision {
		if p.Digest != res.Pricing.Digest {
			t.Errorf("revision %s: the tree's digest %s, the run's %s", p.Revision, p.Digest, res.Pricing.Digest)
		}
		for _, tg := range liveTargets() {
			if !rates[tg.Model].Equal(tg.Rates) {
				t.Errorf("%s: recorded rates %+v, catalogue %+v", tg.Model, rates[tg.Model], tg.Rates)
			}
		}
		if err := ratesMatchCatalogue(table, liveTargets()); err != nil {
			t.Error(err)
		}
	} else {
		t.Logf("the tree's catalogue is %s; the recorded rates are checked against the rows only", p.Revision)
	}

	// Mandatory scenarios: exactly the plan's, every planned call made and
	// answered with usage, Talon's tokens and amount equal to the reported
	// usage priced by hand at the recorded rates.
	plan := benchPlan{fx: loadBenchFixtures(t)}
	want := map[string]int{}
	for _, tg := range liveTargets() {
		for _, arm := range expiryArms(tg) {
			want[workloadExpiry+"|"+arm+"|"+tg.Name] = 2
		}
		for _, arm := range planArms(tg) {
			for _, w := range []string{workloadSupport, workloadDocuments, workloadConversation} {
				want[w+"|"+arm+"|"+tg.Name] = plan.plannedCalls(w)
			}
		}
	}
	calls, hand, talon := 0, 0.0, 0.0
	accepted, evaluated := map[string]int{}, map[string]int{}
	for _, r := range res.Rows {
		key := r.Workload + "|" + r.Arm + "|" + r.Target
		planned, ok := want[key]
		if !ok {
			t.Errorf("%s: not a scenario of the plan", key)
			continue
		}
		delete(want, key)
		if r.Status != statusPass || r.Planned != planned || r.Attempts != planned || r.WithUsage != planned || r.Rejected != 0 || r.UnsettledUSD != 0 {
			t.Errorf("%s: %s, %d planned, %d made, %d with usage, %d rejected, %v unsettled", key, r.Status, r.Planned, r.Attempts, r.WithUsage, r.Rejected, r.UnsettledUSD)
		}
		if r.Raw != r.TalonTokens {
			t.Errorf("%s: reported %+v, Talon %+v", key, r.Raw, r.TalonTokens)
		}
		rate, ok := rates[r.Model]
		if !ok {
			t.Errorf("%s: no recorded rates for %s", key, r.Model)
		}
		if h := handPrice(rate, r.Raw); math.Abs(h-r.HandUSD) > 1e-9 || math.Abs(h-r.TalonUSD) > 1e-9 {
			t.Errorf("%s: hand %.9f, recorded hand %.9f, Talon %.9f", key, h, r.HandUSD, r.TalonUSD)
		}
		if r.Evaluated != r.Attempts || r.Accepted > r.Evaluated {
			t.Errorf("%s: %d evaluated, %d accepted of %d calls", key, r.Evaluated, r.Accepted, r.Attempts)
		}
		calls += r.Attempts
		hand += r.HandUSD
		talon += r.TalonUSD
		accepted[r.Target+"|"+r.Workload] += r.Accepted
		evaluated[r.Target+"|"+r.Workload] += r.Evaluated
	}
	if len(want) != 0 {
		t.Errorf("scenarios of the plan missing from the run: %v", want)
	}

	// The ledger, read with the harness's own parser from a copy: the run's
	// calls each reserved and settled once, none above its reservation or
	// its token bound, and the total within the cap. A settlement is the
	// higher of the hand and Talon amounts of its call, so settlements that
	// add up to the hand total and to Talon's total mean every call matched.
	copyPath := filepath.Join(t.TempDir(), "ledger.jsonl")
	if err := os.WriteFile(copyPath, read("spend-ledger.jsonl", nil), 0o600); err != nil {
		t.Fatal(err)
	}
	ledger, err := openSpendLedger(copyPath, maxExperimentCapUSD)
	if err != nil {
		t.Fatal(err)
	}
	defer ledger.Close()
	st, err := ledger.read()
	if err != nil {
		t.Fatal(err)
	}
	if len(st.overruns) != 0 || len(st.exceeded) != 0 || len(st.flagged) != 0 {
		t.Errorf("ledger: overruns %v, bound breaches %v", st.overruns, st.exceeded)
	}
	reserved, settled := 0, 0.0
	for id, worst := range st.reserved {
		if !strings.HasPrefix(id, recordedRun+"-") {
			continue
		}
		reserved++
		final, ok := st.settled[id]
		if !ok || final > worst {
			t.Errorf("%s: settled %v (%v), reserved %v", id, final, ok, worst)
		}
		settled += final
	}
	if reserved != calls || calls != 73 {
		t.Errorf("ledger: %d reservations of the run, %d calls in the rows, 73 planned", reserved, calls)
	}
	if math.Abs(settled-hand) > 1e-9 || math.Abs(settled-talon) > 1e-9 {
		t.Errorf("ledger: the run settled %.9f, hand %.9f, Talon %.9f", settled, hand, talon)
	}
	total := st.committed()
	if math.Abs(total-res.Committed) > 1e-9 || math.Abs(res.Preflight.Before+settled-total) > 1e-9 || total > res.Cap || res.Cap != maxExperimentCapUSD {
		t.Errorf("ledger: committed %.9f, results %.9f, before the run %.9f + %.9f, cap %v", total, res.Committed, res.Preflight.Before, settled, res.Cap)
	}

	// Tasks, separate from accounting: what was accepted, and the cost per
	// accepted task. The Anthropic document-processing rejections are a
	// recorded result of the run, not a defect of its accounting.
	for key, n := range map[string][2]int{
		"anthropic messages|" + workloadSupport:      {12, 12},
		"anthropic messages|" + workloadDocuments:    {1, 15},
		"anthropic messages|" + workloadConversation: {12, 12},
		"anthropic messages|" + workloadExpiry:       {4, 4},
		"openai chat|" + workloadDocuments:           {5, 5},
		"openai responses|" + workloadDocuments:      {5, 5},
	} {
		if accepted[key] != n[0] || evaluated[key] != n[1] {
			t.Errorf("%s: %d of %d accepted, recorded %d of %d", key, accepted[key], evaluated[key], n[0], n[1])
		}
	}
	for _, r := range res.Rows {
		perTask := "no accepted task"
		if r.Accepted > 0 {
			perTask = fmt.Sprintf("%.7f USD per accepted task", r.HandUSD/float64(r.Accepted))
		}
		t.Logf("%s / %s / %s: %.7f USD, %d of %d accepted, %s", r.Workload, r.Arm, r.Target, r.HandUSD, r.Accepted, r.Evaluated, perTask)
	}
}
