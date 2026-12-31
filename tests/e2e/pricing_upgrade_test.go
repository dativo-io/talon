//go:build e2e

package e2e

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/pricing"
	"github.com/dativo-io/talon/internal/testutil"
)

// TestE2E_PricingUpgrade_PreV119Installation (#583 final review): an
// installation written by the PREVIOUS stable release, with a native run
// whose record carries no currency and the delegated settlement ledger as
// v1.18.1 created it (a pending row, no pricing columns), is taken over by
// the binary under test: `talon run` and `talon serve` start (pricing
// activation reads no column the gateway has not migrated yet), the
// installation's accounting currency is established from the pricing
// table, and the old record's amount stays of unknown currency, never
// attributed one.
func TestE2E_PricingUpgrade_PreV119Installation(t *testing.T) {
	prev := os.Getenv("TALON_PREVIOUS_STABLE_BINARY")
	if prev == "" {
		t.Skip("TALON_PREVIOUS_STABLE_BINARY is not set: the pricing upgrade from the preceding stable release was NOT RUN")
	}
	current := binaryPath
	defer func() { binaryPath = current }()
	server := testutil.NewOpenAICompatibleServer("upgrade", 10, 20)
	defer server.Close()
	env := map[string]string{"OPENAI_API_KEY": "test-key", "OPENAI_BASE_URL": strings.TrimSuffix(server.URL, "/")}
	dir := t.TempDir()
	policy := filepath.Join(dir, "agent.talon.yaml")

	binaryPath = prev
	writePreV119Installation(t, dir, env, policy)

	// ---- the binary under test takes it over ----
	binaryPath = current
	if out, stderr, code := RunTalon(t, dir, env, "run", "--policy", policy, "hello"); code != 0 {
		t.Fatalf("upgraded: talon run refused on a pre-v1.19 store: %d\n%s\n%s", code, out, stderr)
	}
	stop := startServeWithEnv(t, dir, freePort(t), env)
	stop()
	assertUpgradedPricing(t, dir)
	assertUpgradedReceipt(t, dir)
	assertUpdatedPriceList(t, dir, env)
}

// writePreV119Installation lets the previous release init the installation
// and record one native run (no currency recorded), then adds the delegated
// settlement ledger exactly as v1.18.1 created it, with a pending row.
func writePreV119Installation(t *testing.T, dir string, env map[string]string, policy string) {
	t.Helper()
	if _, stderr, code := RunTalon(t, dir, nil, "init", "--scaffold", "--name", "upg-agent"); code != 0 {
		t.Fatalf("previous: talon init: %d\n%s", code, stderr)
	}
	if _, stderr, code := RunTalon(t, dir, env, "run", "--policy", policy, "hello"); code != 0 {
		t.Fatalf("previous: talon run: %d\n%s", code, stderr)
	}
	schema, err := os.ReadFile(filepath.Join("..", "..", "internal", "evidence", "testdata", "v1.18.1_delegated_settlements.sql"))
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite3", filepath.Join(dir, "evidence.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := t.Context()
	if _, err := db.ExecContext(ctx, string(schema)); err != nil {
		t.Fatalf("v1.18.1 ledger: %v", err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO delegated_settlements (runtime_id, sandbox_ref, request_id, correlation_id, tenant_id, agent_name, provider, estimate, started_at, status)
		VALUES ('rt', 'sb', 'r1', 'c1', 'default', 'upg-agent', 'openai', 0.002, ?, 'pending')`, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	var unstamped int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM evidence WHERE COALESCE(json_extract(evidence_json, '$.execution.cost'), 0) <> 0
		AND json_extract(evidence_json, '$.execution.currency') IS NULL`).Scan(&unstamped); err != nil || unstamped != 1 {
		t.Fatalf("the previous release's native run must be one charged record without a currency: %d, %v", unstamped, err)
	}
}

// assertUpdatedPriceList: the price file the previous release wrote gets the
// prices this one ships, keeps its own, and serve starts on the result (#760).
func assertUpdatedPriceList(t *testing.T, dir string, env map[string]string) {
	t.Helper()
	path := filepath.Join(dir, "pricing", "models.yaml")
	before, err := pricing.Load(path)
	if err != nil {
		t.Fatalf("the previous release's price list: %v", err)
	}
	if out, stderr, code := RunTalon(t, dir, nil, "costs", "pricing", "update"); code != 0 || !strings.Contains(out, "Added to ") {
		t.Fatalf("costs pricing update: %d\n%s\n%s", code, out, stderr)
	}
	after, err := pricing.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	for id, pp := range before.Providers {
		for model, was := range pp.Models {
			if !after.Providers[id].Models[model].Equal(was) {
				t.Fatalf("the update changed the price of %s/%s", id, model)
			}
		}
	}
	for id, pp := range pricing.Embedded().Providers {
		for model := range pp.Models {
			if _, known, _ := after.Rates(id, model); !known {
				t.Fatalf("%s/%s has no price after the update", id, model)
			}
		}
	}
	startServeWithEnv(t, dir, freePort(t), env)()
}

// assertUpgradedPricing: the serve start recorded its pricing, verified.
func assertUpgradedPricing(t *testing.T, dir string) {
	t.Helper()
	out, stderr, code := RunTalon(t, dir, nil, "costs", "pricing", "--json")
	if code != 0 {
		t.Fatalf("costs pricing: %d\n%s", code, stderr)
	}
	var st struct {
		LastActivation *struct {
			Currency string `json:"currency"`
			Verified bool   `json:"signature_verified"`
		} `json:"last_activation"`
	}
	if err := json.Unmarshal([]byte(out), &st); err != nil || st.LastActivation == nil || !st.LastActivation.Verified || st.LastActivation.Currency != "USD" {
		t.Fatalf("upgraded: the serve start must record its pricing (USD, verified): %v\n%s", err, out)
	}
}

// assertUpgradedReceipt: the old record keeps an unknown currency and stays
// out of the known-currency total; the upgraded run is stamped USD.
func assertUpgradedReceipt(t *testing.T, dir string) {
	t.Helper()
	today := time.Now().UTC().Format("2006-01-02")
	out, stderr, code := RunTalon(t, dir, nil, "costs", "receipt", "--agent", "upg-agent", "--from", today, "--to", today, "--json")
	if code != 0 {
		t.Fatalf("costs receipt: %d\n%s", code, stderr)
	}
	var r struct {
		Total           *float64           `json:"total"`
		Amounts         map[string]float64 `json:"amounts"`
		UnknownCurrency *struct {
			Records int `json:"records"`
		} `json:"unknown_currency"`
		Completeness []struct {
			Code string `json:"code"`
		} `json:"completeness"`
	}
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, g := range r.Completeness {
		found = found || g.Code == "currency_not_recorded"
	}
	switch {
	case r.UnknownCurrency == nil || r.UnknownCurrency.Records != 1:
		t.Fatalf("the previous release's record keeps an unknown currency: %s", out)
	case r.Amounts["USD"] <= 0 || r.Total == nil:
		t.Fatalf("the upgraded run is stamped USD and makes the known-currency total: %s", out)
	case !found:
		t.Fatalf("the receipt must say why one amount has no currency: %s", out)
	}
}

// TestE2E_PriceListUpgrade_AnEditedListAndTheWayBack (#760): an operator who
// edited the price list the PREVIOUS stable release wrote upgrades, adds the
// new prices, and goes back.
//
//   - the edited list is used as it is, and no command changes it but the one
//     that says so; --dry-run writes nothing, a second update has nothing to do;
//   - the added model is priced by the length of its prompt, exactly at the
//     threshold and one token above it, and the signed record has those rates;
//   - an edit under the old revision is refused before anything is sent;
//   - the record the previous release signed keeps its amount and verifies
//     after every step;
//   - going back is a restore. With the new list left in place the previous
//     release reads it, and prices a long prompt as a short one: this is what
//     the documentation warns about.
//
//nolint:gocyclo // one sequential upgrade: each step depends on the installation the previous one left
func TestE2E_PriceListUpgrade_AnEditedListAndTheWayBack(t *testing.T) {
	prev := os.Getenv("TALON_PREVIOUS_STABLE_BINARY")
	if prev == "" {
		t.Skip("TALON_PREVIOUS_STABLE_BINARY is not set: the price list upgrade from the preceding stable release was NOT RUN")
	}
	current := binaryPath
	defer func() { binaryPath = current }()

	var calls, input atomic.Int64
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"id":"c","object":"chat.completion","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":%d,"completion_tokens":1000}}`, input.Load())
	}))
	defer provider.Close()
	env := map[string]string{"OPENAI_API_KEY": "test-key", "OPENAI_BASE_URL": provider.URL}

	type record struct {
		ID        string `json:"id"`
		Execution struct {
			Cost  float64                `json:"cost"`
			Rates *evidence.PricingRates `json:"pricing_rates"`
		} `json:"execution"`
	}
	// run sends one prompt of the given length and returns the signed record.
	run := func(t *testing.T, dir string, promptTokens int64) record {
		t.Helper()
		input.Store(promptTokens)
		before := calls.Load()
		if out, stderr, code := RunTalon(t, dir, env, "run", "--policy", "agent.talon.yaml", "hello"); code != 0 || calls.Load() != before+1 {
			t.Fatalf("talon run: exit %d, %d requests sent\n%s\n%s", code, calls.Load()-before, out, stderr)
		}
		db, err := sql.Open("sqlite3", filepath.Join(dir, "evidence.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		var raw string
		if err := db.QueryRowContext(t.Context(), `SELECT evidence_json FROM evidence WHERE json_extract(evidence_json, '$.execution.cost') > 0 ORDER BY rowid DESC LIMIT 1`).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var r record
		if err := json.Unmarshal([]byte(raw), &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	costs := func(t *testing.T, r record, want float64) {
		t.Helper()
		if math.Abs(r.Execution.Cost-want) > 1e-9 {
			t.Fatalf("record %s costs %v, want %v", r.ID, r.Execution.Cost, want)
		}
	}
	verifies := func(t *testing.T, dir, id string) {
		t.Helper()
		if out, stderr, code := RunTalon(t, dir, nil, "audit", "verify", id); code != 0 || !strings.Contains(out, "signature VALID") {
			t.Fatalf("audit verify %s: %d\n%s\n%s", id, code, out, stderr)
		}
	}
	read := func(t *testing.T, path string) string {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	replace := func(t *testing.T, path, old, replacement string) {
		t.Helper()
		text := read(t, path)
		if !strings.Contains(text, old) {
			t.Fatalf("%s does not contain %q:\n%s", path, old, text)
		}
		if err := os.WriteFile(path, []byte(strings.Replace(text, old, replacement, 1)), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// ---- the previous release: a contract price, one run, a cold backup ----
	binaryPath = prev
	root := t.TempDir()
	dir, backup := filepath.Join(root, "talon"), filepath.Join(root, "backup")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, stderr, code := RunTalon(t, dir, nil, "init", "--scaffold", "--name", "upg-agent"); code != 0 {
		t.Fatalf("previous: talon init: %d\n%s", code, stderr)
	}
	prices, policy := filepath.Join(dir, "pricing", "models.yaml"), filepath.Join(dir, "agent.talon.yaml")
	replace(t, prices, "gpt-4o-mini:\n        input_per_1m: 0.15", "gpt-4o-mini: # our contract\n        input_per_1m: 0.12")
	for range 3 {
		if text := read(t, policy); strings.Contains(text, "primary: gpt-4o\n") {
			replace(t, policy, "primary: gpt-4o\n", "primary: gpt-4o-mini\n")
		}
	}
	old := run(t, dir, 1000)
	costs(t, old, (1000*0.12+1000*0.60)/1e6)
	if err := os.CopyFS(backup, os.DirFS(dir)); err != nil {
		t.Fatal(err)
	}

	// ---- the binary under test: the edited list is used, and kept ----
	binaryPath = current
	edited := read(t, prices)
	costs(t, run(t, dir, 1000), (1000*0.12+1000*0.60)/1e6)
	if _, stderr, code := RunTalon(t, dir, nil, "init", "--scaffold", "--name", "upg-agent", "--force"); code != 0 {
		t.Fatalf("a repeated init: %d\n%s", code, stderr)
	}
	out, stderr, code := RunTalon(t, dir, nil, "costs", "pricing", "update", "--dry-run")
	if code != 0 || !strings.Contains(out, "gpt-6-luna") {
		t.Fatalf("the dry run must name what it would add: %d\n%s\n%s", code, out, stderr)
	}
	if read(t, prices) != edited {
		t.Fatal("init --force or update --dry-run changed the price list")
	}
	verifies(t, dir, old.ID)

	// ---- the new prices, added once ----
	if out, stderr, code := RunTalon(t, dir, nil, "costs", "pricing", "update"); code != 0 {
		t.Fatalf("costs pricing update: %d\n%s\n%s", code, out, stderr)
	}
	updated := read(t, prices)
	if !strings.Contains(updated, "gpt-4o-mini: # our contract\n        input_per_1m: 0.12") {
		t.Fatalf("the operator's price or comment is gone:\n%s", updated)
	}
	if out, stderr, code := RunTalon(t, dir, nil, "costs", "pricing", "update"); code != 0 || read(t, prices) != updated {
		t.Fatalf("a second update must change nothing: %d\n%s\n%s", code, out, stderr)
	}

	// ---- priced by the length of the prompt, from that list ----
	policyText := strings.ReplaceAll(read(t, filepath.Join(backup, "agent.talon.yaml")), "gpt-4o-mini", "gpt-6-luna")
	if err := os.WriteFile(policy, []byte(policyText), 0o600); err != nil {
		t.Fatal(err)
	}
	short, long := run(t, dir, 272000), run(t, dir, 272001)
	costs(t, short, (272000*0.10+1000*0.50)/1e6)
	costs(t, long, (272001*0.20+1000*0.75)/1e6)
	for r, want := range map[*record][2]float64{&short: {0.10, 0.50}, &long: {0.20, 0.75}} {
		if got := r.Execution.Rates; got == nil || got.InputPer1M != want[0] || got.OutputPer1M != want[1] {
			t.Fatalf("record %s must state the rates %v: %+v", r.ID, want, got)
		}
		verifies(t, dir, r.ID)
	}
	verifies(t, dir, old.ID)

	// ---- other prices under the same revision are refused, nothing is sent ----
	replace(t, prices, "input_per_1m: 0.12", "input_per_1m: 0.11")
	before := calls.Load()
	if out, stderr, code := RunTalon(t, dir, env, "run", "--policy", "agent.talon.yaml", "hello"); code == 0 || calls.Load() != before || !strings.Contains(out+stderr, "revision") {
		t.Fatalf("a revision that names two price lists must be refused: exit %d, %d requests sent\n%s\n%s", code, calls.Load()-before, out, stderr)
	}
	if err := os.WriteFile(prices, []byte(updated), 0o600); err != nil {
		t.Fatal(err)
	}
	run(t, dir, 1000)

	// ---- the way back: the backup, with the previous release ----
	binaryPath = prev
	verifies(t, backup, old.ID)
	costs(t, run(t, backup, 1000), (1000*0.12+1000*0.60)/1e6)

	// The new list in the old installation: read, but not its tiers.
	for path, text := range map[string]string{filepath.Join(backup, "pricing", "models.yaml"): updated, filepath.Join(backup, "agent.talon.yaml"): policyText} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	costs(t, run(t, backup, 272001), (272001*0.10+1000*0.50)/1e6)
	verifies(t, backup, old.ID)
}
