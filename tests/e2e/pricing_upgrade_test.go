//go:build e2e

package e2e

import (
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
