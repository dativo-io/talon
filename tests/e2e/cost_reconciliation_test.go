//go:build e2e

package e2e

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/dativo-io/talon/internal/costs"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/metrics"
	"github.com/dativo-io/talon/internal/pricing"
	"github.com/dativo-io/talon/internal/testutil"
)

// near compares amounts that were added in different orders.
func near(a, b float64) bool { return math.Abs(a-b) <= 1e-12 }

const reconciliationPrices = `version: "1"
revision: %q
currency: %s
providers:
  openai:
    models:
      gpt-priced: {input_per_1m: %g, output_per_1m: 15}
      gpt-tiny: {input_per_1m: 0.5, output_per_1m: 0}
      gpt-free: {input_per_1m: 0, output_per_1m: 0}
`

// TestE2E_OneRequestHasOneCostOnEverySurface (#751) follows gateway requests of
// known usage (20 tokens in, 10 out, from a server of the test) through every
// output that states a cost, on an installation priced in USD and one priced in
// EUR: the signed record, the text and HTML a person reads, the exports, the
// budgets and the reports. Each is compared with an amount calculated here from
// the usage and the rates. A price change prices the next request and leaves the
// recorded one as it was.
func TestE2E_OneRequestHasOneCostOnEverySurface(t *testing.T) {
	for currency, sign := range map[string]string{"USD": "$", "EUR": "€"} {
		t.Run(currency, func(t *testing.T) {
			t.Parallel()
			r := &reconciliation{priceInstallation: newPriceInstallation(t, "      base_url: UPSTREAM"), currency: currency, sign: sign}
			r.setPrices("1", 3)
			stop := r.serve()
			r.served("openai", "gpt-priced")
			r.served("openai", "gpt-tiny")
			r.served("openai", "gpt-free")
			r.refused("openai", "gpt-unknown")

			want := map[string]float64{ // tokens x rate / 1,000,000
				"gpt-priced": (20*3 + 10*15) / 1e6, // 0.00021
				"gpt-tiny":   20 * 0.5 / 1e6,       // 0.00001
				"gpt-free":   0,
			}
			before := r.records(4)
			for model, cost := range want {
				r.record(before[model], cost, "1")
			}
			if e := before["gpt-unknown"].Execution; e.Cost != 0 || e.Tokens.Input != 0 || before["gpt-unknown"].PolicyDecision.Allowed {
				t.Fatalf("a request refused for want of a price charged nothing: %+v", e)
			}
			r.text(before["gpt-priced"], sign+"0.000210", sign+"0.000210", "0.000210")
			r.text(before["gpt-tiny"], sign+"< 0.0001", sign+"0.000010", "0.000010")
			r.text(before["gpt-free"], sign+"0.000000", sign+"0.000000", "0.000000")
			r.totals(want["gpt-priced"]+want["gpt-tiny"], "1")
			stop()

			// The operator changes the price: the next request has it, the
			// recorded ones do not change, and the day is the sum of both.
			r.setPrices("2", 6)
			stop = r.serve()
			defer stop()
			r.served("openai", "gpt-priced")
			after := r.records(5)
			raised := (20*6 + 10*15) / 1e6
			r.record(after["gpt-priced"], raised, "2")
			for _, model := range []string{"gpt-tiny", "gpt-free"} {
				if after[model].Signature != before[model].Signature {
					t.Fatalf("%s: a price change rewrote a signed record", model)
				}
			}
			if again := r.byID[before["gpt-priced"].ID]; again.Signature != before["gpt-priced"].Signature || again.Execution.Cost != want["gpt-priced"] {
				t.Fatalf("a price change repriced a record: %+v", again.Execution)
			}
			r.totals(want["gpt-priced"]+want["gpt-tiny"]+raised, "1", "2")
		})
	}
}

type reconciliation struct {
	*priceInstallation
	currency, sign string
	byID           map[string]evidence.Evidence
}

func (r *reconciliation) setPrices(revision string, input float64) {
	r.Helper()
	r.write(r.priceFile, fmt.Sprintf(reconciliationPrices, revision, r.currency, input))
}

// records are the signed records, the newest per model, after the exported file
// is verified as a third party would verify it.
func (r *reconciliation) records(n int) map[string]evidence.Evidence {
	r.Helper()
	file := filepath.Join(r.dir, "export.signed.json")
	r.must("audit", "export", "--format", "signed-json", "--output", file)
	r.contains("the verification", r.must("audit", "verify", "--file", file), "Invalid records: 0\n")
	var env evidence.SignedExportEnvelope
	mustJSON(r.T, r.read(file), &env)
	out := map[string]evidence.Evidence{}
	r.byID = map[string]evidence.Evidence{}
	for _, ev := range env.Records {
		if ev.InvocationType != "gateway" { // changes of the installation
			continue
		}
		r.byID[ev.ID] = ev
		if last, ok := out[ev.Execution.ModelUsed]; !ok || ev.Timestamp.After(last.Timestamp) {
			out[ev.Execution.ModelUsed] = ev
		}
	}
	if len(r.byID) != n {
		r.Fatalf("%d requests recorded, want %d", len(r.byID), n)
	}
	return out
}

// record compares a signed record with the provider's usage and the prices.
func (r *reconciliation) record(ev evidence.Evidence, cost float64, revision string) {
	r.Helper()
	e := ev.Execution
	if e.Tokens.Input != 20 || e.Tokens.Output != 10 {
		r.Fatalf("%s: usage %+v is not what the provider reported", e.ModelUsed, e.Tokens)
	}
	if !near(e.Cost, cost) || e.Currency != r.currency || e.PricingBasis != "table" || !e.PricingKnown || e.PricingRevision != revision {
		r.Fatalf("%s: recorded %v %s (basis %s, known %v, revision %s), want %v %s at revision %s", e.ModelUsed, e.Cost, e.Currency, e.PricingBasis, e.PricingKnown, e.PricingRevision, cost, r.currency, revision)
	}
	table, err := pricing.Load(r.priceFile)
	if err != nil {
		r.Fatal(err)
	}
	if rates, _, _ := table.Rates("openai", e.ModelUsed); e.PricingRates == nil || e.PricingRates.InputPer1M != rates.InputPer1M || e.PricingRates.OutputPer1M != rates.OutputPer1M || e.PricingDigest != table.Provenance().Digest {
		r.Fatalf("%s: rates %+v and digest %s are not those of the price list", e.ModelUsed, e.PricingRates, e.PricingDigest)
	}
}

// text compares what a person reads and what a script reads of one record.
func (r *reconciliation) text(ev evidence.Evidence, shown, exact, number string) {
	r.Helper()
	model := ev.Execution.ModelUsed
	r.contains("audit show", r.must("audit", "show", ev.ID), "Cost:          "+shown+"\n")
	r.contains("audit list", r.must("audit", "list"), "| "+model+" | "+shown+" |")
	page := html.UnescapeString(r.must("audit", "export", "--format", "html"))
	row := regexp.MustCompile(`(?s)<tr>\s*<td><code>` + regexp.QuoteMeta(ev.ID) + `</code>.*?</tr>`).FindString(page)
	r.contains("the HTML export", row, "<td>"+exact+"</td>")
	r.contains("the HTML export", page, "<th>Cost</th>")

	if got := r.cell(r.must("audit", "export", "--format", "csv"), "id", ev.ID, "cost"); got != number {
		r.Fatalf("%s: audit CSV cost %q, want %q", model, got, number)
	}
	costsCSV := r.must("costs", "export", "--format", "csv")
	if got, unit := r.cell(costsCSV, "evidence_id", ev.ID, "cost"), r.cell(costsCSV, "evidence_id", ev.ID, "currency"); got != number || unit != r.currency {
		r.Fatalf("%s: costs CSV %q %q, want %q %s", model, got, unit, number, r.currency)
	}
	// The API's CSV keeps its historical column name; the number is the same.
	served := r.api(http.MethodPost, "/v1/costs/export", `{"format":"csv"}`)
	var got float64
	if mustJSON(r.T, r.cell(served, "evidence_id", ev.ID, "cost_eur"), &got); got != ev.Execution.Cost {
		r.Fatalf("%s: API CSV cost %v, want %v", model, got, ev.Execution.Cost)
	}
}

// totals compares every figure that adds the day's requests.
func (r *reconciliation) totals(sum float64, revisions ...string) {
	r.Helper()
	var report costs.PeriodReport
	mustJSON(r.T, r.stdout("costs", "--period", "today", "--agent", "support", "--url", r.url(), "--json"), &report)
	receipt := report.Current.Receipt
	if receipt.Currency != r.currency || receipt.Total == nil || !near(*receipt.Total, sum) || len(receipt.Amounts) != 1 || receipt.UnknownCurrency != nil {
		r.Fatalf("costs: %v %s (%v, unknown %v), want %v %s", receipt.Total, receipt.Currency, receipt.Amounts, receipt.UnknownCurrency, sum, r.currency)
	}
	var seen []string
	for _, p := range receipt.Pricing {
		if p.Revision != "" && !slices.Contains(seen, p.Revision) {
			seen = append(seen, p.Revision)
		}
	}
	slices.Sort(seen)
	if !slices.Equal(seen, revisions) {
		r.Fatalf("costs: pricing revisions %v, want %v", seen, revisions)
	}
	r.contains("talon costs", r.stdout("costs", "--period", "today", "--agent", "support", "--url", r.url()), r.sign+fmt.Sprintf("%.6f", sum))

	// Budgets count the same amounts. Their *_eur names are historical.
	if b := report.Budgets.Daily; b == nil || !near(b.UsedEUR, sum) {
		r.Fatalf("budget usage %+v, want %v", b, sum)
	}
	var budget struct {
		Used float64 `json:"daily_used"`
	}
	mustJSON(r.T, r.api(http.MethodGet, "/v1/costs/budget?agent_id=support", ""), &budget)
	if !near(budget.Used, sum) {
		r.Fatalf("GET /v1/costs/budget %+v, want %v", budget, sum)
	}

	var snap metrics.Snapshot
	mustJSON(r.T, r.api(http.MethodGet, "/api/v1/metrics", ""), &snap)
	if !near(snap.Summary.TotalCostEUR, sum) || snap.Currency != r.currency {
		r.Fatalf("metrics: %v %s, want %v %s", snap.Summary.TotalCostEUR, snap.Currency, sum, r.currency)
	}

	// Operations Console: the same report.
	ui := startConsoleUI(r.T, r.dir, freePort(r.T), "--gateway-config", r.cfgPath)
	c := newConsoleClient(r.T, ui.base)
	if status, body := c.pair(ui.waitCodes(r.T, 1)[0]); status != http.StatusOK {
		r.Fatalf("pair: %d %s", status, body)
	}
	var page struct {
		Period costs.PeriodReport `json:"period"`
	}
	consoleGet(r.T, c, "/console/v1/costs?period=today&agent=support", &page)
	if got := page.Period.Current.Receipt; got.Total == nil || *got.Total != *receipt.Total || got.Currency != r.currency {
		r.Fatalf("Console costs: %v %s, CLI %v", got.Total, got.Currency, *receipt.Total)
	}

	// Compliance report: the number in JSON, the unit in HTML.
	var doc struct {
		Total float64 `json:"total_cost_eur"`
	}
	mustJSON(r.T, r.stdout("compliance", "report", "--format", "json"), &doc)
	if !near(doc.Total, sum) {
		r.Fatalf("compliance report: %v, want %v", doc.Total, sum)
	}
	shown := `<div class="label">Recorded Cost</div><div class="value">` + pricing.FormatMoney(r.currency, sum) + `</div>`
	r.contains("the compliance report", html.UnescapeString(r.must("compliance", "report", "--format", "html")), shown)
	r.contains("talon report", r.must("report", "--tenant", "default"), "Cost today:              "+pricing.FormatMoney(r.currency, sum)+"\n")
}

func (r *reconciliation) url() string { return fmt.Sprintf("http://127.0.0.1:%d", r.port) }

func (r *reconciliation) stdout(args ...string) string {
	r.Helper()
	out, stderr, code := RunTalon(r.T, r.dir, nil, args...)
	if code != 0 {
		r.Fatalf("talon %s: %d\n%s", strings.Join(args, " "), code, stderr)
	}
	return out
}

// cell is a CSV value by column name.
func (r *reconciliation) cell(doc, keyColumn, key, column string) string {
	r.Helper()
	rows, err := csv.NewReader(strings.NewReader(doc)).ReadAll()
	if err != nil {
		r.Fatalf("CSV: %v\n%s", err, doc)
	}
	k, v := slices.Index(rows[0], keyColumn), slices.Index(rows[0], column)
	if k < 0 || v < 0 {
		r.Fatalf("CSV has no column %s or %s: %v", keyColumn, column, rows[0])
	}
	for _, row := range rows[1:] {
		if row[k] == key {
			return row[v]
		}
	}
	r.Fatalf("CSV has no row %s", key)
	return ""
}

// api asks the running server with the installation's generated admin key.
func (r *reconciliation) api(method, path, body string) string {
	r.Helper()
	key := regexp.MustCompile(`(?m)^(?:export )?TALON_ADMIN_KEY=(.*)$`).FindStringSubmatch(r.read(filepath.Join(r.dir, "talon.env")))
	if key == nil {
		r.Fatal("talon.env has no admin key")
	}
	req, _ := http.NewRequest(method, r.url()+path, strings.NewReader(body))
	req.Header.Set("X-Talon-Admin-Key", strings.Trim(key[1], `'"`))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		r.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		r.Fatalf("%s %s: %d %s", method, path, resp.StatusCode, raw)
	}
	return string(raw)
}

// TestE2E_NativeRunSaysWhatItCost (#751): `talon run` prints the cost its signed
// record carries, in the currency of the price list, and says when there is no
// price or the amount is an estimate.
func TestE2E_NativeRunSaysWhatItCost(t *testing.T) {
	for currency, sign := range map[string]string{"USD": "$", "EUR": "€"} {
		t.Run(currency, func(t *testing.T) {
			t.Parallel()
			usage := `{"prompt_tokens":20,"completion_tokens":10}`
			provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":` + usage + `}`))
			}))
			defer provider.Close()
			env := map[string]string{"OPENAI_API_KEY": "test-key", "OPENAI_BASE_URL": provider.URL}
			dir := t.TempDir()
			talon := func(args ...string) string {
				t.Helper()
				out, stderr, code := RunTalon(t, dir, env, args...)
				if code != 0 {
					t.Fatalf("talon %v: %d\n%s%s", args, code, out, stderr)
				}
				return out
			}
			talon("init", "--scaffold", "--name", "probe")
			if err := os.WriteFile(filepath.Join(dir, "pricing", "models.yaml"), []byte(fmt.Sprintf(reconciliationPrices, "1", currency, 3.0)), 0o600); err != nil {
				t.Fatal(err)
			}
			agentFile := filepath.Join(dir, "agent.talon.yaml")
			generated, err := os.ReadFile(agentFile)
			if err != nil {
				t.Fatal(err)
			}
			// Without cost limits a model without a price is called.
			uncapped := regexp.MustCompile(`(?m)^  cost_limits:\n(?:    .*\n)+`).ReplaceAllString(string(generated), "  cost_limits: {}\n")
			if !strings.Contains(uncapped, "cost_limits: {}\n") {
				t.Fatalf("the generated agent file changed:\n%s", generated)
			}
			for _, tt := range []struct{ model, usage, shown, exact string }{
				{"gpt-priced", usage, sign + "0.000210", sign + "0.000210"},
				{"gpt-tiny", usage, sign + "< 0.0001", sign + "0.000010"},
				{"gpt-free", usage, sign + "0.000000", sign + "0.000000"},
				{"gpt-unknown", usage, "unknown (no price for the model)", "unknown (no price for the model)"},
				{"gpt-priced", `{}`, sign + "0.005400 (estimate)", sign + "0.005399999999999999 (estimate)"}, // 300 in, 300 out; an export writes the stored number
			} {
				usage = tt.usage
				policy := regexp.MustCompile(`(?m)^(\s+primary: ).*$`).ReplaceAllString(uncapped, "${1}"+tt.model)
				if err := os.WriteFile(agentFile, []byte(policy), 0o600); err != nil {
					t.Fatal(err)
				}
				out := talon("run", "hello")
				if !strings.Contains(out, "✓ Cost: "+tt.shown+" | Duration: ") {
					t.Fatalf("%s: want the cost %q:\n%s", tt.model, tt.shown, out)
				}
				id := regexp.MustCompile(`Evidence stored: (\S+)`).FindStringSubmatch(out)[1]
				if show := talon("audit", "show", id); !strings.Contains(show, "Cost:          "+tt.shown+"\n") {
					t.Fatalf("%s: audit show does not repeat %q:\n%s", tt.model, tt.shown, show)
				}
				page := html.UnescapeString(talon("audit", "export", "--format", "html"))
				if row := regexp.MustCompile(`(?s)<code>` + id + `</code>.*?</tr>`).FindString(page); !strings.Contains(row, "<td>"+tt.exact+"</td>") {
					t.Fatalf("%s: the HTML export does not say %q:\n%s", tt.model, tt.exact, row)
				}
				var shown struct {
					Record evidence.Evidence `json:"record"`
				}
				if err := json.Unmarshal([]byte(talon("audit", "show", id, "--json")), &shown); err != nil || shown.Record.Execution.Currency != currency {
					t.Fatalf("%s: record in %q (%v), want %s", tt.model, shown.Record.Execution.Currency, err, currency)
				}
			}
		})
	}
}

// TestE2E_AnOldChargeIsShownWithoutACurrency (#751): a native run of the
// previous stable release recorded an amount and no currency. The binary under
// test reads and verifies that record as it is, and gives the amount no unit.
func TestE2E_AnOldChargeIsShownWithoutACurrency(t *testing.T) {
	prev := os.Getenv("TALON_PREVIOUS_STABLE_BINARY")
	if prev == "" {
		t.Skip("TALON_PREVIOUS_STABLE_BINARY is not set: the cost of a record of the preceding stable release was NOT READ")
	}
	current := binaryPath
	defer func() { binaryPath = current }()
	provider := testutil.NewOpenAICompatibleServer("old", 100, 200)
	defer provider.Close()
	env := map[string]string{"OPENAI_API_KEY": "test-key", "OPENAI_BASE_URL": strings.TrimSuffix(provider.URL, "/")}
	dir := t.TempDir()
	binaryPath = prev
	writePreV119Installation(t, dir, env, filepath.Join(dir, "agent.talon.yaml"))
	binaryPath = current

	talon := func(args ...string) string {
		t.Helper()
		out, stderr, code := RunTalon(t, dir, nil, args...)
		if code != 0 {
			t.Fatalf("talon %v: %d\n%s%s", args, code, out, stderr)
		}
		return out
	}
	var signed evidence.SignedExportEnvelope
	mustJSON(t, talon("audit", "export", "--format", "signed-json"), &signed)
	if len(signed.Records) != 1 || signed.Records[0].Execution.Currency != "" || signed.Records[0].Execution.Cost <= 0 {
		t.Fatalf("want one charged record without a currency: %+v", signed.Records)
	}
	old := signed.Records[0]
	if out := talon("audit", "verify", old.ID); !strings.Contains(strings.ToLower(out), "valid") || strings.Contains(strings.ToLower(out), "invalid") {
		t.Fatalf("the old record no longer verifies:\n%s", out)
	}
	const unit = " (no currency, no pricing basis)"
	for _, args := range [][]string{{"audit", "show", old.ID}, {"audit", "export", "--format", "html"}} {
		if out := talon(args...); !strings.Contains(out, unit) || strings.ContainsAny(out, "$€") {
			t.Fatalf("talon %v must show the amount without a currency:\n%s", args, out)
		}
	}
	if out := talon("report", "--tenant", "default"); !strings.Contains(out, "Cost today:              0.0") || !strings.Contains(out, pricing.NoCurrency+"\n") {
		t.Fatalf("talon report must show the amount without a currency:\n%s", out)
	}
}
