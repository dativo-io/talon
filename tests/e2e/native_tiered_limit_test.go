//go:build e2e

package e2e

import (
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/dativo-io/talon/internal/costs"
)

// tieredListDigest is the digest of the prices below, in EUR. It is written
// out: a digest the test computed with the product's own code would agree
// with any change to that code.
const tieredListDigest = "sha256:a474f07fccde04859840efbe36e2f2d56ec1698f4db9d2a82bb276eced2e7fab"

// tieredEUR is an installation with one use case, whose requests may cost
// 0.02 each, and a price list in EUR (#751) that has a price for each prompt
// length of the model (#760): 1 and 1 per million tokens, 3 and 7 for a
// prompt above 1,000 tokens. Its provider counts its calls and reports the
// given usage.
func tieredEUR(t *testing.T, promptTokens, completionTokens int) (dir string, env map[string]string, calls *atomic.Int64) {
	t.Helper()
	calls = new(atomic.Int64)
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		_, _ = fmt.Fprintf(w, `{"model":"gpt-4o","choices":[{"message":{"role":"assistant","content":"The answer of the provider."},"finish_reason":"stop"}],"usage":{"prompt_tokens":%d,"completion_tokens":%d}}`, promptTokens, completionTokens)
	}))
	t.Cleanup(provider.Close)
	env = map[string]string{"OPENAI_API_KEY": "test-key", "OPENAI_BASE_URL": provider.URL}

	dir = t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "pricing"), 0o750); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{
		"pricing/models.yaml": `version: "1"
revision: list-7
currency: EUR
providers:
  openai:
    models:
      gpt-4o:
        input_per_1m: 1
        output_per_1m: 1
        prompt_tiers: [{above_input_tokens: 1000, input_per_1m: 3, output_per_1m: 7}]
`,
		"agent.talon.yaml": `agent:
  name: probe
  version: "1.0.0"
policies:
  cost_limits: {per_request: 0.02, daily: 1, monthly: 1}
  model_routing:
    tier_0: {primary: gpt-4o}
    tier_1: {primary: gpt-4o}
    tier_2: {primary: gpt-4o}
`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir, env, calls
}

// A model with a price for each prompt length (#760), in a price list in EUR
// (#751). The run is admitted at its estimate, which is a short prompt; the
// provider then reports a long one, whose rates alone put the charge above
// per_request. The answer is withheld, and the charge is stated once, at the
// long prompt's rates, by the refusal, the signed record and every report.
//
// Admitted at 300 input and 300 output tokens for 1 and 1: 0.0006.
// Charged 10,000 at 3 and 2,000 at 7 per million: 0.03 + 0.014 = 0.044.
// At the rates of a short prompt it is 0.012, which the limit allows.
func TestE2E_NativeRun_TieredChargeOverThePerRequestLimitInEUR(t *testing.T) {
	dir, env, calls := tieredEUR(t, 10000, 2000)
	talon := func(args ...string) string {
		t.Helper()
		out, errOut, code := RunTalon(t, dir, env, args...)
		if code != 0 {
			t.Fatalf("%v: exit %d\n%s%s", args, code, out, errOut)
		}
		return out
	}

	out, errOut, _ := RunTalon(t, dir, env, "run", "hello")
	if !strings.Contains(out, "DENIED") || !strings.Contains(out, "per-request cost exceeded (€0.044 > €0.02)") {
		t.Fatalf("want a refusal of 0.044 EUR:\n%s%s", out, errOut)
	}
	if strings.Contains(out+errOut, "The answer of the provider") {
		t.Errorf("the withheld answer is shown:\n%s%s", out, errOut)
	}
	if calls.Load() != 1 {
		t.Fatalf("the provider has %d calls, want 1", calls.Load())
	}

	is := func(what string, got, want float64) {
		t.Helper()
		if math.Abs(got-want) > 1e-12 {
			t.Errorf("%s: %v, want %v", what, got, want)
		}
	}
	const charge = 0.044
	rec := lastRecord(t, dir, env) // with a valid signature
	x := rec.Execution
	is("the record", x.Cost, charge)
	if rec.PolicyDecision.Allowed && rec.Status != "blocked" {
		t.Errorf("the record is of a delivered answer: %+v, %s", rec.PolicyDecision, rec.Status)
	}
	if x.Currency != "EUR" || x.PricingBasis != "table" || !x.PricingKnown || x.PricingRevision != "list-7" || x.PricingDigest != tieredListDigest {
		t.Errorf("the record's pricing: %q %q known=%v %q %q", x.Currency, x.PricingBasis, x.PricingKnown, x.PricingRevision, x.PricingDigest)
	}
	if x.PricingRates == nil || x.PricingRates.InputPer1M != 3 || x.PricingRates.OutputPer1M != 7 {
		t.Errorf("the record's rates: %+v, want those of a long prompt", x.PricingRates)
	}
	if x.Tokens.Input != 10000 || x.Tokens.Output != 2000 {
		t.Errorf("the record's tokens: %+v", x.Tokens)
	}

	var report costs.PeriodReport
	mustJSON(t, talon("costs", "--period", "today", "--json"), &report)
	receipt := report.Current.Receipt
	if receipt.Total == nil || receipt.Currency != "EUR" || receipt.Records != 1 || receipt.UnknownCurrency != nil || len(receipt.Pricing) != 1 {
		t.Fatalf("talon costs: %+v", receipt)
	}
	is("talon costs", *receipt.Total, charge)
	if p := receipt.Pricing[0]; p.Revision != "list-7" || p.Digest != tieredListDigest {
		t.Errorf("talon costs: the prices are those of %q %q", p.Revision, p.Digest)
	}
	for command, want := range map[string]string{
		"audit show " + rec.ID: "Cost:          €0.044000\n",
		"costs --period today": "€0.044000",
		"report":               "Cost today:              €0.0440\n",
	} {
		if text := talon(strings.Fields(command)...); !strings.Contains(text, want) {
			t.Errorf("talon %s: want %q:\n%s", command, want, text)
		}
	}

	// The estimate at admission: a limit just below it refuses the run, which
	// is then not sent and costs nothing.
	editYAML(t, filepath.Join(dir, "agent.talon.yaml"), func(cfg map[string]any) {
		cfg["policies"].(map[string]any)["cost_limits"].(map[string]any)["per_request"] = 0.0005
	})
	out, errOut, _ = RunTalon(t, dir, env, "run", "hello")
	if !strings.Contains(out, "DENIED") || !strings.Contains(out, "0.0006") {
		t.Errorf("want a refusal of the estimate, 0.0006:\n%s%s", out, errOut)
	}
	if refused := lastRecord(t, dir, env); calls.Load() != 1 || refused.ID == rec.ID || refused.Execution.Cost != 0 {
		t.Errorf("the refused run: %d provider calls, want 1; record %s costs %v, want 0", calls.Load(), refused.ID, refused.Execution.Cost)
	}
}

// The higher rates begin above 1,000 input tokens: a prompt of exactly 1,000
// has the lower ones, and a prompt of 1,001 the higher ones. Both answers cost
// less than per_request and are delivered, each with the charge of its own
// rates in the result, the signed record and the reports.
func TestE2E_NativeRun_TieredChargeAtTheLengthWhereTheRatesChange(t *testing.T) {
	for name, tt := range map[string]struct {
		input           int
		inRate, outRate float64 // per million tokens
		charge          float64
		shown           string
	}{
		// 1,000 at 1 and 2,000 at 1 per million: 0.001 + 0.002.
		"1,000 input tokens": {1000, 1, 1, 0.003, "€0.003000"},
		// 1,001 at 3 and 2,000 at 7 per million: 0.003003 + 0.014.
		"1,001 input tokens": {1001, 3, 7, 0.017003, "€0.017003"},
	} {
		t.Run(name, func(t *testing.T) {
			dir, env, calls := tieredEUR(t, tt.input, 2000)
			talon := func(args ...string) string {
				t.Helper()
				out, errOut, code := RunTalon(t, dir, env, args...)
				if code != 0 {
					t.Fatalf("%v: exit %d\n%s%s", args, code, out, errOut)
				}
				return out
			}

			out := talon("run", "hello")
			if !strings.Contains(out, "ALLOWED") || !strings.Contains(out, "The answer of the provider.") || !strings.Contains(out, "Cost: "+tt.shown+" |") {
				t.Fatalf("want the answer, delivered for %s:\n%s", tt.shown, out)
			}
			if calls.Load() != 1 {
				t.Fatalf("the provider has %d calls, want 1", calls.Load())
			}

			rec := lastRecord(t, dir, env) // with a valid signature
			x := rec.Execution
			if math.Abs(x.Cost-tt.charge) > 1e-12 || !rec.PolicyDecision.Allowed {
				t.Errorf("the record: cost %v, want %v; allowed %v", x.Cost, tt.charge, rec.PolicyDecision.Allowed)
			}
			if x.Tokens.Input != tt.input || x.Tokens.Output != 2000 {
				t.Errorf("the record's tokens: %+v", x.Tokens)
			}
			if x.Currency != "EUR" || x.PricingBasis != "table" || !x.PricingKnown || x.PricingRevision != "list-7" || x.PricingDigest != tieredListDigest {
				t.Errorf("the record's pricing: %q %q known=%v %q %q", x.Currency, x.PricingBasis, x.PricingKnown, x.PricingRevision, x.PricingDigest)
			}
			if x.PricingRates == nil || x.PricingRates.InputPer1M != tt.inRate || x.PricingRates.OutputPer1M != tt.outRate {
				t.Errorf("the record's rates: %+v, want %v and %v", x.PricingRates, tt.inRate, tt.outRate)
			}

			var report costs.PeriodReport
			mustJSON(t, talon("costs", "--period", "today", "--json"), &report)
			receipt := report.Current.Receipt
			if receipt.Total == nil || receipt.Currency != "EUR" || receipt.Records != 1 || receipt.UnknownCurrency != nil || math.Abs(*receipt.Total-tt.charge) > 1e-12 {
				t.Errorf("talon costs: %+v, want %v in EUR", receipt, tt.charge)
			}
			if text := talon("audit", "show", rec.ID); !strings.Contains(text, "Cost:          "+tt.shown+"\n") {
				t.Errorf("talon audit show: want %s:\n%s", tt.shown, text)
			}
		})
	}
}
