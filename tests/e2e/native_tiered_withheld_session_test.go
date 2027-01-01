//go:build e2e

package e2e

import (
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

// The charge of TestE2E_NativeRun_TieredChargeOverThePerRequestLimitInEUR,
// with the session that Talon keeps for the run: an answer withheld for its
// cost, or for the personal data in it, is booked once to that session, at
// the rates of a long prompt and with its tokens, and to the use case.
//
// `talon run` opens a session of its own each time, and the run API takes a
// session id as the client's assertion, so no second run can join this one:
// that the session's cap then refuses the next estimate is proven on the
// runner (TestRun_TieredChargeOfAWithheldAnswerCountsInItsSession).
func TestE2E_NativeRun_TieredChargeOfAWithheldAnswerIsBookedToItsSession(t *testing.T) {
	const charge = 0.044 // 10,000 at 3 and 2,000 at 7 per million
	for name, tt := range map[string]struct {
		perRequest, blockOnPII, reason string
		refused                        int // in talon costs
	}{
		// Its record keeps the decision the run was admitted under, with the
		// status blocked: the reports count a request with a cost, and no
		// refusal.
		"above the limit of one request": {"0.02", "false", "per-request cost exceeded (€0.044 > €0.02)", 0},
		"personal data in the answer":    {"1", "true", "Output contains PII", 1},
	} {
		t.Run(name, func(t *testing.T) {
			var calls atomic.Int64
			provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				_, _ = w.Write([]byte(`{"model":"gpt-4o","choices":[{"message":{"role":"assistant","content":"Reach out to hans.mueller@example.de for details"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10000,"completion_tokens":2000}}`))
			}))
			defer provider.Close()
			env := map[string]string{"OPENAI_API_KEY": "test-key", "OPENAI_BASE_URL": provider.URL}

			dir := t.TempDir()
			if err := os.MkdirAll(filepath.Join(dir, "pricing"), 0o750); err != nil {
				t.Fatal(err)
			}
			for file, text := range map[string]string{
				// The prices of tieredListDigest.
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
  cost_limits: {per_request: ` + tt.perRequest + `, daily: 1, monthly: 1}
  session_limits: {max_cost: 0.0445}
  data_classification: {input_scan: true, output_scan: true, block_on_pii: ` + tt.blockOnPII + `}
  model_routing:
    tier_0: {primary: gpt-4o}
    tier_1: {primary: gpt-4o}
    tier_2: {primary: gpt-4o}
`,
			} {
				if err := os.WriteFile(filepath.Join(dir, file), []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			talon := func(args ...string) string {
				t.Helper()
				out, errOut, code := RunTalon(t, dir, env, args...)
				if code != 0 {
					t.Fatalf("%v: exit %d\n%s%s", args, code, out, errOut)
				}
				return out
			}
			is := func(what string, got, want float64) {
				t.Helper()
				if math.Abs(got-want) > 1e-12 {
					t.Errorf("%s: %v, want %v", what, got, want)
				}
			}

			out, errOut, _ := RunTalon(t, dir, env, "run", "hello")
			if !strings.Contains(out, "DENIED") || !strings.Contains(out, tt.reason) {
				t.Fatalf("want a refusal for %q:\n%s%s", tt.reason, out, errOut)
			}
			if strings.Contains(out+errOut, "hans.mueller") || strings.Contains(out+errOut, "Reach out") {
				t.Errorf("the withheld answer is shown:\n%s%s", out, errOut)
			}
			if calls.Load() != 1 {
				t.Fatalf("the provider has %d calls, want 1", calls.Load())
			}

			rec := lastRecord(t, dir, env) // with a valid signature
			x := rec.Execution
			is("the record", x.Cost, charge)
			if x.Tokens.Input != 10000 || x.Tokens.Output != 2000 {
				t.Errorf("the record's tokens: %+v", x.Tokens)
			}
			if x.Currency != "EUR" || x.PricingBasis != "table" || !x.PricingKnown || x.PricingRevision != "list-7" || x.PricingDigest != tieredListDigest {
				t.Errorf("the record's pricing: %q %q known=%v %q %q", x.Currency, x.PricingBasis, x.PricingKnown, x.PricingRevision, x.PricingDigest)
			}
			if x.PricingRates == nil || x.PricingRates.InputPer1M != 3 || x.PricingRates.OutputPer1M != 7 {
				t.Errorf("the record's rates: %+v, want those of a long prompt", x.PricingRates)
			}
			if rec.SessionID == "" {
				t.Fatal("the record names no session")
			}

			var shown struct {
				Session struct {
					TotalCost   float64 `json:"total_cost"`
					TotalTokens int     `json:"total_tokens"`
				} `json:"session"`
			}
			mustJSON(t, talon("session", "show", rec.SessionID, "--json"), &shown)
			is("the session", shown.Session.TotalCost, charge)
			if shown.Session.TotalTokens != 12000 {
				t.Errorf("the session has %d tokens, want 12000", shown.Session.TotalTokens)
			}

			var report costs.PeriodReport
			mustJSON(t, talon("costs", "--period", "today", "--json"), &report)
			receipt := report.Current.Receipt
			if receipt.Total == nil || receipt.Currency != "EUR" || receipt.Records != 1 || receipt.UnknownCurrency != nil {
				t.Fatalf("talon costs: %+v", receipt)
			}
			is("talon costs", *receipt.Total, charge)
			if report.Current.RefusedRequests != tt.refused || rec.Status != "blocked" && tt.refused == 0 {
				t.Errorf("talon costs: %d refused requests, want %d; the record's status is %q", report.Current.RefusedRequests, tt.refused, rec.Status)
			}
			if text := talon("audit", "show", rec.ID); !strings.Contains(text, "Cost:          €0.044000\n") || strings.Contains(text, "hans.mueller") {
				t.Errorf("talon audit show: want the charge and nothing of the answer:\n%s", text)
			}
		})
	}
}
