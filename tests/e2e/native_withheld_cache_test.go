//go:build e2e

package e2e

import (
	"bytes"
	"fmt"
	"io"
	"io/fs"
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

// An answer that Talon withholds stays out of everything the installation
// keeps. With the cache of answers on, the same prompt is sent to the provider
// again and its answer is charged and withheld again; before, the second run
// got the first answer from the cache, without its personal data and at no
// charge. No file of the installation has a part of the withheld answer: not
// the cache, the signed records, their steps or a log.
//
// An answer that is delivered is in the cache, and is free from there: the
// cache of this installation works, and the search of its files finds an
// answer that is kept.
func TestE2E_NativeRun_WithheldAnswerIsKeptOutOfTheCacheAndTheFiles(t *testing.T) {
	const (
		aboutAPerson = "Whom do I write to about my invoice"
		aboutTheDesk = "What are the opening hours of the support desk"
		delivered    = "The desk is open from nine to five"
		charge       = 0.044 // 10,000 at 3 and 2,000 at 7 per million
	)
	var withheldCalls, deliveredCalls atomic.Int64
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		answer := delivered
		if bytes.Contains(body, []byte("invoice")) {
			withheldCalls.Add(1)
			answer = "Reach out to hans.mueller@example.de for details"
		} else {
			deliveredCalls.Add(1)
		}
		_, _ = fmt.Fprintf(w, `{"model":"gpt-4o","choices":[{"message":{"role":"assistant","content":%q},"finish_reason":"stop"}],"usage":{"prompt_tokens":10000,"completion_tokens":2000}}`, answer)
	}))
	defer provider.Close()
	env := map[string]string{"OPENAI_API_KEY": "test-key", "OPENAI_BASE_URL": provider.URL}

	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "pricing"), 0o750); err != nil {
		t.Fatal(err)
	}
	for file, text := range map[string]string{
		"talon.config.yaml": "cache:\n  enabled: true\n  default_ttl: 3600\n",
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
  cost_limits: {per_request: 1, daily: 1, monthly: 1}
  data_classification: {input_scan: true, output_scan: true, block_on_pii: true}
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

	for run := int64(1); run <= 2; run++ {
		out, errOut, _ := RunTalon(t, dir, env, "run", aboutAPerson)
		if !strings.Contains(out, "DENIED") || !strings.Contains(out, "Output contains PII") {
			t.Fatalf("run %d: want the answer withheld:\n%s%s", run, out, errOut)
		}
		if strings.Contains(out+errOut, "hans.mueller") || strings.Contains(out+errOut, "Reach out") {
			t.Errorf("run %d shows a part of the answer:\n%s%s", run, out, errOut)
		}
		if got := withheldCalls.Load(); got != run {
			t.Fatalf("run %d: the provider has %d calls for the prompt, want %d: the prompt is sent again", run, got, run)
		}
		rec := lastRecord(t, dir, env) // with a valid signature
		x := rec.Execution
		if rec.CacheHit || rec.PolicyDecision.Allowed || rec.PolicyDecision.Action != "block_on_output_pii" {
			t.Errorf("run %d: the record: cache_hit=%v decision=%+v", run, rec.CacheHit, rec.PolicyDecision)
		}
		if math.Abs(x.Cost-charge) > 1e-12 || x.Currency != "EUR" || x.Tokens.Input != 10000 || x.Tokens.Output != 2000 || x.PricingBasis != "table" || !x.PricingKnown || x.PricingDigest != tieredListDigest {
			t.Errorf("run %d: the record's charge: %v %q %+v %q known=%v %q", run, x.Cost, x.Currency, x.Tokens, x.PricingBasis, x.PricingKnown, x.PricingDigest)
		}
	}

	// The cache is on: an answer that is delivered comes from it the second time.
	for run := 1; run <= 2; run++ {
		if out := talon("run", aboutTheDesk); !strings.Contains(out, "ALLOWED") || !strings.Contains(out, delivered) {
			t.Fatalf("run %d: want the answer delivered:\n%s", run, out)
		}
		if rec := lastRecord(t, dir, env); rec.CacheHit != (run == 2) {
			t.Errorf("run %d: cache_hit=%v", run, rec.CacheHit)
		}
	}
	if got := deliveredCalls.Load(); got != 1 {
		t.Fatalf("the provider has %d calls for the delivered answer, want 1: the second is from the cache", got)
	}

	// Three provider calls, each charged once.
	var report costs.PeriodReport
	mustJSON(t, talon("costs", "--period", "today", "--json"), &report)
	receipt := report.Current.Receipt
	if receipt.Total == nil || receipt.Currency != "EUR" || receipt.UnknownCurrency != nil || math.Abs(*receipt.Total-3*charge) > 1e-12 {
		t.Errorf("talon costs: %+v, want %v in EUR", receipt, 3*charge)
	}

	keeps := map[string]bool{}
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || !entry.Type().IsRegular() {
			return err
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, part := range []string{"hans.mueller", "Reach out"} {
			if bytes.Contains(content, []byte(part)) {
				t.Errorf("%s has %q of the withheld answer", filepath.Base(path), part)
			}
		}
		if bytes.Contains(content, []byte(delivered)) {
			keeps[filepath.Base(path)] = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// The search reads what the installation writes: the delivered answer is
	// found where it is kept.
	if len(keeps) == 0 {
		t.Errorf("no file has the delivered answer: the search of the files proves nothing")
	}
	t.Logf("files with the delivered answer: %v", keeps)
}
