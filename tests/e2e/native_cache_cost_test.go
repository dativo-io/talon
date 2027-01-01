//go:build e2e

package e2e

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
)

// The second run with a question is answered from Talon's cache: the provider
// is not called again, and the run and its record say that it cost nothing, in
// the currency of the price list. A call of a model without a price, in the
// same installation, still has an unknown cost (#751).
func TestE2E_NativeRun_CachedAnswerCostsNothing(t *testing.T) {
	var calls atomic.Int64
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{"model":"m","choices":[{"message":{"role":"assistant","content":"From nine to five."},"finish_reason":"stop"}],"usage":{"prompt_tokens":1000,"completion_tokens":100}}`))
	}))
	defer provider.Close()
	env := map[string]string{"OPENAI_API_KEY": "test-key", "OPENAI_BASE_URL": provider.URL}

	dir := t.TempDir()
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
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
	talon("init", "--scaffold", "--name", "probe")
	if err := os.MkdirAll(filepath.Join(dir, "pricing"), 0o750); err != nil {
		t.Fatal(err)
	}
	write("pricing/models.yaml", "version: \"1\"\ncurrency: EUR\nproviders:\n  openai:\n    models:\n      gpt-4o: {input_per_1m: 1, output_per_1m: 8}\n")
	write("talon.config.yaml", "cache:\n  enabled: true\n  default_ttl: 3600\n"+loggingKeysOff)
	agent, err := os.ReadFile(filepath.Join(dir, "agent.talon.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	// Under a spending cap a model without a price is refused before the call.
	uncapped := regexp.MustCompile(`(?m)^  cost_limits:\n(?:    .*\n)+`).ReplaceAllString(string(agent), "  cost_limits: {}\n")
	if !strings.Contains(uncapped, "cost_limits: {}\n") {
		t.Fatalf("the generated agent file has changed:\n%s", agent)
	}
	use := func(model string) {
		write("agent.talon.yaml", strings.ReplaceAll(uncapped, "primary: gpt-6-luna", "primary: "+model))
	}

	const question = "What are the opening hours of the support desk"
	for _, step := range []struct {
		model, prompt string
		calls         int64
		cost          string
		cached        bool
	}{
		{"gpt-4o", question, 1, "€0.001800", false},
		{"gpt-4o", question, 1, "€0.000000", true},
		{"gpt-4-unlisted", "Name three rivers in Portugal", 2, "unknown (no price for the model)", false},
	} {
		use(step.model)
		out := talon("run", step.prompt)
		if !strings.Contains(out, "From nine to five.") || !strings.Contains(out, "Cost: "+step.cost+" | ") {
			t.Errorf("%s: want a cost of %s:\n%s", step.model, step.cost, out)
		}
		if got := calls.Load(); got != step.calls {
			t.Errorf("%s: the provider has %d calls, want %d", step.model, got, step.calls)
		}
		rec := lastRecord(t, dir, env)
		if rec.CacheHit != step.cached || rec.Execution.Currency != "EUR" || rec.Execution.PricingKnown != (step.cost == "€0.001800") {
			t.Errorf("%s: record: cache_hit=%v currency=%q pricing_known=%v", step.model, rec.CacheHit, rec.Execution.Currency, rec.Execution.PricingKnown)
		}
		if show := talon("audit", "show", rec.ID); !strings.Contains(show, "Cost:          "+step.cost+"\n") {
			t.Errorf("%s: want %s in the audit record:\n%s", step.model, step.cost, show)
		}
	}
}
