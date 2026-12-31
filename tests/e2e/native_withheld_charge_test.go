//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"io"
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

// A provider charges for an answer that Talon withholds because it has
// personal data. The run shows none of it, its signed record has the charge,
// and the daily cap counts it: the next run is refused before its call.
func TestE2E_NativeRun_WithheldAnswerCountsAgainstTheCap(t *testing.T) {
	var calls atomic.Int64
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{"model":"gpt-4o","choices":[{"message":{"role":"assistant","content":"Reach out to hans.mueller@example.de for details"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1000,"completion_tokens":500}}`))
	}))
	defer provider.Close()
	env := map[string]string{"OPENAI_API_KEY": "test-key", "OPENAI_BASE_URL": provider.URL}

	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "pricing"), 0o750); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{
		"pricing/models.yaml": "version: \"1\"\nproviders:\n  openai:\n    models:\n      gpt-4o: {input_per_1m: 1, output_per_1m: 9}\n",
		"agent.talon.yaml": `agent:
  name: probe
  version: "1.0.0"
  key: {secret_name: probe-talon-key}
policies:
  cost_limits: {per_request: 1, daily: 0.007, monthly: 1}
  data_classification: {input_scan: true, output_scan: true, block_on_pii: true}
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

	var charged string // the session of the first run
	for i, want := range []struct {
		reason string
		cost   float64
		tokens int
	}{{"Output contains PII", 0.0055, 1500}, {"daily", 0, 0}} {
		out, errOut, _ := RunTalon(t, dir, env, "run", "hello")
		if !strings.Contains(out, "DENIED") || !strings.Contains(out, want.reason) {
			t.Fatalf("run %d: want a refusal for %q:\n%s%s", i, want.reason, out, errOut)
		}
		if strings.Contains(out+errOut, "hans.mueller") {
			t.Errorf("run %d shows the withheld answer:\n%s%s", i, out, errOut)
		}
		rec := lastRecord(t, dir, env)
		if i == 0 {
			charged = rec.SessionID
		}
		if diff := rec.Execution.Cost - want.cost; diff > 1e-12 || diff < -1e-12 || rec.Execution.Tokens.Input+rec.Execution.Tokens.Output != want.tokens {
			t.Errorf("run %d: recorded cost %v and tokens %+v, want %v and %d", i, rec.Execution.Cost, rec.Execution.Tokens, want.cost, want.tokens)
		}
		if calls.Load() != 1 {
			t.Errorf("run %d: the provider has %d calls, want 1", i, calls.Load())
		}
	}
	// The reports count the one charge, among the cost of requests.
	var report costs.PeriodReport
	out, errOut, _ := RunTalon(t, dir, env, "costs", "--period", "today", "--json")
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("%v\n%s%s", err, out, errOut)
	}
	if total := report.Current.Receipt.Total; total == nil || fmt.Sprintf("%.6f", *total) != "0.005500" || math.Abs(report.Current.RequestCost.Amounts["USD"]-*total) > 1e-12 || report.Current.RefusedRequests != 2 {
		t.Errorf("talon costs: want 0.0055 as the cost of requests, and two refusals:\n%s", out)
	}

	// The same over the run API, for a caller with the use case's own key:
	// neither the answer to the run nor its trace has the withheld text.
	const key = "probe-caller-key-0123456789abcdef"
	if _, errOut, code := RunTalon(t, dir, env, "secrets", "set", "probe-talon-key", key); code != 0 {
		t.Fatalf("secrets set: %d\n%s", code, errOut)
	}
	editYAML(t, filepath.Join(dir, "agent.talon.yaml"), func(cfg map[string]any) {
		cfg["policies"].(map[string]any)["cost_limits"].(map[string]any)["daily"] = 1
	})
	port := freePort(t)
	defer startServeWithEnv(t, dir, port, env)()
	ask := func(method, path, body string) (int, string) {
		t.Helper()
		req, err := http.NewRequest(method, fmt.Sprintf("http://127.0.0.1:%d%s", port, path), strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("Content-Type", "application/json")
		if method == http.MethodPost {
			// Correlation only: the session that has this id is not charged.
			req.Header.Set("X-Talon-Session-ID", charged)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(raw)
	}
	status, body := ask(http.MethodPost, "/v1/agents/run", `{"agent_name":"probe","prompt":"hello"}`)
	if status != http.StatusForbidden || calls.Load() != 2 {
		t.Fatalf("run API: %d after %d calls, want 403 after 2:\n%s", status, calls.Load(), body)
	}
	rec := lastRecord(t, dir, env)
	out, errOut, _ = RunTalon(t, dir, env, "session", "show", charged, "--json")
	var shown struct {
		Session struct {
			TotalCost float64 `json:"total_cost"`
		} `json:"session"`
	}
	if err := json.Unmarshal([]byte(out), &shown); err != nil || rec.SessionID != charged || fmt.Sprintf("%.6f", rec.Execution.Cost) != "0.005500" || fmt.Sprintf("%.6f", shown.Session.TotalCost) != "0.005500" {
		t.Errorf("the run API's record has session %q and cost %v, the session %+v (%v), want 0.0055 each:\n%s%s", rec.SessionID, rec.Execution.Cost, shown.Session, err, out, errOut)
	}
	status, trace := ask(http.MethodGet, "/v1/evidence/"+rec.ID+"/trace", "")
	var read struct {
		Steps []struct {
			Type string `json:"type"`
			Cost float64
		}
	}
	if err := json.Unmarshal([]byte(trace), &read); err != nil || status != http.StatusOK || len(read.Steps) != 1 || fmt.Sprintf("%.6f", read.Steps[0].Cost) != "0.005500" {
		t.Fatalf("trace: %d %v, want the one step with its charge:\n%s", status, err, trace)
	}
	if strings.Contains(body+trace, "hans.mueller") || strings.Contains(body+trace, "Reach out") {
		t.Errorf("the caller can read the withheld answer:\n%s\n%s", body, trace)
	}
}
