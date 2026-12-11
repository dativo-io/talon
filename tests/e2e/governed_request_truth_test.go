//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
)

// TestE2E_GovernedRequestTruth: one governed request's policy decision, its
// actual dispatch, the client's answer, the settled spend, the signed record
// and the operator's status must not contradict one another. One real
// binary, counting mock providers, one use case per scenario; what left
// Talon is read from what each provider received, never from Talon's own
// account. (Wave 2/3 qualification, kept as a regression.)
func TestE2E_GovernedRequestTruth(t *testing.T) {
	const providerKey = "mock-provider-key-e2e"
	type seen struct {
		model, auth string
		talon       []string
	}
	var mu sync.Mutex
	ledger := map[string][]seen{}
	provider := func(name string, answer func(w http.ResponseWriter, model string)) *httptest.Server {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body struct {
				Model string `json:"model"`
			}
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &body)
			var talon []string
			for k := range r.Header {
				if strings.HasPrefix(strings.ToLower(k), "x-talon-") {
					talon = append(talon, k)
				}
			}
			mu.Lock()
			ledger[name] = append(ledger[name], seen{model: body.Model, auth: r.Header.Get("Authorization"), talon: talon})
			mu.Unlock()
			answer(w, body.Model)
		}))
		t.Cleanup(srv.Close)
		return srv
	}
	ok := func(w http.ResponseWriter, model string) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"id":"c1","object":"chat.completion","model":%q,"choices":[{"index":0,"message":{"role":"assistant","content":"Hello"},"finish_reason":"stop"}],"usage":{"prompt_tokens":11,"completion_tokens":3}}`, model)
	}
	unavailable := func(w http.ResponseWriter, _ string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, `{"error":{"message":"overloaded","type":"server_error"}}`)
	}
	main := provider("main", func(w http.ResponseWriter, model string) {
		if model == "gpt-4o" {
			unavailable(w, model)
			return
		}
		ok(w, model)
	})
	backup := provider("backup", ok)
	failing := provider("failing", unavailable)
	empty := provider("empty", func(w http.ResponseWriter, _ string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK) // a success status with no answer
	})
	closed := freePort(t) // nothing listens there

	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "agents"), 0o700); err != nil {
		t.Fatal(err)
	}
	pricing, err := os.ReadFile(filepath.Join("..", "..", "internal", "pricing", "default_models.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	// The added providers change the prices, so they get their own revision
	// (#583): Talon refuses the shipped revision naming other prices.
	pricing = regexp.MustCompile(`(?m)^revision: .*$`).ReplaceAll(pricing, []byte(`revision: "governed-request-truth"`))
	for _, p := range []string{"openai-backup", "failing", "empty", "down"} {
		pricing = append(pricing, []byte(fmt.Sprintf("  %s:\n    models:\n      gpt-4o-mini:\n        input_per_1m: 0.15\n        output_per_1m: 0.60\n", p))...)
	}
	if err := os.WriteFile(filepath.Join(dir, "pricing.yaml"), pricing, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := fmt.Sprintf(`agents_dir: ./agents
llm:
  pricing_file: %s
gateway:
  enabled: true
  providers:
    openai:
      enabled: true
      secret_name: "provider-key"
      base_url: %q
      fallback:
        - provider: openai-backup
          model: gpt-4o-mini
    openai-backup: {enabled: true, secret_name: "provider-key", base_url: %q}
    failing:       {enabled: true, secret_name: "provider-key", base_url: %q}
    empty:         {enabled: true, secret_name: "provider-key", base_url: %q}
    down:          {enabled: true, secret_name: "provider-key", base_url: "http://127.0.0.1:%d"}
  organization_policy:
    defaults:
      pii_action: block
      daily_cost: 50
      monthly_cost: 500
`, filepath.Join(dir, "pricing.yaml"), main.URL, backup.URL, failing.URL, empty.URL, closed)
	if err := os.WriteFile(filepath.Join(dir, "talon.config.yaml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := talonCmd(t, dir)
	cmd("secrets", "set", "provider-key", providerKey)
	keyRe := regexp.MustCompile(`Application key[^\n]*\n\s*(talon_uc_\S+)`)
	keys := map[string]string{}
	for _, uc := range []string{"uc-normal", "uc-down", "uc-empty", "uc-refused", "uc-fallback", "uc-waiting"} {
		out := cmd("agents", "add", uc, "--owner", "qa", "--description", "governed request truth "+uc)
		m := keyRe.FindStringSubmatch(out)
		if m == nil {
			t.Fatalf("agents add %s printed no key", uc)
		}
		keys[uc] = m[1]
	}

	port := freePort(t)
	stop := startServe(t, dir, port)
	defer stop()

	send := func(uc, prov, model, content string, hdr map[string]string) int {
		req, _ := http.NewRequest(http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d/v1/proxy/%s/v1/chat/completions", port, prov),
			strings.NewReader(fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":%q}]}`, model, content)))
		req.Header.Set("Authorization", "Bearer "+keys[uc])
		req.Header.Set("Content-Type", "application/json")
		for k, v := range hdr {
			req.Header[k] = []string{v} // written as given, case included
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", uc, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	count := func(name string) int {
		mu.Lock()
		defer mu.Unlock()
		return len(ledger[name])
	}
	type record struct {
		Outcome struct {
			Dispatch string `json:"dispatch"`
		} `json:"outcome"`
		Verification struct {
			State string `json:"state"`
		} `json:"verification"`
		Record struct {
			AgentReasoning     string   `json:"agent_reasoning"`
			GatewayAnnotations []string `json:"gateway_annotations"`
			Execution          struct {
				Cost          float64 `json:"cost"`
				EstimatedCost float64 `json:"estimated_cost"`
			} `json:"execution"`
			RoutingDecision struct {
				SelectedProvider string `json:"selected_provider"`
			} `json:"routing_decision"`
		} `json:"record"`
	}
	newest := func(uc string) record {
		var rows []struct {
			ID             string `json:"id"`
			InvocationType string `json:"invocation_type"`
		}
		if err := json.Unmarshal([]byte(cmd("audit", "list", "--agent", uc, "--json", "--limit", "5")), &rows); err != nil {
			t.Fatalf("audit list %s: %v", uc, err)
		}
		for _, r := range rows {
			if r.InvocationType == "gateway" {
				var rec record
				if err := json.Unmarshal([]byte(cmd("audit", "show", r.ID, "--json")), &rec); err != nil {
					t.Fatalf("audit show %s: %v", r.ID, err)
				}
				if rec.Verification.State != "valid" {
					t.Errorf("%s: record %s does not verify (%s)", uc, r.ID, rec.Verification.State)
				}
				return rec
			}
		}
		t.Fatalf("%s: no request record", uc)
		return record{}
	}
	status := func(uc string) string {
		m := regexp.MustCompile(`(?m)^\s*Status\s+(.+)$`).FindStringSubmatch(cmd("agents", "show", uc))
		if m == nil {
			return ""
		}
		return strings.TrimSpace(m[1])
	}

	// Allowed request carrying personal data in Talon's own headers.
	if code := send("uc-normal", "openai", "gpt-4o-mini", "Say hello.", map[string]string{
		"x-TALON-reasoning": "Approved for jan.kowalski@example.com", "X-TALON-CLIENT": "qa",
	}); code != http.StatusOK {
		t.Fatalf("allowed request: HTTP %d", code)
	}
	mu.Lock()
	last := ledger["main"][len(ledger["main"])-1]
	mu.Unlock()
	if len(last.talon) != 0 || last.auth != "Bearer "+providerKey {
		t.Errorf("the provider received Talon headers %v or not the vault key (%q)", last.talon, last.auth)
	}
	rec := newest("uc-normal")
	if strings.Contains(rec.Record.AgentReasoning, "jan.kowalski") || rec.Record.Execution.Cost <= 0 || rec.Outcome.Dispatch != "dispatched" {
		t.Errorf("allowed request record: reasoning %q, cost %v, dispatch %s", rec.Record.AgentReasoning, rec.Record.Execution.Cost, rec.Outcome.Dispatch)
	}

	// Mandatory company policy denial: nothing reaches a provider.
	before := count("main")
	if code := send("uc-normal", "openai", "gpt-4o-mini", "Refund to IBAN DE89370400440532013000", nil); code < 400 || code >= 500 {
		t.Errorf("PII denial: HTTP %d", code)
	}
	if count("main") != before || newest("uc-normal").Outcome.Dispatch != "not_dispatched" {
		t.Errorf("PII denial dispatched (%d -> %d)", before, count("main"))
	}

	// Nothing listens: explicit 502, nothing charged, not dispatched.
	if code := send("uc-down", "down", "gpt-4o-mini", "Say hello.", nil); code != http.StatusBadGateway {
		t.Errorf("refused connection: HTTP %d", code)
	}
	rec = newest("uc-down")
	if rec.Record.Execution.Cost != 0 || rec.Record.Execution.EstimatedCost <= 0 || rec.Outcome.Dispatch != "not_dispatched" {
		t.Errorf("refused connection: cost %v estimate %v dispatch %s", rec.Record.Execution.Cost, rec.Record.Execution.EstimatedCost, rec.Outcome.Dispatch)
	}

	// The provider received it and answered an empty 200: no fabricated
	// success; the estimate is charged; the outcome stays unknown.
	if code := send("uc-empty", "empty", "gpt-4o-mini", "Say hello.", nil); code != http.StatusBadGateway || count("empty") != 1 {
		t.Errorf("empty success: HTTP %d, provider calls %d", code, count("empty"))
	}
	rec = newest("uc-empty")
	if rec.Record.Execution.Cost <= 0 || rec.Record.Execution.Cost != rec.Record.Execution.EstimatedCost || rec.Outcome.Dispatch != "unknown" {
		t.Errorf("empty success: cost %v estimate %v dispatch %s", rec.Record.Execution.Cost, rec.Record.Execution.EstimatedCost, rec.Outcome.Dispatch)
	}

	// The provider answered 503: relayed, dispatched, nothing billed.
	if code := send("uc-refused", "failing", "gpt-4o-mini", "Say hello.", nil); code != http.StatusServiceUnavailable {
		t.Errorf("provider error: HTTP %d", code)
	}
	rec = newest("uc-refused")
	hasProviderError := false
	for _, a := range rec.Record.GatewayAnnotations {
		hasProviderError = hasProviderError || a == "provider_error"
	}
	if rec.Record.Execution.Cost != 0 || !hasProviderError || rec.Outcome.Dispatch != "dispatched" {
		t.Errorf("provider error: cost %v annotations %v dispatch %s", rec.Record.Execution.Cost, rec.Record.GatewayAnnotations, rec.Outcome.Dispatch)
	}

	// Policy-valid fallback: the primary refuses, the backup answers.
	mainBefore, backupBefore := count("main"), count("backup")
	if code := send("uc-fallback", "openai", "gpt-4o", "Say hello.", nil); code != http.StatusOK {
		t.Errorf("fallback: HTTP %d", code)
	}
	rec = newest("uc-fallback")
	if count("main") != mainBefore+1 || count("backup") != backupBefore+1 || rec.Record.RoutingDecision.SelectedProvider != "openai-backup" || rec.Record.Execution.Cost <= 0 {
		t.Errorf("fallback: main %d->%d backup %d->%d provider %q cost %v", mainBefore, count("main"), backupBefore, count("backup"), rec.Record.RoutingDecision.SelectedProvider, rec.Record.Execution.Cost)
	}

	// First governed request: Waiting for its first request -> Working.
	waiting := status("uc-waiting")
	code := send("uc-waiting", "openai", "gpt-4o-mini", "Say hello.", nil)
	if !strings.HasPrefix(waiting, "Waiting") || code != http.StatusOK || status("uc-waiting") != "Working" {
		t.Errorf("first request transition: %q -> HTTP %d -> %q", waiting, code, status("uc-waiting"))
	}

	// Spend stays with its own use case: nothing for the request no
	// provider received, nothing for the provider's error answer.
	for uc, want := range map[string]bool{"uc-down": false, "uc-refused": false, "uc-normal": true, "uc-empty": true} {
		// The last seven days, per recorded currency (or with none stamped).
		var c struct {
			Current struct {
				Receipt struct {
					Amounts         map[string]float64 `json:"amounts"`
					UnknownCurrency *struct {
						Amount float64 `json:"amount"`
					} `json:"unknown_currency"`
				} `json:"receipt"`
			} `json:"current"`
		}
		if err := json.Unmarshal([]byte(cmd("costs", "--agent", uc, "--json")), &c); err != nil {
			t.Fatalf("costs %s: %v", uc, err)
		}
		spent := c.Current.Receipt.UnknownCurrency != nil && c.Current.Receipt.UnknownCurrency.Amount > 0
		for _, v := range c.Current.Receipt.Amounts {
			spent = spent || v > 0
		}
		if spent != want {
			t.Errorf("talon costs --agent %s: %+v (want spend: %v)", uc, c.Current.Receipt, want)
		}
	}

	// Every record of the run verifies from a signed export.
	export := filepath.Join(dir, "evidence.json")
	cmd("audit", "export", "--format", "signed-json", "--output", export)
	verify := cmd("audit", "verify", "--file", export)
	total := regexp.MustCompile(`Total records: (\d+)`).FindStringSubmatch(verify)
	valid := regexp.MustCompile(`Valid records: (\d+)`).FindStringSubmatch(verify)
	if total == nil || valid == nil || total[1] != valid[1] || total[1] == "0" {
		t.Errorf("signed export does not verify:\n%s", verify)
	}
}

// talonCmd runs talon in dir and fails the test on a non-zero exit.
func talonCmd(t *testing.T, dir string) func(args ...string) string {
	return func(args ...string) string {
		t.Helper()
		out, stderr, code := RunTalon(t, dir, nil, args...)
		if code != 0 {
			t.Fatalf("talon %s: exit %d\n%s%s", strings.Join(args, " "), code, out, stderr)
		}
		return out
	}
}
