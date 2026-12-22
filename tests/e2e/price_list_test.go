//go:build e2e

package e2e

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/dativo-io/talon/internal/console"
	"github.com/dativo-io/talon/internal/pricing"
)

// TestE2E_PriceList_FromInitToAnAddedPrice (#760) follows one configured model
// without a price through the built binary: `talon init --gateway` writes the
// price list, validate, doctor and serve name the model before any request, the
// gateway refuses it without calling the provider, the Operations Console says
// both, and a price added to the file is in use after a restart.
func TestE2E_PriceList_FromInitToAnAddedPrice(t *testing.T) {
	const model = "gpt-unpriced-e2e"
	var calls atomic.Int64 // model calls: doctor also asks the provider whether it answers
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			calls.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"cmpl-1","choices":[{"message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":20,"completion_tokens":10}}`))
	}))
	defer upstream.Close()

	dir := t.TempDir()
	talon := func(args ...string) (string, int) {
		t.Helper()
		out, stderr, code := RunTalon(t, dir, nil, args...)
		return out + stderr, code
	}
	must := func(args ...string) string {
		t.Helper()
		out, code := talon(args...)
		if code != 0 {
			t.Fatalf("talon %s: %d\n%s", strings.Join(args, " "), code, out)
		}
		return out
	}
	contains := func(what, got string, wants ...string) {
		t.Helper()
		for _, want := range wants {
			if !strings.Contains(got, want) {
				t.Fatalf("%s must say %q:\n%s", what, want, got)
			}
		}
	}

	// ---- the installation has a price list from the start ----
	must("init", "--gateway")
	// The helpers of this package pass every process the same two keys, and
	// Talon refuses to choose between those and the generated ones.
	envFile := filepath.Join(dir, "talon.env")
	keys, err := os.ReadFile(envFile)
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{"TALON_SECRETS_KEY": testSecretsKey, "TALON_SIGNING_KEY": testSigningKey} {
		keys = regexp.MustCompile(`(?m)^`+name+`=.*$`).ReplaceAll(keys, []byte(name+"="+value))
	}
	if err := os.WriteFile(envFile, keys, 0o600); err != nil {
		t.Fatal(err)
	}
	priceFile, cfgPath := filepath.Join(dir, "pricing", "models.yaml"), filepath.Join(dir, "talon.config.yaml")
	list, err := os.ReadFile(priceFile)
	if err != nil {
		t.Fatalf("talon init --gateway must write the price list: %v", err)
	}
	if string(list) != string(pricing.DefaultModelsYAML()) {
		t.Fatal("the written price list is not the one built into Talon")
	}
	cfg, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	baseURL := regexp.MustCompile(`(?m)^(\s*)base_url: .*api\.openai\.com.*$`)
	if !baseURL.Match(cfg) {
		t.Fatalf("the generated configuration changed; expected the OpenAI base_url:\n%s", cfg)
	}
	cfg = baseURL.ReplaceAll(cfg, []byte("${1}base_url: \""+upstream.URL+"\"\n${1}allowed_models: [gpt-4o-mini, "+model+"]"))
	if err := os.WriteFile(cfgPath, cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	must("secrets", "set", "openai-api-key", "sk-fixture-never-checked")
	key := regexp.MustCompile(`talon_uc_[A-Za-z0-9_-]+`).FindString(must("agents", "add", "support", "--owner", "team@example.com"))
	if key == "" {
		t.Fatal("agents add printed no key")
	}

	// ---- named before any request ----
	contains("talon validate", must("validate"), model+" (openai) has no price", "pricing/models.yaml")
	if out, code := talon("validate", "--strict"); code == 0 {
		t.Fatalf("validate --strict must fail on a configured model without a price:\n%s", out)
	}
	rep, raw := runDoctor(t, dir, nil)
	if status, message, fix, ok := rep.check("model_prices"); !ok || status != "warn" || !strings.Contains(message, model) || !strings.Contains(fix, "providers.openai.models") {
		t.Fatalf("doctor must warn about the model: %s %q %q\n%s", status, message, fix, raw)
	}

	port := freePort(t)
	ask := func(model string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d/v1/proxy/openai/v1/chat/completions", port), strings.NewReader(`{"model":"`+model+`","messages":[{"role":"user","content":"hello"}]}`))
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}
	serveLog := func() string {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(dir, "serve.log"))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}

	stop := startServeWithEnv(t, dir, port, nil, "--gateway")
	contains("the start log", serveLog(), model, "has no price")
	if status, body := ask("gpt-4o-mini"); status != http.StatusOK {
		t.Fatalf("a priced model: want 200, got %d: %s", status, body)
	}
	status, body := ask(model)
	if status != http.StatusForbidden || calls.Load() != 1 {
		t.Fatalf("the model without a price: want 403 before the provider is called, got %d with %d calls: %s", status, calls.Load(), body)
	}
	contains("the refusal", body, `"type":"pricing_unavailable"`, model, "pricing/models.yaml")

	// ---- the Operations Console says it, for the installation and the use case ----
	overview := func() console.Overview {
		t.Helper()
		ui := startConsoleUI(t, dir, freePort(t), "--gateway-config", cfgPath)
		c := newConsoleClient(t, ui.base)
		if status, body := c.pair(ui.waitCodes(t, 1)[0]); status != http.StatusOK {
			t.Fatalf("pair: %d %s", status, body)
		}
		var ov console.Overview
		consoleGet(t, c, "/console/v1/overview", &ov)
		return ov
	}
	why := func(ov console.Overview, code string) string {
		for _, f := range ov.Findings {
			if f.Code == code {
				return f.Title + ": " + f.Why
			}
		}
		return ""
	}
	ov := overview()
	if ov.Readiness.Overall != console.OverallDegraded {
		t.Fatalf("readiness %q (%s), want degraded", ov.Readiness.Overall, ov.Readiness.Summary)
	}
	contains("the installation finding", why(ov, "models_without_price"), model+" (openai)", "refuses every request")
	contains("the use case finding", why(ov, "requests_refused_no_price"), "support: 1 request refused today for a missing price", model)

	// ---- the added price is in use after a restart, and the warnings are gone ----
	priced := strings.Replace(string(list), "      gpt-4o-mini:\n", "      "+model+":\n        input_per_1m: 1.00\n        output_per_1m: 2.00\n      gpt-4o-mini:\n", 1)
	priced = regexp.MustCompile(`(?m)^revision: .*$`).ReplaceAllString(priced, `revision: "acme-e2e-1"`)
	if err := os.WriteFile(priceFile, []byte(priced), 0o600); err != nil {
		t.Fatal(err)
	}
	contains("the Console before the restart", why(overview(), "price_list_not_loaded"), "acme-e2e-1", "restarts")
	if status, _ := ask(model); status != http.StatusForbidden {
		t.Fatalf("prices are read at start: want 403 before the restart, got %d", status)
	}
	stop()
	stop = startServeWithEnv(t, dir, port, nil, "--gateway")
	defer stop()
	if status, body := ask(model); status != http.StatusOK {
		t.Fatalf("after the restart: want 200, got %d: %s", status, body)
	}
	ov = overview()
	for _, code := range []string{"models_without_price", "requests_refused_no_price", "price_list_not_loaded"} {
		if got := why(ov, code); got != "" {
			t.Fatalf("the Console still reports %s: %s", code, got)
		}
	}
	if out := must("validate"); strings.Contains(out, "has no price") {
		t.Fatalf("validate still warns:\n%s", out)
	}
	contains("costs pricing", must("costs", "pricing"), "acme-e2e-1", "loaded_matches_file")
}
