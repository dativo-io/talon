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
	"sync/atomic"
	"testing"
	"time"

	"github.com/dativo-io/talon/internal/console"
	"github.com/dativo-io/talon/internal/pricing"
	"github.com/dativo-io/talon/internal/testutil"
)

// priceInstallation is an installation made by `talon init --gateway`, with one
// use case, whose provider is a server of the test.
type priceInstallation struct {
	*testing.T
	dir, priceFile, cfgPath, key string
	port                         int
	calls                        *atomic.Int64 // model calls: doctor also asks the provider whether it answers
	apiKey                       *atomic.Value // the x-api-key header of the last one
}

// newPriceInstallation creates it. providers is the YAML that replaces the
// base_url line of the generated openai provider, with UPSTREAM for the server.
func newPriceInstallation(t *testing.T, providers string) *priceInstallation {
	t.Helper()
	in := &priceInstallation{T: t, dir: t.TempDir(), port: freePort(t), calls: &atomic.Int64{}, apiKey: &atomic.Value{}}
	in.priceFile, in.cfgPath = filepath.Join(in.dir, "pricing", "models.yaml"), filepath.Join(in.dir, "talon.config.yaml")
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			in.calls.Add(1)
			in.apiKey.Store(r.Header.Get("x-api-key"))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"cmpl-1","choices":[{"message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":20,"completion_tokens":10}}`))
	}))
	t.Cleanup(upstream.Close)

	in.must("init", "--gateway")
	// The helpers of this package pass every process the same two keys, and
	// Talon refuses to choose between those and the generated ones.
	keys := in.read(filepath.Join(in.dir, "talon.env"))
	for name, value := range map[string]string{"TALON_SECRETS_KEY": testSecretsKey, "TALON_SIGNING_KEY": testSigningKey} {
		keys = regexp.MustCompile(`(?m)^`+name+`=.*$`).ReplaceAllString(keys, name+"="+value)
	}
	in.write(filepath.Join(in.dir, "talon.env"), keys)
	cfg := in.read(in.cfgPath)
	baseURL := regexp.MustCompile(`(?m)^\s*base_url: .*api\.openai\.com.*$`)
	if !baseURL.MatchString(cfg) {
		t.Fatalf("the generated configuration changed; expected the OpenAI base_url:\n%s", cfg)
	}
	in.write(in.cfgPath, baseURL.ReplaceAllString(cfg, strings.ReplaceAll(providers, "UPSTREAM", upstream.URL)))
	in.must("secrets", "set", "openai-api-key", "sk-fixture-never-checked")
	in.key = regexp.MustCompile(`talon_uc_[A-Za-z0-9_-]+`).FindString(in.must("agents", "add", "support", "--owner", "team@example.com"))
	if in.key == "" {
		t.Fatal("agents add printed no key")
	}
	return in
}

func (in *priceInstallation) read(path string) string {
	in.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		in.Fatal(err)
	}
	return string(raw)
}

func (in *priceInstallation) write(path, text string) {
	in.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		in.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		in.Fatal(err)
	}
}

func (in *priceInstallation) talon(args ...string) (string, int) {
	in.Helper()
	out, stderr, code := RunTalon(in.T, in.dir, nil, args...)
	return out + stderr, code
}

func (in *priceInstallation) must(args ...string) string {
	in.Helper()
	out, code := in.talon(args...)
	if code != 0 {
		in.Fatalf("talon %s: %d\n%s", strings.Join(args, " "), code, out)
	}
	return out
}

func (in *priceInstallation) contains(what, got string, wants ...string) {
	in.Helper()
	for _, want := range wants {
		if !strings.Contains(got, want) {
			in.Fatalf("%s must say %q:\n%s", what, want, got)
		}
	}
}

func (in *priceInstallation) serve() (stop func()) {
	in.Helper()
	return startServeWithEnv(in.T, in.dir, in.port, nil, "--gateway")
}

// post sends one request of the use case and returns the status and the answer.
func (in *priceInstallation) post(path, body string) (status int, answer string) {
	in.Helper()
	req, _ := http.NewRequest(http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d/v1/proxy/%s", in.port, path), strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+in.key)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		in.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw)
}

func (in *priceInstallation) ask(provider, model string) (status int, answer string) {
	in.Helper()
	return in.post(provider+"/v1/chat/completions", `{"model":"`+model+`","messages":[{"role":"user","content":"hello"}]}`)
}

// refused asks for a model that has no price and returns the answer. The
// provider must not receive the request.
func (in *priceInstallation) refused(provider, model string) string {
	in.Helper()
	before := in.calls.Load()
	status, body := in.ask(provider, model)
	if status != http.StatusForbidden || in.calls.Load() != before {
		in.Fatalf("%s at %s has no price: want 403 before the provider is called, got %d with %d calls: %s", model, provider, status, in.calls.Load()-before, body)
	}
	in.contains("the refusal", body, `"type":"pricing_unavailable"`, model, "Talon's price list")
	if strings.Contains(body, in.dir) || strings.Contains(body, "models.yaml") {
		in.Fatalf("the application is told where the operator keeps files: %s", body)
	}
	return body
}

func (in *priceInstallation) served(provider, model string) {
	in.Helper()
	before := in.calls.Load()
	if status, body := in.ask(provider, model); status != http.StatusOK || in.calls.Load() != before+1 {
		in.Fatalf("%s at %s has a price: want 200 from the provider, got %d: %s", model, provider, status, body)
	}
}

func (in *priceInstallation) overview() console.Overview {
	in.Helper()
	ui := startConsoleUI(in.T, in.dir, freePort(in.T), "--gateway-config", in.cfgPath)
	c := newConsoleClient(in.T, ui.base)
	if status, body := c.pair(ui.waitCodes(in.T, 1)[0]); status != http.StatusOK {
		in.Fatalf("pair: %d %s", status, body)
	}
	var ov console.Overview
	consoleGet(in.T, c, "/console/v1/overview", &ov)
	return ov
}

// why is the title and text of the overview's finding, "" without one.
func why(ov console.Overview, code string) string {
	for _, f := range ov.Findings {
		if f.Code == code {
			return f.Title + ": " + f.Why
		}
	}
	return ""
}

// TestE2E_PriceList_FromInitToAnAddedPrice (#760) follows one configured model
// without a price through the built binary: `talon init --gateway` writes the
// price list, validate, doctor and serve name the model before any request, the
// gateway refuses it without calling the provider, the Operations Console says
// both, and a price added to the file is in use after a restart.
func TestE2E_PriceList_FromInitToAnAddedPrice(t *testing.T) {
	const model = "gpt-unpriced-e2e"
	in := newPriceInstallation(t, "      base_url: \"UPSTREAM\"\n      allowed_models: [gpt-4o-mini, "+model+"]")
	list := in.read(in.priceFile)
	if list != string(pricing.DefaultModelsYAML()) {
		t.Fatal("talon init --gateway must write the price list built into Talon")
	}

	// ---- named before any request ----
	in.contains("talon validate", in.must("validate"), model+" (openai) has no price", "pricing/models.yaml")
	if out, code := in.talon("validate", "--strict"); code == 0 {
		t.Fatalf("validate --strict must fail on a configured model without a price:\n%s", out)
	}
	rep, raw := runDoctor(t, in.dir, nil)
	if status, message, fix, ok := rep.check("model_prices"); !ok || status != "warn" || !strings.Contains(message, model) || !strings.Contains(fix, "providers.openai.models") {
		t.Fatalf("doctor must warn about the model: %s %q %q\n%s", status, message, fix, raw)
	}

	stop := in.serve()
	in.contains("the start log", in.read(filepath.Join(in.dir, "serve.log")), model, "has no price")
	in.served("openai", "gpt-4o-mini")
	in.refused("openai", model)

	// ---- the Operations Console says it, for the installation and the use case ----
	ov := in.overview()
	if ov.Readiness.Overall != console.OverallDegraded {
		t.Fatalf("readiness %q (%s), want degraded", ov.Readiness.Overall, ov.Readiness.Summary)
	}
	in.contains("the installation finding", why(ov, "models_without_price"), model+" (openai)", "refuses every request")
	in.contains("the use case finding", why(ov, "requests_refused_no_price"), "support: 1 request refused today for a missing price", model)

	// ---- the added price is in use after a restart, and the warnings are gone ----
	priced := strings.Replace(list, "      gpt-4o-mini:\n", "      "+model+":\n        input_per_1m: 1.00\n        output_per_1m: 2.00\n      gpt-4o-mini:\n", 1)
	in.write(in.priceFile, regexp.MustCompile(`(?m)^revision: .*$`).ReplaceAllString(priced, `revision: "acme-e2e-1"`))
	in.contains("the Console before the restart", why(in.overview(), "price_list_not_loaded"), "acme-e2e-1", "restarts")
	in.refused("openai", model) // prices are read at start
	stop()
	stop = in.serve()
	defer stop()
	in.served("openai", model)
	ov = in.overview()
	for _, code := range []string{"models_without_price", "requests_refused_no_price", "price_list_not_loaded"} {
		if got := why(ov, code); got != "" {
			t.Fatalf("the Console still reports %s: %s", code, got)
		}
	}
	if out := in.must("validate"); strings.Contains(out, "has no price") {
		t.Fatalf("validate still warns:\n%s", out)
	}
	in.contains("costs pricing", in.must("costs", "pricing"), "acme-e2e-1", "loaded_matches_file")
}

// TestE2E_PriceList_AMisspelledPriceIsNeverFree (#760, rows 5 and 6): a price
// with the wrong field names and a provider without the `models:` key were read
// as free. Both are refused now, also where an entry next to them has a price.
// The update does not replace what the operator wrote, and says so; the repaired
// entries are in use after a restart, with a cost in a verified receipt.
func TestE2E_PriceList_AMisspelledPriceIsNeverFree(t *testing.T) {
	in := newPriceInstallation(t, `      base_url: "UPSTREAM"
      allowed_models: [gpt-4o-mini, gpt-4o, gpt-4o-2024-08-06]
    openai-eu:
      enabled: true
      secret_name: openai-api-key
      base_url: "UPSTREAM"
      allowed_models: [gpt-4o-mini]`)
	const good = "{input_per_1m: 2.50, output_per_1m: 10.00}"
	broken := `version: "1"
revision: "acme-1"
currency: USD
providers:
  openai:
    models:
      gpt-4o-mini: {input_per_1m: 0.15, output_per_1m: 0.60}
      gpt-4o: ` + good + `
      gpt-4o-2024-08-06: {input: 2.50, output: 10.00}
  openai-eu:
    gpt-4o-mini: ` + good + "\n"
	in.write(in.priceFile, broken)

	const dated, eu = "providers.openai.models.gpt-4o-2024-08-06", "providers.openai-eu"
	in.contains("talon validate", in.must("validate"), "gpt-4o-2024-08-06 (openai) has no price", "provider openai-eu has no model with a price", "Correct "+dated)
	stop := in.serve()
	in.served("openai", "gpt-4o-mini")
	in.served("openai", "gpt-4o")
	in.contains("the refusal", in.refused("openai", "gpt-4o-2024-08-06"), "corrects "+dated+" there, which states no price")
	in.contains("the refusal", in.refused("openai-eu", "gpt-4o-mini"), "corrects "+eu+" there, which states no price")

	// ---- the update adds other models and leaves these to the operator ----
	in.contains("the update", in.must("costs", "pricing", "update"), dated, eu)
	updated := in.read(in.priceFile)
	in.contains("the updated file", updated, "gpt-4o-2024-08-06: {input: 2.50, output: 10.00}")
	stop()
	stop = in.serve()
	in.refused("openai", "gpt-4o-2024-08-06")
	in.refused("openai-eu", "gpt-4o-mini")

	// ---- the repair ----
	fixed := strings.Replace(broken, "{input: 2.50, output: 10.00}", good, 1)
	fixed = strings.Replace(fixed, "  openai-eu:\n    gpt-4o-mini:", "  openai-eu:\n    models:\n      gpt-4o-mini:", 1)
	in.write(in.priceFile, strings.Replace(fixed, "acme-1", "acme-2", 1))
	in.refused("openai", "gpt-4o-2024-08-06") // prices are read at start
	stop()
	defer in.serve()()
	in.served("openai", "gpt-4o-2024-08-06")
	in.served("openai-eu", "gpt-4o-mini")

	today := time.Now().UTC().Format("2006-01-02")
	out, stderr, code := RunTalon(t, in.dir, nil, "costs", "receipt", "--agent", "support", "--from", today, "--to", today, "--json")
	var receipt struct {
		Total   *float64 `json:"total"`
		Pricing []struct {
			Revision string `json:"revision"`
		} `json:"pricing"`
	}
	if err := json.Unmarshal([]byte(out), &receipt); err != nil || code != 0 {
		t.Fatalf("costs receipt: %d %v\n%s", code, err, stderr)
	}
	// 20 input and 10 output tokens each: one call at 0.15 / 0.60, three at 2.50 / 10.00.
	const want = (20*0.15+10*0.60)/1e6 + 3*(20*2.50+10*10.00)/1e6
	if receipt.Total == nil || *receipt.Total < want-1e-9 || *receipt.Total > want+1e-9 {
		t.Fatalf("the receipt must hold the cost of the four served calls, %.8f:\n%s", want, out)
	}
	in.contains("the receipt", out, `"acme-2"`)
	export := filepath.Join(in.dir, "signed.json")
	in.must("audit", "export", "--format", "signed-json", "--output", export)
	in.contains("the exported records", in.read(export), `"acme-2"`)
	in.must("audit", "verify", "--file", export)
	in.contains("costs pricing", in.must("costs", "pricing"), "acme-2", "loaded_matches_file")
}

// TestE2E_PriceList_EveryCommandUsesTheServedFile (#760): with a default_policy in
// a folder and no agents_dir, talon serve reads the price list next to that
// policy. The command that changes the list, the ones that show it, validate,
// the Console and the recorded start all mean the same file, not the one in the
// directory they are run from.
func TestE2E_PriceList_EveryCommandUsesTheServedFile(t *testing.T) {
	server := testutil.NewOpenAICompatibleServer("served", 10, 20)
	defer server.Close()
	env := map[string]string{"OPENAI_API_KEY": "test-key", "OPENAI_BASE_URL": strings.TrimSuffix(server.URL, "/")}
	in := &priceInstallation{T: t, dir: t.TempDir()}
	in.cfgPath = filepath.Join(in.dir, "talon.config.yaml")
	in.must("init", "--scaffold", "--name", "root-agent")
	root := filepath.Join(in.dir, "pricing", "models.yaml")
	served := filepath.Join(in.dir, "policies", "pricing", "models.yaml")
	policy := in.read(filepath.Join(in.dir, "agent.talon.yaml"))
	in.write(filepath.Join(in.dir, "policies", "agent.talon.yaml"), strings.ReplaceAll(policy, "root-agent", "served-agent"))
	in.write(filepath.Join(in.dir, "agent.talon.yaml"), "agent: {name: \"\"}\n") // not valid
	in.write(in.cfgPath, "default_policy: policies/agent.talon.yaml\nllm:\n  pricing_file: pricing/models.yaml\n")
	const rootList = "revision: \"root-1\"\ncurrency: EUR\nproviders:\n  openai: {models: {gpt-4o-mini: {input_per_1m: 9, output_per_1m: 9}}}\n"
	in.write(root, rootList)
	in.write(served, "revision: \"served-1\"\ncurrency: USD\nproviders:\n  openai: {models: {gpt-4o-mini: {input_per_1m: 1, output_per_1m: 2}}}\n")

	// ---- validated ----
	in.contains("talon validate", in.must("validate"), "policies/agent.talon.yaml", "policies/pricing/models.yaml")
	if out, code := in.talon("validate", "-f", "agent.talon.yaml"); code == 0 {
		t.Fatalf("a file named with -f is the one that is validated:\n%s", out)
	}

	// ---- changed and displayed ----
	type status struct {
		OnDisk         pricing.Provenance  `json:"on_disk"`
		LastActivation *pricing.Provenance `json:"last_activation"`
		State          string              `json:"state"`
	}
	shown := func() (st status) {
		t.Helper()
		out, stderr, code := RunTalon(t, in.dir, nil, "costs", "pricing", "--json")
		if err := json.Unmarshal([]byte(out), &st); err != nil || code != 0 {
			t.Fatalf("costs pricing: %d %v\n%s%s", code, err, out, stderr)
		}
		return st
	}
	if st := shown(); st.OnDisk.Revision != "served-1" || st.OnDisk.Currency != "USD" {
		t.Fatalf("costs pricing shows another list: %+v", st.OnDisk)
	}
	in.contains("the update", in.must("costs", "pricing", "update"), "policies/pricing/models.yaml")
	if in.read(root) != rootList {
		t.Fatal("the update changed the list in the working directory")
	}
	list, err := pricing.Load(served)
	if err != nil {
		t.Fatal(err)
	}
	if _, known, _ := list.Rates("openai", "gpt-4o"); !known || list.Revision == "served-1" {
		t.Fatalf("the update did not change the list that is served (revision %s)", list.Revision)
	}
	rep, raw := runDoctor(t, in.dir, nil)
	if status, message, _, ok := rep.check("price_list"); !ok || status != "pass" || !strings.Contains(message, "policies/pricing/models.yaml (revision "+list.Revision) {
		t.Fatalf("doctor reads another list: %s %q\n%s", status, message, raw)
	}

	// ---- activated ----
	port := freePort(t)
	stop := startServeWithEnv(t, in.dir, port, env)
	defer stop()
	st := shown()
	if st.LastActivation == nil || st.LastActivation.Digest != list.Provenance().Digest || st.LastActivation.Currency != "USD" || st.State != "loaded_matches_file" {
		t.Fatalf("talon serve loaded another list than the commands show: %+v", st)
	}
	ov := in.overview()
	for _, d := range ov.Readiness.Dimensions {
		if d.Key == console.DimModelPrices && (d.State != console.ReadyOK || !strings.Contains(d.Reason, "policies/pricing/models.yaml (revision "+list.Revision+")")) {
			t.Fatalf("the Console reads another list: %s %s", d.State, d.Reason)
		}
	}
	out, stderr, code := RunTalon(t, in.dir, env, "run", "--policy", "policies/agent.talon.yaml", "hello")
	if code != 0 {
		t.Fatalf("talon run: %d\n%s\n%s", code, out, stderr)
	}
	today := time.Now().UTC().Format("2006-01-02")
	in.contains("the receipt", in.must("costs", "receipt", "--agent", "served-agent", "--from", today, "--to", today, "--json"), `"USD": 0.0000`, list.Revision)
}

// TestE2E_PriceList_TwoWorkspacesOfOneProvider (#760): two arrangements with
// Anthropic, such as zero data retention and thirty days, are two workspaces, so
// two gateway providers with one address and a key each. One line per provider
// prices both like anthropic. The route with a model list answers for the models
// outside it with its rule, whether or not they have a price; a request without a
// model is told that it has none. A new price opens a model only on the route
// without a list, and the update says so.
func TestE2E_PriceList_TwoWorkspacesOfOneProvider(t *testing.T) {
	const route = `
    anthropic-%[1]s:
      enabled: true
      api_family: anthropic
      secret_name: anthropic-%[1]s-key
      base_url: "UPSTREAM"%[2]s`
	in := newPriceInstallation(t, `      base_url: "UPSTREAM"
      allowed_models: [gpt-4o-mini]`+fmt.Sprintf(route, "zdr", "\n      allowed_models: [claude-opus-5-5]")+fmt.Sprintf(route, "30d", ""))
	for _, provider := range []string{"anthropic-zdr", "anthropic-30d"} {
		in.must("secrets", "set", provider+"-key", "sk-fixture-"+provider)
	}

	// ---- the two lines on their own are not a price list ----
	const lines = "  anthropic-zdr: { inherit: anthropic }\n  anthropic-30d: { inherit: anthropic }\n"
	in.write(in.priceFile, "revision: \"acme-0\"\nproviders:\n"+lines)
	rep, raw := runDoctor(t, in.dir, nil)
	if status, message, _, ok := rep.check("price_list"); !ok || status != "fail" || !strings.Contains(message, "talon serve would ignore the file") {
		t.Fatalf("doctor must fail on a list that is not used: %s %q\n%s", status, message, raw)
	}

	// ---- an older list: Opus 5.6 has no price yet ----
	const older = `revision: "acme-1"
providers:
  openai:
    models:
      gpt-4o-mini: { input_per_1m: 0.15, output_per_1m: 0.60 }
  anthropic:
    models:
      claude-opus-5-5: { input_per_1m: 5, output_per_1m: 25 }
`
	in.write(in.priceFile, older+lines)
	if out := in.must("validate"); strings.Contains(out, "price") {
		t.Fatalf("both routes are priced like anthropic:\n%s", out)
	}
	stop := in.serve()
	in.message("anthropic-zdr", "/v1/messages", "claude-opus-5-5", http.StatusOK, "")
	in.message("anthropic-30d", "/v1/messages", "claude-opus-5-5", http.StatusOK, "")
	in.message("anthropic-30d", "/v1/messages", "claude-opus-5-6", http.StatusForbidden, "pricing_unavailable")
	outside := func() {
		t.Helper()
		for _, model := range []string{"claude-opus-5-6", "opus", "claude-fable-5-2"} {
			in.message("anthropic-zdr", "/v1/messages", model, http.StatusForbidden, "model_not_allowed")
		}
		for _, endpoint := range []string{"/v1/messages", "/v1/messages/batches"} {
			for _, provider := range []string{"anthropic-zdr", "anthropic-30d"} {
				in.message(provider, endpoint, "", http.StatusBadRequest, "model_required_for_policy_evaluation")
			}
		}
	}
	outside()
	refused := why(in.overview(), "requests_refused_no_price")
	in.contains("the Console", refused, "support: 1 request refused today for a missing price", "claude-opus-5-6 on provider anthropic-30d")

	// ---- the new prices ----
	in.contains("the update", in.must("costs", "pricing", "update"), "claude-opus-5-6", "No allowed_models for anthropic-30d: a use case without a model list of its own can call every model that has a price there.")
	stop()
	defer in.serve()()
	in.message("anthropic-30d", "/v1/messages", "claude-opus-5-6", http.StatusOK, "")
	outside() // the same answers with the price
}

// message sends one request to an Anthropic-shaped provider and checks the
// answer. model "" leaves it out. Only a request that is answered 200 may reach
// the provider, and it carries the key of that route.
func (in *priceInstallation) message(provider, endpoint, model string, wantStatus int, wantType string) {
	in.Helper()
	body := `{"max_tokens":32,"messages":[{"role":"user","content":"hello"}]}`
	if strings.HasSuffix(endpoint, "/batches") {
		body = `{"requests":[{"custom_id":"a","params":{"model":"claude-opus-5-5","max_tokens":32,"messages":[{"role":"user","content":"hello"}]}}]}`
	}
	if model != "" {
		body = `{"model":"` + model + `",` + body[1:]
	}
	wantCalls := in.calls.Load()
	if wantStatus == http.StatusOK {
		wantCalls++
	}
	status, answer := in.post(provider+endpoint, body)
	var got struct {
		Error struct {
			Type string `json:"type"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(answer), &got); err != nil {
		in.Fatalf("%q at %s%s: %v: %s", model, provider, endpoint, err, answer)
	}
	if calls := in.calls.Load(); status != wantStatus || got.Error.Type != wantType || calls != wantCalls {
		in.Fatalf("%q at %s%s: want %d %q and %d calls of the provider, got %d %q and %d: %s", model, provider, endpoint, wantStatus, wantType, wantCalls, status, got.Error.Type, calls, answer)
	}
	if key := in.apiKey.Load(); wantStatus == http.StatusOK && key != "sk-fixture-"+provider {
		in.Fatalf("a request to %s reached the provider with another key", provider)
	}
}
