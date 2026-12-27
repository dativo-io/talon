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
)

// TestE2E_SovereigntyMode_HoldsForEveryNativeRun starts one confidential prompt
// in every way a native run can start: by hand, by a webhook, from a plan that
// a person executes and from one that serve dispatches. The routing policy
// keeps tier 2 data with a local provider, so the cloud model named first for
// that tier must not get a call.
func TestE2E_SovereigntyMode_HoldsForEveryNativeRun(t *testing.T) {
	const confidential = "Refund IBAN DE89370400440532013000, card 4111 1111 1111 1111"
	cloud := startCountingProvider(t)
	var local atomic.Int32
	ollama := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			local.Add(1)
		}
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"message": map[string]any{"role": "assistant", "content": "done"}, "done": true, "done_reason": "stop"})
	}))
	t.Cleanup(ollama.Close)

	dir := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("talon.config.yaml", "sovereignty:\n  mode: eu_preferred\nollama_base_url: "+ollama.URL+"\n")
	agent := func(more string) {
		write("agent.talon.yaml", fmt.Sprintf(`agent:
  name: %q
  version: "1.0.0"
policies:
  cost_limits: { per_request: 10.0, daily: 100.0, monthly: 1000.0 }
  model_routing:
    tier_0: { primary: "gpt-5.4-mini" }
    tier_1: { primary: "gpt-5.4-mini" }
    tier_2: { primary: "gpt-5.4-mini", fallback_chain: ["llama3:70b"] }
%s`, whAgent, more))
	}
	env := map[string]string{"TALON_ADMIN_KEY": whAdminKey, "OPENAI_API_KEY": "test-key", "OPENAI_BASE_URL": cloud.srv.URL}
	run := func(args ...string) string {
		t.Helper()
		stdout, stderr, code := RunTalon(t, dir, env, args...)
		if code != 0 {
			t.Fatalf("talon %s: %d\n%s%s", args[0], code, stdout, stderr)
		}
		return stdout
	}
	// staysLocal: start leads to one call to the local provider and none to the cloud.
	staysLocal := func(how string, start func()) {
		t.Helper()
		cloudBefore, localBefore := cloud.calls.Load(), local.Load()
		start()
		for deadline := time.Now().Add(20 * time.Second); cloud.calls.Load()+local.Load() == cloudBefore+localBefore && time.Now().Before(deadline); {
			time.Sleep(50 * time.Millisecond)
		}
		if c, l := cloud.calls.Load()-cloudBefore, local.Load()-localBefore; c != 0 || l != 1 {
			t.Errorf("%s: %d call(s) to the cloud provider and %d to the local one, want 0 and 1", how, c, l)
		}
	}

	agent("")
	staysLocal("talon run", func() { run("run", confidential) })

	agent(fmt.Sprintf(`triggers:
  webhooks:
    - { name: %q, source: zendesk, secret_name: %q, prompt_template: "Summarize: {{.payload.description}}" }
`, whName, whSecretName))
	run("secrets", "set", whSecretName, whSecret)
	port := freePort(t)
	stop := startServeWithEnv(t, dir, port, env)
	post := func(text string) {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"description": text})
		status, answer := webhookPost(t, fmt.Sprintf("http://127.0.0.1:%d", port), body, func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+whSecret) })
		if status != http.StatusOK {
			t.Fatalf("webhook: %d %s", status, answer)
		}
	}
	staysLocal("a webhook", func() { post(confidential) })
	before := cloud.calls.Load()
	post("The customer cannot log in")
	if n := cloud.calls.Load() - before; n != 1 {
		t.Errorf("a prompt without personal data reached the cloud provider %d time(s), want 1", n)
	}
	stop()

	agent("compliance:\n  human_oversight: always\n")
	approvedPlan := func() string {
		t.Helper()
		id := regexp.MustCompile(`plan_[a-z0-9-]+`).FindString(run("run", confidential))
		if id == "" {
			t.Fatal("the run left no plan to approve")
		}
		run("plan", "approve", id, "--reviewed-by", "ops@example.com")
		return id
	}
	id := approvedPlan()
	staysLocal("talon plan execute", func() { run("plan", "execute", id) })

	approvedPlan()
	port = freePort(t)
	staysLocal("a plan that serve dispatches", func() { stop = startServeWithEnv(t, dir, port, env) })
	stop()

	// The records say why the first model of the tier was passed over.
	list := run("audit", "list", "--limit", "1")
	if shown := run("audit", "show", regexp.MustCompile(`req_[a-z0-9-]+`).FindString(list)); !strings.Contains(shown, "confidential tier blocks cloud providers") {
		t.Errorf("the record of the dispatched plan does not name the refused provider:\n%s", shown)
	}
}
