//go:build e2e

package e2e

import (
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// Accepted-but-unenforced settings (#714, #715): talon validate and talon
// serve warn when a file sets tool_policies / tool_governance (agent) or
// response_scanning / network_interception (gateway), and say nothing
// otherwise. Exit codes and startup are the same either way.

const (
	unenforcedAgentYAML = "agent:\n  name: support\n  version: \"1.0.0\"\npolicies:\n  cost_limits:\n    daily: 10\n"
	unenforcedAgentKeys = "tool_policies:\n  _default:\n    argument_default: redact\n    result: redact\ntool_governance:\n  send_email:\n    on_duplicate: fail\n"
	unenforcedGateway   = "gateway:\n  enabled: true\n  providers:\n    openai:\n      enabled: true\n      secret_name: openai-api-key\n      base_url: https://api.openai.com\n"
	unenforcedGwKeys    = "  response_scanning:\n    enabled: false\n  network_interception:\n    enabled: false\n"
	unenforcedMarker    = "accepted and has no effect (deprecated)"
)

func writeUnenforcedFixture(t *testing.T, withKeys bool) string {
	t.Helper()
	dir := t.TempDir()
	agent, gw := unenforcedAgentYAML, unenforcedGateway
	if withKeys {
		agent, gw = agent+unenforcedAgentKeys, gw+unenforcedGwKeys
	}
	if err := os.WriteFile(filepath.Join(dir, "agent.talon.yaml"), []byte(agent), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "talon.config.yaml"), []byte(gw), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestE2E_Validate_WarnsUnenforcedSettings(t *testing.T) {
	t.Run("not set: no warning", func(t *testing.T) {
		dir := writeUnenforcedFixture(t, false)
		stdout, stderr, code := RunTalon(t, dir, nil, "validate", "--file", "agent.talon.yaml")
		if code != 0 || !strings.Contains(stdout, "Policy valid") {
			t.Fatalf("validate exited %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
		}
		if strings.Contains(stderr, unenforcedMarker) {
			t.Fatalf("unexpected warning:\n%s", stderr)
		}
	})
	t.Run("set: one warning per file, exit 0", func(t *testing.T) {
		dir := writeUnenforcedFixture(t, true)
		stdout, stderr, code := RunTalon(t, dir, nil, "validate", "--file", "agent.talon.yaml")
		if code != 0 || !strings.Contains(stdout, "Policy valid") {
			t.Fatalf("validate exited %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
		}
		for _, want := range []string{
			"⚠ agent.talon.yaml: tool_policies, tool_governance: " + unenforcedMarker,
			"⚠ talon.config.yaml: gateway.response_scanning, gateway.network_interception: " + unenforcedMarker,
		} {
			if strings.Count(stderr, want) != 1 {
				t.Errorf("want exactly one %q in stderr:\n%s", want, stderr)
			}
		}
	})
	t.Run("directory mode: only the file that sets a key", func(t *testing.T) {
		dir := writeUnenforcedFixture(t, false)
		for name, extra := range map[string]string{"support": unenforcedAgentKeys, "coding": ""} {
			sub := filepath.Join(dir, "agents", name)
			if err := os.MkdirAll(sub, 0o700); err != nil {
				t.Fatal(err)
			}
			body := strings.Replace(unenforcedAgentYAML, "name: support", "name: "+name, 1) + extra
			if err := os.WriteFile(filepath.Join(sub, "agent.talon.yaml"), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		stdout, stderr, code := RunTalon(t, dir, nil, "validate", "--dir", "agents")
		if code != 0 || !strings.Contains(stdout, "2 agent(s) valid") {
			t.Fatalf("validate --dir exited %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
		}
		if strings.Count(stderr, unenforcedMarker) != 1 || !strings.Contains(stderr, filepath.Join("agents", "support", "agent.talon.yaml")+": tool_policies") {
			t.Fatalf("want one warning naming agents/support:\n%s", stderr)
		}
	})
}

func TestE2E_Serve_WarnsUnenforcedSettingsAtStart(t *testing.T) {
	for _, withKeys := range []bool{false, true} {
		dir := writeUnenforcedFixture(t, withKeys)
		stop := startServeWithEnv(t, dir, freePort(t), nil) // healthy start either way
		stop()
		logs, err := os.ReadFile(filepath.Join(dir, "serve.log"))
		if err != nil {
			t.Fatal(err)
		}
		got := strings.Count(string(logs), unenforcedMarker)
		want := 0
		if withKeys {
			// One for the use case, one for the gateway config.
			want = 2
			for _, k := range []string{"tool_policies, tool_governance:", "gateway.response_scanning, gateway.network_interception:"} {
				if !strings.Contains(string(logs), k) {
					t.Errorf("serve log lacks %q", k)
				}
			}
		}
		if got != want {
			t.Fatalf("keys=%v: %d warnings, want %d; log:\n%s", withKeys, got, want, logs)
		}
	}
}

// The prompt-logging keys of the organization policy (#765): log_prompts,
// log_responses and log_response_preview_chars are warned about like the keys
// above, by presence, and change nothing. Starter packs wrote log_prompts:
// true, which read as "prompts are stored" while the gateway stores none.

const (
	loggingKeysOn  = "  organization_policy:\n    log_prompts: true\n    log_responses: true\n    log_response_preview_chars: 200\n"
	loggingKeysOff = "  organization_policy:\n    log_prompts: false\n    log_responses: false\n"
	loggingWarning = "gateway.organization_policy.log_prompts, gateway.organization_policy.log_responses"
)

// writeLoggingFixture is the fixture above with the given keys in the gateway
// block. Its provider is a local stand-in: talon doctor probes the address.
func writeLoggingFixture(t *testing.T, keys string) string {
	t.Helper()
	provider := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(provider.Close)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "agent.talon.yaml"), []byte(unenforcedAgentYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	gw := strings.Replace(unenforcedGateway, "https://api.openai.com", provider.URL, 1)
	if gw == unenforcedGateway {
		t.Fatal("the fixture names no provider address to replace")
	}
	if err := os.WriteFile(filepath.Join(dir, "talon.config.yaml"), []byte(gw+keys), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestE2E_Validate_WarnsPromptLoggingKeys(t *testing.T) {
	for _, c := range []struct {
		name, keys string
		warns      bool
	}{
		{"set to true", loggingKeysOn, true},
		{"set to false", loggingKeysOff, true},
		{"not set", "  organization_policy:\n    defaults:\n      pii_action: warn\n", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := writeLoggingFixture(t, c.keys)
			stdout, stderr, code := RunTalon(t, dir, nil, "validate", "--file", "agent.talon.yaml")
			if code != 0 || !strings.Contains(stdout, "Policy valid") {
				t.Fatalf("validate exited %d: the keys keep loading\nstdout: %s\nstderr: %s", code, stdout, stderr)
			}
			got := strings.Count(stderr, unenforcedMarker)
			if !c.warns {
				if got != 0 {
					t.Fatalf("unexpected warning:\n%s", stderr)
				}
				return
			}
			if got != 1 || !strings.Contains(stderr, "⚠ talon.config.yaml: "+loggingWarning) ||
				!strings.Contains(stderr, "gateway evidence holds no prompt or response text, whatever these keys say") ||
				!strings.Contains(stderr, "the optional semantic cache (cache.enabled) can store response text") ||
				!strings.Contains(stderr, "a native run stores its prompt only with audit.include_prompts") ||
				strings.Contains(stderr, "stores no prompt or response text") ||
				!strings.Contains(stderr, "LIMITATIONS.md §2") {
				t.Fatalf("want one warning naming the keys, what applies and the section:\n%s", stderr)
			}

			// talon doctor reports the same line once, as a warning.
			r, _ := runDoctor(t, dir, nil)
			status, message, _, ok := r.check("gateway_settings_enforced")
			if !ok || status != "warn" || !strings.Contains(message, loggingWarning) {
				t.Errorf("doctor gateway_settings_enforced: %v %s %q", ok, status, message)
			}
		})
	}
}

// With the three keys set to log, a gateway request is answered as before and
// neither its prompt nor the provider's answer is in any file Talon wrote:
// the keys are warned about, not enforced.
func TestE2E_PromptLoggingKeys_StoreNothing(t *testing.T) {
	const (
		promptText = "PROMPT-TEXT-765 the quarterly forecast for the zebra crossing project"
		answerText = "ANSWER-TEXT-765 violet harbour at dawn"
	)
	var asked atomic.Int64
	var sawPrompt atomic.Bool
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			return
		}
		body, _ := io.ReadAll(r.Body)
		asked.Add(1)
		sawPrompt.Store(bytes.Contains(body, []byte(promptText)))
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"id":"chatcmpl-1","object":"chat.completion","model":"gpt-5.4-mini","choices":[{"index":0,"message":{"role":"assistant","content":%q},"finish_reason":"stop"}],"usage":{"prompt_tokens":12,"completion_tokens":7,"total_tokens":19}}`, answerText)
	}))
	defer provider.Close()

	dir := t.TempDir()
	cfg := "agents_dir: ./agents\ngateway:\n  enabled: true\n  providers:\n    openai:\n      enabled: true\n      secret_name: openai-api-key\n      base_url: " + provider.URL + "\n" + loggingKeysOn
	if err := os.WriteFile(filepath.Join(dir, "talon.config.yaml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	correctnessPriceList(t, dir, nil)
	cmd := talonCmd(t, dir)
	cmd("secrets", "set", "openai-api-key", "provider-key-of-openai")
	key := useCaseKeyRe.FindString(cmd("agents", "add", "support-app", "--owner", "support-engineering", "--description", "Customer support assistant"))
	if key == "" {
		t.Fatal("agents add printed no key")
	}

	port := freePort(t)
	stop := startServe(t, dir, port)
	req, _ := http.NewRequest(http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d/v1/proxy/openai/v1/chat/completions", port),
		strings.NewReader(fmt.Sprintf(`{"model":"gpt-5.4-mini","messages":[{"role":"user","content":%q}]}`, promptText)))
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		stop()
		t.Fatal(err)
	}
	answer, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	stop() // the store is closed and its journal written back before the files are read

	if resp.StatusCode != http.StatusOK || !strings.Contains(string(answer), answerText) {
		t.Fatalf("the request is answered as without the keys: HTTP %d %s", resp.StatusCode, answer)
	}
	if asked.Load() != 1 || !sawPrompt.Load() {
		t.Fatalf("the provider was asked %d time(s), with the prompt: %v; want once, with it", asked.Load(), sawPrompt.Load())
	}

	// Every file under the installation, the store and the serve log
	// included. The use case's name is in a record, so the files are
	// readable as text and the search below can find what is there.
	var files, withName int
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		files++
		rel, _ := filepath.Rel(dir, path)
		if bytes.Contains(raw, []byte("support-app")) && !strings.HasSuffix(rel, ".yaml") && rel != "serve.log" {
			withName++
		}
		for what, text := range map[string]string{"prompt": promptText, "answer": answerText} {
			if bytes.Contains(raw, []byte(text)) {
				t.Errorf("%s holds the %s text", rel, what)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if withName == 0 {
		t.Fatalf("no stored file names the use case (%d files read): the search proves nothing", files)
	}
	t.Logf("log_prompts: true, log_responses: true, log_response_preview_chars: 200 → HTTP %d, provider asked %d time, %d files read, prompt and answer text in none", resp.StatusCode, asked.Load(), files)

	logs, err := os.ReadFile(filepath.Join(dir, "serve.log"))
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(logs), unenforcedMarker); n != 1 || !strings.Contains(string(logs), "gateway.organization_policy.log_response_preview_chars") {
		t.Errorf("serve warned %d time(s) about the keys, want once naming all three; log:\n%s", n, logs)
	}
}

// What the keys do not decide either: the optional semantic cache. With
// cache.enabled (off unless the file turns it on) an eligible answer is kept
// in cache.db and answers the same request again without the provider, also
// when the file says log_responses: false. Gateway evidence holds neither
// the prompt nor the answer. So "no prompt or response text" is a statement
// about evidence, not about everything a gateway process writes (#765).
func TestE2E_SemanticCache_KeepsResponseTextEvidenceHoldsNone(t *testing.T) {
	const (
		promptText = "PROMPT-MARKER-765C what is the opening time of the heron gallery"
		answerText = "ANSWER-MARKER-765C-7f3a9d the heron gallery opens at nine"
	)
	var asked atomic.Int64
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			return
		}
		_, _ = io.Copy(io.Discard, r.Body)
		asked.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"id":"chatcmpl-1","object":"chat.completion","model":"gpt-5.4-mini","choices":[{"index":0,"message":{"role":"assistant","content":%q},"finish_reason":"stop"}],"usage":{"prompt_tokens":12,"completion_tokens":9,"total_tokens":21}}`, answerText)
	}))
	defer provider.Close()

	dir := t.TempDir()
	cfg := "agents_dir: ./agents\ncache:\n  enabled: true\ngateway:\n  enabled: true\n  providers:\n    openai:\n      enabled: true\n      secret_name: openai-api-key\n      base_url: " + provider.URL + "\n" + loggingKeysOff
	if err := os.WriteFile(filepath.Join(dir, "talon.config.yaml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	correctnessPriceList(t, dir, nil)
	cmd := talonCmd(t, dir)
	cmd("secrets", "set", "openai-api-key", "provider-key-of-openai")
	key := useCaseKeyRe.FindString(cmd("agents", "add", "support-app", "--owner", "support-engineering", "--description", "Customer support assistant"))
	if key == "" {
		t.Fatal("agents add printed no key")
	}

	port := freePort(t)
	stop := startServe(t, dir, port)
	ask := func() (int, string) {
		req, _ := http.NewRequest(http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d/v1/proxy/openai/v1/chat/completions", port),
			strings.NewReader(fmt.Sprintf(`{"model":"gpt-5.4-mini","messages":[{"role":"user","content":%q}]}`, promptText)))
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			stop()
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, string(body)
	}
	firstStatus, first := ask()
	afterFirst := asked.Load()
	secondStatus, second := ask()
	afterSecond := asked.Load()
	stop() // the stores are closed and their journals written back before the files are read

	if firstStatus != http.StatusOK || !strings.Contains(first, answerText) || afterFirst != 1 {
		t.Fatalf("first request: HTTP %d, provider asked %d time(s), body %s", firstStatus, afterFirst, first)
	}
	// The hit: the same answer, and the provider was not asked again.
	if secondStatus != http.StatusOK || !strings.Contains(second, answerText) || afterSecond != 1 {
		t.Fatalf("second request: HTTP %d, provider asked %d time(s) in all (want 1: answered from the cache), body %s", secondStatus, afterSecond, second)
	}

	// At rest: the answer is in cache.db and in no other file; the prompt is
	// in none as written. Evidence names the use case, so it is readable as
	// text and the search can find what is there.
	var answerIn, promptIn []string
	var evidenceNamesUseCase, cacheHasPromptWords bool
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, path)
		if bytes.Contains(raw, []byte(answerText)) {
			answerIn = append(answerIn, rel)
		}
		if bytes.Contains(raw, []byte(promptText)) {
			promptIn = append(promptIn, rel)
		}
		if strings.HasPrefix(rel, "evidence.db") && bytes.Contains(raw, []byte("support-app")) {
			evidenceNamesUseCase = true
		}
		if strings.HasPrefix(rel, "cache.db") && bytes.Contains(raw, []byte(`"heron"`)) && bytes.Contains(raw, []byte(`"gallery"`)) {
			cacheHasPromptWords = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !evidenceNamesUseCase {
		t.Fatal("evidence.db does not name the use case: the search proves nothing")
	}
	if len(answerIn) == 0 {
		t.Fatal("the answer is in no file: nothing was inserted into the cache")
	}
	for _, rel := range answerIn {
		if !strings.HasPrefix(rel, "cache.db") {
			t.Errorf("%s holds the answer text; only the cache may", rel)
		}
	}
	if len(promptIn) != 0 {
		t.Errorf("the prompt as written is in %v; the cache keeps its words as a term vector, not the text", promptIn)
	}
	if !cacheHasPromptWords {
		t.Error("cache.db does not hold the prompt's words: the documented term vector is not what is stored")
	}

	stats, stderr, code := RunTalon(t, dir, nil, "cache", "stats")
	if code != 0 || !strings.Contains(stats, "default: 1 entries") {
		t.Errorf("talon cache stats (exit %d) does not show the one entry:\n%s\n%s", code, stats, stderr)
	}
	t.Logf("cache.enabled: true with log_prompts/log_responses: false → two requests, provider asked %d time; answer text at rest in %v only; prompt text in no file, its words in cache.db; evidence.db holds neither", afterSecond, answerIn)
}

// The preceding stable release loads a file with the keys and says nothing
// about them: the warning is new, the loading is not.
func TestE2E_PromptLoggingKeys_PreviousStableLoadsThemSilently(t *testing.T) {
	prev := os.Getenv("TALON_PREVIOUS_STABLE_BINARY")
	if prev == "" {
		t.Skip("TALON_PREVIOUS_STABLE_BINARY is not set: the comparison with the preceding stable release was NOT RUN")
	}
	current := binaryPath
	defer func() { binaryPath = current }()
	for _, keys := range []string{loggingKeysOn, loggingKeysOff} {
		dir := writeLoggingFixture(t, keys+unenforcedGwKeys)
		binaryPath = prev
		stdout, stderr, code := RunTalon(t, dir, nil, "validate", "--file", "agent.talon.yaml")
		if code != 0 || !strings.Contains(stdout, "Policy valid") {
			t.Fatalf("previous stable: validate exited %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
		}
		// It warns about the two #715 keys (since v1.18.4), not the logging keys.
		if strings.Count(stderr, unenforcedMarker) != 1 || !strings.Contains(stderr, "gateway.response_scanning, gateway.network_interception: "+unenforcedMarker) || strings.Contains(stderr, "log_prompts") {
			t.Fatalf("previous stable: want the #715 warning alone:\n%s", stderr)
		}
		binaryPath = current
		_, stderr, code = RunTalon(t, dir, nil, "validate", "--file", "agent.talon.yaml")
		if code != 0 || strings.Count(stderr, unenforcedMarker) != 1 ||
			!strings.Contains(stderr, "gateway.response_scanning, gateway.network_interception, "+loggingWarning) || !strings.Contains(stderr, "LIMITATIONS.md §6 and §2") {
			t.Fatalf("this build: want one warning naming the #715 keys and the logging keys (exit %d):\n%s", code, stderr)
		}
	}
}
