//go:build e2e

package e2e

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dativo-io/talon/internal/modelgov/modelgovtest"
)

// Prompts the destination decision refuses do not suspend the use case (#432
// review). The company sends personal data only to ollama and the use case
// routes every tier to gpt-4o, with no rate_limits in its policy: five tier 1
// prompts over the run API are refused, 403 each and nothing sent, as runs
// and as dry runs. The tier 0 prompt after them is sent, once. Counted as
// denials, the five opened the circuit serve builds for every use case (five
// denials in a minute), and the tier 0 prompt got 403 circuit_open, while the
// same prompt through the gateway got its answer.
func TestE2E_NativeRun_RefusedDestinationsDoNotSuspendTheUseCase(t *testing.T) {
	const refusal = "egress_tier_destination_disallowed"
	personalStaysLocal := map[string]any{"egress": map[string]any{
		"default_action": "allow",
		"rules":          []any{map[string]any{"tier": modelgovtest.Tier, "allowed_providers": []string{modelgovtest.Ollama}}},
	}}
	for _, five := range []struct {
		name   string
		dryRun bool
	}{{name: "runs"}, {name: "dry runs", dryRun: true}} {
		t.Run("five refused "+five.name, func(t *testing.T) {
			f := newTwoPaths(t, "", modelgovtest.OpenAIModel, personalStaysLocal, nil)
			port := freePort(t)
			stop := startServeWithEnv(t, f.dir, port, f.env, "--gateway", "--gateway-config", filepath.Join(f.dir, "talon.config.yaml"))
			defer stop()
			post := func(path, header, key, body string) (int, string) {
				t.Helper()
				req, err := http.NewRequest(http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d%s", port, path), bytes.NewReader([]byte(body)))
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set(header, key)
				req.Header.Set("Content-Type", "application/json")
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				answer, _ := io.ReadAll(resp.Body)
				return resp.StatusCode, strings.TrimSpace(string(answer))
			}
			run := func(prompt string, dryRun bool) (int, string) {
				t.Helper()
				return post("/v1/agents/run", "X-Talon-Admin-Key", twoPathsAdminKey,
					fmt.Sprintf(`{"agent_name":%q,"prompt":%q,"dry_run":%t}`, twoPathsAgent, prompt, dryRun))
			}

			f.count(outcome{})
			for i := 1; i <= 5; i++ {
				if status, answer := run(modelgovtest.Prompt, five.dryRun); status != http.StatusForbidden || !strings.Contains(answer, refusal) {
					t.Fatalf("tier %d prompt %d: HTTP %d, want 403 %s:\n%s", modelgovtest.Tier, i, status, refusal, answer)
				}
			}
			if sent := f.count(outcome{}); sent.openAI != 0 || sent.ollama != 0 {
				t.Fatalf("the five refused prompts reached a provider: openai=%d ollama=%d", sent.openAI, sent.ollama)
			}

			status, answer := run(harmless, false)
			if status != http.StatusOK {
				t.Errorf("the tier 0 prompt after five refused ones: HTTP %d, want it sent:\n%s", status, answer)
			}
			if sent := f.count(outcome{}); sent.openAI != 1 || sent.ollama != 0 {
				t.Errorf("the tier 0 prompt must be sent once to openai: openai=%d ollama=%d", sent.openAI, sent.ollama)
			}
			// A sixth refusal is still the destination's, not the circuit's.
			if status, answer := run(modelgovtest.Prompt, five.dryRun); status != http.StatusForbidden || !strings.Contains(answer, refusal) || strings.Contains(answer, "circuit_") {
				t.Errorf("a tier %d prompt after the sent one: HTTP %d, want 403 %s:\n%s", modelgovtest.Tier, status, refusal, answer)
			}

			// The same use case through the gateway: the tier 0 prompt is
			// answered there too, as it always was.
			status, answer = post("/v1/proxy/"+modelgovtest.OpenAI+"/v1/chat/completions", "Authorization", "Bearer "+f.key,
				fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":%q}]}`, modelgovtest.OpenAIModel, harmless))
			if status != http.StatusOK {
				t.Errorf("the tier 0 prompt through the gateway: HTTP %d:\n%s", status, answer)
			}
			if sent := f.count(outcome{}); sent.openAI != 1 || sent.ollama != 0 {
				t.Errorf("the gateway must send the tier 0 prompt once: openai=%d ollama=%d", sent.openAI, sent.ollama)
			}
		})
	}
}
