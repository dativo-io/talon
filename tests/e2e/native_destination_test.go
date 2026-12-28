//go:build e2e

package e2e

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/modelgov/modelgovtest"
)

// twoPaths is one installation that both ways in use: one registered use
// case, two provider entries, each with a counting stand-in of its own, valid
// test keys, the bundled prices and ample budgets. Nothing here names a real
// provider or a real key.
type twoPaths struct {
	dir    string
	env    map[string]string
	key    string
	openAI atomic.Int64
	ollama atomic.Int64
}

const (
	twoPathsAgent    = "support"
	twoPathsAdminKey = "admin-key-of-the-two-paths-installation"
)

// newTwoPaths writes the installation. constraints is the body of
// gateway.organization_policy.constraints, policies are further keys of the
// use case's policies, and primary is the model native runs send every tier
// to. mode is llm.routing.data_sovereignty_mode; "" leaves it out.
func newTwoPaths(t *testing.T, mode, primary string, constraints, policies map[string]any) *twoPaths {
	t.Helper()
	f := &twoPaths{dir: t.TempDir(), key: "talon-key-for-the-support-use-case"}
	answer := func(calls *atomic.Int64, name string) string {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			_, _ = io.Copy(io.Discard, r.Body)
			w.Header().Set("Content-Type", "application/json")
			// Ollama's own API for a native run, Chat Completions otherwise.
			if strings.HasPrefix(r.URL.Path, "/api/") {
				_, _ = w.Write([]byte(`{"model":"m","message":{"role":"assistant","content":"hello from ` + name + `"},"done":true,"prompt_eval_count":5,"eval_count":2}`))
				return
			}
			_, _ = w.Write([]byte(chatAnswer(name)))
		}))
		t.Cleanup(server.Close)
		return server.URL
	}
	openAI, ollama := answer(&f.openAI, modelgovtest.OpenAI), answer(&f.ollama, modelgovtest.Ollama)
	f.env = map[string]string{
		"OPENAI_API_KEY": "openai-test-key", "OPENAI_BASE_URL": openAI, "TALON_OLLAMA_BASE_URL": ollama,
		"ANTHROPIC_API_KEY": "", "AZURE_OPENAI_KEY": "", "MISTRAL_API_KEY": "", "COHERE_API_KEY": "", "DASHSCOPE_API_KEY": "",
		"AWS_REGION": "", "GOOGLE_CLOUD_PROJECT": "",
		// With the gateway served, the run API is the operator's.
		"TALON_ADMIN_KEY": twoPathsAdminKey,
	}
	// init writes the bundled price list; the two files below replace the rest.
	initNative(t, f.dir, f.env, "openai", "global")

	routing := map[string]any{}
	if mode != "" {
		routing["data_sovereignty_mode"] = mode
	}
	f.write(t, "talon.config.yaml", map[string]any{
		"llm": map[string]any{
			"pricing_file": "pricing/models.yaml",
			"providers": map[string]any{
				modelgovtest.OpenAI: map[string]any{"type": "openai", "enabled": true, "config": map[string]any{"key_env": "OPENAI_API_KEY", "base_url": openAI}},
				modelgovtest.Ollama: map[string]any{"type": "ollama", "enabled": true, "config": map[string]any{"base_url": ollama}},
			},
			"routing": routing,
		},
		"gateway": map[string]any{
			"enabled":       true,
			"listen_prefix": "/v1/proxy",
			"providers": map[string]any{
				modelgovtest.OpenAI: map[string]any{"enabled": true, "secret_name": "openai-api-key", "base_url": openAI},
				modelgovtest.Ollama: map[string]any{"enabled": true, "base_url": ollama},
			},
			"organization_policy": map[string]any{
				"defaults":    map[string]any{"pii_action": "warn", "daily_cost": 1000, "monthly_cost": 10000},
				"constraints": constraints,
			},
		},
	})
	tier := map[string]any{"primary": primary, "location": "any"}
	agentPolicies := map[string]any{
		"cost_limits":         map[string]any{"per_request": 50, "daily": 1000, "monthly": 10000},
		"data_classification": map[string]any{"input_scan": true, "output_scan": false, "redact_input": false},
		"model_routing":       map[string]any{"tier_0": tier, "tier_1": tier, "tier_2": tier},
	}
	for k, v := range policies {
		agentPolicies[k] = v
	}
	f.write(t, "agent.talon.yaml", map[string]any{
		"agent":    map[string]any{"name": twoPathsAgent, "version": "1.0.0", "model_tier": 1, "key": map[string]any{"secret_name": twoPathsAgent + "-talon-key"}},
		"policies": agentPolicies,
	})
	for name, value := range map[string]string{"openai-api-key": "openai-test-key", twoPathsAgent + "-talon-key": f.key} {
		if _, errOut, code := RunTalon(t, f.dir, f.env, "secrets", "set", name, value); code != 0 {
			t.Fatalf("secrets set %s: %d\n%s", name, code, errOut)
		}
	}
	return f
}

func (f *twoPaths) write(t *testing.T, name string, content map[string]any) {
	t.Helper()
	raw, err := yaml.Marshal(content)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.dir, name), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

// outcome is what one way in did with one request, counted at the stand-ins.
type outcome struct {
	allowed        bool
	openAI, ollama int64
	reason         string // what the caller was told
	record         evidence.Evidence
}

func (o outcome) String() string {
	verdict := "REFUSED"
	if o.allowed {
		verdict = "ALLOWED"
	}
	return fmt.Sprintf("%s openai=%d ollama=%d record=%s reasons=%q told=%q", verdict, o.openAI, o.ollama, o.record.ID, o.record.PolicyDecision.Reasons, o.reason)
}

func (f *twoPaths) count(o outcome) outcome {
	o.openAI, o.ollama = f.openAI.Swap(0), f.ollama.Swap(0)
	return o
}

// native runs the use case with `talon run --no-memory`.
func (f *twoPaths) native(t *testing.T, args ...string) outcome {
	t.Helper()
	f.count(outcome{})
	out, errOut, code := RunTalon(t, f.dir, f.env, append([]string{"run", "--no-memory", "--agent", twoPathsAgent}, args...)...)
	if code != 0 {
		t.Fatalf("talon run: exit %d\n%s%s", code, out, errOut)
	}
	o := outcome{allowed: strings.Contains(out, "Policy check: ALLOWED")}
	if !o.allowed {
		if !strings.Contains(out, "Policy check: DENIED") {
			t.Fatalf("talon run said neither ALLOWED nor DENIED:\n%s%s", out, errOut)
		}
		_, o.reason, _ = strings.Cut(out, "Reason: ")
		o.reason = strings.TrimSpace(o.reason)
	}
	o = f.count(o)
	o.record = lastRecord(t, f.dir, f.env)
	return o
}

// served starts `talon serve` with the gateway and asks it twice, in one
// process: entry for model through Chat Completions of the HTTP gateway, and
// the use case through the run API, whose model the agent file's routing
// names. The stand-ins are counted after each request.
func (f *twoPaths) served(t *testing.T, entry, model string) (chat, api outcome) {
	t.Helper()
	f.count(outcome{})
	port := freePort(t)
	stop := startServeWithEnv(t, f.dir, port, f.env, "--gateway", "--gateway-config", filepath.Join(f.dir, "talon.config.yaml"))
	defer stop()
	post := func(path, header, key, body string) outcome {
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
		answer, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		o := outcome{allowed: resp.StatusCode == http.StatusOK}
		if !o.allowed {
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("%s: HTTP %d, want 200 or the 403 of a refused destination:\n%s", path, resp.StatusCode, answer)
			}
			o.reason = strings.TrimSpace(string(answer))
		}
		o = f.count(o)
		o.record = lastRecord(t, f.dir, f.env)
		return o
	}
	chat = post("/v1/proxy/"+entry+"/v1/chat/completions", "Authorization", "Bearer "+f.key,
		fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":%q}]}`, model, modelgovtest.Prompt))
	api = post("/v1/agents/run", "X-Talon-Admin-Key", twoPathsAdminKey,
		fmt.Sprintf(`{"agent_name":%q,"prompt":%q}`, twoPathsAgent, modelgovtest.Prompt))
	return chat, api
}

// check holds one way in to a row: the request reached exactly the entry it
// may reach, or no entry at all and for the row's reason. A refusal for any
// other reason (a dead provider, a missing key, a model without a price,
// another policy) fails here, because the reason is read from what the caller
// was told and from the signed record.
func (o outcome) check(t *testing.T, path string, c modelgovtest.Case) {
	t.Helper()
	if o.record.Classification.InputTier != modelgovtest.Tier {
		t.Errorf("%s: the prompt was classified tier %d, the fixture needs tier %d", path, o.record.Classification.InputTier, modelgovtest.Tier)
	}
	wantOpenAI, wantOllama := int64(0), int64(0)
	if c.Allowed {
		if c.Entry == modelgovtest.OpenAI {
			wantOpenAI = 1
		} else {
			wantOllama = 1
		}
	}
	if o.allowed != c.Allowed || o.openAI != wantOpenAI || o.ollama != wantOllama {
		t.Errorf("%s: %s\n\twant allowed=%t openai=%d ollama=%d", path, o, c.Allowed, wantOpenAI, wantOllama)
		return
	}
	if o.record.PolicyDecision.Allowed != c.Allowed {
		t.Errorf("%s: the signed record says allowed=%t", path, o.record.PolicyDecision.Allowed)
	}
	if c.Allowed {
		return
	}
	if !strings.Contains(o.reason, c.Code) {
		t.Errorf("%s: the caller was told %q, want the code %s", path, o.reason, c.Code)
	}
	if !slices.ContainsFunc(o.record.PolicyDecision.Reasons, func(r string) bool { return strings.Contains(r, c.SignedReason()) }) {
		t.Errorf("%s: the signed record gives %q, want %q", path, o.record.PolicyDecision.Reasons, c.SignedReason())
	}
}

// The same use case, policy, tier and destination get the same answer from a
// native run and from the HTTP gateway (#432): every row of the matrix, each
// restriction once as the company's and once as the use case's. A native run
// is started twice: by `talon run`, and through the run API of the serve
// process that also answers the gateway request. The stand-ins count what
// reached a provider, so a refusal is proven by the request that was not
// sent.
func TestE2E_NativeRun_SameDestinationRulesAsGateway(t *testing.T) {
	for _, c := range modelgovtest.Cases {
		for _, level := range c.Levels {
			t.Run(c.Name+"/"+string(level), func(t *testing.T) {
				f := newTwoPaths(t, "global", c.Model, c.Constraints(level), c.Policies(level))
				native := f.native(t, modelgovtest.Prompt)
				t.Logf("MATRIX | %s | %s | talon run        | %s", c.Name, level, native)
				gateway, api := f.served(t, c.Entry, c.Model)
				t.Logf("MATRIX | %s | %s | Chat Completions | %s", c.Name, level, gateway)
				t.Logf("MATRIX | %s | %s | run API          | %s", c.Name, level, api)
				native.check(t, "talon run", c)
				gateway.check(t, "Chat Completions", c)
				api.check(t, "run API", c)
				// One decision: both records give the same reasons.
				for path, o := range map[string]outcome{"talon run": native, "run API": api} {
					if !slices.Equal(o.record.PolicyDecision.Reasons, gateway.record.PolicyDecision.Reasons) {
						t.Errorf("the records disagree on the reasons:\n\t%s %q\n\tChat Completions %q", path, o.record.PolicyDecision.Reasons, gateway.record.PolicyDecision.Reasons)
					}
				}
			})
		}
	}
}
