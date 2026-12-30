//go:build e2e

package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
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
		// A row adds to the fixture's data_classification, it does not
		// replace the scan settings.
		own, _ := agentPolicies[k].(map[string]any)
		add, _ := v.(map[string]any)
		if k == "data_classification" && own != nil && add != nil {
			maps.Copy(own, add)
			continue
		}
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
	raw            string // the record as `talon audit show --json` prints it
}

// signedRecord is the newest record of the installation as the CLI shows it,
// with its JSON.
func signedRecord(t *testing.T, dir string, env map[string]string) (evidence.Evidence, string) {
	t.Helper()
	record := lastRecord(t, dir, env)
	shown, errOut, code := RunTalon(t, dir, env, "audit", "show", record.ID, "--json")
	if code != 0 {
		t.Fatalf("audit show: exit %d\n%s", code, errOut)
	}
	return record, shown
}

// facts holds the signed record of one way in to what the stand-ins counted
// and to the row: the tier, the layer and the rule that decided, the
// destination that was asked for and the one that was called, and the
// candidate that was refused with its reason. The record names no detected
// value, no prompt and no credential.
//
//nolint:gocyclo // one assertion per signed fact of the record, for an allowed and a refused outcome
func (o outcome) facts(t *testing.T, f *twoPaths, path string, c modelgovtest.Case, level modelgovtest.Level, native bool) {
	t.Helper()
	for what, secret := range map[string]string{
		"the detected address": "anna.schmidt@example.org", "the prompt": "Draft a short reply",
		"the provider key": f.env["OPENAI_API_KEY"], "the use-case key": f.key, "the operator key": twoPathsAdminKey,
	} {
		if strings.Contains(o.raw, secret) {
			t.Errorf("%s: the record contains %s", path, what)
		}
	}
	ev := o.record
	if c.Allowed {
		if ev.Execution.ModelUsed != c.Model {
			t.Errorf("%s: the record says model %q was called, the stand-in of %s counted the request for %s", path, ev.Execution.ModelUsed, c.Entry, c.Model)
		}
		return
	}
	// Nothing was called and nothing charged. The two ways in keep the
	// destination that was asked for in different places, as they did before
	// #432: the gateway's record names the requested model, a native run's
	// names it as the refused candidate of its routing (below).
	requested := c.Model
	if native {
		requested = ""
	}
	if ev.Execution.ModelUsed != requested || ev.Execution.Cost != 0 || ev.Execution.Tokens.Input+ev.Execution.Tokens.Output != 0 {
		t.Errorf("%s: the record of a refused request: model %q (want %q), cost %v, tokens %+v", path, ev.Execution.ModelUsed, requested, ev.Execution.Cost, ev.Execution.Tokens)
	}
	if c.Code == "egress_tier_destination_disallowed" {
		layer := map[modelgovtest.Level]string{modelgovtest.Company: evidence.EgressSourceOrganization, modelgovtest.UseCase: evidence.EgressSourceAgent}[level]
		eg := ev.EgressDecision
		if eg == nil || eg.Tier != modelgovtest.Tier || eg.Provider != c.Entry || eg.Decision != "deny" || eg.Reason != c.Code || eg.Source != layer || eg.MatchedRule == "" {
			t.Errorf("%s: the egress decision of the record is %+v, want tier %d, %s, deny, %s, decided by the %s layer, with the rule", path, eg, modelgovtest.Tier, c.Entry, c.Code, layer)
		}
	}
	if !native {
		return
	}
	// A native run chose the destination by its routing: the record keeps
	// what was asked for as the refused candidate and selects nothing.
	rd := ev.RoutingDecision
	if rd == nil || rd.SelectedProvider != "" || rd.SelectedModel != "" || len(rd.RejectedCandidates) == 0 {
		t.Errorf("%s: the routing decision of the record is %+v, want nothing selected and the refused candidate", path, rd)
		return
	}
	refused := rd.RejectedCandidates[len(rd.RejectedCandidates)-1]
	if refused.ProviderID != c.Entry || !strings.HasPrefix(refused.Reason, c.Model+": "+c.Code) {
		t.Errorf("%s: the refused candidate is %+v, want %s with %q", path, refused, c.Entry, c.Model+": "+c.Code)
	}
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
		// The reason is one line; a dry run names the company file below it.
		_, o.reason, _ = strings.Cut(out, "Reason: ")
		o.reason, _, _ = strings.Cut(o.reason, "\n")
		o.reason = strings.TrimSpace(o.reason)
	}
	o = f.count(o)
	o.record, o.raw = signedRecord(t, f.dir, f.env)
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
		o.record, o.raw = signedRecord(t, f.dir, f.env)
		f.tenantView(t, port, path, o.record)
		return o
	}
	chat = post("/v1/proxy/"+entry+"/v1/chat/completions", "Authorization", "Bearer "+f.key,
		fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":%q}]}`, model, modelgovtest.Prompt))
	api = post("/v1/agents/run", "X-Talon-Admin-Key", twoPathsAdminKey,
		fmt.Sprintf(`{"agent_name":%q,"prompt":%q}`, twoPathsAgent, modelgovtest.Prompt))
	return chat, api
}

// tenantView reads the record through the tenant-scoped Evidence API of the
// serving process, with the use case's own key, and holds it to the record
// the CLI showed: the same signed facts, whoever asks. Asked for under another
// tenant, the record does not exist.
func (f *twoPaths) tenantView(t *testing.T, port int, path string, cli evidence.Evidence) {
	t.Helper()
	get := func(header, key, query string) (int, []byte) {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/v1/evidence/%s%s", port, cli.ID, query), nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set(header, key)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, body
	}
	status, body := get("Authorization", "Bearer "+f.key, "")
	var api evidence.Evidence
	if err := json.Unmarshal(body, &api); err != nil || status != http.StatusOK {
		t.Fatalf("%s: GET /v1/evidence/%s with the use-case key: HTTP %d, %v\n%s", path, cli.ID, status, err, body)
	}
	same := api.ID == cli.ID && api.TenantID == cli.TenantID && api.AgentID == cli.AgentID &&
		api.Classification.InputTier == cli.Classification.InputTier &&
		api.PolicyDecision.Allowed == cli.PolicyDecision.Allowed && slices.Equal(api.PolicyDecision.Reasons, cli.PolicyDecision.Reasons) &&
		reflect.DeepEqual(api.EgressDecision, cli.EgressDecision) && reflect.DeepEqual(api.RoutingDecision, cli.RoutingDecision) &&
		api.Execution.ModelUsed == cli.Execution.ModelUsed && api.Signature == cli.Signature
	if !same {
		t.Errorf("%s: the Evidence API and the CLI show different facts for %s:\n\tAPI %+v\n\tCLI %+v", path, cli.ID, api, cli)
	}
	if status, body := get("X-Talon-Admin-Key", twoPathsAdminKey, "?tenant_id=another-tenant"); status != http.StatusNotFound {
		t.Errorf("%s: the record is shown under another tenant: HTTP %d\n%s", path, status, body)
	}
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
				native.facts(t, f, "talon run", c, level, true)
				gateway.facts(t, f, "Chat Completions", c, level, false)
				api.facts(t, f, "run API", c, level, true)
				if !reflect.DeepEqual(native.record.EgressDecision, gateway.record.EgressDecision) || !reflect.DeepEqual(api.record.EgressDecision, gateway.record.EgressDecision) {
					t.Errorf("the records disagree on the egress decision:\n\ttalon run        %+v\n\trun API          %+v\n\tChat Completions %+v",
						native.record.EgressDecision, api.record.EgressDecision, gateway.record.EgressDecision)
				}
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

// A dry run and a run from an explicit policy file get the answer of the run
// they stand for (#432), row by row of the matrix. The dry run sends nothing
// and says "allowed" only where the run is allowed; `talon run --policy`
// takes the use case from the file it is given and is held to the same rules.
func TestE2E_NativeRun_DryRunAndPolicyFileGetTheRunsAnswer(t *testing.T) {
	for _, c := range modelgovtest.Cases {
		for _, level := range c.Levels {
			t.Run(c.Name+"/"+string(level), func(t *testing.T) {
				f := newTwoPaths(t, "global", c.Model, c.Constraints(level), c.Policies(level))

				dry := f.native(t, "--dry-run", modelgovtest.Prompt)
				t.Logf("DRYRUN | %s | %s | talon run --dry-run | %s", c.Name, level, dry)
				if dry.openAI != 0 || dry.ollama != 0 {
					t.Errorf("a dry run sent a request: %s", dry)
				}
				if dry.allowed != c.Allowed {
					t.Errorf("the dry run says allowed=%t, the run it stands for is allowed=%t: %s", dry.allowed, c.Allowed, dry)
				}
				if !c.Allowed && !strings.Contains(dry.reason, c.Code) {
					t.Errorf("the dry run gives %q, want the code %s", dry.reason, c.Code)
				}
				if dry.record.Execution.ModelUsed != "" || dry.record.Execution.Cost != 0 {
					t.Errorf("the record of a dry run has an execution: model %q, cost %v", dry.record.Execution.ModelUsed, dry.record.Execution.Cost)
				}

				explicit := f.native(t, "--policy", "agent.talon.yaml", modelgovtest.Prompt)
				t.Logf("DRYRUN | %s | %s | talon run --policy  | %s", c.Name, level, explicit)
				explicit.check(t, "talon run --policy", c)
				if !c.Allowed && explicit.reason != dry.reason {
					t.Errorf("the dry run and the run disagree on the reason:\n\tdry run %q\n\trun     %q", dry.reason, explicit.reason)
				}
			})
		}
	}
}

// confidential is a synthetic prompt the scanner classifies tier 2.
const confidential = "Refund the customer to IBAN DE89370400440532013000 today"

// Confidential data with no egress rule, and the same cloud model for tier
// 2, under an explicit `global` mode and with the mode left out:
//
//   - with any sovereignty mode, `global` included, the routing policy keeps
//     confidential data on a local provider. The run is refused before any
//     request, as it was before #432; what changed is that the dry run now
//     says so too, where it used to say "allowed";
//   - with the mode left out no sovereignty routing applies and the run
//     reaches the cloud model, as before. A destination rule still binds it.
//
// Each row is asked twice, as a dry run and as a run, and the two must agree.
//
//nolint:gocyclo // one sequential black-box comparison per row: the dry run, then the run it stands for
func TestE2E_NativeRun_ConfidentialTierDryRunAgreesWithTheRun(t *testing.T) {
	onlyLocal := map[string]any{"egress": map[string]any{"rules": []any{map[string]any{"tier": 2, "allowed_providers": []string{modelgovtest.Ollama}}}}}
	for _, tt := range []struct {
		name, mode, model string
		constraints       map[string]any
		openAI, ollama    int64
		refusal           string // "" when the run is allowed
		runFails          bool   // the run ends with an error and not with a denial
	}{
		{name: "explicit global, a cloud model", mode: "global", model: modelgovtest.OpenAIModel, refusal: "no provider allowed by routing policy for tier 2 (sovereignty global)", runFails: true},
		{name: "mode left out, a cloud model", model: modelgovtest.OpenAIModel, openAI: 1},
		{name: "explicit global, a local model", mode: "global", model: modelgovtest.OllamaModel, ollama: 1},
		{name: "mode left out, an egress rule of the company", model: modelgovtest.OpenAIModel, constraints: onlyLocal, refusal: "egress_tier_destination_disallowed"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			constraints := tt.constraints
			if constraints == nil {
				constraints = map[string]any{}
			}
			f := newTwoPaths(t, tt.mode, tt.model, constraints, map[string]any{})
			ask := func(kind string, args ...string) (out string, code int) {
				t.Helper()
				f.count(outcome{})
				stdout, stderr, code := RunTalon(t, f.dir, f.env, append([]string{"run", "--no-memory", "--agent", twoPathsAgent}, args...)...)
				sent := f.count(outcome{})
				verdict, _, _ := strings.Cut(stdout[max(strings.Index(stdout, "Policy check"), 0):], "\n")
				t.Logf("TIER2 | %s | %s | exit=%d openai=%d ollama=%d | %s", tt.name, kind, code, sent.openAI, sent.ollama, verdict)
				wantOpenAI, wantOllama := tt.openAI, tt.ollama
				if kind == "dry run" {
					wantOpenAI, wantOllama = 0, 0
				}
				if sent.openAI != wantOpenAI || sent.ollama != wantOllama {
					t.Errorf("%s: openai=%d ollama=%d, want openai=%d ollama=%d", kind, sent.openAI, sent.ollama, wantOpenAI, wantOllama)
				}
				return stdout + stderr, code
			}

			dry, code := ask("dry run", "--dry-run", confidential)
			if code != 0 {
				t.Fatalf("dry run: exit %d\n%s", code, dry)
			}
			record := lastRecord(t, f.dir, f.env)
			if record.Classification.InputTier != 2 {
				t.Fatalf("the prompt was classified tier %d, the fixture needs tier 2", record.Classification.InputTier)
			}
			if record.Execution.ModelUsed != "" || record.Execution.Cost != 0 {
				t.Errorf("the record of a dry run has an execution: %+v", record.Execution)
			}
			if tt.refusal == "" {
				want := fmt.Sprintf("Destination: %s / %s (input tier 2)", map[bool]string{true: modelgovtest.OpenAI, false: modelgovtest.Ollama}[tt.openAI == 1], tt.model)
				if !strings.Contains(dry, "Policy check: ALLOWED (dry run") || !strings.Contains(dry, want) {
					t.Errorf("dry run: want ALLOWED with %q:\n%s", want, dry)
				}
			} else if !strings.Contains(dry, "Policy check: DENIED") || !strings.Contains(dry, tt.refusal) || strings.Contains(dry, "ALLOWED") {
				t.Errorf("dry run: want DENIED with %q and never ALLOWED:\n%s", tt.refusal, dry)
			}

			run, code := ask("run", confidential)
			switch {
			case tt.refusal == "":
				if code != 0 || !strings.Contains(run, "Policy check: ALLOWED") {
					t.Errorf("run: exit %d, want ALLOWED:\n%s", code, run)
				}
			case tt.runFails:
				if code == 0 || !strings.Contains(run, tt.refusal) {
					t.Errorf("run: exit %d, want the routing refusal %q:\n%s", code, tt.refusal, run)
				}
			default:
				if code != 0 || !strings.Contains(run, "Policy check: DENIED") || !strings.Contains(run, tt.refusal) {
					t.Errorf("run: exit %d, want DENIED with %q:\n%s", code, tt.refusal, run)
				}
			}
		})
	}
}

// The configuration talon init writes for a cloud provider sets a sovereignty
// mode and routes tier 2 to that provider, and under a mode a run with
// confidential data goes to a local provider only: no such run is sent. init
// and validate name the tier and the setting to change, with no key and no
// call. After that correction they name nothing.
//
//nolint:gocyclo // one sequential black-box scenario per generated configuration
func TestE2E_NativeRun_GeneratedConfigurationNamesTheTierItCannotSend(t *testing.T) {
	const correction = "Route policies.model_routing.tier_2 to a model of a local provider such as ollama"
	for _, provider := range []string{"openai", "anthropic", "bedrock"} {
		t.Run(provider, func(t *testing.T) {
			env, others := nativeEnv(t)
			dir := t.TempDir()
			out, errOut, code := RunTalon(t, dir, env, "init", "--provider", provider, "--name", "probe")
			if code != 0 || !strings.Contains(out, tierTwoWarning) || !strings.Contains(out, correction) {
				t.Fatalf("init: exit %d, want the tier it cannot send and the correction:\n%s%s", code, out, errOut)
			}
			_, errOut, code = RunTalon(t, dir, env, "validate")
			if code != 0 || !strings.Contains(errOut, tierTwoWarning) || !strings.Contains(errOut, correction) {
				t.Fatalf("validate: exit %d, want the tier it cannot send and the correction:\n%s", code, errOut)
			}
			// A synthetic IBAN: the dry run gives the refusal of the run, and
			// neither sends anything.
			const refusal = "no provider allowed by routing policy for tier 2 (sovereignty global)"
			out, errOut, code = RunTalon(t, dir, env, "run", "--dry-run", "--no-memory", confidential)
			if code != 0 || strings.Contains(out, "ALLOWED") || !strings.Contains(out, "Policy check: DENIED") || !strings.Contains(out, refusal) {
				t.Errorf("dry run: exit %d, want DENIED with the refusal of the run:\n%s%s", code, out, errOut)
			}
			out, errOut, code = RunTalon(t, dir, env, "run", "--no-memory", confidential)
			if code == 0 || !strings.Contains(errOut, refusal) {
				t.Errorf("run: exit %d, want the routing refusal:\n%s%s", code, out, errOut)
			}
			if n := others(); n != 0 {
				t.Errorf("a refused run made %d provider calls", n)
			}

			editYAML(t, filepath.Join(dir, "talon.config.yaml"), func(cfg map[string]any) {
				cfg["llm"].(map[string]any)["providers"].(map[string]any)["ollama"] = map[string]any{"type": "ollama", "enabled": true, "config": map[string]any{}}
			})
			editYAML(t, filepath.Join(dir, "agent.talon.yaml"), func(pol map[string]any) {
				pol["policies"].(map[string]any)["model_routing"].(map[string]any)["tier_2"] = map[string]any{"primary": modelgovtest.OllamaModel}
			})
			_, errOut, code = RunTalon(t, dir, env, "validate")
			if code != 0 || strings.Contains(errOut, tierTwoWarning) {
				t.Errorf("validate after the correction: exit %d, want no tier it cannot send:\n%s", code, errOut)
			}
			if n := others(); n != 0 {
				t.Errorf("the checks made %d provider calls", n)
			}
		})
	}
}

// editYAML rewrites the YAML file at path after edit changed its content.
func editYAML(t *testing.T, path string, edit func(map[string]any)) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	edit(doc)
	if raw, err = yaml.Marshal(doc); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}
