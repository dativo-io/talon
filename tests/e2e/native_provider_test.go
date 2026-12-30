//go:build e2e

package e2e

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/dativo-io/talon/internal/evidence"
	llmtest "github.com/dativo-io/talon/internal/llm/testutil"
	"github.com/dativo-io/talon/internal/testutil"
)

// countedOpenAI is an OpenAI stand-in that counts the requests it gets.
func countedOpenAI(t *testing.T) (url string, calls *atomic.Int64) {
	t.Helper()
	answer := testutil.NewOpenAICompatibleServer("hi", 5, 2)
	t.Cleanup(answer.Close)
	calls = &atomic.Int64{}
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		answer.Config.Handler.ServeHTTP(w, r)
	}))
	t.Cleanup(front.Close)
	return front.URL, calls
}

// nativeEnv is the environment of the native runs: keys and addresses of
// providers no configuration here names, which must not get a request.
func nativeEnv(t *testing.T) (env map[string]string, others func() int64) {
	t.Helper()
	openAI, openAICalls := countedOpenAI(t)
	var ollamaCalls atomic.Int64
	ollama := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		ollamaCalls.Add(1)
		_, _ = w.Write([]byte(`{"model":"m","message":{"role":"assistant","content":"hi"},"done":true,"prompt_eval_count":5,"eval_count":2}`))
	}))
	t.Cleanup(ollama.Close)
	env = map[string]string{
		"OPENAI_API_KEY": "openai-key", "OPENAI_BASE_URL": openAI, "TALON_OLLAMA_BASE_URL": ollama.URL,
		"ANTHROPIC_API_KEY": "", "AZURE_OPENAI_KEY": "", "MISTRAL_API_KEY": "", "COHERE_API_KEY": "", "DASHSCOPE_API_KEY": "",
		"AWS_REGION": "", "GOOGLE_CLOUD_PROJECT": "",
	}
	return env, func() int64 { return openAICalls.Load() + ollamaCalls.Load() }
}

// tierTwoWarning is what validate says of a configuration that routes tier 2
// to a cloud provider under a sovereignty mode, as talon init writes it for
// one: a run with such data goes to a local provider only (#432).
const tierTwoWarning = "talon run refuses every run with tier 2 data (confidential data, such as an IBAN): routing LLM: no provider allowed by routing policy for tier 2"

// otherWarnings is what validate warns about besides that.
func otherWarnings(errOut string) string {
	var rest []string
	lines := strings.Split(errOut, "\n")
	for i := 0; i < len(lines); i++ {
		if strings.Contains(lines[i], tierTwoWarning) {
			i++ // the correction it names
			continue
		}
		rest = append(rest, lines[i])
	}
	return strings.Join(rest, "\n")
}

// A native run sends nothing to a provider the configuration does not name
// (#762), in every data sovereignty mode, also when that provider's key is set.
// Here every provider is as init leaves it, before the operator adds the rest.
func TestE2E_NativeRun_OnlyTheConfiguredProvider(t *testing.T) {
	for _, tt := range []struct {
		provider      string
		warning, fail string
	}{
		{provider: "openai"},
		{provider: "azure-openai", warning: "talon run cannot call azure-openai", fail: "azure-openai has no resource_name"},
		{provider: "vertex", warning: "talon run cannot call vertex", fail: "vertex has no project"},
		{provider: "mistral", fail: "mistral has no API key"},
		{provider: "cohere", fail: "cohere has no API key"},
		{provider: "qwen", fail: "qwen has no API key"},
	} {
		for _, mode := range []string{"global", "eu_preferred"} {
			t.Run(tt.provider+"/"+mode, func(t *testing.T) {
				env, others := nativeEnv(t)
				dir := t.TempDir()
				initNative(t, dir, env, tt.provider, mode)

				for _, args := range [][]string{{"validate"}, {"run", "--dry-run", "hello"}} {
					out, errOut, code := RunTalon(t, dir, env, args...)
					if code != 0 {
						t.Fatalf("%v: exit %d\n%s%s", args, code, out, errOut)
					}
					if tt.warning == "" && strings.Contains(otherWarnings(errOut), "⚠") || !strings.Contains(errOut, tt.warning) {
						t.Errorf("%v: want the warning %q:\n%s", args, tt.warning, errOut)
					}
					// The provider that needs nothing more gets as far as the
					// routing, which keeps tier 2 from it under any mode.
					if args[0] == "validate" && tt.provider == "openai" && !strings.Contains(errOut, tierTwoWarning) {
						t.Errorf("validate does not name the tier no run is sent for:\n%s", errOut)
					}
				}

				out, errOut, code := RunTalon(t, dir, env, "run", "hello")
				if tt.fail == "" {
					if code != 0 || others() != 1 {
						t.Fatalf("exit %d, %d requests\n%s%s", code, others(), out, errOut)
					}
					return
				}
				if n := others(); n != 0 {
					t.Errorf("a provider that is not configured got %d requests", n)
				}
				if code == 0 || !strings.Contains(errOut, tt.fail) {
					t.Errorf("exit %d, want %q:\n%s%s", code, tt.fail, out, errOut)
				}
			})
		}
	}
}

// OPENAI_API_KEY may be OpenAI's own key. A run does not send it to the address
// of another endpoint: with the file talon init writes, and with one of a
// version up to v1.18.5, whose key_env names it.
func TestE2E_NativeRun_OpenAIKeyStaysWithOpenAI(t *testing.T) {
	for _, tt := range []struct {
		name     string
		settings map[string]any
		warning  string
	}{
		{name: "as init writes it", settings: map[string]any{}},
		{name: "as v1.18.5 wrote it", settings: map[string]any{"key_env": "OPENAI_API_KEY"}, warning: "talon run does not send OPENAI_API_KEY"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			env, others := nativeEnv(t)
			endpoint := newStandIn(t, chatAnswer("generic-openai"))
			dir := t.TempDir()
			initNative(t, dir, env, "generic-openai", "global")
			tt.settings["base_url"] = endpoint.url
			configureNative(t, dir, "generic-openai", tt.settings)
			addPrice(t, dir, "generic-openai", "{inherit: openai}")

			_, errOut, code := RunTalon(t, dir, env, "validate")
			if code != 0 || strings.Contains(otherWarnings(errOut), "⚠") != (tt.warning != "") || !strings.Contains(errOut, tt.warning) {
				t.Errorf("validate: exit %d, want the warning %q:\n%s", code, tt.warning, errOut)
			}
			out, errOut, code := RunTalon(t, dir, env, "run", "hello")
			if code != 0 || len(endpoint.got) != 1 || others() != 0 {
				t.Fatalf("exit %d, %d requests, the others %d\n%s%s", code, len(endpoint.got), others(), out, errOut)
			}
			if sent := fmt.Sprint(endpoint.got[0].Header); strings.Contains(sent, env["OPENAI_API_KEY"]) {
				t.Errorf("another endpoint got OPENAI_API_KEY: %s", sent)
			}
		})
	}
}

func initNative(t *testing.T, dir string, env map[string]string, provider, mode string) {
	t.Helper()
	out, errOut, code := RunTalon(t, dir, env, "init", "--provider", provider, "--name", "probe", "--data-sovereignty", strings.ReplaceAll(mode, "_", "-"))
	if code != 0 {
		t.Fatalf("init: %d\n%s%s", code, out, errOut)
	}
}

// configureNative adds settings to the provider init wrote, and returns the
// model a harmless prompt goes to.
func configureNative(t *testing.T, dir, provider string, settings map[string]any) (model string) {
	t.Helper()
	path := filepath.Join(dir, "talon.config.yaml")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	entry := cfg["llm"].(map[string]any)["providers"].(map[string]any)[provider].(map[string]any)["config"].(map[string]any)
	maps.Copy(entry, settings)
	if raw, err = yaml.Marshal(cfg); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	var agent struct {
		Policies struct {
			ModelRouting struct {
				Tier0 struct{ Primary string } `yaml:"tier_0"`
			} `yaml:"model_routing"`
		}
	}
	if raw, err = os.ReadFile(filepath.Join(dir, "agent.talon.yaml")); err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(raw, &agent); err != nil {
		t.Fatal(err)
	}
	return agent.Policies.ModelRouting.Tier0.Primary
}

// standIn is a provider's API on this machine.
type standIn struct {
	url  string
	got  []*http.Request
	body map[string]any
}

func newStandIn(t *testing.T, answer string) *standIn {
	t.Helper()
	s := &standIn{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.got = append(s.got, r)
		_ = json.NewDecoder(r.Body).Decode(&s.body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(answer))
	}))
	t.Cleanup(server.Close)
	s.url = server.URL
	return s
}

const anthropicAnswer = `{"content":[{"type":"thinking","thinking":"","signature":"s"},{"type":"text","text":"hello from anthropic"}],"stop_reason":"end_turn","usage":{"input_tokens":1000,"output_tokens":1000}}`
const bedrockAnswer = `{"output":{"message":{"role":"assistant","content":[{"text":"hello from bedrock"}]}},"stopReason":"end_turn","usage":{"inputTokens":1000,"outputTokens":1000,"totalTokens":2000}}`
const cohereAnswer = `{"finish_reason":"COMPLETE","message":{"content":[{"type":"text","text":"hello from cohere"}]},"usage":{"billed_units":{"input_tokens":1000,"output_tokens":1000}}}`
const vertexAnswer = `{"candidates":[{"content":{"parts":[{"text":"hello from vertex"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":1000,"candidatesTokenCount":900,"thoughtsTokenCount":100}}`

func chatAnswer(provider string) string {
	return `{"object":"chat.completion","model":"m","choices":[{"message":{"role":"assistant","content":"hello from ` + provider + `"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1000,"completion_tokens":1000,"total_tokens":2000}}`
}

// Every provider init offers gets the prompts of its own models: with its key,
// at its own path, and the signed record names it and where it is. Each sends
// to a stand-in, which is not its vendor's address: where a vendor's own
// service is says nothing about that address, so the record of such a
// provider states no region (#432 review). A provider whose settings give its
// region or jurisdiction states that one.
func TestE2E_NativeRun_EachConfiguredProvider(t *testing.T) {
	for _, tt := range []struct {
		name, provider string
		settings       map[string]any
		env            map[string]string // the key, or
		secret         string            // the name of the key in the vault
		answer         string
		path           string // %s is the model
		header, key    string
		region         string
		price          string // the shipped list has none: the entry the operator adds
	}{
		{
			name: "anthropic", provider: "anthropic", env: map[string]string{"ANTHROPIC_API_KEY": "k"}, answer: anthropicAnswer,
			path: "/v1/messages", header: "X-Api-Key", key: "k", region: "unknown",
		},
		{
			name: "bedrock", provider: "bedrock", settings: map[string]any{"region": "eu-central-1"}, env: awsKeys, answer: bedrockAnswer,
			path: "/model/%s/converse", header: "Authorization", key: "AWS4-HMAC-SHA256", region: "US", price: bedrockPrices,
		},
		{
			name: "azure in the EU", provider: "azure-openai", settings: map[string]any{"region": "westeurope"}, env: map[string]string{"AZURE_OPENAI_KEY": "k"},
			path: "/openai/v1/chat/completions", header: "api-key", key: "k", region: "EU",
		},
		{
			name: "azure in the US", provider: "azure-openai", settings: map[string]any{"region": "eastus"}, secret: "azure-openai-key",
			path: "/openai/v1/chat/completions", header: "api-key", key: "from-vault", region: "US",
		},
		{
			name: "mistral", provider: "mistral", secret: "mistral-api-key",
			path: "/v1/chat/completions", header: "Authorization", key: "Bearer from-vault", region: "unknown",
		},
		{
			name: "cohere", provider: "cohere", secret: "cohere-api-key", answer: cohereAnswer,
			path: "/v2/chat", header: "Authorization", key: "Bearer from-vault", region: "unknown",
		},
		{
			name: "qwen", provider: "qwen", env: map[string]string{"DASHSCOPE_API_KEY": "k"},
			path: "/compatible-mode/v1/chat/completions", header: "Authorization", key: "Bearer k", region: "unknown",
		},
		{
			name: "vertex", provider: "vertex", settings: map[string]any{"region": "europe-west4"}, env: map[string]string{"GOOGLE_CLOUD_PROJECT": "my-project"}, answer: vertexAnswer,
			path: "/v1/projects/my-project/locations/europe-west4/publishers/google/models/%s:generateContent", header: "Authorization", key: "Bearer google-token", region: "US",
		},
		{
			name: "an openai-compatible endpoint", provider: "generic-openai", settings: map[string]any{"jurisdiction": "LOCAL"}, secret: "generic-openai-key",
			path: "/v1/chat/completions", header: "Authorization", key: "Bearer from-vault", region: "LOCAL", price: "{inherit: openai}",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			env, others := nativeEnv(t)
			maps.Copy(env, tt.env)
			if tt.provider == "vertex" {
				llmtest.GoogleCredentials(t)
			}
			api := newStandIn(t, cmp.Or(tt.answer, chatAnswer(tt.provider)))
			dir := t.TempDir()
			initNative(t, dir, env, tt.provider, "global")
			settings := map[string]any{"base_url": api.url}
			if tt.provider == "bedrock" {
				env["AWS_ENDPOINT_URL_BEDROCK_RUNTIME"] = api.url
			}
			maps.Copy(settings, tt.settings)
			model := configureNative(t, dir, tt.provider, settings)
			if tt.secret != "" {
				if out, errOut, code := RunTalon(t, dir, env, "secrets", "set", tt.secret, "from-vault"); code != 0 {
					t.Fatalf("secrets set: %d\n%s%s", code, out, errOut)
				}
			}

			if tt.price != "" {
				// The use case has a spending cap, which could not count the run.
				if _, errOut, _ := RunTalon(t, dir, env, "validate"); !strings.Contains(errOut, model+" ("+tt.provider+") has no price: talon run refuses it") {
					t.Errorf("validate does not name the model without a price:\n%s", errOut)
				}
				out, errOut, _ := RunTalon(t, dir, env, "run", "hello")
				if !strings.Contains(out, "DENIED") || !strings.Contains(out, "pricing_unavailable: ") || len(api.got)+int(others()) != 0 {
					t.Fatalf("a run without a price: %d requests\n%s%s", len(api.got), out, errOut)
				}
				addPrice(t, dir, tt.provider, tt.price)
			}
			// A provider that is not local cannot be sent tier 2 data under
			// the mode init wrote: validate says that, and nothing else.
			_, errOut, code := RunTalon(t, dir, env, "validate")
			if code != 0 || strings.Contains(otherWarnings(errOut), "⚠") || strings.Contains(errOut, tierTwoWarning) != (tt.region != "LOCAL") {
				t.Errorf("validate: exit %d, want no warning but the one for tier 2 at a provider that is not local:\n%s", code, errOut)
			}
			out, errOut, code := RunTalon(t, dir, env, "run", "hello")
			if code != 0 || !strings.Contains(out, "hello from "+tt.provider) {
				t.Fatalf("exit %d\n%s%s", code, out, errOut)
			}
			if len(api.got) != 1 || others() != 0 {
				t.Fatalf("%s got %d requests, the others %d", tt.provider, len(api.got), others())
			}
			sent := api.got[0]
			if want := strings.ReplaceAll(tt.path, "%s", model); sent.URL.Path != want {
				t.Errorf("path %q, want %q", sent.URL.Path, want)
			}
			got := sent.Header.Get(tt.header)
			if tt.provider == "bedrock" { // the rest is the signature
				got, _, _ = strings.Cut(got, " ")
			}
			if got != tt.key {
				t.Errorf("%s: %q, want %q", tt.header, got, tt.key)
			}
			if got := api.body["model"]; !strings.Contains(tt.path, "%s") && got != model {
				t.Errorf("model %v, want %s", got, model)
			}
			if strings.Contains(model, "claude-") && strings.Contains(fmt.Sprint(api.body), "temperature") {
				t.Errorf("%s refuses a request with a temperature: %v", model, api.body)
			}

			record := lastRecord(t, dir, env)
			destination := record.DataFlow.Items[0].Destination
			if destination.Name != tt.provider || destination.Model != model || destination.Region != tt.region {
				t.Errorf("the record says %+v, want %s, %s, %s", destination, tt.provider, model, tt.region)
			}
			if record.Execution.Cost <= 0 {
				t.Errorf("cost %v, want the price of the call", record.Execution.Cost)
			}
		})
	}
}

// awsKeys signs requests to a stand-in, and keeps the machine's own AWS
// settings out of a test.
var awsKeys = map[string]string{
	"AWS_ACCESS_KEY_ID": "id", "AWS_SECRET_ACCESS_KEY": "secret", "AWS_SESSION_TOKEN": "",
	"AWS_CONFIG_FILE": "none", "AWS_SHARED_CREDENTIALS_FILE": "none", "AWS_PROFILE": "", "AWS_MAX_ATTEMPTS": "1",
}

const bedrockPrices = `models:
  eu.anthropic.claude-haiku-5-5: {input_per_1m: 1, output_per_1m: 5}
  eu.anthropic.claude-sonnet-5-5: {input_per_1m: 2, output_per_1m: 10}
  global.anthropic.claude-haiku-5-5: {input_per_1m: 1, output_per_1m: 5}
  us.anthropic.claude-haiku-5-5: {input_per_1m: 1, output_per_1m: 5}
  anthropic.claude-haiku-5-5: {input_per_1m: 1, output_per_1m: 5}`

// addPrice puts entry under provider in the price list init wrote. The models
// it has there already stay.
func addPrice(t *testing.T, dir, provider, entry string) {
	t.Helper()
	path := filepath.Join(dir, "pricing", "models.yaml")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var list, added map[string]any
	if err := errors.Join(yaml.Unmarshal(raw, &list), yaml.Unmarshal([]byte(entry), &added)); err != nil {
		t.Fatal(err)
	}
	providers := list["providers"].(map[string]any)
	if had, ok := providers[provider].(map[string]any); ok {
		maps.Copy(had["models"].(map[string]any), added["models"].(map[string]any))
	} else {
		providers[provider] = added
	}
	list["revision"] = "mine"
	if raw, err = yaml.Marshal(list); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

// lastRecord returns the newest evidence record, whose signature must be valid.
func lastRecord(t *testing.T, dir string, env map[string]string) evidence.Evidence {
	t.Helper()
	list, errOut, code := RunTalon(t, dir, env, "audit", "list", "--json", "--limit", "1")
	var rows []struct{ ID string }
	if err := json.Unmarshal([]byte(list), &rows); err != nil || code != 0 || len(rows) != 1 {
		t.Fatalf("audit list: exit %d, %v\n%s%s", code, err, list, errOut)
	}
	shown, errOut, code := RunTalon(t, dir, env, "audit", "show", rows[0].ID, "--json")
	var answer struct {
		Record       evidence.Evidence
		Verification struct{ State string }
	}
	if err := json.Unmarshal([]byte(shown), &answer); err != nil || code != 0 || answer.Verification.State != "valid" {
		t.Fatalf("audit show: exit %d, %v\n%s%s", code, err, shown, errOut)
	}
	return answer.Record
}

// Under eu_strict an Azure resource gets the prompt only when the
// configuration says that it is in the EU.
func TestE2E_NativeRun_EUStrictNeedsAnEURegion(t *testing.T) {
	for region, allowed := range map[string]bool{"westeurope": true, "eastus": false, "": false} {
		t.Run("region "+region, func(t *testing.T) {
			env, others := nativeEnv(t)
			env["AZURE_OPENAI_KEY"] = "k"
			api := newStandIn(t, chatAnswer("azure-openai"))
			dir := t.TempDir()
			initNative(t, dir, env, "azure-openai", "eu_strict")
			configureNative(t, dir, "azure-openai", map[string]any{"base_url": api.url, "region": region})

			out, errOut, code := RunTalon(t, dir, env, "run", "hello")
			if want := map[bool]int{true: 1}[allowed]; len(api.got) != want || others() != 0 || (code == 0) != allowed {
				t.Errorf("exit %d, azure got %d requests, the others %d, allowed %v\n%s%s", code, len(api.got), others(), allowed, out, errOut)
			}
			if refusal := errOut[strings.LastIndex(errOut, "Error: ")+1:]; !allowed && (!strings.Contains(refusal, "rejected: azure-openai (") || !strings.Contains(refusal, "EU region")) {
				t.Errorf("the refusal does not name azure-openai and its region:\n%s", refusal)
			}
		})
	}
}

// Under eu_strict, a model of Bedrock whose name stands for Regions outside the
// EU gets no prompt, although the configured region is in the EU.
func TestE2E_NativeRun_EUStrictBedrockProfiles(t *testing.T) {
	for geography, allowed := range map[string]bool{"eu.": true, "": true, "global.": false, "us.": false} {
		t.Run("profile "+geography, func(t *testing.T) {
			env, others := nativeEnv(t)
			maps.Copy(env, awsKeys)
			api := newStandIn(t, bedrockAnswer)
			env["AWS_ENDPOINT_URL_BEDROCK_RUNTIME"] = api.url
			dir := t.TempDir()
			initNative(t, dir, env, "bedrock", "eu_strict")
			configureNative(t, dir, "bedrock", map[string]any{"region": "eu-central-1"})
			addPrice(t, dir, "bedrock", bedrockPrices)
			path := filepath.Join(dir, "agent.talon.yaml")
			agent, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, bytes.ReplaceAll(agent, []byte("eu.anthropic."), []byte(geography+"anthropic.")), 0o600); err != nil {
				t.Fatal(err)
			}

			out, errOut, code := RunTalon(t, dir, env, "run", "hello")
			if want := map[bool]int{true: 1}[allowed]; len(api.got) != want || others() != 0 || (code == 0) != allowed {
				t.Errorf("exit %d, bedrock got %d requests, the others %d, allowed %v\n%s%s", code, len(api.got), others(), allowed, out, errOut)
			}
			if !allowed && !strings.Contains(errOut, "bedrock (provider region is not in allowed EU regions for eu_strict)") {
				t.Errorf("the refusal does not name the region:\n%s", errOut)
			}
		})
	}
}
