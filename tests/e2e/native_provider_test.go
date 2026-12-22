//go:build e2e

package e2e

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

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

// A native run sends nothing to a provider the configuration does not name
// (#762), in every data sovereignty mode, also when that provider's key is set.
func TestE2E_NativeRun_OnlyTheConfiguredProvider(t *testing.T) {
	for _, tt := range []struct {
		provider, model string
		works           bool
	}{
		{provider: "openai", model: "gpt-4o-mini", works: true},
		{provider: "azure-openai", model: "gpt-4o-mini"},
		{provider: "mistral", model: "mistral-small-latest"},
	} {
		for _, mode := range []string{"global", "eu_preferred"} {
			t.Run(tt.provider+"/"+mode, func(t *testing.T) {
				openAI, openAICalls := countedOpenAI(t)
				var ollamaCalls atomic.Int64
				ollama := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					ollamaCalls.Add(1)
					_, _ = w.Write([]byte(`{"model":"m","message":{"role":"assistant","content":"hi"},"done":true,"prompt_eval_count":5,"eval_count":2}`))
				}))
				defer ollama.Close()
				env := map[string]string{
					"OPENAI_API_KEY": "test-key", "OPENAI_BASE_URL": openAI, "ANTHROPIC_API_KEY": "", "AWS_REGION": "",
					"TALON_OLLAMA_BASE_URL": ollama.URL,
				}
				dir := t.TempDir()
				out, errOut, code := RunTalon(t, dir, env, "init", "--provider", tt.provider, "--name", "probe", "--data-sovereignty", strings.ReplaceAll(mode, "_", "-"))
				if code != 0 {
					t.Fatalf("init: %d\n%s%s", code, out, errOut)
				}
				if advised := strings.Contains(out, "talon run \"test query\""); advised != tt.works {
					t.Errorf("init names talon run as a next step: %v, works: %v", advised, tt.works)
				}

				for _, args := range [][]string{{"validate"}, {"run", "--dry-run", "hello"}} {
					out, errOut, code := RunTalon(t, dir, env, args...)
					if code != 0 {
						t.Fatalf("%v: exit %d\n%s%s", args, code, out, errOut)
					}
					if warned := strings.Contains(errOut, "talon run refuses "+tt.model); warned == tt.works {
						t.Errorf("%v: warned %v for %s:\n%s", args, warned, tt.provider, errOut)
					}
				}

				out, errOut, code = RunTalon(t, dir, env, "run", "hello")
				if tt.works {
					if code != 0 || openAICalls.Load() != 1 || ollamaCalls.Load() != 0 {
						t.Fatalf("exit %d, openai %d, ollama %d\n%s%s", code, openAICalls.Load(), ollamaCalls.Load(), out, errOut)
					}
					return
				}
				if openAICalls.Load() != 0 || ollamaCalls.Load() != 0 {
					t.Errorf("a provider that is not configured got the request: openai %d, ollama %d", openAICalls.Load(), ollamaCalls.Load())
				}
				if code == 0 || !strings.Contains(errOut, tt.model) {
					t.Errorf("exit %d, want a failure that names %s:\n%s%s", code, tt.model, out, errOut)
				}
			})
		}
	}
}
