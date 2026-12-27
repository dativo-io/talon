//go:build e2e

package e2e

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A native run calls OpenAI's reasoning models, which refuse max_tokens, says
// when an answer was cut off, and moves on to its fallback_chain when OpenAI
// answers with a server error.
func TestE2E_NativeRun_OpenAIReasoningModels(t *testing.T) {
	for name, tt := range map[string]struct {
		routing string // in place of what talon init writes
		down    string // answers 503
		cut     bool   // the answer ends at the output limit
		want    []string
	}{
		"gpt-5":        {routing: "primary: gpt-5.4-mini", want: []string{"gpt-5.4-mini"}},
		"talon init":   {want: []string{"gpt-6-luna"}},
		"cut off":      {routing: "primary: gpt-6-luna", cut: true, want: []string{"gpt-6-luna"}},
		"server error": {routing: "primary: gpt-6-luna\n      fallback_chain: [\"gpt-4o\"]", down: "gpt-6-luna", want: []string{"gpt-6-luna", "gpt-4o"}},
	} {
		t.Run(name, func(t *testing.T) {
			var asked []string // a run sends its requests one after the other
			openAI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var body map[string]any
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Error(err)
				}
				model, _ := body["model"].(string)
				asked = append(asked, model)
				_, oldLimit := body["max_tokens"]
				switch {
				case model == tt.down:
					w.WriteHeader(http.StatusServiceUnavailable)
					_, _ = w.Write([]byte(`{"error":{"message":"The server is overloaded"}}`))
				case oldLimit && !strings.HasPrefix(model, "gpt-4"):
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write([]byte(`{"error":{"message":"Unsupported parameter: 'max_tokens' is not supported with this model. Use 'max_completion_tokens' instead.","type":"invalid_request_error","param":"max_tokens","code":"unsupported_parameter"}}`))
				default:
					end := "stop"
					if tt.cut {
						end = "length"
					}
					_, _ = w.Write([]byte(`{"model":"` + model + `","choices":[{"message":{"role":"assistant","content":"answer of ` + model + `"},"finish_reason":"` + end + `"}],"usage":{"prompt_tokens":5,"completion_tokens":2}}`))
				}
			}))
			defer openAI.Close()

			dir := t.TempDir()
			if out, errOut, code := RunTalon(t, dir, nil, "init", "--scaffold", "--name", "probe"); code != 0 {
				t.Fatalf("init: %d\n%s%s", code, out, errOut)
			}
			path := filepath.Join(dir, "agent.talon.yaml")
			agent, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if tt.routing != "" {
				agent = []byte(strings.Replace(string(agent), "primary: gpt-6-luna", tt.routing, 1))
			}
			if err := os.WriteFile(path, agent, 0o600); err != nil {
				t.Fatal(err)
			}
			out, errOut, code := RunTalon(t, dir, map[string]string{"OPENAI_API_KEY": "test-key", "OPENAI_BASE_URL": openAI.URL}, "run", "hello")
			if last := tt.want[len(tt.want)-1]; code != 0 || !strings.Contains(out, "answer of "+last) {
				t.Errorf("exit %d, want the answer of %s:\n%s%s", code, last, out, errOut)
			}
			if strings.Contains(out, "The answer is incomplete") != tt.cut {
				t.Errorf("cut off = %v, but the run says:\n%s", tt.cut, out)
			}
			if !slices.Equal(asked, tt.want) {
				t.Errorf("OpenAI was asked for %v, want %v", asked, tt.want)
			}
		})
	}
}
