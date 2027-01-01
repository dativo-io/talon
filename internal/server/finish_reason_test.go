package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/agent"
	"github.com/dativo-io/talon/internal/attachment"
	"github.com/dativo-io/talon/internal/classifier"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/llm"
	"github.com/dativo-io/talon/internal/policy"
	"github.com/dativo-io/talon/internal/pricing"
	"github.com/dativo-io/talon/internal/requestctx"
	"github.com/dativo-io/talon/internal/secrets"
	"github.com/dativo-io/talon/internal/testutil"
)

// A client of the native API learns that an answer was cut off.
func TestNativeAPI_FinishReason(t *testing.T) {
	dir := t.TempDir()
	policyPath := testutil.WriteBlockOnPIIPolicyFile(t, dir, "support", true)
	pol, err := policy.LoadPolicy(context.Background(), policyPath, false, dir)
	require.NoError(t, err)
	engine, err := policy.NewEngine(context.Background(), pol)
	require.NoError(t, err)
	secretsStore, err := secrets.NewSecretStore(filepath.Join(dir, "secrets.db"), testutil.TestEncryptionKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = secretsStore.Close() })
	evStore, err := evidence.NewStore(filepath.Join(dir, "evidence.db"), testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = evStore.Close() })
	provider := &testutil.MockProvider{ProviderName: "openai", Content: "Once upon"}
	pricesPath := filepath.Join(dir, "models.yaml")
	require.NoError(t, os.WriteFile(pricesPath, []byte("version: \"1\"\ncurrency: EUR\nproviders:\n  openai:\n    models:\n      gpt-4: {input_per_1m: 1, output_per_1m: 1}\n"), 0o600))
	prices, err := pricing.Load(pricesPath)
	require.NoError(t, err)
	runner := agent.NewRunner(agent.RunnerConfig{
		PolicyDir: dir, DefaultPolicyPath: policyPath,
		Classifier: classifier.MustNewScanner(), AttScanner: attachment.MustNewScanner(), Extractor: attachment.NewExtractor(10),
		Router:  llm.NewRouter(pol.Policies.ModelRouting, map[string]llm.Provider{"openai": provider}, nil),
		Secrets: secretsStore, Evidence: evStore, Pricing: prices,
	})
	routes := NewServer(runner, evStore, nil, engine, pol, policyPath, secretsStore, "admin-secret", nil,
		WithAgentIdentities(map[string]requestctx.AgentIdentity{"k_agent": {AgentID: "support", TenantID: "acme"}})).Routes()

	for reason, want := range map[string]string{"end_turn": "stop", "max_tokens": "length", "refusal": "content_filter"} {
		provider.FinishReason = reason
		for path, body := range map[string]string{
			"/v1/agents/run":       `{"tenant_id":"acme","agent_name":"support","prompt":"tell a story"}`,
			"/v1/chat/completions": `{"model":"support","messages":[{"role":"user","content":"tell a story"}]}`,
		} {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer k_agent")
			rec := httptest.NewRecorder()
			routes.ServeHTTP(rec, req)
			require.Equal(t, http.StatusOK, rec.Code, "%s: %s", path, rec.Body.String())
			var out struct {
				FinishReason string `json:"finish_reason"`
				Currency     string `json:"currency"`
				Choices      []struct {
					FinishReason string `json:"finish_reason"`
				} `json:"choices"`
			}
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
			got := out.FinishReason
			if len(out.Choices) == 1 {
				got = out.Choices[0].FinishReason
			}
			assert.Equal(t, want, got, "%s after %s", path, reason)
			if path == "/v1/agents/run" {
				assert.Equal(t, "EUR", out.Currency, "the unit of `cost` (#751)")
			}
		}
	}
}
