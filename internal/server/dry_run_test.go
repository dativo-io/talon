package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/agent"
	"github.com/dativo-io/talon/internal/attachment"
	"github.com/dativo-io/talon/internal/classifier"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/llm"
	"github.com/dativo-io/talon/internal/policy"
	"github.com/dativo-io/talon/internal/requestctx"
	"github.com/dativo-io/talon/internal/secrets"
	"github.com/dativo-io/talon/internal/testutil"
)

// countedProvider counts the requests that reach the provider.
type countedProvider struct {
	*testutil.MockProvider
	calls atomic.Int64
}

func (p *countedProvider) Generate(ctx context.Context, req *llm.Request) (*llm.Response, error) {
	p.calls.Add(1)
	return p.MockProvider.Generate(ctx, req)
}

// A dry run over the run API reports the destination a run would call, the
// refusal a run would get, or that the destination could not be established
// (#432). It keeps the fields of the answer and calls no provider.
func TestNativeAPI_DryRunReportsTheDestination(t *testing.T) {
	const iban = "Refund the customer to IBAN DE89370400440532013000 today"
	type fixture struct {
		routes   http.Handler
		provider *countedProvider
	}
	served := func(t *testing.T, configured bool, opts ...Option) fixture {
		t.Helper()
		dir := t.TempDir()
		policyPath := testutil.WriteBlockOnPIIPolicyFile(t, dir, "support", false)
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
		provider := &countedProvider{MockProvider: &testutil.MockProvider{ProviderName: "openai"}}
		providers := map[string]llm.Provider{}
		if configured {
			providers["openai"] = provider
		}
		runner := agent.NewRunner(agent.RunnerConfig{
			PolicyDir: dir, DefaultPolicyPath: policyPath,
			Classifier: classifier.MustNewScanner(), AttScanner: attachment.MustNewScanner(), Extractor: attachment.NewExtractor(10),
			Router:  llm.NewRouter(pol.Policies.ModelRouting, providers, nil),
			Secrets: secretsStore, Evidence: evStore,
		})
		opts = append(opts, WithAgentIdentities(map[string]requestctx.AgentIdentity{"k_agent": {AgentID: "support", TenantID: "acme"}}))
		return fixture{routes: NewServer(runner, evStore, nil, engine, pol, policyPath, secretsStore, "admin-secret", nil, opts...).Routes(), provider: provider}
	}
	run := func(t *testing.T, f fixture, prompt string, dryRun bool) (int, map[string]any) {
		t.Helper()
		raw, err := json.Marshal(map[string]any{"tenant_id": "acme", "agent_name": "support", "prompt": prompt, "dry_run": dryRun})
		require.NoError(t, err)
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/agents/run", strings.NewReader(string(raw)))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer k_agent")
		rec := httptest.NewRecorder()
		f.routes.ServeHTTP(rec, req)
		var body map[string]any
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body), rec.Body.String())
		return rec.Code, body
	}

	t.Run("the destination a run would call", func(t *testing.T) {
		f := served(t, true)
		code, body := run(t, f, "hello", true)
		require.Equal(t, http.StatusOK, code, "%v", body)
		assert.Equal(t, map[string]any{
			"provider": "openai", "model": "gpt-4", "input_tier": float64(0), "degraded": false, "memory_not_read": false,
		}, body["dry_run"])
		for _, key := range []string{"response", "evidence_id", "cost", "duration_ms", "model_used", "tools_called", "input_tokens", "output_tokens", "finish_reason", "session_id"} {
			assert.Contains(t, body, key, "the answer keeps its fields")
		}
		assert.Zero(t, f.provider.calls.Load(), "a dry run calls no provider")
	})

	t.Run("a run has no dry_run object", func(t *testing.T) {
		f := served(t, true)
		code, body := run(t, f, "hello", false)
		require.Equal(t, http.StatusOK, code, "%v", body)
		assert.NotContains(t, body, "dry_run")
		assert.EqualValues(t, 1, f.provider.calls.Load())
	})

	t.Run("the refusal a run would get", func(t *testing.T) {
		// Under a sovereignty mode confidential data goes to a local provider
		// only, and the use case routes it to a cloud model.
		f := served(t, true, WithSovereigntyMode("global"))
		code, body := run(t, f, iban, true)
		require.Equal(t, http.StatusForbidden, code, "%v", body)
		assert.Equal(t, "policy_denied", body["error"])
		assert.Contains(t, body["message"], "no provider allowed by routing policy for tier 2")
		assert.Zero(t, f.provider.calls.Load())
	})

	t.Run("a destination that cannot be established", func(t *testing.T) {
		// No configured provider serves the model: not a refusal, and not a
		// check that passed.
		f := served(t, false)
		code, body := run(t, f, "hello", true)
		require.Equal(t, http.StatusConflict, code, "%v", body)
		assert.Equal(t, "conflict", body["error"])
		assert.Contains(t, body["message"], "dry run: the destination could not be resolved")
		assert.NotContains(t, body, "dry_run")
	})

	t.Run("a destination that cannot be established, under a sovereignty mode", func(t *testing.T) {
		// A provider that is missing is not what a sovereignty rule refused:
		// the same answer as without a mode, and not a 403.
		f := served(t, false, WithSovereigntyMode("global"))
		code, body := run(t, f, "hello", true)
		require.Equal(t, http.StatusConflict, code, "%v", body)
		assert.Equal(t, "conflict", body["error"])
		assert.Contains(t, body["message"], "dry run: the destination could not be resolved")
	})
}
