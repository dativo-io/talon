package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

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
	talonsession "github.com/dativo-io/talon/internal/session"
	"github.com/dativo-io/talon/internal/testutil"
)

// D1 (v1.18 security finding) on the native API: the reasoning text a client
// sends in X-Talon-Reasoning or _talon_reasoning went verbatim into the
// signed record and the sessions.reasoning column, even under a policy that
// blocks personal data. Both now hold the redacted, bounded text; the run is
// not refused because of it.
func TestAgentRun_Reasoning_PersonalDataIsNotStoredVerbatim(t *testing.T) {
	const email = "jan.kowalski@example.com"
	for _, tc := range []struct {
		name   string
		header string
		body   string
	}{
		{name: "header", header: "Refund approved for " + email},
		{name: "body field", body: "Refund approved for " + email},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			policyPath := testutil.WriteBlockOnPIIPolicyFile(t, dir, "block-pii-agent", true)
			pol, err := policy.LoadPolicy(context.Background(), policyPath, false, dir)
			require.NoError(t, err)
			engine, err := policy.NewEngine(context.Background(), pol)
			require.NoError(t, err)
			provider := &testutil.MockProvider{ProviderName: "openai", Content: "done"}
			router := llm.NewRouter(pol.Policies.ModelRouting, map[string]llm.Provider{"openai": provider}, nil)
			secretsStore, err := secrets.NewSecretStore(filepath.Join(dir, "secrets.db"), testutil.TestEncryptionKey)
			require.NoError(t, err)
			t.Cleanup(func() { _ = secretsStore.Close() })
			evStore, err := evidence.NewStore(filepath.Join(dir, "evidence.db"), testutil.TestSigningKey)
			require.NoError(t, err)
			t.Cleanup(func() { _ = evStore.Close() })
			sessions, err := talonsession.NewStore(filepath.Join(dir, "sessions.db"))
			require.NoError(t, err)
			t.Cleanup(func() { _ = sessions.Close() })
			runner := agent.NewRunner(agent.RunnerConfig{
				PolicyDir: dir, DefaultPolicyPath: policyPath,
				Classifier: classifier.MustNewScanner(), AttScanner: attachment.MustNewScanner(), Extractor: attachment.NewExtractor(10),
				Router: router, Secrets: secretsStore, Evidence: evStore, SessionStore: sessions,
			})
			srv := NewServer(runner, evStore, nil, engine, pol, policyPath, secretsStore, "admin-secret", nil, WithSessionStore(sessions),
				WithAgentIdentities(map[string]requestctx.AgentIdentity{"k_agent": {AgentID: "block-pii-agent", TenantID: "acme"}}))

			payload := map[string]any{"tenant_id": "acme", "agent_name": "block-pii-agent", "prompt": "summarize the open tickets"}
			if tc.body != "" {
				payload["_talon_reasoning"] = tc.body
			}
			raw, err := json.Marshal(payload)
			require.NoError(t, err)
			req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/agents/run", bytes.NewReader(raw))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer k_agent")
			if tc.header != "" {
				req.Header.Set("X-Talon-Reasoning", tc.header)
			}
			rec := httptest.NewRecorder()
			srv.Routes().ServeHTTP(rec, req)
			require.Equal(t, http.StatusOK, rec.Code, "the reasoning text never refuses a run: %s", rec.Body.String())
			var out struct {
				Response   string `json:"response"`
				EvidenceID string `json:"evidence_id"`
				SessionID  string `json:"session_id"`
			}
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
			assert.Equal(t, "done", out.Response, "the response is unaffected")

			ctx := context.Background()
			records, err := evStore.List(ctx, "acme", "block-pii-agent", time.Time{}, time.Time{}, 20)
			require.NoError(t, err)
			require.NotEmpty(t, records)
			for i := range records {
				assert.Equal(t, "Refund approved for [EMAIL]", records[i].AgentReasoning, "record %s", records[i].ID)
				ok, err := evStore.Verify(ctx, records[i].ID)
				require.NoError(t, err)
				assert.True(t, ok, "record %s verifies", records[i].ID)
			}
			require.NotEmpty(t, out.SessionID)
			sess, err := sessions.Get(ctx, out.SessionID, "acme")
			require.NoError(t, err)
			assert.Equal(t, "Refund approved for [EMAIL]", sess.Reasoning, "the session row holds the redacted text")
		})
	}
}
