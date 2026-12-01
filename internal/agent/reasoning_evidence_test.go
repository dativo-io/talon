package agent

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/attachment"
	"github.com/dativo-io/talon/internal/classifier"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/llm"
	"github.com/dativo-io/talon/internal/policy"
	"github.com/dativo-io/talon/internal/secrets"
	talonsession "github.com/dativo-io/talon/internal/session"
	"github.com/dativo-io/talon/internal/testutil"
)

// D1 (v1.18 security finding) on the native API boundary: the reasoning text
// a client sends (X-Talon-Reasoning, or _talon_reasoning in the body) went
// verbatim into every record of the run and into the session row. Both now
// hold what evidence.RecordableReasoning returns; the run is not refused
// because of the text, and the provider never receives it.
func TestRun_Reasoning_PersonalDataIsNotStoredVerbatim(t *testing.T) {
	const email = "jan.kowalski@example.com"
	dir := t.TempDir()
	policyPath := testutil.WriteBlockOnPIIPolicyFile(t, dir, "block-pii-agent", true)
	provider := &testutil.CapturingMockProvider{MockProvider: testutil.MockProvider{ProviderName: "openai", Content: "done"}}
	router := llm.NewRouter(&policy.ModelRoutingConfig{
		Tier0: &policy.TierConfig{Primary: "gpt-4"},
		Tier1: &policy.TierConfig{Primary: "gpt-4"},
		Tier2: &policy.TierConfig{Primary: "gpt-4"},
	}, map[string]llm.Provider{"openai": provider}, nil)
	secretsStore, err := secrets.NewSecretStore(filepath.Join(dir, "secrets.db"), testutil.TestEncryptionKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = secretsStore.Close() })
	evidenceStore, err := evidence.NewStore(filepath.Join(dir, "evidence.db"), testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = evidenceStore.Close() })
	sessions, err := talonsession.NewStore(filepath.Join(dir, "sessions.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = sessions.Close() })
	runner := NewRunner(RunnerConfig{
		PolicyDir: dir, DefaultPolicyPath: policyPath,
		Classifier: classifier.MustNewScanner(), AttScanner: attachment.MustNewScanner(), Extractor: attachment.NewExtractor(10),
		Router: router, Secrets: secretsStore, Evidence: evidenceStore, SessionStore: sessions,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := runner.Run(ctx, &RunRequest{
		TenantID: "acme", AgentName: "block-pii-agent", InvocationType: "api", PolicyPath: policyPath,
		Prompt:         "summarize the open tickets",
		AgentReasoning: "Refund approved for " + email,
	})
	require.NoError(t, err)
	require.True(t, resp.PolicyAllow, "the reasoning text never refuses a run: %s", resp.DenyReason)
	assert.Equal(t, "summarize the open tickets", provider.GetLastPrompt(), "the provider receives the prompt, never the reasoning text")

	records, err := evidenceStore.List(ctx, "acme", "block-pii-agent", time.Time{}, time.Time{}, 20)
	require.NoError(t, err)
	require.NotEmpty(t, records)
	for i := range records {
		assert.Equal(t, "Refund approved for [EMAIL]", records[i].AgentReasoning, "record %s", records[i].ID)
		ok, err := evidenceStore.Verify(ctx, records[i].ID)
		require.NoError(t, err)
		assert.True(t, ok, "record %s verifies", records[i].ID)
	}
	sess, err := sessions.Get(ctx, resp.SessionID, "acme")
	require.NoError(t, err)
	assert.Equal(t, "Refund approved for [EMAIL]", sess.Reasoning, "the session row holds the same redacted text")
}
