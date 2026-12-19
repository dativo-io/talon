package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/attachment"
	"github.com/dativo-io/talon/internal/cache"
	"github.com/dativo-io/talon/internal/classifier"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/llm"
	"github.com/dativo-io/talon/internal/policy"
	talonprompt "github.com/dativo-io/talon/internal/prompt"
	"github.com/dativo-io/talon/internal/secrets"
	"github.com/dativo-io/talon/internal/testutil"
)

var updateMountGolden = flag.Bool("update-mount-golden", false, "rewrite testdata/context_mounts/*.golden.json")

const mountAgent = "mount-agent"

// recordingProvider is the fake provider of these tests: it records every
// request it receives, so a test can prove what left Talon (and that nothing
// did), and answers with a fixed reply.
type recordingProvider struct {
	testutil.MockProvider
	mu    sync.Mutex
	calls []llm.Request
}

func (p *recordingProvider) Generate(ctx context.Context, req *llm.Request) (*llm.Response, error) {
	p.mu.Lock()
	cp := *req
	cp.Messages = append([]llm.Message(nil), req.Messages...)
	p.calls = append(p.calls, cp)
	p.mu.Unlock()
	return p.MockProvider.Generate(ctx, req)
}

func (p *recordingProvider) requests() []llm.Request {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]llm.Request(nil), p.calls...)
}

// outbound is everything the provider received, joined, for substring checks.
func (p *recordingProvider) outbound() string {
	var b strings.Builder
	for _, r := range p.requests() {
		for _, m := range r.Messages {
			b.WriteString(m.Content)
			b.WriteString("\n")
		}
	}
	return b.String()
}

type mountPolicy struct {
	mounts         string // YAML list under context.shared_mounts; "" = no context section
	redactInput    bool
	blockOnPII     bool
	includePrompts bool
	humanOversight string
}

func writeMountPolicy(t *testing.T, dir string, p mountPolicy) {
	t.Helper()
	y := `
agent:
  name: "` + mountAgent + `"
  version: "1.0.0"
policies:
  cost_limits:
    per_request: 100.0
    daily: 1000.0
    monthly: 10000.0
  data_classification:
    input_scan: true
    output_scan: true
    redact_input: ` + boolStr(p.redactInput) + `
    redact_output: false
    block_on_pii: ` + boolStr(p.blockOnPII) + `
  model_routing:
    tier_0:
      primary: "gpt-tier0"
    tier_1:
      primary: "gpt-tier1"
    tier_2:
      primary: "gpt-tier2"
`
	if p.includePrompts {
		y += "audit:\n  log_level: detailed\n  include_prompts: true\n"
	}
	if p.humanOversight != "" {
		y += "compliance:\n  human_oversight: " + p.humanOversight + "\n"
	}
	if p.mounts != "" {
		y += "context:\n  shared_mounts:\n" + p.mounts
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, mountAgent+".talon.yaml"), []byte(y), 0o600))
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// writeMountFile writes a synthetic context file under dir/ctx and returns
// the YAML entry that mounts it.
func writeMountFile(t *testing.T, dir, name, classification, content string) string {
	t.Helper()
	ctxDir := filepath.Join(dir, "ctx")
	require.NoError(t, os.MkdirAll(ctxDir, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(ctxDir, name+".md"), []byte(content), 0o600))
	return "    - name: " + name + "\n      path: ./ctx/" + name + ".md\n      classification: " + classification + "\n"
}

type mountHarness struct {
	runner   *Runner
	provider *recordingProvider
	evidence *evidence.Store
	prompts  *talonprompt.Store
	cache    *cache.Store
	plans    *PlanReviewStore
}

func newMountHarness(t *testing.T, dir, reply string, cls classifier.Facade) *mountHarness {
	t.Helper()
	if cls == nil {
		cls = classifier.MustNewScanner()
	}
	secretsStore, err := secrets.NewSecretStore(filepath.Join(dir, "secrets.db"), testutil.TestEncryptionKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = secretsStore.Close() })
	evidenceStore, err := evidence.NewStore(filepath.Join(dir, "evidence.db"), testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = evidenceStore.Close() })
	promptStore, err := talonprompt.NewStore(filepath.Join(dir, "prompts.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = promptStore.Close() })
	cacheStore, err := cache.NewStore(filepath.Join(dir, "cache.db"), testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = cacheStore.Close() })
	cachePolicy, err := cache.NewEvaluator(context.Background())
	require.NoError(t, err)
	planDB, err := sql.Open("sqlite3", filepath.Join(dir, "plans.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = planDB.Close() })
	plans, err := NewPlanReviewStore(planDB)
	require.NoError(t, err)

	prov := &recordingProvider{MockProvider: testutil.MockProvider{ProviderName: "openai", Content: reply}}
	router := llm.NewRouter(&policy.ModelRoutingConfig{
		Tier0: &policy.TierConfig{Primary: "gpt-tier0"},
		Tier1: &policy.TierConfig{Primary: "gpt-tier1"},
		Tier2: &policy.TierConfig{Primary: "gpt-tier2"},
	}, map[string]llm.Provider{"openai": prov}, nil)

	return &mountHarness{
		runner: NewRunner(RunnerConfig{
			PolicyDir:     dir,
			Classifier:    cls,
			AttScanner:    attachment.MustNewScanner(),
			Extractor:     attachment.NewExtractor(10),
			Router:        router,
			Secrets:       secretsStore,
			Evidence:      evidenceStore,
			PromptStore:   promptStore,
			PlanReview:    plans,
			CacheStore:    cacheStore,
			CacheEmbedder: cache.NewBM25(),
			CachePolicy:   cachePolicy,
			CacheConfig:   &RunnerCacheConfig{Enabled: true, DefaultTTL: 3600},
		}),
		provider: prov,
		evidence: evidenceStore,
		prompts:  promptStore,
		cache:    cacheStore,
		plans:    plans,
	}
}

func (h *mountHarness) run(t *testing.T, prompt string) (*RunResponse, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return h.runner.Run(ctx, &RunRequest{
		TenantID:       "default",
		AgentName:      mountAgent,
		Prompt:         prompt,
		InvocationType: "manual",
	})
}

func (h *mountHarness) records(t *testing.T) []evidence.Evidence {
	t.Helper()
	recs, err := h.evidence.List(context.Background(), "default", mountAgent,
		time.Now().Add(-time.Hour), time.Now().Add(time.Hour), 100)
	require.NoError(t, err)
	sort.SliceStable(recs, func(i, j int) bool { return recs[i].Timestamp.Before(recs[j].Timestamp) })
	return recs
}

// stored is every text Talon persisted for the agent: signed records and
// their steps, prompt versions and cache entries.
func (h *mountHarness) stored(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	var b strings.Builder
	for _, ev := range h.records(t) {
		raw, err := json.Marshal(ev)
		require.NoError(t, err)
		b.Write(raw)
		steps, err := h.evidence.ListStepsByCorrelationID(ctx, ev.CorrelationID)
		require.NoError(t, err)
		for _, s := range steps {
			raw, err := json.Marshal(s)
			require.NoError(t, err)
			b.Write(raw)
		}
	}
	versions, err := h.prompts.List(ctx, "default", mountAgent, 100)
	require.NoError(t, err)
	for _, v := range versions {
		b.WriteString(v.Content)
	}
	entries, err := h.cache.ListByTenant(ctx, "default")
	require.NoError(t, err)
	for _, e := range entries {
		b.WriteString(e.ResponseText)
		b.Write(e.EmbeddingData)
	}
	return b.String()
}

// volatileKeys differ between two identical runs (ids, clocks, signatures).
var volatileKeys = map[string]bool{
	"id": true, "correlation_id": true, "session_id": true, "timestamp": true,
	"signature": true, "duration_ms": true, "created_at": true, "evidence_id": true,
}

func dropVolatile(v interface{}) interface{} {
	switch x := v.(type) {
	case map[string]interface{}:
		for k := range x {
			if volatileKeys[k] {
				delete(x, k)
				continue
			}
			x[k] = dropVolatile(x[k])
		}
	case []interface{}:
		for i := range x {
			x[i] = dropVolatile(x[i])
		}
	}
	return v
}

// observation is what one run left behind, minus volatile identifiers.
func (h *mountHarness) observation(t *testing.T) map[string]interface{} {
	t.Helper()
	ctx := context.Background()
	toMap := func(v interface{}) interface{} {
		raw, err := json.Marshal(v)
		require.NoError(t, err)
		var out interface{}
		require.NoError(t, json.Unmarshal(raw, &out))
		return dropVolatile(out)
	}
	var recs, steps []interface{}
	for _, ev := range h.records(t) {
		recs = append(recs, toMap(ev))
		ss, err := h.evidence.ListStepsByCorrelationID(ctx, ev.CorrelationID)
		require.NoError(t, err)
		for _, s := range ss {
			steps = append(steps, toMap(s))
		}
	}
	versions, err := h.prompts.List(ctx, "default", mountAgent, 100)
	require.NoError(t, err)
	var prompts []string
	for _, v := range versions {
		prompts = append(prompts, v.Content)
	}
	entries, err := h.cache.ListByTenant(ctx, "default")
	require.NoError(t, err)
	var calls []interface{}
	for _, r := range h.provider.requests() {
		calls = append(calls, map[string]interface{}{"model": r.Model, "messages": toMap(r.Messages)})
	}
	return map[string]interface{}{
		"provider_calls": calls,
		"records":        recs,
		"steps":          steps,
		"prompt_store":   prompts,
		"cache_entries":  len(entries),
	}
}

// TestRun_WithoutContextMounts_Unchanged pins what a native run without
// context mounts sends and stores, so the context-mount handling cannot
// change it.
func TestRun_WithoutContextMounts_Unchanged(t *testing.T) {
	cases := []struct {
		name   string
		policy mountPolicy
		prompt string
	}{
		{"clean_prompt", mountPolicy{includePrompts: true}, "Summarise the quarterly plan in three bullet points"},
		{"redacted_prompt", mountPolicy{includePrompts: true, redactInput: true}, piiPrompt},
		{"no_audit_prompts", mountPolicy{}, "List the open items"},
	}
	got := map[string]interface{}{}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeMountPolicy(t, dir, tc.policy)
			h := newMountHarness(t, dir, "Here is the summary.", nil)
			resp, err := h.run(t, tc.prompt)
			require.NoError(t, err)
			require.True(t, resp.PolicyAllow)
			got[tc.name] = h.observation(t)
		})
	}
	raw, err := json.MarshalIndent(got, "", "  ")
	require.NoError(t, err)
	golden := filepath.Join("testdata", "context_mounts", "no_mounts.golden.json")
	if *updateMountGolden {
		require.NoError(t, os.MkdirAll(filepath.Dir(golden), 0o750))
		require.NoError(t, os.WriteFile(golden, append(raw, '\n'), 0o600))
	}
	want, err := os.ReadFile(golden)
	require.NoError(t, err)
	assert.JSONEq(t, string(want), string(raw))
}
