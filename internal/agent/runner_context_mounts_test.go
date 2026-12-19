package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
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
	"github.com/dativo-io/talon/internal/memory"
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
	compliance     string // YAML body under compliance:; "" = no section
	memory         bool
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
	if p.compliance != "" {
		y += "compliance:\n" + p.compliance
	}
	if p.memory {
		y += "memory:\n  enabled: true\n  mode: active\n  allowed_categories:\n    - domain_knowledge\n"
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
	memory   *memory.Store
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
	memStore, err := memory.NewStore(filepath.Join(dir, "memory.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = memStore.Close() })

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
			Memory:        memStore,
		}),
		provider: prov,
		evidence: evidenceStore,
		prompts:  promptStore,
		cache:    cacheStore,
		plans:    plans,
		memory:   memStore,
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
	recs := h.records(t)
	for i := range recs {
		raw, err := json.Marshal(&recs[i])
		require.NoError(t, err)
		b.Write(raw)
		steps, err := h.evidence.ListStepsByCorrelationID(ctx, recs[i].CorrelationID)
		require.NoError(t, err)
		for j := range steps {
			raw, err := json.Marshal(&steps[j])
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
	mem, err := h.memory.List(ctx, "default", mountAgent, "", 100)
	require.NoError(t, err)
	for i := range mem {
		raw, err := json.Marshal(&mem[i])
		require.NoError(t, err)
		b.Write(raw)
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
	evs := h.records(t)
	for i := range evs {
		recs = append(recs, toMap(&evs[i]))
		ss, err := h.evidence.ListStepsByCorrelationID(ctx, evs[i].CorrelationID)
		require.NoError(t, err)
		for j := range ss {
			steps = append(steps, toMap(&ss[j]))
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

// Synthetic data only.
const (
	mountEmail   = "lena.vogel@example.de"
	mountIBAN    = "DE89370400440532013000"
	cleanPrompt  = "Draft a short welcome note for the new starters"
	mountPrivate = "door code 4711 for the archive room"
)

// failingMountScanner scans like the default scanner but cannot scan any
// text that carries its marker, the way an unavailable engine would fail.
type failingMountScanner struct{ *classifier.Scanner }

const scanFailMarker = "SCAN-UNAVAILABLE-MARKER"

func (f failingMountScanner) Analyze(ctx context.Context, text string) (*classifier.Classification, error) {
	if strings.Contains(text, scanFailMarker) {
		return nil, assert.AnError
	}
	return f.Scanner.Analyze(ctx, text)
}

// R1: mount text is scanned for PII and the run's classification carries it.
func TestRun_ContextMount_PIIIsDetected(t *testing.T) {
	dir := t.TempDir()
	writeMountPolicy(t, dir, mountPolicy{mounts: writeMountFile(t, dir, "contacts", "tier_0",
		"Escalations go to "+mountEmail+".")})
	h := newMountHarness(t, dir, "Welcome!", nil)

	resp, err := h.run(t, cleanPrompt)
	require.NoError(t, err)
	require.True(t, resp.PolicyAllow)

	recs := h.records(t)
	require.Len(t, recs, 1)
	assert.Contains(t, recs[0].Classification.PIIDetected, "email", "PII in mount text is part of the run's classification")
	assert.GreaterOrEqual(t, recs[0].Classification.InputTier, 1)
}

// R2: block_on_pii refuses a run whose mount text carries PII, and nothing
// reaches the provider.
func TestRun_ContextMount_PIIBlocks(t *testing.T) {
	dir := t.TempDir()
	writeMountPolicy(t, dir, mountPolicy{blockOnPII: true, mounts: writeMountFile(t, dir, "payroll", "tier_0",
		"Refunds go to "+mountIBAN+".")})
	h := newMountHarness(t, dir, "Welcome!", nil)

	resp, err := h.run(t, cleanPrompt)
	require.NoError(t, err)
	assert.False(t, resp.PolicyAllow)
	assert.Empty(t, h.provider.requests(), "a blocked run must not reach the provider")
	recs := h.records(t)
	require.Len(t, recs, 1)
	assert.Equal(t, "block_on_pii", recs[0].PolicyDecision.Action)
}

// R3: input redaction covers mount text, also when the prompt itself is clean.
func TestRun_ContextMount_PIIIsRedacted(t *testing.T) {
	dir := t.TempDir()
	writeMountPolicy(t, dir, mountPolicy{redactInput: true, mounts: writeMountFile(t, dir, "contacts", "tier_0",
		"Escalations go to "+mountEmail+".")})
	h := newMountHarness(t, dir, "Welcome!", nil)

	resp, err := h.run(t, cleanPrompt)
	require.NoError(t, err)
	require.True(t, resp.PolicyAllow)
	out := h.provider.outbound()
	require.NotEmpty(t, out)
	assert.NotContains(t, out, mountEmail, "redaction must cover mount text")
	assert.Contains(t, out, "Escalations go to")
	assert.NotContains(t, h.stored(t), mountEmail)
}

// R4: the mount's tier, including the tier its PII implies, routes the run.
func TestRun_ContextMount_TierRoutes(t *testing.T) {
	dir := t.TempDir()
	writeMountPolicy(t, dir, mountPolicy{mounts: writeMountFile(t, dir, "payroll", "tier_0",
		"Refunds go to "+mountIBAN+".")})
	h := newMountHarness(t, dir, "Welcome!", nil)

	resp, err := h.run(t, cleanPrompt)
	require.NoError(t, err)
	require.True(t, resp.PolicyAllow)
	reqs := h.provider.requests()
	require.Len(t, reqs, 1)
	assert.Equal(t, "gpt-tier2", reqs[0].Model, "IBAN in a mount makes the run tier 2")
	assert.Equal(t, 2, h.records(t)[0].Classification.InputTier)
}

// R4/R6: the policy decision sees the mount tier; a dry run reports it.
func TestRun_ContextMount_TierBeforeDecision(t *testing.T) {
	dir := t.TempDir()
	writeMountPolicy(t, dir, mountPolicy{mounts: writeMountFile(t, dir, "board", "tier_2", "Board minutes.")})
	h := newMountHarness(t, dir, "Welcome!", nil)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	resp, err := h.runner.Run(ctx, &RunRequest{
		TenantID: "default", AgentName: mountAgent, Prompt: cleanPrompt, InvocationType: "manual", DryRun: true,
	})
	require.NoError(t, err)
	require.True(t, resp.PolicyAllow)
	assert.Equal(t, 2, resp.InputTier)
	require.Len(t, h.records(t), 1)
	assert.Equal(t, 2, h.records(t)[0].Classification.InputTier)
}

// R5: plan review is decided on the mount tier: a tier_2 mount gates the
// run for review and nothing reaches the provider.
func TestRun_ContextMount_TierGatesPlanReview(t *testing.T) {
	dir := t.TempDir()
	writeMountPolicy(t, dir, mountPolicy{
		compliance: "  human_oversight: on-demand\n  plan_review:\n    require_for_tier: tier_2\n",
		mounts:     writeMountFile(t, dir, "board", "tier_2", "Board minutes."),
	})
	h := newMountHarness(t, dir, "Welcome!", nil)

	resp, err := h.run(t, cleanPrompt)
	require.NoError(t, err)
	assert.NotEmpty(t, resp.PlanPending, "a tier_2 mount requires plan review")
	assert.Empty(t, h.provider.requests())
	plan, err := h.plans.Get(context.Background(), resp.PlanPending, "default")
	require.NoError(t, err)
	assert.Equal(t, 2, plan.DataTier)
	assert.NotContains(t, plan.Prompt, "Board minutes", "the stored plan holds the caller's prompt, not mount text")
}

// R6: every dispatch path governs mounts the same way: triggers
// (scheduler, webhook) and approved-plan dispatch go through Run.
func TestRun_ContextMount_EveryDispatchPath(t *testing.T) {
	setup := func(t *testing.T) *mountHarness {
		dir := t.TempDir()
		writeMountPolicy(t, dir, mountPolicy{blockOnPII: true, mounts: writeMountFile(t, dir, "payroll", "tier_0",
			"Refunds go to "+mountIBAN+".")})
		return newMountHarness(t, dir, "Welcome!", nil)
	}
	t.Run("trigger", func(t *testing.T) {
		h := setup(t)
		_ = h.runner.RunFromTrigger(context.Background(), mountAgent, cleanPrompt, "webhook:intake")
		assert.Empty(t, h.provider.requests())
		require.Len(t, h.records(t), 1)
		assert.Equal(t, "block_on_pii", h.records(t)[0].PolicyDecision.Action)
	})
	t.Run("approved_plan_dispatch", func(t *testing.T) {
		h := setup(t)
		resp, err := h.runner.Run(context.Background(), &RunRequest{
			TenantID: "default", AgentName: mountAgent, Prompt: cleanPrompt, InvocationType: "plan_dispatch",
			BypassPlanReview: true,
		})
		require.NoError(t, err)
		assert.False(t, resp.PolicyAllow)
		assert.Empty(t, h.provider.requests())
	})
}

// R10: a mount that cannot be read, cannot be scanned or does not close
// its <private> section refuses the run with a signed record naming the
// mount; nothing reaches the provider.
func TestRun_ContextMount_FailsClosed(t *testing.T) {
	cases := []struct {
		name    string
		mount   func(t *testing.T, dir string) string
		scanner classifier.Facade
	}{
		{"missing", func(t *testing.T, dir string) string {
			return "    - name: handbook\n      path: ./ctx/absent.md\n      classification: tier_0\n"
		}, nil},
		{"unclosed_private", func(t *testing.T, dir string) string {
			return writeMountFile(t, dir, "handbook", "tier_0", "Hours 9-17\n<private>"+mountPrivate)
		}, nil},
		{"scanner_unavailable", func(t *testing.T, dir string) string {
			return writeMountFile(t, dir, "handbook", "tier_0", "Hours 9-17 "+scanFailMarker)
		}, failingMountScanner{classifier.MustNewScanner()}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeMountPolicy(t, dir, mountPolicy{mounts: tc.mount(t, dir)})
			h := newMountHarness(t, dir, "Welcome!", tc.scanner)

			resp, err := h.run(t, cleanPrompt)
			require.NoError(t, err)
			require.NotNil(t, resp)
			assert.False(t, resp.PolicyAllow)
			assert.Contains(t, resp.DenyReason, "context_mount_unavailable")
			assert.Contains(t, resp.DenyReason, `"handbook"`)
			assert.Empty(t, h.provider.requests(), "the run must not proceed without its mount")
			recs := h.records(t)
			require.Len(t, recs, 1)
			assert.False(t, recs[0].PolicyDecision.Allowed)
			require.NotEmpty(t, recs[0].PolicyDecision.Reasons)
			assert.Contains(t, recs[0].PolicyDecision.Reasons[0], `context_mount_unavailable: mount "handbook"`)
			assert.NotContains(t, h.stored(t), mountPrivate)
		})
	}
}

// R7: a <private> section goes to the provider only as the mount's tier
// allows: its PII counts toward the tier that routes the run.
func TestRun_ContextMount_PrivateSectionRoutedByItsTier(t *testing.T) {
	dir := t.TempDir()
	writeMountPolicy(t, dir, mountPolicy{mounts: writeMountFile(t, dir, "finance", "tier_0",
		"Invoices are due in 30 days.\n<private>Settlement account "+mountIBAN+"</private>")})
	h := newMountHarness(t, dir, "Welcome!", nil)

	resp, err := h.run(t, cleanPrompt)
	require.NoError(t, err)
	require.True(t, resp.PolicyAllow)
	reqs := h.provider.requests()
	require.Len(t, reqs, 1)
	assert.Equal(t, "gpt-tier2", reqs[0].Model, "PII inside a <private> section raises the run's tier")
	assert.NotContains(t, h.stored(t), mountIBAN)
}

// R8: no stored copy of the run holds a <private> section: prompt versions,
// step summaries and the semantic cache (bypassed for such runs).
func TestRun_ContextMount_PrivateSectionNotStored(t *testing.T) {
	for _, redact := range []bool{false, true} {
		t.Run("redact_input="+boolStr(redact), func(t *testing.T) {
			dir := t.TempDir()
			writeMountPolicy(t, dir, mountPolicy{includePrompts: true, redactInput: redact, mounts: writeMountFile(t, dir, "office", "tier_0",
				"Escalations go to "+mountEmail+".\n<private>"+mountPrivate+"</private>\nLunch at noon.")})
			h := newMountHarness(t, dir, "Welcome!", nil)

			resp, err := h.run(t, cleanPrompt)
			require.NoError(t, err)
			require.True(t, resp.PolicyAllow)
			assert.Contains(t, h.provider.outbound(), mountPrivate, "the provider receives the private section in-session")
			stored := h.stored(t)
			assert.NotContains(t, stored, mountPrivate)
			assert.NotContains(t, stored, "door code 4711")

			ctx := context.Background()
			versions, err := h.prompts.List(ctx, "default", mountAgent, 10)
			require.NoError(t, err)
			for _, v := range versions {
				assert.NotContains(t, v.Content, mountPrivate)
			}
			steps, err := h.evidence.ListStepsByCorrelationID(ctx, h.records(t)[0].CorrelationID)
			require.NoError(t, err)
			require.Len(t, steps, 1)
			assert.Contains(t, steps[0].InputSummary, "Escalations go to", "the step keeps the public mount text")
			assert.NotContains(t, steps[0].InputSummary, mountPrivate)
			n, err := h.cache.CountByTenant(ctx, "default")
			require.NoError(t, err)
			assert.Zero(t, n, "a run with private mount text bypasses the cache")
		})
	}
}

// R9: when the model or a provider error repeats private mount text, the
// stored records, steps and memory leave it out; the caller's response is
// returned as the model wrote it.
func TestRun_ContextMount_PrivateEchoNotRecorded(t *testing.T) {
	mountBody := "Office hours 9-17.\n<private>" + mountPrivate + "\nalarm reset phrase blue heron</private>"
	t.Run("model_echo", func(t *testing.T) {
		dir := t.TempDir()
		writeMountPolicy(t, dir, mountPolicy{memory: true, mounts: writeMountFile(t, dir, "office", "tier_0", mountBody)})
		reply := "Noted: " + mountPrivate + ". Also: alarm reset phrase blue heron."
		h := newMountHarness(t, dir, reply, nil)

		resp, err := h.run(t, cleanPrompt)
		require.NoError(t, err)
		require.True(t, resp.PolicyAllow)
		assert.Equal(t, reply, resp.Response, "the caller's response is not altered")
		mem, err := h.memory.List(context.Background(), "default", mountAgent, "", 10)
		require.NoError(t, err)
		require.NotEmpty(t, mem, "the run wrote a memory observation")
		stored := h.stored(t)
		assert.NotContains(t, stored, mountPrivate)
		assert.NotContains(t, stored, "alarm reset phrase blue heron")
		assert.Contains(t, stored, privateScrubbed)
	})
	t.Run("provider_error", func(t *testing.T) {
		dir := t.TempDir()
		writeMountPolicy(t, dir, mountPolicy{mounts: writeMountFile(t, dir, "office", "tier_0", mountBody)})
		h := newMountHarness(t, dir, "", nil)
		h.provider.Err = errors.New("upstream rejected the request near: " + mountPrivate)

		_, err := h.run(t, cleanPrompt)
		require.Error(t, err)
		require.NotEmpty(t, h.records(t))
		assert.NotContains(t, h.stored(t), mountPrivate)
	})
}
