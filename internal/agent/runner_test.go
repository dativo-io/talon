package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/attachment"
	"github.com/dativo-io/talon/internal/classifier"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/llm"
	"github.com/dativo-io/talon/internal/memory"
	"github.com/dativo-io/talon/internal/policy"
	"github.com/dativo-io/talon/internal/pricing"
	"github.com/dativo-io/talon/internal/secrets"
	talonsession "github.com/dativo-io/talon/internal/session"
	"github.com/dativo-io/talon/internal/testutil"
)

func TestInferCategoryTypeAndMemType(t *testing.T) {
	tests := []struct {
		name    string
		resp    *RunResponse
		wantCat string
		wantObs string
		wantMem string
	}{
		{
			name:    "deny → policy_hit + episodic",
			resp:    &RunResponse{DenyReason: "budget exceeded"},
			wantCat: memory.CategoryPolicyHit,
			wantObs: memory.ObsDecision,
			wantMem: memory.MemTypeEpisodic,
		},
		{
			name:    "tool use → tool_approval + episodic",
			resp:    &RunResponse{ToolsCalled: []string{"search"}},
			wantCat: memory.CategoryToolApproval,
			wantObs: memory.ObsToolUse,
			wantMem: memory.MemTypeEpisodic,
		},
		{
			name:    "high cost → cost_decision + episodic",
			resp:    &RunResponse{Cost: 0.15},
			wantCat: memory.CategoryCostDecision,
			wantObs: memory.ObsDecision,
			wantMem: memory.MemTypeEpisodic,
		},
		{
			name:    "content prefer → user_preferences + semantic",
			resp:    &RunResponse{Response: "User said they prefer dark mode"},
			wantCat: memory.CategoryUserPreferences,
			wantObs: memory.ObsLearning,
			wantMem: memory.MemTypeSemanticFact,
		},
		{
			name:    "content procedure → procedure_improvements + procedural",
			resp:    &RunResponse{Response: "Step 1: do X. Procedure for onboarding."},
			wantCat: memory.CategoryProcedureImprovements,
			wantObs: memory.ObsLearning,
			wantMem: memory.MemTypeProcedural,
		},
		{
			name:    "content correction → factual_corrections + semantic",
			resp:    &RunResponse{Response: "Actually the date was wrong, updated to 2024"},
			wantCat: memory.CategoryFactualCorrections,
			wantObs: memory.ObsLearning,
			wantMem: memory.MemTypeSemanticFact,
		},
		{
			name:    "default → domain_knowledge + semantic",
			resp:    &RunResponse{Response: "General reply with no keywords"},
			wantCat: memory.CategoryDomainKnowledge,
			wantObs: memory.ObsLearning,
			wantMem: memory.MemTypeSemanticFact,
		},
		// Bare "like" was removed: common phrases must not be classified as user_preferences
		{
			name:    "looks like → domain_knowledge not user_preferences",
			resp:    &RunResponse{Response: "It looks like the request was successful."},
			wantCat: memory.CategoryDomainKnowledge,
			wantObs: memory.ObsLearning,
			wantMem: memory.MemTypeSemanticFact,
		},
		{
			name:    "likely / likewise → domain_knowledge not user_preferences",
			resp:    &RunResponse{Response: "This is likely correct. Likewise for the other case."},
			wantCat: memory.CategoryDomainKnowledge,
			wantObs: memory.ObsLearning,
			wantMem: memory.MemTypeSemanticFact,
		},
		{
			name:    "would like to → domain_knowledge not user_preferences",
			resp:    &RunResponse{Response: "The user would like to receive a summary."},
			wantCat: memory.CategoryDomainKnowledge,
			wantObs: memory.ObsLearning,
			wantMem: memory.MemTypeSemanticFact,
		},
		{
			name:    "explicit I like → user_preferences",
			resp:    &RunResponse{Response: "User said: I like getting reports in PDF."},
			wantCat: memory.CategoryUserPreferences,
			wantObs: memory.ObsLearning,
			wantMem: memory.MemTypeSemanticFact,
		},
		{
			name:    "best practice → procedure_improvements",
			resp:    &RunResponse{Response: "Best practice: run validation before deploy."},
			wantCat: memory.CategoryProcedureImprovements,
			wantObs: memory.ObsLearning,
			wantMem: memory.MemTypeProcedural,
		},
		{
			name:    "no longer → factual_corrections",
			resp:    &RunResponse{Response: "The budget is no longer 1M; it was updated to 2M."},
			wantCat: memory.CategoryFactualCorrections,
			wantObs: memory.ObsLearning,
			wantMem: memory.MemTypeSemanticFact,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cat, obs, mem := inferCategoryTypeAndMemType(tt.resp)
			assert.Equal(t, tt.wantCat, cat)
			assert.Equal(t, tt.wantObs, obs)
			assert.Equal(t, tt.wantMem, mem)
		})
	}
}

func TestEntityNames(t *testing.T) {
	tests := []struct {
		name     string
		entities []classifier.PIIEntity
		want     []string
	}{
		{
			name:     "empty",
			entities: nil,
			want:     nil,
		},
		{
			name: "deduplicates types",
			entities: []classifier.PIIEntity{
				{Type: "EMAIL_ADDRESS", Value: "a@b.com"},
				{Type: "EMAIL_ADDRESS", Value: "c@d.com"},
				{Type: "PHONE_NUMBER", Value: "+49123456"},
			},
			want: []string{"EMAIL_ADDRESS", "PHONE_NUMBER"},
		},
		{
			name: "single entity",
			entities: []classifier.PIIEntity{
				{Type: "IBAN_CODE", Value: "DE89370400440532013000"},
			},
			want: []string{"IBAN_CODE"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := entityNames(tt.entities)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestComplianceFromPolicy(t *testing.T) {
	t.Run("nil compliance", func(t *testing.T) {
		pol := &policy.Policy{}
		c := complianceFromPolicy(pol)
		assert.Nil(t, c.Frameworks)
		assert.Empty(t, c.DataLocation)
	})

	t.Run("with compliance", func(t *testing.T) {
		pol := &policy.Policy{
			Compliance: &policy.ComplianceConfig{
				Frameworks:    []string{"gdpr", "nis2"},
				DataResidency: "eu-west-1",
			},
		}
		c := complianceFromPolicy(pol)
		assert.Equal(t, []string{"gdpr", "nis2"}, c.Frameworks)
		assert.Equal(t, "eu-west-1", c.DataLocation)
	})
}

func TestFormatMemoryIndexForPrompt(t *testing.T) {
	t.Run("empty", func(t *testing.T) {
		got := formatMemoryIndexForPrompt(nil)
		assert.Empty(t, got)
		got = formatMemoryIndexForPrompt([]memory.IndexEntry{})
		assert.Empty(t, got)
	})
	t.Run("single entry", func(t *testing.T) {
		entries := []memory.IndexEntry{
			{
				ID:              "mem_1",
				Category:        memory.CategoryDomainKnowledge,
				Title:           "A learning",
				ObservationType: memory.ObsLearning,
				TrustScore:      70,
				ReviewStatus:    "auto_approved",
				Timestamp:       time.Date(2025, 1, 15, 0, 0, 0, 0, time.UTC),
			},
		}
		got := formatMemoryIndexForPrompt(entries)
		assert.Contains(t, got, "[AGENT MEMORY INDEX]")
		assert.Contains(t, got, "[END MEMORY INDEX]")
		assert.Contains(t, got, "mem_1")
		assert.Contains(t, got, "domain_knowledge")
		assert.Contains(t, got, "✓")
	})
	t.Run("pending_review excluded from prompt", func(t *testing.T) {
		entries := []memory.IndexEntry{
			{
				ID:              "mem_2",
				Category:        memory.CategoryPolicyHit,
				Title:           "Denied",
				ObservationType: memory.ObsDecision,
				TrustScore:      40,
				ReviewStatus:    "pending_review",
				Timestamp:       time.Date(2025, 1, 16, 0, 0, 0, 0, time.UTC),
			},
		}
		got := formatMemoryIndexForPrompt(entries)
		assert.Empty(t, got, "pending_review entries should not appear in prompt")
	})
	t.Run("entries ordered by trust descending so highest-trust context appears first", func(t *testing.T) {
		// When multiple entries are injected, highest-trust should appear first so the model prioritizes it.
		entries := []memory.IndexEntry{
			{
				ID: "mem_low", Category: memory.CategoryDomainKnowledge, Title: "Low trust", TrustScore: 70,
				ReviewStatus: "auto_approved", Timestamp: time.Date(2025, 1, 14, 0, 0, 0, 0, time.UTC),
			},
			{
				ID: "mem_high", Category: memory.CategoryDomainKnowledge, Title: "High trust", TrustScore: 90,
				ReviewStatus: "auto_approved", Timestamp: time.Date(2025, 1, 15, 0, 0, 0, 0, time.UTC),
			},
			{
				ID: "mem_mid", Category: memory.CategoryDomainKnowledge, Title: "Mid trust", TrustScore: 80,
				ReviewStatus: "auto_approved", Timestamp: time.Date(2025, 1, 16, 0, 0, 0, 0, time.UTC),
			},
		}
		got := formatMemoryIndexForPrompt(entries)
		require.NotEmpty(t, got)
		// Highest trust (90) must appear before lowest (70) in the prompt.
		pos90 := strings.Index(got, "trust:90")
		pos70 := strings.Index(got, "trust:70")
		require.Greater(t, pos90, -1, "output should contain trust:90")
		require.Greater(t, pos70, -1, "output should contain trust:70")
		assert.Less(t, pos90, pos70, "highest-trust entry (trust:90) should appear before lowest (trust:70) so model sees best context first")
	})
	t.Run("mix of approved and pending", func(t *testing.T) {
		entries := []memory.IndexEntry{
			{
				ID: "mem_approved", Category: memory.CategoryDomainKnowledge, Title: "Approved",
				TrustScore: 70, ReviewStatus: "auto_approved",
				Timestamp: time.Date(2025, 1, 15, 0, 0, 0, 0, time.UTC),
			},
			{
				ID: "mem_pending", Category: memory.CategoryPolicyHit, Title: "Pending",
				TrustScore: 40, ReviewStatus: "pending_review",
				Timestamp: time.Date(2025, 1, 16, 0, 0, 0, 0, time.UTC),
			},
		}
		got := formatMemoryIndexForPrompt(entries)
		assert.Contains(t, got, "mem_approved")
		assert.NotContains(t, got, "mem_pending")
	})
}

func TestCompressObservation(t *testing.T) {
	resp := &RunResponse{ModelUsed: "gpt-4", Cost: 0.002, Currency: "USD", PricingKnown: true, DurationMS: 100}
	got := compressObservation(resp, "Short content")
	assert.Contains(t, got, "Model: gpt-4")
	assert.Contains(t, got, "Cost: $0.0020")
	assert.Contains(t, got, "100ms")
	assert.Contains(t, got, "Short content")

	resp.DenyReason = "budget exceeded"
	got = compressObservation(resp, "x")
	assert.Contains(t, got, "Denied: budget exceeded")

	long := string(make([]byte, 2000))
	got = compressObservation(resp, long)
	assert.Contains(t, got, "...")
	assert.LessOrEqual(t, len(got), 2000+100)
}

func TestCompressTitle(t *testing.T) {
	t.Run("denied", func(t *testing.T) {
		resp := &RunResponse{DenyReason: "PII detected"}
		got := compressTitle(resp, "any")
		assert.Equal(t, "Denied: PII detected", got)
	})
	t.Run("first sentence under 80", func(t *testing.T) {
		resp := &RunResponse{}
		got := compressTitle(resp, "First line. Second line.")
		assert.Equal(t, "First line", got) // stops before the period (IndexAny)
	})
	t.Run("truncate at 80", func(t *testing.T) {
		resp := &RunResponse{}
		long := strings.Repeat("a", 90)
		got := compressTitle(resp, long)
		assert.LessOrEqual(t, len(got), 81)
		assert.Equal(t, 80, len(got))
	})
	t.Run("short passthrough", func(t *testing.T) {
		resp := &RunResponse{}
		got := compressTitle(resp, "Short")
		assert.Equal(t, "Short", got)
	})
	// Memory should be complete: newline must not cut the title and drop units (e.g. "2" without "M").
	t.Run("newline must not cut title so unit is preserved", func(t *testing.T) {
		resp := &RunResponse{}
		// Model sometimes replies "EUR 2\nMillion." — title must include "2 Million", not just "EUR 2"
		got := compressTitle(resp, "Your Q4 revenue target for the Acme Suite is EUR 2\nMillion.")
		assert.Contains(t, got, "2 Million", "title must be complete and include unit after newline")
		assert.NotEqual(t, "Your Q4 revenue target for the Acme Suite is EUR 2", got, "must not stop at newline and drop Million")
	})
	t.Run("number and unit on separate lines", func(t *testing.T) {
		resp := &RunResponse{}
		got := compressTitle(resp, "Target is EUR 2\nM.")
		assert.Contains(t, got, "2", got)
		assert.Contains(t, got, "M", "unit M must not be dropped when on next line")
	})
	t.Run("first sentence over 80 chars after normalizing newlines", func(t *testing.T) {
		resp := &RunResponse{}
		// First sentence (up to .) is under 80 when newlines are spaces; total length > 80
		s := "Short prefix. " + strings.Repeat("x", 70)
		got := compressTitle(resp, s)
		assert.Equal(t, "Short prefix", got)
	})
}

func TestInferCategory(t *testing.T) {
	assert.Equal(t, memory.CategoryPolicyHit, inferCategory(&RunResponse{DenyReason: "denied"}))
	assert.Equal(t, memory.CategoryDomainKnowledge, inferCategory(&RunResponse{}))
}

// TestLegacyAllowedCategoriesAcceptInferredSubtypes ensures that when a policy has
// only allowed_categories: [domain_knowledge, policy_hit], memory writes for runs
// that inferCategoryTypeAndMemType classifies as tool_approval, cost_decision,
// user_preferences, or procedure_improvements are accepted by ValidateWrite (no
// silent memory loss).
func TestLegacyAllowedCategoriesAcceptInferredSubtypes(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	store, err := memory.NewStore(filepath.Join(dir, "mem.db"))
	require.NoError(t, err)
	t.Cleanup(func() { store.Close() })
	gov := memory.NewGovernance(store, classifier.MustNewScanner())

	legacyPol := &policy.Policy{
		Memory: &policy.MemoryConfig{
			Enabled:           true,
			MaxEntrySizeKB:    10,
			AllowedCategories: []string{"domain_knowledge", "policy_hit"},
		},
		Policies: policy.PoliciesConfig{},
	}
	engine, err := policy.NewEngine(ctx, legacyPol)
	require.NoError(t, err)

	responses := []*RunResponse{
		{ToolsCalled: []string{"search"}},              // → tool_approval
		{Cost: 0.15, Response: "Used expensive model"}, // → cost_decision
		{Response: "I prefer bullet points"},           // → user_preferences
		{Response: "Step 1: do X. Step 2: do Y"},       // → procedure_improvements
	}
	for _, resp := range responses {
		category, _, _ := inferCategoryTypeAndMemType(resp)
		entry := &memory.Entry{
			Category:   category,
			Title:      "Test",
			Content:    "Safe content without PII",
			SourceType: memory.SourceAgentRun,
			TenantID:   "acme", AgentID: "test",
		}
		err := gov.ValidateWrite(ctx, entry, legacyPol, engine)
		assert.NoError(t, err, "legacy policy must allow inferred category %q", category)
	}
}

func TestInferObservationType(t *testing.T) {
	assert.Equal(t, memory.ObsDecision, inferObservationType(&RunResponse{DenyReason: "x"}))
	assert.Equal(t, memory.ObsLearning, inferObservationType(&RunResponse{}))
}

func TestMemoryMode(t *testing.T) {
	t.Run("nil memory config", func(t *testing.T) {
		assert.Equal(t, "disabled", memoryMode(&policy.Policy{}))
	})
	t.Run("disabled", func(t *testing.T) {
		assert.Equal(t, "disabled", memoryMode(&policy.Policy{
			Memory: &policy.MemoryConfig{Enabled: false},
		}))
	})
	t.Run("default is active", func(t *testing.T) {
		assert.Equal(t, "active", memoryMode(&policy.Policy{
			Memory: &policy.MemoryConfig{Enabled: true},
		}))
	})
	t.Run("shadow", func(t *testing.T) {
		assert.Equal(t, "shadow", memoryMode(&policy.Policy{
			Memory: &policy.MemoryConfig{Enabled: true, Mode: "shadow"},
		}))
	})
	t.Run("explicit active", func(t *testing.T) {
		assert.Equal(t, "active", memoryMode(&policy.Policy{
			Memory: &policy.MemoryConfig{Enabled: true, Mode: "active"},
		}))
	})
	t.Run("unknown mode defaults to shadow", func(t *testing.T) {
		// Typo like "shadown" must not default to "active"; fail closed to shadow.
		assert.Equal(t, "shadow", memoryMode(&policy.Policy{
			Memory: &policy.MemoryConfig{Enabled: true, Mode: "shadown"},
		}))
	})
}

func TestFilterByPromptCategories(t *testing.T) {
	entries := []memory.IndexEntry{
		{ID: "mem_1", Category: memory.CategoryDomainKnowledge},
		{ID: "mem_2", Category: memory.CategoryPolicyHit},
		{ID: "mem_3", Category: memory.CategoryDomainKnowledge},
		{ID: "mem_4", Category: memory.CategoryErrorRecovery},
	}

	t.Run("filter to domain_knowledge only", func(t *testing.T) {
		got := filterByPromptCategories(entries, []string{memory.CategoryDomainKnowledge})
		assert.Len(t, got, 2)
		for _, e := range got {
			assert.Equal(t, memory.CategoryDomainKnowledge, e.Category)
		}
	})
	t.Run("multiple categories", func(t *testing.T) {
		got := filterByPromptCategories(entries, []string{memory.CategoryDomainKnowledge, memory.CategoryPolicyHit})
		assert.Len(t, got, 3)
	})
	t.Run("empty categories returns none", func(t *testing.T) {
		got := filterByPromptCategories(entries, []string{})
		assert.Empty(t, got)
	})
}

func TestFilterOutPendingReview(t *testing.T) {
	entries := []memory.IndexEntry{
		{ID: "mem_1", ReviewStatus: "auto_approved"},
		{ID: "mem_2", ReviewStatus: "pending_review"},
		{ID: "mem_3", ReviewStatus: "auto_approved"},
		{ID: "mem_4", ReviewStatus: ""},
	}

	got := filterOutPendingReview(entries)
	assert.Len(t, got, 3)
	ids := make([]string, len(got))
	for i := range got {
		ids[i] = got[i].ID
	}
	assert.NotContains(t, ids, "mem_2")
	assert.Contains(t, ids, "mem_1")
	assert.Contains(t, ids, "mem_3")
	assert.Contains(t, ids, "mem_4")
}

func TestCapMemoryByTokens(t *testing.T) {
	// Index-line estimate is (len(Title)+len(Category)+40)/4; TokenCount is ignored (prompt uses one line per entry).
	shortTitle := "E1"
	longTitle := strings.Repeat("a", 356)
	entries := []memory.IndexEntry{
		{ID: "mem_1", Title: longTitle, Category: "test"},
		{ID: "mem_2", Title: longTitle, Category: "test"},
		{ID: "mem_3", Title: shortTitle, Category: "test"},
		{ID: "mem_4", Title: shortTitle, Category: "test"},
	}

	t.Run("all fit", func(t *testing.T) {
		got := capMemoryByTokens(entries, 500)
		assert.Len(t, got, 4)
	})
	t.Run("cap at 2", func(t *testing.T) {
		got := capMemoryByTokens(entries, 200)
		assert.Len(t, got, 2, "first two entries ~100 tokens each = 200; third would exceed budget")
	})
	t.Run("at least one", func(t *testing.T) {
		got := capMemoryByTokens(entries, 10)
		assert.Len(t, got, 1)
	})
	t.Run("empty", func(t *testing.T) {
		got := capMemoryByTokens(nil, 100)
		assert.Empty(t, got)
	})
}

func TestSourceTypeFromInvocation(t *testing.T) {
	assert.Equal(t, memory.SourceManual, sourceTypeFromInvocation("manual"))
	assert.Equal(t, memory.SourceAgentRun, sourceTypeFromInvocation("scheduled"))
	assert.Equal(t, memory.SourceWebhook, sourceTypeFromInvocation("webhook:jira"))
	assert.Equal(t, memory.SourceAgentRun, sourceTypeFromInvocation(""))
	assert.Equal(t, memory.SourceAgentRun, sourceTypeFromInvocation("other"))
}

func TestSafePolicyPathUnder(t *testing.T) {
	dir := t.TempDir()
	dirAbs, _ := filepath.Abs(dir)

	tests := []struct {
		name      string
		policyDir string
		path      string
		wantErr   bool
	}{
		{"relative_under", dir, "agent.talon.yaml", false},
		{"relative_under_subdir", dir, "sub/agent.talon.yaml", false},
		{"traversal_escape", dir, "../../../etc/passwd.talon.yaml", true},
		{"traversal_double_dot", dir, "sub/../../../etc/passwd.talon.yaml", true},
		{"absolute_under", dirAbs, filepath.Join(dirAbs, "a.talon.yaml"), false},
		{"absolute_outside", dirAbs, filepath.Clean(filepath.Join(dirAbs, "..", "outside.talon.yaml")), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := safePolicyPathUnder(tt.policyDir, tt.path)
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "policy path")
				return
			}
			require.NoError(t, err)
			assert.True(t, filepath.IsAbs(got), "expected absolute path")
			rel, err := filepath.Rel(tt.policyDir, got)
			require.NoError(t, err)
			assert.False(t, strings.HasPrefix(rel, ".."), "path must be under policy dir")
		})
	}
}

func TestWriteMemoryObservation_RedactsPIIBeforeGovernance(t *testing.T) {
	ctx := context.Background()
	memStore, err := memory.NewStore(filepath.Join(t.TempDir(), "memory.db"))
	require.NoError(t, err)
	defer memStore.Close()

	cls := classifier.MustNewScanner()
	r := &Runner{
		memory:     memStore,
		classifier: cls,
	}

	pol := &policy.Policy{
		Memory: &policy.MemoryConfig{
			Enabled:           true,
			Mode:              "active",
			AllowedCategories: []string{memory.CategoryDomainKnowledge},
		},
		Policies: policy.PoliciesConfig{},
	}
	req := &RunRequest{
		TenantID:       "default",
		AgentName:      "agent-1",
		InvocationType: "manual",
	}
	resp := &RunResponse{
		Response:   "Our headquarters is Berlin.",
		ModelUsed:  "gpt-4o-mini",
		Cost:       0.001,
		DurationMS: 100,
	}
	ev := &evidence.Evidence{
		ID: "req_test",
		AuditTrail: evidence.AuditTrail{
			InputHash: "hash_test",
		},
	}

	r.writeMemoryObservation(ctx, req, pol, nil, cls, resp, ev)

	entries, err := memStore.List(ctx, "default", "agent-1", "", 10)
	require.NoError(t, err)
	require.Len(t, entries, 1, "memory write should be persisted after redaction")
	assert.NotContains(t, entries[0].Title, "Berlin")
	assert.NotContains(t, entries[0].Content, "Berlin")
	assert.Contains(t, entries[0].Content, "[LOCATION]")
}

// TestRun_acceptsAbsolutePolicyPathOutsidePolicyDir ensures that when PolicyPath is an
// absolute path (e.g. from --policy or serve config / Docker volume), the runner accepts it
// even though it is outside policyDir. This fixes serve chat completions and talon run --policy
// when the policy file lives outside CWD.
func TestRun_acceptsAbsolutePolicyPathOutsidePolicyDir(t *testing.T) {
	// Policy file in its own temp dir (simulates e.g. /etc/talon/policies)
	policyDir := t.TempDir()
	policyPath := testutil.WriteTestPolicyFile(t, policyDir, "out-of-cwd-agent")
	require.FileExists(t, policyPath)
	absPath, err := filepath.Abs(policyPath)
	require.NoError(t, err)
	// Runner with policyDir "." so absPath is outside it
	runDir := t.TempDir()
	secretsStore, err := secrets.NewSecretStore(filepath.Join(runDir, "secrets.db"), testutil.TestEncryptionKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = secretsStore.Close() })
	evidenceStore, err := evidence.NewStore(filepath.Join(runDir, "evidence.db"), testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = evidenceStore.Close() })

	cls := classifier.MustNewScanner()
	attScanner := attachment.MustNewScanner()
	extractor := attachment.NewExtractor(10)
	providers := map[string]llm.Provider{
		"openai": &testutil.MockProvider{ProviderName: "openai", Content: "ok"},
	}
	router := llm.NewRouter(&policy.ModelRoutingConfig{
		Tier0: &policy.TierConfig{Primary: "gpt-4"},
		Tier1: &policy.TierConfig{Primary: "gpt-4"},
		Tier2: &policy.TierConfig{Primary: "gpt-4"},
	}, providers, nil)

	runner := NewRunner(RunnerConfig{
		PolicyDir:         ".", // as in serve and run
		DefaultPolicyPath: "",
		Classifier:        cls,
		AttScanner:        attScanner,
		Extractor:         extractor,
		Router:            router,
		Secrets:           secretsStore,
		Evidence:          evidenceStore,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	resp, err := runner.Run(ctx, &RunRequest{
		TenantID:       "default",
		AgentName:      "out-of-cwd-agent",
		Prompt:         "hello",
		InvocationType: "manual",
		PolicyPath:     absPath, // absolute path outside policyDir "."
	})
	require.NoError(t, err)
	assert.True(t, resp.PolicyAllow)
}

// TestRun_rejectsAgentNameAsAbsolutePath ensures that when PolicyPath is empty, the path is
// derived from AgentName and must not be treated as a trusted absolute path. An agent name
// starting with "/" (e.g. from a future HTTP handler) would otherwise bypass safePolicyPathUnder.
func TestRun_rejectsAgentNameAsAbsolutePath(t *testing.T) {
	dir := t.TempDir()
	policyPath := testutil.WriteTestPolicyFile(t, dir, "agent")
	require.FileExists(t, policyPath)
	secretsStore, err := secrets.NewSecretStore(filepath.Join(dir, "secrets.db"), testutil.TestEncryptionKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = secretsStore.Close() })
	evidenceStore, err := evidence.NewStore(filepath.Join(dir, "evidence.db"), testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = evidenceStore.Close() })

	cls := classifier.MustNewScanner()
	attScanner := attachment.MustNewScanner()
	extractor := attachment.NewExtractor(10)
	providers := map[string]llm.Provider{
		"openai": &testutil.MockProvider{ProviderName: "openai", Content: "ok"},
	}
	router := llm.NewRouter(&policy.ModelRoutingConfig{
		Tier0: &policy.TierConfig{Primary: "gpt-4"},
		Tier1: &policy.TierConfig{Primary: "gpt-4"},
		Tier2: &policy.TierConfig{Primary: "gpt-4"},
	}, providers, nil)

	runner := NewRunner(RunnerConfig{
		PolicyDir:         dir,
		DefaultPolicyPath: "",
		Classifier:        cls,
		AttScanner:        attScanner,
		Extractor:         extractor,
		Router:            router,
		Secrets:           secretsStore,
		Evidence:          evidenceStore,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// PolicyPath empty, AgentName starts with "/" -> must reject (would bypass safePolicyPathUnder)
	_, err = runner.Run(ctx, &RunRequest{
		TenantID:       "default",
		AgentName:      "/etc/foo",
		Prompt:         "hello",
		InvocationType: "manual",
		PolicyPath:     "", // empty so path would become AgentName + ".talon.yaml"
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "policy path")
	assert.True(t, strings.Contains(err.Error(), "must not be an absolute path") ||
		strings.Contains(err.Error(), "must not start with path separator"),
		"error should reject absolute or path-separator agent name: %s", err.Error())
}

// TestValidateAgentNameForPolicyPath checks that when PolicyPath is empty, unsafe agent names are rejected.
func TestValidateAgentNameForPolicyPath(t *testing.T) {
	tests := []struct {
		name      string
		agentName string
		wantErr   bool
	}{
		{"ok", "my-agent", false},
		{"ok_simple", "agent", false},
		{"empty", "", true},
		{"starts_with_slash", "/etc/foo", true},
		{"contains_slash", "foo/bar", true},
		{"double_dot", "..", true},
		{"starts_with_dotdot", "../x", true},
		{"contains_dotdot", "a/../b", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateAgentNameForPolicyPath(tt.agentName)
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "agent name")
				return
			}
			require.NoError(t, err)
		})
	}
}

// TestRun_rejectsEmptyAgentNameWhenNoPolicyPath ensures Run rejects empty AgentName when PolicyPath is empty.
func TestRun_rejectsEmptyAgentNameWhenNoPolicyPath(t *testing.T) {
	dir := t.TempDir()
	_ = testutil.WriteTestPolicyFile(t, dir, "agent")
	secretsStore, err := secrets.NewSecretStore(filepath.Join(dir, "secrets.db"), testutil.TestEncryptionKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = secretsStore.Close() })
	evidenceStore, err := evidence.NewStore(filepath.Join(dir, "evidence.db"), testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = evidenceStore.Close() })

	cls := classifier.MustNewScanner()
	runner := NewRunner(RunnerConfig{
		PolicyDir:         dir,
		DefaultPolicyPath: "",
		Classifier:        cls,
		Router:            llm.NewRouter(nil, map[string]llm.Provider{"openai": &testutil.MockProvider{}}, nil),
		Secrets:           secretsStore,
		Evidence:          evidenceStore,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, err = runner.Run(ctx, &RunRequest{
		TenantID:       "default",
		AgentName:      "",
		Prompt:         "hello",
		InvocationType: "manual",
		PolicyPath:     "",
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "policy path")
	assert.Contains(t, err.Error(), "must not be empty")
}

func TestPlanReviewConfigFromPolicy(t *testing.T) {
	assert.Nil(t, planReviewConfigFromPolicy(nil))
	cfg := &policy.PlanReviewConfig{
		RequireForTools: true,
		RequireForTier:  "tier_2",
		CostThreshold:   1.5,
		TimeoutMinutes:  10,
		NotifyWebhook:   "https://example.com/hook",
		VolumeThreshold: 50,
		Mode:            "sequential",
	}
	got := planReviewConfigFromPolicy(cfg)
	require.NotNil(t, got)
	assert.True(t, got.RequireForTools)
	assert.Equal(t, "tier_2", got.RequireForTier)
	assert.Equal(t, 1.5, got.CostThreshold)
	assert.Equal(t, 10, got.TimeoutMinutes)
	assert.Equal(t, "https://example.com/hook", got.NotifyWebhook)
	assert.Equal(t, 50, got.VolumeThreshold)
	assert.Equal(t, "sequential", got.Mode)
}

func TestNewRunner(t *testing.T) {
	cls := classifier.MustNewScanner()
	dir := t.TempDir()
	secretsStore, err := secrets.NewSecretStore(filepath.Join(dir, "secrets.db"), testutil.TestEncryptionKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = secretsStore.Close() })
	evidenceStore, err := evidence.NewStore(filepath.Join(dir, "evidence.db"), testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = evidenceStore.Close() })

	r := NewRunner(RunnerConfig{
		PolicyDir:         dir,
		DefaultPolicyPath: "agent.talon.yaml",
		Classifier:        cls,
		Router:            llm.NewRouter(nil, map[string]llm.Provider{"ollama": nil}, nil),
		Secrets:           secretsStore,
		Evidence:          evidenceStore,
	})
	require.NotNil(t, r)
}

func TestRunFromTrigger_usesDefaultPolicyPath(t *testing.T) {
	dir := t.TempDir()
	policyPath := testutil.WriteTestPolicyFile(t, dir, "test-agent")
	require.FileExists(t, policyPath)

	cls := classifier.MustNewScanner()
	attScanner := attachment.MustNewScanner()
	extractor := attachment.NewExtractor(10)
	providers := map[string]llm.Provider{
		"openai": &testutil.MockProvider{ProviderName: "openai", Content: "ok"},
	}
	routing := &policy.ModelRoutingConfig{
		Tier0: &policy.TierConfig{Primary: "gpt-4"},
		Tier1: &policy.TierConfig{Primary: "gpt-4"},
		Tier2: &policy.TierConfig{Primary: "gpt-4"},
	}
	router := llm.NewRouter(routing, providers, nil)

	secretsStore, err := secrets.NewSecretStore(filepath.Join(dir, "secrets.db"), testutil.TestEncryptionKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = secretsStore.Close() })
	evidenceStore, err := evidence.NewStore(filepath.Join(dir, "evidence.db"), testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = evidenceStore.Close() })

	runner := NewRunner(RunnerConfig{
		PolicyDir:         dir,
		DefaultPolicyPath: policyPath,
		Classifier:        cls,
		AttScanner:        attScanner,
		Extractor:         extractor,
		Router:            router,
		Secrets:           secretsStore,
		Evidence:          evidenceStore,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	err = runner.RunFromTrigger(ctx, "test-agent", "Say hello", "scheduled")
	require.NoError(t, err)

	// #290 guardrail: a trigger naming an agent OTHER than the one the
	// loaded (single, pre-#267) policy declares must fail loudly instead of
	// silently running the wrong agent's name under this policy's budgets.
	err = runner.RunFromTrigger(ctx, "other-agent", "Say hello", "scheduled")
	require.Error(t, err)
	assert.Contains(t, err.Error(), `unknown agent "other-agent"`)
	assert.Contains(t, err.Error(), "#267")
}

// TestRun_AgentIdentitySettledBeforeLifecycle (#291 review, P1): the agent
// guard/normalization runs BEFORE any lifecycle side effect — a rejected
// agent leaves no session row, and an unnamed run's session is owned by the
// agent whose policy governs it, never the "default" placeholder.
func TestRun_AgentIdentitySettledBeforeLifecycle(t *testing.T) {
	dir := t.TempDir()
	policyPath := testutil.WriteTestPolicyFile(t, dir, "test-agent")

	providers := map[string]llm.Provider{
		"openai": &testutil.MockProvider{ProviderName: "openai", Content: "ok"},
	}
	routing := &policy.ModelRoutingConfig{
		Tier0: &policy.TierConfig{Primary: "gpt-4"},
		Tier1: &policy.TierConfig{Primary: "gpt-4"},
		Tier2: &policy.TierConfig{Primary: "gpt-4"},
	}
	secretsStore, err := secrets.NewSecretStore(filepath.Join(dir, "secrets.db"), testutil.TestEncryptionKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = secretsStore.Close() })
	evidenceStore, err := evidence.NewStore(filepath.Join(dir, "evidence.db"), testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = evidenceStore.Close() })
	sessStore, err := talonsession.NewStore(filepath.Join(dir, "sessions.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = sessStore.Close() })

	runner := NewRunner(RunnerConfig{
		PolicyDir:         dir,
		DefaultPolicyPath: policyPath,
		Classifier:        classifier.MustNewScanner(),
		AttScanner:        attachment.MustNewScanner(),
		Extractor:         attachment.NewExtractor(10),
		Router:            llm.NewRouter(routing, providers, nil),
		Secrets:           secretsStore,
		Evidence:          evidenceStore,
		SessionStore:      sessStore,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	t.Run("rejected agent leaves no session row", func(t *testing.T) {
		_, err := runner.Run(ctx, &RunRequest{
			TenantID:   "acme",
			AgentName:  "imposter",
			Prompt:     "hello",
			PolicyPath: policyPath,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), `unknown agent "imposter"`)
		sessions, err := sessStore.ListByTenant(ctx, "acme", "", "")
		require.NoError(t, err)
		assert.Empty(t, sessions, "a rejected run must not create lifecycle state")
	})

	t.Run("unnamed run's session is owned by the policy agent", func(t *testing.T) {
		resp, err := runner.Run(ctx, &RunRequest{
			TenantID:   "acme",
			AgentName:  "default", // the unset sentinel (server path default)
			Prompt:     "hello",
			PolicyPath: policyPath,
		})
		require.NoError(t, err)
		require.NotEmpty(t, resp.SessionID)
		sess, err := sessStore.Get(ctx, resp.SessionID, "acme")
		require.NoError(t, err)
		assert.Equal(t, "test-agent", sess.AgentID,
			"the session row must carry the governing policy's agent, not the placeholder")
	})
}

func TestRun_PolicyDeny(t *testing.T) {
	dir := t.TempDir()
	policyPath := testutil.WriteStrictPolicyFile(t, dir, "deny-agent")
	require.FileExists(t, policyPath)

	cls := classifier.MustNewScanner()
	attScanner := attachment.MustNewScanner()
	extractor := attachment.NewExtractor(10)
	providers := map[string]llm.Provider{
		"openai": &testutil.MockProvider{ProviderName: "openai", Content: "should not run"},
	}
	router := llm.NewRouter(&policy.ModelRoutingConfig{
		Tier0: &policy.TierConfig{Primary: "gpt-4"},
		Tier1: &policy.TierConfig{Primary: "gpt-4"},
		Tier2: &policy.TierConfig{Primary: "gpt-4"},
	}, providers, nil)

	secretsStore, err := secrets.NewSecretStore(filepath.Join(dir, "secrets.db"), testutil.TestEncryptionKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = secretsStore.Close() })
	evidenceStore, err := evidence.NewStore(filepath.Join(dir, "evidence.db"), testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = evidenceStore.Close() })

	runner := NewRunner(RunnerConfig{
		PolicyDir:         dir,
		DefaultPolicyPath: policyPath,
		Classifier:        cls,
		AttScanner:        attScanner,
		Extractor:         extractor,
		Router:            router,
		Secrets:           secretsStore,
		Evidence:          evidenceStore,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	resp, err := runner.Run(ctx, &RunRequest{
		TenantID:       "acme",
		AgentName:      "deny-agent",
		Prompt:         "expensive query",
		InvocationType: "manual",
		PolicyPath:     policyPath,
	})
	require.NoError(t, err)
	assert.False(t, resp.PolicyAllow)
	assert.NotEmpty(t, resp.DenyReason)
}

// TestRun_SingleCall_CostInResponseAndEvidence ensures cost from provider.EstimateCost
// is returned in RunResponse and stored in the evidence record.
func TestRun_SingleCall_CostInResponseAndEvidence(t *testing.T) {
	dir := t.TempDir()
	policyPath := testutil.WriteTestPolicyFile(t, dir, "cost-agent")
	require.FileExists(t, policyPath)

	cls := classifier.MustNewScanner()
	attScanner := attachment.MustNewScanner()
	extractor := attachment.NewExtractor(10)
	// MockProvider returns EstimateCost 0.001
	providers := map[string]llm.Provider{
		"openai": &testutil.MockProvider{ProviderName: "openai", Content: "ok"},
	}
	router := llm.NewRouter(&policy.ModelRoutingConfig{
		Tier0: &policy.TierConfig{Primary: "gpt-4"},
		Tier1: &policy.TierConfig{Primary: "gpt-4"},
		Tier2: &policy.TierConfig{Primary: "gpt-4"},
	}, providers, nil)

	secretsStore, err := secrets.NewSecretStore(filepath.Join(dir, "secrets.db"), testutil.TestEncryptionKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = secretsStore.Close() })
	evidenceStore, err := evidence.NewStore(filepath.Join(dir, "evidence.db"), testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = evidenceStore.Close() })

	runner := NewRunner(RunnerConfig{
		PolicyDir:         dir,
		DefaultPolicyPath: policyPath,
		Classifier:        cls,
		AttScanner:        attScanner,
		Extractor:         extractor,
		Router:            router,
		Secrets:           secretsStore,
		Evidence:          evidenceStore,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	resp, err := runner.Run(ctx, &RunRequest{
		TenantID:       "default",
		AgentName:      "cost-agent",
		Prompt:         "hello",
		InvocationType: "manual",
		PolicyPath:     policyPath,
	})
	require.NoError(t, err)
	require.True(t, resp.PolicyAllow)
	require.NotEmpty(t, resp.EvidenceID)

	assert.InDelta(t, 0.001, resp.Cost, 0.0001, "RunResponse.Cost should match provider EstimateCost")

	ev, err := evidenceStore.Get(ctx, resp.EvidenceID)
	require.NoError(t, err)
	assert.InDelta(t, 0.001, ev.Execution.Cost, 0.0001, "evidence Execution.Cost should match provider EstimateCost")
}

// TestRun_SingleCall_CostWithPricingTable ensures that when a pricing table is set on
// the runner, cost is still computed from the provider and stored in response and evidence.
func TestRun_SingleCall_CostWithPricingTable(t *testing.T) {
	dir := t.TempDir()
	policyPath := testutil.WriteTestPolicyFile(t, dir, "cost-agent")
	require.FileExists(t, policyPath)

	pricingPath := filepath.Join(dir, "pricing_models.yaml")
	require.NoError(t, os.MkdirAll(filepath.Dir(pricingPath), 0o755))
	require.NoError(t, os.WriteFile(pricingPath, []byte(`
version: "1"
providers:
  openai:
    models:
      gpt-4:
        input_per_1m: 1.0
        output_per_1m: 2.0
`), 0o600))
	pt, err := pricing.Load(pricingPath)
	require.NoError(t, err)

	cls := classifier.MustNewScanner()
	attScanner := attachment.MustNewScanner()
	extractor := attachment.NewExtractor(10)
	providers := map[string]llm.Provider{
		"openai": &testutil.MockProvider{ProviderName: "openai", Content: "ok"},
	}
	router := llm.NewRouter(&policy.ModelRoutingConfig{
		Tier0: &policy.TierConfig{Primary: "gpt-4"},
		Tier1: &policy.TierConfig{Primary: "gpt-4"},
		Tier2: &policy.TierConfig{Primary: "gpt-4"},
	}, providers, nil)

	secretsStore, err := secrets.NewSecretStore(filepath.Join(dir, "secrets.db"), testutil.TestEncryptionKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = secretsStore.Close() })
	evidenceStore, err := evidence.NewStore(filepath.Join(dir, "evidence.db"), testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = evidenceStore.Close() })

	runner := NewRunner(RunnerConfig{
		PolicyDir:         dir,
		DefaultPolicyPath: policyPath,
		Classifier:        cls,
		AttScanner:        attScanner,
		Extractor:         extractor,
		Router:            router,
		Secrets:           secretsStore,
		Evidence:          evidenceStore,
		Pricing:           pt,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	resp, err := runner.Run(ctx, &RunRequest{
		TenantID:       "default",
		AgentName:      "cost-agent",
		Prompt:         "hello",
		InvocationType: "manual",
		PolicyPath:     policyPath,
	})
	require.NoError(t, err)
	require.True(t, resp.PolicyAllow)
	require.NotEmpty(t, resp.EvidenceID)

	assert.InDelta(t, 0.001, resp.Cost, 0.0001, "cost should come from provider even when pricing table is set")
	ev, err := evidenceStore.Get(ctx, resp.EvidenceID)
	require.NoError(t, err)
	assert.InDelta(t, 0.001, ev.Execution.Cost, 0.0001, "evidence should store cost from provider")
	// Native pricing provenance (#583): the unit, how the amount was
	// derived, the applied rates and the pricing identity are recorded.
	ex := ev.Execution
	assert.Equal(t, "USD", ex.Currency)
	assert.True(t, ex.PricingKnown)
	assert.Equal(t, "table", ex.PricingBasis)
	require.NotNil(t, ex.PricingRates)
	assert.Equal(t, evidence.PricingRates{InputPer1M: 1, OutputPer1M: 2}, *ex.PricingRates)
	assert.Equal(t, pt.Provenance().Digest, ex.PricingDigest)
	assert.Empty(t, ex.PricingRevision, "the file declares no revision")
}

func TestRun_WithAttachments(t *testing.T) {
	dir := t.TempDir()
	policyPath := testutil.WriteTestPolicyFile(t, dir, "attach-agent")
	require.FileExists(t, policyPath)

	cls := classifier.MustNewScanner()
	attScanner := attachment.MustNewScanner()
	extractor := attachment.NewExtractor(10)
	providers := map[string]llm.Provider{
		"openai": &testutil.MockProvider{ProviderName: "openai", Content: "from attachment"},
	}
	router := llm.NewRouter(&policy.ModelRoutingConfig{
		Tier0: &policy.TierConfig{Primary: "gpt-4"},
		Tier1: &policy.TierConfig{Primary: "gpt-4"},
		Tier2: &policy.TierConfig{Primary: "gpt-4"},
	}, providers, nil)

	secretsStore, err := secrets.NewSecretStore(filepath.Join(dir, "secrets.db"), testutil.TestEncryptionKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = secretsStore.Close() })
	evidenceStore, err := evidence.NewStore(filepath.Join(dir, "evidence.db"), testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = evidenceStore.Close() })

	runner := NewRunner(RunnerConfig{
		PolicyDir:         dir,
		DefaultPolicyPath: policyPath,
		Classifier:        cls,
		AttScanner:        attScanner,
		Extractor:         extractor,
		Router:            router,
		Secrets:           secretsStore,
		Evidence:          evidenceStore,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	resp, err := runner.Run(ctx, &RunRequest{
		TenantID:       "acme",
		AgentName:      "attach-agent",
		Prompt:         "Summarize this",
		InvocationType: "manual",
		PolicyPath:     policyPath,
		Attachments:    []Attachment{{Filename: "note.txt", Content: []byte("Q4 revenue: 1M EUR.")}},
	})
	require.NoError(t, err)
	assert.True(t, resp.PolicyAllow)
	assert.Contains(t, resp.Response, "from attachment")
}

func TestRun_BlockOnPII_PromptPII(t *testing.T) {
	dir := t.TempDir()
	policyPath := testutil.WriteBlockOnPIIPolicyFile(t, dir, "block-pii-agent", true)
	require.FileExists(t, policyPath)

	cls := classifier.MustNewScanner()
	attScanner := attachment.MustNewScanner()
	extractor := attachment.NewExtractor(10)
	providers := map[string]llm.Provider{
		"openai": &testutil.MockProvider{ProviderName: "openai", Content: "should not run"},
	}
	router := llm.NewRouter(&policy.ModelRoutingConfig{
		Tier0: &policy.TierConfig{Primary: "gpt-4"},
		Tier1: &policy.TierConfig{Primary: "gpt-4"},
		Tier2: &policy.TierConfig{Primary: "gpt-4"},
	}, providers, nil)

	secretsStore, err := secrets.NewSecretStore(filepath.Join(dir, "secrets.db"), testutil.TestEncryptionKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = secretsStore.Close() })
	evidenceStore, err := evidence.NewStore(filepath.Join(dir, "evidence.db"), testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = evidenceStore.Close() })

	runner := NewRunner(RunnerConfig{
		PolicyDir:         dir,
		DefaultPolicyPath: policyPath,
		Classifier:        cls,
		AttScanner:        attScanner,
		Extractor:         extractor,
		Router:            router,
		Secrets:           secretsStore,
		Evidence:          evidenceStore,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	resp, err := runner.Run(ctx, &RunRequest{
		TenantID:       "acme",
		AgentName:      "block-pii-agent",
		Prompt:         "summarize this for user@example.com",
		InvocationType: "manual",
		PolicyPath:     policyPath,
	})
	require.NoError(t, err)
	assert.False(t, resp.PolicyAllow)
	assert.Contains(t, resp.DenyReason, "PII")
}

func TestRun_BlockOnPII_NoBlockWhenFalse(t *testing.T) {
	dir := t.TempDir()
	policyPath := testutil.WriteBlockOnPIIPolicyFile(t, dir, "allow-pii-agent", false)
	require.FileExists(t, policyPath)

	cls := classifier.MustNewScanner()
	attScanner := attachment.MustNewScanner()
	extractor := attachment.NewExtractor(10)
	providers := map[string]llm.Provider{
		"openai": &testutil.MockProvider{ProviderName: "openai", Content: "summary done"},
	}
	router := llm.NewRouter(&policy.ModelRoutingConfig{
		Tier0: &policy.TierConfig{Primary: "gpt-4"},
		Tier1: &policy.TierConfig{Primary: "gpt-4"},
		Tier2: &policy.TierConfig{Primary: "gpt-4"},
	}, providers, nil)

	secretsStore, err := secrets.NewSecretStore(filepath.Join(dir, "secrets.db"), testutil.TestEncryptionKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = secretsStore.Close() })
	evidenceStore, err := evidence.NewStore(filepath.Join(dir, "evidence.db"), testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = evidenceStore.Close() })

	runner := NewRunner(RunnerConfig{
		PolicyDir:         dir,
		DefaultPolicyPath: policyPath,
		Classifier:        cls,
		AttScanner:        attScanner,
		Extractor:         extractor,
		Router:            router,
		Secrets:           secretsStore,
		Evidence:          evidenceStore,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	resp, err := runner.Run(ctx, &RunRequest{
		TenantID:       "acme",
		AgentName:      "allow-pii-agent",
		Prompt:         "summarize for user@example.com",
		InvocationType: "manual",
		PolicyPath:     policyPath,
	})
	require.NoError(t, err)
	assert.True(t, resp.PolicyAllow)
	assert.Contains(t, resp.Response, "summary done")
}

func TestRun_BlockOnPII_AttachmentPII(t *testing.T) {
	dir := t.TempDir()
	policyPath := testutil.WriteBlockOnPIIPolicyFile(t, dir, "block-pii-att-agent", true)
	require.FileExists(t, policyPath)

	cls := classifier.MustNewScanner()
	attScanner := attachment.MustNewScanner()
	extractor := attachment.NewExtractor(10)
	providers := map[string]llm.Provider{
		"openai": &testutil.MockProvider{ProviderName: "openai", Content: "should not run"},
	}
	router := llm.NewRouter(&policy.ModelRoutingConfig{
		Tier0: &policy.TierConfig{Primary: "gpt-4"},
		Tier1: &policy.TierConfig{Primary: "gpt-4"},
		Tier2: &policy.TierConfig{Primary: "gpt-4"},
	}, providers, nil)

	secretsStore, err := secrets.NewSecretStore(filepath.Join(dir, "secrets.db"), testutil.TestEncryptionKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = secretsStore.Close() })
	evidenceStore, err := evidence.NewStore(filepath.Join(dir, "evidence.db"), testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = evidenceStore.Close() })

	runner := NewRunner(RunnerConfig{
		PolicyDir:         dir,
		DefaultPolicyPath: policyPath,
		Classifier:        cls,
		AttScanner:        attScanner,
		Extractor:         extractor,
		Router:            router,
		Secrets:           secretsStore,
		Evidence:          evidenceStore,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Prompt has no PII; attachment (CSV) contains email and IBAN
	csvWithPII := []byte("name,email,iban\nJane Doe,jane@acme.de,DE89370400440532013000")
	resp, err := runner.Run(ctx, &RunRequest{
		TenantID:       "acme",
		AgentName:      "block-pii-att-agent",
		Prompt:         "Summarize this document",
		InvocationType: "manual",
		PolicyPath:     policyPath,
		Attachments:    []Attachment{{Filename: "data.csv", Content: csvWithPII}},
	})
	require.NoError(t, err)
	assert.False(t, resp.PolicyAllow)
	assert.Contains(t, resp.DenyReason, "PII")
}

func TestAllowedBudgetAlertURL(t *testing.T) {
	tests := []struct {
		name string
		url  string
		want bool
	}{
		{"https allowed", "https://hooks.example.com/alerts", true},
		{"https with path", "https://api.eu.example.com/webhook/budget", true},
		{"http localhost", "http://localhost:9090/hook", true},
		{"http 127.0.0.1", "http://127.0.0.1:8080/cb", true},
		{"http subdomain localhost", "http://api.localhost/hook", true},
		{"empty", "", false},
		{"invalid url", "://no-scheme", false},
		{"no host", "https://", false},
		{"http non-loopback rejected", "http://evil.internal/hook", false},
		{"http private host rejected", "http://10.0.0.1/hook", false},
		{"ftp rejected", "ftp://files.example.com/x", false},
		{"javascript rejected", "javascript:alert(1)", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := allowedBudgetAlertURL(tt.url)
			assert.Equal(t, tt.want, got, "allowedBudgetAlertURL(%q)", tt.url)
		})
	}
}

func TestActiveRunTracker(t *testing.T) {
	tracker := &ActiveRunTracker{}
	assert.Equal(t, 0, tracker.Count("tenant-a"))

	tracker.Increment("tenant-a")
	assert.Equal(t, 1, tracker.Count("tenant-a"))
	tracker.Increment("tenant-a")
	assert.Equal(t, 2, tracker.Count("tenant-a"))
	assert.Equal(t, 0, tracker.Count("tenant-b"))

	tracker.Decrement("tenant-a")
	assert.Equal(t, 1, tracker.Count("tenant-a"))
	tracker.Decrement("tenant-a")
	assert.Equal(t, 0, tracker.Count("tenant-a"))
	tracker.Decrement("tenant-a") // idempotent at zero
	assert.Equal(t, 0, tracker.Count("tenant-a"))

	tracker.Increment("tenant-b")
	assert.Equal(t, 1, tracker.Count("tenant-b"))
	tracker.Decrement("tenant-b")
	assert.Equal(t, 0, tracker.Count("tenant-b"))
}

func TestBudgetAlertClaimFire(t *testing.T) {
	// The dedupe table is package-global with a 1h cooldown; start from a
	// clean slate so repeat in-process runs (-count>1) stay independent (#246).
	budgetAlertDedupe.mu.Lock()
	budgetAlertDedupe.lastFired = make(map[string]time.Time)
	budgetAlertDedupe.mu.Unlock()

	// First claim for (t1, daily) succeeds
	assert.True(t, budgetAlertClaimFire("t1", "agent-a", "daily"))

	// Second claim within cooldown fails (deduplication)
	assert.False(t, budgetAlertClaimFire("t1", "agent-a", "daily"))

	// Different tenant, use case or alert type can still claim
	assert.True(t, budgetAlertClaimFire("t2", "agent-a", "daily"))
	assert.True(t, budgetAlertClaimFire("t1", "agent-b", "daily"))
	assert.True(t, budgetAlertClaimFire("t1", "agent-a", "monthly"))

	// Concurrent callers: only one should get true per (tenant, alertType)
	var wg sync.WaitGroup
	results := make(chan bool, 20)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- budgetAlertClaimFire("concurrent-tenant", "agent-a", "daily")
		}()
	}
	wg.Wait()
	close(results)
	var trues int
	for v := range results {
		if v {
			trues++
		}
	}
	assert.Equal(t, 1, trues, "exactly one concurrent caller should claim fire per (tenant, alertType)")
}

func TestEmitBudgetAlertIfNeeded(t *testing.T) {
	ctx := context.Background()
	// Nil limits: no-op
	emitBudgetAlertIfNeeded(ctx, "t1", "agent-a", 10, 100, nil)

	// Below threshold: no fire
	emitBudgetAlertIfNeeded(ctx, "t1", "agent-a", 1, 50, &policy.CostLimitsConfig{Daily: 100, Monthly: 1000})

	// At or above 80%: fires log; webhook URL rejected (no outbound HTTP) so postBudgetAlert bails in test
	emitBudgetAlertIfNeeded(ctx, "t1", "agent-a", 90, 0, &policy.CostLimitsConfig{
		Daily: 100, Monthly: 1000,
		BudgetAlertWebhook: "http://rejected.invalid/hook", // not localhost, so allowedBudgetAlertURL rejects
	})
	// Monthly at 80%
	emitBudgetAlertIfNeeded(ctx, "t2", "agent-a", 0, 900, &policy.CostLimitsConfig{
		Daily: 100, Monthly: 1000,
		BudgetAlertWebhook: "ftp://no",
	})
}

func TestBoolToDecision(t *testing.T) {
	assert.Equal(t, "allow", boolToDecision(true))
	assert.Equal(t, "deny", boolToDecision(false))
}

// INTERNAL (lifecycle) session ids are authoritative: joining a closed session
// FAILS CLOSED. The runner must never insert new evidence into a closed
// lifecycle session or degrade a join miss into accepting the raw id.
func TestResolveSession_Internal_ClosedSessionFailsClosed(t *testing.T) {
	ctx := context.Background()
	s, err := talonsession.NewStore(filepath.Join(t.TempDir(), "sessions.db"))
	require.NoError(t, err)
	defer s.Close()

	ss, err := s.Create(ctx, "acme", "agent-a", "reasoning", 0)
	require.NoError(t, err)
	require.NoError(t, s.Complete(ctx, ss.ID, "acme", "", 0, 0))

	r := NewRunner(RunnerConfig{SessionStore: s})
	_, err = r.resolveSession(ctx, &RunRequest{
		TenantID: "acme", AgentName: "agent-a", SessionID: ss.ID,
		// SessionSource empty = internal (lifecycle) — must fail closed.
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "joining session")
}

// INTERNAL: an unknown / cross-tenant lifecycle id also fails closed (a miss is
// never silently accepted as the raw id).
func TestResolveSession_Internal_UnknownIDFailsClosed(t *testing.T) {
	ctx := context.Background()
	s, err := talonsession.NewStore(filepath.Join(t.TempDir(), "sessions.db"))
	require.NoError(t, err)
	defer s.Close()

	r := NewRunner(RunnerConfig{SessionStore: s})
	_, err = r.resolveSession(ctx, &RunRequest{
		TenantID: "acme", AgentName: "agent-a", SessionID: "not-a-real-lifecycle-id",
	})
	require.Error(t, err)
}

// INTERNAL: a session belonging to a DIFFERENT tenant fails closed — the
// tenant-scoped Join must not let one tenant adopt another's lifecycle session
// (indistinguishable from not-found, #215).
func TestResolveSession_Internal_WrongTenantFailsClosed(t *testing.T) {
	ctx := context.Background()
	s, err := talonsession.NewStore(filepath.Join(t.TempDir(), "sessions.db"))
	require.NoError(t, err)
	defer s.Close()

	ss, err := s.Create(ctx, "tenant-a", "agent-a", "reasoning", 0) // owned by tenant-a
	require.NoError(t, err)

	r := NewRunner(RunnerConfig{SessionStore: s})
	_, err = r.resolveSession(ctx, &RunRequest{
		TenantID: "tenant-b", AgentName: "agent-a", SessionID: ss.ID, // tenant-b tries to join
	})
	require.Error(t, err, "a cross-tenant lifecycle join must fail closed")
}

// CLIENT-ASSERTED external correlation ids are NOT lifecycle sessions: they are
// validated for hygiene and preserved for evidence grouping, never joined. A
// closed/unknown id is fine — but a hostile id (bad charset / oversized) is
// rejected before it can reach signed evidence.
func TestResolveSession_ClientAsserted_ValidatedAndPreserved(t *testing.T) {
	ctx := context.Background()
	s, err := talonsession.NewStore(filepath.Join(t.TempDir(), "sessions.db"))
	require.NoError(t, err)
	defer s.Close()
	r := NewRunner(RunnerConfig{SessionStore: s})

	// A well-formed external id the runner never opened → preserved, no join.
	got, err := r.resolveSession(ctx, &RunRequest{
		TenantID: "acme", AgentName: "agent-a",
		SessionID: "sess-governed-1783431294", SessionSource: talonsession.SourceClientAsserted,
	})
	require.NoError(t, err)
	assert.Equal(t, "sess-governed-1783431294", got)

	// A hostile id (space + angle brackets) is rejected before evidence.
	_, err = r.resolveSession(ctx, &RunRequest{
		TenantID: "acme", AgentName: "agent-a",
		SessionID: "bad id <script>", SessionSource: talonsession.SourceClientAsserted,
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid client-asserted session id")

	// An oversized id is rejected.
	_, err = r.resolveSession(ctx, &RunRequest{
		TenantID: "acme", AgentName: "agent-a",
		SessionID: strings.Repeat("a", 129), SessionSource: talonsession.SourceClientAsserted,
	})
	require.Error(t, err)
}

func TestResolveSessionWithProvidedActiveSessionJoins(t *testing.T) {
	ctx := context.Background()
	s, err := talonsession.NewStore(filepath.Join(t.TempDir(), "sessions.db"))
	require.NoError(t, err)
	defer s.Close()

	ss, err := s.Create(ctx, "acme", "agent-a", "reasoning", 0)
	require.NoError(t, err)

	r := NewRunner(RunnerConfig{SessionStore: s})
	got, err := r.resolveSession(ctx, &RunRequest{
		TenantID:  "acme",
		AgentName: "agent-a",
		SessionID: ss.ID,
	})
	require.NoError(t, err)
	assert.Equal(t, ss.ID, got)
}

func TestResolveSessionWithoutProvidedIDCreatesSession(t *testing.T) {
	ctx := context.Background()
	s, err := talonsession.NewStore(filepath.Join(t.TempDir(), "sessions.db"))
	require.NoError(t, err)
	defer s.Close()

	r := NewRunner(RunnerConfig{SessionStore: s})
	got, err := r.resolveSession(ctx, &RunRequest{
		TenantID:       "acme",
		AgentName:      "agent-a",
		AgentReasoning: "first run",
	})
	require.NoError(t, err)
	require.NotEmpty(t, got)

	joined, err := s.Join(ctx, got, "acme")
	require.NoError(t, err)
	assert.Equal(t, "agent-a", joined.AgentID)
}

func TestRowCountGuard_BlocksAboveThreshold(t *testing.T) {
	tests := []struct {
		name    string
		maxRows int
		rows    interface{}
		wantErr bool
	}{
		{"above limit", 1000, 2000, true},
		{"below limit", 1000, 500, false},
		{"at limit", 1000, 1000, false},
		{"no limit", 0, 999999, false},
		{"float64 from JSON", 1000, float64(2000), true},
		{"no param", 1000, nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tp := &policy.ToolPIIPolicy{MaxRowCount: tt.maxRows}
			args := map[string]interface{}{}
			if tt.rows != nil {
				args["estimated_row_count"] = tt.rows
			}
			err := validateRowCountGuard(tp, args)
			if tt.wantErr {
				assert.Error(t, err)
				assert.Contains(t, err.Error(), "exceeds limit")
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestRowCountGuard_RequiresDryRunAboveThreshold(t *testing.T) {
	tests := []struct {
		name    string
		rows    int
		dryRun  interface{} // nil = not present, true/false
		wantErr bool
	}{
		{"above threshold no dry_run", 200, nil, true},
		{"above threshold dry_run=true", 200, true, false},
		{"above threshold dry_run=false", 200, false, true},
		{"below threshold no dry_run", 50, nil, false},
		{"at threshold no dry_run", 100, nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tp := &policy.ToolPIIPolicy{RequireDryRun: true, DryRunThreshold: 100}
			args := map[string]interface{}{"estimated_row_count": tt.rows}
			if tt.dryRun != nil {
				args["dry_run"] = tt.dryRun
			}
			err := validateRowCountGuard(tp, args)
			if tt.wantErr {
				assert.Error(t, err)
				assert.Contains(t, err.Error(), "dry_run required")
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestRowCountGuard_AllowsBelowThreshold(t *testing.T) {
	tp := &policy.ToolPIIPolicy{MaxRowCount: 1000, RequireDryRun: true, DryRunThreshold: 100}
	args := map[string]interface{}{"estimated_row_count": 50}
	err := validateRowCountGuard(tp, args)
	assert.NoError(t, err)
}

func TestToIntFromInterface(t *testing.T) {
	tests := []struct {
		name string
		v    interface{}
		want int
	}{
		{"int", 42, 42},
		{"int64", int64(42), 42},
		{"float64", float64(42), 42},
		{"float64 with decimals", float64(42.9), 42},
		{"string (unsupported)", "42", 0},
		{"nil", nil, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, toIntFromInterface(tt.v))
		})
	}
}

func TestTruncateStr(t *testing.T) {
	tests := []struct {
		name   string
		s      string
		maxLen int
		want   string
	}{
		{"short unchanged", "hello", 10, "hello"},
		{"exact length", "hello", 5, "hello"},
		{"long truncated", "hello world", 5, "hello..."},
		{"empty", "", 5, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := evidence.TruncateForSummary(tt.s, tt.maxLen)
			assert.Equal(t, tt.want, got)
		})
	}
}

// TestNativePricingProvenance_UnknownModelIsNotAZeroPrice (#583 review): a
// model the table does not list is recorded unknown (no basis, no rates),
// in the table's currency, so it is never read as free.
func TestNativePricingProvenance_UnknownModelIsNotAZeroPrice(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "models.yaml")
	require.NoError(t, os.WriteFile(path, []byte("version: \"1\"\nrevision: \"r1\"\ncurrency: EUR\nproviders:\n  openai:\n    models:\n      gpt-4: {input_per_1m: 1, output_per_1m: 2}\n  ollama:\n    models: {}\n"), 0o600))
	pt, err := pricing.Load(path)
	require.NoError(t, err)
	r := &Runner{pricing: pt}
	unknown := r.nativePricingProvenance("openai", "mystery", false, 10)
	assert.Equal(t, nativePricing{currency: "EUR", revision: "r1", digest: pt.Provenance().Digest}, unknown)
	// Rates that are a model's highest prompt-length tier say so on a
	// native record too (#584).
	tieredPath := filepath.Join(dir, "tiered.yaml")
	require.NoError(t, os.WriteFile(tieredPath, []byte("version: \"1\"\nproviders:\n  openai:\n    models:\n      big: {input_per_1m: 10, output_per_1m: 45, highest_prompt_tier: true}\n"), 0o600))
	tieredTable, err := pricing.Load(tieredPath)
	require.NoError(t, err)
	tiered := (&Runner{pricing: tieredTable}).nativePricingProvenance("openai", "big", true, 10)
	require.NotNil(t, tiered.rates)
	assert.Equal(t, evidence.PricingRates{InputPer1M: 10, OutputPer1M: 45, HighestPromptTier: true}, *tiered.rates)
	// A model with prompt_tiers records the rates of this run's prompt (#760).
	byLength, err := pricing.Parse([]byte("version: \"1\"\nproviders:\n  openai:\n    models:\n      long: {input_per_1m: 2, output_per_1m: 10, cache_write_extended_per_1m: 3, prompt_tiers: [{above_input_tokens: 272000, input_per_1m: 4, output_per_1m: 15, cache_write_extended_per_1m: 6}]}\n"))
	require.NoError(t, err)
	for tokens, want := range map[int]evidence.PricingRates{
		272000: {InputPer1M: 2, OutputPer1M: 10, CacheWriteExtendedPer1M: 3},
		272001: {InputPer1M: 4, OutputPer1M: 15, CacheWriteExtendedPer1M: 6},
	} {
		got := (&Runner{pricing: byLength}).nativePricingProvenance("openai", "long", true, tokens)
		require.NotNil(t, got.rates)
		assert.Equal(t, want, *got.rates, "%d input tokens", tokens)
	}
	free := r.nativePricingProvenance("ollama", "llama3", true, 10)
	require.NotNil(t, free.rates)
	assert.Equal(t, evidence.PricingRates{}, *free.rates, "a declared zero-cost provider records zero rates")
	assert.Equal(t, nativePricing{}, (&Runner{}).nativePricingProvenance("openai", "gpt-4", true, 10), "no pricing table: nothing claimed")
}
