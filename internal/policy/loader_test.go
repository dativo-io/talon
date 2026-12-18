package policy

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoadPolicy(t *testing.T) {
	tests := []struct {
		name    string
		yaml    string
		strict  bool
		wantErr bool
	}{
		{
			name: "valid minimal policy",
			yaml: `
agent:
  name: test-agent
  version: 1.0.0
policies:
  cost_limits:
    daily: 100.0
`,
			strict:  false,
			wantErr: false,
		},
		{
			name: "valid full v2.0 policy",
			yaml: `
agent:
  name: sales-analyst
  description: Analyzes sales data
  version: 2.0.0
  model_tier: 1
capabilities:
  allowed_tools:
    - sql_query
    - file_read
  forbidden_patterns:
    - ".env"
triggers:
  schedule:
    - cron: "0 9 * * MON-FRI"
      prompt: "Generate daily sales summary"
      description: "Morning digest"
  webhooks:
    - name: sales-update
      source: generic
      secret_name: sales-update-webhook
      prompt_template: "Analyze {{.payload}}"
      require_approval: false
secrets:
  allowed:
    - name: salesforce-api-key
      purpose: "CRM access"
  forbidden:
    - name: "admin-*"
memory:
  enabled: true
  max_entries: 50
  max_entry_size_kb: 5
  retention_days: 60
  review_mode: auto
  allowed_categories:
    - factual_corrections
    - domain_knowledge
  forbidden_categories:
    - policy_modifications
  audit: true
context:
  shared_mounts:
    - name: company-knowledge
      description: "Company facts"
      classification: tier_0
attachment_handling:
  mode: strict
  require_user_approval:
    - pdf
  auto_allow:
    - txt
  scanning:
    detect_instructions: true
    action_on_detection: block_and_flag
  sandboxing:
    wrap_content: true
policies:
  cost_limits:
    per_request: 5.0
    daily: 200.0
    monthly: 3000.0
  rate_limits:
    requests_per_minute: 60
    concurrent_executions: 1
  data_classification:
    input_scan: true
    output_scan: true
    redact_pii: true
  model_routing:
    tier_0:
      primary: gpt-4o-mini
      location: any
    tier_1:
      primary: gpt-4o
      fallback: gpt-4o-mini
      location: eu-west-1
      bedrock_only: true
  time_restrictions:
    enabled: false
    allowed_hours: "08:00-18:00"
    timezone: "Europe/Berlin"
    weekends: false
audit:
  log_level: detailed
  retention_days: 2555
  include_prompts: false
  include_responses: false
compliance:
  frameworks:
    - gdpr
    - eu-ai-act
  data_residency: eu
  ai_act_risk_level: limited
  human_oversight: on-demand
metadata:
  department: sales
  owner: test@company.eu
  tags:
    - sales
    - analytics
`,
			strict:  false,
			wantErr: false,
		},
		{
			name: "resource_limits with zero max_iterations and max_tool_calls_per_run passes schema",
			yaml: `
agent:
  name: test-agent
  version: 1.0.0
policies:
  cost_limits:
    daily: 100.0
  resource_limits:
    max_iterations: 0
    max_tool_calls_per_run: 0
`,
			strict:  false,
			wantErr: false,
		},
		{
			name: "missing required agent version",
			yaml: `
agent:
  name: test-agent
policies:
  cost_limits:
    daily: 100.0
`,
			strict:  false,
			wantErr: true,
		},
		{
			name: "invalid version format",
			yaml: `
agent:
  name: test-agent
  version: v1.0
policies:
  cost_limits:
    daily: 100.0
`,
			strict:  false,
			wantErr: true,
		},
		{
			name: "invalid agent name with spaces",
			yaml: `
agent:
  name: "test agent"
  version: 1.0.0
policies:
  cost_limits:
    daily: 100.0
`,
			strict:  false,
			wantErr: true,
		},
		{
			name: "strict mode with empty cost limits",
			yaml: `
agent:
  name: test-agent
  version: 1.0.0
policies:
  cost_limits: {}
`,
			strict:  true,
			wantErr: true,
		},
		{
			name: "strict mode requires compliance section",
			yaml: `
agent:
  name: test-agent
  version: 1.0.0
policies:
  cost_limits:
    daily: 100.0
    monthly: 1000.0
`,
			strict:  true,
			wantErr: true,
		},
		{
			name: "strict mode requires audit section",
			yaml: `
agent:
  name: test-agent
  version: 1.0.0
policies:
  cost_limits:
    daily: 100.0
    monthly: 1000.0
compliance:
  frameworks:
    - gdpr
  data_residency: eu
`,
			strict:  true,
			wantErr: true,
		},
		{
			name: "strict mode passes with all required sections",
			yaml: `
agent:
  name: test-agent
  version: 1.0.0
policies:
  cost_limits:
    daily: 100.0
    monthly: 1000.0
compliance:
  frameworks:
    - gdpr
  data_residency: eu
audit:
  log_level: detailed
  retention_days: 2555
`,
			strict:  true,
			wantErr: false,
		},
		{
			name: "strict mode fails with only per_request cost limit",
			yaml: `
agent:
  name: test-agent
  version: 1.0.0
policies:
  cost_limits:
    per_request: 5.0
compliance:
  frameworks:
    - gdpr
  data_residency: eu
audit:
  log_level: detailed
`,
			strict:  true,
			wantErr: true,
		},
		{
			name: "invalid memory mode fails schema validation",
			yaml: `
agent:
  name: test-agent
  version: 1.0.0
policies:
  cost_limits:
    daily: 100.0
memory:
  enabled: true
  mode: shadown
`,
			strict:  false,
			wantErr: true,
		},
		{
			name: "custom recognizer unsupported field fails schema validation",
			yaml: `
agent:
  name: test-agent
  version: 1.0.0
policies:
  cost_limits:
    daily: 100.0
  data_classification:
    custom_recognizers:
      - name: "Ticket ID"
        supported_entity: "TICKET_ID"
        unknown_flag: true
        patterns:
          - name: "ticket"
            regex: '\bTKT-\d{5}\b'
`,
			strict:  false,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tmpDir := t.TempDir()
			policyPath := filepath.Join(tmpDir, "policy.yaml")
			err := os.WriteFile(policyPath, []byte(tt.yaml), 0o644)
			require.NoError(t, err)

			ctx := context.Background()
			pol, err := LoadPolicy(ctx, policyPath, tt.strict, tmpDir)

			if tt.wantErr {
				assert.Error(t, err)
				assert.Nil(t, pol)
			} else {
				assert.NoError(t, err)
				require.NotNil(t, pol)
				assert.NotEmpty(t, pol.Hash)
				assert.NotEmpty(t, pol.VersionTag)
			}
		})
	}
}

func TestPolicyVersioning(t *testing.T) {
	yamlContent := `
agent:
  name: test-agent
  version: 1.0.0
policies:
  cost_limits:
    daily: 100.0
`

	tmpDir := t.TempDir()
	policyPath := filepath.Join(tmpDir, "policy.yaml")
	err := os.WriteFile(policyPath, []byte(yamlContent), 0o644)
	require.NoError(t, err)

	ctx := context.Background()
	pol, err := LoadPolicy(ctx, policyPath, false, tmpDir)
	require.NoError(t, err)

	assert.Contains(t, pol.VersionTag, "1.0.0:sha256:")
	assert.Len(t, pol.Hash, 64) // SHA-256 is 64 hex chars
}

func TestPolicyVersioning_CanonicalHashIgnoresWhitespace(t *testing.T) {
	yamlA := `
agent:
  name: test-agent
  version: 1.0.0
policies:
  cost_limits:
    daily: 100.0
`
	yamlB := "agent:\n  name: test-agent\n  version: 1.0.0\npolicies:\n  cost_limits: { daily: 100.0 }\n"

	ctx := context.Background()
	tmpDir := t.TempDir()
	pathA := filepath.Join(tmpDir, "a.yaml")
	pathB := filepath.Join(tmpDir, "b.yaml")
	require.NoError(t, os.WriteFile(pathA, []byte(yamlA), 0o644))
	require.NoError(t, os.WriteFile(pathB, []byte(yamlB), 0o644))

	polA, err := LoadPolicy(ctx, pathA, false, tmpDir)
	require.NoError(t, err)
	polB, err := LoadPolicy(ctx, pathB, false, tmpDir)
	require.NoError(t, err)

	assert.Equal(t, polA.Hash, polB.Hash)
	assert.Equal(t, polA.VersionTag, polB.VersionTag)
}

func TestLoadPolicy_AgentConfigFields(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	policyPath := filepath.Join(tmpDir, "agent.talon.yaml")
	yamlContent := `
agent:
  name: sales-analyst
  description: Analyzes sales data with policy enforcement
  version: 2.1.0
  model_tier: 1
policies:
  cost_limits:
    per_request: 5.0
  model_routing:
    tier_0:
      primary: gpt-4o-mini
`
	require.NoError(t, os.WriteFile(policyPath, []byte(yamlContent), 0o644))

	pol, err := LoadPolicy(ctx, policyPath, false, tmpDir)
	require.NoError(t, err)
	require.NotNil(t, pol)

	assert.Equal(t, "sales-analyst", pol.Agent.Name, "agent name")
	assert.Equal(t, "Analyzes sales data with policy enforcement", pol.Agent.Description, "agent description")
	assert.Equal(t, "2.1.0", pol.Agent.Version, "agent version")
	assert.Equal(t, 1, pol.Agent.ModelTier, "agent model_tier")
}

func TestLoadPolicy_AgentConfig_MinimalNameAndVersion(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	policyPath := filepath.Join(tmpDir, "minimal.talon.yaml")
	yamlContent := `
agent:
  name: minimal-agent
  version: 1.0.0
policies:
  cost_limits:
    daily: 100.0
`
	require.NoError(t, os.WriteFile(policyPath, []byte(yamlContent), 0o644))

	pol, err := LoadPolicy(ctx, policyPath, false, tmpDir)
	require.NoError(t, err)
	require.NotNil(t, pol)

	assert.Equal(t, "minimal-agent", pol.Agent.Name)
	assert.Equal(t, "1.0.0", pol.Agent.Version)
	assert.Empty(t, pol.Agent.Description)
	assert.Equal(t, 0, pol.Agent.ModelTier)
}

func TestLoadPolicy_ComplianceDeclarations(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	policyPath := filepath.Join(tmpDir, "agent.talon.yaml")
	yamlContent := `
agent:
  name: support-agent
  version: 1.0.0
policies:
  cost_limits:
    daily: 10.0
compliance:
  frameworks: [gdpr, eu-ai-act]
  data_residency: eu
  declarations:
    processing:
      purposes: ["customer support triage"]
      data_subject_categories: ["customers"]
      personal_data_categories: ["contact details"]
      retention_period: "90 days"
      safeguards: "access restricted to support team"
      legal_basis: "contract"
    system:
      system_description: "LLM assistant for support ticket triage"
      intended_purpose: "Summarize and route inbound support tickets"
      oversight_description: "Support lead reviews flagged tickets daily"
`
	require.NoError(t, os.WriteFile(policyPath, []byte(yamlContent), 0o644))

	pol, err := LoadPolicy(ctx, policyPath, false, tmpDir)
	require.NoError(t, err)
	require.NotNil(t, pol.Compliance)
	require.NotNil(t, pol.Compliance.Declarations)

	proc := pol.Compliance.Declarations.Processing
	require.NotNil(t, proc)
	assert.Equal(t, []string{"customer support triage"}, proc.Purposes)
	assert.Equal(t, []string{"customers"}, proc.DataSubjectCategories)
	assert.Equal(t, []string{"contact details"}, proc.PersonalDataCategories)
	assert.Equal(t, "90 days", proc.RetentionPeriod)
	assert.Equal(t, "access restricted to support team", proc.Safeguards)
	assert.Equal(t, "contract", proc.LegalBasis)

	sys := pol.Compliance.Declarations.System
	require.NotNil(t, sys)
	assert.Equal(t, "LLM assistant for support ticket triage", sys.SystemDescription)
	assert.Equal(t, "Summarize and route inbound support tickets", sys.IntendedPurpose)
	assert.Equal(t, "Support lead reviews flagged tickets daily", sys.OversightDescription)
}

func TestLoadPolicy_WithoutDeclarations(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	policyPath := filepath.Join(tmpDir, "agent.talon.yaml")
	yamlContent := `
agent:
  name: no-decl-agent
  version: 1.0.0
policies:
  cost_limits:
    daily: 10.0
compliance:
  frameworks: [gdpr]
`
	require.NoError(t, os.WriteFile(policyPath, []byte(yamlContent), 0o644))

	pol, err := LoadPolicy(ctx, policyPath, false, tmpDir)
	require.NoError(t, err)
	require.NotNil(t, pol.Compliance)
	assert.Nil(t, pol.Compliance.Declarations, "declarations should be nil when absent")
}

func TestLoadPolicy_BlockOnPII(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	policyPath := filepath.Join(tmpDir, "agent.talon.yaml")
	yamlContent := `
agent:
  name: block-pii-agent
  version: 1.0.0
policies:
  cost_limits:
    daily: 100.0
  data_classification:
    input_scan: true
    block_on_pii: true
  model_routing:
    tier_0:
      primary: gpt-4
`
	require.NoError(t, os.WriteFile(policyPath, []byte(yamlContent), 0o644))

	pol, err := LoadPolicy(ctx, policyPath, false, tmpDir)
	require.NoError(t, err)
	require.NotNil(t, pol.Policies)
	require.NotNil(t, pol.Policies.DataClassification)
	assert.True(t, pol.Policies.DataClassification.BlockOnPII)
	assert.True(t, pol.Policies.DataClassification.InputScan)
}

func TestLoadPolicy_FileNotFound(t *testing.T) {
	ctx := context.Background()
	// Use baseDir "/" so path is considered under base; error is from missing file.
	pol, err := LoadPolicy(ctx, "/nonexistent/path.yaml", false, "/")
	assert.Error(t, err)
	assert.Nil(t, pol)
	assert.Contains(t, err.Error(), "reading policy file")
}

func TestLoadPolicy_PathOutsideBase(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	policyPath := filepath.Join(tmpDir, "policy.yaml")
	require.NoError(t, os.WriteFile(policyPath, []byte("agent:\n  name: x\n  version: 1.0.0\n"), 0o644))

	// Path under a different base (e.g. path traversal) must be rejected.
	otherBase := t.TempDir()
	pol, err := LoadPolicy(ctx, policyPath, false, otherBase)
	assert.Error(t, err)
	assert.Nil(t, pol)
	assert.Contains(t, err.Error(), "outside base directory")
}

func TestResolvePathUnderBase(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "sub", "policy.yaml")
	require.NoError(t, os.MkdirAll(filepath.Dir(policyPath), 0o755))

	// Relative path under base resolves correctly.
	resolved, err := ResolvePathUnderBase(dir, "sub/policy.yaml")
	require.NoError(t, err)
	assert.Equal(t, policyPath, resolved)

	// Absolute path under base is allowed.
	resolved, err = ResolvePathUnderBase(dir, policyPath)
	require.NoError(t, err)
	assert.Equal(t, policyPath, resolved)

	// Path outside base is rejected.
	_, err = ResolvePathUnderBase(dir, filepath.Join(t.TempDir(), "other.yaml"))
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "outside base directory")

	// Traversal attempt is rejected.
	_, err = ResolvePathUnderBase(dir, "sub/../../../etc/passwd")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "outside base directory")
}

func TestApplyDefaults(t *testing.T) {
	// Audit defaults apply per field (#713): a declared audit block that omits
	// retention_days must not leave it 0, or the serve sweep never purges
	// that use case's session rows.
	auditCases := []struct {
		name          string
		audit         *AuditConfig
		wantLogLevel  string
		wantRetention int
		wantPrompts   bool
	}{
		{name: "nil block", audit: nil, wantLogLevel: "detailed", wantRetention: 2555},
		{name: "partial block with only include_prompts", audit: &AuditConfig{IncludePrompts: true}, wantLogLevel: "detailed", wantRetention: 2555, wantPrompts: true},
		{name: "explicit retention_days kept", audit: &AuditConfig{RetentionDays: 30}, wantLogLevel: "detailed", wantRetention: 30},
		{name: "explicit log_level kept", audit: &AuditConfig{LogLevel: "minimal"}, wantLogLevel: "minimal", wantRetention: 2555},
		{name: "both explicit kept", audit: &AuditConfig{LogLevel: "full", RetentionDays: 365}, wantLogLevel: "full", wantRetention: 365},
	}
	for _, tc := range auditCases {
		t.Run("audit defaults: "+tc.name, func(t *testing.T) {
			pol := &Policy{Audit: tc.audit}
			applyDefaults(pol)
			require.NotNil(t, pol.Audit)
			assert.Equal(t, tc.wantLogLevel, pol.Audit.LogLevel)
			assert.Equal(t, tc.wantRetention, pol.Audit.RetentionDays)
			assert.Equal(t, tc.wantPrompts, pol.Audit.IncludePrompts)
		})
	}

	t.Run("attachment handling defaults applied when nil", func(t *testing.T) {
		pol := &Policy{}
		applyDefaults(pol)
		require.NotNil(t, pol.AttachmentHandling)
		assert.Equal(t, "permissive", pol.AttachmentHandling.Mode)
		require.NotNil(t, pol.AttachmentHandling.Sandboxing)
		assert.True(t, pol.AttachmentHandling.Sandboxing.WrapContent)
	})

	t.Run("memory defaults applied when enabled", func(t *testing.T) {
		pol := &Policy{
			Memory: &MemoryConfig{Enabled: true},
		}
		applyDefaults(pol)
		assert.Equal(t, 100, pol.Memory.MaxEntries)
		assert.Equal(t, 10, pol.Memory.MaxEntrySizeKB)
		assert.Equal(t, 90, pol.Memory.RetentionDays)
		assert.Equal(t, "auto", pol.Memory.ReviewMode)
	})

	t.Run("memory defaults not applied when disabled", func(t *testing.T) {
		pol := &Policy{
			Memory: &MemoryConfig{Enabled: false},
		}
		applyDefaults(pol)
		assert.Equal(t, 0, pol.Memory.MaxEntries)
	})

	t.Run("model tier defaults to 1 with capabilities", func(t *testing.T) {
		pol := &Policy{
			Capabilities: &CapabilitiesConfig{
				AllowedTools: []string{"sql_query"},
			},
		}
		applyDefaults(pol)
		assert.Equal(t, 1, pol.Agent.ModelTier)
	})
}

func TestValidateRouting(t *testing.T) {
	t.Run("nil routing returns no warnings", func(t *testing.T) {
		warnings, err := ValidateRouting(nil)
		assert.NoError(t, err)
		assert.Empty(t, warnings)
	})

	t.Run("bedrock model with bedrock_only produces no warning", func(t *testing.T) {
		routing := &ModelRoutingConfig{
			Tier2: &TierConfig{
				Primary:     "anthropic.claude-3-sonnet-20240229-v1:0",
				BedrockOnly: true,
			},
		}
		warnings, err := ValidateRouting(routing)
		assert.NoError(t, err)
		assert.Empty(t, warnings, "bedrock model name should not trigger warning")
	})

	t.Run("amazon model with bedrock_only produces no warning", func(t *testing.T) {
		routing := &ModelRoutingConfig{
			Tier2: &TierConfig{
				Primary:     "amazon.titan-text-premier-v1:0",
				BedrockOnly: true,
			},
		}
		warnings, err := ValidateRouting(routing)
		assert.NoError(t, err)
		assert.Empty(t, warnings)
	})

	t.Run("all bedrock vendor prefixes produce no warning", func(t *testing.T) {
		bedrockModels := []struct {
			name  string
			model string
		}{
			{"anthropic", "anthropic.claude-3-sonnet-20240229-v1:0"},
			{"amazon", "amazon.titan-text-premier-v1:0"},
			{"meta", "meta.llama3-1-70b-instruct-v1:0"},
			{"cohere", "cohere.command-r-plus-v1:0"},
			{"ai21", "ai21.jamba-1-5-large-v1:0"},
			{"stability", "stability.stable-diffusion-xl-v1"},
			{"mistral", "mistral.mistral-large-2402-v1:0"},
		}
		for _, tt := range bedrockModels {
			t.Run(tt.name, func(t *testing.T) {
				routing := &ModelRoutingConfig{
					Tier2: &TierConfig{
						Primary:     tt.model,
						BedrockOnly: true,
					},
				}
				warnings, err := ValidateRouting(routing)
				assert.NoError(t, err)
				assert.Empty(t, warnings, "bedrock model %q should not trigger warning", tt.model)
			})
		}
	})

	t.Run("non-bedrock model with bedrock_only produces warning", func(t *testing.T) {
		routing := &ModelRoutingConfig{
			Tier2: &TierConfig{
				Primary:     "claude-sonnet-4-20250514",
				BedrockOnly: true,
			},
		}
		warnings, err := ValidateRouting(routing)
		assert.NoError(t, err)
		require.Len(t, warnings, 1)
		assert.Equal(t, "tier_2", warnings[0].Tier)
		assert.Contains(t, warnings[0].Message, "bedrock_only is true")
		assert.Contains(t, warnings[0].Message, "claude-sonnet-4-20250514")
	})

	t.Run("non-bedrock fallback with bedrock_only produces warning", func(t *testing.T) {
		routing := &ModelRoutingConfig{
			Tier1: &TierConfig{
				Primary:     "anthropic.claude-3-sonnet-20240229-v1:0",
				Fallback:    "gpt-4o",
				BedrockOnly: true,
			},
		}
		warnings, err := ValidateRouting(routing)
		assert.NoError(t, err)
		require.Len(t, warnings, 1)
		assert.Equal(t, "tier_1", warnings[0].Tier)
		assert.Contains(t, warnings[0].Message, "gpt-4o")
	})

	t.Run("both primary and fallback non-bedrock produce two warnings", func(t *testing.T) {
		routing := &ModelRoutingConfig{
			Tier2: &TierConfig{
				Primary:     "claude-sonnet-4-20250514",
				Fallback:    "gpt-4o",
				BedrockOnly: true,
			},
		}
		warnings, err := ValidateRouting(routing)
		assert.NoError(t, err)
		assert.Len(t, warnings, 2, "should warn about both primary and fallback")
	})

	t.Run("bedrock_only false produces no warnings regardless of model", func(t *testing.T) {
		routing := &ModelRoutingConfig{
			Tier0: &TierConfig{
				Primary:     "gpt-4o",
				BedrockOnly: false,
			},
			Tier1: &TierConfig{
				Primary:     "claude-sonnet-4-20250514",
				BedrockOnly: false,
			},
		}
		warnings, err := ValidateRouting(routing)
		assert.NoError(t, err)
		assert.Empty(t, warnings)
	})

	t.Run("multiple tiers with warnings", func(t *testing.T) {
		routing := &ModelRoutingConfig{
			Tier1: &TierConfig{
				Primary:     "gpt-4o",
				BedrockOnly: true,
			},
			Tier2: &TierConfig{
				Primary:     "claude-sonnet-4-20250514",
				BedrockOnly: true,
			},
		}
		warnings, err := ValidateRouting(routing)
		assert.NoError(t, err)
		assert.Len(t, warnings, 2, "should warn for each tier")
	})
}

func TestLoadPolicy_RoutingWarnings(t *testing.T) {
	t.Run("policy with non-bedrock model and bedrock_only loads with warning", func(t *testing.T) {
		yamlContent := `
agent:
  name: test-agent
  version: 1.0.0
policies:
  cost_limits:
    daily: 100.0
  model_routing:
    tier_2:
      primary: "claude-sonnet-4-20250514"
      bedrock_only: true
`
		tmpDir := t.TempDir()
		policyPath := filepath.Join(tmpDir, "policy.yaml")
		require.NoError(t, os.WriteFile(policyPath, []byte(yamlContent), 0o644))

		ctx := context.Background()
		pol, err := LoadPolicy(ctx, policyPath, false, tmpDir)
		// Policy should still load (warnings are non-fatal)
		require.NoError(t, err)
		require.NotNil(t, pol)
		assert.True(t, pol.Policies.ModelRouting.Tier2.BedrockOnly)
	})
}

func TestLoadPolicy_MemoryGovernanceDedupWindow(t *testing.T) {
	yamlContent := `
agent:
  name: test-agent
  version: 1.0.0
memory:
  enabled: true
  governance:
    dedup_window_minutes: 60
policies:
  cost_limits:
    daily: 100.0
`
	tmpDir := t.TempDir()
	policyPath := filepath.Join(tmpDir, "policy.yaml")
	require.NoError(t, os.WriteFile(policyPath, []byte(yamlContent), 0o644))

	ctx := context.Background()
	pol, err := LoadPolicy(ctx, policyPath, false, tmpDir)
	require.NoError(t, err)
	require.NotNil(t, pol)
	require.NotNil(t, pol.Memory)
	require.NotNil(t, pol.Memory.Governance)
	assert.Equal(t, 60, pol.Memory.Governance.DedupWindowMinutes)
}

func TestLoadPolicy_ToolGovernance(t *testing.T) {
	yamlContent := `
agent:
  name: test-agent
  version: 1.0.0
policies:
  cost_limits:
    daily: 100.0
tool_governance:
  send_notification_email:
    idempotency_key: request_id
    cache_ttl: 24h
    on_duplicate: return_cached
    strict_mode: true
  charge_card:
    idempotency_key: session_id
    cache_ttl: 1h
    on_duplicate: fail
`
	tmpDir := t.TempDir()
	policyPath := filepath.Join(tmpDir, "policy.yaml")
	require.NoError(t, os.WriteFile(policyPath, []byte(yamlContent), 0o644))

	ctx := context.Background()
	pol, err := LoadPolicy(ctx, policyPath, false, tmpDir)
	require.NoError(t, err)
	require.NotNil(t, pol)
	require.NotNil(t, pol.ToolGovernance)
	require.Len(t, pol.ToolGovernance, 2)

	email := pol.ToolGovernance["send_notification_email"]
	assert.Equal(t, "request_id", email.IdempotencyKey)
	assert.Equal(t, "24h", email.CacheTTL)
	assert.Equal(t, "return_cached", email.OnDuplicate)
	assert.True(t, email.StrictMode)

	card := pol.ToolGovernance["charge_card"]
	assert.Equal(t, "session_id", card.IdempotencyKey)
	assert.Equal(t, "1h", card.CacheTTL)
	assert.Equal(t, "fail", card.OnDuplicate)
}

func TestComputeHash(t *testing.T) {
	pol := &Policy{
		Agent: AgentConfig{Version: "2.0.0"},
	}
	content := []byte("test content")
	pol.ComputeHash(content)

	assert.Len(t, pol.Hash, 64)
	assert.Contains(t, pol.VersionTag, "2.0.0:sha256:")
	assert.Len(t, pol.VersionTag, len("2.0.0:sha256:")+8)

	// Same content should produce same hash
	pol2 := &Policy{
		Agent: AgentConfig{Version: "2.0.0"},
	}
	pol2.ComputeHash(content)
	assert.Equal(t, pol.Hash, pol2.Hash)
}

func boolPtr(b bool) *bool { return &b }

func TestShouldRedactInput(t *testing.T) {
	tests := []struct {
		name string
		dc   DataClassificationConfig
		want bool
	}{
		{"redact_pii true, no explicit", DataClassificationConfig{RedactPII: true}, true},
		{"redact_pii false, no explicit", DataClassificationConfig{RedactPII: false}, false},
		{"explicit true overrides false", DataClassificationConfig{RedactPII: false, RedactInput: boolPtr(true)}, true},
		{"explicit false overrides true", DataClassificationConfig{RedactPII: true, RedactInput: boolPtr(false)}, false},
		{"both nil, redact_pii false", DataClassificationConfig{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, tt.dc.ShouldRedactInput())
		})
	}
}

func TestShouldRedactOutput(t *testing.T) {
	tests := []struct {
		name string
		dc   DataClassificationConfig
		want bool
	}{
		{"redact_pii true, no explicit", DataClassificationConfig{RedactPII: true}, true},
		{"redact_pii false, no explicit", DataClassificationConfig{RedactPII: false}, false},
		{"explicit true overrides false", DataClassificationConfig{RedactPII: false, RedactOutput: boolPtr(true)}, true},
		{"explicit false overrides true", DataClassificationConfig{RedactPII: true, RedactOutput: boolPtr(false)}, false},
		{"both nil, redact_pii false", DataClassificationConfig{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, tt.dc.ShouldRedactOutput())
		})
	}
}

func TestRedactInputOutputYAMLRoundTrip(t *testing.T) {
	yaml := `
agent:
  name: test-agent
  version: "1.0.0"
policies:
  cost_limits:
    daily: 10
  data_classification:
    input_scan: true
    output_scan: true
    redact_pii: true
    redact_input: false
    redact_output: true
`
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.talon.yaml")
	require.NoError(t, os.WriteFile(path, []byte(yaml), 0o644))

	pol, err := LoadPolicy(context.Background(), path, false, dir)
	require.NoError(t, err)

	dc := pol.Policies.DataClassification
	require.NotNil(t, dc)
	require.NotNil(t, dc.RedactInput, "RedactInput pointer should be non-nil after YAML load")
	require.NotNil(t, dc.RedactOutput, "RedactOutput pointer should be non-nil after YAML load")
	assert.False(t, dc.ShouldRedactInput(), "explicit redact_input: false should override redact_pii: true")
	assert.True(t, dc.ShouldRedactOutput(), "explicit redact_output: true should be honoured")
}

func TestLoadPolicy_IncludeOriginalPrompts(t *testing.T) {
	yamlContent := `
agent:
  name: test-agent
  version: 1.0.0
policies:
  cost_limits:
    per_request: 100
    daily: 1000
    monthly: 10000
  model_routing:
    tier_0:
      primary: "gpt-4"
audit:
  log_level: detailed
  include_prompts: true
  include_original_prompts: true
`
	dir := t.TempDir()
	path := filepath.Join(dir, "test-agent.talon.yaml")
	require.NoError(t, os.WriteFile(path, []byte(yamlContent), 0o644))

	pol, err := LoadPolicy(context.Background(), path, false, dir)
	require.NoError(t, err)
	require.NotNil(t, pol.Audit)
	assert.True(t, pol.Audit.IncludePrompts, "include_prompts should be true")
	assert.True(t, pol.Audit.IncludeOriginalPrompts, "include_original_prompts should be true")
}

func TestLoadPolicy_IncludeOriginalPrompts_DefaultFalse(t *testing.T) {
	yamlContent := `
agent:
  name: test-agent
  version: 1.0.0
policies:
  cost_limits:
    per_request: 100
    daily: 1000
    monthly: 10000
  model_routing:
    tier_0:
      primary: "gpt-4"
audit:
  log_level: detailed
  include_prompts: true
`
	dir := t.TempDir()
	path := filepath.Join(dir, "test-agent.talon.yaml")
	require.NoError(t, os.WriteFile(path, []byte(yamlContent), 0o644))

	pol, err := LoadPolicy(context.Background(), path, false, dir)
	require.NoError(t, err)
	require.NotNil(t, pol.Audit)
	assert.True(t, pol.Audit.IncludePrompts)
	assert.False(t, pol.Audit.IncludeOriginalPrompts,
		"include_original_prompts should default to false (data minimization)")
}

// FuzzLoadPolicy runs policy loading on fuzz YAML input to catch panics and edge cases.
func FuzzLoadPolicy(f *testing.F) {
	ctx := context.Background()
	f.Add([]byte("agent:\n  name: x\n"))
	f.Add([]byte("policies:\n  cost_limits:\n    daily: 1\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			t.Skip("input too large")
		}
		dir := t.TempDir()
		path := filepath.Join(dir, "fuzz.yaml")
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Skip(err)
		}
		_, _ = LoadPolicy(ctx, path, false, dir)
	})
}

// TestLoadPolicy_AuditExplicitValuesValidated (#713): defaults apply per
// omitted field only; an explicitly invalid audit value is still refused by
// validation, never replaced by the default.
func TestLoadPolicy_AuditExplicitValuesValidated(t *testing.T) {
	for _, tc := range []struct {
		audit   string
		wantErr bool
	}{
		{audit: "  retention_days: 0\n", wantErr: true},
		{audit: "  retention_days: -1\n", wantErr: true},
		{audit: "  log_level: verbose\n", wantErr: true},
		{audit: "  retention_days: 30\n  log_level: full\n"},
	} {
		t.Run(strings.TrimSpace(tc.audit), func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "audit.talon.yaml")
			body := "agent:\n  name: audit\n  version: 1.0.0\npolicies:\n  cost_limits:\n    daily: 1.0\naudit:\n" + tc.audit
			require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
			pol, err := LoadPolicy(context.Background(), path, false, dir)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, 30, pol.Audit.RetentionDays)
			assert.Equal(t, "full", pol.Audit.LogLevel)
		})
	}
}
