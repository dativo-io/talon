package cmd

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/dativo-io/talon/internal/feature"
	"github.com/dativo-io/talon/internal/gateway"
	"github.com/dativo-io/talon/internal/llm"
	"github.com/dativo-io/talon/internal/policy"
)

func TestBuildConfigs_AgentWorkload_ModelTier1(t *testing.T) {
	state := WizardState{
		AgentName:        "test-agent",
		AgentDescription: "Test",
		WorkloadType:     "agent",
		PackID:           "generic",
		ProviderID:       "openai",
		DataSovereignty:  "global",
		EnabledFeatures:  []string{"pii", "audit", "cost"},
	}
	agentCfg, infraCfg, err := BuildConfigs(state)
	require.NoError(t, err)
	require.NotNil(t, agentCfg)
	require.NotNil(t, infraCfg)
	assert.Equal(t, 1, agentCfg.Agent.ModelTier)
	assert.NotEmpty(t, agentCfg.Capabilities.AllowedTools)
}

func TestBuildConfigs_ProxyWorkload_ModelTier0_NoTools(t *testing.T) {
	state := WizardState{
		AgentName:       "proxy-agent",
		WorkloadType:    "proxy",
		PackID:          "generic",
		ProviderID:      "openai",
		DataSovereignty: "global",
		EnabledFeatures: []string{"audit", "cost", "pii"},
	}
	agentCfg, _, err := BuildConfigs(state)
	require.NoError(t, err)
	assert.Equal(t, 0, agentCfg.Agent.ModelTier)
	assert.Empty(t, agentCfg.Capabilities.AllowedTools)
}

func TestBuildConfigs_EUStrict_AgentRouting(t *testing.T) {
	state := WizardState{
		AgentName:       "eu-agent",
		WorkloadType:    "agent",
		ProviderID:      "azure-openai",
		RegionID:        "westeurope",
		DataSovereignty: "eu_strict",
		EnabledFeatures: []string{"pii", "audit"},
	}
	agentCfg, _, err := BuildConfigs(state)
	require.NoError(t, err)
	require.NotNil(t, agentCfg.Policies.ModelRouting)
	require.NotNil(t, agentCfg.Policies.ModelRouting.Tier1)
	assert.Equal(t, "westeurope", agentCfg.Policies.ModelRouting.Tier1.Location)
	assert.Equal(t, "eu", agentCfg.Compliance.DataResidency)
}

func TestBuildConfigs_EUStrict_InfraSovereignty(t *testing.T) {
	state := WizardState{
		AgentName:       "eu-agent",
		ProviderID:      "openai",
		DataSovereignty: "eu_strict",
		EnabledFeatures: []string{"pii"},
	}
	_, infraCfg, err := BuildConfigs(state)
	require.NoError(t, err)
	require.NotNil(t, infraCfg.LLM)
	require.NotNil(t, infraCfg.LLM.Routing)
	assert.Equal(t, "eu_strict", infraCfg.LLM.Routing.DataSovereigntyMode)
}

func TestBuildConfigs_AllFeatures_BothFilesValid(t *testing.T) {
	state := WizardState{
		AgentName:       "full-agent",
		WorkloadType:    "agent",
		ProviderID:      "anthropic",
		DataSovereignty: "global",
		EnabledFeatures: []string{"pii", "audit", "cost", "injection", "eu-ai-act", "dora"},
	}
	agentCfg, infraCfg, err := BuildConfigs(state)
	require.NoError(t, err)
	require.NotNil(t, agentCfg)
	require.NotNil(t, infraCfg)
	// BuildConfigs already runs ValidateSchema on agent
	assert.NotNil(t, agentCfg.Policies.DataClassification)
	assert.NotNil(t, agentCfg.Audit)
	assert.NotNil(t, agentCfg.Policies.CostLimits)
	assert.NotNil(t, agentCfg.AttachmentHandling)
	assert.Contains(t, agentCfg.Compliance.Frameworks, "eu-ai-act")
	assert.Contains(t, agentCfg.Compliance.Frameworks, "dora")
}

func TestBuildConfigs_PIIFeature_RedactsInputNotOutputByDefault(t *testing.T) {
	state := WizardState{
		AgentName:       "pii-agent",
		WorkloadType:    "agent",
		ProviderID:      "openai",
		DataSovereignty: "global",
		EnabledFeatures: []string{"pii"},
	}
	agentCfg, _, err := BuildConfigs(state)
	require.NoError(t, err)
	require.NotNil(t, agentCfg.Policies.DataClassification)
	dc := agentCfg.Policies.DataClassification

	assert.True(t, dc.InputScan)
	assert.True(t, dc.OutputScan)
	assert.False(t, dc.RedactPII, "wizard should use granular input/output redaction defaults")
	require.NotNil(t, dc.RedactInput)
	require.NotNil(t, dc.RedactOutput)
	assert.True(t, *dc.RedactInput, "input redaction should be enabled by default")
	assert.False(t, *dc.RedactOutput, "output redaction should be disabled by default")
}

func TestBuildConfigs_NoFeatures_BothFilesValid(t *testing.T) {
	state := WizardState{
		AgentName:       "minimal-agent",
		WorkloadType:    "agent",
		ProviderID:      "openai",
		DataSovereignty: "global",
		EnabledFeatures: nil,
	}
	agentCfg, infraCfg, err := BuildConfigs(state)
	require.NoError(t, err)
	require.NotNil(t, agentCfg)
	require.NotNil(t, infraCfg)
}

func TestBuildConfigs_OllamaProvider_NoKeyEnv(t *testing.T) {
	state := WizardState{
		AgentName:       "local-agent",
		ProviderID:      "ollama",
		DataSovereignty: "global",
		EnabledFeatures: []string{"pii"},
	}
	_, infraCfg, err := BuildConfigs(state)
	require.NoError(t, err)
	require.NotNil(t, infraCfg.LLM)
	require.NotEmpty(t, infraCfg.LLM.Providers)
	blk, ok := infraCfg.LLM.Providers["ollama"]
	require.True(t, ok)
	_, hasKeyEnv := blk.Config["key_env"]
	assert.False(t, hasKeyEnv)
}

func TestBuildConfigs_PricingFileAlwaysSet(t *testing.T) {
	state := WizardState{
		AgentName:       "any",
		ProviderID:      "openai",
		DataSovereignty: "global",
	}
	_, infraCfg, err := BuildConfigs(state)
	require.NoError(t, err)
	require.NotNil(t, infraCfg.LLM)
	assert.Equal(t, "pricing/models.yaml", infraCfg.LLM.PricingFile)
}

func TestBuildConfigs_HeaderComment_BothFiles(t *testing.T) {
	state := WizardState{
		AgentName:       "h",
		ProviderID:      "openai",
		PackID:          "generic",
		EnabledFeatures: []string{"pii"},
	}
	agentCfg, infraCfg, err := BuildConfigs(state)
	require.NoError(t, err)
	opts := WriteOptions{
		AgentPath:   "agent.talon.yaml",
		InfraPath:   "talon.config.yaml",
		ProviderID:  state.ProviderID,
		Sovereignty: state.DataSovereignty,
		PackID:      state.PackID,
		Features:    state.EnabledFeatures,
	}
	agentYAML, infraYAML, err := marshalWithHeader(agentCfg, infraCfg, opts)
	require.NoError(t, err)
	assert.Contains(t, string(agentYAML), "# Generated by: talon init")
	assert.Contains(t, string(agentYAML), "Sovereignty:")
	assert.Contains(t, string(infraYAML), "# Generated by: talon init")
}

func TestWriteConfigs_RefusesOverwrite_WithoutForce(t *testing.T) {
	dir := t.TempDir()
	agentPath := filepath.Join(dir, "agent.talon.yaml")
	infraPath := filepath.Join(dir, "talon.config.yaml")
	require.NoError(t, os.WriteFile(agentPath, []byte("existing"), 0o644))
	state := WizardState{
		AgentName:       "x",
		ProviderID:      "openai",
		DataSovereignty: "global",
	}
	agentCfg, infraCfg, err := BuildConfigs(state)
	require.NoError(t, err)
	opts := WriteOptions{
		AgentPath:   agentPath,
		InfraPath:   infraPath,
		Force:       false,
		ProviderID:  state.ProviderID,
		Sovereignty: state.DataSovereignty,
		PackID:      state.PackID,
		Features:    state.EnabledFeatures,
	}
	err = WriteConfigs(agentCfg, infraCfg, opts)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "already exists")
	assert.Contains(t, err.Error(), "--force")
}

func TestWriteConfigs_AtomicWrite_NoPartialOnInterrupt(t *testing.T) {
	dir := t.TempDir()
	agentPath := filepath.Join(dir, "agent.talon.yaml")
	infraPath := filepath.Join(dir, "talon.config.yaml")
	state := WizardState{
		AgentName:       "atomic-agent",
		ProviderID:      "openai",
		DataSovereignty: "global",
	}
	agentCfg, infraCfg, err := BuildConfigs(state)
	require.NoError(t, err)
	opts := WriteOptions{
		AgentPath:   agentPath,
		InfraPath:   infraPath,
		Force:       true,
		ProviderID:  state.ProviderID,
		Sovereignty: state.DataSovereignty,
		PackID:      state.PackID,
		Features:    state.EnabledFeatures,
	}
	err = WriteConfigs(agentCfg, infraCfg, opts)
	require.NoError(t, err)
	agentContent, err := os.ReadFile(agentPath)
	require.NoError(t, err)
	infraContent, err := os.ReadFile(infraPath)
	require.NoError(t, err)
	assert.Contains(t, string(agentContent), "agent:")
	assert.Contains(t, string(infraContent), "llm:")
}

func TestVaultSecretName(t *testing.T) {
	assert.Equal(t, "openai-api-key", VaultSecretName("openai"))
	assert.Equal(t, "azure-openai-key", VaultSecretName("azure-openai"))
	assert.Equal(t, "anthropic-api-key", VaultSecretName("anthropic"))
	assert.Equal(t, "", VaultSecretName("ollama"))
	assert.Equal(t, "", VaultSecretName("bedrock"))
	assert.Equal(t, "mistral-api-key", VaultSecretName("mistral"))
	assert.Equal(t, "", VaultSecretName("vertex"), "Google signs in without an API key")
	assert.Equal(t, "custom-api-key", VaultSecretName("custom"))
}

func TestPrintNextSteps_VaultFirst_ThenProviderKey(t *testing.T) {
	var buf bytes.Buffer
	PrintNextSteps("my-agent", "openai", &buf)
	out := buf.String()
	assert.Contains(t, out, "TALON_SECRETS_KEY")
	assert.Contains(t, out, "talon secrets set")
	assert.Contains(t, out, "openai-api-key")
	assert.Contains(t, out, "talon serve")
	assert.Contains(t, out, "my-agent")
}

// Following the steps must lead to a first query for every provider init offers.
func TestPrintNextSteps_WhatEachProviderNeeds(t *testing.T) {
	for _, tt := range []struct{ provider, secret, setting string }{
		{provider: "azure-openai", secret: "azure-openai-key", setting: "resource_name"},
		{provider: "generic-openai", secret: "generic-openai-key", setting: "base_url"},
		{provider: "vertex", setting: "project"},
		{provider: "mistral", secret: "mistral-api-key"},
		{provider: "cohere", secret: "cohere-api-key"},
		{provider: "qwen", secret: "dashscope-api-key"},
	} {
		var buf bytes.Buffer
		PrintNextSteps("probe", tt.provider, &buf)
		out := buf.String()
		assert.Equal(t, tt.secret != "", strings.Contains(out, "talon secrets set "+tt.secret), out)
		assert.Equal(t, tt.setting != "", strings.Contains(out, "In talon.config.yaml, set "+tt.setting), out)
		assert.Equal(t, tt.provider == "vertex", strings.Contains(out, "gcloud auth application-default login"), out)
		assert.Contains(t, out, `talon run "test query" --agent probe`)
	}
}

func TestPrintNextSteps_OllamaSkipsProviderKey(t *testing.T) {
	var buf bytes.Buffer
	PrintNextSteps("local-agent", "ollama", &buf)
	out := buf.String()
	assert.Contains(t, out, "TALON_SECRETS_KEY")
	assert.NotContains(t, out, "talon secrets set")
	assert.Contains(t, out, "talon serve")
	assert.Contains(t, out, "local-agent")
}

func TestNormalizeAgentName(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"Super", "super"},
		{"my-agent", "my-agent"},
		{"My Agent", "my-agent"},
		{"Test_Agent_01", "test_agent_01"},
		{"", "my-agent"},
		{"  default  ", "default"},
		{"UPPER", "upper"},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got := normalizeAgentName(tt.in)
			assert.Equal(t, tt.want, got, "normalizeAgentName(%q)", tt.in)
		})
	}
}

func TestRunWizard_EOF_ReturnsAborted(t *testing.T) {
	wio := WizardIO{
		In:     strings.NewReader(""),
		Out:    io.Discard,
		ErrOut: io.Discard,
	}
	state, confirmed, err := RunWizard(wio)
	// Empty input: may hit EOF on first or a later prompt; either way we must not confirm
	assert.False(t, confirmed)
	if err != nil {
		assert.ErrorIs(t, err, io.EOF)
	}
	// State may have default name if first readLine returned default before EOF
	_ = state
}

func TestRunWizard_FullFlow_OpenClaw_Azure(t *testing.T) {
	// Simulate: name, desc, owner, workload=1 (agent), pack=1 (openclaw), provider=1, region (if needed), residency=1 (eu_strict), features default, confirm
	input := "sales-analyst\nAnalyst\ndpo@eu\n1\n1\n1\n1\n\n\n"
	wio := WizardIO{
		In:     strings.NewReader(input),
		Out:    io.Discard,
		ErrOut: io.Discard,
	}
	state, confirmed, err := RunWizard(wio)
	require.NoError(t, err)
	require.True(t, confirmed)
	assert.Equal(t, "sales-analyst", state.AgentName)
	assert.Equal(t, "agent", state.WorkloadType)
	assert.Equal(t, "openclaw", state.PackID)
	assert.NotEmpty(t, state.ProviderID)
	// Residency choice 1 = eu_strict
	assert.Equal(t, "eu_strict", state.DataSovereignty)
}

func TestRunWizard_ProxyWorkload_SkipsPackAndReducesFeatures(t *testing.T) {
	// workload=2 (proxy) -> pack should be generic, features list is reduced
	input := "proxy-agent\n\n\n2\n1\n\n1\n\n"
	wio := WizardIO{
		In:     strings.NewReader(input),
		Out:    io.Discard,
		ErrOut: io.Discard,
	}
	state, confirmed, err := RunWizard(wio)
	require.NoError(t, err)
	require.True(t, confirmed)
	assert.Equal(t, "proxy", state.WorkloadType)
	assert.Equal(t, "generic", state.PackID)
}

func TestRunWizard_ComplianceFeatures_AcceptsNumbers(t *testing.T) {
	// Agent workload: name, desc, owner, workload=1, pack=1, provider=1, residency=3, features "1,2,3,4", confirm
	// For agent, first 4 features are pii, audit, cost, injection
	input := "num-agent\n\n\n1\n1\n1\n3\n1,2,3,4\n\n"
	wio := WizardIO{
		In:     strings.NewReader(input),
		Out:    io.Discard,
		ErrOut: io.Discard,
	}
	state, confirmed, err := RunWizard(wio)
	require.NoError(t, err)
	require.True(t, confirmed)
	assert.Equal(t, []string{"pii", "audit", "cost", "injection"}, state.EnabledFeatures)
}

func TestRunWizard_ComplianceFeatures_AcceptsIDs(t *testing.T) {
	// Same flow but features line "pii,audit,cost"
	input := "id-agent\n\n\n1\n1\n1\n3\npii,audit,cost\n\n"
	wio := WizardIO{
		In:     strings.NewReader(input),
		Out:    io.Discard,
		ErrOut: io.Discard,
	}
	state, confirmed, err := RunWizard(wio)
	require.NoError(t, err)
	require.True(t, confirmed)
	assert.Equal(t, []string{"pii", "audit", "cost"}, state.EnabledFeatures)
}

func TestRunWizard_ComplianceFeatures_AcceptsMixedAndDedupes(t *testing.T) {
	// Features "1,2,audit,dora" -> 1=pii, 2=audit (dedupe with "audit"), dora
	input := "mix-agent\n\n\n1\n1\n1\n3\n1,2,audit,dora\n\n"
	wio := WizardIO{
		In:     strings.NewReader(input),
		Out:    io.Discard,
		ErrOut: io.Discard,
	}
	state, confirmed, err := RunWizard(wio)
	require.NoError(t, err)
	require.True(t, confirmed)
	assert.Contains(t, state.EnabledFeatures, "pii")
	assert.Contains(t, state.EnabledFeatures, "audit")
	assert.Contains(t, state.EnabledFeatures, "dora")
	assert.Len(t, state.EnabledFeatures, 3)
}

func TestRunWizard_QwenAndEUStrict_ShowsWarning(t *testing.T) {
	// Provider 8 = Qwen (non-EU), residency 1 = eu_strict -> warning must appear
	// name, desc, owner, workload=1, pack=1, provider=8, region default, residency=1, features default, confirm
	var out bytes.Buffer
	input := "qwen-eu\n\n\n1\n1\n8\n\n1\n\n\n"
	wio := WizardIO{
		In:     strings.NewReader(input),
		Out:    &out,
		ErrOut: io.Discard,
	}
	_, confirmed, err := RunWizard(wio)
	require.NoError(t, err)
	require.True(t, confirmed)
	outStr := out.String()
	assert.Contains(t, outStr, "Qwen", "warning should mention chosen provider")
	assert.Contains(t, outStr, "blocked", "warning should say requests will be blocked")
	assert.Contains(t, outStr, "CN", "warning should mention jurisdiction")
}

// The wizard asks which of Alibaba's regions a Qwen key belongs to. Enter
// keeps the address Talon has always written.
func TestRunWizard_QwenRegion(t *testing.T) {
	for answer, want := range map[string]string{"": "cn-beijing", "2": "ap-southeast-1"} {
		var out bytes.Buffer
		state, confirmed, err := RunWizard(WizardIO{In: strings.NewReader("q\n\n\n1\n1\n8\n" + answer + "\n3\n\n\n"), Out: &out, ErrOut: io.Discard})
		require.NoError(t, err)
		require.True(t, confirmed)
		assert.Equal(t, "qwen", state.ProviderID)
		assert.Equal(t, want, state.RegionID)
		assert.Equal(t, "global", state.DataSovereignty, "the answers after it are read as before")
		assert.Contains(t, out.String(), "International (Singapore)")

		_, infra, err := BuildConfigs(state)
		require.NoError(t, err)
		require.NotNil(t, infra.Gateway, "the first pack uses the gateway")
		if answer == "" {
			assert.NotContains(t, infra.LLM.Providers["qwen"].Config, "base_url")
			assert.Equal(t, "https://dashscope.aliyuncs.com/compatible-mode", infra.Gateway.Providers["qwen"].BaseURL)
		} else {
			assert.Equal(t, "https://dashscope-intl.aliyuncs.com", infra.LLM.Providers["qwen"].Config["base_url"])
			assert.Equal(t, "https://dashscope-intl.aliyuncs.com/compatible-mode", infra.Gateway.Providers["qwen"].BaseURL)
		}
	}
}

func TestRunWizard_AzureAndEUStrict_NoWarning(t *testing.T) {
	// Azure OpenAI is EU; selecting eu_strict should not show the non-EU warning
	// name, desc, owner, workload=1, pack=1, provider=3 (Azure), region=1, residency=1, features default, confirm
	var out bytes.Buffer
	input := "azure-eu\n\n\n1\n1\n3\n1\n1\n\n\n"
	wio := WizardIO{
		In:     strings.NewReader(input),
		Out:    &out,
		ErrOut: io.Discard,
	}
	_, confirmed, err := RunWizard(wio)
	require.NoError(t, err)
	require.True(t, confirmed)
	outStr := out.String()
	assert.NotContains(t, outStr, "requests to this provider will be blocked", "EU provider with eu_strict should not show block warning")
}

func TestRunWizard_CompliancePacks_AcceptsNumbersAndIDs(t *testing.T) {
	// name, desc, owner, workload=1, pack=1, provider=1, residency=3,
	// features default (empty), compliance packs "1,nis2", cache default, confirm
	input := "packs-agent\n\n\n1\n1\n1\n3\n\n1,nis2\n\n\n"
	wio := WizardIO{
		In:     strings.NewReader(input),
		Out:    io.Discard,
		ErrOut: io.Discard,
	}
	state, confirmed, err := RunWizard(wio)
	require.NoError(t, err)
	require.True(t, confirmed)
	assert.Equal(t, []string{"gdpr", "nis2"}, state.CompliancePacks)
}

func TestRunWizard_CompliancePacks_DefaultNone(t *testing.T) {
	input := "no-packs\n\n\n1\n1\n1\n3\n\n\n\n\n"
	wio := WizardIO{
		In:     strings.NewReader(input),
		Out:    io.Discard,
		ErrOut: io.Discard,
	}
	state, confirmed, err := RunWizard(wio)
	require.NoError(t, err)
	require.True(t, confirmed)
	assert.Empty(t, state.CompliancePacks, "compliance packs are opt-in")
}

func TestRunWizard_CompliancePacks_All(t *testing.T) {
	input := "all-packs\n\n\n1\n1\n1\n3\n\nall\n\n\n"
	wio := WizardIO{
		In:     strings.NewReader(input),
		Out:    io.Discard,
		ErrOut: io.Discard,
	}
	state, confirmed, err := RunWizard(wio)
	require.NoError(t, err)
	require.True(t, confirmed)
	assert.Equal(t, []string{"gdpr", "nis2", "dora", "eu-ai-act"}, state.CompliancePacks)
}

func TestBuildConfigs_CompliancePacks_MergedAndValid(t *testing.T) {
	state := WizardState{
		AgentName:       "compliance-agent",
		WorkloadType:    "agent",
		PackID:          "generic",
		ProviderID:      "openai",
		DataSovereignty: "global",
		EnabledFeatures: []string{"pii", "audit"},
		CompliancePacks: []string{"gdpr", "eu-ai-act"},
	}
	agentCfg, _, err := BuildConfigs(state)
	require.NoError(t, err)
	// BuildConfigs validates the merged schema; assert the overlays took effect.
	assert.Contains(t, agentCfg.Compliance.Frameworks, "gdpr")
	assert.Contains(t, agentCfg.Compliance.Frameworks, "eu-ai-act")
	assert.Equal(t, "eu", agentCfg.Compliance.DataResidency, "gdpr overlay forces EU residency")
	assert.Equal(t, "on-demand", agentCfg.Compliance.HumanOversight, "eu-ai-act overlay sets human oversight")
	require.NotNil(t, agentCfg.Policies.ModelRouting.Tier1)
	assert.Equal(t, "eu", agentCfg.Policies.ModelRouting.Tier1.Location, "gdpr overlay routes tier 1 to EU")
}

func TestMarshalWithHeader_CompliancePacks_Annotated(t *testing.T) {
	state := WizardState{
		AgentName:       "annotated",
		ProviderID:      "openai",
		PackID:          "generic",
		EnabledFeatures: []string{"pii"},
		CompliancePacks: []string{"gdpr"},
	}
	agentCfg, infraCfg, err := BuildConfigs(state)
	require.NoError(t, err)
	opts := WriteOptions{
		AgentPath:       "agent.talon.yaml",
		InfraPath:       "talon.config.yaml",
		ProviderID:      state.ProviderID,
		Sovereignty:     state.DataSovereignty,
		PackID:          state.PackID,
		Features:        state.EnabledFeatures,
		CompliancePacks: state.CompliancePacks,
	}
	agentYAML, _, err := marshalWithHeader(agentCfg, infraCfg, opts)
	require.NoError(t, err)
	str := string(agentYAML)
	assert.Contains(t, str, "# Compliance packs applied: gdpr")
	assert.Contains(t, str, "supports: gdpr Art. 30 — internal/evidence/store.go")
	assert.Contains(t, str, "do not, by themselves, make you compliant")
	assert.NotContains(t, str, "supports: nis2", "only selected packs are annotated")
}

func TestNormalizeComplianceSelection(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    []string
		wantErr bool
	}{
		{"single", "gdpr", []string{"gdpr"}, false},
		{"multi", "gdpr,nis2", []string{"gdpr", "nis2"}, false},
		{"all", "all", []string{"gdpr", "nis2", "dora", "eu-ai-act"}, false},
		{"dedupe", "gdpr,gdpr,nis2", []string{"gdpr", "nis2"}, false},
		{"case_and_space", " GDPR , Nis2 ", []string{"gdpr", "nis2"}, false},
		{"invalid", "hipaa", nil, true},
		{"empty", "", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := normalizeComplianceSelection(tt.in)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestDefaultsForWorkload_Proxy_ThreeFeatures(t *testing.T) {
	feats := feature.DefaultsForWorkload("proxy")
	require.Len(t, feats, 3)
	ids := make([]string, len(feats))
	for i, f := range feats {
		ids[i] = f.ID
	}
	assert.Contains(t, ids, "pii")
	assert.Contains(t, ids, "audit")
	assert.Contains(t, ids, "cost")
}

func TestBuildConfigs_Bedrock_NoKeyEnv(t *testing.T) {
	state := WizardState{
		AgentName:       "bedrock-agent",
		ProviderID:      "bedrock",
		DataSovereignty: "global",
		EnabledFeatures: []string{"pii"},
	}
	_, infraCfg, err := BuildConfigs(state)
	require.NoError(t, err)
	require.NotNil(t, infraCfg.LLM)
	blk, ok := infraCfg.LLM.Providers["bedrock"]
	require.True(t, ok)
	_, hasKeyEnv := blk.Config["key_env"]
	assert.False(t, hasKeyEnv)
}

func TestBuildConfigs_Vertex_EURegion(t *testing.T) {
	state := WizardState{
		AgentName:       "vertex-agent",
		WorkloadType:    "agent",
		ProviderID:      "vertex",
		RegionID:        "europe-west1",
		DataSovereignty: "eu_strict",
		EnabledFeatures: []string{"audit"},
	}
	agentCfg, _, err := BuildConfigs(state)
	require.NoError(t, err)
	require.NotNil(t, agentCfg.Policies.ModelRouting)
	require.NotNil(t, agentCfg.Policies.ModelRouting.Tier1)
	assert.Equal(t, "europe-west1", agentCfg.Policies.ModelRouting.Tier1.Location)
}

func TestIsTerminal(t *testing.T) {
	// Just ensure it doesn't panic; in tests stdin is usually not a TTY
	_ = IsTerminal()
}

// Test runList* functions (same package) to improve coverage.
func TestRunListProviders(t *testing.T) {
	var buf bytes.Buffer
	err := runListProviders(&buf)
	require.NoError(t, err)
	out := buf.String()
	assert.Contains(t, out, "provider")
	assert.Contains(t, out, "Add a provider")
}

func TestRunListPacks(t *testing.T) {
	var buf bytes.Buffer
	err := runListPacks(&buf)
	require.NoError(t, err)
	out := buf.String()
	assert.Contains(t, out, "pack")
	assert.Contains(t, out, "openclaw")
}

func TestRunListFeatures(t *testing.T) {
	var buf bytes.Buffer
	err := runListFeatures(&buf)
	require.NoError(t, err)
	out := buf.String()
	assert.Contains(t, out, "feature")
	assert.Contains(t, out, "pii")
}

// --- Unit tests: wizard helpers (pyramid base) ---

func TestPackName(t *testing.T) {
	assert.Equal(t, "OpenClaw", packName("openclaw"))
	assert.Contains(t, packName("generic"), "Generic") // registry may use "Custom / Generic"
	assert.Equal(t, "unknown-pack", packName("unknown-pack"))
}

func TestProviderName(t *testing.T) {
	assert.Equal(t, "OpenAI", providerName("openai"))
	assert.Equal(t, "Anthropic", providerName("anthropic"))
	assert.Equal(t, "unknown-provider", providerName("unknown-provider"))
}

func TestDataResidencyLabel(t *testing.T) {
	assert.Contains(t, dataResidencyLabel("eu_strict"), "EU")
	assert.Equal(t, "EU preferred", dataResidencyLabel("eu_preferred"))
	assert.Equal(t, "Global", dataResidencyLabel("global"))
	assert.Equal(t, "Global", dataResidencyLabel(""))
}

func TestReadLine_EmptyInput_ReturnsDefault(t *testing.T) {
	scan := bufio.NewScanner(strings.NewReader("\n"))
	var out bytes.Buffer
	got := readLine(scan, &out, "Prompt", "default-val")
	assert.Equal(t, "default-val", got)
}

func TestReadLine_NonEmpty_ReturnsTrimmed(t *testing.T) {
	scan := bufio.NewScanner(strings.NewReader("  my-agent  \n"))
	var out bytes.Buffer
	got := readLine(scan, &out, "Name", "default")
	assert.Equal(t, "my-agent", got)
}

func TestReadChoice_InvalidNumber_ReturnsDefault(t *testing.T) {
	scan := bufio.NewScanner(strings.NewReader("99\n"))
	var out bytes.Buffer
	choice, err := readChoice(scan, &out, "Q?", []string{"A", "B"}, 1)
	require.NoError(t, err)
	assert.Equal(t, 1, choice)
}

func TestReadChoice_EmptyInput_ReturnsDefault(t *testing.T) {
	scan := bufio.NewScanner(strings.NewReader("\n"))
	var out bytes.Buffer
	choice, err := readChoice(scan, &out, "Q?", []string{"A", "B"}, 2)
	require.NoError(t, err)
	assert.Equal(t, 2, choice)
}

func TestReadChoice_ValidChoice_ReturnsChoice(t *testing.T) {
	scan := bufio.NewScanner(strings.NewReader("2\n"))
	var out bytes.Buffer
	choice, err := readChoice(scan, &out, "Q?", []string{"A", "B"}, 1)
	require.NoError(t, err)
	assert.Equal(t, 2, choice)
}

// --- Unit tests: BuildConfigs provider/sovereignty branches ---

func TestBuildConfigs_Mistral_Cohere_Qwen_GenericOpenAI(t *testing.T) {
	for _, tc := range []struct {
		provider string
		keyEnv   any
	}{
		{"mistral", "MISTRAL_API_KEY"},
		{"cohere", "COHERE_API_KEY"},
		{"qwen", "DASHSCOPE_API_KEY"},
		{"generic-openai", nil}, // OPENAI_API_KEY is OpenAI's
	} {
		t.Run(tc.provider, func(t *testing.T) {
			state := WizardState{
				AgentName:       "x",
				WorkloadType:    "agent",
				ProviderID:      tc.provider,
				DataSovereignty: "global",
				EnabledFeatures: []string{"pii"},
			}
			agentCfg, infraCfg, err := BuildConfigs(state)
			require.NoError(t, err)
			require.NotNil(t, agentCfg)
			require.NotNil(t, infraCfg)
			entry, ok := infraCfg.LLM.Providers[tc.provider]
			assert.True(t, ok)
			assert.Equal(t, tc.keyEnv, entry.Config["key_env"])
		})
	}
}

// A scripted Qwen installation has the address of the region it names. A region
// without an address of its own is refused before anything is rendered or
// written: the files would send its prompts to Beijing (#760).
func TestInitScripted_QwenRegion(t *testing.T) {
	const international, beijing = "https://dashscope-intl.aliyuncs.com", "https://dashscope.aliyuncs.com"
	run := func(t *testing.T, args ...string) (string, error) {
		t.Helper()
		resetInitGatewayFlags() // also cobra's "changed" state
		t.Cleanup(resetInitGatewayFlags)
		var out bytes.Buffer
		rootCmd.SetOut(&out)
		rootCmd.SetErr(&out)
		t.Cleanup(func() { rootCmd.SetOut(nil); rootCmd.SetErr(nil) })
		rootCmd.SetArgs(append([]string{"init", "--name", "demo", "--skip-verify"}, args...))
		err := rootCmd.Execute()
		return out.String(), err
	}
	files := func(t *testing.T) map[string]string {
		t.Helper()
		got := map[string]string{}
		require.NoError(t, filepath.WalkDir(".", func(path string, _ os.DirEntry, err error) error {
			if err != nil || path == "." {
				return err
			}
			raw, _ := os.ReadFile(path) // nothing for a directory
			got[path] = string(raw)
			return nil
		}))
		return got
	}

	for _, region := range []string{"ap-southeast-2", "us-east-1", "AP-SOUTHEAST-1", "cn-beijing ", " "} {
		for _, mode := range [][]string{{"--dry-run"}, {}, {"--force"}} {
			t.Run(fmt.Sprintf("refuses %q %v", region, mode), func(t *testing.T) {
				t.Chdir(t.TempDir())
				if len(mode) == 1 && mode[0] == "--force" {
					require.NoError(t, os.WriteFile("agent.talon.yaml", []byte("mine"), 0o600))
				}
				before := files(t)
				out, err := run(t, append([]string{"--provider", "qwen", "--region", region}, mode...)...)
				require.ErrorContains(t, err, fmt.Sprintf("--region %q", region))
				assert.ErrorContains(t, err, "cn-beijing")
				assert.ErrorContains(t, err, "ap-southeast-1")
				assert.NotContains(t, out, "providers:", "nothing is rendered")
				assert.Equal(t, before, files(t), "nothing is written")
			})
		}
	}

	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"no region":      {nil, beijing},
		"an empty one":   {[]string{"--region", ""}, beijing},
		"cn-beijing":     {[]string{"--region", "cn-beijing"}, beijing},
		"ap-southeast-1": {[]string{"--region", "ap-southeast-1"}, international},
	} {
		t.Run(name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			args := append([]string{"--provider", "qwen"}, tc.args...)
			rendered, err := run(t, append(args, "--dry-run")...)
			require.NoError(t, err)
			assert.Empty(t, files(t), "a dry run writes nothing")
			assert.Equal(t, tc.want == international, strings.Contains(rendered, "base_url: "+international))
			_, err = run(t, args...)
			require.NoError(t, err)

			// What a native run calls, by the file and the provider themselves.
			raw, err := os.ReadFile("talon.config.yaml")
			require.NoError(t, err)
			var cfg InfraYAML
			require.NoError(t, yaml.Unmarshal(raw, &cfg))
			settings, err := yaml.Marshal(cfg.LLM.Providers["qwen"].Config)
			require.NoError(t, err)
			provider, err := llm.NewProvider("qwen", settings)
			require.NoError(t, err)
			assert.Equal(t, tc.want+"/compatible-mode/v1", provider.(llm.AddressedProvider).Endpoint())
		})
	}

	// Other providers take regions that the wizard does not list.
	for provider, region := range map[string]string{"bedrock": "eu-north-1", "azure-openai": "northeurope", "vertex": "europe-west3", "openai": "ap-southeast-2"} {
		t.Run(provider+" "+region, func(t *testing.T) {
			t.Chdir(t.TempDir())
			_, err := run(t, "--provider", provider, "--region", region)
			require.NoError(t, err)
			assert.Contains(t, files(t)["talon.config.yaml"], "region: "+region)
		})
	}
}

// Where a new Qwen installation sends its requests follows the region that was
// named, and is what it was where none was: the price list has the prices of
// the International scope, and nothing moves traffic there on its own (#760).
func TestBuildConfigs_QwenAddressIsThatOfTheNamedRegion(t *testing.T) {
	for region, want := range map[string]struct {
		native  any
		gateway string
	}{
		"":               {nil, "https://dashscope.aliyuncs.com/compatible-mode"},
		"cn-beijing":     {nil, "https://dashscope.aliyuncs.com/compatible-mode"},
		"ap-southeast-1": {"https://dashscope-intl.aliyuncs.com", "https://dashscope-intl.aliyuncs.com/compatible-mode"},
	} {
		t.Run("region "+region, func(t *testing.T) {
			_, infra, err := BuildConfigs(WizardState{
				AgentName: "x", WorkloadType: "agent", PackID: "copaw", ProviderID: "qwen", RegionID: region, DataSovereignty: "global",
			})
			require.NoError(t, err)
			assert.Equal(t, want.native, infra.LLM.Providers["qwen"].Config["base_url"])
			require.NotNil(t, infra.Gateway)
			assert.Equal(t, want.gateway, infra.Gateway.Providers["qwen"].BaseURL)
		})
	}
	_, infra, err := BuildConfigs(WizardState{AgentName: "x", PackID: "copaw", ProviderID: "openai", RegionID: "ap-southeast-1", DataSovereignty: "global"})
	require.NoError(t, err)
	assert.Equal(t, "https://api.openai.com", infra.Gateway.Providers["openai"].BaseURL, "no other provider's address")
}

func TestBuildConfigs_EUPreferred_ResidencyLabel(t *testing.T) {
	state := WizardState{
		AgentName:       "eu-pref",
		ProviderID:      "openai",
		DataSovereignty: "eu_preferred",
		EnabledFeatures: []string{"audit"},
	}
	agentCfg, _, err := BuildConfigs(state)
	require.NoError(t, err)
	assert.Equal(t, "eu", agentCfg.Compliance.DataResidency)
}

func TestBuildConfigs_OpenClawPack_EnablesGateway(t *testing.T) {
	state := WizardState{
		AgentName:       "my-agent",
		WorkloadType:    "agent",
		PackID:          "openclaw",
		ProviderID:      "openai",
		DataSovereignty: "eu_preferred",
		EnabledFeatures: []string{"pii", "audit"},
	}
	agentCfg, infraCfg, err := BuildConfigs(state)
	require.NoError(t, err)
	// Infra: openclaw pack gets gateway so talon serve --gateway works
	require.NotNil(t, infraCfg.Gateway, "openclaw pack must generate gateway block")
	assert.True(t, infraCfg.Gateway.Enabled, "gateway must be enabled so talon serve --gateway starts")
	assert.Equal(t, "/v1/proxy", infraCfg.Gateway.ListenPrefix)
	// Identity lives in the agent policy (#266): the wizard binds the traffic
	// key there; the gateway block carries only the organization baseline.
	require.NotNil(t, agentCfg.Agent.Key, "wizard must bind the agent traffic key")
	assert.Equal(t, agentKeySecretName(state.AgentName), agentCfg.Agent.Key.SecretName)
	require.NotNil(t, infraCfg.Gateway.OrganizationPolicy)
	assert.Equal(t, "warn", infraCfg.Gateway.OrganizationPolicy.Defaults.PIIAction)
	openai, ok := infraCfg.Gateway.Providers["openai"]
	require.True(t, ok)
	assert.True(t, openai.Enabled)
	assert.Equal(t, "https://api.openai.com", openai.BaseURL)
	assert.Equal(t, "openai-api-key", openai.SecretName)
	// Agent: openclaw pack nature = gateway proxy (tier 0, no tools, gateway/openclaw tags)
	assert.Equal(t, 0, agentCfg.Agent.ModelTier, "openclaw pack is gateway proxy")
	assert.Empty(t, agentCfg.Capabilities.AllowedTools, "openclaw gateway has no tools")
	assert.Equal(t, "Talon gateway policy for OpenClaw LLM traffic", agentCfg.Agent.Description)
	assert.Contains(t, agentCfg.Metadata.Tags, "gateway")
	assert.Contains(t, agentCfg.Metadata.Tags, "openclaw")
	assert.Equal(t, 25.0, agentCfg.Policies.CostLimits.Daily)
	assert.Equal(t, 500.0, agentCfg.Policies.CostLimits.Monthly)
}

// A gateway entry carries its own provider's address and key. With another
// provider's address, that provider gets the prompts and the key (#762). Where
// only the operator knows the address, the entry waits switched off: an enabled
// one without an address stops talon validate and talon serve.
func TestBuildConfigs_GatewayEntryNamesItsOwnProvider(t *testing.T) {
	for _, meta := range llm.ListForWizard(false) {
		t.Run(meta.ID, func(t *testing.T) {
			_, infra, err := BuildConfigs(WizardState{
				AgentName: "support", WorkloadType: "agent", PackID: "openclaw", ProviderID: meta.ID, DataSovereignty: "global",
			})
			require.NoError(t, err)
			require.Len(t, infra.Gateway.Providers, 1)
			entry := infra.Gateway.Providers[meta.ID]
			var steps bytes.Buffer
			printOpenClawNextSteps(meta.ID, &steps)

			if meta.ID != "openai" {
				assert.NotContains(t, entry.BaseURL, "openai.com")
				assert.NotEqual(t, "openai-api-key", entry.SecretName)
				assert.NotContains(t, steps.String(), "openai-api-key")
				assert.NotContains(t, steps.String(), "/v1/proxy/openai/")
			}
			generated, err := yaml.Marshal(infra)
			require.NoError(t, err)
			path := filepath.Join(t.TempDir(), "talon.config.yaml")
			require.NoError(t, os.WriteFile(path, generated, 0o600))
			gw, err := gateway.LoadGatewayConfig(path)
			require.NoError(t, err, "the file loads as init writes it")
			assert.Nil(t, gw.Unenforced(), "init writes no key that is accepted and has no effect (#765: log_prompts, log_responses)")
			assert.Equal(t, entry.BaseURL != "", gw.Providers[meta.ID].Enabled)
			if !gatewayCanCall(meta.ID) {
				assert.Empty(t, entry.BaseURL)
				assert.Contains(t, steps.String(), "cannot call Google Vertex AI")
				return
			}
			assert.Contains(t, steps.String(), "/v1/proxy/"+meta.ID)
			if entry.SecretName != "" {
				assert.Contains(t, steps.String(), "talon secrets set "+entry.SecretName+" ")
			}
			assert.Equal(t, entry.BaseURL == "", strings.Contains(steps.String(), "under gateway.providers."+meta.ID+", set enabled to true and base_url to"),
				"init says what to set where the address is missing")
		})
	}
}

func TestBuildConfigs_LangChainPack_AddsTags(t *testing.T) {
	state := WizardState{
		AgentName:       "lc-agent",
		WorkloadType:    "agent",
		PackID:          "langchain",
		ProviderID:      "openai",
		DataSovereignty: "global",
		EnabledFeatures: []string{"pii"},
	}
	agentCfg, infraCfg, err := BuildConfigs(state)
	require.NoError(t, err)
	assert.Nil(t, infraCfg.Gateway, "langchain pack has no gateway block in wizard")
	assert.Contains(t, agentCfg.Metadata.Tags, "langchain")
	assert.Contains(t, agentCfg.Metadata.Tags, "proxy")
}

func TestBuildConfigs_GenericPack_NoOverrides(t *testing.T) {
	state := WizardState{
		AgentName:       "gen-agent",
		WorkloadType:    "agent",
		PackID:          "generic",
		ProviderID:      "openai",
		DataSovereignty: "global",
		EnabledFeatures: []string{"pii"},
	}
	agentCfg, infraCfg, err := BuildConfigs(state)
	require.NoError(t, err)
	assert.Nil(t, infraCfg.Gateway, "generic pack has no gateway block")
	assert.NotContains(t, agentCfg.Metadata.Tags, "gateway")
	assert.NotContains(t, agentCfg.Metadata.Tags, "openclaw")
	// Workload agent => model_tier 1, has tools
	assert.Equal(t, 1, agentCfg.Agent.ModelTier)
	assert.NotEmpty(t, agentCfg.Capabilities.AllowedTools)
}

// --- Unit tests: marshalWithHeader and WriteConfigs branches ---

func TestMarshalWithHeader_WithVersionAndRegion(t *testing.T) {
	state := WizardState{
		AgentName:       "h",
		ProviderID:      "openai",
		RegionID:        "westeurope",
		EnabledFeatures: []string{"pii"},
	}
	agentCfg, infraCfg, err := BuildConfigs(state)
	require.NoError(t, err)
	opts := WriteOptions{
		AgentPath:   "agent.talon.yaml",
		InfraPath:   "talon.config.yaml",
		ProviderID:  state.ProviderID,
		RegionID:    state.RegionID,
		Sovereignty: state.DataSovereignty,
		PackID:      state.PackID,
		Features:    state.EnabledFeatures,
		Version:     "v1.0.0",
	}
	agentYAML, infraYAML, err := marshalWithHeader(agentCfg, infraCfg, opts)
	require.NoError(t, err)
	assert.Contains(t, string(agentYAML), "v1.0.0")
	assert.Contains(t, string(agentYAML), "westeurope")
	assert.Contains(t, string(infraYAML), "v1.0.0")
}

func TestWriteConfigs_InfraExists_RefusesWithoutForce(t *testing.T) {
	dir := t.TempDir()
	agentPath := filepath.Join(dir, "agent.talon.yaml")
	infraPath := filepath.Join(dir, "talon.config.yaml")
	require.NoError(t, os.WriteFile(infraPath, []byte("existing"), 0o644))
	state := WizardState{
		AgentName:       "x",
		ProviderID:      "openai",
		DataSovereignty: "global",
	}
	agentCfg, infraCfg, err := BuildConfigs(state)
	require.NoError(t, err)
	opts := WriteOptions{
		AgentPath:   agentPath,
		InfraPath:   infraPath,
		Force:       false,
		ProviderID:  state.ProviderID,
		Sovereignty: state.DataSovereignty,
		PackID:      state.PackID,
		Features:    state.EnabledFeatures,
	}
	err = WriteConfigs(agentCfg, infraCfg, opts)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "already exists")
}

func TestPostInitVerify_RunsWithoutPanic(t *testing.T) {
	dir := t.TempDir()
	var buf bytes.Buffer
	warnings, fail := PostInitVerify(
		filepath.Join(dir, "agent.talon.yaml"),
		filepath.Join(dir, "talon.config.yaml"),
		&buf,
	)
	// Doctor runs from cwd; may fail or warn, but must not panic
	_ = warnings
	_ = fail
	assert.Contains(t, buf.String(), "Verifying")
}

func TestBuildConfigs_ValidatesAgentSchema(t *testing.T) {
	state := WizardState{
		AgentName:       "schema-test",
		WorkloadType:    "agent",
		ProviderID:      "openai",
		DataSovereignty: "global",
		EnabledFeatures: []string{"pii", "audit", "cost"},
	}
	agentCfg, _, err := BuildConfigs(state)
	require.NoError(t, err)
	yamlBytes, err := yaml.Marshal(agentCfg)
	require.NoError(t, err)
	err = policy.ValidateSchema(yamlBytes, false)
	require.NoError(t, err)
}
