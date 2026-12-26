package cmd

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/dativo-io/talon/internal/agentcatalog"
	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/gateway"
	"github.com/dativo-io/talon/internal/pack"
	"github.com/dativo-io/talon/internal/policy"
	"github.com/dativo-io/talon/internal/pricing"
)

func TestInitPack_CrewAI_GeneratesFiles(t *testing.T) {
	dir := t.TempDir()
	prevWd, err := os.Getwd()
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.Chdir(prevWd) })
	require.NoError(t, os.Chdir(dir))

	rootCmd.SetArgs([]string{"init", "--pack", "crewai", "--skip-verify"})
	err = rootCmd.Execute()
	require.NoError(t, err)

	agentPath := filepath.Join(dir, "agent.talon.yaml")
	configPath := filepath.Join(dir, "talon.config.yaml")
	require.FileExists(t, agentPath)
	require.FileExists(t, configPath)

	// Each crew role is its own agent with a vault-bound key (#266): the
	// researcher is the primary file; writer and reviewer scaffold as
	// agents/<role>/agent.talon.yaml so agents_dir discovery finds them (#308).
	agentContent, err := os.ReadFile(agentPath)
	require.NoError(t, err)
	assert.Contains(t, string(agentContent), "crew-researcher")
	assert.Contains(t, string(agentContent), "crew-researcher-talon-key")

	require.FileExists(t, filepath.Join(dir, "agents", "crew-writer", "agent.talon.yaml"))
	require.FileExists(t, filepath.Join(dir, "agents", "crew-reviewer", "agent.talon.yaml"))

	// The scaffolded layout must be discoverable: agents_dir: "." over the
	// pack directory serves ALL roles from one process (#267, #308).
	scan, err := agentcatalog.DiscoverAgents(context.Background(), dir)
	require.NoError(t, err)
	require.Empty(t, scan.Issues, "every scaffolded agent file must load cleanly")
	names := make([]string, 0, len(scan.Agents))
	for _, a := range scan.Agents {
		names = append(names, a.Name)
	}
	assert.ElementsMatch(t, []string{"crew-researcher", "crew-writer", "crew-reviewer"}, names)

	configContent, err := os.ReadFile(configPath)
	require.NoError(t, err)
	assert.Contains(t, string(configContent), "organization_policy")
	assert.NotContains(t, string(configContent), "tenant_key", "legacy identity must not scaffold")
}

// TestInitPack_GeneratedConfigKeysAreConsumed pins #342: every top-level key
// in a generated talon.config.yaml must be read by a real loader. The
// consumed-key set is the shared config.ConsumedTopLevelKeys() (#351) — the
// same source the doctor unrecognized-key check uses, so the pin test and
// the operator-facing guard cannot drift apart. A key outside this set is
// dead config: it silently does nothing while looking authoritative (the
// shipped templates once carried evidence.path, secrets_key_env, tenants,
// llm_provider — all unread).
func TestInitPack_GeneratedConfigKeysAreConsumed(t *testing.T) {
	consumed := config.ConsumedTopLevelKeys()

	// One pack per template source: generic (base tmpl), coding-agents and
	// crewai (internal/pack/templates), copaw and openclaw (legacy
	// pack_<id>.config.yaml.tmpl).
	for _, packID := range []string{"generic", "coding-agents", "crewai", "copaw", "openclaw"} {
		t.Run(packID, func(t *testing.T) {
			dir := t.TempDir()
			prevWd, err := os.Getwd()
			require.NoError(t, err)
			t.Cleanup(func() { _ = os.Chdir(prevWd) })
			require.NoError(t, os.Chdir(dir))

			rootCmd.SetArgs([]string{"init", "--pack", packID, "--skip-verify"})
			require.NoError(t, rootCmd.Execute())

			raw, err := os.ReadFile(filepath.Join(dir, "talon.config.yaml"))
			require.NoError(t, err)
			var doc map[string]any
			require.NoError(t, yaml.Unmarshal(raw, &doc))
			require.NotEmpty(t, doc)
			for key := range doc {
				assert.True(t, consumed[key],
					"pack %q writes talon.config.yaml key %q that no loader reads — dead config (#342)", packID, key)
			}
		})
	}
}

// TestInitPack_CreatedFilesListMatchesPackFiles pins #341: the printed
// "Created files" list must name every file the pack actually wrote — the
// old hardcoded three-file list omitted pack-declared files like
// agents/codex/agent.talon.yaml.
func TestInitPack_CreatedFilesListMatchesPackFiles(t *testing.T) {
	dir := t.TempDir()
	prevWd, err := os.Getwd()
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.Chdir(prevWd) })
	require.NoError(t, os.Chdir(dir))

	buf := new(strings.Builder)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{"init", "--pack", "coding-agents", "--skip-verify"})
	require.NoError(t, rootCmd.Execute())

	out := buf.String()
	for _, f := range []string{
		"agent.talon.yaml",
		"agents/codex/agent.talon.yaml",
		"talon.config.yaml",
		"pricing/models.yaml",
	} {
		assert.Contains(t, out, f, "Created files list must include %s", f)
		require.FileExists(t, filepath.Join(dir, filepath.FromSlash(f)))
	}
}

func TestInitPack_ComplianceGDPR_MergesOverlay(t *testing.T) {
	dir := t.TempDir()
	prevWd, err := os.Getwd()
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.Chdir(prevWd) })
	require.NoError(t, os.Chdir(dir))

	rootCmd.SetArgs([]string{"init", "--pack", "langchain", "--compliance", "gdpr", "--skip-verify"})
	err = rootCmd.Execute()
	require.NoError(t, err)

	agentPath := filepath.Join(dir, "agent.talon.yaml")
	require.FileExists(t, agentPath)
	content, err := os.ReadFile(agentPath)
	require.NoError(t, err)

	var agent struct {
		Compliance struct {
			Frameworks    []string `yaml:"frameworks"`
			DataResidency string   `yaml:"data_residency"`
		} `yaml:"compliance"`
	}
	require.NoError(t, yaml.Unmarshal(content, &agent))
	assert.Contains(t, agent.Compliance.Frameworks, "gdpr")
	assert.Equal(t, "eu", agent.Compliance.DataResidency)
}

func TestInitPack_ComplianceAll_AppliesAllOverlays(t *testing.T) {
	dir := t.TempDir()
	prevWd, err := os.Getwd()
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.Chdir(prevWd) })
	require.NoError(t, os.Chdir(dir))

	rootCmd.SetArgs([]string{"init", "--pack", "generic", "--compliance", "all", "--skip-verify"})
	err = rootCmd.Execute()
	require.NoError(t, err)

	agentPath := filepath.Join(dir, "agent.talon.yaml")
	require.FileExists(t, agentPath)
	content, err := os.ReadFile(agentPath)
	require.NoError(t, err)
	str := string(content)
	// All overlays add frameworks; union should include gdpr, nis2, dora, eu-ai-act
	assert.True(t, strings.Contains(str, "gdpr") || strings.Contains(str, "nis2") || strings.Contains(str, "dora") || strings.Contains(str, "eu-ai-act"),
		"merged policy should contain at least one compliance framework from overlays")
}

func TestInitPack_LangChain_UsesDedicatedTemplate(t *testing.T) {
	dir := t.TempDir()
	prevWd, err := os.Getwd()
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.Chdir(prevWd) })
	require.NoError(t, os.Chdir(dir))

	rootCmd.SetArgs([]string{"init", "--pack", "langchain", "--skip-verify"})
	err = rootCmd.Execute()
	require.NoError(t, err)

	agentPath := filepath.Join(dir, "agent.talon.yaml")
	require.FileExists(t, agentPath)
	content, err := os.ReadFile(agentPath)
	require.NoError(t, err)
	str := string(content)

	assert.Contains(t, str, "LangChain agent with policy governance")
	assert.Contains(t, str, "sql_database_query")
	assert.Contains(t, str, "os.system")
}

func TestInitPack_Generic_UsesDedicatedTemplate(t *testing.T) {
	dir := t.TempDir()
	prevWd, err := os.Getwd()
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.Chdir(prevWd) })
	require.NoError(t, os.Chdir(dir))

	rootCmd.SetArgs([]string{"init", "--pack", "generic", "--skip-verify"})
	err = rootCmd.Execute()
	require.NoError(t, err)

	agentPath := filepath.Join(dir, "agent.talon.yaml")
	require.FileExists(t, agentPath)
	content, err := os.ReadFile(agentPath)
	require.NoError(t, err)
	str := string(content)

	assert.Contains(t, str, "Generic AI agent with policy enforcement")
	assert.Contains(t, str, "- generic")
	assert.Contains(t, str, "human_oversight: on-demand")
}

func TestInitPack_ComplianceMerge_WritesAnnotationHeader(t *testing.T) {
	dir := t.TempDir()
	prevWd, err := os.Getwd()
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.Chdir(prevWd) })
	require.NoError(t, os.Chdir(dir))

	t.Cleanup(func() { initCompliance = "" })
	rootCmd.SetArgs([]string{"init", "--pack", "generic", "--compliance", "gdpr,nis2", "--skip-verify"})
	require.NoError(t, rootCmd.Execute())

	content, err := os.ReadFile(filepath.Join(dir, "agent.talon.yaml"))
	require.NoError(t, err)
	str := string(content)
	assert.Contains(t, str, "# Compliance packs applied: gdpr, nis2")
	assert.Contains(t, str, "supports: gdpr Art. 30")
	assert.Contains(t, str, "supports: nis2 Art. 21")
	assert.Contains(t, str, "do not, by themselves, make you compliant")
	assert.NotContains(t, str, "supports: dora", "unselected packs must not be annotated")
}

func TestInitPack_InvalidCompliance_Errors(t *testing.T) {
	dir := t.TempDir()
	prevWd, err := os.Getwd()
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.Chdir(prevWd) })
	require.NoError(t, os.Chdir(dir))

	t.Cleanup(func() { initCompliance = "" })
	rootCmd.SetArgs([]string{"init", "--pack", "generic", "--compliance", "hipaa", "--skip-verify"})
	err = rootCmd.Execute()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported compliance pack")
}

func TestInitScaffold_ComplianceOverlay_Applied(t *testing.T) {
	dir := t.TempDir()
	prevWd, err := os.Getwd()
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.Chdir(prevWd) })
	require.NoError(t, os.Chdir(dir))

	t.Cleanup(func() { initCompliance = ""; initScaffold = false })
	rootCmd.SetArgs([]string{"init", "--scaffold", "--compliance", "dora", "--skip-verify"})
	require.NoError(t, rootCmd.Execute())

	content, err := os.ReadFile(filepath.Join(dir, "agent.talon.yaml"))
	require.NoError(t, err)
	str := string(content)
	assert.Contains(t, str, "# Compliance packs applied: dora")
	assert.Contains(t, str, "supports: dora Art. 11")

	var agent struct {
		Compliance struct {
			Frameworks []string `yaml:"frameworks"`
		} `yaml:"compliance"`
		Audit struct {
			RetentionDays int `yaml:"retention_days"`
		} `yaml:"audit"`
	}
	require.NoError(t, yaml.Unmarshal(content, &agent))
	assert.Contains(t, agent.Compliance.Frameworks, "dora")
	assert.GreaterOrEqual(t, agent.Audit.RetentionDays, 1825, "dora overlay sets 5y retention (stricter wins)")
}

func TestInitScripted_ComplianceOverlay_AppliedAndAnnotated(t *testing.T) {
	resetInitFlags() // a --pack left from another test would not run this path
	dir := t.TempDir()
	prevWd, err := os.Getwd()
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.Chdir(prevWd) })
	require.NoError(t, os.Chdir(dir))

	t.Cleanup(func() {
		initCompliance = ""
		initProvider = ""
		initName = "my-agent"
		initDataSovereignty = ""
		initFeatures = ""
	})
	rootCmd.SetArgs([]string{
		"init", "--provider", "openai", "--name", "scripted-agent",
		"--data-sovereignty", "global", "--features", "pii,audit",
		"--compliance", "eu-ai-act", "--skip-verify",
	})
	require.NoError(t, rootCmd.Execute())

	content, err := os.ReadFile(filepath.Join(dir, "agent.talon.yaml"))
	require.NoError(t, err)
	str := string(content)
	assert.Contains(t, str, "# Compliance packs applied: eu-ai-act")
	assert.Contains(t, str, "supports: eu-ai-act Art. 14")

	var agent struct {
		Compliance struct {
			Frameworks     []string `yaml:"frameworks"`
			HumanOversight string   `yaml:"human_oversight"`
		} `yaml:"compliance"`
	}
	require.NoError(t, yaml.Unmarshal(content, &agent))
	assert.Contains(t, agent.Compliance.Frameworks, "eu-ai-act")
	assert.Equal(t, "on-demand", agent.Compliance.HumanOversight)
}

// A pack and --scaffold write fixed files. A flag that they cannot apply must
// not pass without a word: the files would not be what was asked for, and
// --dry-run would write them.
func TestInit_FixedFilesRefuseFlagsTheyCannotApply(t *testing.T) {
	run := func(t *testing.T, args ...string) error {
		t.Helper()
		t.Chdir(t.TempDir())
		resetInitGatewayFlags() // also cobra's "changed" state, which decides
		t.Cleanup(resetInitGatewayFlags)
		rootCmd.SetArgs(append([]string{"init", "--name", "probe", "--skip-verify"}, args...))
		return rootCmd.Execute()
	}
	refused := [][]string{
		{"--provider", "azure-openai"},
		{"--region", "westeurope"},
		{"--data-sovereignty", "eu-strict"},
		{"--features", "pii"},
		{"--agent-output", "a.yaml"},
		{"--infra-output", "b.yaml"},
		{"--dry-run"},
	}
	require.Len(t, refused, len(generatorFlags))
	for _, path := range [][]string{{"--pack", "openclaw"}, {"--pack", "crewai"}, {"--scaffold"}} {
		for _, flag := range refused {
			t.Run(strings.Join(path, " ")+" "+flag[0], func(t *testing.T) {
				err := run(t, slices.Concat(path, flag)...)
				require.ErrorContains(t, err, strings.Join(path, " ")+" writes fixed files and cannot apply "+flag[0]+";")
				left, readErr := os.ReadDir(".")
				require.NoError(t, readErr)
				assert.Empty(t, left, "a refused command writes nothing")
			})
		}
		t.Run(strings.Join(path, " ")+" with the flags it applies", func(t *testing.T) {
			require.NoError(t, run(t, append([]string{"--owner", "ops@example.com", "--compliance", "gdpr", "--force"}, path...)...))
			assert.FileExists(t, "talon.config.yaml")
		})
	}
	t.Run("a pack that does not exist", func(t *testing.T) {
		err := run(t, "--pack", "opencalw", "--provider", "azure-openai")
		require.ErrorContains(t, err, `unsupported --pack "opencalw"`, "the name is the mistake to correct first")
	})
}

func TestInitListCompliance_ShowsPacksAndDisclaimer(t *testing.T) {
	var buf strings.Builder
	rootCmd.SetOut(&buf)
	rootCmd.SetErr(&buf)
	t.Cleanup(func() {
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
		initListCompliance = false
	})

	rootCmd.SetArgs([]string{"init", "--list-compliance"})
	require.NoError(t, rootCmd.Execute())
	out := buf.String()
	for _, name := range []string{"gdpr", "nis2", "dora", "eu-ai-act"} {
		assert.Contains(t, out, name)
	}
	assert.Contains(t, out, "supporting controls")
	assert.Contains(t, out, "do not, by themselves, make you compliant")
}

func TestInitListPacks_ShowsCrewAI(t *testing.T) {
	var buf strings.Builder
	rootCmd.SetOut(&buf)
	rootCmd.SetErr(&buf)
	t.Cleanup(func() {
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
	})

	rootCmd.SetArgs([]string{"init", "--list-packs"})
	err := rootCmd.Execute()
	require.NoError(t, err)
	out := buf.String()
	assert.Contains(t, out, "crewai")
	assert.Contains(t, out, "CrewAI")
	assert.Contains(t, out, "fintech-eu")
	assert.Contains(t, out, "ecommerce-eu")
	assert.Contains(t, out, "saas-eu")
	assert.Contains(t, out, "telecom-eu")
}

// resetInitFlags clears the package-global cobra flag state so scaffold tests
// neither inherit a previous test's --pack/--compliance nor leak their own.
func resetInitFlags() {
	initName = ""
	initOwner = ""
	initMinimal = false
	initPack = ""
	initScaffold = false
	initCompliance = ""
	initDryRun = false
	initForce = false
	initVerify = false
	initSkipVerify = false
	initAgentOutput = ""
	initInfraOutput = ""
	initProvider = ""
	initRegion = ""
	initDataSovereignty = ""
	initFeatures = ""
	initListProviders = false
	initListPacks = false
	initListFeatures = false
	initListCompliance = false
	initGateway = false
}

// #231: the scaffold-written pricing table must be byte-identical to the
// binary's embedded default — a scaffolded file that drifts behind silently
// shadows the current table (LoadOrDefault prefers a loadable file).
func TestInitScaffold_PricingMatchesEmbeddedDefault(t *testing.T) {
	resetInitFlags()
	t.Cleanup(resetInitFlags)
	dir := t.TempDir()
	prevWd, err := os.Getwd()
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.Chdir(prevWd); initName = ""; initScaffold = false })
	require.NoError(t, os.Chdir(dir))

	rootCmd.SetArgs([]string{"init", "--scaffold", "--name", "scaffold-pricing", "--skip-verify"})
	require.NoError(t, rootCmd.Execute())

	written, err := os.ReadFile(filepath.Join(dir, "pricing", "models.yaml"))
	require.NoError(t, err)
	assert.Equal(t, pricing.DefaultModelsYAML(), written,
		"scaffold must write the embedded default table — no third drifting copy")
	assert.Contains(t, string(written), "gpt-5.3-codex", "current models present")
	assert.Contains(t, string(written), "cache_read_per_1m", "cache rates present (#196)")
}

// #232: a numeric-looking agent name must render as a YAML string; the
// generated policy must pass schema validation out of the box.
func TestInitScaffold_NumericNameIsValidYAML(t *testing.T) {
	resetInitFlags()
	t.Cleanup(resetInitFlags)
	dir := t.TempDir()
	prevWd, err := os.Getwd()
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.Chdir(prevWd); initName = ""; initScaffold = false })
	require.NoError(t, os.Chdir(dir))

	rootCmd.SetArgs([]string{"init", "--scaffold", "--name", "192", "--skip-verify"})
	require.NoError(t, rootCmd.Execute())

	raw, err := os.ReadFile(filepath.Join(dir, "agent.talon.yaml"))
	require.NoError(t, err)
	require.NoError(t, policy.ValidateSchema(raw, false),
		"scaffold output with --name 192 must be schema-valid")

	var doc struct {
		Agent struct {
			Name any `yaml:"name"`
		} `yaml:"agent"`
	}
	require.NoError(t, yaml.Unmarshal(raw, &doc))
	assert.Equal(t, "192", doc.Agent.Name, "name must be the YAML string \"192\", not the integer 192")
}

// Coding-agents pack (#201, epic #192 PR-I).

func TestInitPack_CodingAgents_GeneratesFiles(t *testing.T) {
	resetInitFlags()
	t.Cleanup(resetInitFlags)
	dir := t.TempDir()
	prevWd, err := os.Getwd()
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.Chdir(prevWd) })
	require.NoError(t, os.Chdir(dir))

	rootCmd.SetArgs([]string{"init", "--pack", "coding-agents", "--skip-verify"})
	require.NoError(t, rootCmd.Execute())

	agentContent, err := os.ReadFile(filepath.Join(dir, "agent.talon.yaml"))
	require.NoError(t, err)
	configContent, err := os.ReadFile(filepath.Join(dir, "talon.config.yaml"))
	require.NoError(t, err)

	// Contract-critical defaults (#201, #266): honest streaming default in the
	// organization baseline + soft session cap and vault key binding on both
	// coding agents (claude-code primary, codex at agents/codex/).
	cfg := string(configContent)
	assert.Contains(t, cfg, "organization_policy")
	assert.NotContains(t, cfg, "tenant_key", "legacy identity must not scaffold")
	assert.GreaterOrEqual(t, strings.Count(cfg, `response_pii_action: "warn"`)+strings.Count(cfg, "response_pii_action: warn"), 1,
		"the organization baseline must default response_pii_action to warn: streamed and observed after delivery (#476)")
	assert.NotContains(t, cfg, `response_pii_action: "allow"`, "the pre-#476 allow workaround must not scaffold")
	assert.Contains(t, cfg, `secret_name: "anthropic-api-key"`, "anthropic family is vault-secret only")

	agent := string(agentContent)
	assert.Contains(t, agent, "claude-code-talon-key", "primary agent binds its vault traffic key")
	assert.Contains(t, agent, "max_cost: 10.00", "primary agent carries the soft session cap")

	codexContent, err := os.ReadFile(filepath.Join(dir, "agents", "codex", "agent.talon.yaml"))
	require.NoError(t, err)
	assert.Contains(t, string(codexContent), "codex-talon-key", "codex agent binds its own key")
	assert.Contains(t, string(codexContent), "max_cost: 10.00", "codex agent carries the soft session cap")
	require.NoError(t, policy.ValidateSchema(codexContent, false))

	// The generated policy must be schema-valid.
	require.NoError(t, policy.ValidateSchema(agentContent, false))

	// The scaffolded layout must be discoverable: agents_dir: "." over the
	// pack directory serves BOTH coding agents from one process (#267, #308).
	scan, err := agentcatalog.DiscoverAgents(context.Background(), dir)
	require.NoError(t, err)
	require.Empty(t, scan.Issues, "every scaffolded agent file must load cleanly")
	names := make([]string, 0, len(scan.Agents))
	for _, a := range scan.Agents {
		names = append(names, a.Name)
	}
	assert.ElementsMatch(t, []string{"claude-code", "codex"}, names)
}

// TestInitPack_CodingAgents_RecognizersDetectFixtureSecrets loads the
// scaffolded policy through the real loader + scanner and asserts the pack's
// credential recognizers fire on fixture secrets (test-shaped, not real).
func TestInitPack_CodingAgents_RecognizersDetectFixtureSecrets(t *testing.T) {
	resetInitFlags()
	t.Cleanup(resetInitFlags)
	dir := t.TempDir()
	prevWd, err := os.Getwd()
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.Chdir(prevWd) })
	require.NoError(t, os.Chdir(dir))

	rootCmd.SetArgs([]string{"init", "--pack", "coding-agents", "--skip-verify"})
	require.NoError(t, rootCmd.Execute())

	pol, err := policy.LoadPolicy(context.Background(), filepath.Join(dir, "agent.talon.yaml"), false, dir)
	require.NoError(t, err)
	scanner, err := policy.NewPIIScannerForPolicy(pol, "")
	require.NoError(t, err)

	// Scan results carry canonical lower_snake entity types.
	fixtures := map[string]string{
		"private_key":    "please review -----BEGIN RSA PRIVATE KEY----- MIIB...",
		"aws_access_key": "creds: AKIAIOSFODNN7EXAMPLE region eu-west-1",
		"github_token":   "push failed with ghp_0123456789abcdefghijklmnopqrstuv1234",
		"llm_api_key":    "use sk-ant-api03-abcdefghijklmnopqrstuvwx to call the API",
	}
	for entity, text := range fixtures {
		res := scanner.Scan(context.Background(), text)
		found := false
		for _, e := range res.Entities {
			if e.Type == entity {
				found = true
			}
		}
		assert.True(t, found, "recognizer for %s must fire on fixture %q; got %+v", entity, text, res.Entities)
	}

	// Boundary: ordinary code-looking text must NOT fire the credential set.
	clean := scanner.Scan(context.Background(), "func main() { key := os.Getenv(\"API_KEY\"); fmt.Println(key) }")
	for _, e := range clean.Entities {
		assert.NotContains(t, []string{"private_key", "aws_access_key", "github_token", "llm_api_key"}, e.Type,
			"no credential recognizer may fire on plain code: %+v", e)
	}
}

// The OpenClaw pack's "credential recognizers" claim must be backed by the
// same recognizers in its generated policy (#201 reconciliation).
func TestInitPack_OpenClaw_CredentialRecognizersPresent(t *testing.T) {
	resetInitFlags()
	t.Cleanup(resetInitFlags)
	dir := t.TempDir()
	prevWd, err := os.Getwd()
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.Chdir(prevWd) })
	require.NoError(t, os.Chdir(dir))

	rootCmd.SetArgs([]string{"init", "--pack", "openclaw", "--name", "openclaw-agent", "--skip-verify"})
	require.NoError(t, rootCmd.Execute())

	agentContent, err := os.ReadFile(filepath.Join(dir, "agent.talon.yaml"))
	require.NoError(t, err)
	require.NoError(t, policy.ValidateSchema(agentContent, false))
	assert.Contains(t, string(agentContent), "PRIVATE_KEY")
	assert.Contains(t, string(agentContent), "AWS_ACCESS_KEY")
	assert.Contains(t, string(agentContent), "GITHUB_TOKEN")
	assert.Contains(t, string(agentContent), "LLM_API_KEY", "same recognizer set as the coding-agents pack")
}

// #207: no shipped init template — scaffold, pack, or compliance overlay — may
// produce model-routing warnings on first load. The regression shipped tier_2
// with bedrock_only: true alongside non-Bedrock model naming, which warned on
// every serve (twice, via a redundant policy re-load) and would force Bedrock
// routing for models Bedrock cannot serve. This guards the whole generation and
// overlay-merge surface so a brand-new user's first `serve` is warning-free.
func TestInit_GeneratedPolicyHasNoRoutingWarnings(t *testing.T) {
	cases := []struct {
		name string
		args []string
	}{
		{"scaffold-default", []string{"init", "--scaffold"}},
		{"scaffold-minimal", []string{"init", "--scaffold", "--minimal"}},
		{"pack-generic", []string{"init", "--pack", "generic"}},
		{"pack-langchain", []string{"init", "--pack", "langchain"}},
		{"pack-crewai", []string{"init", "--pack", "crewai"}},
		{"pack-fintech-eu", []string{"init", "--pack", "fintech-eu"}},
		{"pack-ecommerce-eu", []string{"init", "--pack", "ecommerce-eu"}},
		{"pack-saas-eu", []string{"init", "--pack", "saas-eu"}},
		{"pack-telecom-eu", []string{"init", "--pack", "telecom-eu"}},
		{"scaffold-gdpr", []string{"init", "--scaffold", "--compliance", "gdpr"}},
		{"scaffold-dora", []string{"init", "--scaffold", "--compliance", "dora"}},
		{"pack-langchain-gdpr", []string{"init", "--pack", "langchain", "--compliance", "gdpr"}},
		{"pack-fintech-dora", []string{"init", "--pack", "fintech-eu", "--compliance", "dora"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resetInitFlags()
			t.Cleanup(resetInitFlags)
			dir := t.TempDir()
			prevWd, err := os.Getwd()
			require.NoError(t, err)
			t.Cleanup(func() { _ = os.Chdir(prevWd) })
			require.NoError(t, os.Chdir(dir))

			args := append([]string{}, tc.args...)
			args = append(args, "--name", "warn-guard", "--skip-verify")
			rootCmd.SetArgs(args)
			require.NoError(t, rootCmd.Execute())

			pol, err := policy.LoadPolicy(context.Background(), "agent.talon.yaml", false, ".")
			require.NoError(t, err)
			require.NotNil(t, pol.Policies.ModelRouting, "generated policy should define model_routing")

			warnings, err := policy.ValidateRouting(pol.Policies.ModelRouting)
			require.NoError(t, err)
			assert.Empty(t, warnings, "generated policy must not produce routing warnings; got: %+v", warnings)
		})
	}
}

// #714: no init pack writes an agent key Talon accepts and applies on no
// request path (tool_policies, tool_governance). The openclaw and copaw
// packs wrote tool_policies._default redact, which read as active
// redaction of tool arguments and results while nothing applied it.
func TestInitPack_GeneratedPoliciesSetNoUnenforcedSettings(t *testing.T) {
	for _, packID := range pack.ValidPackIDs() {
		t.Run(packID, func(t *testing.T) {
			resetInitGatewayFlags() // also cobra's "changed" state, which an installation pack checks
			t.Cleanup(resetInitGatewayFlags)
			dir := t.TempDir()
			prevWd, err := os.Getwd()
			require.NoError(t, err)
			t.Cleanup(func() { _ = os.Chdir(prevWd) })
			require.NoError(t, os.Chdir(dir))

			args := []string{"init", "--pack", packID, "--name", "unenforced-guard", "--skip-verify"}
			desc, _ := pack.FindByID(packID)
			if desc.Installation {
				args = args[:3] // an installation pack takes no other init flag
			}
			rootCmd.SetArgs(args)
			require.NoError(t, rootCmd.Execute())

			var policies []string
			require.NoError(t, filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
				if err == nil && !d.IsDir() && strings.HasSuffix(d.Name(), ".talon.yaml") {
					policies = append(policies, path)
				}
				return err
			}))
			if !desc.Installation {
				require.NotEmpty(t, policies, "pack %q wrote no agent policy", packID)
			}
			for _, p := range policies {
				pol, err := policy.LoadPolicy(context.Background(), filepath.Base(p), false, filepath.Dir(p))
				require.NoError(t, err, p)
				assert.Nil(t, policy.UnenforcedAgentSettings(pol), "pack %q writes %s", packID, p)
			}
			// #715: nor a gateway key nothing reads.
			gw, err := gateway.LoadGatewayConfig(filepath.Join(dir, "talon.config.yaml"))
			require.NoError(t, err)
			assert.Nil(t, gw.Unenforced(), "pack %q writes talon.config.yaml", packID)
		})
	}
}

// TestInit_KeepsAnExistingPriceList (#760): the wizard's, the scaffold's and
// the packs' init wrote the shipped list over an edited one. It is kept, with
// --force too, and the output says so.
func TestInit_KeepsAnExistingPriceList(t *testing.T) {
	dir := t.TempDir()
	prevWd, err := os.Getwd()
	require.NoError(t, err)
	resetInitFlags()
	t.Cleanup(func() { _ = os.Chdir(prevWd); resetInitFlags() })
	require.NoError(t, os.Chdir(dir))
	require.NoError(t, os.Mkdir("pricing", 0o755))
	ours := "# negotiated prices\nversion: \"1\"\n"
	require.NoError(t, os.WriteFile("pricing/models.yaml", []byte(ours), 0o600))

	for _, args := range [][]string{{"init", "--scaffold", "--skip-verify"}, {"init", "--scaffold", "--skip-verify", "--force"}} {
		buf := new(strings.Builder)
		rootCmd.SetOut(buf)
		rootCmd.SetErr(buf)
		rootCmd.SetArgs(args)
		require.NoError(t, rootCmd.Execute(), "%v", args)
		got, err := os.ReadFile("pricing/models.yaml")
		require.NoError(t, err)
		assert.Equal(t, ours, string(got), "%v", args)
		assert.Contains(t, buf.String(), "kept: it existed, and init never replaces a price list")
	}
}
