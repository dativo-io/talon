// Package cmd implements the talon init interactive wizard and config builders.
//
// # WizardState → Output File Mapping
//
// agent.talon.yaml:
//
//	AgentName, AgentDescription        → agent.name, agent.description
//	OwnerEmail, Department             → metadata.owner, metadata.department
//	WorkloadType="agent"               → agent.model_tier=1, capabilities.allowed_tools=[sql_query,file_read,web_search]
//	WorkloadType="proxy"               → agent.model_tier=0, capabilities.allowed_tools=[]
//	PackID                             → applyPackToAgent (openclaw → gateway proxy: model_tier=0, no tools, tags; langchain → tags)
//	DataSovereignty="eu_strict"        → compliance.data_residency=eu, policies.model_routing.*.location=EU region (declarative; enforcement is via llm.routing.data_sovereignty_mode + routing.rego)
//	DataSovereignty="eu_preferred"     → compliance.data_residency=eu
//	DataSovereignty="global"           → compliance.data_residency=any
//	EnabledFeatures contains "pii"     → policies.data_classification.{input_scan,output_scan,redact_pii}=true
//	EnabledFeatures contains "audit"  → audit.{log_level=detailed,retention_days=2555,include_prompts=false}
//	EnabledFeatures contains "cost"    → policies.cost_limits.{per_request,daily,monthly} with defaults
//	EnabledFeatures contains "injection" → attachment_handling.{mode=strict,scanning.detect_instructions=true}
//	EnabledFeatures contains "eu-ai-act" → compliance.ai_act_risk_level=limited, compliance.frameworks+=[eu-ai-act]
//	EnabledFeatures contains "dora"    → compliance.frameworks+=[dora]
//	RegionID                           → policies.model_routing tier locations when provider has region
//
// talon.config.yaml:
//
//	PackID=openclaw                    → gateway block in talon.config.yaml (enabled, providers, organization_policy) so talon serve --gateway works
//	ProviderID, RegionID               → llm.providers.<id> block (type, config with region/key_env, enabled)
//	ProviderID                         → llm primary provider
//	DataSovereignty                    → llm.routing.data_sovereignty_mode
//	DataSovereignty="eu_strict"        → (OPA handles blocking; no blocked_providers in config)
//	AgentName                          → agent.key.secret_name binding ("<name>-talon-key", #266)
//	(always)                           → llm.pricing_file: "pricing/models.yaml"
package cmd

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"
	"gopkg.in/yaml.v3"

	"github.com/dativo-io/talon/internal/doctor"
	"github.com/dativo-io/talon/internal/feature"
	"github.com/dativo-io/talon/internal/llm"
	"github.com/dativo-io/talon/internal/pack"
	"github.com/dativo-io/talon/internal/policy"
)

// Valid EU regions from internal/policy/rego/routing.rego (valid_eu_regions).
var validEURegions = map[string]bool{
	"westeurope": true, "swedencentral": true, "francecentral": true, "uksouth": true,
	"eu-central-1": true, "eu-west-1": true, "eu-west-3": true,
	"europe-west1": true, "europe-west4": true, "europe-west9": true,
}

// WizardIO injects I/O for testability.
type WizardIO struct {
	In     io.Reader
	Out    io.Writer
	ErrOut io.Writer
}

// WizardState accumulates wizard answers.
type WizardState struct {
	AgentName        string
	AgentDescription string
	OwnerEmail       string
	Department       string
	WorkloadType     string // "agent" | "proxy" | "hybrid"
	PackID           string
	ProviderID       string
	RegionID         string
	DataSovereignty  string // "eu_strict" | "eu_preferred" | "global"
	EnabledFeatures  []string
	CompliancePacks  []string // compliance overlay names (gdpr, nis2, dora, eu-ai-act)
	CacheEnabled     bool     // semantic cache for cost savings (off by default)
}

// GatewayBlock is the gateway section written to talon.config.yaml for
// gateway packs. Structure matches gateway.GatewayConfig so LoadGatewayConfig
// parses it correctly. Identity is NOT configured here — the agent policy
// carries agent.key.secret_name (#266).
type GatewayBlock struct {
	Enabled            bool                       `yaml:"enabled"`
	ListenPrefix       string                     `yaml:"listen_prefix"`
	Providers          map[string]GatewayProvider `yaml:"providers"`
	OrganizationPolicy *GatewayOrganizationPolicy `yaml:"organization_policy,omitempty"`
	RateLimits         *GatewayRateLimits         `yaml:"rate_limits,omitempty"`
	Timeouts           *GatewayTimeouts           `yaml:"timeouts,omitempty"`
}

type GatewayProvider struct {
	Enabled       bool     `yaml:"enabled"`
	SecretName    string   `yaml:"secret_name"`
	BaseURL       string   `yaml:"base_url"`
	AllowedModels []string `yaml:"allowed_models,omitempty"`
}

// GatewayOrganizationPolicy is the organization policy block every agent
// inherits (#266), split into defaults vs constraints (#287). The wizard
// emits only defaults; constraints are opt-in hard bounds the operator adds.
type GatewayOrganizationPolicy struct {
	Defaults GatewayOrgDefaults `yaml:"defaults"`
}

// GatewayOrgDefaults mirrors gateway.OrgDefaults for the wizard-written YAML.
type GatewayOrgDefaults struct {
	PIIAction         string  `yaml:"pii_action"`
	ResponsePIIAction string  `yaml:"response_pii_action,omitempty"`
	DailyCost         float64 `yaml:"daily_cost"`
	MonthlyCost       float64 `yaml:"monthly_cost"`
}

type GatewayRateLimits struct {
	GlobalRequestsPerMin   int `yaml:"global_requests_per_min"`
	PerAgentRequestsPerMin int `yaml:"per_agent_requests_per_min"`
}

type GatewayTimeouts struct {
	ConnectTimeout    string `yaml:"connect_timeout"`
	RequestTimeout    string `yaml:"request_timeout"`
	StreamIdleTimeout string `yaml:"stream_idle_timeout"`
}

// CacheBlock is the cache section in talon.config.yaml (governed semantic cache).
type CacheBlock struct {
	Enabled             bool    `yaml:"enabled"`
	DefaultTTL          int     `yaml:"default_ttl"`
	SimilarityThreshold float64 `yaml:"similarity_threshold"`
	MaxEntriesPerTenant int     `yaml:"max_entries_per_tenant"`
}

// InfraYAML is the structure written to talon.config.yaml.
type InfraYAML struct {
	LLM *struct {
		PricingFile string                   `yaml:"pricing_file"`
		Providers   map[string]ProviderBlock `yaml:"providers"`
		Routing     *struct {
			DataSovereigntyMode string `yaml:"data_sovereignty_mode"`
		} `yaml:"routing"`
	} `yaml:"llm"`
	Cache   *CacheBlock   `yaml:"cache,omitempty"`
	Gateway *GatewayBlock `yaml:"gateway,omitempty"`
}

// ProviderBlock is one entry in llm.providers.
type ProviderBlock struct {
	Type    string                 `yaml:"type"`
	Config  map[string]interface{} `yaml:"config"`
	Enabled bool                   `yaml:"enabled"`
}

// RunWizard runs the interactive wizard. Returns (state, confirmed, error).
// When confirmed is false, the user aborted (e.g. EOF); no files should be written.
//
//nolint:gocyclo // wizard flow is inherently branched
func RunWizard(wio WizardIO) (WizardState, bool, error) {
	out := wio.Out
	if out == nil {
		out = os.Stdout
	}
	in := wio.In
	if in == nil {
		in = os.Stdin
	}
	scan := bufio.NewScanner(in)

	var state WizardState

	fmt.Fprintln(out, "🦅 Dativo Talon — Compliance-First AI Gateway for Europe")
	fmt.Fprintln(out, "─────────────────────────────────────────────────────────")
	fmt.Fprintln(out, "Let's configure your agent. Press Enter to accept defaults.")
	fmt.Fprintln(out)

	// Prologue (agent name must match ^[a-z0-9_-]+$; we normalize so "Super" -> "super")
	state.AgentName = normalizeAgentName(readLine(scan, out, "Agent name (a-z, 0-9, _, -)", "my-agent"))
	state.AgentDescription = readLine(scan, out, "Description", "AI agent with policy enforcement")
	state.OwnerEmail = readLine(scan, out, "Owner email", "")

	currentStep := 0

	// Q1: Workload type — determines totalSteps (Q2/pack is skipped for proxy)
	currentStep++
	fmt.Fprintf(out, "Step %d …\n", currentStep)
	workload, err := readChoice(scan, out, "What type of AI use case are you governing?", []string{
		"AI agent framework  (OpenClaw, n8n, Flowise, custom agent)",
		"Direct LLM API calls  (OpenAI SDK, LangChain, bare HTTP calls)",
		"Both — mixed environment",
	}, 1)
	if err != nil {
		return state, false, err
	}
	switch workload {
	case 1:
		state.WorkloadType = "agent"
	case 2:
		state.WorkloadType = "proxy"
	case 3:
		state.WorkloadType = "hybrid"
	default:
		state.WorkloadType = "agent"
	}

	// Q2 (pack selection) is skipped for proxy, so total differs by workload.
	totalSteps := 6 // agent/hybrid: Q1, Q2(pack), Q3(provider), Q4(residency), Q5(features), Q6(compliance packs)
	if state.WorkloadType == "proxy" {
		totalSteps = 5 // proxy: Q1, Q3(provider), Q4(residency), Q5(features), Q6(compliance packs)
	}

	// Q2: Framework pack (skipped for proxy)
	if state.WorkloadType == "proxy" {
		state.PackID = "generic"
	} else {
		currentStep++
		fmt.Fprintf(out, "Step %d of %d\n", currentStep, totalSteps)
		// An installation pack is a whole layout, not a framework to govern.
		var packs []pack.PackDescriptor
		for _, p := range pack.ListForWizard() {
			if !p.Installation {
				packs = append(packs, p)
			}
		}
		opts := make([]string, len(packs))
		for i, p := range packs {
			opts[i] = fmt.Sprintf("%s — %s", p.DisplayName, p.Description)
		}
		choice, err := readChoice(scan, out, "Which agent framework are you governing?", opts, 1)
		if err != nil {
			return state, false, err
		}
		if choice >= 1 && choice <= len(packs) {
			state.PackID = packs[choice-1].ID
		} else {
			state.PackID = "generic"
		}
	}

	// Q3: Primary LLM provider
	currentStep++
	fmt.Fprintf(out, "Step %d of %d\n", currentStep, totalSteps)
	providers := llm.ListForWizard(false)
	providerOpts := make([]string, len(providers)+1)
	for i := range providers {
		p := &providers[i]
		suffix := ""
		if p.Wizard.Suffix != "" {
			suffix = "  " + p.Wizard.Suffix
		}
		providerOpts[i] = p.DisplayName + suffix
	}
	providerOpts[len(providers)] = "Other / configure manually"
	choice, err := readChoice(scan, out, "Which LLM provider will you use primarily?", providerOpts, 1)
	if err != nil {
		return state, false, err
	}
	if choice >= 1 && choice <= len(providers) {
		state.ProviderID = providers[choice-1].ID
	} else {
		state.ProviderID = "openai"
	}

	// Q3b: Region follow-up
	if state.ProviderID != "" {
		p, err := llm.NewProvider(state.ProviderID, nil)
		if err == nil {
			meta := p.Metadata()
			if len(meta.Wizard.AvailableRegions) > 0 {
				regions := meta.Wizard.AvailableRegions
				opts := make([]string, len(regions))
				for i, r := range regions {
					eu := ""
					if r.IsEU {
						eu = "   [EU ✓]"
					}
					opts[i] = r.DisplayName + eu
				}
				regionChoice, err := readChoice(scan, out, "Which region?", opts, 1)
				if err != nil {
					return state, false, err
				}
				if regionChoice >= 1 && regionChoice <= len(regions) {
					state.RegionID = regions[regionChoice-1].ID
				} else if len(regions) > 0 {
					state.RegionID = regions[0].ID
				}
			}
		}
	}

	// Q4: Data residency (default from provider SuggestEUStrict)
	currentStep++
	fmt.Fprintf(out, "Step %d of %d\n", currentStep, totalSteps)
	defaultResidency := 3 // global
	if state.ProviderID != "" {
		if p, err := llm.NewProvider(state.ProviderID, nil); err == nil && p.Metadata().Wizard.SuggestEUStrict {
			defaultResidency = 1
		}
	}
	residencyOpts := []string{
		"EU only — strict    (block any request routed outside EU jurisdiction)",
		"EU preferred        (prefer EU, allow US fallback only if all EU providers fail)",
		"No restriction      (global routing optimised for performance)",
	}
	choice, err = readChoice(scan, out, "What are your data residency requirements?", residencyOpts, defaultResidency)
	if err != nil {
		return state, false, err
	}
	switch choice {
	case 1:
		state.DataSovereignty = "eu_strict"
	case 2:
		state.DataSovereignty = "eu_preferred"
	default:
		state.DataSovereignty = "global"
	}

	// Warn if user selected EU strict with a non-EU provider
	if state.DataSovereignty == "eu_strict" && state.ProviderID != "" {
		if p, err := llm.NewProvider(state.ProviderID, nil); err == nil {
			meta := p.Metadata()
			if meta.Jurisdiction != "EU" && meta.Jurisdiction != "LOCAL" {
				fmt.Fprintf(out, "Note: %s is %s jurisdiction; with EU only — strict, requests to this provider will be blocked.\n", meta.DisplayName, meta.Jurisdiction)
			}
		}
	}

	// Q5: Compliance features (workload-adaptive list)
	currentStep++
	fmt.Fprintf(out, "Step %d of %d\n", currentStep, totalSteps)
	featuresForWorkload := feature.DefaultsForWorkload(state.WorkloadType)
	defaultIDs := feature.DefaultEnabledIDs()
	// Build default comma-separated from default-enabled that are in featuresForWorkload
	var defaultFeatureList []string
	for _, id := range defaultIDs {
		for _, f := range featuresForWorkload {
			if f.ID == id {
				defaultFeatureList = append(defaultFeatureList, id)
				break
			}
		}
	}
	// Build default as numbers (1-based indices) for display
	var defaultNums []string
	for i, f := range featuresForWorkload {
		for _, id := range defaultFeatureList {
			if id == f.ID {
				defaultNums = append(defaultNums, strconv.Itoa(i+1))
				break
			}
		}
	}
	defaultNumsStr := strings.Join(defaultNums, ",")
	fmt.Fprintf(out, "? Which compliance features do you need?\n")
	fmt.Fprintln(out, "Press Enter to keep the selected features, or enter numbers (e.g. 1,2,3) or feature IDs (e.g. pii,audit) separated by commas.")
	for i, f := range featuresForWorkload {
		mark := " "
		for _, id := range defaultFeatureList {
			if id == f.ID {
				mark = "x"
				break
			}
		}
		fmt.Fprintf(out, "  %d. [%s] %s\n", i+1, mark, f.DisplayName)
	}
	fmt.Fprintf(out, "  Enter [%s] or press Enter: ", defaultNumsStr)
	var line string
	if scan.Scan() {
		line = strings.TrimSpace(scan.Text())
	}
	if line == "" {
		state.EnabledFeatures = defaultFeatureList
	} else {
		parts := strings.Split(line, ",")
		validIDs := make(map[string]bool)
		for _, id := range feature.ValidFeatureIDs() {
			validIDs[id] = true
		}
		seen := make(map[string]bool)
		for _, p := range parts {
			trimmed := strings.TrimSpace(strings.ToLower(p))
			if trimmed == "" {
				continue
			}
			if n, err := strconv.Atoi(trimmed); err == nil && n >= 1 && n <= len(featuresForWorkload) {
				id := featuresForWorkload[n-1].ID
				if !seen[id] {
					seen[id] = true
					state.EnabledFeatures = append(state.EnabledFeatures, id)
				}
			} else if validIDs[trimmed] && !seen[trimmed] {
				seen[trimmed] = true
				state.EnabledFeatures = append(state.EnabledFeatures, trimmed)
			}
		}
		if len(state.EnabledFeatures) == 0 {
			state.EnabledFeatures = defaultFeatureList
		}
	}

	// Q6: EU compliance policy packs (optional multi-select, default none)
	currentStep++
	fmt.Fprintf(out, "Step %d of %d\n", currentStep, totalSteps)
	overlayNames := pack.ComplianceOverlayNames()
	fmt.Fprintln(out, "? Apply EU compliance policy packs? (optional)")
	fmt.Fprintln(out, "Each pack tightens policy defaults and annotates the articles it supports.")
	fmt.Fprintln(out, "Press Enter to skip, or enter numbers (e.g. 1,2) or IDs (e.g. gdpr,nis2) separated by commas. Enter \"all\" for every pack.")
	for i, name := range overlayNames {
		fmt.Fprintf(out, "  %d. [ ] %s\n", i+1, complianceOverlayLabel(name))
	}
	fmt.Fprint(out, "  Enter selection or press Enter to skip: ")
	var packLine string
	if scan.Scan() {
		packLine = strings.TrimSpace(scan.Text())
	}
	if packLine != "" {
		seen := make(map[string]bool)
		for _, p := range strings.Split(packLine, ",") {
			trimmed := strings.TrimSpace(strings.ToLower(p))
			if trimmed == "" {
				continue
			}
			if trimmed == "all" {
				for _, name := range overlayNames {
					if !seen[name] {
						seen[name] = true
						state.CompliancePacks = append(state.CompliancePacks, name)
					}
				}
				continue
			}
			if n, err := strconv.Atoi(trimmed); err == nil && n >= 1 && n <= len(overlayNames) {
				name := overlayNames[n-1]
				if !seen[name] {
					seen[name] = true
					state.CompliancePacks = append(state.CompliancePacks, name)
				}
				continue
			}
			for _, name := range overlayNames {
				if trimmed == name && !seen[name] {
					seen[name] = true
					state.CompliancePacks = append(state.CompliancePacks, name)
				}
			}
		}
	}

	// Q7: Enable semantic cache (optional)
	cachePrompt := readLine(scan, out, "Enable semantic cache for cost savings? (y/N)", "n")
	state.CacheEnabled = strings.ToLower(strings.TrimSpace(cachePrompt)) != "n" && strings.ToLower(strings.TrimSpace(cachePrompt)) != "no"

	// Confirmation
	fmt.Fprintln(out)
	fmt.Fprintln(out, "─────────────────────────────────────────────────────────")
	fmt.Fprintln(out, "📋 Configuration Summary")
	fmt.Fprintf(out, "  Agent name:        %s\n", state.AgentName)
	fmt.Fprintf(out, "  Framework:         %s\n", packName(state.PackID))
	fmt.Fprintf(out, "  Primary provider:  %s", providerName(state.ProviderID))
	if state.RegionID != "" {
		fmt.Fprintf(out, "  [%s]", state.RegionID)
	}
	fmt.Fprintln(out)
	fmt.Fprintf(out, "  Data residency:    %s\n", dataResidencyLabel(state.DataSovereignty))
	fmt.Fprintf(out, "  Features:          %s\n", strings.Join(state.EnabledFeatures, ", "))
	compliancePacksLabel := "none"
	if len(state.CompliancePacks) > 0 {
		compliancePacksLabel = strings.Join(state.CompliancePacks, ", ")
	}
	fmt.Fprintf(out, "  Compliance packs:  %s\n", compliancePacksLabel)
	fmt.Fprintf(out, "  Semantic cache:    %s\n", map[bool]string{true: "enabled", false: "disabled"}[state.CacheEnabled])
	fmt.Fprintln(out)
	fmt.Fprintln(out, "  Files to create:")
	fmt.Fprintln(out, "    agent.talon.yaml    — agent policy (capabilities, memory, compliance)")
	fmt.Fprintln(out, "    talon.config.yaml   — infrastructure config (provider, storage, observability)")
	fmt.Fprintln(out, "─────────────────────────────────────────────────────────")
	confirm := readLine(scan, out, "Proceed? [Y/n]", "y")
	if strings.ToLower(strings.TrimSpace(confirm)) == "n" {
		return state, false, nil
	}
	return state, true, nil
}

func packName(id string) string {
	if p, ok := pack.FindByID(id); ok {
		return p.DisplayName
	}
	return id
}

func providerName(id string) string {
	p, err := llm.NewProvider(id, nil)
	if err != nil {
		return id
	}
	return p.Metadata().DisplayName
}

func dataResidencyLabel(s string) string {
	switch s {
	case "eu_strict":
		return "EU Strict — requests blocked outside EU jurisdiction"
	case "eu_preferred":
		return "EU preferred"
	default:
		return "Global"
	}
}

// normalizeAgentName returns a value matching ^[a-z0-9_-]+$ so schema validation passes.
// Lowercases and keeps only allowed runes; spaces become hyphens; multiple hyphens collapse.
func normalizeAgentName(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "my-agent"
	}
	var b strings.Builder
	prevHyphen := false
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '_':
			b.WriteRune(r)
			prevHyphen = false
		case r == '-':
			if !prevHyphen {
				b.WriteRune(r)
				prevHyphen = true
			}
		case r == ' ' || r == '\t':
			if !prevHyphen {
				b.WriteRune('-')
				prevHyphen = true
			}
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "my-agent"
	}
	return out
}

func readLine(scan *bufio.Scanner, out io.Writer, prompt, defaultVal string) string {
	fmt.Fprintf(out, "%s [%s]: ", prompt, defaultVal)
	if scan.Scan() {
		t := strings.TrimSpace(scan.Text())
		if t != "" {
			return t
		}
	}
	return defaultVal
}

func readChoice(scan *bufio.Scanner, out io.Writer, question string, options []string, defaultChoice int) (int, error) {
	fmt.Fprintf(out, "? %s\n\n", question)
	for i, o := range options {
		fmt.Fprintf(out, "  %d) %s\n", i+1, o) // #nosec G705 -- options from wizard built-in lists, out is stdout
	}
	fmt.Fprintf(out, "\nEnter 1-%d [default: %d]: ", len(options), defaultChoice) // #nosec G705 -- format args are integers
	if !scan.Scan() {
		return defaultChoice, io.EOF
	}
	text := strings.TrimSpace(scan.Text())
	if text == "" {
		return defaultChoice, nil
	}
	n, err := strconv.Atoi(text)
	if err != nil || n < 1 || n > len(options) {
		return defaultChoice, nil
	}
	return n, nil
}

// BuildConfigs converts WizardState into agent policy and infra config. Pure function, no I/O.
func BuildConfigs(state WizardState) (*policy.Policy, *InfraYAML, error) {
	agentCfg := baseAgentPolicy(state)
	applyWorkloadType(agentCfg, state.WorkloadType)
	applyDataResidencyToAgent(agentCfg, state)
	for _, id := range state.EnabledFeatures {
		if err := applyFeatureToAgent(agentCfg, id); err != nil {
			return nil, nil, fmt.Errorf("applying feature %q: %w", id, err)
		}
	}
	applyPackToAgent(agentCfg, state)
	if len(state.CompliancePacks) > 0 {
		if err := applyComplianceOverlaysToPolicy(agentCfg, state.CompliancePacks); err != nil {
			return nil, nil, fmt.Errorf("applying compliance packs: %w", err)
		}
	}
	infraCfg := buildInfraConfig(state)
	agentYAML, err := yaml.Marshal(agentCfg)
	if err != nil {
		return nil, nil, fmt.Errorf("marshaling agent config: %w", err)
	}
	if err := policy.ValidateSchema(agentYAML, false); err != nil {
		return nil, nil, fmt.Errorf("agent config validation: %w", err)
	}
	return agentCfg, infraCfg, nil
}

func baseAgentPolicy(state WizardState) *policy.Policy {
	pol := &policy.Policy{
		Agent: policy.AgentConfig{
			Name:        state.AgentName,
			Description: state.AgentDescription,
			Version:     "1.0.0",
			ModelTier:   1,
			// One agent = one vault-bound traffic key (#266). The binding is a
			// vault secret NAME; the operator sets the actual key material via
			// `talon secrets set` (next-steps prints the exact command).
			Key: &policy.AgentKeyBinding{SecretName: agentKeySecretName(state.AgentName)},
		},
		Capabilities: &policy.CapabilitiesConfig{
			AllowedTools:      []string{"sql_query", "file_read"},
			ForbiddenPatterns: []string{".env", "secrets", "credentials"},
		},
		Policies: policy.PoliciesConfig{
			CostLimits: &policy.CostLimitsConfig{
				PerRequest: 5.0,
				Daily:      200.0,
				Monthly:    3000.0,
			},
			ResourceLimits: &policy.ResourceLimitsConfig{
				Timeout: &policy.TimeoutConfig{
					Operation:     "60s",
					ToolExecution: "5m",
					AgentTotal:    "30m",
				},
			},
			RateLimits: &policy.RateLimitsConfig{
				RequestsPerMinute:    30,
				ConcurrentExecutions: 1,
			},
		},
		Audit: &policy.AuditConfig{
			LogLevel:       "detailed",
			RetentionDays:  2555,
			IncludePrompts: false, IncludeResponses: false,
		},
		Compliance: &policy.ComplianceConfig{
			Frameworks:    []string{"gdpr", "eu-ai-act"},
			DataResidency: "eu",
		},
		Metadata: &policy.MetadataConfig{
			Owner: state.OwnerEmail,
			Tags:  []string{"ai-agent", "governed"},
		},
	}
	// Model routing defaults (BuildConfigs/applyDataResidency will override locations)
	primary, fallback := defaultModelsForProvider(state.ProviderID, state.RegionID)
	location := state.RegionID
	if location == "" {
		location = "any"
	}
	if validEURegions[location] {
		// keep as-is
	} else if state.DataSovereignty == "eu_strict" && state.ProviderID != "" {
		location = defaultEURegionForProvider(state.ProviderID)
	}
	pol.Policies.ModelRouting = &policy.ModelRoutingConfig{
		Tier0: &policy.TierConfig{Primary: primary, Location: "any"},
		Tier1: &policy.TierConfig{Primary: fallback, Fallback: primary, Location: location},
		Tier2: &policy.TierConfig{Primary: fallback, Location: location, BedrockOnly: state.ProviderID == "bedrock"},
	}
	return pol
}

func defaultModelsForProvider(providerID, region string) (tier0Primary, tier1Primary string) {
	switch providerID {
	case "anthropic":
		return "claude-haiku-5-5", "claude-sonnet-5-6"
	case "bedrock":
		// There, current models are called through the inference profile of a
		// geography. The EU's keeps a request in the EU.
		geography := "eu"
		if strings.HasPrefix(region, "us-") {
			geography = "us"
		}
		return geography + ".anthropic.claude-haiku-5-5", geography + ".anthropic.claude-sonnet-5-5"
	case "ollama":
		return "llama3.2", "llama3.2"
	case "mistral":
		return "mistral-small-latest", "mistral-large-latest"
	case "vertex":
		return "gemini-3.5-flash-lite", "gemini-3.8-flash"
	case "qwen":
		return "qwen-flash", "qwen-plus"
	case "cohere":
		return "command-r7b-12-2024", "command-a-03-2025"
	default: // openai, azure-openai, generic-openai
		return "gpt-6-luna", "gpt-6.2-sol"
	}
}

// gatewayModelsForProvider is the allow list of the provider's gateway entry:
// the models its use case is routed to. The operator adds others.
func gatewayModelsForProvider(providerID, region string) []string {
	small, large := defaultModelsForProvider(providerID, region)
	models := []string{large}
	if small != large {
		models = append(models, small)
	}
	if providerID == "openai" || providerID == "azure-openai" {
		// For agents that call tools over Chat Completions: there, gpt-6-luna
		// takes tools only with reasoning_effort "none".
		models = append(models, "gpt-5.4-mini")
	}
	return models
}

func defaultEURegionForProvider(providerID string) string {
	switch providerID {
	case "azure-openai":
		return "westeurope"
	case "bedrock":
		return "eu-west-1"
	case "vertex":
		return "europe-west1"
	default:
		return "eu-west-1"
	}
}

func applyWorkloadType(pol *policy.Policy, workload string) {
	if workload == "proxy" {
		pol.Agent.ModelTier = 0
		if pol.Capabilities != nil {
			pol.Capabilities.AllowedTools = nil
		}
	} else {
		pol.Agent.ModelTier = 1
		if pol.Capabilities != nil && len(pol.Capabilities.AllowedTools) == 0 {
			pol.Capabilities.AllowedTools = []string{"sql_query", "file_read"}
		}
	}
}

// applyPackToAgent applies pack-specific agent policy so wizard output matches the nature of each pack.
// OpenClaw = gateway proxy (model_tier 0, no tools, gateway/openclaw tags, tighter cost limits).
// LangChain = proxy-oriented tags. Generic = no overrides.
//
//nolint:gocyclo // switch on pack ID plus tag ordering yields complexity > 15
func applyPackToAgent(pol *policy.Policy, state WizardState) {
	if pol.Metadata == nil {
		pol.Metadata = &policy.MetadataConfig{}
	}
	tags := make(map[string]bool)
	for _, t := range pol.Metadata.Tags {
		tags[t] = true
	}
	switch state.PackID {
	case "openclaw":
		// OpenClaw pack is a gateway: proxy-style policy (tier 0, no tools), gateway tags, pack-aligned costs.
		pol.Agent.ModelTier = 0
		if pol.Capabilities != nil {
			pol.Capabilities.AllowedTools = nil
		}
		pol.Agent.Description = "Talon gateway policy for OpenClaw LLM traffic"
		tags["gateway"] = true
		tags["openclaw"] = true
		tags["governed"] = true
		if pol.Policies.CostLimits != nil {
			pol.Policies.CostLimits.Daily = 25.0
			pol.Policies.CostLimits.Monthly = 500.0
		}
	case "copaw":
		// CoPaw pack is a gateway: proxy-style policy (tier 0, no tools), gateway tags, pack-aligned costs.
		pol.Agent.ModelTier = 0
		if pol.Capabilities != nil {
			pol.Capabilities.AllowedTools = nil
		}
		pol.Agent.Description = "Talon gateway policy for CoPaw LLM traffic"
		tags["gateway"] = true
		tags["copaw"] = true
		tags["governed"] = true
		if pol.Policies.CostLimits != nil {
			pol.Policies.CostLimits.Daily = 25.0
			pol.Policies.CostLimits.Monthly = 500.0
		}
	case "langchain":
		tags["langchain"] = true
		tags["proxy"] = true
	default:
		// generic or unknown: leave agent as built from workload + features
		return
	}
	pol.Metadata.Tags = make([]string, 0, len(tags))
	for t := range tags {
		pol.Metadata.Tags = append(pol.Metadata.Tags, t)
	}
	// Keep stable order for tests and diffs
	packTagOrder := map[string]int{"ai-agent": 0, "governed": 1, "gateway": 2, "openclaw": 3, "copaw": 4, "langchain": 5, "proxy": 6}
	if len(pol.Metadata.Tags) > 1 {
		// Sort by packTagOrder then alphabetically
		sort.Slice(pol.Metadata.Tags, func(i, j int) bool {
			oi, oki := packTagOrder[pol.Metadata.Tags[i]]
			oj, okj := packTagOrder[pol.Metadata.Tags[j]]
			if oki && okj {
				return oi < oj
			}
			if oki {
				return true
			}
			if okj {
				return false
			}
			return pol.Metadata.Tags[i] < pol.Metadata.Tags[j]
		})
	}
}

//nolint:gocyclo // tier/region branching
func applyDataResidencyToAgent(pol *policy.Policy, state WizardState) {
	switch state.DataSovereignty {
	case "eu_strict":
		if pol.Compliance == nil {
			pol.Compliance = &policy.ComplianceConfig{}
		}
		pol.Compliance.DataResidency = "eu"
		loc := state.RegionID
		if loc == "" || !validEURegions[loc] {
			loc = defaultEURegionForProvider(state.ProviderID)
		}
		if pol.Policies.ModelRouting != nil {
			if pol.Policies.ModelRouting.Tier0 != nil {
				pol.Policies.ModelRouting.Tier0.Location = "any"
			}
			if pol.Policies.ModelRouting.Tier1 != nil {
				pol.Policies.ModelRouting.Tier1.Location = loc
			}
			if pol.Policies.ModelRouting.Tier2 != nil {
				pol.Policies.ModelRouting.Tier2.Location = loc
			}
		}
	case "eu_preferred":
		if pol.Compliance == nil {
			pol.Compliance = &policy.ComplianceConfig{}
		}
		pol.Compliance.DataResidency = "eu"
	case "global":
		if pol.Compliance == nil {
			pol.Compliance = &policy.ComplianceConfig{}
		}
		pol.Compliance.DataResidency = "any"
		if pol.Policies.ModelRouting != nil {
			if pol.Policies.ModelRouting.Tier1 != nil {
				pol.Policies.ModelRouting.Tier1.Location = "any"
			}
			if pol.Policies.ModelRouting.Tier2 != nil {
				pol.Policies.ModelRouting.Tier2.Location = "any"
			}
		}
	}
}

func applyFeatureToAgent(pol *policy.Policy, featureID string) error {
	switch featureID {
	case "pii":
		if pol.Policies.DataClassification == nil {
			pol.Policies.DataClassification = &policy.DataClassificationConfig{}
		}
		pol.Policies.DataClassification.InputScan = true
		pol.Policies.DataClassification.OutputScan = true
		pol.Policies.DataClassification.RedactPII = false
		redactInput := true
		redactOutput := false
		pol.Policies.DataClassification.RedactInput = &redactInput
		pol.Policies.DataClassification.RedactOutput = &redactOutput
	case "audit":
		if pol.Audit == nil {
			pol.Audit = &policy.AuditConfig{}
		}
		pol.Audit.LogLevel = "detailed"
		pol.Audit.RetentionDays = 2555
		pol.Audit.IncludePrompts = false
		pol.Audit.IncludeResponses = false
	case "cost":
		if pol.Policies.CostLimits == nil {
			pol.Policies.CostLimits = &policy.CostLimitsConfig{}
		}
		pol.Policies.CostLimits.PerRequest = 5.0
		pol.Policies.CostLimits.Daily = 200.0
		pol.Policies.CostLimits.Monthly = 3000.0
	case "injection":
		if pol.AttachmentHandling == nil {
			pol.AttachmentHandling = &policy.AttachmentHandlingConfig{}
		}
		pol.AttachmentHandling.Mode = "strict"
		pol.AttachmentHandling.Scanning = &policy.ScanningConfig{
			DetectInstructions: true,
			ActionOnDetection:  "block_and_flag",
		}
	case "eu-ai-act":
		if pol.Compliance == nil {
			pol.Compliance = &policy.ComplianceConfig{}
		}
		pol.Compliance.AIActRiskLevel = "limited"
		pol.Compliance.Frameworks = append(pol.Compliance.Frameworks, "eu-ai-act")
	case "dora":
		if pol.Compliance == nil {
			pol.Compliance = &policy.ComplianceConfig{}
		}
		pol.Compliance.Frameworks = append(pol.Compliance.Frameworks, "dora")
	}
	return nil
}

func buildInfraConfig(state WizardState) *InfraYAML {
	cfg := &InfraYAML{}
	cfg.LLM = &struct {
		PricingFile string                   `yaml:"pricing_file"`
		Providers   map[string]ProviderBlock `yaml:"providers"`
		Routing     *struct {
			DataSovereigntyMode string `yaml:"data_sovereignty_mode"`
		} `yaml:"routing"`
	}{
		PricingFile: "pricing/models.yaml",
		Providers:   make(map[string]ProviderBlock),
		Routing: &struct {
			DataSovereigntyMode string `yaml:"data_sovereignty_mode"`
		}{
			DataSovereigntyMode: state.DataSovereignty,
		},
	}
	keyEnv := vaultSecretEnvVar(state.ProviderID)
	configMap := map[string]interface{}{}
	if state.RegionID != "" {
		configMap["region"] = state.RegionID
	}
	if address := regionalAddress(state.ProviderID, state.RegionID); address != "" {
		configMap["base_url"] = address
	}
	if keyEnv != "" {
		configMap["key_env"] = keyEnv
	}
	cfg.LLM.Providers[state.ProviderID] = ProviderBlock{
		Type:    state.ProviderID,
		Config:  configMap,
		Enabled: true,
	}
	// Cache block: always emit so the option is documented; enabled from wizard answer.
	cfg.Cache = &CacheBlock{
		Enabled:             state.CacheEnabled,
		DefaultTTL:          3600,
		SimilarityThreshold: 0.92,
		MaxEntriesPerTenant: 10000,
	}
	// When user selected a pack that uses the gateway, enable it so "talon serve --gateway" works.
	// Identity lives in the agent policy (agent.key.secret_name, #266) — the
	// gateway block carries only providers and the organization baseline.
	if packRequiresGateway(state.PackID) {
		secretName := VaultSecretName(state.ProviderID)
		if secretName == "" && state.ProviderID != "ollama" {
			secretName = state.ProviderID + "-api-key"
		}
		baseURL := defaultGatewayBaseURL(state.ProviderID, state.RegionID)
		cfg.Gateway = &GatewayBlock{
			Enabled:      true,
			ListenPrefix: "/v1/proxy",
			Providers: map[string]GatewayProvider{
				state.ProviderID: {
					Enabled:       baseURL != "", // the file does not load with an enabled entry that has no address
					SecretName:    secretName,
					BaseURL:       baseURL,
					AllowedModels: gatewayModelsForProvider(state.ProviderID, state.RegionID),
				},
			},
			OrganizationPolicy: &GatewayOrganizationPolicy{
				Defaults: GatewayOrgDefaults{
					PIIAction:         "warn",
					ResponsePIIAction: "warn",
					DailyCost:         100.00,
					MonthlyCost:       2000.00,
				},
			},
			RateLimits: &GatewayRateLimits{
				GlobalRequestsPerMin:   300,
				PerAgentRequestsPerMin: 60,
			},
			Timeouts: &GatewayTimeouts{
				ConnectTimeout:    "10s",
				RequestTimeout:    "120s",
				StreamIdleTimeout: "60s",
			},
		}
	}

	return cfg
}

// PacksWithGateway returns pack IDs that use the LLM gateway (talon.config.yaml gateway block + talon serve --gateway).
// Used so wizard infra and next-steps stay consistent with pack nature.
func PacksWithGateway() []string {
	return []string{"openclaw", "copaw", "coding-agents"}
}

func packRequiresGateway(packID string) bool {
	for _, id := range PacksWithGateway() {
		if id == packID {
			return true
		}
	}
	return false
}

// agentKeySecretName derives the conventional vault secret name binding an
// agent's traffic key (#266): "<agent-name>-talon-key". The operator sets the
// key material via `talon secrets set <name> <key>`.
func agentKeySecretName(agentName string) string {
	if agentName == "" {
		agentName = "agent"
	}
	return agentName + "-talon-key"
}

// defaultGatewayBaseURL returns the provider's own address for its gateway
// entry, or "" when only the operator knows it (gatewayBaseURLHint): without an
// address the gateway sends nothing. Never another provider's address, which
// would receive the prompts together with this provider's key (#762).
func defaultGatewayBaseURL(providerID, regionID string) string {
	switch providerID {
	case "openai":
		return "https://api.openai.com"
	case "anthropic":
		return "https://api.anthropic.com"
	case "ollama":
		return "http://localhost:11434"
	case "mistral":
		return "https://api.mistral.ai"
	case "cohere":
		return "https://api.cohere.ai/compatibility"
	case "dashscope", "qwen":
		// DashScope compatible-mode is OpenAI-compatible; CoPaw default.
		// Omit trailing /v1 — gateway appends path (e.g. /v1/chat/completions) to base URL.
		if address := regionalAddress(providerID, regionID); address != "" {
			return address + "/compatible-mode"
		}
		return "https://dashscope.aliyuncs.com/compatible-mode"
	default:
		return ""
	}
}

// regionalAddress returns the address of a region the operator named, where a
// provider has one address for each region and the region in the file alone
// changes nothing; "" keeps the provider's default. Alibaba serves its
// International scope, whose prices the built-in list has, in Singapore, and
// its keys do not work at the default address in Beijing.
func regionalAddress(providerID, regionID string) string {
	if (providerID == "qwen" || providerID == "dashscope") && regionID == "ap-southeast-1" {
		return "https://dashscope-intl.aliyuncs.com"
	}
	return ""
}

// checkRegion refuses a region of Qwen that regionalAddress does not know: the
// files would name it and send every prompt to the default address, in Beijing.
// The other providers get the region in their settings, and the ones the wizard
// offers are not all they have, so that any is accepted for them.
func checkRegion(providerID, regionID string) error {
	if providerID != "qwen" || regionID == "" {
		return nil
	}
	meta, _ := llm.ProviderMetadataByType(providerID)
	ids := make([]string, 0, len(meta.Wizard.AvailableRegions))
	for _, r := range meta.Wizard.AvailableRegions {
		if r.ID == regionID {
			return nil
		}
		ids = append(ids, r.ID)
	}
	return fmt.Errorf("--region %q: talon init knows no address of %s for it; use %s. Nothing was written",
		regionID, providerID, strings.Join(ids, " or "))
}

// gatewayCanCall reports whether the LLM gateway can sign in to a provider: it
// sends a fixed key, and Vertex AI takes tokens that expire after an hour.
func gatewayCanCall(providerID string) bool { return providerID != "vertex" }

// gatewayBaseURLHint is what the operator sets where defaultGatewayBaseURL
// knows no address.
func gatewayBaseURLHint(providerID string) string {
	switch providerID {
	case "azure-openai":
		return "https://YOUR-RESOURCE-NAME.openai.azure.com/openai"
	case "bedrock":
		return "https://bedrock-runtime.YOUR-REGION.amazonaws.com/openai (models with the OpenAI-compatible API only)"
	default:
		return "the address of your endpoint, without the trailing /v1"
	}
}

// vaultSecretEnvVar returns the environment variable init writes as key_env, or
// empty for a provider that needs none from there (ollama, bedrock) or whose
// variable belongs to another vendor (generic-openai: OPENAI_API_KEY).
func vaultSecretEnvVar(providerID string) string {
	switch providerID {
	case "ollama", "bedrock", "generic-openai":
		return ""
	case "vertex":
		return "GOOGLE_CLOUD_PROJECT" // the project; the key is Google's sign-in
	}
	if _, env := llm.KeyNames(providerID); env != "" {
		return env
	}
	return "TALON_LLM_KEY"
}

// VaultSecretName returns the vault key name for talon secrets set <name>, or
// empty for a provider that signs in without an API key.
func VaultSecretName(providerID string) string {
	switch providerID {
	case "ollama", "bedrock", "vertex":
		return ""
	}
	if secret, _ := llm.KeyNames(providerID); secret != "" {
		return secret
	}
	return providerID + "-api-key"
}

// WriteOptions configures WriteConfigs.
type WriteOptions struct {
	AgentPath       string
	InfraPath       string
	Force           bool
	Version         string
	ProviderID      string
	RegionID        string
	Sovereignty     string
	PackID          string
	Features        []string
	CompliancePacks []string
}

// marshalWithHeader prepends a YAML comment block to the document.
func marshalWithHeader(agentCfg *policy.Policy, infraCfg *InfraYAML, opts WriteOptions) (agentYAML, infraYAML []byte, err error) {
	agentYAML, err = yaml.Marshal(agentCfg)
	if err != nil {
		return nil, nil, err
	}
	infraYAML, err = yaml.Marshal(infraCfg)
	if err != nil {
		return nil, nil, err
	}
	version := opts.Version
	if version == "" {
		version = "v0.2.0"
	}
	ts := time.Now().UTC().Format(time.RFC3339)
	agentHeader := fmt.Sprintf("# Generated by: talon init (wizard)\n# Talon version: %s\n# Generated at: %s\n# Provider: %s", version, ts, opts.ProviderID)
	if opts.RegionID != "" {
		agentHeader += " (" + opts.RegionID + ")"
	}
	agentHeader += fmt.Sprintf(" | Sovereignty: %s\n# Pack: %s | Features: %s\n# Agent policy (AI governance / compliance team). Edit and run `talon validate` to verify.\n", opts.Sovereignty, opts.PackID, strings.Join(opts.Features, ","))
	agentHeader += complianceAnnotationBlock(opts.CompliancePacks, agentCfg.Compliance.Frameworks)
	agentHeader += "\n"
	infraHeader := fmt.Sprintf("# Generated by: talon init (wizard)\n# Talon version: %s\n# Generated at: %s\n# Infrastructure config (DevOps / platform team).\n\n", version, ts)
	return append([]byte(agentHeader), agentYAML...), append([]byte(infraHeader), infraYAML...), nil
}

// WriteConfigs writes both config files atomically (temp file + rename). Refuses overwrite without Force.
func WriteConfigs(agentCfg *policy.Policy, infraCfg *InfraYAML, opts WriteOptions) error {
	if opts.AgentPath == "" {
		opts.AgentPath = "agent.talon.yaml"
	}
	if opts.InfraPath == "" {
		opts.InfraPath = "talon.config.yaml"
	}
	if !opts.Force {
		if _, err := os.Stat(opts.AgentPath); err == nil {
			return fmt.Errorf("%s already exists. Use --force to overwrite, or --agent-output to write to a different path", opts.AgentPath)
		}
		if _, err := os.Stat(opts.InfraPath); err == nil {
			return fmt.Errorf("%s already exists. Use --force to overwrite, or --infra-output to write to a different path", opts.InfraPath)
		}
	}
	agentYAML, infraYAML, err := marshalWithHeader(agentCfg, infraCfg, opts)
	if err != nil {
		return err
	}
	if err := atomicWrite(opts.AgentPath, agentYAML, opts.Force); err != nil {
		return err
	}
	if err := atomicWrite(opts.InfraPath, infraYAML, opts.Force); err != nil {
		return err
	}
	return nil
}

func atomicWrite(path string, data []byte, force bool) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("creating directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".tmp.*")
	if err != nil {
		return fmt.Errorf("creating temp file: %w", err)
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath) // #nosec G703 -- tmpPath from os.CreateTemp in our dir
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath) // #nosec G703 -- tmpPath from os.CreateTemp
		return err
	}
	if force {
		_ = os.Remove(path)
	}
	if err := os.Rename(tmpPath, path); err != nil { // #nosec G703 -- tmpPath from CreateTemp, path from WriteOptions
		_ = os.Remove(tmpPath)
		return fmt.Errorf("renaming temp file: %w", err)
	}
	return nil
}

// PostInitVerify runs a subset of doctor checks (policy, config load, data dir, crypto keys) and prints results.
func PostInitVerify(agentPath, infraPath string, out io.Writer) (warnings int, fail error) {
	if out == nil {
		out = os.Stdout
	}
	// Doctor uses viper and config.Load() which reads from cwd. So we must be in the dir that has the written files.
	report := doctor.Run(context.Background(), doctor.Options{})
	fmt.Fprintln(out, "Verifying configuration...")
	for _, c := range report.Checks {
		status := "pass"
		if c.Status == "warn" {
			status = "warn"
			warnings++
		}
		if c.Status == "fail" {
			status = "fail"
			if fail == nil {
				fail = fmt.Errorf("%s: %s", c.Name, c.Message)
			}
		}
		fmt.Fprintf(out, "  [%s] %-20s %s\n", status, c.Name, c.Message)
		if c.Fix != "" && (c.Status == "warn" || c.Status == "fail") {
			fmt.Fprintf(out, "         Fix: %s\n", c.Fix)
		}
	}
	if warnings > 0 && fail == nil {
		fmt.Fprintf(out, "\nResult: %d warning(s) — see \"Next steps\" below\n", warnings)
	}
	if report.Status == "fail" {
		if fail == nil {
			fail = fmt.Errorf("verification failed")
		}
	}
	return warnings, fail
}

// PrintNextSteps prints the vault-first next steps block.
func PrintNextSteps(agentName, providerID string, out io.Writer) {
	if out == nil {
		out = os.Stdout
	}
	fmt.Fprintln(out)
	fmt.Fprintln(out, "✅ agent.talon.yaml written")
	fmt.Fprintln(out, "✅ talon.config.yaml written")
	fmt.Fprintln(out, "✅ Both files validated")
	fmt.Fprintln(out)
	fmt.Fprintln(out, "Next steps:")
	step := 0
	next := func(title, do string) {
		if step > 0 {
			fmt.Fprintln(out)
		}
		step++
		fmt.Fprintf(out, "  %d. %s\n     %s\n", step, title, do)
	}
	next("Set the vault encryption key (required):", "export TALON_SECRETS_KEY=$(openssl rand -hex 32)")
	if secretName := VaultSecretName(providerID); secretName != "" {
		next(fmt.Sprintf("Store your %s API key in the vault:", providerName(providerID)), fmt.Sprintf("talon secrets set %s \"your-key-here\"", secretName))
	}
	var missing *llm.MissingSettingError
	if p, err := llm.NewProvider(providerID, nil); err == nil && errors.As(p.ValidateConfig(), &missing) {
		next(fmt.Sprintf("In talon.config.yaml, set %s under llm.providers.%s.config to", missing.Setting, providerID), missing.Hint)
	}
	if providerID == "vertex" {
		next("Sign in to Google Cloud:", "gcloud auth application-default login")
	}
	next("Start Talon:", "talon serve")
	next("Run your first query:", fmt.Sprintf("talon run \"test query\" --agent %s", agentName))
}

// IsTerminal returns true if stdin is a TTY.
func IsTerminal() bool {
	return term.IsTerminal(int(os.Stdin.Fd())) // #nosec G115 -- stdin Fd() is small on supported platforms
}
