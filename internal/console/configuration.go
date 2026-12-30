package console

import (
	"context"
	"errors"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/dativo-io/talon/internal/action"
	"github.com/dativo-io/talon/internal/agentbridge"
	"github.com/dativo-io/talon/internal/fleetview"
	"github.com/dativo-io/talon/internal/gateway"
	"github.com/dativo-io/talon/internal/policy"
	"github.com/dativo-io/talon/internal/runtimestatus"
)

// ConfigSources names the configuration files the console reads for the
// Configuration page (#543). They are the files the operator pointed the
// console process at, never paths taken from a request.
type ConfigSources struct {
	AgentsDir     string
	DefaultPolicy string
	GatewayConfig string
	// PriceList is where this installation's price file is, or would be
	// (config.ServedPricingPath). "" leaves prices out of the readiness.
	PriceList string
	// NativeProvider reports which types of provider native runs may use.
	NativeProvider func(providerType string) bool
}

// Configuration is the Configuration page: semantic summaries of the
// configuration files as they read NOW. Every field is copied from an
// explicit allowlist of parsed values; credentials, secret values, webhook
// URLs and URL user-info/paths/queries are never copied (a secret NAME is a
// vault reference and is shown). File contents are not proof of what a
// running process enforces: ActiveGeneration stays unknown until the runtime
// probe (#538), EffectivePolicy until the provenance contract (#305).
type Configuration struct {
	Meta             Meta               `json:"meta"`
	ReadAt           time.Time          `json:"read_at"`
	Organization     OrganizationConfig `json:"organization"`
	UseCases         UseCaseConfigList  `json:"use_cases"`
	EffectivePolicy  Availability       `json:"effective_policy"`
	ActiveGeneration Availability       `json:"active_generation"`
	// Active is what each current data-plane process reports it loaded
	// (#538): catalog generation, reload rejection, and whether the files
	// on disk still match the loaded bytes. Empty when no runtime record of
	// this installation exists.
	Active []ActiveProcessConfig `json:"active"`
	Issues []ConfigurationIssue  `json:"issues,omitempty"`
}

// ActiveProcessConfig is one current process's loaded configuration.
type ActiveProcessConfig struct {
	InstanceID       string     `json:"instance_id"`
	Roles            []string   `json:"roles"`
	State            string     `json:"state"` // runtimestatus assessed state
	ActiveGeneration string     `json:"active_generation,omitempty"`
	ActivatedAt      *time.Time `json:"activated_at,omitempty"`
	// AgentFilesMatch: the agent files the console reads now have the scan
	// digest the process activated (true), a different one (false: edited
	// since activation, or a rejected reload), or cannot be compared (nil).
	AgentFilesMatch *bool       `json:"agent_files_match"`
	ReloadEnabled   bool        `json:"reload_enabled"`
	ReloadRejected  bool        `json:"reload_rejected"`
	RejectedAt      *time.Time  `json:"rejected_at,omitempty"`
	RejectedCauses  []string    `json:"rejected_causes,omitempty"`
	Gateway         *ActiveFile `json:"gateway_config,omitempty"`
}

// ActiveFile compares a configuration file the process loaded with the
// file the console reads now, by sha256 of the bytes.
type ActiveFile struct {
	LoadedPath    string    `json:"loaded_path"`
	LoadedDigest  string    `json:"loaded_digest"`
	LoadedAt      time.Time `json:"loaded_at"`
	CurrentDigest string    `json:"current_digest,omitempty"`
	Matches       *bool     `json:"matches"` // nil: the console has no path for this file or cannot read it
}

// ActiveStatus says whether a use case's current file is what a running
// process loaded, proved by the policy digest the process reports.
type ActiveStatus struct {
	State              string   `json:"state"` // loaded_matches_file | loaded_differs_from_file | not_in_active_generation | unknown
	Reason             string   `json:"reason"`
	ActivePolicyDigest string   `json:"active_policy_digest,omitempty"`
	InstanceIDs        []string `json:"instance_ids,omitempty"`
}

// ConfigurationIssue is a configuration file that could not be used.
type ConfigurationIssue struct {
	Path   string `json:"path"`
	Status string `json:"status"`
	Reason string `json:"reason"`
}

// OrganizationConfig summarises the gateway file's organization policy and
// providers.
type OrganizationConfig struct {
	Availability Availability `json:"availability"`
	SourcePath   string       `json:"source_path,omitempty"`

	PIIAction         string   `json:"pii_action,omitempty"`
	ResponsePIIAction string   `json:"response_pii_action,omitempty"`
	DailyCost         float64  `json:"daily_cost,omitempty"`
	MonthlyCost       float64  `json:"monthly_cost,omitempty"`
	SessionCost       float64  `json:"session_cost,omitempty"`
	ToolPolicyAction  string   `json:"tool_policy_action,omitempty"`
	Retry             *Retry   `json:"retry,omitempty"`
	AllowedProviders  []string `json:"allowed_providers,omitempty"`
	AllowedModels     []string `json:"allowed_models,omitempty"`
	BlockedModels     []string `json:"blocked_models,omitempty"`
	AllowedTools      []string `json:"allowed_tools,omitempty"`
	ForbiddenTools    []string `json:"forbidden_tools,omitempty"`
	MaxDailyCost      float64  `json:"max_daily_cost,omitempty"`
	MaxMonthlyCost    float64  `json:"max_monthly_cost,omitempty"`
	MaxSessionCost    float64  `json:"max_session_cost,omitempty"`
	CostWebhook       bool     `json:"cost_webhook_configured"`
	// MaxProviderRetentionDays is the company's retention limit (#766):
	// absent when it sets none.
	MaxProviderRetentionDays *int `json:"max_provider_retention_days,omitempty"`

	// SemanticCache is what the cache block of the same file says about the
	// optional semantic cache, which keeps response text in cache.db
	// whatever the evidence holds: SemanticCacheOn, SemanticCacheOff (also
	// without the block: off is the default) or SemanticCacheUnknown when the
	// block cannot be read as either. It is what the file sets, not what a
	// process runs with; "" when the file itself was not read.
	SemanticCache string `json:"semantic_cache,omitempty"`

	// Unenforced names the keys the gateway config sets that Talon accepts
	// and applies on no request path, with what applies instead (#715,
	// #765): the warning of talon validate, doctor and serve. A key without
	// effect is named here and its value is not shown as a fact: log_prompts
	// true read as "prompts are stored" while the gateway stores none.
	Unenforced *UnenforcedSettings `json:"unenforced_settings,omitempty"`

	// ActionRules are the company action rules (#425, #205): name-based
	// approval rules and argument rules, as the action-policy compiler
	// normalizes them. ActionRulesError says why they are not shown.
	ActionRules      []CompanyActionRule `json:"action_rules,omitempty"`
	ActionRulesError string              `json:"action_rules_error,omitempty"`

	Providers []ProviderView `json:"providers,omitempty"`
}

// What a file says about the semantic cache (OrganizationConfig.SemanticCache).
const (
	SemanticCacheOn      = "on"
	SemanticCacheOff     = "off"
	SemanticCacheUnknown = "unknown"
)

// semanticCacheIn reads cache.enabled from the file at path, the file the
// organization view is read from: true is on; false, no key and no block are
// off, as talon serve reads them; anything else, or a file that cannot be
// read again, is unknown and is not guessed.
func semanticCacheIn(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return SemanticCacheUnknown
	}
	var root map[string]interface{}
	if err := yaml.Unmarshal(data, &root); err != nil {
		return SemanticCacheUnknown
	}
	block, set := root["cache"]
	if !set || block == nil {
		return SemanticCacheOff
	}
	m, ok := block.(map[string]interface{})
	if !ok {
		return SemanticCacheUnknown
	}
	enabled, set := m["enabled"]
	if !set {
		return SemanticCacheOff
	}
	switch on, isBool := enabled.(bool); {
	case !isBool:
		return SemanticCacheUnknown
	case on:
		return SemanticCacheOn
	default:
		return SemanticCacheOff
	}
}

// UnenforcedSettings is the gateway config's accepted-but-unenforced keys.
type UnenforcedSettings struct {
	Keys    []string `json:"keys"`
	Instead string   `json:"instead"`
}

// CompanyActionRule is one company action rule. Condition is empty for a
// name-based approval rule (it applies to every call of its actions).
type CompanyActionRule struct {
	ID             string   `json:"id"`
	Actions        []string `json:"actions"`
	Condition      string   `json:"condition,omitempty"`
	Type           string   `json:"type,omitempty"`
	Effect         string   `json:"effect"` // require_approval | deny
	ApproverGroups []string `json:"approver_groups,omitempty"`
}

// companyActionRules compiles the company layer alone with the one action
// policy compiler, so the console shows what a process would enforce.
func companyActionRules(org *gateway.OrganizationPolicy, source string) ([]CompanyActionRule, error) {
	company := org.CompanyActionPolicy(source)
	if company == nil {
		return nil, nil
	}
	ap, err := action.CompileEffectiveActionPolicy(&policy.Policy{}, company)
	if err != nil {
		return nil, err
	}
	var out []CompanyActionRule
	for _, r := range ap.Rules {
		out = append(out, CompanyActionRule{ID: r.ID, Actions: r.Actions, Effect: action.EffectRequireApproval, ApproverGroups: r.ApproverGroups})
	}
	views := ap.ArgumentRuleViews()
	for i := range views {
		r := &views[i]
		out = append(out, CompanyActionRule{ID: r.ID, Actions: r.Actions, Condition: r.Condition, Type: r.Type, Effect: r.Effect, ApproverGroups: r.ApproverGroups})
	}
	return out, nil
}

// Retry is a retry policy.
type Retry struct {
	MaxAttempts    int    `json:"max_attempts"`
	InitialBackoff string `json:"initial_backoff,omitempty"`
	MaxBackoff     string `json:"max_backoff,omitempty"`
}

// ProviderView is one configured provider without credentials.
type ProviderView struct {
	Name             string   `json:"name"`
	Enabled          bool     `json:"enabled"`
	Endpoint         string   `json:"endpoint,omitempty"` // scheme://host only
	Region           string   `json:"region,omitempty"`
	SecretName       string   `json:"secret_name,omitempty"` // vault reference, never the value
	AuthMode         string   `json:"upstream_auth_mode,omitempty"`
	AllowedModels    []string `json:"allowed_models,omitempty"`
	BlockedModels    []string `json:"blocked_models,omitempty"`
	ForbiddenTools   []string `json:"forbidden_tools,omitempty"`
	ToolPolicyAction string   `json:"tool_policy_action,omitempty"`
	Fallback         []string `json:"fallback,omitempty"` // provider[/model]
	// RetentionDays is provider_retention_days as the operator declares it
	// (#766): absent when the entry declares none, 0 when it declares 0.
	// Talon does not verify it.
	RetentionDays *int `json:"provider_retention_days,omitempty"`
}

// UseCaseConfigList is every discovered agent file.
type UseCaseConfigList struct {
	Availability Availability    `json:"availability"`
	Source       string          `json:"source,omitempty"` // agents_dir or the default policy file
	Items        []UseCaseConfig `json:"items"`
}

// UseCaseConfig summarises one agent.talon.yaml (one AI use case).
type UseCaseConfig struct {
	Name         string `json:"name"`
	TenantID     string `json:"tenant_id"`
	Description  string `json:"description,omitempty"`
	Version      string `json:"version,omitempty"`
	Enabled      bool   `json:"enabled"`
	SourcePath   string `json:"source_path"`
	PolicyDigest string `json:"policy_digest,omitempty"`
	KeySecret    string `json:"key_secret_name,omitempty"` // vault reference
	ModelTier    int    `json:"model_tier"`

	AllowedProviders []string    `json:"allowed_providers,omitempty"`
	AllowedModels    []string    `json:"allowed_models,omitempty"`
	BlockedModels    []string    `json:"blocked_models,omitempty"`
	ModelRouting     []TierRoute `json:"model_routing,omitempty"`
	Retry            *Retry      `json:"retry,omitempty"`

	CostPerRequest float64 `json:"cost_per_request,omitempty"`
	CostDaily      float64 `json:"cost_daily,omitempty"`
	CostMonthly    float64 `json:"cost_monthly,omitempty"`
	SessionMaxCost float64 `json:"session_max_cost,omitempty"`
	BudgetWebhook  bool    `json:"budget_alert_webhook_configured"`

	RequestsPerMinute    int `json:"requests_per_minute,omitempty"`
	ConcurrentExecutions int `json:"concurrent_executions,omitempty"`

	AllowedTools     []string `json:"allowed_tools,omitempty"`
	ForbiddenTools   []string `json:"forbidden_tools,omitempty"`
	ToolPolicyAction string   `json:"tool_policy_action,omitempty"`

	InputScan  bool `json:"input_scan"`
	OutputScan bool `json:"output_scan"`
	RedactPII  bool `json:"redact_pii"`
	BlockOnPII bool `json:"block_on_pii"`

	AuditLogLevel         string `json:"audit_log_level,omitempty"`
	AuditRetentionDays    int    `json:"audit_retention_days,omitempty"`
	AuditIncludePrompts   bool   `json:"audit_include_prompts"`
	AuditIncludeResponses bool   `json:"audit_include_responses"`

	// MaxProviderRetentionDays is the use case's own retention limit (#766),
	// absent when it sets none. RetentionProblem is set when the limit in
	// force, the stricter of this and the company's, leaves the use case no
	// provider entry: every gateway request is refused. RetentionFix says
	// what to change.
	MaxProviderRetentionDays *int   `json:"max_provider_retention_days,omitempty"`
	RetentionProblem         string `json:"retention_problem,omitempty"`
	RetentionFix             string `json:"retention_fix,omitempty"`

	UseCase *UseCaseRecord `json:"use_case,omitempty"`
	// Active: is this file what a running process loaded? (#538, #305)
	Active ActiveStatus `json:"active"`
}

// UseCaseRecord is the optional operating record of an agent file.
type UseCaseRecord struct {
	Purpose        string `json:"purpose,omitempty"`
	Department     string `json:"department,omitempty"`
	Criticality    string `json:"criticality,omitempty"`
	OwnerBusiness  string `json:"owner_business,omitempty"`
	OwnerTechnical string `json:"owner_technical,omitempty"`
}

// TierRoute is one model routing tier.
type TierRoute struct {
	Tier          int      `json:"tier"`
	Primary       string   `json:"primary,omitempty"`
	Fallback      string   `json:"fallback,omitempty"`
	FallbackChain []string `json:"fallback_chain,omitempty"`
	Location      string   `json:"location,omitempty"`
}

const configNote = "contents of the configuration files as they read now; not proof that a running process loaded them"

// Configuration builds the Configuration page. tenant "" lists every use case.
func (s *Service) Configuration(ctx context.Context, tenant string) *Configuration {
	now := s.now()
	out := &Configuration{
		Meta:   s.meta(tenant),
		ReadAt: now,
		EffectivePolicy: Availability{
			State: StateOK, Source: SourceConfigFiles,
			Note: "per use case: the canonical resolver's effective policy with rule provenance (talon agents show <name> --effective)",
		},
		Active: []ActiveProcessConfig{},
	}
	src := s.cfg.ConfigSources
	var gw *gateway.GatewayConfig
	out.Organization, gw = organizationView(src.GatewayConfig, now)
	var scanDigest string
	out.UseCases, out.Issues, scanDigest = useCaseConfigs(ctx, src, tenant, now, gw)
	rt := s.runtime()
	out.ActiveGeneration, out.Active = activeConfig(rt, src, scanDigest)
	for i := range out.UseCases.Items {
		out.UseCases.Items[i].Active = activeStatus(rt, out.UseCases.Items[i])
	}
	return out
}

// activeConfig reports what each current process loaded and whether the
// files on disk still match.
func activeConfig(rt Runtime, src ConfigSources, scanDigest string) (Availability, []ActiveProcessConfig) {
	out := []ActiveProcessConfig{}
	if rt.Availability.State != StateOK {
		return Availability{State: StateUnknown, Source: rt.Availability.Source, Error: rt.Availability.Error, Note: firstNonEmpty(rt.Availability.Note, "runtime records unavailable: the active generation cannot be proved")}, out
	}
	running := 0
	for i := range rt.Processes {
		p := &rt.Processes[i]
		if !p.Current {
			continue
		}
		a := ActiveProcessConfig{InstanceID: p.InstanceID, Roles: p.Roles, State: p.Assessed}
		if c := p.Catalog; c != nil {
			a.ActiveGeneration, a.ReloadEnabled, a.ReloadRejected, a.RejectedCauses = c.ActiveGeneration, c.ReloadEnabled, c.ReloadRejected, c.RejectedCauses
			t := c.ActivatedAt
			a.ActivatedAt = &t
			a.RejectedAt = c.RejectedAt
			if scanDigest != "" && c.ScanDigest != "" {
				m := scanDigest == c.ScanDigest
				a.AgentFilesMatch = &m
			}
		}
		if p.GatewayConfig != nil {
			a.Gateway = compareFile(p.GatewayConfig.Path, p.GatewayConfig.Digest, p.GatewayConfig.LoadedAt, src.GatewayConfig)
		}
		if p.Assessed == "running" {
			running++
		}
		out = append(out, a)
	}
	if running == 0 {
		return Availability{
			State: StateUnknown, Source: SourceRuntimeRecords, AsOf: rt.ReadAt,
			Note: "no data-plane process of this installation is running now: the files below are not proven active",
		}, out
	}
	return Availability{
		State: StateOK, Source: SourceRuntimeRecords, AsOf: rt.ReadAt,
		Note: "active generation as reported by each running process; compare with the files below",
	}, out
}

func compareFile(loadedPath, loadedDigest string, loadedAt time.Time, consolePath string) *ActiveFile {
	f := &ActiveFile{LoadedPath: loadedPath, LoadedDigest: loadedDigest, LoadedAt: loadedAt}
	if consolePath == "" || loadedDigest == "" {
		return f
	}
	if cur := fileDigest(consolePath); cur != "" {
		f.CurrentDigest = cur
		m := cur == loadedDigest
		f.Matches = &m
	}
	return f
}

// activeStatus: is this file what a running process loaded?
// runtimestatus.ProveLoaded is the one implementation (CLI and console).
func activeStatus(rt Runtime, u UseCaseConfig) ActiveStatus {
	l := runtimestatus.ProveLoaded(runtimestatus.View{Processes: rt.Processes}, rt.Availability.State == StateOK, u.Name, u.TenantID, u.PolicyDigest)
	return ActiveStatus(l)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// organizationView summarises the gateway file at path and returns the
// configuration it read, nil when there is none to read.
func organizationView(path string, now time.Time) (OrganizationConfig, *gateway.GatewayConfig) {
	out := OrganizationConfig{SourcePath: path}
	if path == "" {
		out.Availability = Availability{State: StateUnknown, Source: SourceNone, Note: "no gateway config is configured for this console"}
		return out, nil
	}
	gw, err := gateway.LoadGatewayConfig(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		out.Availability = Availability{State: StateEmpty, Source: SourceConfigFiles, AsOf: now, Note: "no gateway config file: agent-only installation"}
		return out, nil
	case err != nil:
		out.Availability = Availability{State: StateUnavailable, Source: SourceConfigFiles, AsOf: now, Error: err.Error()}
		return out, nil
	}
	org := gw.OrganizationPolicy
	d, c := org.Defaults, org.Constraints
	out.PIIAction, out.ResponsePIIAction = d.PIIAction, d.ResponsePIIAction
	out.DailyCost, out.MonthlyCost, out.SessionCost = d.DailyCost, d.MonthlyCost, d.SessionCost
	out.ToolPolicyAction = d.ToolPolicyAction
	if d.Retry != nil {
		out.Retry = &Retry{MaxAttempts: d.Retry.MaxAttempts, InitialBackoff: d.Retry.InitialBackoff, MaxBackoff: d.Retry.MaxBackoff}
	}
	out.AllowedProviders, out.AllowedModels, out.BlockedModels = c.AllowedProviders, c.AllowedModels, c.BlockedModels
	out.AllowedTools, out.ForbiddenTools = c.AllowedTools, c.ForbiddenTools
	out.MaxDailyCost, out.MaxMonthlyCost, out.MaxSessionCost = c.MaxDailyCost, c.MaxMonthlyCost, c.MaxSessionCost
	if u := gw.Unenforced(); u != nil {
		out.Unenforced = &UnenforcedSettings{Keys: u.Keys, Instead: u.Instead}
	}
	out.SemanticCache = semanticCacheIn(path)
	out.CostWebhook = strings.TrimSpace(org.CostWebhookURL) != ""
	if c.Egress != nil {
		out.MaxProviderRetentionDays = c.Egress.MaxProviderRetentionDays
	}
	if rules, err := companyActionRules(&org, path); err != nil {
		out.ActionRulesError = err.Error()
	} else {
		out.ActionRules = rules
	}
	names := make([]string, 0, len(gw.Providers))
	for n := range gw.Providers {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		p := gw.Providers[n]
		v := ProviderView{
			Name: n, Enabled: p.Enabled, Endpoint: endpointOnly(p.BaseURL), Region: p.Region,
			SecretName: p.SecretName, AuthMode: p.UpstreamAuthMode,
			AllowedModels: p.AllowedModels, BlockedModels: p.BlockedModels,
			ForbiddenTools: p.ForbiddenTools, ToolPolicyAction: p.ToolPolicyAction,
			RetentionDays: p.ProviderRetentionDays,
		}
		for _, f := range p.Fallback {
			target := f.Provider
			if f.Model != "" {
				target += "/" + f.Model
			}
			v.Fallback = append(v.Fallback, target)
		}
		out.Providers = append(out.Providers, v)
	}
	out.Availability = Availability{State: StateOK, Source: SourceConfigFiles, AsOf: now, Note: configNote}
	return out, gw
}

// useCaseConfigs summarises the agent files. gw is the gateway configuration
// read for this page, nil when there is none: with it, a use case whose
// retention limit leaves it no provider entry is told so (#766).
func useCaseConfigs(ctx context.Context, src ConfigSources, tenant string, now time.Time, gw *gateway.GatewayConfig) (UseCaseConfigList, []ConfigurationIssue, string) {
	out := UseCaseConfigList{Items: []UseCaseConfig{}}
	if src.AgentsDir == "" && src.DefaultPolicy == "" {
		out.Availability = Availability{State: StateUnknown, Source: SourceNone, Note: "no agent configuration source is configured for this console"}
		return out, nil, ""
	}
	scan, err := fleetview.Scan(ctx, src.AgentsDir, src.DefaultPolicy)
	if err != nil {
		out.Availability = Availability{State: StateUnavailable, Source: SourceConfigFiles, AsOf: now, Error: err.Error()}
		return out, nil, ""
	}
	out.Source = scan.Source
	var issues []ConfigurationIssue
	for _, is := range scan.Issues {
		issues = append(issues, ConfigurationIssue{Path: is.Path, Status: is.Status, Reason: is.Reason})
	}
	for i := range scan.Agents {
		a := scan.Agents[i]
		// An agent file without tenant_id belongs to tenant "default", as in
		// the fleet projection (fleetview) and enforcement.
		t := a.TenantID
		if t == "" {
			t = "default"
		}
		if tenant != "" && t != tenant {
			continue
		}
		item := useCaseConfig(a.Name, t, a.Path, a.PolicyDigest, a.Enabled, a.Policy)
		if gw != nil && a.Policy != nil {
			if reach := gw.RetentionReach(agentbridge.LoadedAgentFromPolicy(a.Policy, a.Path).Override); reach.Blocked() {
				item.RetentionProblem, item.RetentionFix = reach.Problem(), reach.Fix(src.GatewayConfig)
			}
		}
		out.Items = append(out.Items, item)
	}
	sort.Slice(out.Items, func(i, j int) bool { return out.Items[i].Name < out.Items[j].Name })
	out.Availability = Availability{State: StateOK, Source: SourceConfigFiles, AsOf: now, Note: configNote}
	if len(out.Items) == 0 {
		out.Availability.State = StateEmpty
	}
	return out, issues, scan.Digest
}

func useCaseConfig(name, tenant, path, digest string, enabled bool, p *policy.Policy) UseCaseConfig {
	v := UseCaseConfig{Name: name, TenantID: tenant, SourcePath: path, PolicyDigest: digest, Enabled: enabled}
	if p == nil {
		return v
	}
	v.Description, v.Version, v.ModelTier = p.Agent.Description, p.Agent.Version, p.Agent.ModelTier
	if p.Agent.Key != nil {
		v.KeySecret = p.Agent.Key.SecretName
	}
	if uc := p.Agent.UseCase; uc != nil {
		v.UseCase = &UseCaseRecord{Purpose: uc.Purpose, Department: uc.Department, Criticality: uc.Criticality}
		if uc.Owners != nil {
			v.UseCase.OwnerBusiness, v.UseCase.OwnerTechnical = uc.Owners.Business, uc.Owners.Technical
		}
	}
	routingView(p, &v)
	limitsView(p, &v)
	return v
}

// routingView copies providers, models, routing tiers and retries.
func routingView(p *policy.Policy, v *UseCaseConfig) {
	pol := p.Policies
	v.AllowedProviders = pol.AllowedProviders
	if pol.Models != nil {
		v.AllowedModels, v.BlockedModels = pol.Models.Allowed, pol.Models.Blocked
	}
	if mr := pol.ModelRouting; mr != nil {
		for tier, tc := range []*policy.TierConfig{mr.Tier0, mr.Tier1, mr.Tier2} {
			if tc != nil {
				v.ModelRouting = append(v.ModelRouting, TierRoute{Tier: tier, Primary: tc.Primary, Fallback: tc.Fallback, FallbackChain: tc.FallbackChain, Location: tc.Location})
			}
		}
	}
	if r := pol.Retries; r != nil {
		v.Retry = &Retry{MaxAttempts: r.MaxAttempts, InitialBackoff: r.InitialBackoff, MaxBackoff: r.MaxBackoff}
	}
	if e := pol.Egress; e != nil {
		v.MaxProviderRetentionDays = e.MaxProviderRetentionDays
	}
}

// limitsView copies cost, session and rate limits, tools, data and audit settings.
func limitsView(p *policy.Policy, v *UseCaseConfig) {
	pol := p.Policies
	if cl := pol.CostLimits; cl != nil {
		v.CostPerRequest, v.CostDaily, v.CostMonthly = cl.PerRequest, cl.Daily, cl.Monthly
		v.BudgetWebhook = strings.TrimSpace(cl.BudgetAlertWebhook) != ""
	}
	if sl := pol.SessionLimits; sl != nil {
		v.SessionMaxCost = sl.MaxCost
	}
	if rl := pol.RateLimits; rl != nil {
		v.RequestsPerMinute, v.ConcurrentExecutions = rl.RequestsPerMinute, rl.ConcurrentExecutions
	}
	if c := p.Capabilities; c != nil {
		v.AllowedTools, v.ForbiddenTools, v.ToolPolicyAction = c.AllowedTools, c.ForbiddenTools, c.ToolPolicyAction
	}
	if dc := pol.DataClassification; dc != nil {
		v.InputScan, v.OutputScan, v.RedactPII, v.BlockOnPII = dc.InputScan, dc.OutputScan, dc.RedactPII, dc.BlockOnPII
	}
	if a := p.Audit; a != nil {
		v.AuditLogLevel, v.AuditRetentionDays = a.LogLevel, a.RetentionDays
		v.AuditIncludePrompts, v.AuditIncludeResponses = a.IncludePrompts, a.IncludeResponses
	}
}

// endpointOnly reduces a configured URL to scheme://host[:port]: user-info,
// path, query and fragment can carry credentials or tokens and are dropped.
func endpointOnly(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "(not a URL)"
	}
	return u.Scheme + "://" + u.Host
}
