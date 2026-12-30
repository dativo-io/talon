// Package effective builds the effective-policy report for one AI use case
// (#305): the CLI (`talon agents show <name> --effective`) and the console
// (`GET /console/v1/use-cases/{name}/effective-policy`) print this one
// projection. It keeps four facts apart and never substitutes one for
// another:
//
//  1. current files: what the agent and gateway files say now;
//  2. loaded: whether a running process proves it loaded the current agent
//     file (runtimestatus.ProveLoaded) — otherwise unknown;
//  3. effective: the policy the canonical resolver
//     (gateway.ExplainEffectivePolicy over gateway.ResolveEffectivePolicy)
//     compiles from the current files, with each selected rule's winning
//     layer (governed MCP tools are action definitions: the action
//     boundary below covers them, #431);
//  4. last decision: the newest request-decision record of the use case at
//     an interception boundary (never an operator event), with the policy
//     identity it recorded, compared to the current files only by recorded
//     digests — never assumed to have run under the current file;
//  5. connection and verification (traffic.go): per boundary, the newest
//     record, whether it establishes the use case's own credential, and
//     whether its recorded policy equals what the current files compile to.
package effective

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/dativo-io/talon/internal/action"
	"github.com/dativo-io/talon/internal/agentbridge"
	"github.com/dativo-io/talon/internal/agentcatalog"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/fleetview"
	"github.com/dativo-io/talon/internal/gateway"
	"github.com/dativo-io/talon/internal/policy"
	"github.com/dativo-io/talon/internal/runtimestatus"
)

// ErrUnknownUseCase is returned when no agent file defines the use case.
var ErrUnknownUseCase = errors.New("unknown AI use case")

// Inputs are the files and stores the report reads.
type Inputs struct {
	AgentsDir     string
	DefaultPolicy string
	GatewayConfig string
	Name          string
	Tenant        string // "" = the agent file's tenant
	Evidence      *evidence.Store
	// Runtime is the assessed runtime view of this installation; nil when the
	// caller has none (the "loaded" layer is then unknown).
	Runtime         *runtimestatus.View
	RuntimeReadable bool
	// SecretsDB is the path of the installation's vault file. It is read
	// for METADATA only, through a read-only connection and without a
	// decryption key: when the use case's key was last written and how many
	// values ever existed under its name. "" = not given (which credential
	// observed traffic used is then reported as unknown).
	SecretsDB string
	// Shared, when set, is ReadShared's result for AgentsDir, DefaultPolicy
	// and GatewayConfig: Build then reads neither the agent files nor the
	// gateway config again. nil reads them for this report.
	Shared *Shared
	Now    time.Time
}

// Shared is what every report of one installation reads alike: one scan of
// the agent files and one read of the gateway config. A caller that builds
// the reports of several use cases at once (the console's use-case list,
// #575) reads them once and passes the result in Inputs.Shared, so N reports
// cost one directory scan and one config read plus each use case's own
// bounded evidence and vault lookups, never N scans. Build only reads it.
type Shared struct {
	scan      *agentcatalog.ScanResult
	gateway   *File
	baseline  gateway.OrganizationPolicy
	providers map[string]gateway.ProviderConfig
}

// ReadShared scans the agent configuration (agentsDir, else the
// defaultPolicy file) and reads the gateway config. Its error is the scan's:
// without agent files no report can be built. A gateway config that is
// missing or invalid is not an error; each report states it.
func ReadShared(ctx context.Context, agentsDir, defaultPolicy, gatewayConfig string) (*Shared, error) {
	scan, err := fleetview.Scan(ctx, agentsDir, defaultPolicy)
	if err != nil {
		return nil, err
	}
	return SharedFromScan(scan, gatewayConfig), nil
}

// SharedFromScan is ReadShared over a scan the caller already holds (the one
// its fleet rows were projected from, fleetview.Result.Scan): the reports
// then describe exactly the files the rows do, and the files are not scanned
// again. The gateway config is read here.
func SharedFromScan(scan *agentcatalog.ScanResult, gatewayConfig string) *Shared {
	sh := &Shared{scan: scan}
	sh.gateway, sh.baseline, sh.providers = readGatewayConfig(gatewayConfig)
	return sh
}

// Report is the effective-policy report.
type Report struct {
	UseCase      string               `json:"use_case"`
	TenantID     string               `json:"tenant_id"`
	GeneratedAt  time.Time            `json:"generated_at"`
	CurrentFiles CurrentFiles         `json:"current_files"`
	Loaded       runtimestatus.Loaded `json:"loaded"`
	Effective    Effective            `json:"effective"`
	// ActionBoundary is the effective ACTION policy (#425, #205): present
	// when the use case declares actions or action approvals. Additive.
	ActionBoundary *ActionBoundary `json:"action_boundary,omitempty"`
	// LastDecision is the newest record of an authenticated request at an
	// interception boundary. Operator and configuration events (a
	// registration, enable/disable, a reload) are not decisions and are
	// never selected (#472).
	LastDecision *LastDecision `json:"last_decision,omitempty"`
	// Verification: configured state, observed authenticated traffic per
	// boundary and whether it was evaluated under the expected policy
	// (#472). Additive.
	Verification *Verification `json:"verification,omitempty"`
	Notes        []string      `json:"notes,omitempty"`
}

// CurrentFiles are the files as they read now.
type CurrentFiles struct {
	AgentFile     string `json:"agent_file"`
	PolicyDigest  string `json:"policy_digest"`
	GatewayConfig *File  `json:"gateway_config,omitempty"`
}

// File is one configuration file: present, its digest, or why not.
type File struct {
	Path    string `json:"path"`
	Present bool   `json:"present"`
	Digest  string `json:"digest,omitempty"`
	Error   string `json:"error,omitempty"`
}

// Effective is the compiled policy of the current files.
type Effective struct {
	// Basis says what the values are computed from and whether they are
	// proven active (only when Loaded is loaded_matches_file).
	Basis        string `json:"basis"`
	ProvenActive bool   `json:"proven_active"`
	// Proof is the gateway boundary's proof: a running gateway loaded the
	// current agent file and the current gateway config (#555 review).
	Proof           runtimestatus.Loaded `json:"proof"`
	BaselinePresent bool                 `json:"organization_baseline_present"`

	DailyCap          float64  `json:"daily_cap,omitempty"`
	MonthlyCap        float64  `json:"monthly_cap,omitempty"`
	SessionCap        float64  `json:"session_cap,omitempty"`
	PIIAction         string   `json:"pii_action,omitempty"`
	ResponsePIIAction string   `json:"response_pii_action,omitempty"`
	AllowedModels     []string `json:"allowed_models,omitempty"`
	OrgAllowedModels  []string `json:"organization_allowed_models,omitempty"`
	AllowedProviders  []string `json:"allowed_providers,omitempty"`
	ForbiddenTools    []string `json:"forbidden_tools,omitempty"`
	ToolPolicyAction  string   `json:"tool_policy_action,omitempty"`

	Rules     []gateway.RuleProvenance `json:"rules"`
	Providers []ProviderEffective      `json:"providers,omitempty"`
}

// ProviderEffective is the effective policy toward one configured provider:
// its own constraints and the digest the gateway would sign for it.
type ProviderEffective struct {
	Name            string   `json:"name"`
	Enabled         bool     `json:"enabled"`
	EffectiveDigest string   `json:"effective_digest"`
	ForbiddenTools  []string `json:"forbidden_tools,omitempty"`
	AllowedModels   []string `json:"allowed_models,omitempty"`
	BlockedModels   []string `json:"blocked_models,omitempty"`
	// APIFamily is the wire format the gateway speaks to the entry
	// (gateway.APIFamilyOf): "openai" or "anthropic". It is a fact of the
	// entry, not policy, and no part of the report's JSON: `talon agents
	// add` reads it to print the address an SDK of that family takes (#763).
	APIFamily string `json:"-"`
}

// LastDecision points at the newest evidence record of the use case.
type LastDecision struct {
	EvidenceID        string           `json:"evidence_id"`
	Timestamp         time.Time        `json:"timestamp"`
	InvocationType    string           `json:"invocation_type"`
	SessionID         string           `json:"session_id,omitempty"`
	Outcome           evidence.Outcome `json:"outcome"`
	PrimaryCode       string           `json:"primary_explanation_code,omitempty"`
	PrimaryReason     string           `json:"primary_explanation_reason,omitempty"`
	RecordedAgent     string           `json:"recorded_agent_policy_digest,omitempty"`
	RecordedEffective string           `json:"recorded_effective_digest,omitempty"`
	// Verification is the record's signature check for this read: valid |
	// invalid. An invalid record is still pointed at, but nothing on it is
	// compared or presented as authenticated (#555 review).
	Verification string `json:"verification"`
	// AgentFile: same | different | not_recorded | unverified — the recorded
	// agent policy digest against the current file's.
	AgentFile string `json:"agent_file"`
	// EffectivePolicy: matches_current:<provider> | differs_from_current |
	// not_recorded | unverified — the recorded effective digest against the current
	// effective policy toward each configured provider.
	EffectivePolicy string `json:"effective_policy"`
	Note            string `json:"note"`
}

// findAgent returns the named use case of the scanned agent files in the
// requested tenant ("" = its own tenant). Agent names are unique per
// installation: the catalog rejects every file of a duplicated name (#267),
// so at most one match exists, and a duplicated name is reported as such
// rather than as unknown.
func findAgent(scan *agentcatalog.ScanResult, in Inputs) (agent *policy.Policy, path, digest, tenant string, err error) {
	var names []string
	for i := range scan.Agents {
		a := scan.Agents[i]
		names = append(names, a.Name)
		t := a.TenantID
		if t == "" {
			t = "default"
		}
		if agent == nil && a.Name == in.Name && (in.Tenant == "" || in.Tenant == t) {
			agent, path, digest, tenant = a.Policy, a.Path, a.PolicyDigest, t
		}
	}
	if agent != nil {
		return agent, path, digest, tenant, nil
	}
	var dups []string
	for _, is := range scan.Issues {
		if is.Agent == in.Name && is.Status == agentcatalog.IssueDuplicateName {
			dups = append(dups, is.Path)
		}
	}
	if len(dups) > 0 {
		sort.Strings(dups)
		return nil, "", "", "", fmt.Errorf("%w %q: it is defined in more than one file (%s); agent names are unique per installation, so none of them is loaded", ErrUnknownUseCase, in.Name, strings.Join(dups, ", "))
	}
	sort.Strings(names)
	return nil, "", "", "", fmt.Errorf("%w %q: defined use cases: %s", ErrUnknownUseCase, in.Name, strings.Join(names, ", "))
}

// Build assembles the report.
func Build(ctx context.Context, in Inputs) (*Report, error) {
	now := in.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	sh := in.Shared
	if sh == nil {
		var err error
		if sh, err = ReadShared(ctx, in.AgentsDir, in.DefaultPolicy, in.GatewayConfig); err != nil {
			return nil, err
		}
	}
	agent, path, digest, tenant, err := findAgent(sh.scan, in)
	if err != nil {
		return nil, err
	}
	r := &Report{UseCase: in.Name, TenantID: tenant, GeneratedAt: now, CurrentFiles: CurrentFiles{AgentFile: path, PolicyDigest: digest}}

	// 2. loaded
	if in.Runtime != nil {
		r.Loaded = runtimestatus.ProveLoaded(*in.Runtime, in.RuntimeReadable, in.Name, tenant, digest)
	} else {
		r.Loaded = runtimestatus.Loaded{State: runtimestatus.LoadedUnknown, Reason: "no runtime records were read: whether this file is loaded cannot be proved"}
	}

	// 3. effective (gateway layers)
	baseline, providers := sh.baseline, sh.providers
	if sh.gateway != nil {
		f := *sh.gateway // each report owns its copy
		r.CurrentFiles.GatewayConfig = &f
	}
	override := agentbridge.LoadedAgentFromPolicy(agent, path).Override
	eff, rules := gateway.ExplainEffectivePolicy(baseline, gateway.ProviderConfig{}, "", override)
	rules = noteProviderModelLists(rules, providers)
	r.Effective = Effective{
		BaselinePresent:   r.CurrentFiles.GatewayConfig != nil && r.CurrentFiles.GatewayConfig.Present && r.CurrentFiles.GatewayConfig.Error == "",
		DailyCap:          eff.BindingDailyCap(),
		MonthlyCap:        eff.BindingMonthlyCap(),
		SessionCap:        eff.BindingSessionCap(),
		PIIAction:         eff.PIIAction,
		ResponsePIIAction: eff.ResponsePIIAction,
		AllowedModels:     eff.AllowedModels,
		OrgAllowedModels:  eff.OrgAllowedModels,
		AllowedProviders:  eff.AllowedProviders,
		ForbiddenTools:    eff.ForbiddenTools,
		ToolPolicyAction:  eff.ToolPolicyAction,
		Rules:             rules,
	}
	for _, name := range sortedKeys(providers) {
		p := providers[name]
		r.Effective.Providers = append(r.Effective.Providers, ProviderEffective{
			Name: name, Enabled: p.Enabled, EffectiveDigest: gateway.EffectivePolicyDigest(baseline, p, override),
			ForbiddenTools: p.ForbiddenTools, AllowedModels: p.AllowedModels, BlockedModels: p.BlockedModels,
			APIFamily: gateway.APIFamilyOf(name, p),
		})
	}
	gwDigest := ""
	if f := r.CurrentFiles.GatewayConfig; f != nil && f.Present {
		gwDigest = f.Digest
	}
	r.Effective.Proof = proveBoundary(in, func(v runtimestatus.View) runtimestatus.Loaded {
		return runtimestatus.ProveGateway(v, in.RuntimeReadable, in.Name, tenant, digest, gwDigest)
	})
	r.Effective.ProvenActive = r.Effective.Proof.State == runtimestatus.BoundaryProven

	// 3a. Action Gateway boundary: its own proof, over every running serve.
	r.ActionBoundary = actionBoundary(agent, baseline, r.CurrentFiles.GatewayConfig, proveBoundary(in, func(v runtimestatus.View) runtimestatus.Loaded {
		return runtimestatus.ProveActionPolicy(v, in.RuntimeReadable, in.Name, tenant, digest, gwDigest)
	}))
	switch {
	case r.Effective.ProvenActive:
		r.Effective.Basis = "compiled by gateway.ResolveEffectivePolicy from the current files; every running gateway loaded this agent file and this gateway config"
	default:
		r.Effective.Basis = "compiled by gateway.ResolveEffectivePolicy from the current files; not proven to be what a running gateway enforces (" + r.Effective.Proof.Reason + ")"
	}
	if !r.Effective.BaselinePresent {
		r.Notes = append(r.Notes, "no organization baseline was read (no or invalid gateway config): the effective values are the use case's own")
	}

	r.observe(ctx, in, verificationInputs{
		store: in.Evidence, tenant: tenant, name: in.Name, agent: agent, digest: digest,
		providers: r.Effective.Providers, action: r.ActionBoundary, loaded: r.Loaded, gatewayProof: r.Effective.Proof, gatewayConfig: r.CurrentFiles.GatewayConfig,
		secretsDB: in.SecretsDB, runtime: in.Runtime, runtimeReadable: in.RuntimeReadable,
	})
	return r, nil
}

// ActionBoundary is the effective action policy of the Action Gateway for
// one use case: the company policy composed with the use case's own, as the
// one compiler (action.CompileEffectiveActionPolicy) produces it. A rule's
// Source is the layer that declared it. With argument rules, an action's
// verdict is only the baseline (decision_basis "arguments"): a call can be
// stricter, never looser.
type ActionBoundary struct {
	Basis string `json:"basis"`
	// ProvenActive is true only when Proof is proven: every running talon
	// serve (each serves the Action Gateway) reports this agent file in its
	// active generation AND the gateway config it read the company action
	// policy from (runtimestatus.ProveActionPolicy). It is not the LLM
	// gateway's proof.
	ProvenActive bool                 `json:"proven_active"`
	Proof        runtimestatus.Loaded `json:"proof"`
	// PolicyDigest is the approval-relevant digest approvals are bound to.
	PolicyDigest   string   `json:"policy_digest,omitempty"`
	ExpiresAfter   string   `json:"approval_expires_after,omitempty"`
	ForbiddenTools []string `json:"forbidden_actions,omitempty"`
	// Actions are the actions the agent file defines itself, by name.
	// Actions discovered from MCP sources are not listed (no discovery is
	// run for this report); the rules below still apply to them.
	Actions []action.DecisionView `json:"actions"`
	// ApprovalRules and ArgumentRules are every rule of both layers.
	ApprovalRules []ActionApprovalRule `json:"approval_rules,omitempty"`
	ArgumentRules []ActionArgumentRule `json:"argument_rules,omitempty"`
	Error         string               `json:"error,omitempty"`
	Notes         []string             `json:"notes,omitempty"`
}

// ActionApprovalRule is one name-based approval rule with its action patterns.
type ActionApprovalRule struct {
	action.ApprovalRuleView
	Actions []string `json:"actions"`
}

// ActionArgumentRule is one argument rule with its action patterns.
type ActionArgumentRule struct {
	action.ArgumentRuleView
	Actions []string `json:"actions"`
}

func actionBoundary(agent *policy.Policy, baseline gateway.OrganizationPolicy, gwFile *File, proof runtimestatus.Loaded) *ActionBoundary {
	declaresActions := agent.Actions != nil && (len(agent.Actions.Definitions) > 0 || len(agent.Actions.Sources) > 0)
	if !declaresActions && agent.Policies.Approvals == nil {
		return nil
	}
	b := &ActionBoundary{Actions: []action.DecisionView{}, Proof: proof, ProvenActive: proof.State == runtimestatus.BoundaryProven}
	source := ""
	if gwFile != nil {
		source = gwFile.Path
		if gwFile.Error != "" {
			// Never show the use case's own rules as the effective policy
			// when the company layer could not be read.
			b.Error, b.ProvenActive = "the gateway config cannot be loaded, so the company action policy is unknown: "+gwFile.Error, false
			b.Proof = runtimestatus.Loaded{State: runtimestatus.BoundaryUnknown, Reason: "the gateway config cannot be loaded, so no action policy is shown or proved"}
			b.Basis = "not compiled: the company layer of the action policy is unreadable"
			return b
		}
	}
	ap, err := action.CompileEffectiveActionPolicy(agent, baseline.CompanyActionPolicy(source))
	if err != nil {
		b.Error, b.ProvenActive = err.Error(), false
		b.Proof = runtimestatus.Loaded{State: runtimestatus.BoundaryUnknown, Reason: "the action policy does not compile from the current files, so there is nothing to compare a running process with"}
		b.Basis = "the effective action policy does not compile from the current files; a process started from them refuses to start"
		return b
	}
	if cerr := checkAgainstDeclaredCatalog(agent, ap); cerr != nil {
		b.Error, b.ProvenActive = cerr.Error(), false
		b.Proof = runtimestatus.Loaded{State: runtimestatus.BoundaryUnknown, Reason: "the action policy is refused at load from the current files, so there is nothing to compare a running process with"}
		b.Basis = "the effective action policy is refused at load from the current files; a process started from them refuses to start"
		return b
	}
	if b.ProvenActive {
		b.Basis = "compiled by action.CompileEffectiveActionPolicy from the current files; " + proof.Reason
	} else {
		b.Basis = "compiled by action.CompileEffectiveActionPolicy from the current files; not proven to be what a running process enforces (" + proof.Reason + ")"
	}
	describeActionPolicy(b, agent, ap)
	return b
}

// describeActionPolicy fills the boundary from the compiled policy.
func describeActionPolicy(b *ActionBoundary, agent *policy.Policy, ap *action.ApprovalPolicy) {
	b.PolicyDigest, b.ForbiddenTools = ap.Digest, ap.ForbiddenTools
	if ap.ExpiresAfter > 0 {
		b.ExpiresAfter = ap.ExpiresAfter.String()
	}
	if agent.Actions != nil {
		for _, name := range sortedKeys(agent.Actions.Definitions) {
			b.Actions = append(b.Actions, ap.Decision(name))
		}
		if len(agent.Actions.Sources) > 0 {
			b.Notes = append(b.Notes, "actions discovered from MCP sources are not listed here (talon actions list runs the discovery); the rules apply to them by name")
		}
	}
	for _, r := range ap.Rules {
		b.ApprovalRules = append(b.ApprovalRules, ActionApprovalRule{
			ApprovalRuleView: action.ApprovalRuleView{ID: r.ID, Source: r.Source, ApproverGroups: r.ApproverGroups}, Actions: r.Actions,
		})
	}
	views := ap.ArgumentRuleViews()
	for i := range views {
		b.ArgumentRules = append(b.ArgumentRules, ActionArgumentRule{ArgumentRuleView: views[i].ArgumentRuleView, Actions: views[i].Actions})
	}
}

// checkAgainstDeclaredCatalog resolves the argument rules against the
// declared catalog exactly as `talon validate` and `talon serve` do: a rule
// that could not be evaluated truthfully is refused at load, so it is never
// shown as the effective policy. Definitions discovered from MCP sources are
// not read here (no I/O); serve checks them when it builds the generation.
func checkAgainstDeclaredCatalog(agent *policy.Policy, ap *action.ApprovalPolicy) error {
	if agent.Actions == nil || len(agent.Actions.Definitions) == 0 {
		return nil
	}
	cat, err := action.CompileCatalog(agent.Actions, nil)
	if err != nil {
		var undiscovered *action.SourceNotDiscoveredError
		if errors.As(err, &undiscovered) {
			return nil
		}
		return fmt.Errorf("action catalog: %w", err)
	}
	return ap.ValidateAgainstCatalog(cat)
}

// proveBoundary runs a boundary proof over the caller's runtime view; with
// no view at all nothing can be proved.
func proveBoundary(in Inputs, prove func(runtimestatus.View) runtimestatus.Loaded) runtimestatus.Loaded {
	if in.Runtime == nil {
		return runtimestatus.Loaded{State: runtimestatus.BoundaryUnknown, Reason: "no runtime records were read: what a running process enforces cannot be proved"}
	}
	return prove(*in.Runtime)
}

// readGatewayConfig reads the gateway config at path: the file as reported
// (nil when no path is given), its organization policy and its providers
// (zero when the file is missing or invalid).
func readGatewayConfig(path string) (file *File, baseline gateway.OrganizationPolicy, providers map[string]gateway.ProviderConfig) {
	if path == "" {
		return nil, gateway.OrganizationPolicy{}, nil
	}
	// One read: the digest shown and compared with the runtime's is of the
	// bytes the organization policy below was parsed from.
	gw, digest, err := gateway.LoadGatewayConfigWithDigest(path)
	f := &File{Path: path, Digest: digest}
	switch {
	case errors.Is(err, os.ErrNotExist):
		return f, gateway.OrganizationPolicy{}, nil
	case err != nil:
		f.Present, f.Error = true, err.Error()
		return f, gateway.OrganizationPolicy{}, nil
	}
	f.Present = true
	return f, gw.OrganizationPolicy, gw.Providers
}

// noteProviderModelLists keeps the model explanations true when an enabled
// provider has model lists of its own. The rules are explained without a
// provider (the use case's policy is one for all of them), so a provider's
// allowed_models or blocked_models never reached them: the report said
// "provider allowed_models: unset" and "no layer restricts models" while
// requests to that provider were refused for a model outside its lists.
//
// Each rule's provider layer now names every enabled provider's own list, a
// blocked_models rule exists when only a provider blocks models, and no
// winner claims that nothing restricts models. The effective values stay the
// resolver's: what every provider applies (organization and use case); a
// provider's own list applies to that provider in addition, as the
// precedence says. Provider names are kept out of the winner text, which the
// console humanizes.
func noteProviderModelLists(rules []gateway.RuleProvenance, providers map[string]gateway.ProviderConfig) []gateway.RuleProvenance {
	allowed := providerModelLists(providers, func(p gateway.ProviderConfig) []string { return p.AllowedModels })
	blocked := providerModelLists(providers, func(p gateway.ProviderConfig) []string { return p.BlockedModels })
	if allowed == "" && blocked == "" {
		return rules
	}
	if blocked != "" && !hasRule(rules, "blocked_models") {
		rules = append(rules, gateway.RuleProvenance{
			Rule: "blocked_models", Winner: providerOwnListWinner,
			Candidates: []gateway.RuleCandidate{
				{Source: gateway.SourceOrgConstraints, Field: "constraints.blocked_models"},
				{Source: gateway.SourceProvider, Field: "blocked_models"},
				{Source: gateway.SourceUseCase, Field: "policies.models.blocked"},
			},
		})
	}
	for i := range rules {
		switch r := &rules[i]; r.Rule {
		case "allowed_models":
			setProviderCandidate(r, allowed)
			r.Winner = allowedModelsWinner(r.Winner, allowed, blocked)
		case "blocked_models":
			setProviderCandidate(r, blocked)
			r.Precedence = "a model on the organization's or the use case's list is refused for every provider; a provider's own list is refused for that provider in addition"
		}
	}
	return rules
}

const providerOwnListWinner = "none at the organization or the use case; a provider's own list applies to that provider (provider layer)"

// providerModelLists is every enabled provider's list, "name: a, b; name2: c".
func providerModelLists(providers map[string]gateway.ProviderConfig, pick func(gateway.ProviderConfig) []string) string {
	var parts []string
	for _, name := range sortedKeys(providers) {
		if p := providers[name]; p.Enabled && len(pick(p)) > 0 {
			parts = append(parts, name+": "+strings.Join(pick(p), ", "))
		}
	}
	return strings.Join(parts, "; ")
}

func hasRule(rules []gateway.RuleProvenance, name string) bool {
	for i := range rules {
		if rules[i].Rule == name {
			return true
		}
	}
	return false
}

// setProviderCandidate puts the providers' own lists on the rule's provider layer.
func setProviderCandidate(r *gateway.RuleProvenance, lists string) {
	if lists == "" {
		return
	}
	for j := range r.Candidates {
		if c := &r.Candidates[j]; strings.HasPrefix(c.Source, gateway.SourceProvider) && c.Field == r.Rule {
			c.Value, c.Applied = lists, true
		}
	}
}

// allowedModelsWinner never leaves "no layer restricts models" standing while
// a provider's own list restricts them.
func allowedModelsWinner(winner, allowed, blocked string) string {
	if !strings.HasPrefix(winner, "none:") {
		return winner
	}
	blockApplies := blocked != "" || strings.Contains(winner, "blocked_models applies")
	switch {
	case allowed != "" && blockApplies:
		return providerOwnListWinner + "; blocked_models applies"
	case allowed != "":
		return providerOwnListWinner
	default: // only block lists, here a provider's
		return "none: no layer lists allowed models (blocked_models applies)"
	}
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
