// Package gateway implements the LLM API Gateway — a provider-compatible
// reverse proxy that adds PII scanning, policy enforcement, cost governance,
// and immutable audit trails.
package gateway

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/dativo-io/talon/internal/action"
	"github.com/dativo-io/talon/internal/policy"
)

// GatewayConfig is the top-level gateway configuration from talon.config.yaml
// (infrastructure config, owned by DevOps/platform team). Traffic identity is
// NOT configured here: agents are defined in agent.talon.yaml files and
// resolved through the IdentityRegistry (#266).
//
//revive:disable-next-line:exported
type GatewayConfig struct {
	Enabled      bool                      `yaml:"enabled" json:"enabled"`
	ListenPrefix string                    `yaml:"listen_prefix" json:"listen_prefix"`
	Providers    map[string]ProviderConfig `yaml:"providers" json:"providers"`
	// OrganizationPolicy is the organization baseline — the shared policy
	// every agent inherits before its one explicit override applies.
	OrganizationPolicy  OrganizationPolicy         `yaml:"organization_policy" json:"organization_policy"`
	ResponseScanning    ResponseScanningConfig     `yaml:"response_scanning" json:"response_scanning"`
	RateLimits          RateLimitsConfig           `yaml:"rate_limits" json:"rate_limits"`
	Timeouts            TimeoutsConfig             `yaml:"timeouts" json:"timeouts"`
	NetworkInterception *NetworkInterceptionConfig `yaml:"network_interception,omitempty" json:"network_interception,omitempty"`
	// OpenShell configures the delegated model-governance boundary for an
	// NVIDIA OpenShell deployment (#482): Talon serves OpenShell's
	// supervisor-middleware gRPC contract and decides model requests the
	// sandbox supervisor admits, before OpenShell injects the provider
	// credential. Off when absent.
	OpenShell *OpenShellConfig `yaml:"openshell,omitempty" json:"openshell,omitempty"`
	// QuickstartUnsafeListen marks that the serving process bound the
	// OpenAI-compatible quickstart facade to a non-loopback address with
	// --unsafe-listen. Set by QuickstartConfig only; never populated from YAML.
	// The gateway uses this at evidence time to annotate requests with
	// quickstart_unsafe_listen without relying on process-wide environment state.
	QuickstartUnsafeListen bool `yaml:"-" json:"-"`
	// UpstreamTransport when set wraps the gateway upstream HTTP client (air-gap egress guard).
	UpstreamTransport http.RoundTripper `yaml:"-" json:"-"`
	// EffectiveSovereigntyMode is set at runtime by serve from operator config (not YAML).
	EffectiveSovereigntyMode string `yaml:"-" json:"-"`

	// quickstartProfile marks a config built in-process for --proxy-quickstart
	// (see QuickstartConfig / EnableQuickstartProfile). Only that profile may
	// use upstream_auth_mode client_bearer: in a normal gateway the presented
	// bearer is a TALON AGENT KEY, and client_bearer would forward it verbatim
	// to the upstream provider (#266 review). Unexported and untagged —
	// structurally impossible to set from YAML.
	quickstartProfile bool

	// unenforced is the warning for accepted-but-unenforced keys present in
	// the gateway block this config was parsed from (#715); nil when none is.
	unenforced *policy.Unenforced
}

// EnableQuickstartProfile marks this config as the in-process quickstart
// profile, unlocking upstream_auth_mode client_bearer in Validate. Callers:
// QuickstartConfig and the quickstart facade tests — never YAML-loaded configs.
func (c *GatewayConfig) EnableQuickstartProfile() { c.quickstartProfile = true }

// Unenforced returns the warning for the accepted-but-unenforced keys the
// gateway block sets, or nil: response_scanning and network_interception
// (#715), and the organization policy's log_prompts, log_responses and
// log_response_preview_chars (#765). Detected by the key's presence in the
// YAML, not its value: nothing reads any of them, so
// `response_scanning: {enabled: false}` is as inert as `enabled: true`, and
// `log_prompts: false` changes as little as `log_prompts: true`.
func (c *GatewayConfig) Unenforced() *policy.Unenforced { return c.unenforced }

// unenforcedLoggingKeys are the organization policy's prompt-logging keys.
// Nothing reads them. What they suggest they control is decided elsewhere:
// gateway evidence holds no prompt or response text, the optional semantic
// cache (the file's top-level cache block) keeps response text in cache.db
// when it is on, and a native run stores its prompt with
// audit.include_prompts. The warning says all three and no more: this
// function sees the gateway block only, so it cannot say whether the cache
// is on.
var unenforcedLoggingKeys = []string{"log_prompts", "log_responses", "log_response_preview_chars"}

// unenforcedGatewayKeys builds the warning from the raw gateway block.
func unenforcedGatewayKeys(gatewayRaw map[string]interface{}) *policy.Unenforced {
	var keys, instead, sections []string
	if _, ok := gatewayRaw["response_scanning"]; ok {
		keys = append(keys, "gateway.response_scanning")
		instead = append(instead, "response PII handling is gateway.organization_policy.defaults.response_pii_action")
	}
	if _, ok := gatewayRaw["network_interception"]; ok {
		keys = append(keys, "gateway.network_interception")
		instead = append(instead, "Talon intercepts no DNS or TLS traffic, so a client is governed only when it is configured with Talon's URL")
	}
	if len(keys) > 0 {
		sections = append(sections, "§6")
	}
	if org, ok := gatewayRaw["organization_policy"].(map[string]interface{}); ok {
		logging := false
		for _, k := range unenforcedLoggingKeys {
			if _, set := org[k]; set {
				keys, logging = append(keys, "gateway.organization_policy."+k), true
			}
		}
		if logging {
			instead = append(instead, "gateway evidence holds no prompt or response text, whatever these keys say; the optional semantic cache (cache.enabled) can store response text; a native run stores its prompt only with audit.include_prompts in the agent file")
			sections = append(sections, "§2")
		}
	}
	if len(keys) == 0 {
		return nil
	}
	return &policy.Unenforced{Keys: keys, Instead: strings.Join(instead, "; "), Limitation: strings.Join(sections, " and ")}
}

// ProviderConfig holds per-provider gateway settings.
type ProviderConfig struct {
	Enabled    bool   `yaml:"enabled" json:"enabled"`
	SecretName string `yaml:"secret_name,omitempty" json:"secret_name,omitempty"`
	// UpstreamAuthMode controls how Talon authenticates to the upstream provider.
	// "secret" (default) reads provider credentials from Talon's secret store.
	// "client_bearer" forwards the agent bearer token upstream and is intended
	// for proxy quickstart mode only.
	UpstreamAuthMode string `yaml:"upstream_auth_mode,omitempty" json:"upstream_auth_mode,omitempty"` // secret | client_bearer
	BaseURL          string `yaml:"base_url" json:"base_url"`
	// Region is the jurisdiction of the upstream endpoint ("EU", "US",
	// "LOCAL", ...) recorded in data-flow evidence. When empty, Talon falls
	// back to registered provider metadata, then "unknown" — never a guess.
	Region           string   `yaml:"region,omitempty" json:"region,omitempty"`
	AllowedModels    []string `yaml:"allowed_models,omitempty" json:"allowed_models,omitempty"`
	BlockedModels    []string `yaml:"blocked_models,omitempty" json:"blocked_models,omitempty"`
	ForbiddenTools   []string `yaml:"forbidden_tools,omitempty" json:"forbidden_tools,omitempty"`
	ToolPolicyAction string   `yaml:"tool_policy_action,omitempty" json:"tool_policy_action,omitempty"` // filter | block
	// ProviderRetentionDays is how many days the provider keeps the data of a
	// request sent to this entry, as the operator declares it (#766). nil is
	// "not declared", which is not 0: an entry that declares nothing
	// satisfies no max_provider_retention_days limit. Talon never takes it
	// from the provider's name, model or API family and cannot check it
	// against the provider's settings.
	ProviderRetentionDays *int `yaml:"provider_retention_days,omitempty" json:"provider_retention_days,omitempty"`
	// APIFamily declares the provider's wire format: "openai" or "anthropic".
	// Used for fallback-chain validation and upstream auth conventions
	// (x-api-key + anthropic-version vs Authorization: Bearer). When empty it
	// defaults by provider name: "anthropic" → anthropic, everything else →
	// openai-compatible. Set it explicitly for aliased endpoints (e.g. an
	// "anthropic-eu" provider pointing at an Anthropic-compatible base_url).
	APIFamily string `yaml:"api_family,omitempty" json:"api_family,omitempty"`
	// Fallback is the ordered error-driven fallback chain for this provider:
	// on a transient upstream failure (timeout / connection error / 429 / 5xx)
	// the gateway retries the request against each target in order, subject to
	// the candidate filter pipeline (sovereignty under eu_strict). All chain
	// members must share the provider's API family (the request body is
	// forwarded as-is except for an optional model rewrite).
	Fallback []FallbackTarget `yaml:"fallback,omitempty" json:"fallback,omitempty"`
	// ResponsesStoreMode controls the OpenAI Responses API "store" field:
	// "preserve" (default) forwards client intent untouched — an explicit
	// store:false is honored for every client (#213); "force_if_absent" sets
	// store:true only when the field is missing (opt-in for
	// previous_response_id continuity, e.g. OpenClaw); "force_true" always
	// stores, recording any override of an explicit store:false in signed
	// evidence.
	ResponsesStoreMode string `yaml:"responses_store_mode,omitempty" json:"responses_store_mode,omitempty"` // preserve (default) | force_if_absent | force_true
	// InjectStreamUsage, when not false, adds stream_options.include_usage to
	// OpenAI chat-completions streaming requests so the upstream emits a final
	// usage chunk — otherwise streamed chat cost is estimate-only (#196).
	// nil = true (default). Set false to forward the client body unchanged.
	InjectStreamUsage *bool `yaml:"inject_stream_usage,omitempty" json:"inject_stream_usage,omitempty"`
}

// InjectsStreamUsage reports whether the gateway adds
// stream_options.include_usage to streaming chat requests for this provider.
// Default true when unset.
func (p ProviderConfig) InjectsStreamUsage() bool {
	return p.InjectStreamUsage == nil || *p.InjectStreamUsage
}

// FallbackTarget is one candidate in a provider's error-driven fallback chain.
type FallbackTarget struct {
	Provider string `yaml:"provider" json:"provider"`
	// Model, when set, replaces the "model" field of the forwarded JSON body
	// (the only rewrite performed; the wire format must already match).
	Model string `yaml:"model,omitempty" json:"model,omitempty"`
}

// providerAPIFamily resolves a provider's wire format: the explicit
// api_family config field wins; otherwise the name convention applies —
// "anthropic" uses the Anthropic Messages API, every other provider is
// treated as OpenAI-compatible (matching WriteProviderError).
func (c *GatewayConfig) providerAPIFamily(name string) string {
	return APIFamilyOf(name, c.Providers[name])
}

// APIFamilyOf is the wire format the gateway speaks to the provider entry
// name with the settings p: "anthropic" or "openai". It is the one rule, for
// the request path and for what tells an operator which SDK an entry takes
// (#763): api_family when the entry sets it, otherwise the Anthropic Messages
// API for the entry named exactly "anthropic" and the OpenAI format for every
// other name. A name that merely contains "anthropic" decides nothing.
func APIFamilyOf(name string, p ProviderConfig) string {
	if p.APIFamily != "" {
		return p.APIFamily
	}
	if name == "anthropic" {
		return "anthropic"
	}
	return "openai"
}

// AttachmentPolicyConfig controls scanning of base64-encoded file attachments
// embedded in LLM API requests (PDFs, images, HTML, etc.).
type AttachmentPolicyConfig struct {
	Action          string   `yaml:"action" json:"action"`                                         // block | strip | warn | allow (default: warn)
	InjectionAction string   `yaml:"injection_action,omitempty" json:"injection_action,omitempty"` // block | strip | warn (default: warn)
	MaxFileSizeMB   int      `yaml:"max_file_size_mb,omitempty" json:"max_file_size_mb,omitempty"` // default: 10
	AllowedTypes    []string `yaml:"allowed_types,omitempty" json:"allowed_types,omitempty"`
	BlockedTypes    []string `yaml:"blocked_types,omitempty" json:"blocked_types,omitempty"`
}

// OrganizationPolicy is the organization policy block in talon.config.yaml
// under gateway.organization_policy (#266). #287 splits it into two explicit
// classes so the config surface states which rule governs each field:
//
//	defaults:    per-agent starting values — an agent override REPLACES them
//	             (PII and tool actions keep their monotonic floor merge)
//	constraints: organization-wide hard bounds — an agent override can only
//	             TIGHTEN within them, never escape them
//
// Tool-content scanning is an org-owned scalar with no agent interaction and
// stays at the top level.
type OrganizationPolicy struct {
	Defaults    OrgDefaults    `yaml:"defaults" json:"defaults"`
	Constraints OrgConstraints `yaml:"constraints" json:"constraints"`

	// LogPrompts, LogResponses and LogResponsePreviewChars are accepted and
	// have no effect (deprecated, #765): nothing reads them, and neither the
	// gateway's evidence nor the semantic cache depends on them. They stay so that files which
	// set them keep loading, and with their tags, which are part of what the
	// policy digest is computed over. A file that sets one is warned about
	// (GatewayConfig.Unenforced), also when the value is false.
	LogPrompts              bool `yaml:"log_prompts" json:"log_prompts"`
	LogResponses            bool `yaml:"log_responses" json:"log_responses"`
	LogResponsePreviewChars int  `yaml:"log_response_preview_chars" json:"log_response_preview_chars"`
	// ScanToolContent controls the observation-only PII scan of tool-related
	// request content (tool_use inputs, tool_result outputs, function-call
	// arguments): "evidence_only" (default) records findings in evidence
	// without influencing enforcement; "off" disables the scan. Enforcement
	// on tool content is deliberately not offered until per-block-type tool
	// redaction exists (#212).
	ScanToolContent string `yaml:"scan_tool_content,omitempty" json:"scan_tool_content,omitempty"` // evidence_only (default) | off
	// CostWebhookURL is the ONE organization-wide endpoint for cost-control
	// events (#144): budget warning-threshold crossings and budget hard-stop
	// denials POST here strictly AFTER the signed evidence record commits.
	// HTTPS required; HTTP is allowed to loopback only (the runner
	// budget_alert_webhook SSRF rule, policy.AllowedWebhookURL). Delivery
	// failure is logged — evidence remains the truth.
	CostWebhookURL string `yaml:"cost_webhook_url,omitempty" json:"cost_webhook_url,omitempty"`
}

// OrgDefaults holds the organization baselines every agent inherits — the
// values one agent override may REPLACE (#287). Two exceptions keep their
// monotonic merge from #279: PIIAction/ResponsePIIAction are floors, and
// ToolPolicyAction is a floor at the agent layer (block cannot be loosened
// to filter) — see ResolveEffectivePolicy for the per-field contract.
type OrgDefaults struct {
	PIIAction         string `yaml:"pii_action" json:"pii_action"`                                       // warn | block | redact | allow
	ResponsePIIAction string `yaml:"response_pii_action,omitempty" json:"response_pii_action,omitempty"` // block | redact | warn | allow; inherits from pii_action
	// DailyCost / MonthlyCost are the per-agent budget baselines, in the pricing table's currency: the
	// caps an agent runs under unless its own cost_limits replace them. The
	// tighten-only bounds live in constraints.max_daily_cost/max_monthly_cost.
	DailyCost   float64 `yaml:"daily_cost" json:"daily_cost"`
	MonthlyCost float64 `yaml:"monthly_cost" json:"monthly_cost"`
	// SessionCost is the per-session budget baseline (#283), in the same currency: the session
	// budget (#198, reservation-enforced #144) every agent inherits unless its session_limits.max_cost
	// replaces it. 0 = no default session budget.
	SessionCost float64 `yaml:"session_cost,omitempty" json:"session_cost,omitempty"`
	// ToolPolicyAction is the default action on tool-governance violations:
	// filter (default) strips disallowed tools, block rejects the request.
	// Monotonic at the agent layer (#287): an agent cannot loosen block to
	// filter; a provider entry (operator-owned, like this file) still replaces.
	ToolPolicyAction string                  `yaml:"tool_policy_action,omitempty" json:"tool_policy_action,omitempty"` // filter (default) | block
	AttachmentPolicy *AttachmentPolicyConfig `yaml:"attachment_policy,omitempty" json:"attachment_policy,omitempty"`
	// Retry is the same-provider retry baseline (#139): how many times a
	// TRANSIENT primary failure (timeout, connection error, 429, 5xx) is
	// retried with backoff+jitter BEFORE the fallback chain is evaluated.
	// Absent/0 attempts (the default) disables retries — no behavior change
	// unless an operator opts in. An agent override replaces the whole block.
	Retry *RetryConfig `yaml:"retry,omitempty" json:"retry,omitempty"`
}

// RetryConfig bounds same-provider retries (#139). Durations are strings in
// time.ParseDuration syntax, validated at load.
type RetryConfig struct {
	// MaxAttempts is the number of RETRIES after the first attempt (0 = off,
	// max 5 — retries multiply provider spend and latency).
	MaxAttempts int `yaml:"max_attempts" json:"max_attempts"`
	// InitialBackoff seeds the exponential backoff (default 250ms).
	InitialBackoff string `yaml:"initial_backoff,omitempty" json:"initial_backoff,omitempty"`
	// MaxBackoff caps a single backoff sleep, including one derived from a
	// Retry-After header (default 2s, max 30s).
	MaxBackoff string `yaml:"max_backoff,omitempty" json:"max_backoff,omitempty"`
}

// validateRetryConfig enforces the retry bounds at load (#139): a typo'd
// duration or an unbounded attempt count must fail startup, not silently
// misbehave per request.
func validateRetryConfig(where string, rc *RetryConfig) error {
	if rc == nil {
		return nil
	}
	if rc.MaxAttempts < 0 || rc.MaxAttempts > 5 {
		return fmt.Errorf("%s.max_attempts must be between 0 and 5, got %d", where, rc.MaxAttempts)
	}
	initial, maxB, err := rc.backoffs()
	if err != nil {
		return fmt.Errorf("%s: %w", where, err)
	}
	if maxB > 30*time.Second {
		return fmt.Errorf("%s.max_backoff must not exceed 30s, got %s", where, maxB)
	}
	if initial > maxB {
		return fmt.Errorf("%s.initial_backoff (%s) must not exceed max_backoff (%s)", where, initial, maxB)
	}
	return nil
}

// backoffs parses the configured backoff durations, applying the defaults
// (250ms initial, 2s max) for absent values.
func (rc *RetryConfig) backoffs() (initial, maxB time.Duration, err error) {
	initial, maxB = 250*time.Millisecond, 2*time.Second
	if rc == nil {
		return initial, maxB, nil
	}
	if rc.InitialBackoff != "" {
		if initial, err = time.ParseDuration(rc.InitialBackoff); err != nil || initial < 0 {
			return 0, 0, fmt.Errorf("initial_backoff %q is not a valid duration", rc.InitialBackoff)
		}
	}
	if rc.MaxBackoff != "" {
		if maxB, err = time.ParseDuration(rc.MaxBackoff); err != nil || maxB < 0 {
			return 0, 0, fmt.Errorf("max_backoff %q is not a valid duration", rc.MaxBackoff)
		}
	}
	return initial, maxB, nil
}

// OrgConstraints holds the organization-wide HARD bounds (#266/#287): an
// agent override can only tighten within them — none of these are replaced
// by anything an agent file declares.
type OrgConstraints struct {
	// AllowedProviders limits which gateway providers ANY agent may reach
	// (empty = all enabled providers). Entries must name configured providers.
	AllowedProviders []string `yaml:"allowed_providers,omitempty" json:"allowed_providers,omitempty"`
	// AllowedModels / BlockedModels bound the model space for every agent
	// (empty allowed list = no allowlist constraint).
	AllowedModels []string `yaml:"allowed_models,omitempty" json:"allowed_models,omitempty"`
	BlockedModels []string `yaml:"blocked_models,omitempty" json:"blocked_models,omitempty"`
	// AllowedTools, when non-empty, is the org-wide tool allowlist (#282): a
	// tool must pass this list AND the most-specific allowed list AND every
	// forbidden list. ForbiddenTools joins the union with provider + agent
	// lists (an agent can only add entries, never remove them).
	AllowedTools   []string `yaml:"allowed_tools,omitempty" json:"allowed_tools,omitempty"`
	ForbiddenTools []string `yaml:"forbidden_tools,omitempty" json:"forbidden_tools,omitempty"`
	// MaxDailyCost / MaxMonthlyCost are organization budget CEILINGS (#287):
	// enforced alongside whatever cap the agent resolved to, so an agent
	// declaring a bigger budget than the org allows still denies at the org
	// line (attributed to the organization in evidence). 0 = no ceiling.
	MaxDailyCost   float64 `yaml:"max_daily_cost,omitempty" json:"max_daily_cost,omitempty"`
	MaxMonthlyCost float64 `yaml:"max_monthly_cost,omitempty" json:"max_monthly_cost,omitempty"`
	// MaxSessionCost is the per-session budget ceiling (#283). 0 = no ceiling.
	MaxSessionCost float64 `yaml:"max_session_cost,omitempty" json:"max_session_cost,omitempty"`
	// MaxDataTier caps the request data tier organization-wide; an agent's
	// max_data_tier can only lower it further. nil = no org cap.
	MaxDataTier *TierLevel `yaml:"max_data_tier,omitempty" json:"max_data_tier,omitempty"`
	// Egress restricts which destinations (providers/regions) each data tier
	// may egress to. When nil, egress is not evaluated. An agent egress is a
	// second boundary intersected with this one, never a replacement.
	Egress *EgressPolicyConfig `yaml:"egress,omitempty" json:"egress,omitempty"`
	// ActionApprovals are the company-wide approval requirements for
	// catalogued actions (#425): which actions need a human decision and
	// which approver groups may give it, for EVERY use case. Together with
	// forbidden_tools (a company DENY for catalogued actions as well as
	// gateway tools) this is the company action policy: a use case can add
	// restrictions of its own but never weaken these. Compiled into every
	// runtime generation at startup; a change requires a restart.
	ActionApprovals *ActionApprovalsConstraint `yaml:"action_approvals,omitempty" json:"action_approvals,omitempty"`
}

// ActionApprovalsConstraint is the company-wide approval requirement block
// (#425). Rules use the same vocabulary as policies.approvals.rules in an
// agent file: exact catalog names or trailing-* prefixes, and approver groups
// of tenant-scoped approver principals.
type ActionApprovalsConstraint struct {
	Rules map[string]policy.ApprovalRuleConfig `yaml:"rules,omitempty" json:"rules,omitempty"`
	// ArgumentRules (#205): company-wide typed conditions on one argument of
	// matching actions, each requiring approval or denying. A use case can
	// add its own rules but never lift these.
	ArgumentRules map[string]policy.ArgumentRuleConfig `yaml:"argument_rules,omitempty" json:"argument_rules,omitempty"`
}

// CompanyActionPolicy projects the organization policy's action-relevant
// constraints into the ONE input the effective action-policy compiler
// consumes (#425). nil when the organization policy carries neither
// forbidden_tools nor action_approvals: then no company action policy is
// configured and per-use-case behaviour stays exactly as before. source is
// the descriptive origin recorded for provenance (the config path).
func (o *OrganizationPolicy) CompanyActionPolicy(source string) *action.CompanyActionPolicy {
	if o == nil || (len(o.Constraints.ForbiddenTools) == 0 && o.Constraints.ActionApprovals == nil) {
		return nil
	}
	c := &action.CompanyActionPolicy{Source: source, ForbiddenActions: append([]string(nil), o.Constraints.ForbiddenTools...)}
	if o.Constraints.ActionApprovals != nil {
		c.Rules = make(map[string]action.CompanyApprovalRule, len(o.Constraints.ActionApprovals.Rules))
		for id, r := range o.Constraints.ActionApprovals.Rules {
			c.Rules[id] = action.CompanyApprovalRule{Actions: append([]string(nil), r.Actions...), ApproverGroups: append([]string(nil), r.ApproverGroups...)}
		}
		if len(o.Constraints.ActionApprovals.ArgumentRules) > 0 {
			c.ArgumentRules = make(map[string]policy.ArgumentRuleConfig, len(o.Constraints.ActionApprovals.ArgumentRules))
			for id := range o.Constraints.ActionApprovals.ArgumentRules {
				r := o.Constraints.ActionApprovals.ArgumentRules[id]
				r.Actions = append([]string(nil), r.Actions...)
				r.ApproverGroups = append([]string(nil), r.ApproverGroups...)
				c.ArgumentRules[id] = r
			}
		}
	}
	return c
}

// ScanToolContent modes.
const (
	ScanToolContentEvidenceOnly = "evidence_only"
	ScanToolContentOff          = "off"
)

// ResponseScanningConfig is accepted and read by nothing (#715): response PII
// handling is OrganizationPolicy.Defaults.ResponsePIIAction. Loading a block
// that sets it warns (GatewayConfig.Unenforced).
type ResponseScanningConfig struct {
	Enabled bool `yaml:"enabled" json:"enabled"`
}

// RateLimitsConfig holds gateway rate limits.
type RateLimitsConfig struct {
	GlobalRequestsPerMin   int `yaml:"global_requests_per_min" json:"global_requests_per_min"`
	PerAgentRequestsPerMin int `yaml:"per_agent_requests_per_min" json:"per_agent_requests_per_min"`
}

// TimeoutsConfig holds gateway timeouts. Values are stored as strings (e.g. "10s") and parsed to time.Duration.
type TimeoutsConfig struct {
	ConnectTimeout string `yaml:"connect_timeout" json:"connect_timeout"`
	RequestTimeout string `yaml:"request_timeout" json:"request_timeout"`
	// ResponseHeaderTimeout bounds the wait for upstream response headers
	// (time-to-first-byte) after the request is fully written. Non-streaming
	// LLM calls can legitimately take minutes before the first header, so
	// this defaults to request_timeout, not connect_timeout (#230).
	ResponseHeaderTimeout string `yaml:"response_header_timeout" json:"response_header_timeout"`
	StreamIdleTimeout     string `yaml:"stream_idle_timeout" json:"stream_idle_timeout"`
}

// ParsedTimeouts holds parsed time.Duration values for use at runtime.
type ParsedTimeouts struct {
	ConnectTimeout        time.Duration
	RequestTimeout        time.Duration
	ResponseHeaderTimeout time.Duration
	StreamIdleTimeout     time.Duration
}

// NetworkInterceptionConfig is accepted and read by nothing (#715): Talon
// intercepts no DNS or TLS traffic. Loading a block that sets it warns
// (GatewayConfig.Unenforced).
type NetworkInterceptionConfig struct {
	Enabled        bool                    `yaml:"enabled" json:"enabled"`
	InterceptHosts []InterceptHostConfig   `yaml:"intercept_hosts,omitempty" json:"intercept_hosts,omitempty"`
	TLS            *NetworkInterceptionTLS `yaml:"tls,omitempty" json:"tls,omitempty"`
}

// InterceptHostConfig maps an original host to a provider.
type InterceptHostConfig struct {
	Original string `yaml:"original" json:"original"`
	Provider string `yaml:"provider" json:"provider"`
	Note     string `yaml:"note,omitempty" json:"note,omitempty"`
}

// NetworkInterceptionTLS holds TLS cert paths for intercepted domains.
type NetworkInterceptionTLS struct {
	CertDir string `yaml:"cert_dir" json:"cert_dir"`
}

// Default gateway config values.
const (
	DefaultListenPrefix            = "/v1/proxy"
	DefaultPIIAction               = "warn"
	DefaultGlobalRPM               = 300
	DefaultPerAgentRPM             = 60
	DefaultConnectTimeout          = "10s"
	DefaultRequestTimeout          = "120s"
	DefaultStreamIdleTimeout       = "60s"
	DefaultAttachmentAction        = "warn"
	DefaultAttachmentInjAction     = "warn"
	DefaultAttachmentMaxFileSizeMB = 10
	DefaultToolPolicyAction        = "filter" // "filter" removes disallowed tools; "block" rejects the request
	DefaultUpstreamAuthMode        = "secret"
)

// LoadGatewayConfig loads gateway configuration from a YAML file (typically talon.config.yaml).
// If the file has a top-level "gateway" key, that subtree is unmarshaled; otherwise the whole file is treated as GatewayConfig.
func LoadGatewayConfig(path string) (*GatewayConfig, error) {
	cfg, _, err := LoadGatewayConfigWithDigest(path)
	return cfg, err
}

// LoadGatewayConfigWithDigest is LoadGatewayConfig plus the SHA-256 (hex) of
// the exact bytes the configuration was parsed from. The file is read ONCE:
// the digest and the returned configuration always describe the same bytes,
// whatever replaces the file meanwhile. Use it wherever a digest of the
// gateway config is published or compared (the runtime record of a running
// process, the proof that a process loaded the current file): digesting the
// file with a second read can name other bytes than the ones that were
// compiled (#565 review). The digest is returned whenever the file could be
// read, also when it does not parse.
func LoadGatewayConfigWithDigest(path string) (cfg *GatewayConfig, digest string, err error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, "", fmt.Errorf("reading gateway config %s: %w", path, err)
	}
	sum := sha256.Sum256(data)
	cfg, err = parseGatewayConfig(path, data)
	return cfg, hex.EncodeToString(sum[:]), err
}

func parseGatewayConfig(path string, data []byte) (*GatewayConfig, error) {
	var raw map[string]interface{}
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parsing gateway config: %w", err)
	}

	gatewayMap, hasGatewayBlock := rawGatewaySubtree(raw)

	// Gateway vocabulary at the FILE ROOT is always an error — whether or not
	// a gateway: block also exists (#266 review round 3, refuted once): a
	// half-migrated legacy file or a two-space outdent must not silently drop
	// an organization hard constraint out of an otherwise-enabled gateway.
	// None of these keys are legitimate operator root vocabulary
	// (schemas/talon.config.schema.json root properties).
	for _, key := range []string{
		"providers", "organization_policy", "listen_prefix",
		"rate_limits", "timeouts", "network_interception",
		"response_scanning", "enabled", "mode",
	} {
		if _, present := raw[key]; present {
			return nil, fmt.Errorf("gateway config %s places %q at the file root — wrap all gateway settings in a top-level 'gateway:' block (the root layout was removed so unknown keys inside the gateway surface always fail loudly, #266)", path, key)
		}
	}

	// Removed config surfaces get an explicit, friendly breaking-change error
	// BEFORE strict decoding — a config written for the legacy caller model
	// must name its replacement, not die on a generic unknown-field error
	// (#266). Legacy keys are checked at the file root too (old root-layout
	// configs), but the default_policy check applies only inside a gateway
	// block: at the root, default_policy is the OPERATOR key naming the
	// default agent policy file.
	if err := rejectLegacyGatewayKeys(gatewayMap, hasGatewayBlock); err != nil {
		return nil, err
	}
	if hasGatewayBlock {
		if err := retentionDaysAsWritten(gatewayMap); err != nil {
			return nil, err
		}
	}

	var cfg GatewayConfig
	if g, ok := raw["gateway"]; ok {
		// Strict decoding (#266 review): organization_policy and provider
		// entries enforce security boundaries, so a typo'd key (e.g.
		// "allowed_provider") must fail loudly instead of silently disabling
		// an intended hard constraint. KnownFields rejects every unknown key
		// in the gateway subtree.
		sub, _ := yaml.Marshal(g)
		dec := yaml.NewDecoder(bytes.NewReader(sub))
		dec.KnownFields(true)
		if err := dec.Decode(&cfg); err != nil {
			return nil, fmt.Errorf("unmarshaling gateway block (unknown keys are rejected — see schemas/talon.config.schema.json for the accepted surface): %w", err)
		}
	}

	if err := cfg.ApplyDefaults(); err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if hasGatewayBlock {
		cfg.unenforced = unenforcedGatewayKeys(gatewayMap)
	}
	return &cfg, nil
}

// rejectLegacyGatewayKeys fails closed on configuration written for the
// removed agent identity model. Breaking change (#266): traffic identity
// lives in agent.talon.yaml (agent.key.secret_name); the baseline block is
// gateway.organization_policy.
// rawGatewaySubtree returns the gateway: mapping when present (and a flag
// saying whether the file has a gateway block at all). A missing block falls
// back to the root map so legacy root-layout keys still get friendly errors.
func rawGatewaySubtree(raw map[string]interface{}) (map[string]interface{}, bool) {
	g, ok := raw["gateway"]
	if !ok {
		return raw, false
	}
	if m, ok := g.(map[string]interface{}); ok {
		return m, true
	}
	return nil, true
}

func rejectLegacyGatewayKeys(gatewayRaw map[string]interface{}, isGatewaySubtree bool) error {
	if gatewayRaw == nil {
		return nil
	}
	legacy := map[string]string{
		"callers":             "define one agent.talon.yaml per AI use case with agent.key.secret_name instead",
		"trusted_proxy_cidrs": "source-IP identity was removed; every request authenticates with an agent key",
	}
	// gateway.dashboard_listen was declared but never bound a listener; the
	// legacy dashboards it was meant for were removed with #533. Name the
	// removal instead of failing on a generic unknown-field error.
	if v, present := gatewayRaw["dashboard_listen"]; present {
		return fmt.Errorf("gateway config uses removed key \"gateway.dashboard_listen\" (value %v) — the legacy browser dashboards were removed and the key never bound a listener; delete it. The gateway metrics API stays at /api/v1/metrics on the main listener (breaking change, see #533)", v)
	}
	if v, present := gatewayRaw["mode"]; present {
		return fmt.Errorf("gateway config uses removed key \"gateway.mode\" (value %v) — %s", v, policy.LegacyPostureRemovedHint)
	}
	if isGatewaySubtree {
		// Only inside a gateway block: at the FILE ROOT, default_policy is
		// the legitimate operator key naming the default agent policy file.
		legacy["default_policy"] = "the organization baseline moved to gateway.organization_policy"
	}
	for key, hint := range legacy {
		if _, present := gatewayRaw[key]; present {
			return fmt.Errorf("gateway config uses removed key %q — %s (breaking change, see #266)", key, hint)
		}
	}
	if op, ok := gatewayRaw["organization_policy"].(map[string]interface{}); ok {
		if _, present := op["require_caller_id"]; present {
			return fmt.Errorf("gateway config uses removed key \"organization_policy.require_caller_id\" — unknown keys are always rejected; quickstart mode is the only keyless path (breaking change, see #266)")
		}
		// The flat organization_policy layout was split into defaults: vs
		// constraints: (#287) — each removed key names its new home so a
		// pre-split config migrates without guessing. max_daily_cost /
		// max_monthly_cost additionally CHANGED MEANING: the old flat keys
		// were per-agent baselines; under constraints they are org ceilings.
		movedOrgKeys := map[string]string{
			"default_pii_action":  "defaults.pii_action",
			"response_pii_action": "defaults.response_pii_action",
			"max_daily_cost":      "defaults.daily_cost (the per-agent baseline the old key was) or constraints.max_daily_cost (NEW: an org ceiling no agent can exceed)",
			"max_monthly_cost":    "defaults.monthly_cost (the per-agent baseline the old key was) or constraints.max_monthly_cost (NEW: an org ceiling no agent can exceed)",
			"attachment_policy":   "defaults.attachment_policy",
			"tool_policy_action":  "defaults.tool_policy_action",
			"forbidden_tools":     "constraints.forbidden_tools",
			"allowed_providers":   "constraints.allowed_providers",
			"allowed_models":      "constraints.allowed_models",
			"blocked_models":      "constraints.blocked_models",
			"max_data_tier":       "constraints.max_data_tier",
			"egress":              "constraints.egress",
		}
		for key, hint := range movedOrgKeys {
			if _, present := op[key]; present {
				return fmt.Errorf("gateway config uses removed key \"organization_policy.%s\" — the organization policy was split into defaults (an agent override may replace) vs constraints (an agent may only tighten); move it to organization_policy.%s (breaking change, see #287)", key, hint)
			}
		}
	}
	if rl, ok := gatewayRaw["rate_limits"].(map[string]interface{}); ok {
		if _, present := rl["per_caller_requests_per_min"]; present {
			return fmt.Errorf("gateway config uses removed key \"rate_limits.per_caller_requests_per_min\" — use per_agent_requests_per_min (breaking change, see #266)")
		}
	}
	return nil
}

// ApplyDefaults sets default values for missing fields.
// applyDefaults fills zero-valued organization baseline defaults. The
// implicit budget baselines are ceiling-aware (#287): an operator who sets
// only constraints.max_daily_cost must not trip validation over a built-in
// default they never wrote — the implicit baseline clamps to the ceiling.
// An EXPLICIT defaults value above the ceiling still fails validation.
func (d *OrganizationPolicy) applyDefaults() {
	if d.Defaults.PIIAction == "" {
		d.Defaults.PIIAction = DefaultPIIAction
	}
	if d.ScanToolContent == "" {
		d.ScanToolContent = ScanToolContentEvidenceOnly
	}
	if d.Defaults.DailyCost == 0 {
		d.Defaults.DailyCost = tightestPositive(100, d.Constraints.MaxDailyCost)
	}
	if d.Defaults.MonthlyCost == 0 {
		d.Defaults.MonthlyCost = tightestPositive(2000, d.Constraints.MaxMonthlyCost)
	}
}

func (c *GatewayConfig) ApplyDefaults() error {
	if c.ListenPrefix == "" {
		c.ListenPrefix = DefaultListenPrefix
	}
	if c.Providers == nil {
		c.Providers = make(map[string]ProviderConfig)
	}
	c.OrganizationPolicy.applyDefaults()
	if c.RateLimits.GlobalRequestsPerMin == 0 {
		c.RateLimits.GlobalRequestsPerMin = DefaultGlobalRPM
	}
	if c.RateLimits.PerAgentRequestsPerMin == 0 {
		c.RateLimits.PerAgentRequestsPerMin = DefaultPerAgentRPM
	}
	if c.Timeouts.ConnectTimeout == "" {
		c.Timeouts.ConnectTimeout = DefaultConnectTimeout
	}
	if c.Timeouts.RequestTimeout == "" {
		c.Timeouts.RequestTimeout = DefaultRequestTimeout
	}
	// Default header wait to the operator's request budget: slow-TTFB
	// non-streaming calls must not be cut short of request_timeout (#230).
	if c.Timeouts.ResponseHeaderTimeout == "" {
		c.Timeouts.ResponseHeaderTimeout = c.Timeouts.RequestTimeout
	}
	if c.Timeouts.StreamIdleTimeout == "" {
		c.Timeouts.StreamIdleTimeout = DefaultStreamIdleTimeout
	}
	c.OrganizationPolicy.Defaults.AttachmentPolicy = applyAttachmentPolicyDefaults(c.OrganizationPolicy.Defaults.AttachmentPolicy)
	c.OrganizationPolicy.Constraints.Egress.applyDefaults()
	normalizeProviderRegions(c.Providers)
	return nil
}

func normalizeProviderRegions(providers map[string]ProviderConfig) {
	for name := range providers {
		p := providers[name]
		if p.Region != "" {
			p.Region = normalizeEgressRegion(p.Region)
		}
		for i := range p.Fallback {
			p.Fallback[i].Provider = strings.ToLower(strings.TrimSpace(p.Fallback[i].Provider))
		}
		p.APIFamily = strings.ToLower(strings.TrimSpace(p.APIFamily))
		providers[name] = p
	}
}

// applyAttachmentPolicyDefaults fills in missing values for an AttachmentPolicyConfig.
func applyAttachmentPolicyDefaults(p *AttachmentPolicyConfig) *AttachmentPolicyConfig {
	if p == nil {
		p = &AttachmentPolicyConfig{}
	}
	if p.Action == "" {
		p.Action = DefaultAttachmentAction
	}
	if p.InjectionAction == "" {
		p.InjectionAction = DefaultAttachmentInjAction
	}
	if p.MaxFileSizeMB <= 0 {
		p.MaxFileSizeMB = DefaultAttachmentMaxFileSizeMB
	}
	return p
}

// validatePIIAction rejects an invalid PII action (#266 review round 4): an
// unrecognized value like "blok" is not "block", so it would neither block nor
// redact — effectively allow. Empty inherits the default and is accepted.
func validatePIIAction(field, action string) error {
	switch action {
	case "", "allow", "warn", "redact", "block":
		return nil
	}
	return fmt.Errorf("gateway organization_policy.%s must be allow, warn, redact, or block, got %q", field, action)
}

// validateToolPolicyAction rejects an invalid tool policy action: the runtime
// blocks only on exact "block", so any other value silently falls into filter.
func validateToolPolicyAction(field, action string) error {
	switch action {
	case "", "filter", "block":
		return nil
	}
	return fmt.Errorf("gateway %s must be filter or block, got %q", field, action)
}

// sortedProviderNames lists configured provider keys for error messages.
func sortedProviderNames(providers map[string]ProviderConfig) []string {
	names := make([]string, 0, len(providers))
	for name := range providers {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// validateBudgetBounds checks the org budget numbers as a set (#287): no
// negative value (a negative cap silently disables enforcement, since only
// >0 is emitted to the policy input), and the per-agent defaults must fit
// under the org ceilings — an org file whose own baseline exceeds its own
// ceiling is contradictory and must fail loudly, not clamp silently.
func (d *OrganizationPolicy) validateBudgetBounds() error {
	if d.Defaults.DailyCost < 0 || d.Defaults.MonthlyCost < 0 || d.Defaults.SessionCost < 0 {
		return fmt.Errorf("gateway organization_policy.defaults budget baselines must not be negative (daily_cost=%v monthly_cost=%v session_cost=%v) — a negative value would silently disable the cap", d.Defaults.DailyCost, d.Defaults.MonthlyCost, d.Defaults.SessionCost)
	}
	if d.Constraints.MaxDailyCost < 0 || d.Constraints.MaxMonthlyCost < 0 || d.Constraints.MaxSessionCost < 0 {
		return fmt.Errorf("gateway organization_policy.constraints budget ceilings must not be negative (max_daily_cost=%v max_monthly_cost=%v max_session_cost=%v)", d.Constraints.MaxDailyCost, d.Constraints.MaxMonthlyCost, d.Constraints.MaxSessionCost)
	}
	type bound struct {
		name     string
		def, max float64
	}
	for _, b := range []bound{
		{"daily_cost", d.Defaults.DailyCost, d.Constraints.MaxDailyCost},
		{"monthly_cost", d.Defaults.MonthlyCost, d.Constraints.MaxMonthlyCost},
		{"session_cost", d.Defaults.SessionCost, d.Constraints.MaxSessionCost},
	} {
		if b.max > 0 && b.def > b.max {
			return fmt.Errorf("gateway organization_policy.defaults.%s (%v) exceeds organization_policy.constraints.max_%s (%v) — the org baseline cannot exceed the org's own ceiling", b.name, b.def, b.name, b.max)
		}
	}
	return nil
}

// validateLiteralAllowList rejects "*" in any ALLOW list that matches
// literally (#266 review round 4, #284; extended to tools by the #291
// review): Rego model rules use plain membership and EvaluateToolPolicy uses
// exact map lookup, so ["*"] would deny every concrete value rather than
// allow all — a fail-closed footgun. An empty list already means
// unrestricted, so "*" is never the right way to express it. kind names the
// value class in the error ("models", "providers", "tools").
func validateLiteralAllowList(field, kind string, values []string) error {
	for _, v := range values {
		if strings.TrimSpace(v) == "*" {
			return fmt.Errorf("gateway %s must not contain \"*\": an allow list matches %s literally, so \"*\" denies every %s — leave the list empty to allow all", field, kind, strings.TrimSuffix(kind, "s"))
		}
	}
	return nil
}

// validateModelList keeps the model-specific call shape.
func validateModelList(field string, models []string) error {
	return validateLiteralAllowList(field, "models", models)
}

// Validate checks that the configuration is valid.
//
//nolint:gocyclo // validation branches are independent checks
func (c *GatewayConfig) Validate() error {
	if c.ListenPrefix == "" {
		return fmt.Errorf("gateway listen_prefix is required")
	}
	// The server mounts the gateway at DefaultListenPrefix only (#732): any
	// other prefix loaded and then refused every request. The trailing-slash
	// form routes identically and stays accepted.
	if strings.TrimSuffix(c.ListenPrefix, "/") != DefaultListenPrefix {
		return fmt.Errorf("gateway listen_prefix %q is not supported: the gateway is served at %q only; remove the key or set it to %q", c.ListenPrefix, DefaultListenPrefix, DefaultListenPrefix)
	}
	if c.OpenShell != nil {
		if err := c.OpenShell.validate(); err != nil {
			return fmt.Errorf("gateway openshell: %w", err)
		}
		if sd := c.OpenShell.SelfDestination; sd != nil {
			for _, entry := range sd.Hosts {
				host, port := splitHostPort(entry)
				p, ok := c.providerForHost(host)
				if !ok {
					continue
				}
				if port == 0 {
					return fmt.Errorf("gateway openshell: self_destination host %q is also provider %q's host; give the Talon entry its own port (host:port) or use a distinct hostname", entry, p)
				}
				if pp := c.providerPort(p); pp == port {
					return fmt.Errorf("gateway openshell: self_destination %q is provider %q's host and port; a destination is either Talon or a provider", entry, p)
				}
			}
		}
	}
	switch c.OrganizationPolicy.ScanToolContent {
	case "", ScanToolContentEvidenceOnly, ScanToolContentOff:
	default:
		return fmt.Errorf("gateway organization_policy scan_tool_content must be evidence_only or off")
	}
	if t := c.OrganizationPolicy.Constraints.MaxDataTier; t != nil && (*t < 0 || *t > 2) {
		return fmt.Errorf("gateway organization_policy.constraints.max_data_tier must be 0, 1, or 2, got %d", int(*t))
	}
	// Enum + minimum validation of the org policy (#266 review round 4):
	// LoadGatewayConfig does not run the JSON schema, and an invalid value
	// silently degrades — e.g. defaults.pii_action: "blok" would neither block
	// nor redact (effectively allow), and defaults.daily_cost: -1 disables the
	// cap (only >0 is emitted). Reject these at load instead of failing open.
	if err := validatePIIAction("defaults.pii_action", c.OrganizationPolicy.Defaults.PIIAction); err != nil {
		return err
	}
	if err := validatePIIAction("defaults.response_pii_action", c.OrganizationPolicy.Defaults.ResponsePIIAction); err != nil {
		return err
	}
	if err := validateToolPolicyAction("organization_policy.defaults.tool_policy_action", c.OrganizationPolicy.Defaults.ToolPolicyAction); err != nil {
		return err
	}
	// A bad webhook URL must fail at load, not silently at first delivery —
	// a misconfigured endpoint would otherwise drop every cost event (#144).
	if u := c.OrganizationPolicy.CostWebhookURL; u != "" && !policy.AllowedWebhookURL(u) {
		return fmt.Errorf("gateway organization_policy.cost_webhook_url must be https (or http to loopback), got %q", u)
	}
	if err := validateRetryConfig("gateway organization_policy.defaults.retry", c.OrganizationPolicy.Defaults.Retry); err != nil {
		return err
	}
	if err := c.OrganizationPolicy.validateBudgetBounds(); err != nil {
		return err
	}
	if err := validateModelList("organization_policy.constraints.allowed_models", c.OrganizationPolicy.Constraints.AllowedModels); err != nil {
		return err
	}
	// The org tool allowlist (#282) uses exact map membership in
	// EvaluateToolPolicy — same "*" footgun as the model lists (#291 review).
	if err := validateLiteralAllowList("organization_policy.constraints.allowed_tools", "tools", c.OrganizationPolicy.Constraints.AllowedTools); err != nil {
		return err
	}
	// The company action policy (#425) compiles into every use case: a rule
	// without actions or groups, an illegal pattern, or two company rules
	// that match one action with different groups is a load error.
	if aa := c.OrganizationPolicy.Constraints.ActionApprovals; aa != nil && len(aa.Rules) == 0 && len(aa.ArgumentRules) == 0 {
		return fmt.Errorf("gateway organization_policy.constraints.action_approvals: rules or argument_rules are required (remove the block to configure no company approval requirement)")
	}
	if cp := c.OrganizationPolicy.CompanyActionPolicy(""); cp != nil {
		// forbidden_tools keep the gateway's glob vocabulary; a malformed glob
		// is refused here rather than silently matching nothing.
		if err := cp.Validate(); err != nil {
			return fmt.Errorf("gateway organization_policy.constraints: %w", err)
		}
	}
	// Same literal-membership footgun as model lists (#266 review round 5):
	// "*" in the provider allow list would deny every provider. And entries
	// must name CONFIGURED providers (#284): matching is exact and
	// case-sensitive, so a typo ("OpenAI" vs "openai") silently denies every
	// request at runtime — the org list and the provider set live in the same
	// file, so internal consistency is checkable at load. Agent-level
	// allowed_providers stays load-silent by decision: agent files are
	// deployment-portable and may legitimately name providers only some
	// environments configure (see #284).
	for _, p := range c.OrganizationPolicy.Constraints.AllowedProviders {
		if strings.TrimSpace(p) == "*" {
			return fmt.Errorf("gateway organization_policy.constraints.allowed_providers must not contain \"*\": an allow list matches providers literally, so \"*\" denies every provider — leave the list empty to allow all")
		}
		if _, known := c.Providers[p]; !known {
			return fmt.Errorf("gateway organization_policy.constraints.allowed_providers entry %q does not match any configured provider (matching is exact and case-sensitive; configured: %s) — it would deny every request routed to it (#284)", p, strings.Join(sortedProviderNames(c.Providers), ", "))
		}
	}
	for name := range c.Providers {
		p := c.Providers[name]
		if !p.Enabled {
			// A disabled entry is exempt from the checks of an entry that is
			// used (address, credential, auth mode, lists), with one
			// exception: what it declares about retention. A declaration that
			// cannot be true would otherwise wait in the file for the day the
			// entry is switched on (#766).
			if err := validateProviderRetention(name, p); err != nil {
				return err
			}
			c.Providers[name] = p
			continue
		}
		if p.UpstreamAuthMode == "" {
			p.UpstreamAuthMode = DefaultUpstreamAuthMode
		}
		switch p.UpstreamAuthMode {
		case "secret", "client_bearer":
		default:
			return fmt.Errorf("gateway provider %q: upstream_auth_mode must be secret or client_bearer", name)
		}
		switch p.APIFamily {
		case "", "openai", "anthropic":
		default:
			return fmt.Errorf("gateway provider %q: api_family must be openai or anthropic", name)
		}
		if p.UpstreamAuthMode == "client_bearer" && (p.APIFamily == "anthropic" || name == "anthropic") {
			return fmt.Errorf("gateway provider %q: upstream_auth_mode client_bearer is not supported for the anthropic API family (Anthropic uses x-api-key, not bearer tokens)", name)
		}
		if p.UpstreamAuthMode == "client_bearer" && !c.quickstartProfile {
			return fmt.Errorf("gateway provider %q: upstream_auth_mode client_bearer is only available in --proxy-quickstart mode — in a normal gateway the presented bearer is a Talon agent key and client_bearer would forward it to the upstream provider; use secret with secret_name instead (#266)", name)
		}
		if strings.TrimSpace(p.BaseURL) == "" {
			return fmt.Errorf("gateway provider %q: base_url is required", name)
		}
		if name != "ollama" && p.UpstreamAuthMode == "secret" && p.SecretName == "" {
			return fmt.Errorf("gateway provider %q: secret_name is required", name)
		}
		switch p.ResponsesStoreMode {
		case "", ResponsesStorePreserve, ResponsesStoreForceIfAbsent, ResponsesStoreForceTrue:
		default:
			return fmt.Errorf("gateway provider %q: responses_store_mode must be preserve, force_if_absent, or force_true", name)
		}
		if err := validateProviderRetention(name, p); err != nil {
			return err
		}
		if err := validateToolPolicyAction(fmt.Sprintf("provider %q tool_policy_action", name), p.ToolPolicyAction); err != nil {
			return err
		}
		if err := validateModelList(fmt.Sprintf("provider %q allowed_models", name), p.AllowedModels); err != nil {
			return err
		}
		c.Providers[name] = p
	}
	for name := range c.Providers {
		p := c.Providers[name]
		if !p.Enabled {
			continue
		}
		if err := c.validateFallbackChain(name, p); err != nil {
			return err
		}
	}
	if p := c.OrganizationPolicy.Defaults.AttachmentPolicy; p != nil {
		switch p.Action {
		case "block", "strip", "warn", "allow":
		default:
			return fmt.Errorf("gateway organization_policy.defaults.attachment_policy.action must be block, strip, warn, or allow")
		}
		switch p.InjectionAction {
		case "block", "strip", "warn", "":
		default:
			return fmt.Errorf("gateway organization_policy.defaults.attachment_policy.injection_action must be block, strip, or warn")
		}
	}
	return validateEgressPolicy("organization_policy.constraints", c.OrganizationPolicy.Constraints.Egress)
}

// retentionDaysAsWritten refuses a retention declaration or limit that is not
// written as a whole number (#766). It reads the file before it is decoded,
// because decoding loses the difference: the YAML decoder makes 1 of 1.5 for
// an integer field and no value of an empty one, so a declaration would state
// fewer days than the operator wrote and an empty limit would be no limit.
// Sign is checked with every other value, in Validate.
func retentionDaysAsWritten(gatewayRaw map[string]interface{}) error {
	whole := func(v interface{}) (string, bool) {
		switch v.(type) {
		case int, int64, uint64:
			return "", true
		case nil:
			return "no value", false
		}
		return fmt.Sprintf("%v", v), false
	}
	if providers, ok := gatewayRaw["providers"].(map[string]interface{}); ok {
		names := make([]string, 0, len(providers))
		for name := range providers {
			names = append(names, name)
		}
		sort.Strings(names) // the first entry at fault is the same on every load
		for _, name := range names {
			entry, _ := providers[name].(map[string]interface{})
			v, present := entry["provider_retention_days"]
			if !present {
				continue
			}
			if got, ok := whole(v); !ok {
				return fmt.Errorf("gateway provider %q: provider_retention_days must be a whole number of days, got %s (leave the key out when the retention period is not known)", name, got)
			}
		}
	}
	op, _ := gatewayRaw["organization_policy"].(map[string]interface{})
	constraints, _ := op["constraints"].(map[string]interface{})
	egress, _ := constraints["egress"].(map[string]interface{})
	if v, present := egress["max_provider_retention_days"]; present {
		if got, ok := whole(v); !ok {
			return fmt.Errorf("gateway organization_policy.constraints.egress: max_provider_retention_days must be a whole number of days, got %s (leave the key out to set no limit)", got)
		}
	}
	return nil
}

// validateProviderRetention checks what an entry declares about retention
// (#766). A declaration of 0 days beside a responses_store_mode that makes
// the provider store responses is refused: the entry would state that
// nothing is kept while Talon itself asks the provider to keep it (#213).
func validateProviderRetention(name string, p ProviderConfig) error {
	if p.ProviderRetentionDays == nil {
		return nil
	}
	if *p.ProviderRetentionDays < 0 {
		return fmt.Errorf("gateway provider %q: provider_retention_days must be 0 or more, got %d (leave the key out when the retention period is not known)", name, *p.ProviderRetentionDays)
	}
	if *p.ProviderRetentionDays == 0 && (p.ResponsesStoreMode == ResponsesStoreForceIfAbsent || p.ResponsesStoreMode == ResponsesStoreForceTrue) {
		return fmt.Errorf("gateway provider %q: provider_retention_days: 0 cannot stand beside responses_store_mode: %s, which makes the provider store responses — declare the period the stored responses are kept for, or set responses_store_mode: preserve", name, p.ResponsesStoreMode)
	}
	return nil
}

// validateFallbackChain checks a provider's error-driven fallback chain at
// load time: every target must exist, be enabled, differ from the owner,
// appear at most once, and share the owner's API family (the body is
// forwarded verbatim apart from a model rewrite, so cross-family fallback
// would send an incompatible payload).
func (c *GatewayConfig) validateFallbackChain(owner string, p ProviderConfig) error {
	seen := map[string]bool{owner: true}
	family := c.providerAPIFamily(owner)
	for i, target := range p.Fallback {
		tname := strings.ToLower(strings.TrimSpace(target.Provider))
		if tname == "" {
			return fmt.Errorf("gateway provider %q: fallback[%d]: provider is required", owner, i)
		}
		if seen[tname] {
			return fmt.Errorf("gateway provider %q: fallback[%d]: duplicate or self-referencing target %q", owner, i, tname)
		}
		seen[tname] = true
		tp, ok := c.Providers[tname]
		if !ok || !tp.Enabled {
			return fmt.Errorf("gateway provider %q: fallback[%d]: target %q is not an enabled gateway provider", owner, i, tname)
		}
		if tf := c.providerAPIFamily(tname); tf != family {
			return fmt.Errorf("gateway provider %q: fallback[%d]: target %q API family %q does not match %q — fallback forwards the request body as-is (only the model field is rewritten)", owner, i, tname, tf, family)
		}
	}
	return nil
}

// ParseTimeouts returns parsed time.Duration values for the configured timeout strings.
func (c *GatewayConfig) ParseTimeouts() (ParsedTimeouts, error) {
	var pt ParsedTimeouts
	var err error
	pt.ConnectTimeout, err = time.ParseDuration(c.Timeouts.ConnectTimeout)
	if err != nil {
		return pt, fmt.Errorf("connect_timeout %q: %w", c.Timeouts.ConnectTimeout, err)
	}
	pt.RequestTimeout, err = time.ParseDuration(c.Timeouts.RequestTimeout)
	if err != nil {
		return pt, fmt.Errorf("request_timeout %q: %w", c.Timeouts.RequestTimeout, err)
	}
	if c.Timeouts.ResponseHeaderTimeout == "" {
		pt.ResponseHeaderTimeout = pt.RequestTimeout
	} else {
		pt.ResponseHeaderTimeout, err = time.ParseDuration(c.Timeouts.ResponseHeaderTimeout)
		if err != nil {
			return pt, fmt.Errorf("response_header_timeout %q: %w", c.Timeouts.ResponseHeaderTimeout, err)
		}
	}
	pt.StreamIdleTimeout, err = time.ParseDuration(c.Timeouts.StreamIdleTimeout)
	if err != nil {
		return pt, fmt.Errorf("stream_idle_timeout %q: %w", c.Timeouts.StreamIdleTimeout, err)
	}
	return pt, nil
}

// Provider returns the provider config for the given provider name (e.g. "openai", "anthropic", "ollama").
func (c *GatewayConfig) Provider(name string) (ProviderConfig, bool) {
	p, ok := c.Providers[name]
	return p, ok
}

// OpenShellConfig is the operator configuration for the OpenShell delegated
// boundary (#482). Talon is the middleware SERVICE: OpenShell's gateway
// registers it statically, calls Describe at startup, and every sandbox
// supervisor calls EvaluateHttpRequest for admitted traffic to the
// destinations the OpenShell policy binds Talon to.
//
// Trust anchors live HERE (server config), never in agent files: the
// issuer and audience Talon expects on the supervisor's short-lived
// extension JWT and where its Ed25519 JWKS comes from. Agent files bind
// verified subjects to use cases (agent.workload_identity.bindings).
type OpenShellConfig struct {
	Enabled bool `yaml:"enabled" json:"enabled"`
	// Listen is the gRPC bind address (e.g. "127.0.0.1:50051"). It must be
	// reachable from the OpenShell gateway AND every sandbox supervisor.
	Listen string `yaml:"listen" json:"listen"`
	// TLS serves the endpoint over HTTPS/h2 (OpenShell registration uses
	// an https:// grpc_endpoint and can pin tls_ca_cert_path).
	TLS OpenShellTLSConfig `yaml:"tls" json:"tls"`
	// AllowInsecureTransport serves plaintext h2c instead of TLS. OpenShell
	// sends NO extension token over an insecure registration, so every
	// request then fails workload-identity verification and is denied —
	// this exists for local fixtures only and logs a startup warning.
	AllowInsecureTransport bool `yaml:"allow_insecure_transport,omitempty" json:"allow_insecure_transport,omitempty"`
	// Identity is how the supervisor's caller token is verified.
	Identity OpenShellIdentityConfig `yaml:"identity" json:"identity"`
	// MiddlewareName is the manifest name OpenShell registers Talon under
	// (default "talon"); it must match the gateway.toml registration name.
	MiddlewareName string `yaml:"middleware_name,omitempty" json:"middleware_name,omitempty"`
	// MaxPayloadBytes bounds the request body Talon will evaluate (default
	// 4 MiB, OpenShell's own ceiling). Larger bodies are denied.
	MaxPayloadBytes int64 `yaml:"max_payload_bytes,omitempty" json:"max_payload_bytes,omitempty"`
	// RequestTimeout is the per-request budget advertised in the manifest
	// (OpenShell accepts 10ms–30s; default 10s).
	RequestTimeout string `yaml:"request_timeout,omitempty" json:"request_timeout,omitempty"`
	// SelfDestination names the hosts under which sandboxes reach Talon's
	// OWN HTTP API (the Action Gateway) through the runtime's egress. A
	// sandbox request to one of these hosts is not model traffic: Talon
	// verifies the runtime identity at the hop, binds it to the use case and
	// returns a request-bound workload assertion the runtime carries to
	// Talon's ingress (#457/#482). Unset: Talon governs no self traffic and
	// such a destination is destination_not_governed.
	SelfDestination *OpenShellSelfDestinationConfig `yaml:"self_destination,omitempty" json:"self_destination,omitempty"`
	// ResponseGovernance enables the HTTP_RESPONSE / PRE_RETURN binding: Talon
	// inspects the provider's response before the sandbox receives it,
	// captures actual usage, settles cost and session budget, and applies the
	// agent's response PII policy (preventive for block/redact — the body is
	// held by OpenShell until Talon answers — observational for warn on
	// streams). Opt-in: advertising the binding changes what OpenShell asks
	// Talon, and a failing Talon then blocks responses (fail closed).
	ResponseGovernance *OpenShellResponseGovernanceConfig `yaml:"response_governance,omitempty" json:"response_governance,omitempty"`
}

// OpenShellResponseGovernanceConfig configures the response hook.
type OpenShellResponseGovernanceConfig struct {
	Enabled bool `yaml:"enabled" json:"enabled"`
	// SettlementTimeout bounds how long a decided request waits for its
	// response before it is settled as unobserved with the pre-request
	// estimate (30s–1h, default 5m).
	SettlementTimeout string `yaml:"settlement_timeout,omitempty" json:"settlement_timeout,omitempty"`
	// MaxCaptureBytes bounds the response body Talon buffers/observes
	// (default 1 MiB, at most OpenShell's 4 MiB).
	MaxCaptureBytes int64 `yaml:"max_capture_bytes,omitempty" json:"max_capture_bytes,omitempty"`
	// MaxPending bounds the settlement ledger: when this many delegated
	// requests await their response, NEW requests are refused
	// (settlement_capacity_exhausted) — obligations are never discarded
	// (100–1,000,000, default 10,000).
	MaxPending int `yaml:"max_pending,omitempty" json:"max_pending,omitempty"`
	// LedgerRetention is how long a settled ledger row is kept after its
	// settlement (24h–8760h, default 720h). Pending obligations are never
	// pruned; a terminal row protects against repeated callbacks for its
	// exchange until it is pruned.
	LedgerRetention string `yaml:"ledger_retention,omitempty" json:"ledger_retention,omitempty"`
}

// OpenShellSelfDestinationConfig configures the Talon-as-destination hop.
type OpenShellSelfDestinationConfig struct {
	// Hosts are exact lowercase hostnames the sandbox dials to reach Talon,
	// optionally with a port ("talon.corp.example", "host.openshell.internal:8080").
	// An entry without a port matches every port of that host. A host that
	// also serves a configured provider must carry a port that differs from
	// the provider's (a destination is either Talon or a provider).
	Hosts []string `yaml:"hosts" json:"hosts"`
	// AssertionTTL bounds the workload assertion lifetime (5s–5m, default 60s).
	AssertionTTL string `yaml:"assertion_ttl,omitempty" json:"assertion_ttl,omitempty"`
}

// OpenShellTLSConfig points at the serving certificate.
type OpenShellTLSConfig struct {
	CertFile string `yaml:"cert_file,omitempty" json:"cert_file,omitempty"`
	KeyFile  string `yaml:"key_file,omitempty" json:"key_file,omitempty"`
}

// OpenShellIdentityConfig holds the trust anchors for the supervisor's
// extension JWT (typ openshell-ext+jwt, alg EdDSA).
type OpenShellIdentityConfig struct {
	// Issuer is the exact expected iss claim: "openshell-gateway:<gateway_id>".
	Issuer string `yaml:"issuer" json:"issuer"`
	// Audience is the exact expected aud claim: the audience configured on
	// the OpenShell registration (default form
	// "urn:openshell:extension:middleware:<name>").
	Audience string `yaml:"audience" json:"audience"`
	// JWKSURL fetches the gateway's published Ed25519 JWKS
	// (<gateway>/.well-known/jwks.json); JWKSFile reads a static copy.
	// Exactly one is required.
	JWKSURL  string `yaml:"jwks_url,omitempty" json:"jwks_url,omitempty"`
	JWKSFile string `yaml:"jwks_file,omitempty" json:"jwks_file,omitempty"`
}

// Defaults for the OpenShell boundary.
const (
	DefaultOpenShellMiddlewareName  = "talon"
	DefaultOpenShellMaxPayloadBytes = int64(4 * 1024 * 1024)
	DefaultOpenShellRequestTimeout  = "10s"
)

func (o *OpenShellConfig) validate() error {
	if !o.Enabled {
		return nil
	}
	if err := o.validateTransport(); err != nil {
		return err
	}
	if err := o.Identity.validate(); err != nil {
		return err
	}
	return o.applyBounds()
}

func (o *OpenShellConfig) validateTransport() error {
	if strings.TrimSpace(o.Listen) == "" {
		return fmt.Errorf("listen is required")
	}
	if !o.AllowInsecureTransport && (o.TLS.CertFile == "" || o.TLS.KeyFile == "") {
		return fmt.Errorf("tls.cert_file and tls.key_file are required (or set allow_insecure_transport: true for local fixtures only)")
	}
	return nil
}

func (i *OpenShellIdentityConfig) validate() error {
	if strings.TrimSpace(i.Issuer) == "" || strings.TrimSpace(i.Audience) == "" {
		return fmt.Errorf("identity.issuer and identity.audience are required")
	}
	if (i.JWKSURL == "") == (i.JWKSFile == "") {
		return fmt.Errorf("identity: exactly one of jwks_url or jwks_file is required")
	}
	if i.JWKSURL != "" && !strings.HasPrefix(i.JWKSURL, "https://") && !strings.HasPrefix(i.JWKSURL, "http://127.0.0.1") && !strings.HasPrefix(i.JWKSURL, "http://localhost") {
		return fmt.Errorf("identity.jwks_url must use https (plaintext is allowed only on loopback)")
	}
	return nil
}

// applyBounds fills defaults and fails closed on out-of-range values.
func (o *OpenShellConfig) applyBounds() error {
	if o.MiddlewareName == "" {
		o.MiddlewareName = DefaultOpenShellMiddlewareName
	}
	if o.MaxPayloadBytes == 0 {
		o.MaxPayloadBytes = DefaultOpenShellMaxPayloadBytes
	}
	if o.MaxPayloadBytes < 0 || o.MaxPayloadBytes > DefaultOpenShellMaxPayloadBytes {
		return fmt.Errorf("max_payload_bytes must be between 1 and %d", DefaultOpenShellMaxPayloadBytes)
	}
	if o.RequestTimeout == "" {
		o.RequestTimeout = DefaultOpenShellRequestTimeout
	}
	d, err := time.ParseDuration(o.RequestTimeout)
	if err != nil || d < 10*time.Millisecond || d > 30*time.Second {
		return fmt.Errorf("request_timeout must be a duration between 10ms and 30s")
	}
	if o.SelfDestination != nil {
		if err := o.SelfDestination.validate(); err != nil {
			return fmt.Errorf("self_destination: %w", err)
		}
	}
	if o.ResponseGovernance != nil {
		if err := o.ResponseGovernance.validate(o.MaxPayloadBytes); err != nil {
			return fmt.Errorf("response_governance: %w", err)
		}
	}
	return nil
}

// DefaultOpenShellSelfDestinationAssertionTTL is the workload assertion
// lifetime when self_destination.assertion_ttl is unset.
const DefaultOpenShellSelfDestinationAssertionTTL = "60s"

var selfDestinationHostRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*(:[0-9]{1,5})?$`)

// splitHostPort splits a validated "host" or "host:port" entry; port 0
// means "any port".
func splitHostPort(entry string) (host string, port uint32) {
	entry = strings.ToLower(strings.TrimSpace(entry))
	if i := strings.LastIndexByte(entry, ':'); i > 0 {
		var p uint64
		for _, ch := range entry[i+1:] {
			if ch < '0' || ch > '9' {
				return entry, 0
			}
			p = p*10 + uint64(ch-'0')
		}
		if p == 0 || p > 65535 {
			return entry[:i], 0
		}
		return entry[:i], uint32(p)
	}
	return entry, 0
}

// providerPort is the port a provider's base_url addresses (scheme default
// when absent).
func (c *GatewayConfig) providerPort(name string) uint32 {
	p, ok := c.Providers[name]
	if !ok {
		return 0
	}
	u, err := url.Parse(p.BaseURL)
	if err != nil {
		return 0
	}
	if _, port := splitHostPort(u.Host); port != 0 {
		return port
	}
	if strings.EqualFold(u.Scheme, "http") {
		return 80
	}
	return 443
}

func (sd *OpenShellSelfDestinationConfig) validate() error {
	if len(sd.Hosts) == 0 {
		return fmt.Errorf("hosts is required")
	}
	if len(sd.Hosts) > 32 {
		return fmt.Errorf("at most 32 hosts")
	}
	seen := map[string]bool{}
	for i, h := range sd.Hosts {
		h = strings.TrimSpace(h)
		if h == "" || len(h) > 259 || !selfDestinationHostRe.MatchString(h) {
			return fmt.Errorf("hosts[%d]: %q is not a lowercase hostname or host:port (no scheme, no path)", i, sd.Hosts[i])
		}
		if host, port := splitHostPort(h); strings.Contains(h, ":") && port == 0 {
			return fmt.Errorf("hosts[%d]: %q has an invalid port", i, h)
		} else if len(host) > 253 {
			return fmt.Errorf("hosts[%d]: hostname too long", i)
		}
		if seen[h] {
			return fmt.Errorf("hosts[%d]: %q is listed twice", i, h)
		}
		seen[h] = true
		sd.Hosts[i] = h
	}
	if sd.AssertionTTL == "" {
		sd.AssertionTTL = DefaultOpenShellSelfDestinationAssertionTTL
	}
	d, err := time.ParseDuration(sd.AssertionTTL)
	if err != nil || d < 5*time.Second || d > 5*time.Minute {
		return fmt.Errorf("assertion_ttl must be a duration between 5s and 5m")
	}
	return nil
}

// IsSelfHost reports whether (host, port) names Talon itself for sandbox
// traffic: an entry without a port matches any port; port 0 in the query
// matches only port-less entries.
func (sd *OpenShellSelfDestinationConfig) IsSelfHost(host string, port uint32) bool {
	if sd == nil {
		return false
	}
	host = strings.ToLower(strings.TrimSpace(host))
	for _, entry := range sd.Hosts {
		eh, ep := splitHostPort(entry)
		if eh != host {
			continue
		}
		if ep == 0 || ep == port {
			return true
		}
	}
	return false
}

// AssertionTTLDuration returns the validated assertion lifetime.
func (sd *OpenShellSelfDestinationConfig) AssertionTTLDuration() time.Duration {
	if sd == nil || sd.AssertionTTL == "" {
		d, _ := time.ParseDuration(DefaultOpenShellSelfDestinationAssertionTTL)
		return d
	}
	d, _ := time.ParseDuration(sd.AssertionTTL)
	return d
}

// RequestTimeoutDuration returns the validated manifest timeout.
func (o *OpenShellConfig) RequestTimeoutDuration() time.Duration {
	d, err := time.ParseDuration(o.RequestTimeout)
	if err != nil {
		return 10 * time.Second
	}
	return d
}

// Defaults for the response hook.
const (
	DefaultOpenShellSettlementTimeout     = "5m"
	DefaultOpenShellMaxCaptureBytes       = int64(1024 * 1024)
	DefaultOpenShellMaxPendingSettlements = 10000
	DefaultOpenShellLedgerRetention       = "720h"
)

func (r *OpenShellResponseGovernanceConfig) validate(maxPayload int64) error {
	if !r.Enabled {
		return nil
	}
	if r.SettlementTimeout == "" {
		r.SettlementTimeout = DefaultOpenShellSettlementTimeout
	}
	d, err := time.ParseDuration(r.SettlementTimeout)
	if err != nil || d < 30*time.Second || d > time.Hour {
		return fmt.Errorf("settlement_timeout must be a duration between 30s and 1h")
	}
	if r.MaxCaptureBytes == 0 {
		r.MaxCaptureBytes = DefaultOpenShellMaxCaptureBytes
	}
	if r.MaxCaptureBytes < 1024 || r.MaxCaptureBytes > DefaultOpenShellMaxPayloadBytes {
		return fmt.Errorf("max_capture_bytes must be between 1024 and %d", DefaultOpenShellMaxPayloadBytes)
	}
	if maxPayload > 0 && r.MaxCaptureBytes > maxPayload {
		return fmt.Errorf("max_capture_bytes must not exceed max_payload_bytes (%d)", maxPayload)
	}
	return r.validateLedger()
}

// validateLedger checks the settlement ledger bounds.
func (r *OpenShellResponseGovernanceConfig) validateLedger() error {
	if r.MaxPending != 0 && (r.MaxPending < 100 || r.MaxPending > 1000000) {
		return fmt.Errorf("max_pending must be between 100 and 1000000")
	}
	if r.LedgerRetention == "" {
		r.LedgerRetention = DefaultOpenShellLedgerRetention
	}
	if lr, err := time.ParseDuration(r.LedgerRetention); err != nil || lr < 24*time.Hour || lr > 365*24*time.Hour {
		return fmt.Errorf("ledger_retention must be a duration between 24h and 8760h")
	}
	return nil
}

// LedgerRetentionDuration is how long terminal ledger rows are kept.
func (r *OpenShellResponseGovernanceConfig) LedgerRetentionDuration() time.Duration {
	if r == nil || r.LedgerRetention == "" {
		d, _ := time.ParseDuration(DefaultOpenShellLedgerRetention)
		return d
	}
	d, err := time.ParseDuration(r.LedgerRetention)
	if err != nil {
		d, _ = time.ParseDuration(DefaultOpenShellLedgerRetention)
	}
	return d
}

// ResponseGovernanceEnabled reports whether the response hook is on.
func (o *OpenShellConfig) ResponseGovernanceEnabled() bool {
	return o != nil && o.Enabled && o.ResponseGovernance != nil && o.ResponseGovernance.Enabled
}

// SettlementTimeoutDuration returns the validated settlement window.
func (r *OpenShellResponseGovernanceConfig) SettlementTimeoutDuration() time.Duration {
	if r == nil || r.SettlementTimeout == "" {
		d, _ := time.ParseDuration(DefaultOpenShellSettlementTimeout)
		return d
	}
	d, _ := time.ParseDuration(r.SettlementTimeout)
	return d
}

// MaxPendingSettlements is the ledger bound (default 10,000).
func (r *OpenShellResponseGovernanceConfig) MaxPendingSettlements() int {
	if r == nil || r.MaxPending <= 0 {
		return DefaultOpenShellMaxPendingSettlements
	}
	return r.MaxPending
}
