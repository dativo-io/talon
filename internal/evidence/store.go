// Package evidence provides an HMAC-signed audit trail for agent invocations.
//
// Every agent run — successful, denied, or failed — produces an Evidence
// record that is signed (HMAC-SHA256) and persisted in SQLite. Records
// support progressive disclosure (index → timeline → full detail) for
// efficient querying and compliance exports (GDPR Art. 30, NIS2 Art. 23).
package evidence

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mattn/go-sqlite3"
	"github.com/rs/zerolog/log"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	"github.com/dativo-io/talon/internal/explanation"
	"github.com/dativo-io/talon/internal/health"
	talonotel "github.com/dativo-io/talon/internal/otel"
	"github.com/dativo-io/talon/internal/requestctx"
)

var tracer = talonotel.Tracer("github.com/dativo-io/talon/internal/evidence")

// Store persists HMAC-signed evidence records in SQLite.
type Store struct {
	db *sql.DB
	// readOnly is set by OpenReadOnly: the connection cannot write.
	readOnly bool
	// immutable is set by OpenForInspection on a store no process had open.
	immutable bool
	// path is the database file the store was opened from ("" for DSNs).
	path string
	// observer receives post-commit notifications for successfully stored evidence.
	observerMu sync.RWMutex
	observer   StoreObserver
	signer     *Signer
}

// StoreObserver receives post-commit notifications for stored evidence rows.
type StoreObserver func(ctx context.Context, ev *Evidence)

// Evidence is the full audit record for a single agent invocation.
type Evidence struct {
	ID                     string          `json:"id"`
	CorrelationID          string          `json:"correlation_id"`
	SessionID              string          `json:"session_id,omitempty"`
	Stage                  string          `json:"stage,omitempty"` // "generation", "judge", or "commit"
	CandidateIndex         int             `json:"candidate_index,omitempty"`
	JudgeScore             float64         `json:"judge_score,omitempty"`
	Selected               bool            `json:"selected,omitempty"`
	Timestamp              time.Time       `json:"timestamp"`
	TenantID               string          `json:"tenant_id"`
	AgentID                string          `json:"agent_id"`
	Team                   string          `json:"team,omitempty"`
	InvocationType         string          `json:"invocation_type"`
	RequestSourceID        string          `json:"request_source_id,omitempty"` // Who triggered: "cli", "cron", "webhook:<name>", or caller-supplied identity (GDPR Art. 30)
	PolicyDecision         PolicyDecision  `json:"policy_decision"`
	Classification         Classification  `json:"classification"`
	AttachmentScan         *AttachmentScan `json:"attachment_scan,omitempty"`
	ToolGovernance         *ToolGovernance `json:"tool_governance,omitempty"`
	Execution              Execution       `json:"execution"`
	ModelRoutingRationale  string          `json:"model_routing_rationale,omitempty"` // Why this model was chosen: "primary", "degraded to fallback", etc.
	SecretsAccessed        []string        `json:"secrets_accessed,omitempty"`
	UpstreamAuthMode       string          `json:"upstream_auth_mode,omitempty"`       // gateway upstream auth mode: secret | client_bearer
	UpstreamKeySource      string          `json:"upstream_key_source,omitempty"`      // gateway key source: client | env
	UpstreamKeyFingerprint string          `json:"upstream_key_fingerprint,omitempty"` // SHA-256 fingerprint prefix; never the key
	GatewayAnnotations     []string        `json:"gateway_annotations,omitempty"`      // constrained gateway runtime annotations
	MemoryWrites           []MemoryWrite   `json:"memory_writes,omitempty"`
	MemoryReads            []MemoryRead    `json:"memory_reads,omitempty"`
	AuditTrail             AuditTrail      `json:"audit_trail"`
	Compliance             Compliance      `json:"compliance"`
	AgentReasoning         string          `json:"agent_reasoning,omitempty"`
	AgentVerified          bool            `json:"agent_verified,omitempty"`
	// LEGACY (#442): the live shadow/log_only/passthrough/observation_only
	// postures that populated these two fields were removed and no current
	// writer sets them. They stay HERE, with these names, tags and this exact
	// position (signed-field rows 31-32), because the HMAC verifier re-marshals
	// this struct: deleting or moving them would make every historical record
	// that carried them unverifiable. Read-only compatibility, not a feature.
	ObservationModeOverride bool              `json:"observation_mode_override,omitempty"`
	ShadowViolations        []ShadowViolation `json:"shadow_violations,omitempty"`
	Status                  string            `json:"status,omitempty"`         // see Status* constants; empty = completed (backward-compatible)
	FailureReason           string            `json:"failure_reason,omitempty"` // Structured failure classification: cost_exceeded, tool_timeout, llm_error, policy_deny, operator_kill, etc.
	Signature               string            `json:"signature"`
	RoutingDecision         *RoutingDecision  `json:"routing_decision,omitempty"` // Provider selection and rejected candidates (EU routing)
	// Semantic cache: set when response was served from cache (Cost=0, CostSaved=estimated LLM cost).
	CacheHit     bool   `json:"cache_hit,omitempty"`
	CacheEntryID string `json:"cache_entry_id,omitempty"`
	// CacheSourceCorrelationID names the source generation's evidence record
	// for a cache hit, so provenance traces back to the original request (#266).
	CacheSourceCorrelationID string             `json:"cache_source_correlation_id,omitempty"`
	CacheSimilarity          float64            `json:"cache_similarity,omitempty"`
	CostSaved                float64            `json:"cost_saved,omitempty"`
	PlanReview               *PlanReviewEvent   `json:"plan_review,omitempty"`
	RetryAttempt             string             `json:"retry_attempt,omitempty"` // X-Talon-Retry-Attempt header from gateway callers
	Explanations             []explanation.Item `json:"explanations,omitempty"`
	PlanID                   string             `json:"plan_id,omitempty"`      // Execution plan ID for audit lineage
	GraphRunID               string             `json:"graph_run_id,omitempty"` // External graph runtime run ID
	// DataFlow links classified input data to its destination (digests only,
	// never raw values). Appended last so pre-existing record signatures
	// remain valid (see docs/reference/evidence-integrity-spec.md §2).
	DataFlow *DataFlow `json:"data_flow,omitempty"`
	// EgressDecision records the gateway egress allow/deny outcome for the
	// request's data tier and destination. Appended after data_flow so
	// pre-existing record signatures remain valid
	// (see docs/reference/evidence-integrity-spec.md §2).
	EgressDecision *EgressDecision `json:"egress_decision,omitempty"`
	// Failover records provider fallback-chain context (failed attempt,
	// fallback decision, or fail-closed outcome). Appended after
	// egress_decision so pre-existing record signatures remain valid
	// (see docs/reference/evidence-integrity-spec.md §2).
	Failover *FailoverContext `json:"failover,omitempty"`
	// Orchestration records client-asserted coding-orchestration identity
	// (session/subagent/parent) observed on gateway requests (#194, spec 1.6).
	// Attribution metadata only — exactly as trustworthy as the caller that
	// presented the tenant key; never a policy input before attestation
	// (#149). Appended after failover per the spec §2 append rule.
	Orchestration *OrchestrationContext `json:"orchestration,omitempty"`
	// SessionBudget records the numbers a session_budget_exceeded gateway deny
	// was decided on (#198, spec 1.8): the caller's session cap, accumulated
	// session spend at evaluation time, and the pre-request estimate. Appended
	// after orchestration per the spec §2 append rule.
	SessionBudget *SessionBudget `json:"session_budget,omitempty"`
	// CostBudget records the agent/org budget window a cost-control event was
	// decided on (#144): the crossed warning threshold on a budget_threshold
	// record, or the binding limit/spend/estimate a budget_exceeded deny saw.
	// Appended after session_budget per the spec §2 append rule.
	CostBudget *CostBudget `json:"cost_budget,omitempty"`
	// WorkloadIdentity records verified workload-identity federation at
	// ingress (#457, spec 1.11): verification outcome and safe principal
	// facts, never the raw credential. Appended after cost_budget per the
	// spec §2 append rule.
	WorkloadIdentity *WorkloadIdentity `json:"workload_identity,omitempty"`
	// Enforcement records who owned the prevention/observation boundary
	// (#146 external-enforcement provenance, spec 1.11). Absent = Talon
	// intercepted on its own boundary. Appended after workload_identity.
	Enforcement *Enforcement `json:"enforcement,omitempty"`
	// ActionLifecycle carries one governed-action lifecycle transition
	// (#458, spec 1.12). Appended after enforcement.
	ActionLifecycle *ActionLifecycle `json:"action_lifecycle,omitempty"`
	// PricingActivation is set only on a pricing_activated installation
	// event (#583, spec 1.13). Appended after action_lifecycle.
	PricingActivation *PricingActivation `json:"pricing_activation,omitempty"`
	// Consumer is the authenticated consumer principal of the request or
	// action (#644, spec 1.14): the stable principal id and type, the
	// department/team configured when the event happened, and the name of
	// the credential that authenticated it. Absent = unknown: a shared
	// use-case key, a path that establishes no consumer, or a record written
	// before the field. Attribution only; never a policy input. Appended
	// after pricing_activation.
	Consumer *requestctx.Consumer `json:"consumer,omitempty"`
	// ContextMounts lists the shared context mounts a native run was given
	// (spec 1.16): each mount's name, the tier it was classified at, the
	// PII types found in it and its count of <private> sections; or the
	// one mount that could not be read or scanned. Never mount text.
	// Absent = the run had no mounts, or the record was written before the
	// field. Appended after consumer.
	ContextMounts []ContextMount `json:"context_mounts,omitempty"`

	// stored holds the indexed columns of the row the record was read from
	// (ColumnMismatch); nil otherwise. Unexported, so never marshaled and
	// never part of the signed bytes.
	stored *storedColumns
}

// SessionBudget is the structured detail of a session-budget deny (#198).
type SessionBudget struct {
	Limit    float64 `json:"limit"`    // caller's max_session_cost at evaluation time
	Spent    float64 `json:"spent"`    // accumulated session spend the rule saw
	Estimate float64 `json:"estimate"` // pre-request estimate added to spend
}

// CostBudget is the structured budget-window context of a cost-control event
// (#144): a warning-threshold crossing (invocation_type budget_threshold) or a
// budget hard-stop deny. Limit is the BINDING cap — the tightest of the
// per-agent resolved cap and the org ceiling, the same number enforcement and
// utilization use (#216/#287).
type CostBudget struct {
	Period       string  `json:"period"`                  // daily | monthly
	Limit        float64 `json:"limit"`                   // binding cap at evaluation time
	Spent        float64 `json:"spent"`                   // window spend the decision saw
	Estimate     float64 `json:"estimate,omitempty"`      // pre-request estimate (deny records)
	ThresholdPct float64 `json:"threshold_pct,omitempty"` // crossed threshold (budget_threshold records)
}

// OrchestrationContext is the client-asserted orchestration identity for one
// gateway request. The gateway ingests it from the neutral X-Talon-* headers
// or a vendor adapter (Claude Code, Codex); it never invents identity.
type OrchestrationContext struct {
	SessionID     string `json:"session_id,omitempty"`      // mirrors the evidence session_id column
	AgentID       string `json:"agent_id,omitempty"`        // subagent identity as asserted by the client
	ParentAgentID string `json:"parent_agent_id,omitempty"` // spawning agent, when nested
	Client        string `json:"client,omitempty"`          // adapter that matched ("claude-code", "codex") or "generic"
	SessionSource string `json:"session_source,omitempty"`  // client_asserted | vendor_asserted | synthetic
	Provenance    string `json:"provenance,omitempty"`      // always "client_asserted" in v1
}

// Failover evidence roles. A failover produces separate signed facts:
// one FailoverRoleFailedAttempt record per failed runtime attempt, plus the
// request's final record carrying FailoverRoleFallbackDecision (a fallback
// provider was dispatched) or FailoverRoleFailClosed (no policy-valid
// candidate existed; the caller received an error and that refusal is a
// successful governance outcome).
const (
	FailoverRoleFailedAttempt    = "failed_attempt"
	FailoverRoleFallbackDecision = "fallback_decision"
	FailoverRoleFailClosed       = "fail_closed"
)

// Structured failure reasons for failover outcomes (Evidence.FailureReason).
// Failed-attempt records carry the reason matching their error class:
// transient (timeout/connection/429/5xx) vs permanent (auth/4xx) — the
// failure_reason and failover.error_class must never contradict each other.
const (
	FailureReasonProviderTransient        = "provider_transient_error"
	FailureReasonProviderPermanent        = "provider_permanent_error"
	FailureReasonNoValidFallbackCandidate = "no_valid_fallback_candidate"
)

// FailoverContext captures why traffic moved between providers, so audits can
// prove both where an answer came from and why it came from there.
type FailoverContext struct {
	// Role is one of the FailoverRole* constants.
	Role string `json:"role"`
	// FailoverGroupID ties the records of ONE failover engagement together
	// (one gateway request, or one LLM call within an agent run). A single
	// correlation ID may legitimately carry several groups — an agentic run
	// makes many LLM calls — so verification is per group, not per
	// correlation ID. Empty on records written before this field existed.
	FailoverGroupID string `json:"failover_group_id,omitempty"`
	// Provider/Region/Model describe the attempt (failed_attempt role) or the
	// provider actually used (fallback_decision role).
	Provider string `json:"provider"`
	Region   string `json:"region,omitempty"`
	Model    string `json:"model,omitempty"`
	// ErrorClass classifies the upstream failure (failed_attempt role):
	// timeout, connection_error, rate_limited, upstream_5xx, ...
	ErrorClass string `json:"error_class,omitempty"`
	// UpstreamStatus is the upstream HTTP status of a failed attempt (0 for
	// transport-level failures).
	UpstreamStatus int `json:"upstream_status,omitempty"`
	// ChainPosition is the candidate's position in the fallback chain
	// (0 = primary).
	ChainPosition int `json:"chain_position"`
	// FallbackRuleID names the config rule that produced the candidate,
	// e.g. "gateway.providers.openai.fallback[1]".
	FallbackRuleID string `json:"fallback_rule_id,omitempty"`
	// SovereigntyMode is the effective data-sovereignty mode at decision time.
	SovereigntyMode string `json:"sovereignty_mode,omitempty"`
	// SovereigntyCheck is the sovereignty filter outcome for the dispatched
	// candidate: "allowed", "denied", or "not_evaluated".
	SovereigntyCheck string `json:"sovereignty_check,omitempty"`
	// FailedAttemptIDs are the evidence IDs of the failed-attempt records this
	// decision is based on (fallback_decision and fail_closed roles).
	FailedAttemptIDs []string `json:"failed_attempt_ids,omitempty"`
	// SkippedCandidates are chain candidates refused by a policy filter before
	// any provider call was made — distinct from failed runtime attempts. An
	// entry at chain position 0 is a same-provider retry that admission
	// refused (#580); the attempts made on that provider have their own
	// failed-attempt records.
	SkippedCandidates []SkippedCandidate `json:"skipped_candidates,omitempty"`
	// Retry is the same-provider retry ordinal of a failed attempt (#139):
	// 0/absent = the first attempt on the provider, 1 = the first retry.
	// Appended at the end of the struct per the spec §2 nested append rule.
	Retry int `json:"retry,omitempty"`
}

// SkippedCandidate is a fallback candidate refused by a candidate filter
// (e.g. sovereignty) before dispatch: Talon did not send it this attempt.
type SkippedCandidate struct {
	Provider      string `json:"provider"`
	Model         string `json:"model,omitempty"`
	ChainPosition int    `json:"chain_position"`
	Filter        string `json:"filter"`
	Reason        string `json:"reason"`
}

// EgressDecision records the outcome of matching a gateway request against
// the configured egress policy (data tier x destination provider/region).
// Present only when an egress policy is configured for the caller; produced
// for both allowed and denied requests so auditors can prove the control ran.
type EgressDecision struct {
	Tier        int    `json:"tier"`
	Provider    string `json:"provider"`
	Region      string `json:"region,omitempty"`
	Decision    string `json:"decision"`               // "allow" | "deny"
	MatchedRule string `json:"matched_rule,omitempty"` // e.g. "tier_2:allowed_regions" or "default_action"
	Reason      string `json:"reason,omitempty"`       // machine code, e.g. egress_tier_destination_disallowed
	// Source names the boundary layer that made the decision — "organization"
	// or "agent" — so the signed record states WHICH of the two intersected
	// egress policies was decisive (#266 review round 6).
	Source string `json:"source,omitempty"`
	// Retention is what a provider retention limit made of the destination
	// (#766). Absent when no layer sets a limit, as in every record written
	// before the limit existed.
	Retention *EgressRetention `json:"retention,omitempty"`
}

// EgressRetention records a provider retention limit and what the operator
// declares about the destination it was held to. The declaration is the
// operator's (provider_retention_days of the provider entry): Talon does not
// read a provider's settings and cannot verify the period.
type EgressRetention struct {
	// DeclaredDays is how many days the provider keeps the data of a request
	// sent to the entry, as the operator declares it. Absent when the entry
	// declares none; an explicit 0 is recorded as 0.
	DeclaredDays *int `json:"declared_days,omitempty"`
	// MaxDays is the limit in effect: the stricter of the organization's and
	// the agent's max_provider_retention_days.
	MaxDays int `json:"max_days"`
	// Source is the layer whose limit is in effect: "organization" or
	// "agent"; the organization when both set the same limit.
	Source string `json:"source"`
	// Decision is "allow" when the declared period is within the limit, and
	// "deny" when it is longer or the entry declares none.
	Decision string `json:"decision"`
}

// EgressDecision.Source values: the boundary layer that was decisive.
const (
	EgressSourceOrganization = "organization"
	EgressSourceAgent        = "agent"
)

// PlanReviewEvent captures human oversight actions performed on execution plans.
type PlanReviewEvent struct {
	PlanID          string `json:"plan_id"`
	EventType       string `json:"event_type"` // "plan_approved" | "plan_rejected" | "plan_modified"
	ReviewedBy      string `json:"reviewed_by,omitempty"`
	PreviousStatus  string `json:"previous_status,omitempty"`
	Reason          string `json:"reason,omitempty"`
	AnnotationCount int    `json:"annotation_count,omitempty"`
}

// CostEstimate holds per-request cost estimation (pre-call estimate or post-call actual).
type CostEstimate struct {
	ProviderID   string  `json:"provider_id"`
	Model        string  `json:"model"`
	InputTokens  int     `json:"input_tokens"`
	OutputTokens int     `json:"output_tokens"`
	EstimatedUSD float64 `json:"estimated_usd"`
	PricingKnown bool    `json:"pricing_known"`
}

// RoutingDecision records which provider/model was selected and why others were rejected.
type RoutingDecision struct {
	SelectedProvider   string              `json:"selected_provider"`
	SelectedModel      string              `json:"selected_model"`
	RejectedCandidates []RejectedCandidate `json:"rejected_candidates,omitempty"`
	PreRequestEstimate *CostEstimate       `json:"pre_request_estimate,omitempty"`
	PostRequestCost    *CostEstimate       `json:"post_request_cost,omitempty"`
}

// RejectedCandidate is a provider that was considered but rejected by routing policy.
type RejectedCandidate struct {
	ProviderID string `json:"provider_id"`
	Reason     string `json:"reason"`
}

// ShadowViolation is the LEGACY element type of Evidence.ShadowViolations
// (#442): no current code writes it; it is retained verbatim so historical
// records keep verifying.
type ShadowViolation struct {
	Type   string `json:"type"`   // "pii_block", "rate_limit", "attachment_block", "tool_block", "policy_deny"
	Detail string `json:"detail"` // Human-readable: "PII detected: EMAIL, IBAN"
	Action string `json:"action"` // What enforce mode would do: "block", "redact", "strip"
}

// PolicyDecision captures the OPA evaluation result.
type PolicyDecision struct {
	Allowed       bool     `json:"allowed"`
	Action        string   `json:"action"`
	Reasons       []string `json:"reasons,omitempty"`
	PolicyVersion string   `json:"policy_version"`
	// PolicyDigests identifies the exact policy state a gateway decision was
	// made against (#266 review round 4): the organization baseline, the
	// agent policy, the destination provider constraints, and the resolved
	// effective policy. An auditor can prove which configuration produced the
	// decision, not merely that one did. Absent on native/pre-#266 records.
	PolicyDigests *PolicyDigests `json:"policy_digests,omitempty"`
}

// PolicyDigests are SHA-256 digests of the canonical policy components that
// produced an effective-policy decision. Each is hex-encoded; empty when the
// component was not applicable to the request.
type PolicyDigests struct {
	Organization string `json:"organization,omitempty"`
	Agent        string `json:"agent,omitempty"`
	Provider     string `json:"provider,omitempty"`
	Effective    string `json:"effective,omitempty"`
}

// Classification captures PII detection results.
type Classification struct {
	InputTier         int      `json:"input_tier"`
	OutputTier        int      `json:"output_tier"`
	PIIDetected       []string `json:"pii_detected,omitempty"`
	PIIRedacted       bool     `json:"pii_redacted"`
	InputPIIRedacted  bool     `json:"input_pii_redacted,omitempty"`
	OutputPIIDetected bool     `json:"output_pii_detected,omitempty"`
	OutputPIITypes    []string `json:"output_pii_types,omitempty"`
	// Scanner identifies the scan engine (and failure kind, when a scanner
	// failure drove a fail-closed block). Optional; absent on records
	// predating external scanner support.
	Scanner *ScannerInfo `json:"scanner,omitempty"`
	// ToolContent records the observation-only PII scan of tool-related
	// request content (tool_use inputs, tool_result outputs, function-call
	// arguments) that the enforcement pipeline does not act on. Detection is
	// evidence-only in v1 (#212): enforcement waits on per-block-type tool
	// redaction. Additive omitempty per spec §2 append rule (spec 1.5);
	// absent on older records and when scan_tool_content is off.
	ToolContent *ToolContentScan `json:"tool_content,omitempty"`
	// ResponseScan states how the response-side PII control was applied:
	// post-delivery observation (streamed warn), pre-write observation
	// (non-streaming warn) or preventive (redact/block), and whether the
	// scan covered the whole response (#476). Additive omitempty per spec §2
	// append rule (spec 1.10); absent on older records and when the response
	// action is allow.
	ResponseScan *ResponseScan `json:"response_scan,omitempty"`
}

// ToolContentScan is the evidence-only PII observation over tool-related
// request content. It never influences allow/deny or redaction in v1.
type ToolContentScan struct {
	Scanned     bool     `json:"scanned"` // false = scanner error; content forwarded unscanned
	HasPII      bool     `json:"has_pii,omitempty"`
	EntityTypes []string `json:"entity_types,omitempty"` // unique detected entity types (e.g. EMAIL, IBAN)
	EntityCount int      `json:"entity_count,omitempty"`
}

// ToolGovernance captures tool filtering/blocking decisions for gateway requests.
type ToolGovernance struct {
	ToolsRequested []string `json:"tools_requested,omitempty"`
	ToolsFiltered  []string `json:"tools_filtered,omitempty"`
	ToolsForwarded []string `json:"tools_forwarded,omitempty"`
}

// AttachmentScan captures prompt injection scan results and PII detected in attachment content.
type AttachmentScan struct {
	FilesProcessed           int      `json:"files_processed"`
	InjectionsDetected       int      `json:"injections_detected"`
	ActionTaken              string   `json:"action_taken"`
	BlockedFiles             []string `json:"blocked_files,omitempty"`
	PIIDetectedInAttachments []string `json:"pii_detected_in_attachments,omitempty"` // entity types (e.g. email, iban)
	AttachmentTier           int      `json:"attachment_tier,omitempty"`             // max tier across all attachment texts (0-2)
}

// Execution captures LLM call details.
type Execution struct {
	ModelUsed     string   `json:"model_used"`
	OriginalModel string   `json:"original_model,omitempty"`
	Degraded      bool     `json:"degraded,omitempty"`
	ToolsCalled   []string `json:"tools_called,omitempty"`
	Cost          float64  `json:"cost"`
	EstimatedCost float64  `json:"estimated_cost,omitempty"`
	// Currency is the ISO-4217 unit Cost/EstimatedCost are denominated in,
	// stamped from the active pricing table at write time (#216). Additive
	// omitempty; records that predate the field default to USD at render
	// time (the shipped tables were always USD-denominated).
	Currency     string     `json:"currency,omitempty"`
	Tokens       TokenUsage `json:"tokens"`
	MemoryTokens int        `json:"memory_tokens,omitempty"` // tokens injected from memory context
	DurationMS   int64      `json:"duration_ms"`
	TTFTMS       int64      `json:"ttft_ms,omitempty"` // time to first token (streaming)
	TPOTMS       float64    `json:"tpot_ms,omitempty"` // time per output token (streaming)
	Error        string     `json:"error,omitempty"`
	// PricingBasis records how Cost was derived (#196): one of the recorded
	// bases of the financial vocabulary (internal/economics), for example
	// "table", "cache_fallback_input_rate" (cache tokens priced at the input
	// rate because cache rates were absent) or "default_estimate" (no
	// pricing table). PricingKnown is false when the
	// model/provider was not in the pricing table. Additive omitempty.
	PricingBasis string `json:"pricing_basis,omitempty"`
	PricingKnown bool   `json:"pricing_known,omitempty"`
	// PricingRevision / PricingDigest identify the pricing the amount was
	// calculated with (spec 1.13, #583): the revision the pricing declared
	// (absent when it declared none) and the semantic digest of its
	// effective values. PricingRates are the rates that pricing applied to
	// this model, enough to recompute Cost from Tokens; set only when the
	// amount was priced from usage. All absent on records written before:
	// their pricing is unknown and they are never repriced. Additive
	// omitempty per the §2 append rule.
	PricingRevision string        `json:"pricing_revision,omitempty"`
	PricingDigest   string        `json:"pricing_digest,omitempty"`
	PricingRates    *PricingRates `json:"pricing_rates,omitempty"`
}

// PricingRates are one model's per-1M-token rates as the pricing table
// declared them. A zero cache rate means cache tokens were priced at the
// input rate (pricing_basis cache_fallback_input_rate); all zero is a
// provider declared zero-cost.
type PricingRates struct {
	InputPer1M      float64 `json:"input_per_1m"`
	OutputPer1M     float64 `json:"output_per_1m"`
	CacheReadPer1M  float64 `json:"cache_read_per_1m"`
	CacheWritePer1M float64 `json:"cache_write_per_1m"`
	// CacheWriteExtendedPer1M is the rate of the extended cache-write
	// retention class (spec 1.15, #584); absent when the pricing declared
	// none. Additive omitempty.
	CacheWriteExtendedPer1M float64 `json:"cache_write_extended_per_1m,omitempty"`
	// HighestPromptTier says the rates are those of the highest
	// prompt-length tier of a model the provider prices by prompt length
	// (spec 1.15, #584): the amount is an upper estimate for a prompt in a
	// lower tier, not the provider's charge. Additive omitempty.
	HighestPromptTier bool `json:"highest_prompt_tier,omitempty"`
}

// ContextMount is one shared context mount of a native run (spec 1.16).
type ContextMount struct {
	Name            string   `json:"name"`
	Tier            int      `json:"tier"`
	PIITypes        []string `json:"pii_types,omitempty"`
	PrivateSections int      `json:"private_sections,omitempty"`
	// Unavailable marks the mount that could not be read or scanned; the
	// run was refused and the other fields are not set.
	Unavailable bool `json:"unavailable,omitempty"`
}

// PricingActivation is the pricing one `talon serve` process loaded at
// start (spec 1.13, #583), recorded as the installation event
// pricing_activated: the loaded source (never assumed from the file on
// disk), the declared revision, the semantic digest and the currency.
type PricingActivation struct {
	Source         string `json:"source"`
	Path           string `json:"path,omitempty"`
	Version        string `json:"version,omitempty"`
	Revision       string `json:"revision,omitempty"`
	Digest         string `json:"digest"`
	Currency       string `json:"currency"`
	FallbackReason string `json:"fallback_reason,omitempty"`
}

// TokenUsage captures input/output token counts.
type TokenUsage struct {
	Input  int `json:"input"`
	Output int `json:"output"`
	// CacheRead/CacheWrite are prompt-cache read/write token counts (#196).
	// Input excludes cache tokens (normalized per provider family). Additive
	// omitempty per evidence-integrity spec §2 append rule.
	CacheRead  int `json:"cache_read,omitempty"`
	CacheWrite int `json:"cache_write,omitempty"`
	// CacheWriteExtended is the part of CacheWrite the provider reported in
	// its extended retention class. CacheReported is true only when the
	// provider's usage carried its documented cache fields as valid
	// numbers: an absent cache count is then a reported zero, and without
	// it an absent count is unknown (spec 1.15, #584). Additive omitempty.
	//
	// CacheIncomplete is true when the record carries a cache count above
	// zero that is not a complete report: a read without the provider's
	// write field, a write in an unknown retention class. The counts are
	// what the provider said and are priced; the cache figures of the
	// record are not known in full. A record written before the fact
	// existed has neither flag: its counts are observations whose
	// completeness was never recorded, and are read as before.
	CacheWriteExtended int  `json:"cache_write_extended,omitempty"`
	CacheReported      bool `json:"cache_reported,omitempty"`
	CacheIncomplete    bool `json:"cache_incomplete,omitempty"`
}

// MemoryWrite records a soul directory write.
type MemoryWrite struct {
	Category string `json:"category"`
	EntryID  string `json:"entry_id"`
}

// MemoryRead records a memory entry that was injected into the LLM prompt.
type MemoryRead struct {
	EntryID    string `json:"entry_id"`
	TrustScore int    `json:"trust_score"`
}

// AuditTrail contains content hashes for integrity verification.
type AuditTrail struct {
	InputHash  string `json:"input_hash"`
	OutputHash string `json:"output_hash"`
}

// Compliance records regulatory framework alignment.
type Compliance struct {
	Frameworks   []string `json:"frameworks"`
	DataLocation string   `json:"data_location"`
}

// StepEvidence is a per-step audit record within an agent run (e.g. one LLM call or one tool call).
// Linked to the parent Evidence via CorrelationID. Signed individually for integrity.
type StepEvidence struct {
	ID              string    `json:"id"`
	CorrelationID   string    `json:"correlation_id"`
	SessionID       string    `json:"session_id,omitempty"`
	Stage           string    `json:"stage,omitempty"` // "generation", "judge", or "commit"
	CandidateIndex  int       `json:"candidate_index,omitempty"`
	JudgeScore      float64   `json:"judge_score,omitempty"`
	Selected        bool      `json:"selected,omitempty"`
	TenantID        string    `json:"tenant_id"`
	AgentID         string    `json:"agent_id"`
	StepIndex       int       `json:"step_index"`
	Type            string    `json:"type"` // "llm_call" or "tool_call"
	ToolName        string    `json:"tool_name,omitempty"`
	InputHash       string    `json:"input_hash,omitempty"`
	OutputHash      string    `json:"output_hash,omitempty"`
	InputSummary    string    `json:"input_summary,omitempty"` // Truncated for audit readability
	OutputSummary   string    `json:"output_summary,omitempty"`
	DurationMS      int64     `json:"duration_ms"`
	Cost            float64   `json:"cost"`
	Status          string    `json:"status,omitempty"` // "pending", "completed", "failed"; empty = completed
	Error           string    `json:"error,omitempty"`
	ValidationError string    `json:"validation_error,omitempty"`
	Timestamp       time.Time `json:"timestamp"`
	Signature       string    `json:"signature"`
	PlanID          string    `json:"plan_id,omitempty"`      // Execution plan ID for audit lineage
	GraphRunID      string    `json:"graph_run_id,omitempty"` // External graph runtime run ID
}

// GraphSummary is a run-level summary record for external graph executions.
// Linked to step evidence via GraphRunID and to plan review via PlanID.
type GraphSummary struct {
	ID                  string    `json:"id"`
	GraphRunID          string    `json:"graph_run_id"`
	PlanID              string    `json:"plan_id,omitempty"`
	SessionID           string    `json:"session_id,omitempty"`
	TenantID            string    `json:"tenant_id"`
	AgentID             string    `json:"agent_id"`
	Framework           string    `json:"framework"`
	NodeCount           int       `json:"node_count"`
	StepCount           int       `json:"step_count"`
	RetryCount          int       `json:"retry_count"`
	BranchPath          []string  `json:"branch_path,omitempty"`
	PolicyInterventions int       `json:"policy_interventions"`
	TotalCost           float64   `json:"total_cost"`
	TotalDurationMS     int64     `json:"total_duration_ms"`
	FinalOutcome        string    `json:"final_outcome"` // "completed", "failed", "aborted", "denied"
	Timestamp           time.Time `json:"timestamp"`
	Signature           string    `json:"signature"`
}

// evidenceDSN derives the go-sqlite3 DSN for the evidence database. A
// caller-supplied DSN (containing "?") keeps its options but still gets
// foreign-key enforcement unless it set it explicitly; the in-memory
// database gets enforcement only.
func evidenceDSN(dbPath string) string {
	const fk = "_foreign_keys=on"
	switch {
	case strings.Contains(dbPath, "?"):
		if strings.Contains(dbPath, "_foreign_keys=") || strings.Contains(dbPath, "_fk=") {
			return dbPath
		}
		return dbPath + "&" + fk
	case dbPath == ":memory:":
		return dbPath + "?" + fk
	default:
		return dbPath + "?_journal_mode=WAL&_busy_timeout=5000&_txlock=immediate&" + fk
	}
}

// createSchema runs the idempotent schema statements. Processes that open a
// new store at the same moment contend for its first lock while the file is
// put into WAL mode, and SQLite answers that contention with SQLITE_BUSY
// without consulting the busy timeout; within that same bound (5 s, the
// DSN's _busy_timeout) the statements are run again. Any other error is
// returned at once (#575).
func createSchema(db *sql.DB, schema string) error {
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, err := db.ExecContext(context.Background(), schema)
		var se sqlite3.Error
		if err == nil || !errors.As(err, &se) || se.Code != sqlite3.ErrBusy || time.Now().After(deadline) {
			return err
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// ensureColumn adds column to a table created before the column existed
// (SQLite has no ADD COLUMN IF NOT EXISTS). The column counts as present
// when the table already has it, when the ALTER succeeds, or when another
// process added it meanwhile; otherwise the error is returned. It used to be
// ignored: a process whose ALTER lost a lock race on a fresh store ran
// without the column, and every read or write naming it failed with "no
// such column" (#575).
func ensureColumn(db *sql.DB, table, column, colType string) error {
	ctx := context.Background()
	has := func() bool {
		var n int
		return db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?`, table, column).Scan(&n) == nil && n > 0
	}
	if has() {
		return nil
	}
	_, err := db.ExecContext(ctx, fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s", table, column, colType))
	if err == nil || has() {
		return nil
	}
	return fmt.Errorf("adding column %s.%s: %w", table, column, err)
}

// Generic evidence record statuses. An empty Status is read as completed
// for records written before the field existed, which is why every writer
// of an ambiguous or non-final outcome must set one explicitly.
const (
	StatusQueued     = "queued"
	StatusRunning    = "running"
	StatusCompleted  = "completed"
	StatusFailed     = "failed"
	StatusTerminated = "terminated"
	StatusBlocked    = "blocked"
	StatusDenied     = "denied"
	// StatusUnknown: the governed effect may or may not have happened and
	// no trustworthy outcome exists (#458). Never completed.
	StatusUnknown = "unknown"
	// StatusCancelled: the operation was closed before any effect
	// (rejected, expired or invalidated approval).
	StatusCancelled = "cancelled"
)

// NewStore creates an evidence store with HMAC signing.
func NewStore(dbPath string, signingKey string) (*Store, error) {
	// WAL + busy timeout match the sibling stores on this file; immediate
	// transactions make every BeginTx take the write lock up front so
	// concurrent action-lifecycle transactions (#458) queue instead of
	// failing with SQLITE_BUSY on a deferred upgrade. Foreign keys are
	// enforced per connection (SQLite defaults them OFF): the action tables
	// declare REFERENCES that are otherwise decorative.
	db, err := sql.Open("sqlite3", evidenceDSN(dbPath))
	if err != nil {
		return nil, fmt.Errorf("opening evidence database: %w", err)
	}

	schema := `
	CREATE TABLE IF NOT EXISTS evidence (
		id TEXT PRIMARY KEY,
		correlation_id TEXT NOT NULL,
		timestamp TIMESTAMP NOT NULL,
		tenant_id TEXT NOT NULL,
		agent_id TEXT NOT NULL,
		invocation_type TEXT NOT NULL,
		evidence_json TEXT NOT NULL,
		signature TEXT NOT NULL,
		session_id TEXT,
		stage TEXT,
		candidate_index INTEGER DEFAULT 0,
		judge_score REAL DEFAULT 0,
		selected INTEGER DEFAULT 0,
		plan_id TEXT,
		graph_run_id TEXT
	);

	CREATE INDEX IF NOT EXISTS idx_evidence_tenant ON evidence(tenant_id);
	CREATE INDEX IF NOT EXISTS idx_evidence_agent ON evidence(agent_id);
	CREATE INDEX IF NOT EXISTS idx_evidence_timestamp ON evidence(timestamp);
	CREATE INDEX IF NOT EXISTS idx_evidence_correlation ON evidence(correlation_id);

	CREATE TABLE IF NOT EXISTS step_evidence (
		id TEXT PRIMARY KEY,
		correlation_id TEXT NOT NULL,
		tenant_id TEXT NOT NULL,
		agent_id TEXT NOT NULL,
		step_index INTEGER NOT NULL,
		step_type TEXT NOT NULL,
		tool_name TEXT,
		step_json TEXT NOT NULL,
		signature TEXT NOT NULL,
		timestamp TIMESTAMP NOT NULL,
		session_id TEXT,
		stage TEXT,
		candidate_index INTEGER DEFAULT 0,
		judge_score REAL DEFAULT 0,
		selected INTEGER DEFAULT 0,
		plan_id TEXT,
		graph_run_id TEXT
	);
	CREATE INDEX IF NOT EXISTS idx_step_evidence_correlation ON step_evidence(correlation_id);
	`

	if err := createSchema(db, schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("creating evidence schema: %w", err)
	}

	// A store created before these columns existed gains them here; a new
	// store has them from its CREATE TABLE, so concurrent first opens never
	// race on an ALTER (#575).
	for _, table := range []string{"evidence", "step_evidence"} {
		for _, c := range []struct{ name, typ string }{
			{"session_id", "TEXT"},
			{"stage", "TEXT"},
			{"candidate_index", "INTEGER DEFAULT 0"},
			{"judge_score", "REAL DEFAULT 0"},
			{"selected", "INTEGER DEFAULT 0"},
			{"plan_id", "TEXT"},
			{"graph_run_id", "TEXT"},
		} {
			if err := ensureColumn(db, table, c.name, c.typ); err != nil {
				_ = db.Close()
				return nil, fmt.Errorf("migrating evidence schema: %w", err)
			}
		}
	}

	_, _ = db.ExecContext(context.Background(), "CREATE INDEX IF NOT EXISTS idx_evidence_session ON evidence(session_id)")
	// "The newest record of one invocation type of one use case" (#472): the
	// observed-traffic projection asks this per interception boundary. With
	// this index each question is one ordered range read ending at LIMIT,
	// whatever the size of the store or of the use case's history.
	_, _ = db.ExecContext(context.Background(), "CREATE INDEX IF NOT EXISTS idx_evidence_tenant_agent_type_ts ON evidence(tenant_id, agent_id, invocation_type, timestamp)")
	// Budget admission reads one use case's spend on every gateway request
	// (CostDayAndMonth, #575). This index holds the exact cost expression that
	// read sums, after the columns it filters on, so SQLite answers the sum
	// from the index without loading or parsing any record's JSON.
	// Older binaries ignore it; SQLite maintains it on their inserts too.
	_, _ = db.ExecContext(context.Background(), "CREATE INDEX IF NOT EXISTS idx_evidence_tenant_agent_ts_cost ON evidence(tenant_id, agent_id, timestamp, "+costExpr+")")
	// "Which registrations have no terminal record" (#472 review) starts from
	// the registration intents alone: a partial index over exactly those
	// rows, so the question costs the number of registrations ever made, not
	// the size of the store, and no bound on "the newest N intents" can hide
	// an old unresolved one.
	_, _ = db.ExecContext(context.Background(), "CREATE INDEX IF NOT EXISTS idx_evidence_registration_intent ON evidence(agent_id, timestamp) WHERE invocation_type = 'agent_registration_intent'")
	// "The newest Action Gateway record of one lifecycle EVENT of one use
	// case" (#472 review): the event is inside the signed JSON, so it is
	// indexed as an expression over the action lifecycle rows only. The
	// lookup is then one ordered range read per event, and later reviewer or
	// system events cannot push an application's request out of a window.
	_, _ = db.ExecContext(context.Background(), "CREATE INDEX IF NOT EXISTS idx_evidence_action_event ON evidence(tenant_id, agent_id, json_extract(evidence_json, '$.action_lifecycle.event'), timestamp) WHERE invocation_type = 'action_lifecycle'")
	// Covering index for the session read model (#535): observed-session
	// discovery groups by (tenant, session, agent) and timeline pages walk
	// (session, tenant, agent, timestamp); both resolve from this index
	// without touching evidence_json.
	_, _ = db.ExecContext(context.Background(), "CREATE INDEX IF NOT EXISTS idx_evidence_tenant_session_agent_ts ON evidence(tenant_id, session_id, agent_id, timestamp) WHERE session_id IS NOT NULL AND session_id <> ''")
	// Timeline pages read a session in (timestamp, id) order with a keyset
	// cursor and a LIMIT; this index makes each page an ordered range read
	// instead of a sort of the whole session per page (#535 review).
	_, _ = db.ExecContext(context.Background(), "CREATE INDEX IF NOT EXISTS idx_evidence_session_ts_id ON evidence(session_id, timestamp, id) WHERE session_id IS NOT NULL AND session_id <> ''")
	// Partial index for the metrics sessions block (#199): only rows with an
	// orchestration block qualify, so the recent-sessions query scans asserted
	// traffic only instead of json_extract-ing every evidence row.
	_, _ = db.ExecContext(context.Background(), "CREATE INDEX IF NOT EXISTS idx_evidence_orch_session ON evidence(session_id, timestamp) WHERE json_extract(evidence_json, '$.orchestration') IS NOT NULL")
	_, _ = db.ExecContext(context.Background(), "CREATE INDEX IF NOT EXISTS idx_step_evidence_session ON step_evidence(session_id)")
	_, _ = db.ExecContext(context.Background(), "CREATE INDEX IF NOT EXISTS idx_evidence_graph_run ON evidence(graph_run_id)")
	// Expression indexes for the external-runtime reference lookups (#482):
	// `audit list --runtime-ref` is a complete, indexed query over the
	// sandbox reference a record carries in enforcement.runtime.reference
	// (decisions, settlements, hop-established action lifecycle) or in
	// workload_identity.subject (imported containment events).
	_, _ = db.ExecContext(context.Background(), "CREATE INDEX IF NOT EXISTS idx_evidence_runtime_ref ON evidence(json_extract(evidence_json, '$.enforcement.runtime.reference'), timestamp)")
	_, _ = db.ExecContext(context.Background(), "CREATE INDEX IF NOT EXISTS idx_evidence_workload_subject ON evidence(json_extract(evidence_json, '$.workload_identity.subject'), timestamp)")
	_, _ = db.ExecContext(context.Background(), "CREATE INDEX IF NOT EXISTS idx_step_evidence_graph_run ON step_evidence(graph_run_id)")

	_, _ = db.ExecContext(context.Background(), `
		CREATE TABLE IF NOT EXISTS graph_summaries (
			id TEXT PRIMARY KEY,
			graph_run_id TEXT NOT NULL,
			plan_id TEXT,
			session_id TEXT,
			tenant_id TEXT NOT NULL,
			agent_id TEXT NOT NULL,
			framework TEXT,
			node_count INTEGER DEFAULT 0,
			step_count INTEGER DEFAULT 0,
			retry_count INTEGER DEFAULT 0,
			policy_interventions INTEGER DEFAULT 0,
			total_cost REAL DEFAULT 0,
			total_duration_ms INTEGER DEFAULT 0,
			final_outcome TEXT,
			summary_json TEXT NOT NULL,
			signature TEXT NOT NULL,
			timestamp TIMESTAMP NOT NULL
		);
		CREATE INDEX IF NOT EXISTS idx_graph_summaries_run ON graph_summaries(graph_run_id);
		CREATE INDEX IF NOT EXISTS idx_graph_summaries_tenant ON graph_summaries(tenant_id);
	`)

	signer, err := NewSigner(signingKey)
	if err != nil {
		return nil, fmt.Errorf("creating signer: %w", err)
	}

	return &Store{
		db:     db,
		signer: signer,
		path:   dbPath,
	}, nil
}

// Close releases the database connection.
func (s *Store) Close() error {
	return s.db.Close()
}

// SetStoreObserver updates the optional post-commit observer for Store().
func (s *Store) SetStoreObserver(fn StoreObserver) {
	s.observerMu.Lock()
	defer s.observerMu.Unlock()
	s.observer = fn
}

func (s *Store) notifyStored(ctx context.Context, ev *Evidence) {
	s.observerMu.RLock()
	observer := s.observer
	s.observerMu.RUnlock()
	if observer == nil {
		return
	}
	defer func() {
		if r := recover(); r != nil {
			log.Error().
				Str("evidence_id", ev.ID).
				Interface("panic", r).
				Msg("evidence_store_observer_panicked")
		}
	}()
	observer(ctx, ev)
}

// Store saves evidence with an HMAC signature.
func (s *Store) Store(ctx context.Context, ev *Evidence) error {
	return s.storeWith(ctx, s.db, ev)
}

// TxWriter records evidence inside a caller-owned transaction (#146/#458).
// Rows are signed and inserted immediately (so the transaction carries
// state + evidence atomically), but every post-commit projection — health
// success, metrics, the store observer — is deferred until the caller
// reports that the transaction COMMITTED. A rolled-back transaction leaves
// no row and emits no notification, so projections can never describe
// evidence that does not exist.
type TxWriter struct {
	s       *Store
	pending []*Evidence
}

// NewTxWriter starts collecting evidence for one transaction.
func (s *Store) NewTxWriter() *TxWriter { return &TxWriter{s: s} }

// Store signs and inserts ev in tx. No projection fires yet.
func (w *TxWriter) Store(ctx context.Context, tx *sql.Tx, ev *Evidence) error {
	if err := w.s.insertSigned(ctx, tx, ev); err != nil {
		return err
	}
	w.pending = append(w.pending, ev)
	return nil
}

// Committed must be called exactly once after tx.Commit() succeeded: it
// fires health/metrics/observer for every record written in the
// transaction, in write order.
func (w *TxWriter) Committed(ctx context.Context) {
	for _, ev := range w.pending {
		health.MarkEvidenceWriteSuccess(time.Now().UTC())
		RecordEvidenceStored(ctx, ev.InvocationType)
		w.s.notifyStored(ctx, ev)
	}
	w.pending = nil
}

// Discard forgets pending records after a rollback (nothing is emitted).
func (w *TxWriter) Discard() { w.pending = nil }

// Pending reports how many records await commit (tests/diagnostics).
func (w *TxWriter) Pending() int { return len(w.pending) }

// DB exposes the underlying handle for repositories that live in the
// evidence database and must commit state atomically with evidence rows
// (internal/action). Callers must not use it to write evidence directly.
func (s *Store) DB() *sql.DB { return s.db }

type sqlExecer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func (s *Store) storeWith(ctx context.Context, exec sqlExecer, ev *Evidence) error {
	if err := s.insertSigned(ctx, exec, ev); err != nil {
		return err
	}
	health.MarkEvidenceWriteSuccess(time.Now().UTC())
	RecordEvidenceStored(ctx, ev.InvocationType)
	s.notifyStored(ctx, ev)
	return nil
}

// insertSigned canonicalizes, signs and inserts one record through exec
// (a *sql.DB or a *sql.Tx). It performs NO post-commit projection: the
// caller decides when the write is durable.
func (s *Store) insertSigned(ctx context.Context, exec sqlExecer, ev *Evidence) error {
	ctx, span := tracer.Start(ctx, "evidence.store",
		trace.WithAttributes(
			attribute.String("evidence.id", ev.ID),
			attribute.String("tenant_id", ev.TenantID),
			attribute.String("agent_id", ev.AgentID),
		))
	defer span.End()

	// Persist the timestamp in UTC. The mattn/go-sqlite3 driver serializes a
	// time.Time with its original offset (e.g. "2026-07-08 18:00:00-08:00"), and
	// cost-window queries compare those strings lexicographically — so a record
	// written in server-local time gets bucketed into the wrong UTC day around
	// midnight, making budget enforcement and `talon costs` disagree (#216).
	// Normalizing here (before signing) keeps the same instant, renders it in UTC,
	// and makes every window comparison apples-to-apples. .UTC() is a no-op when
	// the timestamp is already UTC or zero.
	ev.Timestamp = ev.Timestamp.UTC()

	if len(ev.Explanations) == 0 {
		policyRef := ""
		if ev.PolicyDecision.PolicyVersion != "" {
			policyRef = "policy:" + ev.PolicyDecision.PolicyVersion
		}
		facts := explanation.BuildLegacyFacts(
			ev.PolicyDecision.Allowed,
			ev.PolicyDecision.Action,
			ev.PolicyDecision.Reasons,
			explanation.StagePolicyEvaluation,
			policyRef,
			ev.PolicyDecision.PolicyVersion,
		)
		ev.Explanations = explanation.BuildFromFacts(facts)
	}
	if len(ev.Explanations) == 0 {
		return fmt.Errorf("evidence explanations are required")
	}

	warnGovernanceDrift(ctx, ev)

	evidenceJSON, err := json.Marshal(ev)
	if err != nil {
		return fmt.Errorf("marshaling evidence: %w", err)
	}

	signature, err := s.signer.Sign(evidenceJSON)
	if err != nil {
		return fmt.Errorf("signing evidence: %w", err)
	}

	ev.Signature = signature

	evidenceJSONWithSig, _ := json.Marshal(ev)

	query := `INSERT INTO evidence (id, correlation_id, timestamp, tenant_id, agent_id, invocation_type, evidence_json, signature, session_id, stage, candidate_index, judge_score, selected, plan_id, graph_run_id)
	          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

	_, err = exec.ExecContext(ctx, query,
		ev.ID, ev.CorrelationID, ev.Timestamp, ev.TenantID, ev.AgentID,
		ev.InvocationType, string(evidenceJSONWithSig), signature, ev.SessionID, ev.Stage,
		ev.CandidateIndex, ev.JudgeScore, ev.Selected, ev.PlanID, ev.GraphRunID,
	)
	if err != nil {
		health.MarkEvidenceWriteFailure(time.Now().UTC(), err)
		return fmt.Errorf("storing evidence: %w", err)
	}
	return nil
}

// IsWriteRefused reports whether err is the database refusing a write (a
// full disk, an I/O error, a read-only or locked file, a constraint), as
// opposed to a record that could not be prepared (encoding, signing,
// explanations) or a store that is already closed. The gateway stops
// dispatch on the first (#575); retrying cannot fix the second.
func IsWriteRefused(err error) bool {
	var se sqlite3.Error
	return errors.As(err, &se)
}

// StoreStep saves a step-level evidence record with HMAC signature.
func (s *Store) StoreStep(ctx context.Context, step *StepEvidence) error {
	ctx, span := tracer.Start(ctx, "evidence.store_step",
		trace.WithAttributes(
			attribute.String("step.id", step.ID),
			attribute.String("correlation_id", step.CorrelationID),
			attribute.Int("step_index", step.StepIndex),
		))
	defer span.End()

	step.Timestamp = step.Timestamp.UTC() // UTC-normalize for consistent time-window comparison (#216)

	step.Signature = ""
	stepJSON, err := json.Marshal(step)
	if err != nil {
		return fmt.Errorf("marshaling step evidence: %w", err)
	}
	signature, err := s.signer.Sign(stepJSON)
	if err != nil {
		return fmt.Errorf("signing step evidence: %w", err)
	}
	step.Signature = signature
	stepJSONWithSig, _ := json.Marshal(step)

	query := `INSERT INTO step_evidence (id, correlation_id, tenant_id, agent_id, step_index, step_type, tool_name, step_json, signature, timestamp, session_id, stage, candidate_index, judge_score, selected, plan_id, graph_run_id)
	          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	_, err = s.db.ExecContext(ctx, query,
		step.ID, step.CorrelationID, step.TenantID, step.AgentID, step.StepIndex, step.Type, step.ToolName,
		string(stepJSONWithSig), signature, step.Timestamp, step.SessionID, step.Stage,
		step.CandidateIndex, step.JudgeScore, step.Selected, step.PlanID, step.GraphRunID,
	)
	if err != nil {
		return fmt.Errorf("storing step evidence: %w", err)
	}
	RecordEvidenceStored(ctx, "step")
	return nil
}

// StoreGraphSummary saves a graph-level summary record with HMAC signature.
func (s *Store) StoreGraphSummary(ctx context.Context, gs *GraphSummary) error {
	ctx, span := tracer.Start(ctx, "evidence.store_graph_summary",
		trace.WithAttributes(
			attribute.String("graph_run_id", gs.GraphRunID),
			attribute.String("tenant_id", gs.TenantID),
		))
	defer span.End()

	gs.Timestamp = gs.Timestamp.UTC() // UTC-normalize for consistent time-window comparison (#216)

	gs.Signature = ""
	summaryJSON, err := json.Marshal(gs)
	if err != nil {
		return fmt.Errorf("marshaling graph summary: %w", err)
	}
	signature, signErr := s.signer.Sign(summaryJSON)
	if signErr != nil {
		return fmt.Errorf("signing graph summary: %w", signErr)
	}
	gs.Signature = signature
	signedJSON, _ := json.Marshal(gs)

	query := `INSERT INTO graph_summaries (id, graph_run_id, plan_id, session_id, tenant_id, agent_id, framework, node_count, step_count, retry_count, policy_interventions, total_cost, total_duration_ms, final_outcome, summary_json, signature, timestamp)
	          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	_, err = s.db.ExecContext(ctx, query,
		gs.ID, gs.GraphRunID, gs.PlanID, gs.SessionID, gs.TenantID, gs.AgentID, gs.Framework,
		gs.NodeCount, gs.StepCount, gs.RetryCount, gs.PolicyInterventions,
		gs.TotalCost, gs.TotalDurationMS, gs.FinalOutcome, string(signedJSON), signature, gs.Timestamp,
	)
	if err != nil {
		return fmt.Errorf("storing graph summary: %w", err)
	}
	RecordEvidenceStored(ctx, "graph_summary")
	return nil
}

// UpdateStep updates an existing step evidence record (e.g., pending -> completed).
// Re-signs the updated record.
func (s *Store) UpdateStep(ctx context.Context, step *StepEvidence) error {
	step.Signature = ""
	stepJSON, err := json.Marshal(step)
	if err != nil {
		return fmt.Errorf("marshaling step evidence: %w", err)
	}
	signature, err := s.signer.Sign(stepJSON)
	if err != nil {
		return fmt.Errorf("signing step evidence: %w", err)
	}
	step.Signature = signature
	stepJSONWithSig, _ := json.Marshal(step)

	query := `UPDATE step_evidence SET step_json = ?, signature = ? WHERE id = ?`
	_, err = s.db.ExecContext(ctx, query, string(stepJSONWithSig), signature, step.ID)
	if err != nil {
		return fmt.Errorf("updating step evidence: %w", err)
	}
	return nil
}

// ListStepsByCorrelationID returns all step evidence for a given run (correlation_id), ordered by step_index.
func (s *Store) ListStepsByCorrelationID(ctx context.Context, correlationID string) ([]StepEvidence, error) {
	ctx, span := tracer.Start(ctx, "evidence.list_steps",
		trace.WithAttributes(attribute.String("correlation_id", correlationID)))
	defer span.End()

	rows, err := s.db.QueryContext(ctx,
		`SELECT step_json FROM step_evidence WHERE correlation_id = ? ORDER BY step_index`,
		correlationID,
	)
	if err != nil {
		return nil, fmt.Errorf("querying step evidence: %w", err)
	}
	defer rows.Close()

	var steps []StepEvidence
	for rows.Next() {
		var stepJSON string
		if err := rows.Scan(&stepJSON); err != nil {
			return nil, fmt.Errorf("scanning step: %w", err)
		}
		var step StepEvidence
		if err := json.Unmarshal([]byte(stepJSON), &step); err != nil {
			return nil, fmt.Errorf("unmarshaling step: %w", err)
		}
		steps = append(steps, step)
	}
	return steps, rows.Err()
}

// ListRecentOrchestrationSessionIDs returns session ids of the most recently
// active sessions whose records carry an orchestration block (client- or
// vendor-asserted identity, #194) — synthetic per-request session ids never
// have one, so they never reach the metrics sessions block (#199). Newest
// activity first, capped at limit.
func (s *Store) ListRecentOrchestrationSessionIDs(ctx context.Context, limit int) ([]string, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT session_id FROM evidence
		WHERE session_id != ''
		  AND json_extract(evidence_json, '$.orchestration') IS NOT NULL
		GROUP BY session_id
		ORDER BY MAX(timestamp) DESC, session_id ASC
		LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("querying recent orchestration sessions: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scanning session id: %w", err)
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// ListBySessionID returns all evidence records for a given session, ordered by timestamp descending.
func (s *Store) ListBySessionID(ctx context.Context, sessionID string) ([]*Evidence, error) {
	ctx, span := tracer.Start(ctx, "evidence.list_by_session",
		trace.WithAttributes(attribute.String("session_id", sessionID)))
	defer span.End()

	return s.queryEvidenceJSON(ctx, "session",
		"SELECT "+storedColumnList+` FROM evidence WHERE session_id = ? AND `+sessionRecordSQL("evidence")+` ORDER BY timestamp DESC`, sessionID, sessionID)
}

// queryEvidenceJSON runs an evidence query selecting storedColumnList and
// reads each row into an Evidence record that carries its stored columns.
// scope names the query for error wrapping.
func (s *Store) queryEvidenceJSON(ctx context.Context, scope, query string, args ...any) ([]*Evidence, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("querying evidence by %s: %w", scope, err)
	}
	return readStored(rows)
}

// NewestByType returns the newest records of ONE invocation type of one use
// case in one tenant, newest first, at most limit. It is the bounded lookup
// behind "has authenticated traffic been observed at this boundary" (#472):
// an indexed range read (idx_evidence_tenant_agent_type_ts), never a scan of
// the use case's history. Signatures are not verified here (Detail does).
func (s *Store) NewestByType(ctx context.Context, tenantID, agentID, invocationType string, limit int) ([]*Evidence, error) {
	if limit <= 0 {
		limit = 1
	}
	return s.queryEvidenceJSON(ctx, "invocation type",
		"SELECT "+storedColumnList+` FROM evidence WHERE tenant_id = ? AND agent_id = ? AND invocation_type = ? ORDER BY timestamp DESC, id DESC LIMIT ?`,
		tenantID, agentID, invocationType, limit)
}

// NewestActionEvent returns the newest Action Gateway lifecycle record of one
// use case in one tenant whose lifecycle event is event, or nil. It selects
// the event directly (idx_evidence_action_event), so the answer does not
// depend on how many other lifecycle records were written since: "none" means
// that no such record exists. Signatures are not verified here (Detail does).
func (s *Store) NewestActionEvent(ctx context.Context, tenantID, agentID, event string) (*Evidence, error) {
	recs, err := s.queryEvidenceJSON(ctx, "action lifecycle event",
		"SELECT "+storedColumnList+` FROM evidence
		 WHERE invocation_type = 'action_lifecycle' AND tenant_id = ? AND agent_id = ?
		   AND json_extract(evidence_json, '$.action_lifecycle.event') = ?
		 ORDER BY timestamp DESC, id DESC LIMIT 1`, tenantID, agentID, event)
	if err != nil || len(recs) == 0 {
		return nil, err
	}
	return recs[0], nil
}

// UnresolvedRegistrationIntents returns the registration intents of agentID
// ("" = every use case, every tenant) that have no terminal record (neither
// completed nor rolled back) with the same correlation id, tenant and use
// case; newest first, at most limit. complete is false when more exist than
// limit: the caller then knows the list is partial and must not conclude
// "no unresolved registration" from it.
//
// The statement starts from the intents (idx_evidence_registration_intent)
// and searches each intent's terminal records by index: an old unresolved
// intent is found however many registrations followed it, at a cost that
// grows with the number of registrations, not with the size of the store. Signatures are not
// verified here; a caller that acts on a record verifies it first.
func (s *Store) UnresolvedRegistrationIntents(ctx context.Context, agentID string, limit int) (intents []*Evidence, complete bool, err error) {
	if limit <= 0 {
		limit = 1
	}
	recs, err := s.queryEvidenceJSON(ctx, "unresolved registration intents",
		"SELECT "+storedColumnList+` FROM evidence e
		 WHERE e.invocation_type = 'agent_registration_intent' AND (? = '' OR e.agent_id = ?)
		   AND NOT EXISTS (
		     SELECT 1 FROM evidence t
		     WHERE t.correlation_id = e.correlation_id
		       AND t.invocation_type IN ('agent_registered', 'agent_registration_rolled_back')
		       AND t.tenant_id = e.tenant_id AND t.agent_id = e.agent_id)
		 ORDER BY e.timestamp DESC, e.id DESC LIMIT ?`, agentID, agentID, limit+1)
	if err != nil {
		return nil, false, err
	}
	if len(recs) > limit {
		return recs[:limit], false, nil
	}
	return recs, true, nil
}

// RuntimeRefPage is one page of records attributed to an external-runtime
// reference, with the total so a caller can say how much it is NOT showing.
type RuntimeRefPage struct {
	Records []*Evidence
	Total   int
}

// ListByRuntimeRef returns the records attributed to one external-runtime
// workload reference (an OpenShell sandbox id): every record whose
// enforcement.runtime.reference is the reference, plus records whose
// workload_identity.subject is the reference or ends in "/<reference>"
// (imported containment events name the SPIFFE-style subject). The query
// is complete over the store (indexed on both expressions), scoped by
// tenant/agent when given, ordered newest first with the id as tie-break,
// and paged by limit/offset.
func (s *Store) ListByRuntimeRef(ctx context.Context, tenantID, agentID, ref string, limit, offset int) (*RuntimeRefPage, error) {
	ctx, span := tracer.Start(ctx, "evidence.list_by_runtime_ref",
		trace.WithAttributes(attribute.String("runtime_ref", ref)))
	defer span.End()
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil, fmt.Errorf("runtime reference is required")
	}
	where := ` WHERE (json_extract(evidence_json, '$.enforcement.runtime.reference') = ?
		OR json_extract(evidence_json, '$.workload_identity.subject') = ?
		OR json_extract(evidence_json, '$.workload_identity.subject') LIKE ? ESCAPE '\')`
	args := []any{ref, ref, "%/" + escapeLike(ref)}
	if tenantID != "" {
		where += ` AND tenant_id = ?`
		args = append(args, tenantID)
	}
	if agentID != "" {
		where += ` AND agent_id = ?`
		args = append(args, agentID)
	}
	page := &RuntimeRefPage{}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM evidence`+where, args...).Scan(&page.Total); err != nil {
		return nil, fmt.Errorf("counting evidence by runtime reference: %w", err)
	}
	query := `SELECT ` + storedColumnList + ` FROM evidence` + where + ` ORDER BY timestamp DESC, id DESC`
	if limit > 0 {
		query += ` LIMIT ? OFFSET ?`
		args = append(args, limit, offset)
	}
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("querying evidence by runtime reference: %w", err)
	}
	page.Records, err = readStored(rows)
	if err != nil {
		return nil, err
	}
	return page, nil
}

// escapeLike escapes the LIKE metacharacters in a literal suffix.
func escapeLike(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, "%", `\%`)
	return strings.ReplaceAll(s, "_", `\_`)
}

// ListByCorrelationID returns all evidence records sharing a correlation ID,
// oldest first. Used by the failover verifier to reconstruct a fallback chain
// (failed attempts + fallback decision) from linked signed records.
// ListByCorrelationIDLimit is ListByCorrelationID in one tenant, bounded to
// limit rows, for lookups driven by untrusted input (console search). The
// tenant filter is applied in SQL before the limit, so another tenant's
// records sharing the correlation id cannot crowd this tenant's out.
func (s *Store) ListByCorrelationIDLimit(ctx context.Context, correlationID, tenantID string, limit int) ([]*Evidence, error) {
	if limit <= 0 {
		limit = 1
	}
	return s.queryEvidenceJSON(ctx, "correlation",
		"SELECT "+storedColumnList+` FROM evidence WHERE correlation_id = ? AND tenant_id = ? ORDER BY timestamp ASC, id ASC LIMIT ?`, correlationID, tenantID, limit)
}

func (s *Store) ListByCorrelationID(ctx context.Context, correlationID string) ([]*Evidence, error) {
	ctx, span := tracer.Start(ctx, "evidence.list_by_correlation",
		trace.WithAttributes(attribute.String("correlation_id", correlationID)))
	defer span.End()

	return s.queryEvidenceJSON(ctx, "correlation",
		"SELECT "+storedColumnList+` FROM evidence WHERE correlation_id = ? ORDER BY timestamp ASC`, correlationID)
}

// Get retrieves evidence by ID.
func (s *Store) Get(ctx context.Context, id string) (*Evidence, error) {
	ctx, span := tracer.Start(ctx, "evidence.get",
		trace.WithAttributes(attribute.String("evidence.id", id)))
	defer span.End()

	ev, err := scanStored(s.db.QueryRowContext(ctx, `SELECT `+storedColumnList+` FROM evidence WHERE id = ?`, id))
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("evidence %s %w", id, ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("querying evidence: %w", err)
	}
	return ev, nil
}

// List returns evidence records matching the given filters.
func (s *Store) List(ctx context.Context, tenantID, agentID string, from, to time.Time, limit int) ([]Evidence, error) {
	return s.list(ctx, tenantID, agentID, from, to, limit, false)
}

// ListActivity is List without installation events (IsInstallationEvent):
// the records of tenants' traffic, actions and operator changes, for views
// that present what AI use cases did (#593).
func (s *Store) ListActivity(ctx context.Context, tenantID, agentID string, from, to time.Time, limit int) ([]Evidence, error) {
	return s.list(ctx, tenantID, agentID, from, to, limit, true)
}

func (s *Store) list(ctx context.Context, tenantID, agentID string, from, to time.Time, limit int, activityOnly bool) ([]Evidence, error) {
	ctx, span := tracer.Start(ctx, "evidence.list",
		trace.WithAttributes(
			attribute.String("tenant_id", tenantID),
			attribute.String("agent_id", agentID),
			attribute.Bool("activity_only", activityOnly),
		))
	defer span.End()

	query := `SELECT evidence_json FROM evidence WHERE 1=1`
	args := []interface{}{}

	if activityOnly {
		pred, predArgs := installationEventSQL()
		//nolint:gosec // G202: installationEventSQL is built from internal constants only
		query += ` AND NOT ` + pred
		args = append(args, predArgs...)
	}
	if tenantID != "" {
		query += ` AND tenant_id = ?`
		args = append(args, tenantID)
	}
	if agentID != "" {
		query += ` AND agent_id = ?`
		args = append(args, agentID)
	}
	if !from.IsZero() {
		query += ` AND timestamp >= ?`
		args = append(args, from.UTC())
	}
	if !to.IsZero() {
		query += ` AND timestamp <= ?`
		args = append(args, to.UTC())
	}

	query += ` ORDER BY timestamp DESC, id DESC`
	if limit > 0 {
		query += ` LIMIT ?`
		args = append(args, limit)
	}

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("querying evidence: %w", err)
	}
	defer rows.Close()

	var results []Evidence
	for rows.Next() {
		var evidenceJSON string
		if err := rows.Scan(&evidenceJSON); err != nil {
			continue
		}

		var ev Evidence
		if err := json.Unmarshal([]byte(evidenceJSON), &ev); err != nil {
			continue
		}

		results = append(results, ev)
	}

	return results, nil
}

// CostTotal returns the sum of Cost for evidence in the half-open time range [from, to).
// If agentID is empty, sums across all agents for the tenant.
// Callers should pass to as the start of the next period (e.g. dayStart.Add(24*time.Hour)) to avoid double-counting at boundaries.
// Uses SQLite json_extract in SUM to avoid transferring or deserializing evidence blobs.
func (s *Store) CostTotal(ctx context.Context, tenantID, agentID string, from, to time.Time) (float64, error) {
	ctx, span := tracer.Start(ctx, "evidence.cost_total",
		trace.WithAttributes(
			attribute.String("tenant_id", tenantID),
			attribute.String("agent_id", agentID),
		))
	defer span.End()

	query := `SELECT COALESCE(SUM(COALESCE(json_extract(evidence_json, '$.execution.cost'), json_extract(evidence_json, '$.execution.cost_eur'))), 0) FROM evidence WHERE 1=1`
	args := []interface{}{}
	if tenantID != "" {
		query += ` AND tenant_id = ?`
		args = append(args, tenantID)
	}
	if agentID != "" {
		query += ` AND agent_id = ?`
		args = append(args, agentID)
	}
	if !from.IsZero() {
		query += ` AND timestamp >= ?`
		args = append(args, from.UTC())
	}
	if !to.IsZero() {
		query += ` AND timestamp < ?`
		args = append(args, to.UTC())
	}

	var total float64
	err := s.db.QueryRowContext(ctx, query, args...).Scan(&total)
	if err != nil {
		return 0, fmt.Errorf("querying evidence for cost: %w", err)
	}
	span.SetAttributes(attribute.Float64("cost_total", total))
	return total, nil
}

// CacheSavings returns the count of cache hits and total cost saved from evidence in the half-open time range [from, to).
// The sum is over every currency, for cache_stats.cost_saved of the metrics API; a text states CacheSavingsByCurrency.
func (s *Store) CacheSavings(ctx context.Context, tenantID string, from, to time.Time) (hits int64, costSaved float64, err error) {
	query := `SELECT COUNT(*), COALESCE(SUM(CAST(json_extract(evidence_json, '$.cost_saved') AS REAL)), 0) FROM evidence WHERE json_extract(evidence_json, '$.cache_hit') = 1`
	args := []interface{}{}
	if tenantID != "" {
		query += ` AND tenant_id = ?`
		args = append(args, tenantID)
	}
	if !from.IsZero() {
		query += ` AND timestamp >= ?`
		args = append(args, from.UTC())
	}
	if !to.IsZero() {
		query += ` AND timestamp < ?`
		args = append(args, to.UTC())
	}
	err = s.db.QueryRowContext(ctx, query, args...).Scan(&hits, &costSaved)
	if err != nil {
		return 0, 0, fmt.Errorf("querying cache savings: %w", err)
	}
	return hits, costSaved, nil
}

// AvgTTFT returns the average time to first token (ms) for streaming requests in the half-open range [from, to).
// Returns 0 if no records have ttft_ms set.
func (s *Store) AvgTTFT(ctx context.Context, tenantID, agentID string, from, to time.Time) (float64, error) {
	query := `SELECT AVG(CAST(json_extract(evidence_json, '$.execution.ttft_ms') AS REAL)) FROM evidence WHERE tenant_id = ? AND json_extract(evidence_json, '$.execution.ttft_ms') IS NOT NULL AND CAST(json_extract(evidence_json, '$.execution.ttft_ms') AS REAL) > 0`
	args := []interface{}{tenantID}
	if agentID != "" {
		query += ` AND agent_id = ?`
		args = append(args, agentID)
	}
	if !from.IsZero() {
		query += ` AND timestamp >= ?`
		args = append(args, from.UTC())
	}
	if !to.IsZero() {
		query += ` AND timestamp < ?`
		args = append(args, to.UTC())
	}
	var avg *float64
	if err := s.db.QueryRowContext(ctx, query, args...).Scan(&avg); err != nil {
		return 0, fmt.Errorf("querying avg ttft: %w", err)
	}
	if avg == nil {
		return 0, nil
	}
	return *avg, nil
}

// AvgTPOT returns the average time per output token (ms) for streaming requests in the half-open range [from, to).
// Returns 0 if no records have tpot_ms set.
func (s *Store) AvgTPOT(ctx context.Context, tenantID, agentID string, from, to time.Time) (float64, error) {
	query := `SELECT AVG(CAST(json_extract(evidence_json, '$.execution.tpot_ms') AS REAL)) FROM evidence WHERE tenant_id = ? AND json_extract(evidence_json, '$.execution.tpot_ms') IS NOT NULL AND CAST(json_extract(evidence_json, '$.execution.tpot_ms') AS REAL) > 0`
	args := []interface{}{tenantID}
	if agentID != "" {
		query += ` AND agent_id = ?`
		args = append(args, agentID)
	}
	if !from.IsZero() {
		query += ` AND timestamp >= ?`
		args = append(args, from.UTC())
	}
	if !to.IsZero() {
		query += ` AND timestamp < ?`
		args = append(args, to.UTC())
	}
	var avg *float64
	if err := s.db.QueryRowContext(ctx, query, args...).Scan(&avg); err != nil {
		return 0, fmt.Errorf("querying avg tpot: %w", err)
	}
	if avg == nil {
		return 0, nil
	}
	return *avg, nil
}

// CountInRange returns the number of evidence records in the half-open time range [from, to) for the tenant (and optional agent).
// Used for rate-limit policy input (e.g. requests_last_minute).
func (s *Store) CountInRange(ctx context.Context, tenantID, agentID string, from, to time.Time) (int, error) {
	query := `SELECT COUNT(*) FROM evidence WHERE tenant_id = ?`
	args := []interface{}{tenantID}
	if agentID != "" {
		query += ` AND agent_id = ?`
		args = append(args, agentID)
	}
	if !from.IsZero() {
		query += ` AND timestamp >= ?`
		args = append(args, from.UTC())
	}
	if !to.IsZero() {
		query += ` AND timestamp < ?`
		args = append(args, to.UTC())
	}
	var n int
	err := s.db.QueryRowContext(ctx, query, args...).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("counting evidence: %w", err)
	}
	return n, nil
}

// ListActivityTenantIDs returns the distinct tenant IDs with at least one
// record that is not an installation event (IsInstallationEvent): the
// tenants whose traffic, actions or operator changes were recorded (#593).
// The installation namespace appears only when a tenant of that name has
// activity of its own.
func (s *Store) ListActivityTenantIDs(ctx context.Context) ([]string, error) {
	pred, args := installationEventSQL()
	//nolint:gosec // G202: installationEventSQL is built from internal constants only
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT tenant_id FROM evidence WHERE NOT `+pred+` ORDER BY tenant_id`, args...)
	if err != nil {
		return nil, fmt.Errorf("listing tenant IDs with activity: %w", err)
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("listing tenant IDs with activity: %w", err)
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// ListInstallationEvents returns the newest installation events (newest
// first, at most limit): configuration reloads, recovery resumes and legacy
// mode changes, as signed (#593).
func (s *Store) ListInstallationEvents(ctx context.Context, limit int) ([]Evidence, error) {
	pred, args := installationEventSQL()
	//nolint:gosec // G202: installationEventSQL is built from internal constants only
	rows, err := s.db.QueryContext(ctx, `SELECT evidence_json FROM evidence WHERE `+pred+` ORDER BY timestamp DESC, id DESC LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, fmt.Errorf("listing installation events: %w", err)
	}
	defer rows.Close()
	var out []Evidence
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, fmt.Errorf("listing installation events: %w", err)
		}
		var ev Evidence
		if err := json.Unmarshal([]byte(raw), &ev); err != nil {
			return nil, fmt.Errorf("listing installation events: %w", err)
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

// ListTenantIDs returns distinct tenant IDs that have evidence in the half-open time range [from, to).
func (s *Store) ListTenantIDs(ctx context.Context, from, to time.Time) ([]string, error) {
	query := `SELECT DISTINCT tenant_id FROM evidence WHERE 1=1`
	args := []interface{}{}
	if !from.IsZero() {
		query += ` AND timestamp >= ?`
		args = append(args, from.UTC())
	}
	if !to.IsZero() {
		query += ` AND timestamp < ?`
		args = append(args, to.UTC())
	}
	query += ` ORDER BY tenant_id`
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("listing tenant IDs: %w", err)
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			continue
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// CountDeniedInRange returns the number of evidence records with policy_decision.allowed = false in the half-open time range [from, to).
func (s *Store) CountDeniedInRange(ctx context.Context, tenantID, agentID string, from, to time.Time) (int, error) {
	query := `SELECT COUNT(*) FROM evidence WHERE (json_extract(evidence_json, '$.policy_decision.allowed') = 0 OR json_extract(evidence_json, '$.policy_decision.allowed') = 0.0)`
	args := []interface{}{}
	if tenantID != "" {
		query += ` AND tenant_id = ?`
		args = append(args, tenantID)
	}
	if agentID != "" {
		query += ` AND agent_id = ?`
		args = append(args, agentID)
	}
	if !from.IsZero() {
		query += ` AND timestamp >= ?`
		args = append(args, from.UTC())
	}
	if !to.IsZero() {
		query += ` AND timestamp < ?`
		args = append(args, to.UTC())
	}
	var n int
	err := s.db.QueryRowContext(ctx, query, args...).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("counting denied evidence: %w", err)
	}
	return n, nil
}

// DenialsByReason returns counts of denied evidence by reason category (attachment_block, tool_filtered, pii_block, policy_deny) in the half-open time range [from, to).
func (s *Store) DenialsByReason(ctx context.Context, tenantID string, from, to time.Time) (total int, byReason map[string]int, err error) {
	byReason = map[string]int{"attachment_block": 0, "tool_filtered": 0, "pii_block": 0, "policy_deny": 0}
	baseCond := `(json_extract(evidence_json, '$.policy_decision.allowed') = 0 OR json_extract(evidence_json, '$.policy_decision.allowed') = 0.0)`
	runCount := func(extra string) int {
		q := `SELECT COUNT(*) FROM evidence WHERE ` + baseCond + extra
		args := []interface{}{}
		if tenantID != "" {
			q += ` AND tenant_id = ?`
			args = append(args, tenantID)
		}
		if !from.IsZero() {
			q += ` AND timestamp >= ?`
			args = append(args, from.UTC())
		}
		if !to.IsZero() {
			q += ` AND timestamp < ?`
			args = append(args, to.UTC())
		}
		var n int
		if e := s.db.QueryRowContext(ctx, q, args...).Scan(&n); e != nil {
			return 0
		}
		return n
	}
	byReason["attachment_block"] = runCount(` AND (COALESCE(json_extract(evidence_json, '$.attachment_scan.injections_detected'), 0) > 0 OR json_extract(evidence_json, '$.attachment_scan.action_taken') = 'blocked')`)
	byReason["tool_filtered"] = runCount(` AND json_type(json_extract(evidence_json, '$.tool_governance.tools_filtered')) = 'array' AND json_array_length(json_extract(evidence_json, '$.tool_governance.tools_filtered')) > 0`)
	byReason["pii_block"] = runCount(` AND (json_type(json_extract(evidence_json, '$.classification.pii_detected')) = 'array' AND json_array_length(json_extract(evidence_json, '$.classification.pii_detected')) > 0)`)
	total, err = s.CountDeniedInRange(ctx, tenantID, "", from, to)
	if err != nil {
		return 0, nil, err
	}
	other := total - byReason["attachment_block"] - byReason["tool_filtered"] - byReason["pii_block"]
	if other > 0 {
		byReason["policy_deny"] = other
	}
	return total, byReason, nil
}

// GovernanceAlert is a minimal "risky tool / attachment injection" record (store projection; no HTTP route serves it since the dashboards were removed, #533).
type GovernanceAlert struct {
	ID        string    `json:"id"`
	Timestamp time.Time `json:"timestamp"`
	TenantID  string    `json:"tenant_id"`
	AgentID   string    `json:"agent_id"`
	EventType string    `json:"event_type"` // "tool_filtered" or "attachment_injection"
}

// ListGovernanceAlerts returns recent evidence records that have tool_filtered or attachment injection events (for Governance widget).
func (s *Store) ListGovernanceAlerts(ctx context.Context, tenantID string, limit int) ([]GovernanceAlert, error) {
	if limit <= 0 {
		limit = 20
	}
	query := `SELECT id, timestamp, tenant_id, agent_id, evidence_json FROM evidence WHERE (
		(json_type(json_extract(evidence_json, '$.tool_governance.tools_filtered')) = 'array' AND json_array_length(json_extract(evidence_json, '$.tool_governance.tools_filtered')) > 0)
		OR (COALESCE(json_extract(evidence_json, '$.attachment_scan.injections_detected'), 0) > 0)
	)`
	args := []interface{}{}
	if tenantID != "" {
		query += ` AND tenant_id = ?`
		args = append(args, tenantID)
	}
	query += ` ORDER BY timestamp DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("querying governance alerts: %w", err)
	}
	defer rows.Close()
	var out []GovernanceAlert
	for rows.Next() {
		var id, tenantIDOut, agentID string
		var ts time.Time
		var evidenceJSON string
		if err := rows.Scan(&id, &ts, &tenantIDOut, &agentID, &evidenceJSON); err != nil {
			continue
		}
		eventType := "tool_filtered"
		var ev Evidence
		if json.Unmarshal([]byte(evidenceJSON), &ev) == nil {
			if ev.AttachmentScan != nil && ev.AttachmentScan.InjectionsDetected > 0 {
				eventType = "attachment_injection"
			} else if ev.ToolGovernance != nil && len(ev.ToolGovernance.ToolsFiltered) > 0 {
				eventType = "tool_filtered"
			}
		}
		out = append(out, GovernanceAlert{ID: id, Timestamp: ts, TenantID: tenantIDOut, AgentID: agentID, EventType: eventType})
	}
	return out, rows.Err()
}

type TenantSummary struct {
	TenantID      string  `json:"tenant_id"`
	RequestVolume int     `json:"request_volume"`
	SpendToday    float64 `json:"spend_today"`
	SpendMonth    float64 `json:"spend_month"`
	Denials       int     `json:"denials"`
}

// TenantsSummary returns per-tenant aggregates for the given day and month ranges (day and month are half-open).
// If tenantID is non-empty, only that tenant is returned.
func (s *Store) TenantsSummary(ctx context.Context, dayStart, dayEnd, monthStart, monthEnd time.Time, tenantID string) ([]TenantSummary, error) {
	query := `SELECT tenant_id,
		SUM(CASE WHEN timestamp >= ? AND timestamp < ? THEN 1 ELSE 0 END),
		SUM(CASE WHEN timestamp >= ? AND timestamp < ? THEN COALESCE(CAST(json_extract(evidence_json, '$.execution.cost') AS REAL), CAST(json_extract(evidence_json, '$.execution.cost_eur') AS REAL), 0) ELSE 0 END),
		SUM(CASE WHEN timestamp >= ? AND timestamp < ? THEN COALESCE(CAST(json_extract(evidence_json, '$.execution.cost') AS REAL), CAST(json_extract(evidence_json, '$.execution.cost_eur') AS REAL), 0) ELSE 0 END),
		SUM(CASE WHEN timestamp >= ? AND timestamp < ? AND (json_extract(evidence_json, '$.policy_decision.allowed') = 0 OR json_extract(evidence_json, '$.policy_decision.allowed') = 0.0) THEN 1 ELSE 0 END)
		FROM evidence WHERE timestamp >= ? AND timestamp < ?`
	// UTC-normalize bounds so string comparison against UTC-stored timestamps is
	// apples-to-apples regardless of the caller's location (#216).
	dayStart, dayEnd = dayStart.UTC(), dayEnd.UTC()
	monthStart, monthEnd = monthStart.UTC(), monthEnd.UTC()
	args := []interface{}{
		dayStart, dayEnd, dayStart, dayEnd,
		monthStart, monthEnd,
		dayStart, dayEnd,
		monthStart, monthEnd,
	}
	if tenantID != "" {
		query += ` AND tenant_id = ?`
		args = append(args, tenantID)
	}
	query += ` GROUP BY tenant_id`
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("querying tenants summary: %w", err)
	}
	defer rows.Close()
	var out []TenantSummary
	for rows.Next() {
		var t TenantSummary
		if err := rows.Scan(&t.TenantID, &t.RequestVolume, &t.SpendToday, &t.SpendMonth, &t.Denials); err != nil {
			continue
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// AgentSummary is a per-tenant-per-agent aggregate (fleet projection input).
type AgentSummary struct {
	TenantID string    `json:"tenant_id"`
	AgentID  string    `json:"agent_id"`
	Requests int       `json:"requests"`
	CostEUR  float64   `json:"cost_eur"`
	Blocked  int       `json:"blocked"`
	LastRun  time.Time `json:"last_run"`
}

// AgentHealth is a derived fleet-health view for governance operations.
type AgentHealth struct {
	TenantID    string    `json:"tenant_id"`
	AgentID     string    `json:"agent_id"`
	Requests    int       `json:"requests"`
	Blocked     int       `json:"blocked"`
	CostEUR     float64   `json:"cost_eur"`
	ErrorRate   float64   `json:"error_rate"`
	BlockedRate float64   `json:"blocked_rate"`
	RiskScore   float64   `json:"risk_score"`
	RiskLevel   string    `json:"risk_level"` // low | medium | high
	LastRun     time.Time `json:"last_run"`
}

// AgentsSummary returns per-tenant-per-agent aggregates in the half-open time range [from, to).
// If both from and to are zero, all evidence is included. If tenantID is non-empty, only that tenant's agents are returned.
func (s *Store) AgentsSummary(ctx context.Context, from, to time.Time, tenantID string) ([]AgentSummary, error) {
	query := `SELECT tenant_id, agent_id,
		COUNT(*),
		COALESCE(SUM(COALESCE(json_extract(evidence_json, '$.execution.cost'), json_extract(evidence_json, '$.execution.cost_eur'))), 0),
		SUM(CASE WHEN (json_extract(evidence_json, '$.policy_decision.allowed') = 0 OR json_extract(evidence_json, '$.policy_decision.allowed') = 0.0) THEN 1 ELSE 0 END),
		MAX(timestamp)
		FROM evidence WHERE 1=1`
	args := []interface{}{}
	if !from.IsZero() {
		query += ` AND timestamp >= ?`
		args = append(args, from.UTC())
	}
	if !to.IsZero() {
		query += ` AND timestamp < ?`
		args = append(args, to.UTC())
	}
	if tenantID != "" {
		query += ` AND tenant_id = ?`
		args = append(args, tenantID)
	}
	query += ` GROUP BY tenant_id, agent_id ORDER BY tenant_id, agent_id`
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("querying agents summary: %w", err)
	}
	defer rows.Close()
	var out []AgentSummary
	for rows.Next() {
		var a AgentSummary
		var lastRun interface{}
		if err := rows.Scan(&a.TenantID, &a.AgentID, &a.Requests, &a.CostEUR, &a.Blocked, &lastRun); err != nil {
			continue
		}
		switch v := lastRun.(type) {
		case time.Time:
			a.LastRun = v
		case string:
			if t, err := time.Parse(time.RFC3339, v); err == nil {
				a.LastRun = t
			} else if t, err := time.Parse("2006-01-02 15:04:05.999999999-07:00", v); err == nil {
				a.LastRun = t
			}
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// AgentHealthSummary derives risk-oriented health rows from evidence aggregates.
func (s *Store) AgentHealthSummary(ctx context.Context, from, to time.Time, tenantID string) ([]AgentHealth, error) {
	agents, err := s.AgentsSummary(ctx, from, to, tenantID)
	if err != nil {
		return nil, err
	}
	out := make([]AgentHealth, 0, len(agents))
	for i := range agents {
		a := agents[i]
		denom := float64(a.Requests)
		if denom <= 0 {
			denom = 1
		}
		blockedRate := float64(a.Blocked) / denom
		errQ := `SELECT COUNT(*) FROM evidence WHERE tenant_id = ? AND agent_id = ? AND json_extract(evidence_json, '$.execution.error') != ''`
		args := []interface{}{a.TenantID, a.AgentID}
		if !from.IsZero() {
			errQ += ` AND timestamp >= ?`
			args = append(args, from.UTC())
		}
		if !to.IsZero() {
			errQ += ` AND timestamp < ?`
			args = append(args, to.UTC())
		}
		var errorCount int
		if err := s.db.QueryRowContext(ctx, errQ, args...).Scan(&errorCount); err != nil {
			return nil, fmt.Errorf("querying agent error count: %w", err)
		}
		errorRate := float64(errorCount) / denom
		// Weighted simple risk model tuned for explainability.
		risk := (blockedRate * 60.0) + (errorRate * 30.0)
		if a.CostEUR > 5 {
			risk += 10
		}
		level := "low"
		if risk >= 70 {
			level = "high"
		} else if risk >= 35 {
			level = "medium"
		}
		out = append(out, AgentHealth{
			TenantID:    a.TenantID,
			AgentID:     a.AgentID,
			Requests:    a.Requests,
			Blocked:     a.Blocked,
			CostEUR:     a.CostEUR,
			ErrorRate:   errorRate,
			BlockedRate: blockedRate,
			RiskScore:   risk,
			RiskLevel:   level,
			LastRun:     a.LastRun,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].RiskScore > out[j].RiskScore
	})
	return out, nil
}

// CostByAgent returns cost per agent for the tenant in the half-open time range [from, to).
// Callers should pass to as the start of the next period to avoid double-counting at boundaries.
// Uses SQLite json_extract in SUM with GROUP BY to avoid transferring or deserializing evidence blobs.
func (s *Store) CostByAgent(ctx context.Context, tenantID string, from, to time.Time) (map[string]float64, error) {
	ctx, span := tracer.Start(ctx, "evidence.cost_by_agent",
		trace.WithAttributes(attribute.String("tenant_id", tenantID)))
	defer span.End()

	query := `SELECT agent_id, SUM(COALESCE(json_extract(evidence_json, '$.execution.cost'), json_extract(evidence_json, '$.execution.cost_eur'))) FROM evidence WHERE tenant_id = ?`
	args := []interface{}{tenantID}
	if !from.IsZero() {
		query += ` AND timestamp >= ?`
		args = append(args, from.UTC())
	}
	if !to.IsZero() {
		query += ` AND timestamp < ?`
		args = append(args, to.UTC())
	}
	query += ` GROUP BY agent_id`

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("querying evidence for cost by agent: %w", err)
	}
	defer rows.Close()

	byAgent := make(map[string]float64)
	for rows.Next() {
		var agentID string
		var total float64
		if err := rows.Scan(&agentID, &total); err != nil {
			continue
		}
		byAgent[agentID] = total
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterating cost by agent: %w", err)
	}
	span.SetAttributes(attribute.Int("agent_count", len(byAgent)))
	return byAgent, nil
}

// CostDayAndMonth returns one agent's cost in [dayStart, to) and in
// [monthStart, to), read in one pass over that agent's records. The two sums
// equal CostByAgent(tenantID, dayStart, to)[agentID] and CostByAgent(tenantID,
// monthStart, to)[agentID]: the same records, the same cost expression and
// the same window bounds. dayStart must not precede monthStart.
//
// The gateway reads it on every request (budget admission), so it filters on
// tenant_id AND agent_id: the read is bounded by that agent's records, not by
// the tenant's, and idx_evidence_tenant_agent_ts_cost answers it without
// parsing a record (#575). It still visits each of the agent's index entries
// in [monthStart, to).
func (s *Store) CostDayAndMonth(ctx context.Context, tenantID, agentID string, dayStart, monthStart, to time.Time) (day, month float64, err error) {
	ctx, span := tracer.Start(ctx, "evidence.cost_day_and_month",
		trace.WithAttributes(
			attribute.String("tenant_id", tenantID),
			attribute.String("agent_id", agentID),
		))
	defer span.End()

	var daySum, monthSum, lowest sql.NullFloat64
	err = s.db.QueryRowContext(ctx, costDayAndMonthQuery, dayStart.UTC(), tenantID, agentID, monthStart.UTC(), to.UTC()).Scan(&daySum, &monthSum, &lowest)
	if err != nil {
		return 0, 0, fmt.Errorf("querying evidence for agent cost: %w", err)
	}
	if lowest.Float64 < 0 {
		// Rare: some record of the month has a negative cost. Only then are
		// those records read, to tell an invalid-usage credit from an
		// adjustment, and the sums taken again without the credits (summed
		// apart, not subtracted: the credits can be large enough to cost the
		// difference its cents).
		err = s.db.QueryRowContext(ctx, `SELECT SUM(CASE WHEN timestamp >= ? THEN `+costExpr+` END), SUM(`+costExpr+`)
			FROM evidence WHERE tenant_id = ? AND agent_id = ? AND timestamp >= ? AND timestamp < ? AND NOT (`+invalidUsageCredit+`)`,
			dayStart.UTC(), tenantID, agentID, monthStart.UTC(), to.UTC()).Scan(&daySum, &monthSum)
		if err != nil {
			return 0, 0, fmt.Errorf("querying evidence for agent cost without invalid usage credits: %w", err)
		}
	}
	return daySum.Float64, monthSum.Float64, nil
}

// invalidUsageCredit selects records whose negative cost came from a
// negative token count: what a release before #584 recorded when a provider
// reported an invalid count. Such a record is signed history and stays as it
// is in every report, but a budget must not read it as a credit: it would
// lift the cap for the rest of the day and month it falls in. A settlement
// adjustment is negative too, with token counts that are not, and still
// counts. The cost is tested first, so a record's JSON is read only when its
// cost is negative.
const invalidUsageCredit = costExpr + ` < 0 AND (
	COALESCE(json_extract(evidence_json, '$.execution.tokens.input'), 0) < 0 OR COALESCE(json_extract(evidence_json, '$.execution.tokens.output'), 0) < 0 OR
	COALESCE(json_extract(evidence_json, '$.execution.tokens.cache_read'), 0) < 0 OR COALESCE(json_extract(evidence_json, '$.execution.tokens.cache_write'), 0) < 0)`

// BudgetSpend is CostTotal as a budget decision reads it: without
// invalidUsageCredit records. Reports use CostTotal and show recorded
// amounts unchanged.
func (s *Store) BudgetSpend(ctx context.Context, tenantID, agentID string, from, to time.Time) (float64, error) {
	query := `SELECT COALESCE(SUM(` + costExpr + `), 0) FROM evidence WHERE NOT (` + invalidUsageCredit + `)`
	args := []interface{}{}
	if tenantID != "" {
		query += ` AND tenant_id = ?`
		args = append(args, tenantID)
	}
	if agentID != "" {
		query += ` AND agent_id = ?`
		args = append(args, agentID)
	}
	if !from.IsZero() {
		query += ` AND timestamp >= ?`
		args = append(args, from.UTC())
	}
	if !to.IsZero() {
		query += ` AND timestamp < ?`
		args = append(args, to.UTC())
	}
	var spend float64
	if err := s.db.QueryRowContext(ctx, query, args...).Scan(&spend); err != nil {
		return 0, fmt.Errorf("querying evidence for budget spend: %w", err)
	}
	return spend, nil
}

// costExpr is a record's cost as CostByAgent sums it (legacy cost_eur
// included). It is also the last column of idx_evidence_tenant_agent_ts_cost:
// SQLite reads an indexed expression from the index only when the query
// spells it the same way, so the index and costDayAndMonthQuery share it.
const costExpr = `COALESCE(json_extract(evidence_json, '$.execution.cost'), json_extract(evidence_json, '$.execution.cost_eur'))`

// costDayAndMonthQuery sums costExpr. A sum over no priced record is NULL and
// reads as 0, as an absent agent does in CostByAgent.
const costDayAndMonthQuery = `SELECT
	SUM(CASE WHEN timestamp >= ? THEN ` + costExpr + ` END),
	SUM(` + costExpr + `),
	MIN(` + costExpr + `)
	FROM evidence WHERE tenant_id = ? AND agent_id = ? AND timestamp >= ? AND timestamp < ?`

// CostByModel returns cost per model for the tenant in the half-open time range [from, to).
// If agentID is non-empty, results are limited to that agent. Uses json_extract on execution.model_used and execution.cost.
// Only request-class records are read: Action Gateway
// lifecycle records, registrations and budget events have no model and are not
// an "unknown" one. A model request whose record names no model is "unknown".
//
//nolint:dupl // intentionally mirrored with CostByProvider for explicit query readability
func (s *Store) CostByModel(ctx context.Context, tenantID, agentID string, from, to time.Time) (map[string]float64, error) {
	ctx, span := tracer.Start(ctx, "evidence.cost_by_model",
		trace.WithAttributes(
			attribute.String("tenant_id", tenantID),
			attribute.String("agent_id", agentID),
		))
	defer span.End()

	//nolint:gosec // G202: the key, cost and predicate SQL are internal constants
	query := `SELECT ` + modelKeySQL + `,
	         SUM(` + costValueSQL + `)
	         FROM evidence WHERE ` + SpendSQLPredicate("invocation_type", costValueSQL)
	args := []interface{}{}
	if tenantID != "" {
		query += ` AND tenant_id = ?`
		args = append(args, tenantID)
	}
	if agentID != "" {
		query += ` AND agent_id = ?`
		args = append(args, agentID)
	}
	if !from.IsZero() {
		query += ` AND timestamp >= ?`
		args = append(args, from.UTC())
	}
	if !to.IsZero() {
		query += ` AND timestamp < ?`
		args = append(args, to.UTC())
	}
	query += ` GROUP BY 1`

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("querying evidence for cost by model: %w", err)
	}
	defer rows.Close()

	byModel := make(map[string]float64)
	for rows.Next() {
		var model string
		var total float64
		if err := rows.Scan(&model, &total); err != nil {
			continue
		}
		if model == "" {
			model = "unknown"
		}
		byModel[model] = total
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterating cost by model: %w", err)
	}
	span.SetAttributes(attribute.Int("model_count", len(byModel)))
	return byModel, nil
}

// CostByProvider returns cost per selected provider for the tenant in [from, to).
// If agentID is non-empty, results are limited to that agent. Request-class
// records only, as CostByModel.
//
//nolint:dupl // intentionally mirrored with CostByModel for explicit query readability
func (s *Store) CostByProvider(ctx context.Context, tenantID, agentID string, from, to time.Time) (map[string]float64, error) {
	ctx, span := tracer.Start(ctx, "evidence.cost_by_provider",
		trace.WithAttributes(
			attribute.String("tenant_id", tenantID),
			attribute.String("agent_id", agentID),
		))
	defer span.End()

	//nolint:gosec // G202: the key, cost and predicate SQL are internal constants
	query := `SELECT ` + providerKeySQL + `,
	         SUM(` + costValueSQL + `)
	         FROM evidence WHERE ` + SpendSQLPredicate("invocation_type", costValueSQL)
	args := []interface{}{}
	if tenantID != "" {
		query += ` AND tenant_id = ?`
		args = append(args, tenantID)
	}
	if agentID != "" {
		query += ` AND agent_id = ?`
		args = append(args, agentID)
	}
	if !from.IsZero() {
		query += ` AND timestamp >= ?`
		args = append(args, from.UTC())
	}
	if !to.IsZero() {
		query += ` AND timestamp < ?`
		args = append(args, to.UTC())
	}
	query += ` GROUP BY 1`

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("querying evidence for cost by provider: %w", err)
	}
	defer rows.Close()

	byProvider := make(map[string]float64)
	for rows.Next() {
		var provider string
		var total float64
		if err := rows.Scan(&provider, &total); err != nil {
			continue
		}
		if provider == "" {
			provider = "unknown"
		}
		byProvider[provider] = total
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterating cost by provider: %w", err)
	}
	span.SetAttributes(attribute.Int("provider_count", len(byProvider)))
	return byProvider, nil
}

// VerifyStored verifies every record of the store as VerifyRecord does, in
// one pass, and returns how many there are, how many do not verify, and the
// first that does not, as "<id>: <reason>" (reason names columns, never
// values).
func (s *Store) VerifyStored(ctx context.Context) (total, invalid int, first string, err error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+storedColumnList+` FROM evidence ORDER BY rowid`)
	if err != nil {
		return 0, 0, "", fmt.Errorf("querying evidence: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		total++
		ev, err := scanStored(rows)
		reason := ""
		switch {
		case err != nil:
			reason = "unreadable record"
		case ev.ColumnMismatch() != "":
			reason = "stored column(s) " + ev.ColumnMismatch() + " differ from the signed record"
		case !s.VerifyRecord(ev):
			reason = "signature does not verify"
		}
		if reason != "" {
			invalid++
			if first == "" {
				id := "(unreadable)"
				if ev != nil {
					id = ev.stored.id // the row's id: what `talon audit verify <id>` reads
				}
				first = id + ": " + reason
			}
		}
	}
	return total, invalid, first, rows.Err()
}

// Verify checks the HMAC signature integrity of an evidence record.
func (s *Store) Verify(ctx context.Context, id string) (bool, error) {
	ev, err := s.Get(ctx, id)
	if err != nil {
		return false, err
	}
	valid := s.VerifyRecord(ev)
	RecordSignatureVerification(ctx, valid)
	return valid, nil
}

// VerifyRecord checks the HMAC signature of an already-loaded Evidence and,
// for a record read from this store, that the row's indexed columns agree
// with the signed body (ColumnMismatch): the columns are outside the
// signature, and listings, filters and cost windows select by them (D3).
// Use this to avoid a second Get when you already have the record (e.g. audit show).
func (s *Store) VerifyRecord(ev *Evidence) bool {
	if ev.ColumnMismatch() != "" {
		return false
	}
	signature := ev.Signature
	ev.Signature = ""
	evidenceJSON, err := json.Marshal(ev)
	ev.Signature = signature
	if err != nil {
		return false
	}
	return s.signer.Verify(evidenceJSON, signature)
}

// --- Progressive Disclosure Methods ---
// Evidence retrieval uses 3 layers for efficient audit navigation:
//
//	Layer 1 (Index):    ListIndex() -- compact summaries (~80 tokens each)
//	Layer 2 (Timeline): Timeline()  -- chronological context around an event
//	Layer 3 (Detail):   Get()       -- full HMAC-signed evidence record

// Index is a lightweight summary for progressive disclosure Layer 1.
type Index struct {
	ID                       string      `json:"id"`
	CorrelationID            string      `json:"correlation_id,omitempty"`
	SessionID                string      `json:"session_id,omitempty"`
	Timestamp                time.Time   `json:"timestamp"`
	TenantID                 string      `json:"tenant_id"`
	AgentID                  string      `json:"agent_id"`
	InvocationType           string      `json:"invocation_type"`
	Allowed                  bool        `json:"allowed"`
	Cost                     float64     `json:"cost"`
	Currency                 string      `json:"currency,omitempty"` // ISO-4217 unit of Cost (#216); empty for pre-field records
	ModelUsed                string      `json:"model_used"`
	DurationMS               int64       `json:"duration_ms"`
	HasError                 bool        `json:"has_error"`
	CacheHit                 bool        `json:"cache_hit,omitempty"`
	CostSaved                float64     `json:"cost_saved,omitempty"`
	Compliance               *Compliance `json:"compliance,omitempty"` // Framework alignment (GDPR Art. 30, EU AI Act, etc.)
	PrimaryExplanationCode   string      `json:"primary_explanation_code,omitempty"`
	PrimaryExplanationReason string      `json:"primary_explanation_reason,omitempty"`
	// Outcome separates Talon's decision from dispatch and the destination's
	// answer, from recorded facts only (OutcomeOf). Additive (#541).
	Outcome *Outcome `json:"outcome,omitempty"`
}

// ListIndex returns lightweight evidence summaries (Layer 1).
// If invocationType is non-empty, only entries with that invocation_type are returned; limit applies after the filter.
// allowedFilter: "true"/"1" = allowed only, "false"/"0" = denied only, "" = no filter.
// modelFilter: exact match on execution.model_used when non-empty.
func (s *Store) ListIndex(ctx context.Context, tenantID, agentID string, from, to time.Time, limit int, invocationType string, allowedFilter string, modelFilter string) ([]Index, error) {
	ctx, span := tracer.Start(ctx, "evidence.list_index",
		trace.WithAttributes(
			attribute.String("tenant_id", tenantID),
			attribute.String("agent_id", agentID),
			attribute.String("invocation_type", invocationType),
			attribute.String("allowed_filter", allowedFilter),
			attribute.String("model_filter", modelFilter),
		))
	defer span.End()

	query := `SELECT evidence_json FROM evidence WHERE 1=1`
	args := []interface{}{}

	if tenantID != "" {
		query += ` AND tenant_id = ?`
		args = append(args, tenantID)
	}
	if agentID != "" {
		query += ` AND agent_id = ?`
		args = append(args, agentID)
	}
	if invocationType != "" {
		query += ` AND invocation_type = ?`
		args = append(args, invocationType)
	}
	switch allowedFilter {
	case "true", "1":
		query += ` AND (json_extract(evidence_json, '$.policy_decision.allowed') = 1 OR json_extract(evidence_json, '$.policy_decision.allowed') = 1.0)`
	case "false", "0":
		query += ` AND (json_extract(evidence_json, '$.policy_decision.allowed') = 0 OR json_extract(evidence_json, '$.policy_decision.allowed') = 0.0)`
	}
	if modelFilter != "" {
		query += ` AND json_extract(evidence_json, '$.execution.model_used') = ?`
		args = append(args, modelFilter)
	}
	if !from.IsZero() {
		query += ` AND timestamp >= ?`
		args = append(args, from.UTC())
	}
	if !to.IsZero() {
		query += ` AND timestamp <= ?`
		args = append(args, to.UTC())
	}
	query += ` ORDER BY timestamp DESC, id DESC`
	if limit > 0 {
		query += ` LIMIT ?`
		args = append(args, limit)
	}

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("querying evidence index: %w", err)
	}
	defer rows.Close()

	var results []Index
	for rows.Next() {
		var evidenceJSON string
		if err := rows.Scan(&evidenceJSON); err != nil {
			continue
		}

		var full Evidence
		if err := json.Unmarshal([]byte(evidenceJSON), &full); err != nil {
			continue
		}

		results = append(results, toIndex(&full))
	}

	span.SetAttributes(attribute.Int("evidence.index_count", len(results)))
	return results, nil
}

// Timeline returns chronological context around a specific evidence record (Layer 2).
// Critical for NIS2 Art. 23 incident response.
// Timeline returns the neighbors of aroundID. agentFilter scopes the
// neighbors to a single agent (empty = tenant-wide, admin only): a
// tenant-wide timeline would otherwise leak another agent's neighboring
// records to an agent key (#266 review round 5).
func (s *Store) Timeline(ctx context.Context, aroundID string, before, after int, agentFilter string) ([]Index, error) {
	ctx, span := tracer.Start(ctx, "evidence.timeline",
		trace.WithAttributes(
			attribute.String("around_id", aroundID),
			attribute.Int("before", before),
			attribute.Int("after", after),
		))
	defer span.End()

	target, err := s.Get(ctx, aroundID)
	if err != nil {
		return nil, fmt.Errorf("finding target evidence: %w", err)
	}

	// target.Timestamp is unmarshaled from evidence_json, so for a pre-#216 record
	// it retains the original serialized offset. Bind it in UTC so the comparison
	// against the UTC-stored timestamp column is apples-to-apples (#216).
	targetTS := target.Timestamp.UTC()

	agentClause := ""
	agentArg := []interface{}{}
	if agentFilter != "" {
		agentClause = " AND agent_id = ?"
		agentArg = []interface{}{agentFilter}
	}

	// Collect entries before the target (earlier timestamps)
	//nolint:gosec // agentClause is a fixed literal (" AND agent_id = ?"), never user input
	beforeQuery := `SELECT evidence_json FROM evidence
	                WHERE tenant_id = ? AND timestamp < ?` + agentClause + `
	                ORDER BY timestamp DESC LIMIT ?`
	beforeArgs := append([]interface{}{target.TenantID, targetTS}, agentArg...)
	beforeArgs = append(beforeArgs, before)
	beforeRows, err := s.db.QueryContext(ctx, beforeQuery, beforeArgs...)
	if err != nil {
		return nil, fmt.Errorf("querying before timeline: %w", err)
	}

	var beforeEntries []Index
	for beforeRows.Next() {
		var evidenceJSON string
		if err := beforeRows.Scan(&evidenceJSON); err != nil {
			continue
		}
		var full Evidence
		if err := json.Unmarshal([]byte(evidenceJSON), &full); err != nil {
			continue
		}
		beforeEntries = append(beforeEntries, toIndex(&full))
	}
	beforeRows.Close()

	// Reverse to chronological order
	var results []Index
	for i := len(beforeEntries) - 1; i >= 0; i-- {
		results = append(results, beforeEntries[i])
	}

	// Add the target entry
	results = append(results, toIndex(target))

	// Collect entries after the target (later timestamps)
	//nolint:gosec // agentClause is a fixed literal (" AND agent_id = ?"), never user input
	afterQuery := `SELECT evidence_json FROM evidence
	               WHERE tenant_id = ? AND timestamp > ?` + agentClause + `
	               ORDER BY timestamp ASC LIMIT ?`
	afterArgs := append([]interface{}{target.TenantID, targetTS}, agentArg...)
	afterArgs = append(afterArgs, after)
	afterRows, err := s.db.QueryContext(ctx, afterQuery, afterArgs...)
	if err != nil {
		return nil, fmt.Errorf("querying after timeline: %w", err)
	}
	defer afterRows.Close()

	for afterRows.Next() {
		var evidenceJSON string
		if err := afterRows.Scan(&evidenceJSON); err != nil {
			continue
		}
		var full Evidence
		if err := json.Unmarshal([]byte(evidenceJSON), &full); err != nil {
			continue
		}
		results = append(results, toIndex(&full))
	}

	span.SetAttributes(attribute.Int("evidence.timeline_count", len(results)))
	return results, nil
}

// toIndex projects a full Evidence record into a lightweight Index.
func toIndex(full *Evidence) Index {
	idx := Index{
		ID:             full.ID,
		CorrelationID:  full.CorrelationID,
		SessionID:      full.SessionID,
		Timestamp:      full.Timestamp,
		TenantID:       full.TenantID,
		AgentID:        full.AgentID,
		InvocationType: full.InvocationType,
		Allowed:        full.PolicyDecision.Allowed,
		Cost:           full.Execution.Cost,
		Currency:       full.Execution.Currency,
		ModelUsed:      full.Execution.ModelUsed,
		DurationMS:     full.Execution.DurationMS,
		HasError:       full.Execution.Error != "",
		CacheHit:       full.CacheHit,
		CostSaved:      full.CostSaved,
	}
	if primary, ok := explanation.Primary(full.Explanations); ok {
		idx.PrimaryExplanationCode = primary.Code
		idx.PrimaryExplanationReason = primary.Reason
	}
	if len(full.Compliance.Frameworks) > 0 || full.Compliance.DataLocation != "" {
		idx.Compliance = &full.Compliance
	}
	outcome := OutcomeOf(full)
	idx.Outcome = &outcome
	return idx
}
