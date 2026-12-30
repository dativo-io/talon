package evidence

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/dativo-io/talon/internal/explanation"
	"github.com/google/uuid"
)

type contextKey string

const sessionIDContextKey contextKey = "session_id"

// WithSessionID attaches a session ID to context so all evidence generated
// within the request can inherit it without repeating params in every call.
func WithSessionID(ctx context.Context, sessionID string) context.Context {
	if sessionID == "" {
		return ctx
	}
	return context.WithValue(ctx, sessionIDContextKey, sessionID)
}

func sessionIDFromContext(ctx context.Context) string {
	v := ctx.Value(sessionIDContextKey)
	s, _ := v.(string)
	return s
}

const contextMountsContextKey contextKey = "context_mounts"

// WithContextMounts attaches a native run's context mounts to the context
// so every record the run writes from then on carries them.
func WithContextMounts(ctx context.Context, mounts []ContextMount) context.Context {
	if len(mounts) == 0 {
		return ctx
	}
	return context.WithValue(ctx, contextMountsContextKey, mounts)
}

func contextMountsFromContext(ctx context.Context) []ContextMount {
	m, _ := ctx.Value(contextMountsContextKey).([]ContextMount)
	return m
}

// Generator creates and persists evidence records.
type Generator struct {
	store *Store
}

// NewGenerator creates an evidence generator backed by the given store.
func NewGenerator(store *Store) *Generator {
	return &Generator{store: store}
}

// GenerateParams holds all inputs for creating an evidence record.
// Callers populate this struct at the end of the agent pipeline; the
// Generator hashes prompts/responses, signs the record, and persists it.
type GenerateParams struct {
	CorrelationID         string // Unique trace identifier for this invocation
	SessionID             string // Optional lifecycle session identifier
	Stage                 string // "generation", "judge", or "commit"
	CandidateIndex        int
	JudgeScore            float64
	Selected              bool
	TenantID              string          // Tenant scope
	AgentID               string          // Agent that was invoked
	InvocationType        string          // "manual", "scheduled", or "webhook:<name>"
	RequestSourceID       string          // Who triggered (CLI user, webhook name, cron) — for GDPR Art. 30
	PolicyDecision        PolicyDecision  // OPA evaluation result
	Classification        Classification  // PII detection on input and output
	AttachmentScan        *AttachmentScan // nil when no attachments were provided
	ModelUsed             string          // LLM model that was called (empty on deny/dry-run)
	OriginalModel         string          // Primary model when degraded (empty when not degraded)
	Degraded              bool            // True when cost degradation used fallback model
	ModelRoutingRationale string          // Why this model was chosen (e.g. "primary", "degraded to fallback")
	ToolsCalled           []string        // MCP tools invoked during execution
	Cost                  float64         // Estimated cost
	// Pricing provenance of Cost (#583): the unit, how it was derived,
	// whether a table price applied, the applied rates and the pricing
	// identity. Empty when the run had no pricing table.
	Currency         string
	PricingBasis     string
	PricingKnown     bool
	PricingRates     *PricingRates
	PricingRevision  string
	PricingDigest    string
	Tokens           TokenUsage       // Input/output token counts
	MemoryTokens     int              // Tokens injected from memory context
	DurationMS       int64            // Wall-clock duration of the full pipeline
	Error            string           // Non-empty on LLM or tool errors
	SecretsAccessed  []string         // Vault secret names accessed during this run
	MemoryWrites     []MemoryWrite    // Soul directory writes (if any)
	MemoryReads      []MemoryRead     // Memory entries injected into the LLM prompt
	InputPrompt      string           // Raw user prompt (hashed in evidence, not stored verbatim)
	OutputResponse   string           // LLM response text (hashed in evidence)
	AttachmentHashes []string         // SHA256 hex of each attachment content (optional); same prompt+same attachments → same InputHash
	Compliance       Compliance       // Applicable compliance frameworks and data location
	AgentReasoning   string           // Optional agent-provided rationale (e.g. X-Talon-Reasoning)
	AgentVerified    bool             // Optional per-agent signature verification result
	RoutingDecision  *RoutingDecision // Provider selection and rejected candidates (EU routing)
	DataFlow         *DataFlow        // Data movement to destinations (digests only); nil when nothing egressed
	// EgressDecision is what the egress rules made of the destination of a
	// native run (#432): nil when no layer has egress rules for the use case.
	EgressDecision *EgressDecision
	// Semantic cache: set on cache hit (Cost=0, CostSaved=estimated equivalent LLM cost).
	CacheHit     bool   // True when response was served from cache
	CacheEntryID string // Cache entry ID for audit correlation
	// CacheSourceCorrelationID is the correlation ID of the request that
	// originally produced the cached response (source-generation provenance).
	CacheSourceCorrelationID string
	CacheSimilarity          float64 // Similarity score that produced the hit
	CostSaved                float64 // Estimated cost saved by not calling the LLM
	PlanReview               *PlanReviewEvent
	ExplanationFacts         []explanation.Fact // Structured source-of-truth facts; legacy bridge used when empty.
	Status                   string             // Run lifecycle status: see Status* constants (queued … denied, unknown, cancelled)
	FailureReason            string             // Structured classification: cost_exceeded, llm_error, policy_deny, operator_kill, etc.
	PlanID                   string             // Execution plan ID for lineage (links to execution_plans.id)
	GraphRunID               string             // Graph runtime run ID for external orchestrators (LangGraph, LangChain, etc.)
	Failover                 *FailoverContext   // Provider fallback-chain context (failed attempt / fallback decision / fail-closed)
}

// StepParams holds inputs for creating a step-level evidence record (one LLM call or one tool call within a run).
type StepParams struct {
	CorrelationID   string // Links to parent Evidence
	SessionID       string
	Stage           string // "generation", "judge", or "commit"
	CandidateIndex  int
	JudgeScore      float64
	Selected        bool
	TenantID        string
	AgentID         string
	StepIndex       int
	Type            string // "llm_call" or "tool_call"
	ToolName        string // For type "tool_call"
	InputHash       string // SHA256 or empty
	OutputHash      string
	InputSummary    string // Truncated for audit
	OutputSummary   string
	DurationMS      int64
	Cost            float64
	Status          string // "pending", "completed", "failed"; empty defaults to completed
	Error           string // Error message (for failed steps)
	ValidationError string // Schema validation error (distinct from execution errors)
	PlanID          string // Execution plan ID for lineage (links to execution_plans.id)
	GraphRunID      string // Graph runtime run ID for external orchestrators
}

// GenerateStep creates and stores a step evidence record.
func (g *Generator) GenerateStep(ctx context.Context, params StepParams) (*StepEvidence, error) {
	if params.SessionID == "" {
		params.SessionID = sessionIDFromContext(ctx)
	}
	step := &StepEvidence{
		ID:              "step_" + uuid.New().String()[:12],
		CorrelationID:   params.CorrelationID,
		SessionID:       params.SessionID,
		Stage:           params.Stage,
		CandidateIndex:  params.CandidateIndex,
		JudgeScore:      params.JudgeScore,
		Selected:        params.Selected,
		TenantID:        params.TenantID,
		AgentID:         params.AgentID,
		StepIndex:       params.StepIndex,
		Type:            params.Type,
		ToolName:        params.ToolName,
		InputHash:       params.InputHash,
		OutputHash:      params.OutputHash,
		InputSummary:    TruncateForSummary(params.InputSummary, 500),
		OutputSummary:   TruncateForSummary(params.OutputSummary, 500),
		DurationMS:      params.DurationMS,
		Cost:            params.Cost,
		Status:          params.Status,
		Error:           params.Error,
		ValidationError: params.ValidationError,
		Timestamp:       time.Now(),
		PlanID:          params.PlanID,
		GraphRunID:      params.GraphRunID,
	}
	if err := g.store.StoreStep(ctx, step); err != nil {
		return nil, err
	}
	return step, nil
}

// GeneratePendingStep creates a step evidence record with status "pending" before
// execution begins. Use UpdateStep to move it to "completed" or "failed" after.
// This ensures a kill or crash never creates an unaudited action.
func (g *Generator) GeneratePendingStep(ctx context.Context, params StepParams) (*StepEvidence, error) {
	params.Status = "pending"
	return g.GenerateStep(ctx, params)
}

// CompleteStep updates a pending step to "completed" with the final output, duration, and cost.
func (g *Generator) CompleteStep(ctx context.Context, step *StepEvidence, outputSummary string, durationMS int64, cost float64) error {
	step.Status = "completed"
	step.OutputSummary = TruncateForSummary(outputSummary, 500)
	step.DurationMS = durationMS
	step.Cost = cost
	return g.store.UpdateStep(ctx, step)
}

// FailStep updates a pending step to "failed" with the error message and duration.
func (g *Generator) FailStep(ctx context.Context, step *StepEvidence, errMsg string, durationMS int64) error {
	step.Status = "failed"
	step.Error = errMsg
	step.DurationMS = durationMS
	return g.store.UpdateStep(ctx, step)
}

// TruncateForSummary truncates s to at most maxLen bytes and appends "..." if truncated.
// Used for evidence summaries (step output, tool results) to keep audit records bounded.
func TruncateForSummary(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

// Generate creates and stores an evidence record from the given parameters.
func (g *Generator) Generate(ctx context.Context, params GenerateParams) (*Evidence, error) {
	if params.SessionID == "" {
		params.SessionID = sessionIDFromContext(ctx)
	}
	ev := &Evidence{
		ID:                    "req_" + uuid.New().String()[:8],
		CorrelationID:         params.CorrelationID,
		SessionID:             params.SessionID,
		Stage:                 params.Stage,
		CandidateIndex:        params.CandidateIndex,
		JudgeScore:            params.JudgeScore,
		Selected:              params.Selected,
		Timestamp:             time.Now(),
		TenantID:              params.TenantID,
		AgentID:               params.AgentID,
		InvocationType:        params.InvocationType,
		RequestSourceID:       params.RequestSourceID,
		PolicyDecision:        params.PolicyDecision,
		Classification:        params.Classification,
		AttachmentScan:        params.AttachmentScan,
		ModelRoutingRationale: params.ModelRoutingRationale,
		Execution: Execution{
			ModelUsed:       params.ModelUsed,
			OriginalModel:   params.OriginalModel,
			Degraded:        params.Degraded,
			ToolsCalled:     params.ToolsCalled,
			Cost:            params.Cost,
			Currency:        params.Currency,
			PricingBasis:    params.PricingBasis,
			PricingKnown:    params.PricingKnown,
			PricingRevision: params.PricingRevision,
			PricingDigest:   params.PricingDigest,
			PricingRates:    params.PricingRates,
			Tokens:          params.Tokens,
			MemoryTokens:    params.MemoryTokens,
			DurationMS:      params.DurationMS,
			Error:           params.Error,
		},
		SecretsAccessed: params.SecretsAccessed,
		MemoryWrites:    params.MemoryWrites,
		MemoryReads:     params.MemoryReads,
		RoutingDecision: params.RoutingDecision,
		DataFlow:        params.DataFlow,
		EgressDecision:  params.EgressDecision,
		AuditTrail: AuditTrail{
			InputHash:  inputHashFromParams(params),
			OutputHash: hashString(params.OutputResponse),
		},
		Compliance:               params.Compliance,
		AgentReasoning:           params.AgentReasoning,
		AgentVerified:            params.AgentVerified,
		CacheHit:                 params.CacheHit,
		CacheEntryID:             params.CacheEntryID,
		CacheSourceCorrelationID: params.CacheSourceCorrelationID,
		CacheSimilarity:          params.CacheSimilarity,
		CostSaved:                params.CostSaved,
		PlanReview:               params.PlanReview,
		Status:                   params.Status,
		FailureReason:            params.FailureReason,
		PlanID:                   params.PlanID,
		GraphRunID:               params.GraphRunID,
		Failover:                 params.Failover,
		ContextMounts:            contextMountsFromContext(ctx),
	}
	ev.Explanations = g.buildExplanations(params)
	if len(ev.Explanations) == 0 {
		return nil, fmt.Errorf("evidence explanations are required")
	}

	if err := g.store.Store(ctx, ev); err != nil {
		return nil, err
	}

	return ev, nil
}

func (g *Generator) buildExplanations(params GenerateParams) []explanation.Item {
	facts := append([]explanation.Fact(nil), params.ExplanationFacts...)
	policyRef := ""
	versionIdentity := strings.TrimSpace(params.PolicyDecision.PolicyVersion)
	if versionIdentity != "" {
		policyRef = "policy:" + versionIdentity
	}
	if len(facts) == 0 {
		facts = append(facts, explanation.BuildLegacyFacts(
			params.PolicyDecision.Allowed,
			params.PolicyDecision.Action,
			params.PolicyDecision.Reasons,
			defaultStageForParams(params),
			policyRef,
			versionIdentity,
		)...)
	}
	// Execution failures come from params.Error only when callers did not already attach
	// CodeExecutionFailed in ExplanationFacts (avoids duplicate facts and a split contract).
	if params.Error != "" && !factsIncludeExecutionFailure(facts) {
		facts = append(facts, explanation.Fact{
			Code:            explanation.CodeExecutionFailed,
			Decision:        explanation.DecisionFailure,
			Stage:           explanation.StageExecution,
			Trigger:         params.Error,
			PolicyRef:       policyRef,
			VersionIdentity: versionIdentity,
		})
	}
	items := explanation.BuildFromFacts(facts)
	if len(items) == 0 {
		items = explanation.BuildFromFacts([]explanation.Fact{{
			Code:            explanation.CodeLegacyReasonUnmigrated,
			Decision:        explanation.DecisionFailure,
			Stage:           defaultStageForParams(params),
			Trigger:         "missing explanation facts",
			PolicyRef:       policyRef,
			VersionIdentity: versionIdentity,
		}})
	}
	return items
}

func factsIncludeExecutionFailure(facts []explanation.Fact) bool {
	for i := range facts {
		if strings.TrimSpace(facts[i].Code) == explanation.CodeExecutionFailed {
			return true
		}
	}
	return false
}

func defaultStageForParams(params GenerateParams) string {
	if params.Stage != "" {
		return params.Stage
	}
	if params.PolicyDecision.Action == "allow" || params.PolicyDecision.Action == "deny" {
		return explanation.StagePolicyEvaluation
	}
	if params.Error != "" {
		return explanation.StageExecution
	}
	return explanation.StagePolicyEvaluation
}

func hashString(s string) string {
	h := sha256.Sum256([]byte(s))
	return "sha256:" + hex.EncodeToString(h[:])
}

// inputHashFromParams produces a deterministic fingerprint for deduplication: same prompt + same attachments → same hash.
func inputHashFromParams(params GenerateParams) string {
	if len(params.AttachmentHashes) == 0 {
		return hashString(params.InputPrompt)
	}
	// Order-independent: sort hashes so attachment order does not change the fingerprint
	copied := make([]string, len(params.AttachmentHashes))
	copy(copied, params.AttachmentHashes)
	sort.Strings(copied)
	composite := params.InputPrompt + "\n" + strings.Join(copied, "\n")
	return hashString(composite)
}
