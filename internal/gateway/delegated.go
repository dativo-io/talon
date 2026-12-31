package gateway

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/rs/zerolog/log"

	"github.com/dativo-io/talon/internal/classifier"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/govcode"
	"github.com/dativo-io/talon/internal/workload"
)

// Delegated model governance (#482, #424 DELEGATE).
//
// An external execution runtime that owns the network boundary around an
// agent (reference: NVIDIA OpenShell's supervisor middleware) can ask Talon
// to decide a model request BEFORE the runtime injects the provider
// credential and forwards it. Talon evaluates exactly the pre-dispatch
// decision the HTTP gateway evaluates and returns allow/deny plus the
// transformed body. Talon does not dispatch, does not retry, does not
// fall back and never sees the provider credential on this path: the
// runtime owns the single provider attempt and its lifecycle.
//
// The transport-specific adapter (internal/openshell) owns wire parsing,
// caller authentication and result encoding; this file owns the
// runtime-neutral decision and its signed record.

// UpstreamAuthModeExternalRuntime marks evidence written on the delegated
// path: the provider credential was owned and injected by the runtime.
const UpstreamAuthModeExternalRuntime = "external_runtime"

// Stable delegated-path machine codes (in addition to the ordinary
// gateway codes such as pii_policy_violation, model_not_allowed).
const (
	CodeWorkloadIdentityRequired = "workload_identity_required"
	CodeWorkloadIdentityUnbound  = "workload_identity_unbound"
	CodeDestinationNotGoverned   = "destination_not_governed"
	CodeAgentDisabled            = "agent_disabled"
)

// DelegatedRequest is one model request a runtime hook asks Talon to decide.
type DelegatedRequest struct {
	// Runtime is the configured runtime type (e.g. "openshell"); RuntimeID
	// its stable configured identity (e.g. the token issuer).
	Runtime   string
	RuntimeID string
	// Principal is the VERIFIED workload identity, or nil when none was
	// presented or verification failed (IdentityFailure then carries the
	// stable failure code).
	Principal       *workload.Principal
	IdentityFailure string
	// Target facts from the runtime: the destination the agent asked for.
	Host   string
	Path   string
	Method string
	Body   []byte
	// SessionID is client-asserted session correlation forwarded by the
	// runtime (attribution only; empty = synthetic session).
	SessionID string
	// PolicyRef and Reference are SAFE runtime references recorded in
	// evidence (e.g. the runtime's policy/middleware name and sandbox id);
	// RequestID is the runtime's per-request correlation id.
	PolicyRef string
	Reference string
	RequestID string
}

// DelegatedDecision is Talon's verdict for the runtime to enforce.
type DelegatedDecision struct {
	Allowed bool
	// Code is the stable machine reason (e.g. pii_policy_violation); Status
	// and Message mirror what the HTTP gateway would have answered.
	Code    string
	Status  int
	Message string
	// Body is the request body the runtime must forward when allowed;
	// BodyChanged reports whether Talon transformed it (redaction, tool
	// filtering). Redacted is true when PII redaction was applied.
	Body        []byte
	BodyChanged bool
	Redacted    bool
	// PIITypes lists detected entity types (never values) for findings.
	PIITypes []string
	// EvidenceID is the committed signed record, "" when the denial could
	// not be attributed to a use case (identity failed before binding).
	EvidenceID string
	Agent      string
	Provider   string
	Model      string
	// ResponseGovernance is true when Talon parked a settlement for this
	// request and will inspect the provider's response at the runtime's
	// response hook; the request hop then asks for an uncompressed response.
	ResponseGovernance bool
}

// EvaluateDelegated decides one delegated request and commits its signed
// record. It never returns an error for a policy outcome: every path yields
// a decision, and a decision that could not be recorded is a DENY (a
// runtime must never forward on an unrecorded Talon allow).
func (g *Gateway) EvaluateDelegated(ctx context.Context, req DelegatedRequest) DelegatedDecision {
	start := time.Now()
	correlationID := "gw_" + uuid.New().String()[:12]

	agent, refused := g.resolveDelegatedAgent(ctx, req)
	if refused != nil {
		return *refused
	}
	ctx = context.WithValue(ctx, gatewayUpstreamAuthMode, UpstreamAuthModeExternalRuntime)
	provenanceOpt := delegatedProvenance(req)
	// Session ownership (#644): this path establishes no consumer, so it may
	// use an unknown-owner session only. As on the HTTP path, the records of
	// a request refused here stay under its synthetic id.
	sessionID, sessionSource := delegatedSession(correlationID, req.SessionID)
	ctx = context.WithValue(ctx, gatewaySessionIDKey, "sess_"+correlationID)
	if deny := g.admitSession(ctx, agent, sessionID, sessionSource, g.registry.Current().HasConsumerCredentials()); deny != nil {
		return g.delegatedDeny(ctx, correlationID, agent, req.Host, start, deny, provenanceOpt)
	}
	ctx = context.WithValue(ctx, gatewaySessionIDKey, sessionID)
	ctx = context.WithValue(ctx, gatewaySessionSourceKey, sessionSource)

	// Destination → configured provider. A host Talon has no provider for
	// is not governed here; the runtime bound Talon to it by mistake, so
	// fail closed rather than let ungoverned traffic through as "allowed".
	providerName, ok := g.config.providerForHost(req.Host)
	if !ok {
		d := &decisionDeny{
			Status: http.StatusForbidden, Message: CodeDestinationNotGoverned + ": no Talon provider is configured for destination " + req.Host,
			Reasons: []string{"delegated destination not governed: " + req.Host},
		}
		return g.delegatedDeny(ctx, correlationID, agent, req.Host, start, d, provenanceOpt)
	}
	if d := preDecisionBlocker(agent, req.Method); d != nil {
		return g.delegatedDeny(ctx, correlationID, agent, providerName, start, d, provenanceOpt)
	}
	wire := g.config.providerAPIFamily(providerName)
	prov, _ := g.config.Provider(providerName)
	eff := ResolveEffectivePolicy(g.config.OrganizationPolicy, prov, agent.Override)
	isCountTokens := wire == "anthropic" && strings.HasSuffix(req.Path, "/count_tokens")

	outcome := g.decidePreDispatch(ctx, decisionInput{
		Wire: wire, Provider: providerName, Agent: agent, Eff: eff, Body: req.Body,
		SessionID: sessionID, SessionSource: sessionSource, IsCountTokens: isCountTokens, CorrelationID: correlationID,
	})
	ctx = outcome.Ctx
	// The agent-cap claim ends with the commit of the decision record
	// (agentInflight.settle in delegatedAllow): from then on the record, or
	// the settlement ledger's pending estimate, counts it (agentCostTotals).
	// This release covers every exit that commits no record.
	defer func() { g.agentInflight.release(outcome.AgentReservation) }()
	if outcome.Deny != nil {
		if outcome.SessReservation != nil {
			g.releaseSessionReservation(outcome.SessReservation)
		}
		return g.delegatedDeny(ctx, correlationID, agent, providerName, start, outcome.Deny, provenanceOpt)
	}
	return g.delegatedAllow(ctx, correlationID, agent, providerName, start, req, outcome, isCountTokens, sessionID, sessionSource, provenanceOpt, eff.ResponsePIIAction)
}

// resolveDelegatedAgent turns the verified principal into the bound agent.
// Without a verified principal bound to a use case there is no policy to
// evaluate and no tenant to attribute to: like an unknown agent key on the
// HTTP path this denies with a metric and a structured log, no record.
func (g *Gateway) resolveDelegatedAgent(ctx context.Context, req DelegatedRequest) (*ResolvedIdentity, *DelegatedDecision) {
	if req.Principal == nil {
		code := req.IdentityFailure
		if code == "" {
			code = workload.FailureMissing
		}
		RecordGatewayError(ctx, code)
		log.Warn().Str("runtime", req.Runtime).Str("host", req.Host).Str("failure", code).Msg("delegated_identity_rejected")
		return nil, &DelegatedDecision{
			Code: CodeWorkloadIdentityRequired, Status: http.StatusUnauthorized,
			Message: CodeWorkloadIdentityRequired + ": verified workload identity required (" + code + ")",
		}
	}
	agent, ok := g.registry.Current().ResolveWorkload(req.Runtime, req.Principal.Subject)
	if !ok {
		RecordGatewayError(ctx, CodeWorkloadIdentityUnbound)
		log.Warn().Str("runtime", req.Runtime).Str("subject", req.Principal.Subject).Msg("delegated_identity_unbound")
		return nil, &DelegatedDecision{
			Code: CodeWorkloadIdentityUnbound, Status: http.StatusForbidden,
			Message: CodeWorkloadIdentityUnbound + ": verified workload principal is not bound to any Talon AI use case",
		}
	}
	return agent, nil
}

// delegatedSession derives the evidence session spine from the
// client-asserted id (attribution only) or a synthetic one.
func delegatedSession(correlationID, asserted string) (sessionID, source string) {
	sessionID = strings.TrimSpace(asserted)
	if sessionID == "" {
		return "sess_" + correlationID, "synthetic"
	}
	if _, err := evidence.ValidateOrchValue("session_id", sessionID); err != nil {
		return "sess_" + correlationID, "synthetic"
	}
	return sessionID, "client_asserted"
}

// delegatedProvenance builds the evidence option carrying the verified
// identity and the literal enforcement provenance: Talon decided and
// RETURNED the verdict through the runtime hook; enforcement is expected
// under the runtime's contract, never observed here (#146).
func delegatedProvenance(req DelegatedRequest) func(*RecordGatewayEvidenceParams) {
	identityFact := &evidence.WorkloadIdentity{
		Status:      evidence.WorkloadIdentityVerified,
		Runtime:     req.Runtime,
		AuthMethod:  req.Principal.AuthMethod,
		Issuer:      req.Principal.Issuer,
		Subject:     req.Principal.Subject,
		PrincipalID: req.Principal.PrincipalID,
		Audience:    req.Principal.Audience,
		Binding:     evidence.WorkloadIdentityBindingAgentConfig,
		VerifiedAt:  req.Principal.VerifiedAt.UTC().Format(time.RFC3339),
	}
	enforcement := &evidence.Enforcement{
		Mechanism:           evidence.MechanismDelegate,
		Boundary:            evidence.BoundaryExternalRuntime,
		DecisionAuthority:   evidence.BoundaryTalon,
		Provenance:          evidence.ProvenanceDelegatedExpected,
		DecisionReturnedVia: req.Runtime + "_middleware",
		Runtime: &evidence.ExternalRuntimeRef{
			Type: req.Runtime, ID: req.RuntimeID, PolicyRef: req.PolicyRef,
			Reference: req.Reference, RequestID: req.RequestID,
		},
	}
	return func(p *RecordGatewayEvidenceParams) {
		p.WorkloadIdentity = identityFact
		p.Enforcement = enforcement
		p.GatewayAnnotations = append(p.GatewayAnnotations, "delegated_dispatch")
	}
}

// preDecisionBlocker covers the platform gates evaluated before policy:
// the operational kill switch (#268) and the method contract.
func preDecisionBlocker(agent *ResolvedIdentity, method string) *decisionDeny {
	if !agent.Enabled {
		return &decisionDeny{
			Status: http.StatusForbidden, Message: CodeAgentDisabled + ": agent \"" + agent.Name + "\" is disabled by its Talon agent config (enabled: false)",
			Reasons: []string{"agent disabled (enabled: false in agent config)"},
		}
	}
	if method != "" && !strings.EqualFold(method, http.MethodPost) {
		return &decisionDeny{Status: http.StatusMethodNotAllowed, Message: "method_not_allowed: Method not allowed", Reasons: []string{"delegated method not allowed"}}
	}
	return nil
}

// delegatedAllow records the allowed decision. The provider is reached by
// the runtime, not by Talon: token usage is unobserved on this path, so
// the record carries the pre-request estimate exactly as a usage-less
// gateway record does. An allow that cannot be recorded is not an allow.
func (g *Gateway) delegatedAllow(ctx context.Context, correlationID string, agent *ResolvedIdentity, providerName string, start time.Time, req DelegatedRequest, outcome decisionOutcome, isCountTokens bool, sessionID, sessionSource string, provenanceOpt func(*RecordGatewayEvidenceParams), responsePIIAction string) DelegatedDecision {
	dec := outcome.Allow
	durationMS := time.Since(start).Milliseconds()
	// With response governance the cost of this request is carried by its
	// settlement record (actual usage, or the estimate when no response is
	// observed); the decision record says so instead of booking the estimate.
	// count_tokens is settled too — the runtime presents its response to the
	// PRE_RETURN hook like any other, and a response with no ledger row is
	// recorded as decision_unmatched (#528) — but at cost 0 on both records:
	// the endpoint is free and a count is not consumption.
	settling := g.responseGovernanceEnabled()
	recordCost := dec.EstimatedCost
	if settling || isCountTokens {
		recordCost = 0
	}
	params := g.evidenceParams(ctx, correlationID, agent, providerName, dec.Extracted.Model, start, dec.Extracted.Text,
		dec.Classification, nil, recordCost, durationMS, "", true, nil, dec.InputPIIRedacted, nil, dec.AttSummary, dec.ToolResult,
		false, "", 0, 0, false, 0, 0, dec.EstimatedCost, provenanceOpt, func(p *RecordGatewayEvidenceParams) {
			p.ToolContent = dec.ToolContentScan
			if dec.SessionBudgetUnavailable {
				p.GatewayAnnotations = append(p.GatewayAnnotations, "session_budget_unavailable")
			}
			if isCountTokens {
				p.InvocationType = "gateway_count_tokens"
			}
			if settling && !isCountTokens {
				p.PricingBasis = PricingBasisAwaitingSettlement
				p.PricingKnown = false
				p.GatewayAnnotations = append(p.GatewayAnnotations, annotationSettlementPending)
			}
		})
	var persisted *evidence.Evidence
	var err error
	// Each commit ends the agent-cap claim in the same step (#704): no
	// admission of this agent sees the record or ledger row and the claim.
	if settling {
		// The ledger row and the decision record commit together: an allow
		// that cannot be tracked to its settlement is not an allow, and a
		// tracked obligation always has its decision. Capacity is a refusal
		// inside the same write transaction, never an eviction.
		g.agentInflight.settle(outcome.AgentReservation, func() {
			persisted, err = g.commitDecisionWithSettlement(ctx, correlationID, agent, providerName, start, req, outcome, isCountTokens, sessionID, sessionSource, responsePIIAction, params)
		})
		if d := settlementAdmissionDeny(err); d != nil {
			if outcome.SessReservation != nil {
				g.releaseSessionReservation(outcome.SessReservation)
			}
			return g.delegatedDeny(ctx, correlationID, agent, providerName, start, d, provenanceOpt)
		}
	} else {
		g.agentInflight.settle(outcome.AgentReservation, func() {
			persisted, err = RecordGatewayEvidence(ctx, g.evidenceStore, params)
		})
	}
	if err != nil {
		if outcome.SessReservation != nil {
			g.releaseSessionReservation(outcome.SessReservation)
		}
		g.handleEvidenceWriteFailure(ctx, err)
		return DelegatedDecision{
			Code: "evidence_unavailable", Status: http.StatusServiceUnavailable,
			Message: "evidence_unavailable: Talon could not commit the signed record (fail-closed)", Agent: agent.Name, Provider: providerName,
		}
	}
	switch {
	case settling:
		// The session reservation stays open until the response settles it
		// with the actual cost (or the sweeper with the estimate); the
		// ledger row carries what the settlement needs.
	case !isCountTokens:
		g.trackSessionUsage(ctx, outcome.SessReservation, sessionID, sessionSource, agent, dec.EstimatedCost, 0)
	case outcome.SessReservation != nil:
		g.releaseSessionReservation(outcome.SessReservation)
	}
	g.emitMetrics(ctx, agent, providerName, dec.Extracted.Model, dec.Classification, dec.ToolResult, nil, recordCost, durationMS, false, false, dec.PIIAction, false, 0, 0, 0, persisted)
	return DelegatedDecision{
		Allowed: true, Status: http.StatusOK, Body: dec.ForwardBody, BodyChanged: !bytes.Equal(dec.ForwardBody, req.Body), Redacted: dec.InputPIIRedacted,
		PIITypes: piiTypesOf(dec.Classification), EvidenceID: persisted.ID, Agent: agent.Name, Provider: providerName, Model: dec.Extracted.Model,
		ResponseGovernance: settling,
	}
}

func (g *Gateway) delegatedDeny(ctx context.Context, correlationID string, agent *ResolvedIdentity, provider string, start time.Time, d *decisionDeny, provenanceOpt func(*RecordGatewayEvidenceParams)) DelegatedDecision {
	durationMS := time.Since(start).Milliseconds()
	if d.ErrorCode != "" {
		RecordGatewayError(ctx, d.ErrorCode)
	}
	_, code := normalizeGatewayError(d.Message)
	dec := DelegatedDecision{Allowed: false, Code: code, Status: d.Status, Message: d.Message, Agent: agent.Name, Provider: provider, Model: d.Model, PIITypes: piiTypesOf(d.Classification)}
	if d.SkipEvidence {
		RecordGatewayRequest(ctx, agent.Name, "", provider, "error")
		return dec
	}
	persisted, err := g.recordDenyEvidence(ctx, correlationID, agent, provider, start, durationMS, d, provenanceOpt)
	if err != nil {
		g.handleEvidenceWriteFailure(ctx, err)
		return dec
	}
	dec.EvidenceID = persisted.ID
	if d.CostEvent {
		if c := govcode.CostDenialCode(d.Reasons); c != "" {
			costEv := CostEvent{
				Event: "budget_denied", TenantID: agent.TenantID, Agent: agent.Name, EstimatedCost: d.EstimatedCost,
				Currency: g.pricingCurrency, ReasonCode: c, EvidenceID: persisted.ID, Timestamp: persisted.Timestamp.UTC(),
			}
			if cb := persisted.CostBudget; cb != nil {
				costEv.Period, costEv.Limit, costEv.Spent = cb.Period, cb.Limit, cb.Spent
			}
			g.postCostEvent(costEv)
		}
	}
	g.emitMetrics(ctx, agent, provider, d.Model, d.Classification, d.ToolResult, nil, 0, durationMS, d.MetricsError, true, d.MetricPIIAction, false, 0, 0, 0, persisted)
	return dec
}

// providerForHost maps a destination host to the ONE enabled configured
// provider whose base_url has that host. Case-insensitive exact host match;
// a host shared by two providers is ambiguous and therefore not governed.
func (c *GatewayConfig) providerForHost(host string) (string, bool) {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return "", false
	}
	var found string
	for name := range c.Providers {
		p := c.Providers[name]
		if !p.Enabled || p.BaseURL == "" {
			continue
		}
		u, err := url.Parse(p.BaseURL)
		if err != nil || !strings.EqualFold(u.Hostname(), host) {
			continue
		}
		if found != "" {
			return "", false
		}
		found = name
	}
	return found, found != ""
}

func piiTypesOf(c *classifier.Classification) []string {
	if c == nil {
		return nil
	}
	return uniqueEntityTypes(c.Entities)
}

// commitDecisionWithSettlement writes the pending ledger row and the
// decision record in one write transaction. The row is admitted only while
// the ledger holds fewer than max_pending pending obligations (count and
// insert are one statement under the write lock, so concurrent admissions
// cannot exceed the bound), and a runtime request id that is still pending
// is refused rather than overwritten.
func (g *Gateway) commitDecisionWithSettlement(ctx context.Context, correlationID string, agent *ResolvedIdentity, providerName string, start time.Time, req DelegatedRequest, outcome decisionOutcome, isCountTokens bool, sessionID, sessionSource, responsePIIAction string, params RecordGatewayEvidenceParams) (*evidence.Evidence, error) {
	estimate := outcome.Allow.EstimatedCost
	if isCountTokens {
		estimate = 0 // free endpoint: an unobserved count settles at 0, never at a model-call estimate
	}
	row := &settlementRow{
		key: settlementKey{req.RuntimeID, req.Reference, req.RequestID}, runtime: req.Runtime, correlationID: correlationID,
		tenantID: agent.TenantID, agentName: agent.Name, provider: providerName, model: outcome.Allow.Extracted.Model,
		estimate: estimate, responsePIIAction: responsePIIAction, sessionID: sessionID, sessionSource: sessionSource,
		policyRef: req.PolicyRef, principal: principalProjection(req.Principal), startedAt: start, status: settlementPending,
		isCountTokens:   isCountTokens,
		pricingRevision: g.pricingRevision, pricingDigest: g.pricingDigest, pricingCurrency: g.pricingCurrency,
		pricingRates: g.costEstimate(providerName, outcome.Allow.Extracted.Model, Usage{}).Listed,
	}
	if res := outcome.SessReservation; res != nil {
		row.reservationRow, row.reservationEstimate = res.rowID, res.estimate
	}
	tx, err := g.settlements.begin(ctx)
	if err != nil {
		return nil, err
	}
	w := g.evidenceStore.NewTxWriter()
	defer func() {
		_ = tx.Rollback()
		w.Discard()
	}()
	if err := g.settlements.insertPending(ctx, tx, row, g.config.OpenShell.ResponseGovernance.MaxPendingSettlements()); err != nil {
		return nil, err
	}
	ev, err := storeGatewayEvidenceTx(ctx, w, tx, params)
	if err != nil {
		return nil, err
	}
	if g.settlementHooks != nil && g.settlementHooks.beforeCommit != nil {
		if err := g.settlementHooks.beforeCommit(settleFirst, row.key); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	w.Committed(ctx)
	return ev, nil
}

// settlementAdmissionDeny maps a ledger admission refusal to a decision
// denial (nil for other errors, which are evidence failures).
func settlementAdmissionDeny(err error) *decisionDeny {
	switch {
	case errors.Is(err, errSettlementCapacity):
		log.Warn().Msg("delegated_settlement_capacity_exhausted")
		return &decisionDeny{
			Status: http.StatusServiceUnavailable, ErrorCode: CodeSettlementCapacityExhausted, MetricsError: true,
			Message: CodeSettlementCapacityExhausted + ": too many delegated requests await their response settlement; retry later", Reasons: []string{"settlement ledger at capacity"},
		}
	case errors.Is(err, errSettlementExists):
		return &decisionDeny{
			Status: http.StatusConflict, ErrorCode: CodeSettlementUnavailable, MetricsError: true,
			Message: CodeSettlementUnavailable + ": a settlement already exists for this runtime request id", Reasons: []string{"duplicate runtime request id"},
		}
	}
	return nil
}
