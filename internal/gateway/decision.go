package gateway

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/dativo-io/talon/internal/classifier"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/govcode"
	"github.com/dativo-io/talon/internal/modelgov"
	"github.com/dativo-io/talon/internal/pricing"
)

// Pre-dispatch model-governance decision (#432 shared governed-model-call
// seam; #482 delegated enforcement).
//
// Everything Talon decides about a model request BEFORE any provider is
// reached lives in decidePreDispatch: extraction, attachment scan, PII
// classification, provider/sovereignty eligibility, budget/session
// admission, the compiled gateway policy, tool governance and request
// redaction. The HTTP gateway (ServeHTTP) and the delegated path used by an
// external runtime's pre-execution hook (EvaluateDelegated) both call this
// ONE function, so a decision can never differ by transport. Transport
// concerns — writing the error envelope, dispatching, response handling,
// metrics — stay with the caller.

// decisionInput is the transport-neutral request the decision evaluates.
type decisionInput struct {
	Wire          string // provider wire format: openai | anthropic
	Provider      string // configured provider name
	Agent         *ResolvedIdentity
	Eff           EffectivePolicy
	Body          []byte
	SessionID     string
	SessionSource string
	IsCountTokens bool
	CorrelationID string
}

// decisionDeny is one pre-dispatch denial, carrying exactly what the
// caller needs to answer the client and write the signed record.
type decisionDeny struct {
	Status  int
	Message string
	Reasons []string
	// ErrorCode, when set, is recorded through RecordGatewayError.
	ErrorCode string
	// MetricsError marks the denial as an internal error (policy engine,
	// filter failure) rather than a policy outcome, for metrics.
	MetricsError bool
	// MetricPIIAction is the pii_action label for metrics ("" before the
	// PII stage is reached, matching the historical label semantics).
	MetricPIIAction string
	// SkipEvidence: the body is no JSON object, such as the empty one of a
	// client that lists models — historically no record is written and only
	// the request/error metrics fire.
	SkipEvidence bool
	// CostEvent marks a budget hard-stop deny that notifies the org webhook
	// after the signed record committed.
	CostEvent bool

	Model          string
	InputText      string
	Classification *classifier.Classification
	AttSummary     *AttachmentsScanSummary
	ToolResult     *ToolGovernanceResult
	EstimatedCost  float64
	EvidenceOpts   []func(*RecordGatewayEvidenceParams)
}

// decisionAllow is the allowed, possibly transformed request plus every
// fact the caller needs for dispatch, evidence and accounting.
type decisionAllow struct {
	Extracted ExtractedRequest
	// OtherModels are Extracted.OtherModels without those of tools that
	// ForwardBody no longer has.
	OtherModels      []NamedModel
	Classification   *classifier.Classification
	Tier             int
	AttSummary       *AttachmentsScanSummary
	ToolContentScan  *evidence.ToolContentScan
	ToolResult       *ToolGovernanceResult
	ForwardBody      []byte
	InputPIIRedacted bool
	PIIAction        string
	EstimatedCost    float64
	DailyCost        float64
	MonthlyCost      float64
	DailyCap         float64
	MonthlyCap       float64
	// SessionBudgetUnavailable: the session-store read failed and the
	// session check failed open (#198) — visible in evidence annotations.
	SessionBudgetUnavailable bool
	SessView                 *sessionView
	PolicyInput              map[string]interface{}
	RetryS                   retrySettings
}

// decisionOutcome is exactly one of Deny/Allow, plus the request context
// enriched with the facts recordEvidence reads from it (scan duration,
// budget-unavailable annotation), the session reservation the caller MUST
// release on every non-settling exit, and the agent-cap in-flight
// reservation the caller MUST release with the commit of the request's
// record (agentInflight.settle), or once that commit failed.
type decisionOutcome struct {
	Ctx              context.Context
	Deny             *decisionDeny
	Allow            *decisionAllow
	SessReservation  *sessionReservation
	AgentReservation *agentReservation
}

// Budget-governance machine codes (docs/reference/error-contract.md).
const (
	// CodeBudgetUnavailable: a spending cap binds this request and the state
	// it must be checked against (agent spend from the evidence store, or
	// the session budget row) could not be read or reserved. Fail closed:
	// nothing is dispatched; retriable once the store recovers.
	CodeBudgetUnavailable = "budget_unavailable"
	// CodePricingUnavailable: a spending cap binds this request and the
	// pricing table has no entry for the (provider, model) pair, so the
	// request cannot be priced — a cap enforced against a flat guess is not
	// a cap. Operator action: give it a price (pricing.Remedy).
	CodePricingUnavailable = "pricing_unavailable"
	// CodeStoreUnavailable: an evidence record could not be written, and
	// until the records kept since are written no model request is
	// dispatched (evidenceOutage, #575). The Action Gateway's code for the
	// same condition; retriable once the store accepts writes.
	CodeStoreUnavailable = govcode.StoreUnavailable
)

// unpricedReason is the signed reason for refusing a request whose cost no cap
// can count: the code, then the model and the provider it has no price for. A
// request that names no model is told so, because nobody can add its price.
func unpricedReason(model, provider string) string {
	if model == "" {
		return govcode.ModelRequiredForPolicyEvaluation + ": request omits model but a spending cap applies"
	}
	return fmt.Sprintf("%s: model %q on provider %q has no price", CodePricingUnavailable, model, provider)
}

// policyDenyStatus is the HTTP status of a policy refusal: 400 when the request
// lacks what the policy needs to judge it, 403 when the policy forbids it.
func policyDenyStatus(reason string) int {
	if strings.HasPrefix(reason, govcode.ModelRequiredForPolicyEvaluation+":") {
		return http.StatusBadRequest
	}
	return http.StatusForbidden
}

// unpricedMessage is what the application receives. Whoever reads it there can
// rarely add a price, so it says whose step is next and what it is. It does not
// say where the list is: the path is the operator's, and `talon doctor` has it.
func unpricedMessage(model, provider string, remedy *pricing.Remedy) string {
	if model == "" {
		return unpricedReason(model, provider)
	}
	refused := unpricedReason(model, provider) + " in Talon's price list, so no spending cap can count it and the request was not sent. "
	const after = ", gives `revision` a new name and restarts talon serve; `talon doctor` names the file and every configured model without a price"
	switch {
	case remedy != nil && remedy.Kind == pricing.RemedyUpdate:
		return refused + "This Talon release has a price for it that the installation's list lacks: the Talon operator runs `" + pricing.UpdateCommand + "` and restarts talon serve"
	case remedy != nil && remedy.Kind == pricing.RemedyCorrect:
		return refused + "The Talon operator corrects " + pricing.Problem{Provider: remedy.Provider, Model: remedy.Model}.Entry() + " there, which states no price" + after
	}
	return refused + fmt.Sprintf("The Talon operator adds the model there under providers.%s (`inherit: <provider>` for an endpoint priced like another one, `models: {}` for a self-hosted one)", provider) + after
}

//nolint:gocyclo // the ordered gate sequence is the contract; splitting it would hide the order
func (g *Gateway) decidePreDispatch(ctx context.Context, in decisionInput) decisionOutcome {
	agent, eff, wire := in.Agent, in.Eff, in.Wire
	out := decisionOutcome{Ctx: ctx}
	deny := func(d *decisionDeny) decisionOutcome {
		out.Ctx = ctx
		out.Deny = d
		// A deny record books no cost: the in-flight claim ends here.
		g.agentInflight.release(out.AgentReservation)
		out.AgentReservation = nil
		return out
	}

	// Step 2b: Evidence writability. After a refused write nothing is
	// dispatched (or evaluated) until the records kept since are written.
	if !g.evidenceWritable(ctx) {
		return deny(storeUnavailableDeny(agent, in.CorrelationID))
	}

	// Step 3: Extract
	extracted, err := ExtractForProvider(wire, in.Body)
	if errors.Is(err, errMessages) {
		return deny(&decisionDeny{
			Status: http.StatusBadRequest, Message: "Invalid request body: " + err.Error() + "; the request was not sent",
			Reasons: []string{"request cannot be read: " + err.Error()}, ErrorCode: "extract_request",
			Model: extracted.Model, Classification: &classifier.Classification{},
		})
	}
	if err != nil {
		return deny(&decisionDeny{Status: http.StatusBadRequest, Message: "Invalid request body", ErrorCode: "extract_request", SkipEvidence: true})
	}
	if field := ambiguousField(in.Body); field != "" {
		return deny(&decisionDeny{
			Status:  http.StatusBadRequest,
			Message: fmt.Sprintf("Invalid request body: field %q is repeated or written in another letter case, so the provider could read it differently than Talon; the request was not sent", field),
			Reasons: []string{fmt.Sprintf("request field %q can be read in two ways", field)},
			Model:   extracted.Model, Classification: &classifier.Classification{},
		})
	}
	body := in.Body

	// Step 3b: Scan attachments (base64-encoded file blocks)
	attPolicy := eff.Attachment
	var attSummary *AttachmentsScanSummary
	if attPolicy.Action != "allow" {
		attSummary = ScanRequestAttachments(ctx, body, wire,
			g.attExtractor, g.classifier, g.attInjScanner, attPolicy)
	}
	if attSummary != nil && attSummary.BlockRequest {
		// The request is blocked either way; the scan only enriches
		// evidence, so a scanner failure degrades to nil classification.
		attCls, _ := g.classifyRequest(ctx, &extracted)
		return deny(&decisionDeny{
			Status: http.StatusBadRequest, Message: "Request blocked: attachment violates policy",
			Reasons: []string{"attachment policy block"}, Model: extracted.Model, InputText: extracted.Text,
			Classification: attCls, AttSummary: attSummary,
		})
	}
	if attSummary != nil && attSummary.ModifiedBody != nil {
		body = attSummary.ModifiedBody
	}

	// Step 4: Scan PII. A scanner failure is fail-closed: a request Talon
	// cannot classify must not reach the provider (#442).
	scanStart := time.Now()
	classification, scanErr := g.classifyRequest(ctx, &extracted)
	ctx = withScanDuration(ctx, time.Since(scanStart))
	if scanErr != nil {
		return deny(&decisionDeny{
			Status: http.StatusBadGateway, Message: "scanner_unavailable: Request blocked: PII scanner unavailable (fail-closed)",
			ErrorCode: "scanner_unavailable", Reasons: []string{"scanner unavailable"}, Model: extracted.Model, InputText: extracted.Text,
			AttSummary: attSummary, EvidenceOpts: []func(*RecordGatewayEvidenceParams){func(p *RecordGatewayEvidenceParams) {
				if p.Scanner != nil {
					p.Scanner.Failure = scannerFailureKind(scanErr)
				}
			}},
		})
	}

	// Step 5: Classify (tier from PII)
	tier := classification.Tier
	if tier > 2 {
		tier = 2
	}

	// Observation-only tool-content scan (#212): evidence only, never
	// enforcement — tool blocks cannot be redacted yet.
	var toolContentScan *evidence.ToolContentScan
	if g.config.OrganizationPolicy.ScanToolContent != ScanToolContentOff && extracted.ToolText != "" {
		tc, tcErr := g.classifier.Analyze(classifier.WithPIIDirection(ctx, classifier.PIIDirectionRequest), extracted.ToolText)
		if tcErr != nil {
			toolContentScan = &evidence.ToolContentScan{Scanned: false}
			log.Warn().Str("agent", agent.Name).Err(tcErr).Msg("tool_content_scan_failed")
		} else {
			toolContentScan = &evidence.ToolContentScan{
				Scanned:     true,
				HasPII:      tc.HasPII,
				EntityTypes: uniqueEntityTypes(tc.Entities),
				EntityCount: len(tc.Entities),
			}
		}
	}

	// Agent allowed for this provider? One resolver-backed check covers the
	// agent's own allowlist AND the organization hard constraint (#266). The
	// signed record names WHICH layer denied (#279 review).
	if denySrc := eff.ProviderDenySource(in.Provider); denySrc != "" {
		return deny(&decisionDeny{
			Status: http.StatusForbidden, Message: providerNotAllowedMessage(denySrc),
			Reasons: []string{modelgov.ProviderNotAllowedReason(denySrc)}, Model: extracted.Model, InputText: extracted.Text,
			Classification: classification, AttSummary: attSummary,
		})
	}

	// Data-sovereignty eu_strict is a HARD PLATFORM BOUNDARY: forwarding
	// confidential EU data to a non-EU provider is never acceptable.
	if reason, message := g.sovereigntyRefusal(in.Provider, extracted.Model); reason != "" {
		RecordSovereigntyProviderDenied(ctx, in.Provider)
		return deny(&decisionDeny{
			Status: http.StatusForbidden, Message: message,
			Reasons: []string{reason}, Model: extracted.Model, InputText: extracted.Text,
			Classification: classification, AttSummary: attSummary,
		})
	}

	// Step 6: Evaluate policy
	piiAction := eff.PIIAction
	if piiAction == "block" && classification.HasPII {
		return deny(&decisionDeny{
			Status: http.StatusBadRequest, Message: "pii_policy_violation: Request contains PII that is not allowed",
			Reasons: []string{"PII block"}, MetricPIIAction: piiAction, Model: extracted.Model, InputText: extracted.Text,
			Classification: classification, AttSummary: attSummary,
		})
	}
	// Token numbers are text that was never scanned, so neither action holds.
	if extracted.Tokens != "" && (piiAction == "block" || piiAction == "redact") {
		return deny(&decisionDeny{
			Status:  http.StatusBadRequest,
			Message: "pii_policy_violation: " + extracted.Tokens + " holds token numbers, which cannot be scanned for personal data; send it as text. The request was not sent",
			Reasons: []string{"PII scan impossible: " + extracted.Tokens + " holds token numbers"}, MetricPIIAction: piiAction, Model: extracted.Model, InputText: extracted.Text,
			Classification: classification, AttSummary: attSummary,
		})
	}

	// Every model the request may run on is held to the price and the policy
	// check of its own model, before anything is sent.
	others := forwardedModels(extracted.OtherModels, extracted.ToolNames, &eff)

	// Estimated cost for policy (a flat estimate; real tokens are not known yet)
	estimate, unpriced := g.requestEstimate(in.Provider, extracted.Model, others, &eff)
	estimatedCost := estimate.Amount
	if in.IsCountTokens {
		estimatedCost = 0 // free endpoint: a nonzero estimate would leak into budget input and deny evidence (#218)
	}
	dailyCap, monthlyCap := eff.BindingDailyCap(), eff.BindingMonthlyCap()
	capBinds := eff.anyCapBinds()
	// A cap enforced against an unpriced model is not a cap: the flat
	// fallback under-counts frontier models by an order of magnitude on
	// both the estimate and the settled cost. Fail closed before any
	// reservation is taken; the signed deny names the pair to add.
	if !capBinds || in.IsCountTokens {
		unpriced = nil // no cap to count it against
	}
	denyUnpriced := func() decisionOutcome {
		reason, code := unpricedReason(unpriced.Model, in.Provider), CodePricingUnavailable
		if unpriced.Model == "" {
			code = "" // not a price that is missing
		}
		return deny(&decisionDeny{
			Status: policyDenyStatus(reason), ErrorCode: code,
			Message: unpricedMessage(unpriced.Model, in.Provider, g.admissionEstimate(in.Provider, unpriced.Model).Remedy),
			Reasons: []string{reason}, MetricPIIAction: piiAction,
			Model: extracted.Model, InputText: extracted.Text, Classification: classification, AttSummary: attSummary,
			EstimatedCost: estimatedCost,
		})
	}
	if unpriced != nil {
		if !unpriced.RuledOut {
			return denyUnpriced()
		}
		if !estimate.PricingKnown {
			// A model rule refuses the request's own model below, and a price
			// would not change that (#760). The flat amount is a guess: no
			// budget is judged by it.
			estimatedCost = 0
		}
	}
	// Agent-cap admission: claim this request's estimate in the in-flight
	// ledger BEFORE reading settled spend, so concurrent requests on any
	// session serialize against each other instead of all reading the same
	// pre-burst total (see agentInflight). The claims of earlier admissions
	// are added in the same critical section as the read, so a request whose
	// record has committed is counted once (#704). Released together with
	// the commit of the request's record (agentInflight.settle), or by deny()
	// right here.
	if (dailyCap > 0 || monthlyCap > 0) && estimatedCost > 0 {
		out.AgentReservation = g.agentInflight.reserve(agentInflightKey(agent), estimatedCost)
	}
	var dailyCost, monthlyCost float64
	var budgetUnavailable bool
	inflightOthers := g.agentInflight.readSettled(out.AgentReservation, false, func() {
		dailyCost, monthlyCost, budgetUnavailable = g.agentCostTotals(ctx, agent)
	})
	dailyCost += inflightOthers
	monthlyCost += inflightOthers
	if budgetUnavailable {
		// Every evidence record for this request carries the governance-gap
		// annotation (read via ctx by recordEvidence).
		ctx = withBudgetUnavailable(ctx)
	}
	// Utilization is measured against the same effective caps enforcement
	// uses (#216, #287); skipped when the spend read failed — a "0%" reading
	// would be a lie.
	if dailyCap > 0 && !budgetUnavailable {
		RecordBudgetUtilization(ctx, agent.TenantID, "daily", (dailyCost/dailyCap)*100)
		g.noteBudgetThresholds(ctx, agent, in.Provider, in.CorrelationID, "daily", dailyCost, dailyCap)
	}
	if monthlyCap > 0 && !budgetUnavailable {
		RecordBudgetUtilization(ctx, agent.TenantID, "monthly", (monthlyCost/monthlyCap)*100)
		g.noteBudgetThresholds(ctx, agent, in.Provider, in.CorrelationID, "monthly", monthlyCost, monthlyCap)
	}
	destinationRegion := g.providerRegion(in.Provider, extracted.Model)
	retryS := retrySettings{
		MaxAttempts:    eff.RetryMaxAttempts,
		InitialBackoff: eff.RetryInitialBackoff,
		MaxBackoff:     eff.RetryMaxBackoff,
	}
	// Session-cap admission (#144): reserve this request's estimate BEFORE
	// policy evaluation so concurrent requests serialize against reserved +
	// settled spend. The caller releases it on every non-settling exit.
	sessView, sessReservation := g.reserveSessionBudget(ctx, agent, in.SessionID, in.SessionSource, estimatedCost)
	out.SessReservation = sessReservation
	if sessView != nil && sessView.conflict {
		// The session is another consumer's now (#644): refused before
		// policy and dispatch, recorded under the request's own id like
		// every refusal of admitSession.
		ctx = context.WithValue(ctx, gatewaySessionIDKey, "sess_"+in.CorrelationID)
		return deny(sessionOwnerConflictDeny(agent, in.SessionID))
	}
	policyInput, sessionBudgetUnavailable := g.buildPolicyInputForRequest(ctx, agent, in.Provider, extracted.Model, tier, estimatedCost, dailyCost, monthlyCost, sessView)
	// Budget state is a precondition of a budget decision. When a cap binds
	// and the state it is checked against could not be established, the
	// request is NOT forwarded on a false zero: that was the documented
	// fail-open of #198/#266, and it let a configured limit lapse exactly
	// when the store was unhealthy. Agents without a binding cap proceed as
	// before, the gap annotated in evidence. The code is retriable — the
	// store, not the request, is the problem.
	if !in.IsCountTokens {
		var gap string
		switch {
		case budgetUnavailable && (dailyCap > 0 || monthlyCap > 0):
			gap = "agent spend could not be read from the evidence store"
		case sessionBudgetUnavailable && eff.BindingSessionCap() > 0:
			gap = "session budget state could not be read or reserved"
		}
		if gap != "" {
			return deny(&decisionDeny{
				Status: http.StatusServiceUnavailable, ErrorCode: CodeBudgetUnavailable, MetricsError: true,
				Message: CodeBudgetUnavailable + ": " + gap + "; a spending cap binds this agent, so the request is not forwarded (fail-closed)",
				Reasons: []string{"budget state unavailable: " + gap}, MetricPIIAction: piiAction,
				Model: extracted.Model, InputText: extracted.Text, Classification: classification, AttSummary: attSummary,
				EstimatedCost: estimatedCost,
				EvidenceOpts: []func(*RecordGatewayEvidenceParams){func(p *RecordGatewayEvidenceParams) {
					if sessionBudgetUnavailable {
						p.GatewayAnnotations = append(p.GatewayAnnotations, "session_budget_unavailable")
					}
				}},
			})
		}
	}
	{
		allowed, reasons, policyErr := g.models.Evaluate(ctx, policyInput)
		if policyErr == nil && allowed {
			reasons, policyErr = g.refuseOtherModels(ctx, policyInput, others, extracted.Unlisted)
			allowed = len(reasons) == 0
		}
		if policyErr != nil {
			return deny(&decisionDeny{
				Status: http.StatusInternalServerError, Message: "Policy evaluation failed",
				Reasons: []string{"policy evaluation error"}, MetricsError: true, MetricPIIAction: piiAction,
				Model: extracted.Model, InputText: extracted.Text, Classification: classification, AttSummary: attSummary,
			})
		}
		if !allowed {
			if egressReason := firstEgressReason(reasons); egressReason != "" {
				log.Warn().
					Str("correlation_id", in.CorrelationID).
					Str("tenant_id", agent.TenantID).
					Str("agent_id", agent.Name).
					Int("data_tier", tier).
					Str("destination", in.Provider).
					Str("region", destinationRegion).
					Str("reason", egressReason).
					Msg("gateway_egress_denied")
			}
			reason := preferredDenyReason(reasons)
			return deny(&decisionDeny{
				Status: policyDenyStatus(reason), Message: reason,
				Reasons: reasons, MetricPIIAction: piiAction, CostEvent: govcode.CostDenialCode(reasons) != "",
				Model: extracted.Model, InputText: extracted.Text, Classification: classification, AttSummary: attSummary,
				EstimatedCost: estimatedCost,
				EvidenceOpts: []func(*RecordGatewayEvidenceParams){func(p *RecordGatewayEvidenceParams) {
					p.SessionBudget = sessionBudgetDetail(reasons, policyInput, estimatedCost)
					// Budget hard stop (#144): the deny record explicitly
					// carries the window/limit/spend it was decided on.
					p.CostBudget = costBudgetDetail(reasons, dailyCost, monthlyCost, dailyCap, monthlyCap, estimatedCost)
					if sessionBudgetUnavailable {
						p.GatewayAnnotations = append(p.GatewayAnnotations, "session_budget_unavailable")
					}
				}},
			})
		}
		if unpriced != nil {
			// The engine decides, not its mirror in PermitsModel: whatever it
			// allows still needs a price.
			return denyUnpriced()
		}
	}

	// Step 6b: Tool governance — filter or block forbidden tools before the LLM sees them.
	var toolResult *ToolGovernanceResult
	forwardBody := body
	if len(extracted.ToolNames) > 0 && hasToolGovernance(&eff) {
		tr := evaluateToolPolicyFor(extracted.ToolNames, &eff)
		toolResult = &tr
		if len(tr.Removed) > 0 {
			switch eff.ToolPolicyAction {
			case "block":
				log.Warn().
					Str("agent", agent.Name).
					Strs("forbidden", tr.Removed).
					Msg("gateway_tool_blocked")
				return deny(&decisionDeny{
					Status:  http.StatusForbidden,
					Message: fmt.Sprintf("tool_policy_violation: Request contains forbidden tools: %v", tr.Removed),
					Reasons: []string{"tool governance block"}, MetricPIIAction: piiAction,
					Model: extracted.Model, InputText: extracted.Text, Classification: classification, AttSummary: attSummary,
					ToolResult: toolResult, EstimatedCost: estimatedCost,
				})
			default:
				filtered, filterErr := FilterRequestBodyTools(wire, forwardBody, tr.Kept)
				if filterErr != nil {
					log.Error().Err(filterErr).
						Str("agent", agent.Name).
						Strs("forbidden", tr.Removed).
						Msg("gateway_tool_filter_failed")
					return deny(&decisionDeny{
						Status: http.StatusInternalServerError, Message: "Failed to filter forbidden tools from request",
						Reasons: []string{"tool filter error"}, MetricsError: true, MetricPIIAction: piiAction,
						Model: extracted.Model, InputText: extracted.Text, Classification: classification, AttSummary: attSummary,
						ToolResult: toolResult, EstimatedCost: estimatedCost,
					})
				}
				forwardBody = filtered
				log.Info().
					Str("agent", agent.Name).
					Strs("removed", tr.Removed).
					Strs("kept", tr.Kept).
					Msg("gateway_tools_filtered")
			}
		}
	}

	inputPIIRedacted := false
	// Step 7: Redact (if policy says redact and PII found). Redaction failure
	// is fail-closed: the request is known to contain PII, so forwarding it
	// unredacted is never acceptable.
	if piiAction == "redact" && classification.HasPII {
		redacted, redactErr := RedactRequestBody(classifier.WithPIIDirection(ctx, classifier.PIIDirectionRequest), wire, forwardBody, g.classifier)
		if redactErr != nil {
			return deny(&decisionDeny{
				Status: http.StatusBadGateway, Message: "scanner_unavailable: Request blocked: PII redaction failed (fail-closed)",
				ErrorCode: "scanner_unavailable", Reasons: []string{"request redaction failed"}, MetricPIIAction: piiAction,
				Model: extracted.Model, InputText: extracted.Text, Classification: classification, AttSummary: attSummary,
				ToolResult: toolResult, EstimatedCost: estimatedCost,
				EvidenceOpts: []func(*RecordGatewayEvidenceParams){func(p *RecordGatewayEvidenceParams) {
					if p.Scanner != nil {
						p.Scanner.Failure = scannerFailureKind(redactErr)
					}
				}},
			})
		}
		forwardBody = redacted
		inputPIIRedacted = true
	}
	// Fail closed if redacted request text still contains recognized PII.
	if inputPIIRedacted && g.classifier != nil {
		redactedExtracted, extractErr := ExtractForProvider(wire, forwardBody)
		if extractErr != nil {
			return deny(&decisionDeny{
				Status: http.StatusBadRequest, Message: "Request blocked: unable to verify redacted payload",
				Reasons: []string{"request redaction verification failed"}, MetricsError: true, MetricPIIAction: piiAction,
				Model: extracted.Model, InputText: extracted.Text, Classification: classification, AttSummary: attSummary,
				ToolResult: toolResult, EstimatedCost: estimatedCost,
			})
		}
		if verifyErr := g.classifier.VerifyEgress(classifier.WithPIIDirection(ctx, classifier.PIIDirectionRequest), redactedExtracted.scan); verifyErr != nil {
			// Residual PII (policy outcome) and an unverifiable scan (engine
			// failure) are different facts: status, message, evidence reason,
			// and scanner failure kind must each say which one happened.
			residual := errors.Is(verifyErr, classifier.ErrPIIDetected)
			types := strings.Join(classifier.ResidualTypes(verifyErr), ", ")
			// The machine-code prefix travels into the provider-native
			// error.type (#209): a residual block is a policy outcome (never
			// retriable as-is), a failed verification is infrastructure.
			msg := "pii_policy_violation: Request blocked: recognized PII remains after redaction"
			status := http.StatusBadRequest
			reason := "request residual pii after redaction"
			errorCode := ""
			if !residual {
				msg = "scanner_unavailable: Request blocked: redaction could not be verified (fail-closed)"
				status = http.StatusBadGateway
				reason = "request redaction verification failed: scanner unavailable"
				errorCode = "scanner_unavailable"
				log.Warn().Err(verifyErr).Str("agent", agent.Name).Msg("request_redaction_verification_scanner_unavailable")
			}
			if types != "" {
				msg += " (types: " + types + ")"
			}
			return deny(&decisionDeny{
				Status: status, Message: msg, ErrorCode: errorCode,
				Reasons: []string{reason}, MetricPIIAction: piiAction,
				Model: extracted.Model, InputText: extracted.Text, Classification: classification, AttSummary: attSummary,
				ToolResult: toolResult, EstimatedCost: estimatedCost,
				EvidenceOpts: []func(*RecordGatewayEvidenceParams){func(p *RecordGatewayEvidenceParams) {
					if !residual && p.Scanner != nil {
						p.Scanner.Failure = scannerFailureKind(verifyErr)
					}
				}},
			})
		}
	}

	out.Ctx = ctx
	out.Allow = &decisionAllow{
		Extracted:                extracted,
		OtherModels:              others,
		Classification:           classification,
		Tier:                     tier,
		AttSummary:               attSummary,
		ToolContentScan:          toolContentScan,
		ToolResult:               toolResult,
		ForwardBody:              forwardBody,
		InputPIIRedacted:         inputPIIRedacted,
		PIIAction:                piiAction,
		EstimatedCost:            estimatedCost,
		DailyCost:                dailyCost,
		MonthlyCost:              monthlyCost,
		DailyCap:                 dailyCap,
		MonthlyCap:               monthlyCap,
		SessionBudgetUnavailable: sessionBudgetUnavailable,
		SessView:                 sessView,
		PolicyInput:              policyInput,
		RetryS:                   retryS,
	}
	return out
}

// classifyRequest scans the text of a request. What it finds has its place in
// Text, so that a value that was scanned twice counts once.
func (g *Gateway) classifyRequest(ctx context.Context, req *ExtractedRequest) (*classifier.Classification, error) {
	found, err := g.classifier.Analyze(classifier.WithPIIDirection(ctx, classifier.PIIDirectionRequest), req.scan)
	if err == nil && found != nil {
		found.Entities = req.inText(found.Entities)
	}
	return found, err
}

// writeDeny answers a pre-dispatch denial on the HTTP gateway: error
// envelope, signed record, cost webhook and metrics — ONE implementation
// for every deny branch.
func (g *Gateway) writeDeny(ctx context.Context, w http.ResponseWriter, wire string, route RouteResult, agent *ResolvedIdentity, start time.Time, correlationID string, d *decisionDeny) {
	durationMS := time.Since(start).Milliseconds()
	if d.ErrorCode != "" {
		RecordGatewayError(ctx, d.ErrorCode)
	}
	if d.SkipEvidence {
		RecordGatewayRequest(ctx, agent.Name, "", route.Provider, "error")
		WriteProviderError(w, wire, d.Status, d.Message)
		return
	}
	WriteProviderError(w, wire, d.Status, d.Message)
	persisted, err := g.recordDenyEvidence(ctx, correlationID, agent, route.Provider, start, durationMS, d)
	if err != nil {
		g.handleEvidenceWriteFailure(ctx, err)
		return
	}
	if d.CostEvent {
		// Cost hard stops notify the org webhook — strictly after the signed
		// deny record committed (#144). Non-cost denials are not cost events.
		if code := govcode.CostDenialCode(d.Reasons); code != "" {
			costEv := CostEvent{
				Event:         "budget_denied",
				TenantID:      agent.TenantID,
				Agent:         agent.Name,
				EstimatedCost: d.EstimatedCost,
				Currency:      g.pricingCurrency,
				ReasonCode:    code,
				EvidenceID:    persisted.ID,
				Timestamp:     persisted.Timestamp.UTC(),
			}
			if cb := persisted.CostBudget; cb != nil {
				costEv.Period, costEv.Limit, costEv.Spent = cb.Period, cb.Limit, cb.Spent
			}
			g.postCostEvent(costEv)
		}
	}
	g.emitMetrics(ctx, agent, route.Provider, d.Model, d.Classification, d.ToolResult, nil, 0, durationMS, d.MetricsError, true, d.MetricPIIAction, false, 0, 0, 0, persisted)
}

// recordDenyEvidence writes the signed record for one pre-dispatch denial.
// extra options (e.g. enforcement provenance on the delegated path) are
// applied after the denial's own options.
func (g *Gateway) recordDenyEvidence(ctx context.Context, correlationID string, agent *ResolvedIdentity, provider string, start time.Time, durationMS int64, d *decisionDeny, extra ...func(*RecordGatewayEvidenceParams)) (*evidence.Evidence, error) {
	opts := append(append([]func(*RecordGatewayEvidenceParams){}, d.EvidenceOpts...), extra...)
	return g.recordEvidence(ctx, correlationID, agent, provider, d.Model, start, d.InputText, d.Classification, nil, 0, durationMS, "", false, d.Reasons, false, nil, d.AttSummary, d.ToolResult, false, "", 0, 0, false, 0, 0, d.EstimatedCost, opts...)
}
