package agent

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
	"go.opentelemetry.io/otel/trace"

	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/explanation"
	"github.com/dativo-io/talon/internal/govcode"
	"github.com/dativo-io/talon/internal/llm"
	"github.com/dativo-io/talon/internal/modelgov"
	"github.com/dativo-io/talon/internal/policy"
)

// destinationFilter marks a fallback candidate the destination decision
// refused (#432): it was never sent to.
const destinationFilter = "destination_policy"

// errNoModelGovernance: the use case restricts destinations and this runner
// was built without the decision that judges them. Production wiring always
// gives one; a runner without it sends nothing for such a use case.
var errNoModelGovernance = errors.New("the use case restricts model destinations (policies.models, policies.allowed_providers or policies.egress) and this runner has no model governance to judge them")

// destinationJudge judges every candidate of one run by the destination
// decision (#432): the provider entry and model it would be sent to, under
// the company's layer and the use case's. The policy and the tier are fixed
// when the run captures its bundle, so the first call, a budget fallback and
// every failover candidate of the run are judged by one snapshot.
type destinationJudge struct {
	models *modelgov.Service
	policy modelgov.Policy
	tier   int
}

// newDestinationJudge is the judge of a run whose bundle states useCase and
// whose data is of tier, before redaction.
func (r *Runner) newDestinationJudge(useCase modelgov.Layer, tier int) *destinationJudge {
	return newDestinationJudge(r.models, useCase, tier)
}

func newDestinationJudge(models *modelgov.Service, useCase modelgov.Layer, tier int) *destinationJudge {
	j := &destinationJudge{models: models, policy: modelgov.Policy{Agent: useCase}, tier: min(tier, 2)}
	if models != nil {
		j.policy = models.PolicyFor(useCase)
	}
	return j
}

// judged is one candidate and what the decision made of it. destination is
// the configured entry and the region the candidate was judged by; the
// records of the run name the request's destination by it, so the egress
// decision, the data flow and the failover records agree.
type judged struct {
	destination modelgov.Destination
	decision    modelgov.Decision
}

// ownDestination is the destination of a provider that no configuration
// names an entry for: its type and the jurisdiction it states.
func ownDestination(p llm.Provider, model string) modelgov.Destination {
	return modelgov.Entry{Name: p.Name(), Region: modelgov.NormalizeRegion(p.Metadata().Jurisdiction)}.For(model)
}

// judge decides whether model may be asked of the entry behind the provider
// the router chose. Nothing is sent. A nil judge allows: only a test that
// drives one step of the runner by hand has none.
func (j *destinationJudge) judge(ctx context.Context, p llm.Provider, model string) (judged, error) {
	if j == nil {
		return judged{destination: ownDestination(p, model), decision: modelgov.Decision{Allowed: true}}, nil
	}
	if j.models == nil {
		if j.policy.Agent.Restricts() {
			return judged{}, errNoModelGovernance
		}
		return judged{destination: ownDestination(p, model), decision: modelgov.Decision{Allowed: true}}, nil
	}
	dest := j.models.NativeEntry(p.Name()).For(model)
	dec, err := j.models.Decide(ctx, modelgov.Query{Policy: j.policy, Destination: dest, Tier: j.tier})
	if err != nil {
		return judged{}, err
	}
	return judged{destination: dest, decision: dec}, nil
}

// selection is the candidate a run calls first, and what routing and the
// destination decision made of it. Nothing has been sent and no key read.
type selection struct {
	provider      llm.Provider
	model         string
	degraded      bool
	originalModel string
	route         *llm.RouteDecision
	judged
	// refused are candidates the destination decision took out before this
	// one was chosen: the cheaper model a spent budget proposed.
	refused []evidence.RejectedCandidate
}

// routingDecision is the selection as the signed record states it: the
// candidate chosen and every candidate refused on the way, by the routing
// policy or by the destination decision. Nil when there is nothing to state.
func (s *selection) routingDecision() *evidence.RoutingDecision {
	if s.route == nil && len(s.refused) == 0 && s.decision.Allowed {
		return nil
	}
	out := &evidence.RoutingDecision{SelectedProvider: s.provider.Name(), SelectedModel: s.model}
	if s.route != nil {
		out.SelectedProvider, out.SelectedModel = s.route.SelectedProvider, s.route.SelectedModel
		for i := range s.route.Rejected {
			out.RejectedCandidates = append(out.RejectedCandidates, evidence.RejectedCandidate{
				ProviderID: s.route.Rejected[i].ProviderID,
				Reason:     s.route.Rejected[i].Reason,
			})
		}
	}
	out.RejectedCandidates = append(out.RejectedCandidates, s.refused...)
	if !s.decision.Allowed {
		// What routing chose and the decision refused: nothing was selected
		// in its place.
		out.SelectedProvider, out.SelectedModel = "", ""
		out.RejectedCandidates = append(out.RejectedCandidates, evidence.RejectedCandidate{
			ProviderID: s.destination.Name,
			Reason:     s.model + ": " + s.decision.Message,
		})
	}
	return out
}

// recordDestinationDenial signs the refusal of the destination a run asked
// for: the reasons as the decision gave them, the candidate that was refused
// and, when egress rules refused it, their outcome. No provider was called.
func (r *Runner) recordDestinationDenial(ctx context.Context, span trace.Span, correlationID string, req *RunRequest, pol *policy.Policy, sel *selection, tier int, piiNames []string, attScan *evidence.AttachmentScan, compliance evidence.Compliance) {
	decision := &policy.Decision{Action: "deny", Reasons: sel.decision.Reasons, PolicyVersion: pol.VersionTag}
	r.recordPolicyDenial(ctx, span, correlationID, req, pol, decision, sel.routingDecision(), sel.decision.Egress, tier, piiNames, attScan, compliance)
}

// selectCandidate routes the run and judges the destination it would call
// first. The model the application's routing chose is the one judged: a
// refusal ends the run, and no other candidate takes its place. One proposal
// is not the application's: the cheaper model a spent daily budget moves a run
// to. When the decision refuses that model the run keeps its primary, which
// is then judged like any other.
func (r *Runner) selectCandidate(ctx context.Context, req *RunRequest, tier int, costCtx *llm.CostContext, policyEngine llm.RoutingPolicyEvaluator, sovereigntyMode string, runRouter *llm.Router, judge *destinationJudge) (*selection, error) {
	if runRouter == nil {
		return nil, fmt.Errorf("routing LLM: no router configured for agent %q", req.AgentName)
	}
	return selectCandidate(ctx, tier, costCtx, policyEngine, sovereigntyMode, runRouter, judge)
}

// selectCandidate is the selection of a run without the run: routing and the
// destination decision for data of one tier. A run, a dry run and the static
// check of a configuration (Reach) all come here, so they cannot disagree.
func selectCandidate(ctx context.Context, tier int, costCtx *llm.CostContext, policyEngine llm.RoutingPolicyEvaluator, sovereigntyMode string, runRouter *llm.Router, judge *destinationJudge) (*selection, error) {
	opts := (*llm.RouteOptions)(nil)
	if policyEngine != nil && sovereigntyMode != "" {
		opts = &llm.RouteOptions{
			PolicyEngine:    policyEngine,
			SovereigntyMode: sovereigntyMode,
			DataTier:        tier,
		}
	}
	s := &selection{}
	var err error
	if costCtx != nil {
		s.provider, s.model, s.degraded, s.originalModel, s.route, err = runRouter.GracefulRoute(ctx, tier, costCtx, opts)
	} else {
		s.provider, s.model, s.route, err = runRouter.Route(ctx, tier, opts)
	}
	if err != nil {
		return nil, fmt.Errorf("routing LLM: %w", err)
	}
	if s.judged, err = judge.judge(ctx, s.provider, s.model); err != nil {
		return nil, fmt.Errorf("model destination: %w", err)
	}
	if !s.degraded || s.decision.Allowed {
		return s, nil
	}
	// A budget is no reason to send data where the policy forbids it.
	refused := evidence.RejectedCandidate{
		ProviderID: s.destination.Name,
		Reason:     "policies.cost_limits.degradation.fallback_model " + s.model + ": " + s.decision.Message,
	}
	primary := &selection{refused: []evidence.RejectedCandidate{refused}}
	if primary.provider, primary.model, primary.route, err = runRouter.Route(ctx, tier, opts); err != nil {
		return nil, fmt.Errorf("routing LLM: %w", err)
	}
	if primary.judged, err = judge.judge(ctx, primary.provider, primary.model); err != nil {
		return nil, fmt.Errorf("model destination: %w", err)
	}
	return primary, nil
}

// skipRefused leaves out the fallback candidates the destination decision
// refuses. They stay in the record as skipped, with the layer or the rule
// that refused them, and are never sent to.
func (f *runFailover) skipRefused(ctx context.Context, judge *destinationJudge) {
	var kept []llm.ResolvedCandidate
	for _, c := range f.candidates {
		j, err := judge.judge(ctx, c.Provider, c.Model)
		switch {
		case err != nil:
			// A candidate that cannot be judged is not sent to.
			f.skipped = append(f.skipped, evidence.SkippedCandidate{Provider: c.ProviderName, Model: c.Model, ChainPosition: c.ChainPosition, Filter: destinationFilter, Reason: err.Error()})
		case j.decision.Allowed:
			kept = append(kept, c)
			f.admit(c.ProviderName, c.Model, j)
		default:
			filter := destinationFilter
			if j.decision.Source != "" {
				filter = j.decision.Source
			}
			f.skipped = append(f.skipped, evidence.SkippedCandidate{Provider: j.destination.Name, Model: c.Model, ChainPosition: c.ChainPosition, Filter: filter, Reason: j.decision.Message})
		}
	}
	f.candidates = kept
}

// DryRunReport is what a dry run established about where a run would send
// its request, without sending it.
type DryRunReport struct {
	// Provider and Model are the destination a run would call first; empty
	// when it was refused or could not be resolved.
	Provider, Model string
	// Degraded: the daily budget moved the run to its cheaper model.
	Degraded bool
	// Unresolved is what the check needed and could not establish. A dry
	// run with one is neither allowed nor refused by a rule: a run would
	// stop there with an error.
	Unresolved string
	// MemoryNotRead: the use case injects stored memory, which a dry run
	// does not read and which can raise the tier of a run.
	MemoryNotRead bool
}

// dryRun answers a dry run whose admission the policy has allowed. It
// resolves and judges the destination a run would call first, the way a run
// does and with the same tier, and stops there: no provider key is read, the
// cache is not asked and nothing is sent. What a run would be refused for is
// the answer and the record of the dry run, so it never says "allowed" for a
// refusal it can see; a destination that cannot be resolved is reported as
// unresolved, not as allowed. The record has no execution in it.
func (r *Runner) dryRun(ctx context.Context, span trace.Span, startTime time.Time, correlationID string, req *RunRequest, pol *policy.Policy, admitted *policy.Decision, b *runBundle, routingEngine llm.RoutingPolicyEvaluator, costCtx *llm.CostContext, tier int, piiNames []string, attScan *evidence.AttachmentScan, compliance evidence.Compliance, circuit *circuitOutcome) *RunResponse {
	resp := &RunResponse{PIIDetected: piiNames, InputTier: tier, SessionID: req.SessionID, DryRun: &DryRunReport{}}
	if attScan != nil {
		resp.AttachmentInjectionsDetected = attScan.InjectionsDetected
		resp.AttachmentBlocked = len(attScan.BlockedFiles) > 0
	}
	record := func(pd evidence.PolicyDecision, routed *evidence.RoutingDecision, facts *policy.Decision) {
		pd.PolicyVersion = pol.VersionTag
		if _, err := r.evidence.Generate(ctx, evidence.GenerateParams{
			CorrelationID:    correlationID,
			TenantID:         req.TenantID,
			AgentID:          req.AgentName,
			InvocationType:   req.InvocationType,
			RequestSourceID:  req.InvocationType,
			PolicyDecision:   pd,
			RoutingDecision:  routed,
			Classification:   evidence.Classification{InputTier: tier, PIIDetected: piiNames},
			AttachmentScan:   attScan,
			DurationMS:       time.Since(startTime).Milliseconds(),
			InputPrompt:      req.Prompt,
			AgentReasoning:   req.AgentReasoning,
			AgentVerified:    req.AgentVerified,
			Compliance:       compliance,
			ExplanationFacts: buildPolicyDecisionFacts(facts, explanation.StagePolicyEvaluation),
		}); err != nil {
			log.Error().Err(err).
				Str("correlation_id", correlationID).
				Str("tenant_id", req.TenantID).
				Str("agent_id", req.AgentName).
				Msg("evidence_write_failed_dry_run")
		}
	}

	judge := r.newDestinationJudge(b.destinations, tier)
	sel, err := r.selectCandidate(ctx, req, tier, costCtx, routingEngine, req.SovereigntyMode, b.router, judge)
	if err != nil {
		// The reason a run records when it stops here, without the status of
		// a run that failed: none ran.
		refusal := &policy.Decision{Action: "early_termination", Reasons: []string{"provider_resolution_failed: " + err.Error()}, PolicyVersion: pol.VersionTag}
		record(evidence.PolicyDecision{Action: refusal.Action, Reasons: refusal.Reasons}, nil, refusal)
		resp.DenyReason = err.Error()
		if !errors.Is(err, llm.ErrRouteRefused) {
			resp.DryRun.Unresolved = err.Error()
		}
		return resp
	}
	if !sel.decision.Allowed {
		circuit.destinationRefused()
		r.recordDestinationDenial(ctx, span, correlationID, req, pol, sel, tier, piiNames, attScan, compliance)
		resp.DenyReason = sel.decision.Message
		return resp
	}
	routed := sel.routingDecision()
	if reason := r.unpriced(pol, sel.provider.Name(), sel.model); reason != "" {
		routed = cmp.Or(routed, &evidence.RoutingDecision{SelectedProvider: sel.provider.Name(), SelectedModel: sel.model})
		r.recordPolicyDenial(ctx, span, correlationID, req, pol, &policy.Decision{Action: "deny", Reasons: []string{reason}, PolicyVersion: pol.VersionTag}, routed, nil, tier, piiNames, attScan, compliance)
		resp.DenyReason = reason
		return resp
	}
	record(evidence.PolicyDecision{Allowed: true, Action: admitted.Action, Reasons: admitted.Reasons}, routed, admitted)
	resp.PolicyAllow = true
	resp.DryRun.Provider, resp.DryRun.Model, resp.DryRun.Degraded = sel.destination.Name, sel.model, sel.degraded
	if resp.DryRun.Provider == "" {
		resp.DryRun.Provider = sel.provider.Name()
	}
	resp.DryRun.MemoryNotRead = pol.Memory != nil && pol.Memory.Enabled && memoryMode(pol) == "active" && r.memory != nil
	return resp
}

// TierReach is what a native run of a use case is told for data of one tier,
// as far as the configuration alone decides it.
type TierReach struct {
	Tier int
	// Provider and Model are the destination a run calls first.
	Provider, Model string
	// Refusal is why no run with data of this tier is sent anywhere; empty
	// when the destination may be called.
	Refusal string
	// Routing: the routing policy refused every candidate of the tier (the
	// sovereignty mode), where otherwise a destination rule refused the one
	// the routing chose.
	Routing bool
	// Unresolved: the provider entry behind the destination is not
	// established, and a rule needs to know it.
	Unresolved bool
	// TierCap: a max_data_tier refused the tier itself. No destination
	// takes such data, so routing it elsewhere changes nothing.
	TierCap bool
}

// Reach judges, for each tier the routing configures, the destination a
// native run would call first: the selection of a run with no spend, no
// request and no record. It answers what a configuration can never do, so
// that validate and init say it before a run is refused. A tier with no
// routing, and a routing whose provider cannot be resolved, are left to the
// checks that already name them.
func Reach(ctx context.Context, router *llm.Router, routingEngine llm.RoutingPolicyEvaluator, sovereigntyMode string, models *modelgov.Service, useCase modelgov.Layer) ([]TierReach, error) {
	var out []TierReach
	for tier := 0; tier <= 2; tier++ {
		sel, err := selectCandidate(ctx, tier, nil, routingEngine, sovereigntyMode, router, newDestinationJudge(models, useCase, tier))
		switch {
		case errors.Is(err, llm.ErrRouteRefused):
			out = append(out, TierReach{Tier: tier, Refusal: err.Error(), Routing: true})
		case errors.Is(err, errNoModelGovernance):
			return nil, err
		case err != nil:
			continue
		case !sel.decision.Allowed:
			out = append(out, TierReach{
				Tier: tier, Provider: sel.destination.Name, Model: sel.model, Refusal: sel.decision.Message,
				Unresolved: sel.decision.Unresolved != "",
				TierCap:    strings.HasPrefix(sel.decision.Message, govcode.DataTierExceeded+":"),
			})
		default:
			out = append(out, TierReach{Tier: tier, Provider: sel.destination.Name, Model: sel.model})
		}
	}
	return out, nil
}
