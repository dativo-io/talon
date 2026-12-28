package agent

import (
	"context"
	"errors"
	"fmt"

	"go.opentelemetry.io/otel/trace"

	"github.com/dativo-io/talon/internal/evidence"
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
	j := &destinationJudge{models: r.models, policy: modelgov.Policy{Agent: useCase}, tier: min(tier, 2)}
	if r.models != nil {
		j.policy = r.models.PolicyFor(useCase)
	}
	return j
}

// judged is one candidate and what the decision made of it.
type judged struct {
	destination modelgov.Destination
	decision    modelgov.Decision
}

// judge decides whether model may be asked of the entry behind providerType.
// Nothing is sent. A nil judge allows: only a test that drives one step of
// the runner by hand has none.
func (j *destinationJudge) judge(ctx context.Context, providerType, model string) (judged, error) {
	if j == nil {
		return judged{decision: modelgov.Decision{Allowed: true}}, nil
	}
	if j.models == nil {
		if j.policy.Agent.Restricts() {
			return judged{}, errNoModelGovernance
		}
		return judged{
			destination: modelgov.Entry{Name: providerType, Region: evidence.FlowRegionUnknown}.For(model),
			decision:    modelgov.Decision{Allowed: true},
		}, nil
	}
	dest := j.models.NativeEntry(providerType).For(model)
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
	if s.judged, err = judge.judge(ctx, s.provider.Name(), s.model); err != nil {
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
	if primary.judged, err = judge.judge(ctx, primary.provider.Name(), primary.model); err != nil {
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
		j, err := judge.judge(ctx, c.ProviderName, c.Model)
		switch {
		case err != nil:
			// A candidate that cannot be judged is not sent to.
			f.skipped = append(f.skipped, evidence.SkippedCandidate{Provider: c.ProviderName, Model: c.Model, ChainPosition: c.ChainPosition, Filter: destinationFilter, Reason: err.Error()})
		case j.decision.Allowed:
			kept = append(kept, c)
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
