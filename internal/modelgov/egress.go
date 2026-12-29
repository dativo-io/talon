package modelgov

import (
	"fmt"
	"strings"

	"github.com/dativo-io/talon/internal/evidence"
)

// Egress denial machine codes. They prefix the deny reasons of
// rego/gateway_egress.rego and stand in signed records.
const (
	// EgressReasonTierDestination: a rule covers the request's data tier and
	// neither its providers nor its regions match the destination.
	EgressReasonTierDestination = "egress_tier_destination_disallowed"
	// EgressReasonDestination: no rule covers the tier and the default action
	// is deny.
	EgressReasonDestination = "egress_destination_disallowed"
)

// Egress default actions.
const (
	EgressActionAllow = "allow"
	EgressActionDeny  = "deny"
)

// EgressEvaluation is the outcome of matching a destination against one
// layer's egress rules.
type EgressEvaluation struct {
	Evaluated   bool // false when the layer has no egress policy
	Allowed     bool
	MatchedRule string // "tier_2:allowed_regions", "tier_1:allowed_providers", "tier_1", "default_action"
	Reason      string // machine code when denied
}

// EvaluateEgress matches (tier, provider, region) against one layer's egress
// rules. The compiled policy (rego/gateway_egress.rego) enforces; this matcher
// explains the same outcome for signed records and telemetry. The two must
// stay semantically identical: TestEgress_MatcherAgreesWithPolicy holds them
// to it.
func EvaluateEgress(p *Egress, tier int, provider, region string) EgressEvaluation {
	if p == nil {
		return EgressEvaluation{Evaluated: false, Allowed: true}
	}
	tierHasRule := false
	for i := range p.Rules {
		rule := &p.Rules[i]
		if rule.Tier != tier {
			continue
		}
		tierHasRule = true
		if matched, by := egressRuleAllows(rule, provider, region); matched {
			return EgressEvaluation{
				Evaluated:   true,
				Allowed:     true,
				MatchedRule: fmt.Sprintf("tier_%d:%s", tier, by),
			}
		}
	}
	if tierHasRule {
		return EgressEvaluation{
			Evaluated:   true,
			Allowed:     false,
			MatchedRule: fmt.Sprintf("tier_%d", tier),
			Reason:      EgressReasonTierDestination,
		}
	}
	if p.DefaultAction == EgressActionDeny {
		return EgressEvaluation{
			Evaluated:   true,
			Allowed:     false,
			MatchedRule: "default_action",
			Reason:      EgressReasonDestination,
		}
	}
	return EgressEvaluation{Evaluated: true, Allowed: true, MatchedRule: "default_action"}
}

// egressRuleAllows reports whether a rule permits the destination and which
// clause matched ("allowed_providers" or "allowed_regions").
func egressRuleAllows(rule *EgressRule, provider, region string) (allowed bool, matchedBy string) {
	for _, p := range rule.AllowedProviders {
		if p == "*" || p == provider {
			return true, "allowed_providers"
		}
	}
	// An unknown (or empty) region satisfies no region clause: fail-closed.
	if region == "" || region == unknownRegion {
		return false, ""
	}
	for _, r := range rule.AllowedRegions {
		if r == region {
			return true, "allowed_regions"
		}
	}
	return false, ""
}

// EgressRefusal is the first of reasons that an egress rule gave, "" when
// none of them is one.
func EgressRefusal(reasons []string) string {
	for _, r := range reasons {
		if strings.HasPrefix(r, EgressReasonTierDestination) || strings.HasPrefix(r, EgressReasonDestination) {
			return r
		}
	}
	return ""
}

// EgressOutcome is the third stage of the decision: what the signed record
// states the egress rules made of a destination, given the outcome and the
// reasons of the stage before. It is nil when no layer has egress rules, and
// when the request was refused and the egress rules did not refuse it:
// another control did, or the rules refused another model the request names,
// and a claim about this destination would misstate which rule ran.
func (p *Policy) EgressOutcome(d Destination, tier int, allowed bool, reasons []string) *evidence.EgressDecision {
	if !allowed && EgressRefusal(reasons) == "" {
		return nil
	}
	outcome := p.ExplainEgress(d, tier)
	if outcome == nil || (!allowed && outcome.Decision == EgressActionAllow) {
		return nil
	}
	return outcome
}

// ExplainEgress says what the egress rules of both layers make of a
// destination, for the signed record: the tier, the destination, the outcome
// and the layer and rule that were decisive. It is nil when neither layer has
// an egress policy. A refusal by either layer is decisive; the organization's
// is named when both refuse.
func (p *Policy) ExplainEgress(d Destination, tier int) *evidence.EgressDecision {
	org := EvaluateEgress(p.Organization.Egress, tier, d.Name, d.Region)
	agent := EvaluateEgress(p.Agent.Egress, tier, d.Name, d.Region)
	if !org.Evaluated && !agent.Evaluated {
		return nil
	}
	eval, source := org, evidence.EgressSourceOrganization
	switch {
	case !org.Evaluated:
		eval, source = agent, evidence.EgressSourceAgent
	case org.Allowed && agent.Evaluated && !agent.Allowed:
		eval, source = agent, evidence.EgressSourceAgent
	}
	decision := EgressActionAllow
	if !eval.Allowed {
		decision = EgressActionDeny
	}
	return &evidence.EgressDecision{
		Tier:        tier,
		Provider:    d.Name,
		Region:      d.Region,
		Decision:    decision,
		MatchedRule: eval.MatchedRule,
		Reason:      eval.Reason,
		Source:      source,
	}
}
