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
	// EgressReasonRetention: a layer limits how long a provider may keep the
	// data, and the entry is declared to keep it longer or declares no
	// period (#766).
	EgressReasonRetention = "egress_provider_retention_disallowed"
)

// RetentionRule is what the signed record names as the matched rule when the
// retention limit refused a destination the tier rules permit.
const RetentionRule = "max_provider_retention_days"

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
// none of them is one. A refusal of the tier rules comes before one of the
// retention limit, so a destination that both refuse is told what it was
// told before the limit existed.
func EgressRefusal(reasons []string) string {
	for _, r := range reasons {
		if strings.HasPrefix(r, EgressReasonTierDestination) || strings.HasPrefix(r, EgressReasonDestination) {
			return r
		}
	}
	for _, r := range reasons {
		if strings.HasPrefix(r, EgressReasonRetention) {
			return r
		}
	}
	return ""
}

// Retention is what the retention limits of both layers make of an entry
// (#766): nil when neither layer sets one. The limit in effect is the
// stricter of the two, the organization's when they are equal. An entry that
// declares no period is refused: Talon knows nothing about it, and never
// infers one. The compiled policy (rego/gateway_egress.rego) enforces the
// same rule; TestRetention_MatcherAgreesWithPolicy holds the two to it.
func (p *Policy) Retention(e Entry) *evidence.EgressRetention {
	limit, source := p.Organization.Egress.retentionLimit(), evidence.EgressSourceOrganization
	if agent := p.Agent.Egress.retentionLimit(); agent != nil && (limit == nil || *agent < *limit) {
		limit, source = agent, evidence.EgressSourceAgent
	}
	if limit == nil {
		return nil
	}
	out := &evidence.EgressRetention{MaxDays: *limit, Source: source, Decision: EgressActionDeny}
	if e.RetentionDays != nil {
		declared := *e.RetentionDays
		out.DeclaredDays = &declared
		if declared <= *limit {
			out.Decision = EgressActionAllow
		}
	}
	return out
}

// RetentionRefusal is the refusal of a retention limit for an entry as a
// caller is told it and as the signed record states it, "" when r allows the
// entry or no limit applies. It is the text of the compiled policy, for the
// one caller that has no request to judge: a model list.
func RetentionRefusal(provider string, r *evidence.EgressRetention) string {
	if r == nil || r.Decision != EgressActionDeny {
		return ""
	}
	layer := "the organization policy"
	if r.Source == evidence.EgressSourceAgent {
		layer = "the agent egress policy"
	}
	if r.DeclaredDays == nil {
		return fmt.Sprintf("%s: provider %s declares no retention period, and %s allows at most %s", EgressReasonRetention, provider, layer, days(r.MaxDays))
	}
	return fmt.Sprintf("%s: provider %s is declared to keep data for %s, and %s allows at most %s", EgressReasonRetention, provider, days(*r.DeclaredDays), layer, days(r.MaxDays))
}

func days(n int) string {
	if n == 1 {
		return "1 day"
	}
	return fmt.Sprintf("%d days", n)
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
// is named when both refuse. A retention limit is recorded with what the
// entry declares whenever one applies, and is decisive when the tier rules
// permit the destination and the limit does not.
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
	out := &evidence.EgressDecision{
		Tier:        tier,
		Provider:    d.Name,
		Region:      d.Region,
		Decision:    decision,
		MatchedRule: eval.MatchedRule,
		Reason:      eval.Reason,
		Source:      source,
		Retention:   p.Retention(d.Entry),
	}
	if r := out.Retention; r != nil && eval.Allowed && r.Decision == EgressActionDeny {
		out.Decision, out.MatchedRule, out.Reason, out.Source = EgressActionDeny, RetentionRule, EgressReasonRetention, r.Source
	}
	return out
}
