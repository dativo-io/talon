package gateway

import (
	"fmt"
	"strings"

	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/modelgov"
)

// Egress denial machine codes and default actions. They belong to the
// destination decision (internal/modelgov), which every adapter shares; these
// names keep the gateway's configuration and records as they were.
const (
	EgressReasonTierDestination = modelgov.EgressReasonTierDestination
	EgressReasonDestination     = modelgov.EgressReasonDestination
	EgressActionAllow           = modelgov.EgressActionAllow
	EgressActionDeny            = modelgov.EgressActionDeny
)

// EgressPolicyConfig controls which destinations (providers and/or regions)
// each data classification tier may egress to. It supports data-transfer
// controls by blocking outbound LLM requests before any bytes leave Talon
// and recording the decision in signed evidence.
type EgressPolicyConfig struct {
	// DefaultAction applies when no rule covers the request's data tier:
	// "allow" (default) or "deny".
	DefaultAction string `yaml:"default_action,omitempty" json:"default_action,omitempty"`
	// Rules are evaluated against the request's data tier; a request is
	// allowed when any rule for its tier permits the destination.
	Rules []EgressRule `yaml:"rules,omitempty" json:"rules,omitempty"`
}

// EgressRule permits destinations for a single data tier. A destination
// matches when the provider name is in AllowedProviders ("*" = any), or the
// resolved provider region is in AllowedRegions. An "unknown" region never
// matches AllowedRegions (fail-closed).
type EgressRule struct {
	// Tier is required: 0/public, 1/internal, or 2/confidential.
	Tier             *TierLevel `yaml:"tier" json:"tier"`
	AllowedProviders []string   `yaml:"allowed_providers,omitempty" json:"allowed_providers,omitempty"`
	AllowedRegions   []string   `yaml:"allowed_regions,omitempty" json:"allowed_regions,omitempty"`
}

// applyDefaults normalizes the egress policy in place.
func (p *EgressPolicyConfig) applyDefaults() {
	if p == nil {
		return
	}
	if p.DefaultAction == "" {
		p.DefaultAction = EgressActionAllow
	}
	normalizeEgressPolicy(p)
}

// normalizeEgressPolicy canonicalizes provider and region tokens so config
// matching is case-insensitive for operators. Providers are lowercased ("*"
// preserved); regions are uppercased ("unknown" preserved).
func normalizeEgressPolicy(p *EgressPolicyConfig) {
	if p == nil {
		return
	}
	for i := range p.Rules {
		rule := &p.Rules[i]
		for j, prov := range rule.AllowedProviders {
			rule.AllowedProviders[j] = normalizeEgressProvider(prov)
		}
		for j, region := range rule.AllowedRegions {
			rule.AllowedRegions[j] = normalizeEgressRegion(region)
		}
	}
}

func normalizeEgressProvider(name string) string { return modelgov.NormalizeProvider(name) }

func normalizeEgressRegion(region string) string { return modelgov.NormalizeRegion(region) }

// destinations is the egress policy as the destination decision reads it. A
// rule without a tier covers none.
func (p *EgressPolicyConfig) destinations() *modelgov.Egress {
	if p == nil {
		return nil
	}
	e := &modelgov.Egress{DefaultAction: p.DefaultAction, Rules: make([]modelgov.EgressRule, 0, len(p.Rules))}
	for i := range p.Rules {
		rule := &p.Rules[i]
		if rule.Tier == nil {
			continue
		}
		e.Rules = append(e.Rules, modelgov.EgressRule{
			Tier:             int(*rule.Tier),
			AllowedProviders: append([]string(nil), rule.AllowedProviders...),
			AllowedRegions:   append([]string(nil), rule.AllowedRegions...),
		})
	}
	return e
}

// validateEgressPolicy checks an egress policy block. scope identifies the
// config location for error messages (e.g. "default_policy" or a agent name).
func validateEgressPolicy(scope string, p *EgressPolicyConfig) error {
	if p == nil {
		return nil
	}
	switch p.DefaultAction {
	case "", EgressActionAllow, EgressActionDeny:
	default:
		return fmt.Errorf("gateway %s.egress: default_action must be allow or deny, got %q", scope, p.DefaultAction)
	}
	for i, rule := range p.Rules {
		if rule.Tier == nil {
			return fmt.Errorf("gateway %s.egress.rules[%d]: tier is required", scope, i)
		}
		if *rule.Tier < 0 || *rule.Tier > 2 {
			return fmt.Errorf("gateway %s.egress.rules[%d]: tier must be 0, 1, or 2 (or public, internal, confidential), got %d", scope, i, int(*rule.Tier))
		}
		if len(rule.AllowedProviders) == 0 && len(rule.AllowedRegions) == 0 {
			return fmt.Errorf("gateway %s.egress.rules[%d]: at least one of allowed_providers or allowed_regions is required", scope, i)
		}
	}
	return nil
}

// EgressEvaluation is the outcome of matching a request against one layer's
// egress policy, for the egress_decision evidence section.
type EgressEvaluation = modelgov.EgressEvaluation

// EvaluateEgress matches (tier, provider, region) against the resolved egress
// policy. The policy engine enforces, this matcher explains (evidence,
// telemetry); it is the one matcher of the destination decision.
func EvaluateEgress(p *EgressPolicyConfig, tier int, provider, region string) EgressEvaluation {
	return modelgov.EvaluateEgress(p.destinations(), tier, provider, region)
}

// buildEgressDecisionEvidence derives the egress_decision evidence section
// for a gateway request. Returns nil when egress is not configured for the
// agent, or when the request was denied by another control before/at policy
// evaluation (in which case claiming an egress outcome would misstate which
// control ran). The matcher result is deterministic, so re-deriving it here
// matches the Rego decision that was enforced.
func (g *Gateway) buildEgressDecisionEvidence(agent *ResolvedIdentity, provider, model string, tier int, allowed bool, reasons []string) *evidence.EgressDecision {
	prov, _ := g.config.Provider(provider)
	eff := ResolveEffectivePolicy(g.config.OrganizationPolicy, prov, agent.Override)
	if eff.Egress == nil && eff.AgentEgress == nil {
		return nil
	}
	if tier > 2 {
		tier = 2
	}
	egressReason := firstEgressReason(reasons)
	// Denied without an egress reason: another control blocked the request
	// before the egress outcome was decisive — do not claim a decision.
	if !allowed && egressReason == "" {
		return nil
	}
	// The decision's own explanation: both layers, a refusal by either is
	// decisive, and the record names the layer (#266 rounds 5 and 6).
	pol := eff.Destinations()
	decision := pol.ExplainEgress(g.destination(provider, model), tier)
	// Refused for the destination of another model the request names: the
	// reasons say so, and this model's outcome would misstate it.
	if decision == nil || (!allowed && decision.Decision == EgressActionAllow) {
		return nil
	}
	return decision
}

// firstEgressReason returns the first deny reason carrying an egress machine
// code, or "" when none of the reasons are egress-related.
func firstEgressReason(reasons []string) string {
	for _, reason := range reasons {
		if strings.HasPrefix(reason, EgressReasonTierDestination) || strings.HasPrefix(reason, EgressReasonDestination) {
			return reason
		}
	}
	return ""
}

// preferredDenyReason selects the reason surfaced in provider-native HTTP error
// bodies. When multiple controls deny, egress machine codes take precedence so
// clients and integrators see a stable egress-specific code.
func preferredDenyReason(reasons []string) string {
	if egressReason := firstEgressReason(reasons); egressReason != "" {
		return egressReason
	}
	if len(reasons) > 0 {
		return reasons[0]
	}
	return ""
}
