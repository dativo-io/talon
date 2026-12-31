package gateway

import (
	"fmt"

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

// EgressReasonRetention is the machine code of a refusal by a
// max_provider_retention_days limit (#766).
const EgressReasonRetention = modelgov.EgressReasonRetention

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
	// MaxProviderRetentionDays is the longest retention this layer accepts
	// of a destination, in days, by what the operator declares for the
	// provider entry (provider_retention_days, #766). nil is no limit; 0
	// accepts only an entry declared to keep nothing. It applies to every
	// data tier beside the rules: a destination must be permitted by the
	// rules AND be within the limit. An entry that declares no period is
	// never within it.
	MaxProviderRetentionDays *int `yaml:"max_provider_retention_days,omitempty" json:"max_provider_retention_days,omitempty"`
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
	e := &modelgov.Egress{DefaultAction: p.DefaultAction, Rules: make([]modelgov.EgressRule, 0, len(p.Rules)), MaxProviderRetentionDays: cloneDays(p.MaxProviderRetentionDays)}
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
	if p.MaxProviderRetentionDays != nil && *p.MaxProviderRetentionDays < 0 {
		return fmt.Errorf("gateway %s.egress: max_provider_retention_days must be 0 or more, got %d (leave the key out to set no limit)", scope, *p.MaxProviderRetentionDays)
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

// cloneDays copies a number of days that may be unset.
func cloneDays(n *int) *int {
	if n == nil {
		return nil
	}
	c := *n
	return &c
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
	// The third stage of the destination decision: both layers, a refusal by
	// either is decisive, the record names the layer (#266 rounds 5 and 6),
	// and nothing is claimed for a request another control refused or that
	// was refused for the destination of another model it names.
	pol := eff.Destinations()
	return pol.EgressOutcome(g.destination(provider, model), tier, allowed, reasons)
}

// firstEgressReason returns the first deny reason carrying an egress machine
// code, or "" when none of the reasons are egress-related.
func firstEgressReason(reasons []string) string { return modelgov.EgressRefusal(reasons) }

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
