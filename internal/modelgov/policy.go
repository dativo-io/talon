// Package modelgov is the destination decision of ModelGovernance (#432): may
// one AI use case send data of one tier to one configured provider entry and
// model. A Talon process has one Service, and every adapter that can reach a
// provider asks it: the HTTP gateway, the delegated path and native runs. So
// the same use case, policy, tier and destination get the same answer
// whichever way the request came in.
//
// The package knows no transport. It has no HTTP types and no run types; an
// adapter states the destination it resolved and reads the decision.
package modelgov

import (
	"strings"

	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/policy"
)

// Layer is what one policy layer says about destinations: the company's
// (gateway.organization_policy.constraints) or one use case's (policies in its
// agent file). An empty list, a nil Egress and a nil MaxDataTier restrict
// nothing at that layer.
type Layer struct {
	AllowedProviders []string
	AllowedModels    []string
	BlockedModels    []string
	Egress           *Egress
	// MaxDataTier is the highest data tier the layer lets be sent anywhere
	// (max_data_tier): data above it has no destination. It is part of the
	// layer so that every adapter is held to it; as a fact of the gateway
	// alone it did not bind a native run (#432 review).
	MaxDataTier *int
}

// Restricts reports whether the layer says anything about destinations.
func (l Layer) Restricts() bool {
	return len(l.AllowedProviders) > 0 || len(l.AllowedModels) > 0 || len(l.BlockedModels) > 0 || l.Egress != nil || l.MaxDataTier != nil
}

// Egress is the rule set of one layer for data tier × destination.
type Egress struct {
	// DefaultAction applies to a tier that no rule covers: allow or deny.
	DefaultAction string
	Rules         []EgressRule
	// MaxProviderRetentionDays is the longest retention the layer accepts of
	// a destination, in days (max_provider_retention_days, #766); nil is no
	// limit and 0 accepts only an entry declared to keep nothing. It is a
	// further condition beside the rules, for every tier: a rule that
	// permits a destination does not satisfy it.
	MaxProviderRetentionDays *int
}

// EgressRule permits destinations for one data tier: by provider name ("*" is
// any provider) or by the region of the destination.
type EgressRule struct {
	Tier             int
	AllowedProviders []string
	AllowedRegions   []string
}

// Policy is the destination policy a request is judged by. The two layers stay
// apart: a destination must pass both, and a refusal names the layer that
// made it.
type Policy struct {
	Organization Layer
	Agent        Layer
}

// Entry is one configured provider entry: the name that policy rules use for
// it, where it processes data and what the entry itself allows.
type Entry struct {
	// Name is the configured name: a key of gateway.providers, or of
	// llm.providers for an entry only native runs use.
	Name string
	// Region is the jurisdiction of the endpoint ("EU", "US", "LOCAL", ...),
	// or "unknown". An unknown region satisfies no region rule.
	Region string
	// AllowedModels and BlockedModels are the lists of the entry itself.
	AllowedModels []string
	BlockedModels []string
	// RetentionDays is how many days the provider keeps the data of a request
	// sent to this entry, as the operator declares it for the entry
	// (provider_retention_days, #766): nil when the entry declares none, which
	// is not 0. It is never taken from the vendor, the model or the API
	// family, and Talon does not check it against the provider. An entry
	// that declares none satisfies no retention limit.
	RetentionDays *int
	// Unresolved says why the configuration does not show which entry this
	// is, "" when it does. A rule that names providers or regions refuses an
	// unresolved entry.
	Unresolved string
}

// Destination is one candidate: an entry and the model asked of it.
type Destination struct {
	Entry
	Model string
}

// For is the destination of a request for model at this entry. An Amazon
// Bedrock inference profile outside the EU says where the request is
// processed, whatever region the entry states.
func (e Entry) For(model string) Destination {
	if geography, _ := policy.BedrockModel(model); geography != "" && geography != "eu" {
		e.Region = NormalizeRegion(geography)
	}
	return Destination{Entry: e, Model: model}
}

// NormalizeProvider canonicalizes a provider name of a rule: lower case, "*"
// kept.
func NormalizeProvider(name string) string {
	if name == "*" {
		return name
	}
	return strings.ToLower(strings.TrimSpace(name))
}

// NormalizeRegion canonicalizes a region of a rule or an entry: upper case;
// an empty one is unknown.
func NormalizeRegion(region string) string {
	region = strings.TrimSpace(region)
	if region == "" || strings.EqualFold(region, unknownRegion) {
		return unknownRegion
	}
	return strings.ToUpper(region)
}

// Provider-reachability denial sources: which layer's allowed_providers list
// refuses a provider. Signed records and failover skip filters carry them.
const (
	DenySourceOrgProviderAllowlist   = "organization_provider_allowlist"
	DenySourceAgentProviderAllowlist = "agent_provider_allowlist"
)

// ProviderDenySource returns which layer refuses the provider: "" for none.
// The organization's list is checked first: when both would refuse, the
// organization's rule made the decision.
func (p *Policy) ProviderDenySource(provider string) string {
	if !listed(provider, p.Organization.AllowedProviders) {
		return DenySourceOrgProviderAllowlist
	}
	if !listed(provider, p.Agent.AllowedProviders) {
		return DenySourceAgentProviderAllowlist
	}
	return ""
}

// listed reports whether name passes an allow list. An empty list allows all.
func listed(name string, list []string) bool {
	if len(list) == 0 {
		return true
	}
	for _, v := range list {
		if v == name {
			return true
		}
	}
	return false
}

// needsEntry says which rule cannot be judged without knowing the entry a
// request goes to, "" when no rule of the policy asks for it. Model lists of a
// layer need only the model name.
func (p *Policy) needsEntry(tier int) string {
	switch {
	case len(p.Organization.AllowedProviders) > 0:
		return "constraints.allowed_providers of the organization policy"
	case len(p.Agent.AllowedProviders) > 0:
		return "policies.allowed_providers of the use case"
	case p.Organization.Egress.namesDestinations(tier):
		return "constraints.egress of the organization policy"
	case p.Agent.Egress.namesDestinations(tier):
		return "policies.egress of the use case"
	case p.Organization.Egress.retentionLimit() != nil:
		return "constraints.egress.max_provider_retention_days of the organization policy"
	case p.Agent.Egress.retentionLimit() != nil:
		return "policies.egress.max_provider_retention_days of the use case"
	}
	return ""
}

// retentionLimit is the layer's retention limit, nil when it sets none.
func (e *Egress) retentionLimit() *int {
	if e == nil {
		return nil
	}
	return e.MaxProviderRetentionDays
}

// namesDestinations reports whether a rule for tier tells destinations apart.
// A tier that every provider may receive ("*") does not.
func (e *Egress) namesDestinations(tier int) bool {
	if e == nil {
		return false
	}
	covered := false
	for i := range e.Rules {
		if e.Rules[i].Tier != tier {
			continue
		}
		covered = true
		for _, p := range e.Rules[i].AllowedProviders {
			if p == "*" {
				return false
			}
		}
	}
	return covered
}

// unknownRegion is the region of a destination whose jurisdiction the
// configuration does not state.
const unknownRegion = evidence.FlowRegionUnknown
