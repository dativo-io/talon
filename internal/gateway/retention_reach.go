package gateway

import (
	"fmt"
	"sort"
	"strings"

	"github.com/dativo-io/talon/internal/evidence"
)

// RetentionReach is what the retention limit in force for one use case
// leaves of the provider entries it may otherwise ask (#766): the enabled
// entries both provider lists allow, split by what the operator declares for
// each. It is computed with the rule the request path enforces
// (modelgov.Policy.Retention), so a diagnosis and a refusal cannot disagree.
// It says nothing about tier rules, models or budgets, which depend on the
// request.
//
// Three states follow from the two lists, and only the first says that the
// use case can reach a provider: an entry is eligible; every entry it may
// ask is refused (Blocked); or the provider lists leave it no entry at all
// (NoEntry), which is not the limit's doing.
type RetentionReach struct {
	// MaxDays is the limit in force, the stricter of the company's and the
	// use case's; Source is the layer that sets it ("organization" on a tie).
	MaxDays int
	Source  string
	// Eligible are the entries declared within the limit.
	Eligible []string
	// Refused are the entries the limit refuses, with what each declares.
	Refused []RetentionRefused
}

// RetentionRefused is one entry outside the limit. DeclaredDays is nil when
// the entry declares no period.
type RetentionRefused struct {
	Provider     string
	DeclaredDays *int
}

// RetentionReach is nil when no retention limit applies to the use case with
// this override (nil: a use case that sets nothing of its own).
func (c *GatewayConfig) RetentionReach(override *PolicyOverride) *RetentionReach {
	var reach *RetentionReach
	for _, name := range sortedProviderNames(c.Providers) {
		prov := c.Providers[name]
		if !prov.Enabled {
			continue
		}
		eff := ResolveEffectivePolicy(c.OrganizationPolicy, prov, override)
		pol := eff.Destinations()
		r := pol.Retention(c.DestinationEntry(name))
		if r == nil {
			return nil // the limit is the same for every entry: there is none
		}
		if reach == nil {
			reach = &RetentionReach{MaxDays: r.MaxDays, Source: r.Source}
		}
		if !eff.ProviderAllowed(name) {
			continue // not a destination of this use case, whatever it declares
		}
		if r.Decision == EgressActionAllow {
			reach.Eligible = append(reach.Eligible, name)
			continue
		}
		reach.Refused = append(reach.Refused, RetentionRefused{Provider: name, DeclaredDays: r.DeclaredDays})
	}
	return reach
}

// Blocked reports whether the limit refuses every entry the use case may
// ask: each of its gateway requests is then refused, whatever it asks for. A
// use case whose provider lists leave it no entry at all is not blocked by
// the limit.
func (r *RetentionReach) Blocked() bool {
	return r != nil && len(r.Eligible) == 0 && len(r.Refused) > 0
}

// NoEntry reports that the provider lists leave the use case no enabled entry
// to ask: the company's allowed_providers and its own have no enabled entry
// in common, so nothing is eligible and nothing is refused. The limit decides
// nothing for such a use case. Its gateway requests are refused by the
// provider lists, and nothing here says that it can reach a provider.
func (r *RetentionReach) NoEntry() bool {
	return r != nil && len(r.Eligible) == 0 && len(r.Refused) == 0
}

// Setting is the configuration key of the limit in force.
func (r *RetentionReach) Setting() string {
	if r.Source == evidence.EgressSourceAgent {
		return "policies.egress.max_provider_retention_days of the use case"
	}
	return "gateway.organization_policy.constraints.egress.max_provider_retention_days"
}

// Problem says, for a blocked use case, why none of its gateway requests is
// sent; "" when it is not blocked.
func (r *RetentionReach) Problem() string {
	if !r.Blocked() {
		return ""
	}
	declared := make([]string, 0, len(r.Refused))
	for _, e := range r.Refused {
		if e.DeclaredDays == nil {
			declared = append(declared, e.Provider+" declares none")
			continue
		}
		declared = append(declared, fmt.Sprintf("%s declares %s", e.Provider, retentionDays(*e.DeclaredDays)))
	}
	sort.Strings(declared)
	return fmt.Sprintf("every gateway request is refused (%s): the retention limit is %s (%s) and no provider entry it may use is declared within it: %s",
		EgressReasonRetention, retentionDays(r.MaxDays), r.Setting(), strings.Join(declared, "; "))
}

// Fix is what to change for a blocked use case. gatewayFile names the file
// with the provider entries.
func (r *RetentionReach) Fix(gatewayFile string) string {
	in := ""
	if gatewayFile != "" {
		in = " in " + gatewayFile
	}
	return fmt.Sprintf("For an entry whose provider account keeps data no longer than %s, set gateway.providers.<name>.provider_retention_days%s (and allow the entry for the use case), or change the limit. Talon records what you declare and does not check it with the provider",
		retentionDays(r.MaxDays), in)
}

// retentionDays words a number of days.
func retentionDays(n int) string {
	if n == 1 {
		return "1 day"
	}
	return fmt.Sprintf("%d days", n)
}
