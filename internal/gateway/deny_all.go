package gateway

import "sort"

// AgentCanAcceptWork reports whether an agent's ACTIVE effective policy leaves at
// least one usable (provider, model) destination — i.e. the agent can do SOME
// normal work. It is the deterministic signal behind the attention queue's
// BLOCKED state for agent-wide policy invalidity (#270): a persistent config
// that denies ALL new work, distinct from a single request-specific denial
// (one PII block, one tool strip) which never blocks an agent.
//
// It evaluates the effective policy and available destinations, NOT recent
// denials. An agent cannot accept work when either:
//   - every configured provider is denied — the agent/org provider allowlists
//     leave an empty intersection with the configured providers, or
//   - models are categorically blocked — a blocked_models: ["*"] deny-all at the
//     agent, org, or provider layer.
//
// providers is the set of configured gateway providers. When it is empty (native
// serve has no gateway provider table), provider reachability cannot be
// evaluated, so only the categorical model block is detectable — documented in
// the caller.
func AgentCanAcceptWork(org OrganizationPolicy, override *PolicyOverride, providers map[string]ProviderConfig) bool {
	if len(providers) == 0 {
		eff := ResolveEffectivePolicy(org, ProviderConfig{}, override)
		return eff.CanServeAnyModel()
	}
	for name := range providers {
		cfg := providers[name]
		if !cfg.Enabled {
			continue
		}
		eff := ResolveEffectivePolicy(org, cfg, override)
		if eff.ProviderAllowed(name) && eff.CanServeAnyModel() {
			return true // a usable destination exists
		}
	}
	return false
}

// CanServeAnyModel reports whether at least one model satisfies EVERY applicable
// hard model constraint at once (#270 review round 2): the organization, agent,
// and provider ALLOW lists are independent hard allowlists that a request must
// ALL pass, so disjoint allowlists (org allows [gpt-4o], agent allows
// [claude-*]) leave no serviceable model even though each list is individually
// non-empty. A blocked list containing "*" denies all models; otherwise a model
// must clear every blocked list too. An empty allow list is unrestricted at that
// layer. This is the ONE interpretation of model satisfiability so the fleet
// projection never re-derives enforcement.
func (e *EffectivePolicy) CanServeAnyModel() bool {
	models, unrestricted := e.PermittedModels()
	return unrestricted || len(models) > 0
}

// PermittedModels lists the models a request may name under every hard model
// constraint at once, sorted. unrestricted is true when no allow list narrows
// the model space: every model that is not blocked passes, and they cannot be
// listed. (nil, false) means no model passes.
func (e *EffectivePolicy) PermittedModels() (models []string, unrestricted bool) {
	// A "*" in any blocked list is a categorical deny-all.
	if hasWildcard(e.BlockedModels) || hasWildcard(e.OrgBlockedModels) || hasWildcard(e.ProviderBlockedModels) {
		return nil, false
	}
	candidates, unrestricted := allowedModelIntersection(e.OrgAllowedModels, e.AllowedModels, e.ProviderAllowedModels)
	if unrestricted {
		// No allow list constrains the model space: infinitely many models pass,
		// and a finite blocked list (no "*") can never exclude them all.
		return nil, true
	}
	// Non-empty allow lists with an empty intersection leave no candidate: no
	// model satisfies every layer.
	for _, c := range candidates {
		if e.modelPermitted(c) {
			models = append(models, c)
		}
	}
	sort.Strings(models)
	return models, false
}

// PermitsModel reports whether one model clears every hard model constraint.
func (e *EffectivePolicy) PermitsModel(model string) bool { return e.modelPermitted(model) }

// modelPermitted is a Go mirror of the model allow/block rules in
// rego/gateway_access.rego, not the policy engine: it reports whether one
// non-empty model id clears every hard model constraint. Each non-empty allow
// list (organization, agent, provider) must contain the id literally, and no
// blocked list may contain it or "*". TestModelPermitted_MatchesRegoPolicy
// compares it with the engine over every combination of list shapes; a change
// to those Rego rules must change this function too. Model discovery filters
// with it; model requests are still decided by the engine.
func (e *EffectivePolicy) modelPermitted(model string) bool {
	for _, allowed := range [][]string{e.OrgAllowedModels, e.AllowedModels, e.ProviderAllowedModels} {
		if len(allowed) > 0 && !containsLiteral(allowed, model) {
			return false
		}
	}
	for _, blocked := range [][]string{e.OrgBlockedModels, e.BlockedModels, e.ProviderBlockedModels} {
		if hasWildcard(blocked) || containsLiteral(blocked, model) {
			return false
		}
	}
	return true
}

// containsLiteral is exact membership, never trimmed or case-folded, like the
// Rego `in` and `==` the model rules use.
func containsLiteral(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// allowedModelIntersection intersects the non-empty allow lists. An empty list
// is "unrestricted at that layer" and does not constrain. When EVERY list is
// empty the model space is unconstrained (unrestricted=true); otherwise the
// returned set is the intersection of the non-empty lists (possibly empty).
//
// Model names are compared as EXACT literals — never trimmed — because the Rego
// enforcement rules use literal membership/equality (`input.model in
// input.*_allowed_models`, `blocked == input.model`). Trimming here would make
// the queue call `[" gpt-4o "]` and `["gpt-4o"]` satisfiable while enforcement
// denies every request (#270 review round 3, P2).
func allowedModelIntersection(lists ...[]string) (set []string, unrestricted bool) {
	var acc map[string]bool
	any := false
	for _, list := range lists {
		if len(list) == 0 {
			continue
		}
		any = true
		if acc == nil {
			acc = make(map[string]bool, len(list))
			for _, m := range list {
				acc[m] = true
			}
			continue
		}
		next := make(map[string]bool)
		for _, m := range list {
			if acc[m] {
				next[m] = true
			}
		}
		acc = next
	}
	if !any {
		return nil, true
	}
	for m := range acc {
		set = append(set, m)
	}
	return set, false
}

// hasWildcard matches the Rego deny-all literal exactly: only "*" (no
// surrounding whitespace) is the wildcard, since enforcement compares
// `blocked == "*"` (#270 review round 3, P2).
func hasWildcard(list []string) bool {
	for _, s := range list {
		if s == "*" {
			return true
		}
	}
	return false
}
