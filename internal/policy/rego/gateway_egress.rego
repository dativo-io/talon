package talon.policy.gateway_egress

import rego.v1

# Gateway egress policy: allow/deny outbound LLM requests keyed on
# (data classification tier x destination provider/region).
#
# Input (built by the gateway from the resolved egress config):
#   data_tier              - 0|1|2, classification of the request payload
#   provider               - destination provider name (e.g. "openai")
#   destination_region     - resolved provider region ("EU", "US", "LOCAL",
#                            "unknown"); "unknown" never matches a region rule
#                            (fail-closed)
#   egress_rules           - list of {tier, allowed_providers?, allowed_regions?}
#   egress_default_action  - "allow" | "deny", applied when no rule covers the tier
#   agent_egress_rules          - the agent's own egress list (same shape); a
#                                 SECOND independent boundary evaluated alongside
#                                 the org's — a destination must pass BOTH
#   agent_egress_default_action - "allow" | "deny" for the agent layer
#   provider_retention_days           - how many days the provider keeps the
#                                       data of a request sent to this entry,
#                                       as the operator declares it; absent
#                                       when the entry declares none
#   org_max_provider_retention_days   - the organization's limit; absent = none
#   agent_max_provider_retention_days - the agent's limit; absent = none
#
# When egress_rules is absent, egress is not configured and no deny fires.
# This logic must stay semantically identical to the Go matcher used for
# evidence (EvaluateEgress and Policy.Retention in internal/modelgov).

default allow := true

allow if {
	count(deny) == 0
}

# Resolve destination region, defaulting to "unknown" when missing or empty.
# Without the default, an undefined input.destination_region would make
# comparisons silently fail (see proxy_compliance.rego for the same pattern).
default _destination_region := "unknown"

_destination_region := input.destination_region if {
	input.destination_region != ""
}

# A rule allows the destination via its provider list ("*" = any provider).
rule_allows(rule) if {
	some p in rule.allowed_providers
	p == "*"
}

rule_allows(rule) if {
	some p in rule.allowed_providers
	p == input.provider
}

# A rule allows the destination via its region list. "unknown" never matches:
# operators must set an explicit provider region for region-based egress.
rule_allows(rule) if {
	_destination_region != "unknown"
	some r in rule.allowed_regions
	r == _destination_region
}

# At least one configured rule covers the request's data tier.
tier_has_rule if {
	some rule in input.egress_rules
	rule.tier == input.data_tier
}

# Any rule for the tier permits the destination.
tier_allows if {
	some rule in input.egress_rules
	rule.tier == input.data_tier
	rule_allows(rule)
}

# Deny: a rule exists for this tier but no rule for the tier permits the destination.
deny contains msg if {
	tier_has_rule
	not tier_allows
	msg := sprintf("egress_tier_destination_disallowed: tier %d data may not egress to provider %s (region %s)", [
		input.data_tier,
		input.provider,
		_destination_region,
	])
}

# Deny: no rule covers this tier and the configured default action is deny.
deny contains msg if {
	input.egress_rules
	not tier_has_rule
	input.egress_default_action == "deny"
	msg := sprintf("egress_destination_disallowed: no egress rule permits provider %s for tier %d", [
		input.provider,
		input.data_tier,
	])
}

# ---------------------------------------------------------------------------
# Agent egress: a SECOND, independent boundary. A destination must pass BOTH
# the organization egress (above) AND the agent egress (below), so egress is a
# logical intersection — the agent can only narrow within the org boundary,
# never widen it (#266 review round 5). When agent_egress_rules is absent, the
# agent adds no constraint and only the org boundary applies.

# At least one agent rule covers the request's data tier.
agent_tier_has_rule if {
	some rule in input.agent_egress_rules
	rule.tier == input.data_tier
}

# Any agent rule for the tier permits the destination.
agent_tier_allows if {
	some rule in input.agent_egress_rules
	rule.tier == input.data_tier
	rule_allows(rule)
}

# Deny: an agent rule exists for this tier but none permits the destination.
deny contains msg if {
	agent_tier_has_rule
	not agent_tier_allows
	msg := sprintf("egress_tier_destination_disallowed: tier %d data may not egress to provider %s (region %s) per agent egress", [
		input.data_tier,
		input.provider,
		_destination_region,
	])
}

# Deny: no agent rule covers this tier and the agent default action is deny.
deny contains msg if {
	input.agent_egress_rules
	not agent_tier_has_rule
	input.agent_egress_default_action == "deny"
	msg := sprintf("egress_destination_disallowed: no agent egress rule permits provider %s for tier %d", [
		input.provider,
		input.data_tier,
	])
}

# ---------------------------------------------------------------------------
# Provider retention (#766): a further condition on every destination. It is
# not another way to match a tier rule (a rule matches when any one clause
# fits): it holds whatever the data tier, the provider lists, the region and
# the wildcard say. The period is the operator's declaration for the provider
# entry. Nothing here checks it against the provider, and an entry that
# declares none satisfies no limit (fail-closed), as an unknown region
# satisfies no region rule.

# The limit in effect is the stricter (lower) of the two layers' limits; the
# organization's is named when both are equal. Each "is it set" is a rule of
# its own: under `not`, a call on a key the input lacks is undefined, not
# false, and would switch the whole rule off.
_org_retention_limit_set if {
	is_number(input.org_max_provider_retention_days)
}

_agent_retention_limit_set if {
	is_number(input.agent_max_provider_retention_days)
}

_agent_retention_limit_is_stricter if {
	_agent_retention_limit_set
	not _org_retention_limit_set
}

_agent_retention_limit_is_stricter if {
	_agent_retention_limit_set
	_org_retention_limit_set
	input.agent_max_provider_retention_days < input.org_max_provider_retention_days
}

retention_limit := {"days": input.agent_max_provider_retention_days, "layer": "the agent egress policy"} if {
	_agent_retention_limit_is_stricter
}

retention_limit := {"days": input.org_max_provider_retention_days, "layer": "the organization policy"} if {
	_org_retention_limit_set
	not _agent_retention_limit_is_stricter
}

_retention_declared if {
	is_number(input.provider_retention_days)
}

_days(n) := "1 day" if {
	n == 1
}

_days(n) := sprintf("%d days", [n]) if {
	n != 1
}

# Deny: a limit applies and the entry declares no retention period.
deny contains msg if {
	limit := retention_limit
	not _retention_declared
	msg := sprintf("egress_provider_retention_disallowed: provider %s declares no retention period, and %s allows at most %s", [
		input.provider,
		limit.layer,
		_days(limit.days),
	])
}

# Deny: the declared period is longer than the limit.
deny contains msg if {
	limit := retention_limit
	_retention_declared
	input.provider_retention_days > limit.days
	msg := sprintf("egress_provider_retention_disallowed: provider %s is declared to keep data for %s, and %s allows at most %s", [
		input.provider,
		_days(input.provider_retention_days),
		limit.layer,
		_days(limit.days),
	])
}
