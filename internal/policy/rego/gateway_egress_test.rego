package talon.policy.gateway_egress

import rego.v1

# Shared fixture: tier 0 anywhere, tier 1 approved providers, tier 2 EU/LOCAL.
eu_only_rules := [
	{"tier": 0, "allowed_providers": ["*"]},
	{"tier": 1, "allowed_providers": ["openai", "anthropic"]},
	{"tier": 2, "allowed_regions": ["EU", "LOCAL"]},
]

test_unconfigured_allows_everything if {
	count(deny) == 0 with input as {
		"provider": "openai",
		"data_tier": 2,
		"destination_region": "US",
	}
}

test_tier2_denied_for_us_region if {
	count(deny) == 1 with input as {
		"provider": "openai",
		"data_tier": 2,
		"destination_region": "US",
		"egress_rules": eu_only_rules,
		"egress_default_action": "allow",
	}
}

test_tier2_deny_message_carries_machine_code if {
	some msg in deny with input as {
		"provider": "openai",
		"data_tier": 2,
		"destination_region": "US",
		"egress_rules": eu_only_rules,
		"egress_default_action": "allow",
	}
	startswith(msg, "egress_tier_destination_disallowed:")
}

test_tier2_allowed_for_eu_region if {
	count(deny) == 0 with input as {
		"provider": "mistral",
		"data_tier": 2,
		"destination_region": "EU",
		"egress_rules": eu_only_rules,
		"egress_default_action": "allow",
	}
}

test_tier0_wildcard_provider_allowed if {
	count(deny) == 0 with input as {
		"provider": "openai",
		"data_tier": 0,
		"destination_region": "US",
		"egress_rules": eu_only_rules,
		"egress_default_action": "allow",
	}
}

test_tier1_unapproved_provider_denied if {
	count(deny) == 1 with input as {
		"provider": "ollama",
		"data_tier": 1,
		"destination_region": "LOCAL",
		"egress_rules": eu_only_rules,
		"egress_default_action": "allow",
	}
}

test_unknown_region_fails_closed if {
	count(deny) == 1 with input as {
		"provider": "custom",
		"data_tier": 2,
		"destination_region": "unknown",
		"egress_rules": eu_only_rules,
		"egress_default_action": "allow",
	}
}

test_missing_region_fails_closed if {
	count(deny) == 1 with input as {
		"provider": "custom",
		"data_tier": 2,
		"egress_rules": eu_only_rules,
		"egress_default_action": "allow",
	}
}

test_unknown_region_never_matches_even_when_listed if {
	count(deny) == 1 with input as {
		"provider": "custom",
		"data_tier": 2,
		"destination_region": "unknown",
		"egress_rules": [{"tier": 2, "allowed_regions": ["unknown"]}],
		"egress_default_action": "allow",
	}
}

test_no_rule_for_tier_default_allow if {
	count(deny) == 0 with input as {
		"provider": "openai",
		"data_tier": 1,
		"destination_region": "US",
		"egress_rules": [{"tier": 2, "allowed_regions": ["EU"]}],
		"egress_default_action": "allow",
	}
}

test_no_rule_for_tier_default_deny if {
	count(deny) == 1 with input as {
		"provider": "openai",
		"data_tier": 1,
		"destination_region": "US",
		"egress_rules": [{"tier": 2, "allowed_regions": ["EU"]}],
		"egress_default_action": "deny",
	}
}

test_default_deny_message_carries_machine_code if {
	some msg in deny with input as {
		"provider": "openai",
		"data_tier": 1,
		"destination_region": "US",
		"egress_rules": [{"tier": 2, "allowed_regions": ["EU"]}],
		"egress_default_action": "deny",
	}
	startswith(msg, "egress_destination_disallowed:")
}

test_empty_rules_default_deny_denies_everything if {
	count(deny) == 1 with input as {
		"provider": "openai",
		"data_tier": 0,
		"destination_region": "US",
		"egress_rules": [],
		"egress_default_action": "deny",
	}
}

# --- Agent-layer intersection tests (#266 review round 5) -------------------

# Org allows the destination but the agent layer does not: the intersection
# denies — the agent boundary is enforced alongside the org's.
test_intersection_org_allows_agent_denies if {
	count(deny) == 1 with input as {
		"provider": "openai",
		"data_tier": 1,
		"destination_region": "EU",
		"egress_rules": eu_only_rules,
		"egress_default_action": "allow",
		"agent_egress_rules": [{"tier": 1, "allowed_providers": ["anthropic"]}],
		"agent_egress_default_action": "allow",
	}
}

# Agent allows the destination but the org layer does not: the org boundary is
# never widened by an agent policy — still denied.
test_intersection_agent_allows_org_denies if {
	count(deny) == 1 with input as {
		"provider": "mistral",
		"data_tier": 1,
		"destination_region": "EU",
		"egress_rules": eu_only_rules,
		"egress_default_action": "allow",
		"agent_egress_rules": [{"tier": 1, "allowed_providers": ["mistral"]}],
		"agent_egress_default_action": "allow",
	}
}

# Both layers allow: the request passes the intersection.
test_intersection_both_allow if {
	count(deny) == 0 with input as {
		"provider": "openai",
		"data_tier": 1,
		"destination_region": "EU",
		"egress_rules": eu_only_rules,
		"egress_default_action": "allow",
		"agent_egress_rules": [{"tier": 1, "allowed_providers": ["openai"]}],
		"agent_egress_default_action": "allow",
	}
}

# Agent-only egress (org has none): the agent layer still binds.
test_agent_only_layer_denies if {
	count(deny) == 1 with input as {
		"provider": "openai",
		"data_tier": 2,
		"destination_region": "US",
		"agent_egress_rules": [{"tier": 2, "allowed_regions": ["EU"]}],
		"agent_egress_default_action": "allow",
	}
}

# Agent default deny with no rule for the tier: denied at the agent layer.
test_agent_default_deny_fires if {
	count(deny) == 1 with input as {
		"provider": "openai",
		"data_tier": 0,
		"destination_region": "EU",
		"agent_egress_rules": [{"tier": 2, "allowed_regions": ["EU"]}],
		"agent_egress_default_action": "deny",
	}
}

# ---------------------------------------------------------------------------
# Provider retention (#766). The five rows of the issue, then the layers.

retention_reason(msg) if startswith(msg, "egress_provider_retention_disallowed:")

test_retention_zero_declared_under_zero_limit_allowed if {
	count(deny) == 0 with input as {
		"provider": "anthropic-zdr",
		"data_tier": 0,
		"destination_region": "US",
		"provider_retention_days": 0,
		"agent_max_provider_retention_days": 0,
	}
}

test_retention_thirty_declared_under_zero_limit_denied if {
	deny == {"egress_provider_retention_disallowed: provider anthropic-30d is declared to keep data for 30 days, and the agent egress policy allows at most 0 days"} with input as {
		"provider": "anthropic-30d",
		"data_tier": 0,
		"destination_region": "US",
		"provider_retention_days": 30,
		"agent_max_provider_retention_days": 0,
	}
}

test_retention_undeclared_under_zero_limit_denied if {
	deny == {"egress_provider_retention_disallowed: provider anthropic declares no retention period, and the agent egress policy allows at most 0 days"} with input as {
		"provider": "anthropic",
		"data_tier": 0,
		"destination_region": "US",
		"agent_max_provider_retention_days": 0,
	}
}

test_retention_thirty_declared_under_thirty_limit_allowed if {
	count(deny) == 0 with input as {
		"provider": "anthropic-30d",
		"data_tier": 2,
		"destination_region": "US",
		"provider_retention_days": 30,
		"org_max_provider_retention_days": 30,
	}
}

test_retention_zero_declared_under_thirty_limit_allowed if {
	count(deny) == 0 with input as {
		"provider": "anthropic-zdr",
		"data_tier": 2,
		"destination_region": "US",
		"provider_retention_days": 0,
		"org_max_provider_retention_days": 30,
	}
}

# No limit: neither an undeclared nor a long period is refused.
test_retention_without_a_limit_changes_nothing if {
	count(deny) == 0 with input as {"provider": "anthropic", "data_tier": 2, "destination_region": "US"}
	count(deny) == 0 with input as {"provider": "anthropic-30d", "data_tier": 2, "destination_region": "US", "provider_retention_days": 30}
}

# The stricter limit is the one in effect, whichever layer sets it; the
# refusal names that layer, and the organization when the two are equal.
test_retention_organization_stricter_than_agent if {
	deny == {"egress_provider_retention_disallowed: provider p is declared to keep data for 7 days, and the organization policy allows at most 0 days"} with input as {
		"provider": "p",
		"data_tier": 0,
		"provider_retention_days": 7,
		"org_max_provider_retention_days": 0,
		"agent_max_provider_retention_days": 30,
	}
}

test_retention_agent_stricter_than_organization if {
	deny == {"egress_provider_retention_disallowed: provider p is declared to keep data for 7 days, and the agent egress policy allows at most 1 day"} with input as {
		"provider": "p",
		"data_tier": 0,
		"provider_retention_days": 7,
		"org_max_provider_retention_days": 30,
		"agent_max_provider_retention_days": 1,
	}
}

test_retention_equal_limits_name_the_organization if {
	deny == {"egress_provider_retention_disallowed: provider p is declared to keep data for 1 day, and the organization policy allows at most 0 days"} with input as {
		"provider": "p",
		"data_tier": 0,
		"provider_retention_days": 1,
		"org_max_provider_retention_days": 0,
		"agent_max_provider_retention_days": 0,
	}
}

# A looser limit of the other layer never widens the stricter one.
test_retention_within_the_looser_limit_only_is_denied if {
	count(deny) == 1 with input as {
		"provider": "p",
		"data_tier": 0,
		"provider_retention_days": 30,
		"org_max_provider_retention_days": 30,
		"agent_max_provider_retention_days": 0,
	}
}

# The limit is a further condition: a tier rule that permits the destination
# by its name, by the wildcard or by its region does not satisfy it.
test_retention_holds_beside_a_rule_that_permits_the_destination if {
	every rule in [
		{"tier": 1, "allowed_providers": ["anthropic-30d"]},
		{"tier": 1, "allowed_providers": ["*"]},
		{"tier": 1, "allowed_regions": ["EU"]},
	] {
		reasons := deny with input as {
			"provider": "anthropic-30d",
			"data_tier": 1,
			"destination_region": "EU",
			"egress_rules": [rule],
			"egress_default_action": "deny",
			"provider_retention_days": 30,
			"org_max_provider_retention_days": 0,
		}
		count(reasons) == 1
		some msg in reasons
		retention_reason(msg)
	}
}

# And it does not replace them: a destination within the limit that no tier
# rule permits is still refused by the tier rule alone.
test_retention_within_the_limit_does_not_satisfy_a_tier_rule if {
	reasons := deny with input as {
		"provider": "anthropic-zdr",
		"data_tier": 2,
		"destination_region": "US",
		"egress_rules": eu_only_rules,
		"egress_default_action": "allow",
		"provider_retention_days": 0,
		"org_max_provider_retention_days": 0,
	}
	count(reasons) == 1
	some msg in reasons
	startswith(msg, "egress_tier_destination_disallowed:")
}

# Both refuse: each gives its own reason.
test_retention_and_tier_rule_both_refuse if {
	reasons := deny with input as {
		"provider": "anthropic-30d",
		"data_tier": 2,
		"destination_region": "US",
		"egress_rules": eu_only_rules,
		"egress_default_action": "allow",
		"provider_retention_days": 30,
		"agent_max_provider_retention_days": 0,
	}
	count(reasons) == 2
}

# Every data tier is held to the limit.
test_retention_applies_to_every_tier if {
	every tier in [0, 1, 2] {
		reasons := deny with input as {
			"provider": "anthropic-30d",
			"data_tier": tier,
			"provider_retention_days": 30,
			"org_max_provider_retention_days": 0,
		}
		count(reasons) == 1
	}
}

# A value that is no number is no declaration.
test_retention_declared_as_text_is_not_a_declaration if {
	count(deny) == 1 with input as {
		"provider": "p",
		"data_tier": 0,
		"provider_retention_days": "0",
		"org_max_provider_retention_days": 0,
	}
}
