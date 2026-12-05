package gateway

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestExplainEffectivePolicy pins that provenance never disagrees with the
// resolver (#305): for every case, each explained rule's Effective value is
// the resolved one, and for single-winner rules the winning layer's value is
// exactly that effective value.
func TestExplainEffectivePolicy(t *testing.T) {
	type tc struct {
		name     string
		baseline OrganizationPolicy
		provider ProviderConfig
		override *PolicyOverride
		wins     map[string]string // rule -> expected winner
	}
	org := OrganizationPolicy{
		Defaults:    OrgDefaults{PIIAction: "redact", DailyCost: 100, MonthlyCost: 2000, SessionCost: 5, ToolPolicyAction: "filter"},
		Constraints: OrgConstraints{ForbiddenTools: []string{"admin_*"}, MaxMonthlyCost: 500},
	}
	cases := []tc{
		{"baseline only", org, ProviderConfig{}, nil, map[string]string{"daily_cost": SourceOrgDefaults, "monthly_cost": SourceOrgConstraints, "pii_action": SourceOrgDefaults, "tool_policy_action": SourceOrgDefaults}},
		{
			"use case tightens pii and lowers caps", org,
			ProviderConfig{},
			&PolicyOverride{MaxDailyCost: 5, MaxMonthlyCost: 50, PIIAction: "block", ForbiddenTools: []string{"hr_employee_export"}},
			map[string]string{"daily_cost": SourceUseCase, "monthly_cost": SourceUseCase, "pii_action": SourceUseCase},
		},
		{"weaker use-case pii is ignored", org, ProviderConfig{}, &PolicyOverride{PIIAction: "allow"}, map[string]string{"pii_action": SourceOrgDefaults}},
		{"organization ceiling binds over a larger use-case cap", org, ProviderConfig{}, &PolicyOverride{MaxMonthlyCost: 900}, map[string]string{"monthly_cost": SourceOrgConstraints}},
		{
			"provider tool policy over org default; use case tightens to block", org,
			ProviderConfig{ToolPolicyAction: "filter", ForbiddenTools: []string{"shell"}},
			&PolicyOverride{ToolPolicyAction: "block"},
			map[string]string{"tool_policy_action": SourceUseCase},
		},
		{"no caps anywhere", OrganizationPolicy{}, ProviderConfig{}, nil, map[string]string{"tool_policy_action": SourceBuiltinDefault}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			eff, rules := ExplainEffectivePolicy(c.baseline, c.provider, "openai", c.override)
			assert.Equal(t, ResolveEffectivePolicy(c.baseline, c.provider, c.override), eff, "the explained policy is the resolved policy")
			byRule := map[string]RuleProvenance{}
			for _, r := range rules {
				byRule[r.Rule] = r
			}
			want := map[string]string{
				"daily_cost":         money(eff.BindingDailyCap()),
				"monthly_cost":       money(eff.BindingMonthlyCap()),
				"session_cost":       money(eff.BindingSessionCap()),
				"pii_action":         eff.PIIAction,
				"tool_policy_action": eff.ToolPolicyAction,
				"forbidden_tools":    strings.Join(eff.ForbiddenTools, ", "),
				"allowed_models":     strings.Join(eff.AllowedModels, ", "),
			}
			for rule, v := range want {
				require.Contains(t, byRule, rule)
				assert.Equal(t, v, byRule[rule].Effective, rule)
			}
			for _, rule := range []string{"daily_cost", "monthly_cost", "session_cost", "pii_action", "tool_policy_action"} {
				r := byRule[rule]
				applied := 0
				for _, cand := range r.Candidates {
					if cand.Applied {
						applied++
						assert.Equal(t, r.Effective, cand.Value, "%s: the winning layer's value is the effective value", rule)
						assert.Equal(t, r.Winner, cand.Source)
					}
				}
				assert.LessOrEqual(t, applied, 1, "%s has one winner", rule)
				if r.Effective != "" {
					assert.Equal(t, 1, applied, "%s: an effective value always has a winning layer", rule)
				}
			}
			for rule, w := range c.wins {
				assert.Equal(t, w, byRule[rule].Winner, fmt.Sprintf("%s winner", rule))
			}
			assert.Equal(t, hashJSONDigest(eff), EffectivePolicyDigest(c.baseline, c.provider, c.override))
		})
	}
}

// A block list restricts models (#577: an operator investigating a model
// denial reads the effective policy). Each layer's list is enforced as its
// own deny rule, so the explanation names the union and every layer's own
// list; and with a block list in force the allowed_models row no longer says
// that no layer restricts models. Without a block list the explanation is
// exactly what it was: no extra row, the same wording.
func TestExplainEffectivePolicy_BlockedModels(t *testing.T) {
	rule := func(rules []RuleProvenance, name string) *RuleProvenance {
		for i := range rules {
			if rules[i].Rule == name {
				return &rules[i]
			}
		}
		return nil
	}

	t.Run("no layer blocks a model", func(t *testing.T) {
		_, rules := ExplainEffectivePolicy(OrganizationPolicy{}, ProviderConfig{}, "openai", nil)
		assert.Nil(t, rule(rules, "blocked_models"), "no row when nothing is blocked")
		assert.Equal(t, "none: no layer restricts models", rule(rules, "allowed_models").Winner)
	})

	t.Run("the organization blocks a model", func(t *testing.T) {
		org := OrganizationPolicy{Constraints: OrgConstraints{BlockedModels: []string{"gpt-4-turbo", "gpt-4o"}}}
		eff, rules := ExplainEffectivePolicy(org, ProviderConfig{}, "openai", nil)
		bm := rule(rules, "blocked_models")
		require.NotNil(t, bm, "a company block list is part of the effective policy")
		assert.Equal(t, "gpt-4-turbo, gpt-4o", bm.Effective)
		assert.Equal(t, strings.Join(eff.OrgBlockedModels, ", "), bm.Effective, "the explained list is the resolver's")
		assert.Equal(t, "union", bm.Winner)
		require.Len(t, bm.Candidates, 3)
		assert.Equal(t, RuleCandidate{Source: SourceOrgConstraints, Field: "constraints.blocked_models", Value: "gpt-4-turbo, gpt-4o", Applied: true}, bm.Candidates[0])
		assert.False(t, bm.Candidates[1].Applied)
		assert.False(t, bm.Candidates[2].Applied)
		am := rule(rules, "allowed_models")
		assert.NotContains(t, am.Winner, "no layer restricts models", "a block list restricts models")
		assert.Contains(t, am.Winner, "blocked_models applies")
	})

	t.Run("every layer adds to the list; none removes from it", func(t *testing.T) {
		org := OrganizationPolicy{Constraints: OrgConstraints{BlockedModels: []string{"gpt-4-turbo"}}}
		provider := ProviderConfig{BlockedModels: []string{"o1", "gpt-4-turbo"}}
		eff, rules := ExplainEffectivePolicy(org, provider, "openai", &PolicyOverride{BlockedModels: []string{"gpt-4o"}})
		bm := rule(rules, "blocked_models")
		require.NotNil(t, bm)
		assert.Equal(t, "gpt-4-turbo, o1, gpt-4o", bm.Effective, "organization, provider, use case; each model once")
		for _, list := range [][]string{eff.OrgBlockedModels, eff.ProviderBlockedModels, eff.BlockedModels} {
			for _, m := range list {
				assert.Contains(t, bm.Effective, m, "every model a layer of the resolved policy blocks is named")
			}
		}
		assert.Equal(t, SourceProvider+".openai", bm.Candidates[1].Source)
		assert.Equal(t, "o1, gpt-4-turbo", bm.Candidates[1].Value)
		assert.Equal(t, RuleCandidate{Source: SourceUseCase, Field: "policies.models.blocked", Value: "gpt-4o", Applied: true}, bm.Candidates[2])
	})

	t.Run("an allow list and a block list together", func(t *testing.T) {
		org := OrganizationPolicy{Constraints: OrgConstraints{AllowedModels: []string{"gpt-4o-mini", "gpt-4o"}, BlockedModels: []string{"gpt-4o"}}}
		_, rules := ExplainEffectivePolicy(org, ProviderConfig{}, "openai", nil)
		assert.Equal(t, "all applied lists", rule(rules, "allowed_models").Winner)
		assert.Equal(t, "gpt-4o", rule(rules, "blocked_models").Effective)
	})
}
