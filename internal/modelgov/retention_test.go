package modelgov_test

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/modelgov"
	"github.com/dativo-io/talon/internal/modelgov/modelgovtest"
)

func days(n int) *int { return &n }

// retentionLimit is a layer that limits retention and says nothing else.
func retentionLimit(n *int) modelgov.Layer {
	if n == nil {
		return modelgov.Layer{}
	}
	return modelgov.Layer{Egress: &modelgov.Egress{DefaultAction: modelgov.EgressActionAllow, MaxProviderRetentionDays: n}}
}

// The rows of #766 that need no fallback, over the compiled policy Talon
// ships: what the operator declares for the entry against the limit, with
// the limit at the company, at the use case and at both, for every data tier.
// The two entries are two workspaces of one provider that serve one model, so
// nothing but the declaration tells them apart.
func TestDecide_RetentionMatrix(t *testing.T) {
	s := service(t, nil)
	for _, row := range modelgovtest.RetentionCases {
		if row.Backup != "" {
			continue // TestDecide_RetentionFallbackCandidate
		}
		for _, level := range row.Levels() {
			for tier := 0; tier <= 2; tier++ {
				t.Run(fmt.Sprintf("%s/%s/tier %d", row.Name, level, tier), func(t *testing.T) {
					dec, err := s.Decide(context.Background(), modelgov.Query{
						Policy:      row.Policy(level),
						Destination: row.Entry().For(modelgovtest.RetentionModel),
						Tier:        tier,
					})
					require.NoError(t, err)
					require.Equal(t, row.Allowed, dec.Allowed, "%q", dec.Reasons)
					if row.Max == nil {
						assert.Nil(t, dec.Egress, "no limit and no rule: the record states nothing about egress, as before")
						return
					}
					require.NotNil(t, dec.Egress, "a limit applies: the record states what it made of the entry")
					r := dec.Egress.Retention
					require.NotNil(t, r)
					assert.Equal(t, row.Entry().RetentionDays, r.DeclaredDays, "the declaration as the operator made it; none stays none")
					assert.Equal(t, *row.Max, r.MaxDays)
					wantSource := evidence.EgressSourceOrganization
					if level == modelgovtest.UseCase {
						wantSource = evidence.EgressSourceAgent
					}
					assert.Equal(t, wantSource, r.Source)
					assert.Equal(t, row.Entry().Name, dec.Egress.Provider)
					if row.Allowed {
						assert.Equal(t, modelgov.EgressActionAllow, r.Decision)
						assert.Equal(t, modelgov.EgressActionAllow, dec.Egress.Decision)
						assert.Empty(t, dec.Message)
						return
					}
					assert.Equal(t, modelgov.EgressActionDeny, r.Decision)
					assert.Equal(t, modelgov.EgressActionDeny, dec.Egress.Decision)
					assert.Equal(t, modelgov.EgressReasonRetention, dec.Egress.Reason)
					assert.Equal(t, modelgov.RetentionRule, dec.Egress.MatchedRule)
					assert.Equal(t, wantSource, dec.Egress.Source)
					assert.True(t, strings.HasPrefix(dec.Message, modelgov.EgressReasonRetention+":"), dec.Message)
					assert.Contains(t, dec.Message, row.Entry().Name)
				})
			}
		}
	}
}

// The two fallback rows of #766, as the decision sees them: the entry of the
// chain is a candidate like any other and is judged by its own declaration,
// whatever the entry that was asked declares.
func TestDecide_RetentionFallbackCandidate(t *testing.T) {
	s := service(t, nil)
	rows := 0
	for _, row := range modelgovtest.RetentionCases {
		if row.Backup == "" {
			continue
		}
		rows++
		for _, level := range row.Levels() {
			t.Run(row.Name+"/"+string(level), func(t *testing.T) {
				pol := row.Policy(level)
				asked, err := s.Decide(context.Background(), modelgov.Query{Policy: pol, Destination: row.Entry().For(modelgovtest.RetentionModel), Tier: 1})
				require.NoError(t, err)
				require.True(t, asked.Allowed, "the entry that was asked is within the limit: %q", asked.Reasons)

				backup := modelgovtest.RetentionEntry(row.Backup)
				dec, err := s.Decide(context.Background(), modelgov.Query{Policy: pol, Destination: backup.For(modelgovtest.RetentionModel), Tier: 1})
				require.NoError(t, err)
				require.Equal(t, row.Recovers, dec.Allowed, "%q", dec.Reasons)
				require.NotNil(t, dec.Egress)
				assert.Equal(t, row.Backup, dec.Egress.Provider, "the record is about the candidate, not about the entry that was asked")
				assert.Equal(t, backup.RetentionDays, dec.Egress.Retention.DeclaredDays)
				if !row.Recovers {
					assert.True(t, strings.HasPrefix(dec.Message, modelgov.EgressReasonRetention+":"), dec.Message)
					assert.Contains(t, dec.Message, row.Backup)
				}
			})
		}
	}
	require.Equal(t, 2, rows, "both fallback rows of the issue are in the table")
}

// The compiled policy enforces the limit and the Go matcher explains it in
// the signed record and refuses a model list by it. For every combination of
// the two layers' limits and of what an entry declares they must agree on the
// outcome, on the limit in effect and its layer, and on the text of the
// refusal: a disagreement would sign a record of what was not enforced.
func TestRetention_MatcherAgreesWithPolicy(t *testing.T) {
	s := service(t, nil)
	limits := []*int{nil, days(0), days(1), days(30)}
	declarations := []*int{nil, days(0), days(1), days(30), days(31)}
	show := func(n *int) string {
		if n == nil {
			return "none"
		}
		return fmt.Sprint(*n)
	}
	checked := 0
	for _, org := range limits {
		for _, agent := range limits {
			for _, declared := range declarations {
				name := fmt.Sprintf("org limit %s, agent limit %s, declared %s", show(org), show(agent), show(declared))
				pol := modelgov.Policy{Organization: retentionLimit(org), Agent: retentionLimit(agent)}
				entry := modelgov.Entry{Name: "anthropic-30d", Region: "US", RetentionDays: declared}
				dec, err := s.Decide(context.Background(), modelgov.Query{Policy: pol, Destination: entry.For("claude-opus-5-6"), Tier: 1})
				require.NoError(t, err, name)
				checked++

				matched := pol.Retention(entry)
				if org == nil && agent == nil {
					assert.Nil(t, matched, name)
					assert.True(t, dec.Allowed, "%s: without a limit nothing is refused: %q", name, dec.Reasons)
					continue
				}
				require.NotNil(t, matched, name)
				// The stricter limit is in effect; the organization's on a tie.
				wantMax, wantSource := org, evidence.EgressSourceOrganization
				if agent != nil && (org == nil || *agent < *org) {
					wantMax, wantSource = agent, evidence.EgressSourceAgent
				}
				assert.Equal(t, *wantMax, matched.MaxDays, name)
				assert.Equal(t, wantSource, matched.Source, name)
				wantAllowed := declared != nil && *declared <= *wantMax
				assert.Equal(t, wantAllowed, matched.Decision == modelgov.EgressActionAllow, name)
				assert.Equal(t, wantAllowed, dec.Allowed, "%s: the policy enforces what the matcher explains: %q", name, dec.Reasons)
				if wantAllowed {
					assert.Empty(t, modelgov.RetentionRefusal(entry.Name, matched), name)
					continue
				}
				assert.Equal(t, []string{modelgov.RetentionRefusal(entry.Name, matched)}, dec.Reasons, "%s: one refusal, in the matcher's words", name)
			}
		}
	}
	assert.Equal(t, len(limits)*len(limits)*len(declarations), checked)
}

// The limit is a further condition. A rule that permits the destination by
// its name, by the wildcard or by its region, a provider list that names it
// and a model list that names its model do not satisfy the limit, and the
// limit satisfies none of them.
func TestDecide_RetentionBesideOtherRules(t *testing.T) {
	s := service(t, nil)
	zdr := modelgov.Entry{Name: "anthropic-zdr", Region: "EU", RetentionDays: days(0)}
	kept := modelgov.Entry{Name: "anthropic-30d", Region: "EU", RetentionDays: days(30)}
	rules := func(limit *int, r ...modelgov.EgressRule) *modelgov.Egress {
		return &modelgov.Egress{DefaultAction: modelgov.EgressActionDeny, Rules: r, MaxProviderRetentionDays: limit}
	}
	for _, tt := range []struct {
		name    string
		policy  modelgov.Policy
		entry   modelgov.Entry
		allowed bool
		code    string // of the refusal the caller is told
		reasons int
	}{
		{
			name:   "a rule names the entry, the limit refuses it",
			policy: modelgov.Policy{Organization: modelgov.Layer{Egress: rules(days(0), rule(1, []string{"anthropic-30d"}, nil))}},
			entry:  kept, code: modelgov.EgressReasonRetention, reasons: 1,
		},
		{
			name:   "the wildcard permits every provider, the limit refuses it",
			policy: modelgov.Policy{Organization: modelgov.Layer{Egress: rules(days(0), rule(1, []string{"*"}, nil))}},
			entry:  kept, code: modelgov.EgressReasonRetention, reasons: 1,
		},
		{
			name:   "the region matches, the limit refuses it",
			policy: modelgov.Policy{Agent: modelgov.Layer{Egress: rules(days(0), rule(1, nil, []string{"EU"}))}},
			entry:  kept, code: modelgov.EgressReasonRetention, reasons: 1,
		},
		{
			name: "the provider lists of both layers name the entry, the limit refuses it",
			policy: modelgov.Policy{
				Organization: modelgov.Layer{AllowedProviders: []string{"anthropic-30d"}, Egress: rules(days(0), rule(1, []string{"*"}, nil))},
				Agent:        modelgov.Layer{AllowedProviders: []string{"anthropic-30d"}, AllowedModels: []string{"claude-opus-5-6"}},
			},
			entry: kept, code: modelgov.EgressReasonRetention, reasons: 1,
		},
		{
			name:   "within the limit, and the rule permits another entry only",
			policy: modelgov.Policy{Organization: modelgov.Layer{Egress: rules(days(0), rule(1, []string{"anthropic-30d"}, nil))}},
			entry:  zdr, code: modelgov.EgressReasonTierDestination, reasons: 1,
		},
		{
			name:   "within the limit, and no rule covers the tier under a default of deny",
			policy: modelgov.Policy{Organization: modelgov.Layer{Egress: rules(days(0), rule(2, []string{"*"}, nil))}},
			entry:  zdr, code: modelgov.EgressReasonDestination, reasons: 1,
		},
		{
			name: "within the limit, outside the provider list",
			policy: modelgov.Policy{
				Organization: modelgov.Layer{AllowedProviders: []string{"anthropic-30d"}, Egress: rules(days(0), rule(1, []string{"*"}, nil))},
			},
			entry: zdr, code: "provider_not_allowed",
		},
		{
			name:   "the rule and the limit both refuse: the caller is told the rule, as before the limit existed",
			policy: modelgov.Policy{Organization: modelgov.Layer{Egress: rules(days(0), rule(1, nil, []string{"LOCAL"}))}},
			entry:  kept, code: modelgov.EgressReasonTierDestination, reasons: 2,
		},
		{
			name:   "within the limit and permitted by the rule",
			policy: modelgov.Policy{Organization: modelgov.Layer{Egress: rules(days(0), rule(1, nil, []string{"EU"}))}},
			entry:  zdr, allowed: true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dec, err := s.Decide(context.Background(), modelgov.Query{Policy: tt.policy, Destination: tt.entry.For("claude-opus-5-6"), Tier: 1})
			require.NoError(t, err)
			require.Equal(t, tt.allowed, dec.Allowed, "%q", dec.Reasons)
			if tt.allowed {
				require.NotNil(t, dec.Egress)
				assert.Equal(t, modelgov.EgressActionAllow, dec.Egress.Retention.Decision)
				return
			}
			assert.True(t, strings.HasPrefix(dec.Message, tt.code+":"), "the caller is told %q, want %s", dec.Message, tt.code)
			if tt.reasons > 0 {
				assert.Len(t, dec.Reasons, tt.reasons, "%q", dec.Reasons)
			}
			if tt.reasons == 2 {
				// The record names the rule as decisive and still states
				// that the limit refused the entry too.
				require.NotNil(t, dec.Egress)
				assert.Equal(t, modelgov.EgressReasonTierDestination, dec.Egress.Reason)
				assert.Equal(t, modelgov.EgressActionDeny, dec.Egress.Retention.Decision)
				assert.True(t, hasReason(dec.Reasons, modelgov.EgressReasonRetention))
			}
		})
	}
}

// An explicit 0 is a declaration and a limit; a missing key is neither. A
// fact of an adapter can neither declare a period for an entry nor set or
// replace a layer's limit.
func TestQuery_RetentionInput(t *testing.T) {
	declared := modelgov.Query{
		Policy:      modelgov.Policy{Organization: retentionLimit(days(0)), Agent: retentionLimit(days(7))},
		Destination: modelgov.Entry{Name: "anthropic-zdr", RetentionDays: days(0)}.For("m"),
		Facts: map[string]interface{}{
			"provider_retention_days": 30, "org_max_provider_retention_days": 90, "agent_max_provider_retention_days": 90,
		},
	}.Input()
	assert.Equal(t, 0, declared["provider_retention_days"], "an explicit 0 reaches the policy as 0")
	assert.Equal(t, 0, declared["org_max_provider_retention_days"])
	assert.Equal(t, 7, declared["agent_max_provider_retention_days"])

	silent := modelgov.Query{
		Destination: modelgov.Entry{Name: "anthropic"}.For("m"),
		Facts: map[string]interface{}{
			"provider_retention_days": 0, "org_max_provider_retention_days": 0, "agent_max_provider_retention_days": 0,
		},
	}.Input()
	for _, key := range []string{"provider_retention_days", "org_max_provider_retention_days", "agent_max_provider_retention_days"} {
		_, ok := silent[key]
		assert.False(t, ok, "%s: nothing declared and no limit set, and a fact must not add one", key)
	}

	// An egress block without the key sets no limit, with or without rules.
	noLimit := modelgov.Query{Policy: modelgov.Policy{
		Organization: modelgov.Layer{Egress: &modelgov.Egress{DefaultAction: modelgov.EgressActionAllow}},
		Agent:        modelgov.Layer{Egress: &modelgov.Egress{DefaultAction: modelgov.EgressActionDeny, Rules: []modelgov.EgressRule{rule(0, []string{"*"}, nil)}}},
	}}.Input()
	_, org := noLimit["org_max_provider_retention_days"]
	_, agent := noLimit["agent_max_provider_retention_days"]
	assert.False(t, org || agent)

	assert.True(t, retentionLimit(days(0)).Restricts(), "a layer with a limit restricts where data goes")
}

// An entry the configuration cannot name is refused under a limit before the
// policy is evaluated, and the refusal names the limit that asks which entry
// it is.
func TestDecide_RetentionNeedsTheEntry(t *testing.T) {
	s, engine := countedService(t)
	const why = "llm.providers.anthropic sends to host a and gateway.providers.anthropic to host b"
	entry := modelgov.Entry{Name: "anthropic", Region: "US", RetentionDays: days(0), Unresolved: why}
	for name, tt := range map[string]struct {
		policy modelgov.Policy
		names  string
	}{
		"the company's limit":  {modelgov.Policy{Organization: retentionLimit(days(0))}, "constraints.egress.max_provider_retention_days of the organization policy"},
		"the use case's limit": {modelgov.Policy{Agent: retentionLimit(days(30))}, "policies.egress.max_provider_retention_days of the use case"},
	} {
		dec, err := s.Decide(context.Background(), modelgov.Query{Policy: tt.policy, Destination: entry.For("claude-opus-5-5"), Tier: 0})
		require.NoError(t, err, name)
		require.False(t, dec.Allowed, name)
		assert.Contains(t, dec.Message, tt.names, name)
		assert.Contains(t, dec.Message, why, name)
	}
	assert.Zero(t, engine.evaluations)
}

// The record of a fallback names the candidate it is about: the outcome is
// built for the destination it is asked about, with that entry's declaration.
func TestDecision_RetentionOutcomeIsOfTheDestination(t *testing.T) {
	pol := modelgov.Policy{Agent: retentionLimit(days(0))}
	zdr := modelgov.Entry{Name: "anthropic-zdr", Region: "US", RetentionDays: days(0)}.For("claude-opus-5-5")
	kept := modelgov.Entry{Name: "anthropic-30d", Region: "US", RetentionDays: days(30)}.For("claude-opus-5-5")
	unknown := modelgov.Entry{Name: "anthropic", Region: "US"}.For("claude-opus-5-5")

	allowed := pol.EgressOutcome(zdr, 2, true, nil)
	require.NotNil(t, allowed)
	assert.Equal(t, &evidence.EgressDecision{
		Tier: 2, Provider: "anthropic-zdr", Region: "US", Decision: "allow", MatchedRule: "default_action", Source: "agent",
		Retention: &evidence.EgressRetention{DeclaredDays: days(0), MaxDays: 0, Source: "agent", Decision: "allow"},
	}, allowed)

	refusal := modelgov.RetentionRefusal("anthropic-30d", pol.Retention(kept.Entry))
	refused := pol.EgressOutcome(kept, 2, false, []string{refusal})
	require.NotNil(t, refused)
	assert.Equal(t, &evidence.EgressDecision{
		Tier: 2, Provider: "anthropic-30d", Region: "US", Decision: "deny", MatchedRule: "max_provider_retention_days",
		Reason: "egress_provider_retention_disallowed", Source: "agent",
		Retention: &evidence.EgressRetention{DeclaredDays: days(30), MaxDays: 0, Source: "agent", Decision: "deny"},
	}, refused)
	assert.Equal(t, "egress_provider_retention_disallowed: provider anthropic-30d is declared to keep data for 30 days, and the agent egress policy allows at most 0 days", refusal)

	undeclared := pol.EgressOutcome(unknown, 2, false, []string{modelgov.RetentionRefusal("anthropic", pol.Retention(unknown.Entry))})
	require.NotNil(t, undeclared)
	assert.Nil(t, undeclared.Retention.DeclaredDays, "an entry that declares nothing is recorded without a period, never as 0")
	assert.Equal(t, "deny", undeclared.Retention.Decision)

	// A request another control refused states nothing about egress, and a
	// policy without a limit records no retention.
	assert.Nil(t, pol.EgressOutcome(zdr, 2, false, []string{"model_not_allowed: blocked"}))
	plain := modelgov.Policy{Agent: modelgov.Layer{Egress: &modelgov.Egress{DefaultAction: "allow"}}}
	assert.Nil(t, plain.EgressOutcome(kept, 2, true, nil).Retention)
}
