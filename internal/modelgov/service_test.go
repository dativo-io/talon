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
	"github.com/dativo-io/talon/internal/policy"
)

// service is the decision over the compiled policy Talon ships, with the two
// entries of the matrix behind the provider types a native run names.
func service(t *testing.T, native map[string]modelgov.Entry) *modelgov.Service {
	t.Helper()
	engine, err := policy.NewGatewayEngine(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if native == nil {
		native = map[string]modelgov.Entry{
			modelgovtest.OpenAI: {Name: modelgovtest.OpenAI, Region: "US"},
			modelgovtest.Ollama: {Name: modelgovtest.Ollama, Region: "LOCAL"},
		}
	}
	s, err := modelgov.New(engine, modelgov.Company{Native: native})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func hasReason(reasons []string, part string) bool {
	for _, r := range reasons {
		if strings.Contains(r, part) {
			return true
		}
	}
	return false
}

// Every row of the matrix (#432), at every level it is run at, gets from the
// decision the outcome both adapters must give.
func TestDecide_Matrix(t *testing.T) {
	s := service(t, nil)
	for _, c := range modelgovtest.Cases {
		for _, level := range c.Levels {
			t.Run(c.Name+"/"+string(level), func(t *testing.T) {
				dec, err := s.Decide(context.Background(), modelgov.Query{
					Policy:      c.Policy(level),
					Destination: s.NativeEntry(c.Entry).For(c.Model),
					Tier:        modelgovtest.Tier,
				})
				if err != nil {
					t.Fatal(err)
				}
				if dec.Allowed != c.Allowed {
					t.Fatalf("allowed=%t, want %t: %q", dec.Allowed, c.Allowed, dec.Reasons)
				}
				if c.Allowed {
					if dec.Message != "" || len(dec.Reasons) != 0 {
						t.Errorf("an allowed destination has no refusal: %q %q", dec.Message, dec.Reasons)
					}
					return
				}
				if !strings.HasPrefix(dec.Message, c.Code+":") {
					t.Errorf("the caller is told %q, want the code %s", dec.Message, c.Code)
				}
				if !hasReason(dec.Reasons, c.SignedReason()) {
					t.Errorf("the record gets %q, want %q", dec.Reasons, c.SignedReason())
				}
			})
		}
	}
}

func rule(tier int, providers, regions []string) modelgov.EgressRule {
	return modelgov.EgressRule{Tier: tier, AllowedProviders: providers, AllowedRegions: regions}
}

// The compiled policy enforces the egress rules and the Go matcher explains
// them in the signed record. They must give the same outcome for every
// combination of the two layers: layers that contradict each other, a
// destination whose region is unknown, the provider wildcard and a default of
// deny. A disagreement would make a record that states what was not enforced.
func TestEgress_MatcherAgreesWithPolicy(t *testing.T) {
	s := service(t, nil)
	layers := map[string]*modelgov.Egress{
		"none":                         nil,
		"default deny, no rule":        {DefaultAction: modelgov.EgressActionDeny},
		"default allow, no rule":       {DefaultAction: modelgov.EgressActionAllow},
		"tier 1 to ollama":             {DefaultAction: modelgov.EgressActionAllow, Rules: []modelgov.EgressRule{rule(1, []string{"ollama"}, nil)}},
		"tier 1 to any provider":       {DefaultAction: modelgov.EgressActionDeny, Rules: []modelgov.EgressRule{rule(1, []string{"*"}, nil)}},
		"tier 1 to the EU":             {DefaultAction: modelgov.EgressActionAllow, Rules: []modelgov.EgressRule{rule(1, nil, []string{"EU"})}},
		"tier 1 to openai or the EU":   {DefaultAction: modelgov.EgressActionDeny, Rules: []modelgov.EgressRule{rule(1, []string{"openai"}, nil), rule(1, nil, []string{"EU"})}},
		"tier 2 local, default deny":   {DefaultAction: modelgov.EgressActionDeny, Rules: []modelgov.EgressRule{rule(2, nil, []string{"LOCAL"})}},
		"tier 0 any, tier 2 to the EU": {DefaultAction: modelgov.EgressActionAllow, Rules: []modelgov.EgressRule{rule(0, []string{"*"}, nil), rule(2, nil, []string{"EU"})}},
	}
	destinations := []modelgov.Entry{
		{Name: "openai", Region: "US"},
		{Name: "ollama", Region: "LOCAL"},
		{Name: "mistral", Region: "EU"},
		{Name: "somewhere", Region: evidence.FlowRegionUnknown},
	}
	checked := 0
	for orgName, org := range layers {
		for agentName, agent := range layers {
			pol := modelgov.Policy{Organization: modelgov.Layer{Egress: org}, Agent: modelgov.Layer{Egress: agent}}
			for tier := 0; tier <= 2; tier++ {
				for _, entry := range destinations {
					name := fmt.Sprintf("org[%s] agent[%s] tier %d to %s", orgName, agentName, tier, entry.Name)
					dest := entry.For("some-model")
					orgEval := modelgov.EvaluateEgress(org, tier, entry.Name, entry.Region)
					agentEval := modelgov.EvaluateEgress(agent, tier, entry.Name, entry.Region)

					dec, err := s.Decide(context.Background(), modelgov.Query{Policy: pol, Destination: dest, Tier: tier})
					if err != nil {
						t.Fatalf("%s: %v", name, err)
					}
					checked++
					requireAgreement(t, name, dec, orgEval, agentEval, org != nil || agent != nil)
				}
			}
		}
	}
	if checked != len(layers)*len(layers)*3*len(destinations) {
		t.Fatalf("checked %d combinations", checked)
	}
}

// requireAgreement holds the policy's answer for one combination to what the
// matcher made of each layer.
func requireAgreement(t *testing.T, name string, dec modelgov.Decision, orgEval, agentEval modelgov.EgressEvaluation, configured bool) {
	t.Helper()
	want := orgEval.Allowed && agentEval.Allowed
	if dec.Allowed != want {
		t.Errorf("%s: the policy says allowed=%t (%q), the matcher %t", name, dec.Allowed, dec.Reasons, want)
		return
	}
	// Each layer that refuses has its own reason in the policy's answer, with
	// the code the matcher gives.
	orgReason, agentReason := "", ""
	for _, r := range dec.Reasons {
		if strings.Contains(r, "agent egress") {
			agentReason = r
		} else {
			orgReason = r
		}
	}
	if !orgEval.Allowed && !strings.HasPrefix(orgReason, orgEval.Reason+":") {
		t.Errorf("%s: the organization's layer refuses with %s, the policy gave %q", name, orgEval.Reason, dec.Reasons)
	}
	if !agentEval.Allowed && !strings.HasPrefix(agentReason, agentEval.Reason+":") {
		t.Errorf("%s: the use case's layer refuses with %s, the policy gave %q", name, agentEval.Reason, dec.Reasons)
	}
	requireExplanation(t, name, dec, orgEval, agentEval, configured)
}

// requireExplanation: the explanation for the record states the outcome the
// policy enforced and names the layer that was decisive.
func requireExplanation(t *testing.T, name string, dec modelgov.Decision, orgEval, agentEval modelgov.EgressEvaluation, configured bool) {
	t.Helper()
	switch {
	case !configured:
		if dec.Egress != nil {
			t.Errorf("%s: no egress rules, yet the record would state %+v", name, dec.Egress)
		}
	case dec.Egress == nil:
		t.Errorf("%s: egress rules ran and the record would state nothing", name)
	case (dec.Egress.Decision == modelgov.EgressActionAllow) != dec.Allowed:
		t.Errorf("%s: the record would state %s, the policy allowed=%t", name, dec.Egress.Decision, dec.Allowed)
	case !orgEval.Allowed && dec.Egress.Source != evidence.EgressSourceOrganization,
		orgEval.Allowed && !agentEval.Allowed && dec.Egress.Source != evidence.EgressSourceAgent:
		t.Errorf("%s: the record would name %s as the deciding layer", name, dec.Egress.Source)
	}
}

// Two entries can serve the same model under different rules: the entry a
// request goes to decides, never the model's name. Here both are OpenAI
// accounts and both serve gpt-4o.
func TestDecide_TwoEntriesServingTheSameModel(t *testing.T) {
	s := service(t, nil)
	us := modelgov.Entry{Name: "openai", Region: "US"}
	eu := modelgov.Entry{Name: "openai-eu", Region: "EU", BlockedModels: []string{"gpt-4o-mini"}}
	for _, tt := range []struct {
		name    string
		policy  modelgov.Policy
		entry   modelgov.Entry
		model   string
		allowed bool
		code    string
	}{
		{name: "the entry the provider list names", policy: modelgov.Policy{Organization: modelgov.Layer{AllowedProviders: []string{"openai-eu"}}}, entry: eu, model: "gpt-4o", allowed: true},
		{name: "the other entry, same model", policy: modelgov.Policy{Organization: modelgov.Layer{AllowedProviders: []string{"openai-eu"}}}, entry: us, model: "gpt-4o", code: "provider_not_allowed"},
		{name: "tier 1 to the EU entry by name", policy: modelgov.Policy{Agent: modelgov.Layer{Egress: &modelgov.Egress{DefaultAction: "allow", Rules: []modelgov.EgressRule{rule(1, []string{"openai-eu"}, nil)}}}}, entry: eu, model: "gpt-4o", allowed: true},
		{name: "tier 1 to the US entry refused", policy: modelgov.Policy{Agent: modelgov.Layer{Egress: &modelgov.Egress{DefaultAction: "allow", Rules: []modelgov.EgressRule{rule(1, []string{"openai-eu"}, nil)}}}}, entry: us, model: "gpt-4o", code: modelgov.EgressReasonTierDestination},
		{name: "tier 1 to the EU by region", policy: modelgov.Policy{Organization: modelgov.Layer{Egress: &modelgov.Egress{DefaultAction: "deny", Rules: []modelgov.EgressRule{rule(1, nil, []string{"EU"})}}}}, entry: eu, model: "gpt-4o", allowed: true},
		{name: "the US entry is not in the EU", policy: modelgov.Policy{Organization: modelgov.Layer{Egress: &modelgov.Egress{DefaultAction: "deny", Rules: []modelgov.EgressRule{rule(1, nil, []string{"EU"})}}}}, entry: us, model: "gpt-4o", code: modelgov.EgressReasonTierDestination},
		{name: "a model one entry blocks", entry: eu, model: "gpt-4o-mini", code: "model_not_allowed"},
		{name: "the same model at the entry that does not block it", entry: us, model: "gpt-4o-mini", allowed: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dec, err := s.Decide(context.Background(), modelgov.Query{Policy: tt.policy, Destination: tt.entry.For(tt.model), Tier: 1})
			if err != nil {
				t.Fatal(err)
			}
			if dec.Allowed != tt.allowed || !strings.HasPrefix(dec.Message, tt.code) {
				t.Errorf("allowed=%t %q, want allowed=%t with %q", dec.Allowed, dec.Message, tt.allowed, tt.code)
			}
		})
	}
}

// An entry the configuration cannot name is refused as soon as a rule asks
// which entry a request goes to, and the refusal says which fact is missing.
// Where no rule asks, an installation without such rules works as before.
func TestDecide_UnresolvedEntry(t *testing.T) {
	s := service(t, nil)
	const why = "llm.providers.openai sends to host a and gateway.providers.openai to host b"
	entry := modelgov.Entry{Name: "openai", Region: "US", Unresolved: why}
	tier1To := func(providers ...string) *modelgov.Egress {
		return &modelgov.Egress{DefaultAction: "allow", Rules: []modelgov.EgressRule{rule(1, providers, nil)}}
	}
	for _, tt := range []struct {
		name    string
		policy  modelgov.Policy
		allowed bool
		names   string // the rule the refusal names
	}{
		{name: "no rule", allowed: true},
		{name: "model lists need no entry", policy: modelgov.Policy{Organization: modelgov.Layer{AllowedModels: []string{"gpt-4o"}}, Agent: modelgov.Layer{BlockedModels: []string{"gpt-3.5"}}}, allowed: true},
		{name: "a rule for another tier", policy: modelgov.Policy{Organization: modelgov.Layer{Egress: &modelgov.Egress{DefaultAction: "allow", Rules: []modelgov.EgressRule{rule(2, []string{"ollama"}, nil)}}}}, allowed: true},
		{name: "the tier may go anywhere", policy: modelgov.Policy{Agent: modelgov.Layer{Egress: tier1To("*")}}, allowed: true},
		{name: "the company's provider list", policy: modelgov.Policy{Organization: modelgov.Layer{AllowedProviders: []string{"openai"}}}, names: "constraints.allowed_providers"},
		{name: "the use case's provider list", policy: modelgov.Policy{Agent: modelgov.Layer{AllowedProviders: []string{"openai"}}}, names: "policies.allowed_providers"},
		{name: "the company's egress rule", policy: modelgov.Policy{Organization: modelgov.Layer{Egress: tier1To("openai")}}, names: "constraints.egress"},
		{name: "the use case's egress rule", policy: modelgov.Policy{Agent: modelgov.Layer{Egress: tier1To("openai")}}, names: "policies.egress"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dec, err := s.Decide(context.Background(), modelgov.Query{Policy: tt.policy, Destination: entry.For("gpt-4o"), Tier: 1})
			if err != nil {
				t.Fatal(err)
			}
			if dec.Allowed != tt.allowed {
				t.Fatalf("allowed=%t, want %t: %q", dec.Allowed, tt.allowed, dec.Reasons)
			}
			if tt.allowed {
				return
			}
			for _, part := range []string{"provider_not_allowed:", tt.names, why, "gpt-4o"} {
				if !strings.Contains(dec.Message, part) {
					t.Errorf("the refusal %q does not say %q", dec.Message, part)
				}
			}
			if dec.Unresolved != why || !hasReason(dec.Reasons, why) {
				t.Errorf("the record does not keep the missing fact: %+v", dec)
			}
		})
	}
	// A provider type the configuration has no entry for is such an entry.
	if e := s.NativeEntry("anthropic"); e.Unresolved == "" || e.Region != evidence.FlowRegionUnknown {
		t.Errorf("a type without an entry must be unresolved with an unknown region: %+v", e)
	}
}

// What a query states about the destination cannot be replaced by a fact an
// adapter adds, and an Amazon Bedrock profile outside the EU decides the
// region whatever the entry declares.
func TestQuery_InputAndRegion(t *testing.T) {
	q := modelgov.Query{
		Policy:      modelgov.Policy{Organization: modelgov.Layer{BlockedModels: []string{"gpt-4o"}}},
		Destination: modelgov.Entry{Name: "openai", Region: "US"}.For("gpt-4o"),
		Tier:        1,
		Facts: map[string]interface{}{
			"provider": "ollama", "model": "llama3.2", "data_tier": 0, "destination_region": "LOCAL",
			"org_blocked_models": []string{}, "daily_cost": 1.5,
		},
	}
	in := q.Input()
	if in["provider"] != "openai" || in["model"] != "gpt-4o" || in["data_tier"] != 1 || in["destination_region"] != "US" {
		t.Errorf("a fact replaced the destination: %v", in)
	}
	if list, _ := in["org_blocked_models"].([]string); len(list) != 1 {
		t.Errorf("a fact replaced a rule: %v", in["org_blocked_models"])
	}
	if in["daily_cost"] != 1.5 {
		t.Errorf("the adapter's own fact is missing: %v", in)
	}

	// Each layer's tier cap is the layer's to state (#432 review): a native
	// query carries it, and an adapter's fact can neither raise it nor add
	// one the layer does not have.
	zero, one := 0, 1
	capped := modelgov.Query{
		Policy: modelgov.Policy{Organization: modelgov.Layer{MaxDataTier: &zero}, Agent: modelgov.Layer{MaxDataTier: &one}},
		Tier:   1,
		Facts:  map[string]interface{}{"org_max_data_tier": 2, "agent_max_data_tier": 2},
	}.Input()
	if capped["org_max_data_tier"] != 0 || capped["agent_max_data_tier"] != 1 {
		t.Errorf("a fact replaced a tier cap: org %v, use case %v", capped["org_max_data_tier"], capped["agent_max_data_tier"])
	}
	uncapped := modelgov.Query{Tier: 1, Facts: map[string]interface{}{"org_max_data_tier": 0, "agent_max_data_tier": 0}}.Input()
	if _, ok := uncapped["org_max_data_tier"]; ok {
		t.Errorf("a fact set a cap the organization does not have: %v", uncapped)
	}
	if _, ok := uncapped["agent_max_data_tier"]; ok {
		t.Errorf("a fact set a cap the use case does not have: %v", uncapped)
	}
	if !(modelgov.Layer{MaxDataTier: &zero}).Restricts() {
		t.Error("a layer with a tier cap restricts where data goes")
	}

	bedrock := modelgov.Entry{Name: "bedrock", Region: "EU"}
	if d := bedrock.For("us.anthropic.claude-sonnet-4-20250514-v1:0"); d.Region != "US" {
		t.Errorf("a US inference profile is processed in the US, got %s", d.Region)
	}
	if d := bedrock.For("eu.anthropic.claude-sonnet-4-20250514-v1:0"); d.Region != "EU" {
		t.Errorf("an EU inference profile keeps the entry's region, got %s", d.Region)
	}
}

func TestNew_RequiresThePolicy(t *testing.T) {
	if _, err := modelgov.New(nil, modelgov.Company{}); err == nil {
		t.Fatal("a decision without the compiled policy must not be built")
	}
}

// countingEngine counts the evaluations of the compiled policy.
type countingEngine struct {
	modelgov.Engine
	evaluations int
	last        map[string]interface{}
}

func (c *countingEngine) EvaluateGateway(ctx context.Context, input map[string]interface{}) (allowed bool, reasons []string, err error) {
	c.evaluations++
	c.last = input
	return c.Engine.EvaluateGateway(ctx, input)
}

func countedService(t *testing.T) (*modelgov.Service, *countingEngine) {
	t.Helper()
	engine := &countingEngine{Engine: service(t, nil).Engine()}
	s, err := modelgov.New(engine, modelgov.Company{})
	require.NoError(t, err)
	return s, engine
}

// The decision is three stages every adapter goes through (#432 review), and
// Decide is the three in a row: an adapter that does work of its own between
// them gets the outcome Decide gives. The first stage refuses an entry
// without evaluating the policy.
func TestDecision_AdmitEvaluatesNothing(t *testing.T) {
	s, engine := countedService(t)
	euOnly := &modelgov.Egress{DefaultAction: "deny", Rules: []modelgov.EgressRule{rule(1, nil, []string{"EU"})}}
	for name, q := range map[string]modelgov.Query{
		"a provider list": {
			Policy:      modelgov.Policy{Agent: modelgov.Layer{AllowedProviders: []string{"ollama"}}},
			Destination: modelgov.Entry{Name: "openai", Region: "US"}.For("gpt-4o"), Tier: 1,
		},
		"an unresolved entry": {
			Policy:      modelgov.Policy{Organization: modelgov.Layer{Egress: euOnly}},
			Destination: modelgov.Entry{Name: "openai", Region: "US", Unresolved: "two addresses"}.For("gpt-4o"), Tier: 1,
		},
	} {
		refusal, admitted := s.Admit(q)
		require.False(t, admitted, name)
		require.NotEmpty(t, refusal.Message, name)
		whole, err := s.Decide(context.Background(), q)
		require.NoError(t, err, name)
		assert.Equal(t, refusal, whole, "%s: Decide gives the refusal of the first stage", name)
	}
	assert.Zero(t, engine.evaluations, "an entry the first stage refuses is not evaluated")
}

// The second stage evaluates the compiled policy once for a candidate, with
// the facts of the adapter that asks.
func TestDecision_JudgeEvaluatesOnce(t *testing.T) {
	s, engine := countedService(t)
	q := modelgov.Query{
		Policy:      modelgov.Policy{Agent: modelgov.Layer{BlockedModels: []string{"gpt-4o"}}},
		Destination: modelgov.Entry{Name: "openai", Region: "US"}.For("gpt-4o"), Tier: 1,
		Facts: map[string]interface{}{"estimated_cost": 0.5, "provider": "ollama"},
	}
	_, admitted := s.Admit(q)
	require.True(t, admitted, "no list names providers")
	judged, err := s.Judge(context.Background(), q)
	require.NoError(t, err)
	require.False(t, judged.Allowed)
	assert.True(t, strings.HasPrefix(judged.Message, "model_not_allowed"), judged.Message)
	assert.Equal(t, 1, engine.evaluations, "one evaluation for one candidate")
	assert.Equal(t, 0.5, engine.last["estimated_cost"], "the adapter's fact reaches the policy")
	assert.Equal(t, "openai", engine.last["provider"], "and does not replace the query's destination")

	whole, err := s.Decide(context.Background(), q)
	require.NoError(t, err)
	assert.Equal(t, judged, whole)
	assert.Equal(t, 2, engine.evaluations, "Decide evaluates once too")
}

// The third stage says what the record states about egress: the rule that
// allowed a request, the rule that refused it, and nothing for a request
// another rule refused.
func TestDecision_EgressOutcome(t *testing.T) {
	s, _ := countedService(t)
	euOnly := &modelgov.Egress{DefaultAction: "deny", Rules: []modelgov.EgressRule{rule(1, nil, []string{"EU"})}}
	policy := modelgov.Policy{Organization: modelgov.Layer{Egress: euOnly}, Agent: modelgov.Layer{BlockedModels: []string{"gpt-4o-mini"}}}
	us := modelgov.Entry{Name: "openai", Region: "US"}.For("gpt-4o")
	eu := modelgov.Entry{Name: "openai-eu", Region: "EU"}
	q := modelgov.Query{Policy: policy, Destination: us, Tier: 1}

	judged, err := s.Judge(context.Background(), q)
	require.NoError(t, err)
	require.False(t, judged.Allowed)
	refused := policy.EgressOutcome(us, 1, judged.Allowed, judged.Reasons)
	require.NotNil(t, refused, "a refusal by the egress rules is stated")
	assert.Equal(t, modelgov.EgressActionDeny, refused.Decision)
	assert.Equal(t, "openai", refused.Provider)
	assert.Equal(t, "US", refused.Region)
	whole, err := s.Decide(context.Background(), q)
	require.NoError(t, err)
	assert.Equal(t, refused, whole.Egress, "Decide states what the third stage states")

	allowed := policy.EgressOutcome(eu.For("gpt-4o"), 1, true, nil)
	require.NotNil(t, allowed, "an allowed request states the rule that allowed it")
	assert.Equal(t, modelgov.EgressActionAllow, allowed.Decision)
	assert.Nil(t, policy.EgressOutcome(eu.For("gpt-4o-mini"), 1, false, []string{"model_not_allowed: gpt-4o-mini is blocked"}),
		"a refusal by a model list states no egress outcome")
	assert.Nil(t, (&modelgov.Policy{}).EgressOutcome(us, 1, true, nil), "no egress rules, no egress outcome")
}
