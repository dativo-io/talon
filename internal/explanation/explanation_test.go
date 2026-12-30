package explanation

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestExplanation_BuildFromFactsDeterministicAndSorted(t *testing.T) {
	facts := []Fact{
		{Code: CodePolicyDeniedTool, Decision: DecisionDeny, Stage: "tools", Trigger: "z", PolicyRef: "p1", VersionIdentity: "v1"},
		{Code: CodePolicyDeniedCost, Decision: DecisionDeny, Stage: "policy_evaluation", Trigger: "a", PolicyRef: "p1", VersionIdentity: "v1"},
		{Code: CodePolicyDeniedCost, Decision: DecisionDeny, Stage: "policy_evaluation", Trigger: "a", PolicyRef: "p1", VersionIdentity: "v1"}, // duplicate
	}
	gotA := BuildFromFacts(facts)
	gotB := BuildFromFacts([]Fact{facts[2], facts[0], facts[1]})

	assert.Equal(t, gotA, gotB)
	assert.Len(t, gotA, 2)
	assert.Equal(t, CodePolicyDeniedCost, gotA[0].Code)
	assert.Equal(t, "policy_evaluation", gotA[0].Stage)
}

func TestExplanation_BuildLegacyFacts_GatewayModelAllowlist(t *testing.T) {
	facts := BuildLegacyFacts(false, "deny", []string{"Model gpt-4o not in caller allowlist"}, StagePolicyEvaluation, "", "")
	items := BuildFromFacts(facts)

	assert.Len(t, items, 1)
	assert.Equal(t, CodePolicyDeniedRouting, items[0].Code)
	assert.Equal(t, "Model gpt-4o not in caller allowlist", items[0].Trigger)
	assert.NotEmpty(t, items[0].Fix)
}

// TestExplanation_ARetentionRefusalIsAnEgressDenialOfItsOwn (#766): the data
// tier has no part in it, so neither the sentence nor the fix of the other
// egress denials is true of it.
func TestExplanation_ARetentionRefusalIsAnEgressDenialOfItsOwn(t *testing.T) {
	reason := "egress_provider_retention_disallowed: provider anthropic-30d is declared to keep data for 30 days, and the organization policy allows at most 0 days"
	items := BuildFromFacts(BuildLegacyFacts(false, "deny", []string{reason}, StagePolicyEvaluation, "", ""))
	if len(items) != 1 || items[0].Code != CodePolicyDeniedEgress {
		t.Fatalf("want one %s item, got %+v", CodePolicyDeniedEgress, items)
	}
	if items[0].Trigger != reason {
		t.Fatalf("trigger = %q, want the recorded reason", items[0].Trigger)
	}
	if strings.Contains(items[0].Reason, "data classification") || !strings.Contains(items[0].Reason, "retention") {
		t.Fatalf("reason = %q, want it to speak of the declared retention", items[0].Reason)
	}
	if strings.Contains(items[0].Fix, "data tier") || !strings.Contains(items[0].Fix, "provider_retention_days") {
		t.Fatalf("fix = %q, want it to name the declaration and the limit", items[0].Fix)
	}
	tier := BuildFromFacts(BuildLegacyFacts(false, "deny", []string{"egress_tier_destination_disallowed: tier 2 data may not egress to provider openai (region US)"}, StagePolicyEvaluation, "", ""))
	if len(tier) != 1 || tier[0].Fix != FixFor(CodePolicyDeniedEgress) || tier[0].Reason != ReasonText(CodePolicyDeniedEgress) {
		t.Fatalf("a tier refusal keeps the category's sentence and fix, got %+v", tier)
	}
}

// TestExplanation_AMissingPriceIsACostDenialWithItsOwnFix (#760): raising a
// limit, the fix of every other cost denial, does not help when the model has
// no price.
func TestExplanation_AMissingPriceIsACostDenialWithItsOwnFix(t *testing.T) {
	items := BuildFromFacts(BuildLegacyFacts(false, "deny", []string{`pricing_unavailable: model "gpt-9" on provider "openai" has no price`}, StagePolicyEvaluation, "", ""))
	if len(items) != 1 || items[0].Code != CodePolicyDeniedCost {
		t.Fatalf("want one %s item, got %+v", CodePolicyDeniedCost, items)
	}
	if want := "Give the model a price: talon doctor names the price list and what to change in it. Then restart talon serve."; items[0].Fix != want {
		t.Fatalf("fix = %q, want %q", items[0].Fix, want)
	}
	capDenial := BuildFromFacts(BuildLegacyFacts(false, "deny", []string{"budget_exceeded: daily cost limit"}, StagePolicyEvaluation, "", ""))
	if len(capDenial) != 1 || capDenial[0].Fix != FixFor(CodePolicyDeniedCost) {
		t.Fatalf("a cap denial keeps the category's fix, got %+v", capDenial)
	}
}

// TestExplanation_ANameIsNotAReason: the machine code a reason starts with
// decides what it is, before the words in it are looked at. A model may have
// any name. Reasons without a code are read as before.
func TestExplanation_ANameIsNotAReason(t *testing.T) {
	for reason, code := range map[string]string{
		`pricing_unavailable: model "acme-block_on_pii-1" on provider "openai" has no price`:   CodePolicyDeniedCost,
		`pricing_unavailable: model "gpt-9" on provider "output contains pii" has no price`:    CodePolicyDeniedCost,
		`pricing unavailable: model "gpt-4o" has no pricing table entry for provider "openai"`: CodeLegacyReasonUnmigrated,
		"Input contains PII (policy: block_on_pii)":                                            CodePolicyDeniedPIIInput,
		"input contains pii: pricing_unavailable: is what the text says":                       CodePolicyDeniedPIIInput,
		"budget_exceeded: daily cost limit":                                                    CodePolicyDeniedCost,
	} {
		items := BuildFromFacts(BuildLegacyFacts(false, "deny", []string{reason}, StagePolicyEvaluation, "", ""))
		assert.Len(t, items, 1)
		assert.Equal(t, code, items[0].Code, reason)
	}
}

func TestExplanation_BuildLegacyFacts_GatewayEgress(t *testing.T) {
	tests := []struct {
		name   string
		reason string
	}{
		{
			name:   "tier_destination_disallowed",
			reason: "egress_tier_destination_disallowed: tier 2 data may not egress to provider openai (region US)",
		},
		{
			name:   "destination_disallowed_default_deny",
			reason: "egress_destination_disallowed: no egress rule permits provider openai for tier 1",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			facts := BuildLegacyFacts(false, "deny", []string{tt.reason}, StagePolicyEvaluation, "", "")
			items := BuildFromFacts(facts)

			assert.Len(t, items, 1)
			assert.Equal(t, CodePolicyDeniedEgress, items[0].Code)
			assert.Equal(t, DecisionDeny, items[0].Decision)
			assert.Equal(t, tt.reason, items[0].Trigger)
			assert.Equal(t, "Request blocked because the destination is not allowed for this data classification.", items[0].Reason)
			assert.NotEmpty(t, items[0].Fix)
		})
	}
}

func TestExplanation_BuildLegacyFactsSortsReasonInput(t *testing.T) {
	reasons := []string{
		"routing policy returned no results (fail-closed)",
		"Input contains PII (policy: block_on_pii)",
	}
	facts := BuildLegacyFacts(false, "deny", reasons, "policy_evaluation", "policy:v1", "v1")
	items := BuildFromFacts(facts)

	assert.Len(t, items, 2)
	assert.Equal(t, CodePolicyDeniedPIIInput, items[0].Code)
	assert.Equal(t, CodePolicyDeniedRouting, items[1].Code)
}

func TestExplanation_NormalizesTriggerTokenLists(t *testing.T) {
	items := BuildFromFacts([]Fact{{
		Code:     CodePolicyDeniedPIIInput,
		Decision: DecisionDeny,
		Stage:    "policy_evaluation",
		Trigger:  "EMAIL,IBAN,EMAIL",
	}})
	requireLen := 1
	assert.Len(t, items, requireLen)
	assert.Equal(t, "EMAIL,IBAN", items[0].Trigger)
}

func TestExplanation_PolicyRef(t *testing.T) {
	assert.Equal(t, "", PolicyRef(""))
	assert.Equal(t, "policy:1.0.0:sha256:abc", PolicyRef("1.0.0:sha256:abc"))
}

func TestExplanation_NormalizesTriggerTokenListsWithWhitespace(t *testing.T) {
	items := BuildFromFacts([]Fact{{
		Code:     CodePolicyDeniedPIIInput,
		Decision: DecisionDeny,
		Stage:    StagePolicyEvaluation,
		Trigger:  "EMAIL, PHONE, EMAIL",
	}})
	assert.Len(t, items, 1)
	assert.Equal(t, "EMAIL,PHONE", items[0].Trigger)
}

func TestExplanation_PreservesSentenceLikeTriggerWithComma(t *testing.T) {
	trigger := "contains comma, but is sentence"
	items := BuildFromFacts([]Fact{{
		Code:     CodePolicyDenied,
		Decision: DecisionDeny,
		Stage:    StagePolicyEvaluation,
		Trigger:  trigger,
	}})
	assert.Len(t, items, 1)
	assert.Equal(t, trigger, items[0].Trigger)
}

func TestExplanation_StageCanonicalizationAndWhitelist(t *testing.T) {
	items := BuildFromFacts([]Fact{{
		Code:     CodePolicyDeniedPIIOutput,
		Decision: DecisionDeny,
		Stage:    "output_scan",
		Trigger:  "EMAIL",
	}})
	assert.Len(t, items, 1)
	assert.Equal(t, StageOutputValidation, items[0].Stage)
	assert.True(t, IsKnownStage(items[0].Stage))
	assert.True(t, IsKnownStage(StagePolicyEvaluation))
	assert.True(t, IsKnownStage(StageToolExecution))
	assert.True(t, IsKnownStage(StagePreExecution))
	assert.True(t, IsKnownStage(StageExecution))
	assert.False(t, IsKnownStage("unknown_stage"))
}

// #476: response PII that was delivered (warn) or redacted before release
// has its own codes; only a withheld response is a denial. The
// output-validation stage sorts first, so these become the primary item.
func TestExplanation_OutputPIIDispositionCodes(t *testing.T) {
	for _, tc := range []struct {
		code, decision string
	}{
		{CodePolicyObservedPIIOutput, DecisionAllow},
		{CodePolicyRedactedPIIOutput, DecisionModify},
		{CodePolicyDeniedPIIOutput, DecisionDeny},
	} {
		items := BuildFromFacts([]Fact{
			{Code: CodePolicyAllowed, Decision: DecisionAllow, Stage: StagePolicyEvaluation},
			{Code: tc.code, Decision: tc.decision, Stage: StageOutputValidation, Trigger: "email"},
		})
		primary, ok := Primary(items)
		assert.True(t, ok)
		assert.Equal(t, tc.code, primary.Code)
		assert.Equal(t, tc.decision, primary.Decision)
		assert.NotEmpty(t, primary.Reason)
		assert.Equal(t, ReasonText(tc.code), primary.Reason)
	}
	assert.NotContains(t, ReasonText(CodePolicyObservedPIIOutput), "blocked")
	// Timing-neutral: the same code explains a streamed (post-delivery) and a
	// non-streaming (pre-write) warn; timing lives in response_scan.enforcement.
	assert.Equal(t, "Response PII observed; the response was not modified.", ReasonText(CodePolicyObservedPIIOutput))
	assert.NotContains(t, ReasonText(CodePolicyObservedPIIOutput), "after delivery")
	assert.NotEmpty(t, FixFor(CodePolicyObservedPIIOutput))
	assert.Empty(t, ReasonText("NOPE"))
}
