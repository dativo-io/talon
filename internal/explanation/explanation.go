package explanation

import (
	"regexp"
	"sort"
	"strings"
)

const (
	CodePolicyAllowed         = "POLICY_ALLOWED"
	CodePolicyDenied          = "POLICY_DENIED"
	CodePolicyDeniedPIIInput  = "POLICY_DENIED_PII_INPUT"
	CodePolicyDeniedPIIOutput = "POLICY_DENIED_PII_OUTPUT"
	// CodePolicyObservedPIIOutput: response PII was detected under warn and
	// the response was delivered unchanged — an observation, never a denial
	// (#476). The wording is timing-neutral on purpose: whether the scan ran
	// after delivery (streamed) or before the write (non-streaming) is a
	// signed fact in classification.response_scan.enforcement, not in the
	// generic explanation.
	CodePolicyObservedPIIOutput = "POLICY_OBSERVED_PII_OUTPUT"
	// CodePolicyRedactedPIIOutput: response PII was redacted before release.
	CodePolicyRedactedPIIOutput = "POLICY_REDACTED_PII_OUTPUT"
	CodePolicyDeniedCost        = "POLICY_DENIED_COST"
	CodePolicyDeniedEgress      = "POLICY_DENIED_EGRESS"
	CodePolicyDeniedRouting     = "POLICY_DENIED_ROUTING"
	CodePolicyDeniedTool        = "POLICY_DENIED_TOOL"
	CodePolicyDeniedHook        = "POLICY_DENIED_HOOK"
	CodePolicyDeniedCircuit     = "POLICY_DENIED_CIRCUIT_BREAKER"
	CodePolicyDeniedEarlyTerm   = "POLICY_DENIED_EARLY_TERMINATION"
	CodePolicyModified          = "POLICY_MODIFIED"
	CodePolicyFiltered          = "POLICY_FILTERED"
	CodeExecutionFailed         = "EXECUTION_FAILED"
	// CodeExecutionOutcomeUnknown: the request may have reached its
	// destination and no trustworthy outcome exists (transport failure after
	// hand-off, an unreadable or unsupported answer). It is neither a
	// failure nor a success; automatic retry is blocked (#372).
	CodeExecutionOutcomeUnknown = "EXECUTION_OUTCOME_UNKNOWN"
	CodeLegacyReasonUnmigrated  = "LEGACY_REASON_UNMIGRATED"

	CodeGraphRunAllowed         = "GRAPH_RUN_ALLOWED"
	CodeGraphIterationLimitDeny = "GRAPH_ITERATION_LIMIT_DENY"
	CodeGraphCostLimitDeny      = "GRAPH_COST_LIMIT_DENY"
	CodeGraphRetryLimitDeny     = "GRAPH_RETRY_LIMIT_DENY"
	CodeGraphToolDeny           = "GRAPH_TOOL_DENY"
)

const (
	DecisionAllow   = "allow"
	DecisionDeny    = "deny"
	DecisionModify  = "modify"
	DecisionFilter  = "filter"
	DecisionFailure = "failure"
	// DecisionUnknown: the effect may or may not have happened.
	DecisionUnknown = "unknown"
)

// Fact is the source-of-truth structured explanation fact.
type Fact struct {
	Code            string
	Decision        string
	Stage           string
	Trigger         string
	Fix             string
	PolicyRef       string
	VersionIdentity string
}

// Item is the deterministic, human-readable explanation payload.
type Item struct {
	Code            string `json:"code"`
	Decision        string `json:"decision"`
	Stage           string `json:"stage"`
	Reason          string `json:"reason"`
	Trigger         string `json:"trigger,omitempty"`
	Fix             string `json:"fix,omitempty"`
	PolicyRef       string `json:"policy_ref,omitempty"`
	VersionIdentity string `json:"version_identity,omitempty"`
}

// BuildFromFacts renders deterministic explanation items from structured facts.
func BuildFromFacts(facts []Fact) []Item {
	if len(facts) == 0 {
		return nil
	}

	normalized := normalizeFacts(facts)
	dedup := make(map[string]Item, len(normalized))
	for i := range normalized {
		f := normalized[i]
		item := Item{
			Code:            f.Code,
			Decision:        f.Decision,
			Stage:           f.Stage,
			Reason:          renderReason(f),
			Trigger:         f.Trigger,
			Fix:             f.Fix,
			PolicyRef:       f.PolicyRef,
			VersionIdentity: f.VersionIdentity,
		}
		key := item.Code + "|" + item.Decision + "|" + item.Stage + "|" + item.Trigger + "|" + item.PolicyRef + "|" + item.VersionIdentity + "|" + item.Reason + "|" + item.Fix
		dedup[key] = item
	}

	out := make([]Item, 0, len(dedup))
	for key := range dedup {
		out = append(out, dedup[key])
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Stage != out[j].Stage {
			return out[i].Stage < out[j].Stage
		}
		if out[i].Code != out[j].Code {
			return out[i].Code < out[j].Code
		}
		if out[i].Trigger != out[j].Trigger {
			return out[i].Trigger < out[j].Trigger
		}
		if out[i].PolicyRef != out[j].PolicyRef {
			return out[i].PolicyRef < out[j].PolicyRef
		}
		return out[i].VersionIdentity < out[j].VersionIdentity
	})
	return out
}

// Primary returns the stable primary explanation item.
func Primary(items []Item) (Item, bool) {
	if len(items) == 0 {
		return Item{}, false
	}
	return items[0], true
}

// BuildLegacyFacts is a compatibility bridge that maps free-text reasons[] to facts.
func BuildLegacyFacts(allowed bool, action string, reasons []string, stage string, policyRef string, versionIdentity string) []Fact {
	stage = normalizeStage(stage)
	decision := decisionFromAction(allowed, action)
	base := Fact{
		Decision:        decision,
		Stage:           stage,
		PolicyRef:       policyRef,
		VersionIdentity: versionIdentity,
	}

	if len(reasons) == 0 {
		base.Code = defaultCodeForDecision(decision)
		base.Fix = defaultFix(base.Code)
		return []Fact{base}
	}

	sortedReasons := append([]string(nil), reasons...)
	sort.Strings(sortedReasons)
	out := make([]Fact, 0, len(sortedReasons))
	for i := range sortedReasons {
		r := strings.TrimSpace(sortedReasons[i])
		if r == "" {
			continue
		}
		f := base
		f.Code = codeFromReason(r, decision)
		f.Trigger = r
		f.Fix = fixForReason(r, f.Code)
		out = append(out, f)
	}
	if len(out) == 0 {
		base.Code = defaultCodeForDecision(decision)
		base.Fix = defaultFix(base.Code)
		return []Fact{base}
	}
	return out
}

func normalizeFacts(facts []Fact) []Fact {
	out := make([]Fact, 0, len(facts))
	for i := range facts {
		f := facts[i]
		f.Code = strings.TrimSpace(f.Code)
		f.Decision = strings.TrimSpace(f.Decision)
		f.Stage = normalizeStage(f.Stage)
		f.Trigger = normalizeTrigger(f.Trigger)
		f.Fix = strings.TrimSpace(f.Fix)
		f.PolicyRef = strings.TrimSpace(f.PolicyRef)
		f.VersionIdentity = strings.TrimSpace(f.VersionIdentity)

		if f.Decision == "" {
			f.Decision = decisionFromCode(f.Code)
		}
		if f.Code == "" {
			f.Code = defaultCodeForDecision(f.Decision)
		}
		if f.Fix == "" {
			f.Fix = defaultFix(f.Code)
		}
		out = append(out, f)
	}
	return out
}

var triggerTokenPattern = regexp.MustCompile(`^[a-zA-Z0-9_.:-]+$`)

func normalizeTrigger(trigger string) string {
	t := strings.TrimSpace(trigger)
	if t == "" || !strings.Contains(t, ",") {
		return t
	}
	parts := strings.Split(t, ",")
	tokens := make([]string, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for i := range parts {
		p := strings.TrimSpace(parts[i])
		if p == "" {
			continue
		}
		// Preserve free-form sentences; normalize only token lists.
		if !triggerTokenPattern.MatchString(p) {
			return t
		}
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		tokens = append(tokens, p)
	}
	sort.Strings(tokens)
	return strings.Join(tokens, ",")
}

// PolicyRef returns the canonical policy reference token used in explanations.
func PolicyRef(versionIdentity string) string {
	v := strings.TrimSpace(versionIdentity)
	if v == "" {
		return ""
	}
	return "policy:" + v
}

var reasonByCode = map[string]string{
	CodePolicyAllowed:           "Request allowed by policy.",
	CodePolicyDenied:            "Request blocked by policy.",
	CodePolicyDeniedPIIInput:    "Request blocked because input PII was detected.",
	CodePolicyDeniedPIIOutput:   "Request blocked because output PII was detected.",
	CodePolicyObservedPIIOutput: "Response PII observed; the response was not modified.",
	CodePolicyRedactedPIIOutput: "Response PII was redacted before release.",
	CodePolicyDeniedCost:        "Request blocked by cost policy limits.",
	CodePolicyDeniedEgress:      "Request blocked because the destination is not allowed for this data classification.",
	CodePolicyDeniedRouting:     "Request blocked by model routing policy.",
	CodePolicyDeniedTool:        "Request blocked by tool access policy.",
	CodePolicyDeniedHook:        "Request blocked by a governance hook.",
	CodePolicyDeniedCircuit:     "Request blocked because the circuit breaker is open.",
	CodePolicyDeniedEarlyTerm:   "Request terminated early by governance controls.",
	CodePolicyModified:          "Request was modified by policy before execution.",
	CodePolicyFiltered:          "Request output was filtered by policy.",
	CodeExecutionFailed:         "Request failed during execution.",
	CodeExecutionOutcomeUnknown: "Request outcome is unknown: it may have reached the destination and no trustworthy result exists.",
	CodeGraphRunAllowed:         "Graph run completed within governance limits.",
	CodeGraphIterationLimitDeny: "Graph step denied: iteration limit exceeded.",
	CodeGraphCostLimitDeny:      "Graph step denied: cost limit exceeded.",
	CodeGraphRetryLimitDeny:     "Graph retry denied: retry limit exceeded for node.",
	CodeGraphToolDeny:           "Graph tool call denied: tool not in allowlist.",
}

func renderReason(f Fact) string {
	if f.Code == CodePolicyDeniedEgress && hasRetentionCode(f.Trigger) {
		return "Request blocked because the retention period declared for the provider entry is not within the limit."
	}
	if r, ok := reasonByCode[f.Code]; ok {
		return r
	}
	return "Request processed with legacy policy explanation mapping."
}

func normalizeStage(stage string) string {
	return CanonicalStage(stage)
}

func decisionFromCode(code string) string {
	switch code {
	case CodePolicyAllowed, CodeGraphRunAllowed:
		return DecisionAllow
	case CodePolicyModified:
		return DecisionModify
	case CodePolicyFiltered:
		return DecisionFilter
	case CodeExecutionFailed:
		return DecisionFailure
	case CodeExecutionOutcomeUnknown:
		return DecisionUnknown
	default:
		return DecisionDeny
	}
}

func defaultCodeForDecision(decision string) string {
	switch decision {
	case DecisionAllow:
		return CodePolicyAllowed
	case DecisionModify:
		return CodePolicyModified
	case DecisionFilter:
		return CodePolicyFiltered
	case DecisionFailure:
		return CodeExecutionFailed
	case DecisionUnknown:
		return CodeExecutionOutcomeUnknown
	default:
		return CodePolicyDenied
	}
}

func decisionFromAction(allowed bool, action string) string {
	if allowed {
		return DecisionAllow
	}
	a := strings.ToLower(strings.TrimSpace(action))
	switch {
	case strings.Contains(a, "modify"):
		return DecisionModify
	case strings.Contains(a, "filter"):
		return DecisionFilter
	case strings.Contains(a, "fail"), strings.Contains(a, "error"):
		return DecisionFailure
	default:
		return DecisionDeny
	}
}

func codeFromReason(reason string, decision string) string {
	// A reason that starts with its machine code is that code. The rest names a
	// model or a provider, whose name is not a marker of anything.
	if hasPricingCode(reason) {
		return CodePolicyDeniedCost
	}
	r := strings.ToLower(strings.TrimSpace(reason))
	for i := range reasonRules {
		rule := reasonRules[i]
		if containsAny(r, rule.markers...) {
			return rule.code
		}
	}
	if decision == DecisionAllow {
		return CodePolicyAllowed
	}
	return CodeLegacyReasonUnmigrated
}

type reasonRule struct {
	markers []string
	code    string
}

var reasonRules = []reasonRule{
	{markers: []string{"input contains pii", "block_on_pii", "pii block", "input pii"}, code: CodePolicyDeniedPIIInput},
	{markers: []string{"output contains pii", "block_on_output_pii"}, code: CodePolicyDeniedPIIOutput},
	{markers: []string{"cost", "budget", pricingUnavailable}, code: CodePolicyDeniedCost},
	{markers: []string{"egress"}, code: CodePolicyDeniedEgress},
	{markers: []string{
		"routing",
		"provider not allowed",
		"not in agent allowlist",
		"not in organization allowlist",
		"is blocked for this agent",
		"models are blocked for this agent",
		"blocked by organization policy",
		"not allowed for provider",
		"blocked for this provider",
		"model_required_for_policy_evaluation",
		"exceeds agent restriction",
		"exceeds organization restriction",
		// Legacy caller-model reason strings (#266 cutover): kept so
		// explanations of PRE-cutover evidence records still classify.
		"not in caller allowlist",
		"is blocked for this caller",
		"exceeds caller restriction",
	}, code: CodePolicyDeniedRouting},
	{markers: []string{"tool", "forbidden", "row_count_exceeded", "dry_run_required", "admin_operation_requires_allow", "policy_rule_denied"}, code: CodePolicyDeniedTool},
	{markers: []string{"hook"}, code: CodePolicyDeniedHook},
	{markers: []string{"circuit_breaker", "circuit breaker"}, code: CodePolicyDeniedCircuit},
	{markers: []string{"early_termination"}, code: CodePolicyDeniedEarlyTerm},
	{markers: []string{"output_pii_redacted", "output pii"}, code: CodePolicyFiltered},
	{markers: []string{"policy evaluation error", "retrieval error", "eval error"}, code: CodeExecutionFailed},
	{markers: []string{"max_iterations"}, code: CodeGraphIterationLimitDeny},
	{markers: []string{"max_cost_per_run"}, code: CodeGraphCostLimitDeny},
	{markers: []string{"max_retries_per_node"}, code: CodeGraphRetryLimitDeny},
}

func containsAny(input string, markers ...string) bool {
	for i := range markers {
		if strings.Contains(input, markers[i]) {
			return true
		}
	}
	return false
}

// ReasonText returns the canonical human-readable reason for a code ("" when
// the code is unknown).
func ReasonText(code string) string {
	return reasonByCode[code]
}

// FixFor returns the canonical suggested fix for a code ("" when none).
func FixFor(code string) string {
	return defaultFix(code)
}

// pricingUnavailable is the machine code (govcode.PricingUnavailable) of a
// refusal that is a cost denial with a remedy of its own: no limit is too low,
// a price is missing (#760).
const pricingUnavailable = "pricing_unavailable"

func hasPricingCode(reason string) bool { return strings.HasPrefix(reason, pricingUnavailable+":") }

// retentionDisallowed is the machine code
// (govcode.EgressProviderRetentionDisallowed) of an egress refusal that the
// data tier has no part in: the retention period the operator declared for
// the provider entry is longer than a limit, or none is declared (#766).
const retentionDisallowed = "egress_provider_retention_disallowed"

func hasRetentionCode(reason string) bool {
	return strings.HasPrefix(reason, retentionDisallowed+":")
}

// fixForReason is the suggested fix of a recorded reason: its category's,
// unless the machine code the reason starts with has a more precise one.
func fixForReason(reason, code string) string {
	if hasPricingCode(reason) {
		return "Give the model a price: talon doctor names the price list and what to change in it. Then restart talon serve."
	}
	if hasRetentionCode(reason) {
		return "Send the request to a provider entry declared to keep data no longer than the limit, or correct provider_retention_days of the entry or max_provider_retention_days of the layer the reason names."
	}
	return defaultFix(code)
}

func defaultFix(code string) string {
	switch code {
	case CodePolicyDeniedPIIInput, CodePolicyDeniedPIIOutput:
		return "Remove or mask sensitive data before retrying the request."
	case CodePolicyObservedPIIOutput:
		return "Review downstream exposure of the delivered response; set response_pii_action to redact or block to prevent delivery."
	case CodePolicyDeniedCost:
		return "Reduce expected token usage or increase cost limits in policy."
	case CodePolicyDeniedEgress:
		return "Route the request to a destination allowed for this data tier, or update the gateway egress rules."
	case CodePolicyDeniedRouting:
		return "Select a model/provider allowed by routing policy and data tier."
	case CodePolicyDeniedTool:
		return "Use an allowed tool or update tool policy allowlist."
	case CodePolicyDeniedHook:
		return "Review hook configuration and approval requirements."
	case CodePolicyDeniedCircuit:
		return "Wait for cooldown or resolve repeated denials before retrying."
	case CodeExecutionFailed:
		return "Inspect execution error details and retry when the dependency is healthy."
	case CodeExecutionOutcomeUnknown:
		return "Do not retry automatically; reconcile the destination's actual state before any new attempt."
	case CodeGraphIterationLimitDeny:
		return "Increase max_iterations in resource_limits or reduce graph steps."
	case CodeGraphCostLimitDeny:
		return "Increase max_cost_per_run in resource_limits or optimize step costs."
	case CodeGraphRetryLimitDeny:
		return "Increase max_retries_per_node or fix the underlying node failure."
	case CodeGraphToolDeny:
		return "Add the tool to capabilities.allowed_tools in policy."
	default:
		return ""
	}
}
