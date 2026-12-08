package evidence

import (
	"sort"
	"strings"
)

// RecordClass buckets an evidence record by its invocation_type so traffic and
// health queries have ONE source of truth for "what counts as a request"
// (#270). Before this, invocation_type was a free-form string and every query
// that wanted to exclude lifecycle/config rows would have to hand-roll its own
// NOT IN list; that drifts. New lifecycle/config/tool invocation types register
// in nonRequestClass below and every request-class query picks up the exclusion
// automatically.
type RecordClass string

const (
	// ClassRequest is a top-level request that produced a policy decision and
	// (usually) a model completion — the actual traffic unit. This is the
	// default: an unknown or empty invocation_type is treated as a request so a
	// forgotten registration over-counts visibly rather than silently dropping
	// real traffic.
	ClassRequest RecordClass = "request"
	// ClassProviderAttempt is a per-provider sub-record of one request (failover
	// attempts, token counts). Counting these as requests would multiply a
	// single user request into several — excluded from traffic.
	ClassProviderAttempt RecordClass = "provider_attempt"
	// ClassOperatorEvent is an operator/control action (enable/disable, mode
	// change, plan review/dispatch, control-plane ops) — not agent traffic.
	ClassOperatorEvent RecordClass = "operator_event"
	// ClassConfigEvent is a configuration lifecycle record (reload activation /
	// rejection) — not agent traffic.
	ClassConfigEvent RecordClass = "config_event"
	// ClassToolEvent is a tool/cache maintenance record (cache eviction /
	// erasure) — not agent traffic.
	ClassToolEvent RecordClass = "tool_event"
	// ClassExternalEvent is a containment fact an external runtime produced
	// and Talon imported (#482): never a Talon decision, never traffic.
	ClassExternalEvent RecordClass = "external_event"
	// ClassActionEvent is one governed-action lifecycle transition (#458):
	// authorization/attempt state, never LLM request traffic.
	ClassActionEvent RecordClass = "action_event"
)

// nonRequestClass is the closed registry of invocation types that are NOT
// request-class. Everything absent here classifies as ClassRequest. Keep this
// aligned with the invocation_type literals written across the codebase
// (gateway/agent failover, cmd lifecycle, agentcatalog reload, cache events).
var nonRequestClass = map[string]RecordClass{
	// Provider sub-attempts of a single request.
	"gateway_failover_attempt":         ClassProviderAttempt,
	"llm_failover_attempt":             ClassProviderAttempt,
	"llm_failover_decision":            ClassProviderAttempt,
	"gateway_count_tokens":             ClassProviderAttempt,
	InvocationTypeExternalRuntimeEvent: ClassExternalEvent,
	InvocationTypeActionLifecycle:      ClassActionEvent,

	// LEGACY (#442): written by the removed MCP proxy shadow/passthrough
	// postures; historical rows must keep this class so old traffic counts do
	// not change. No current writer emits it.
	"proxy_shadow_violation": ClassProviderAttempt,

	// Operator / control-plane actions.
	"agent_enabled":        ClassOperatorEvent,
	"agent_disabled":       ClassOperatorEvent,
	"mode_change":          ClassOperatorEvent, // LEGACY (#442): written by the removed `talon enforce`; kept for historical rows
	"plan_review":          ClassOperatorEvent,
	"plan_dispatch":        ClassOperatorEvent,
	"plan_dispatch_manual": ClassOperatorEvent,
	"control_plane":        ClassOperatorEvent,
	// Budget warning-threshold crossing (#144): a control-plane fact recorded
	// once per crossing during some triggering request — counting it as a
	// request would double that request in traffic queries.
	"budget_threshold": ClassOperatorEvent,

	// `talon backup resume` ended a recovery hold after a restore (#465).
	InvocationTypeRecoveryResumed: ClassOperatorEvent,

	// Configuration lifecycle.
	InvocationTypeConfigReload:     ClassConfigEvent,
	InvocationTypePricingActivated: ClassConfigEvent,

	// Tool / cache maintenance.
	CacheEventEviction:      ClassToolEvent,
	CacheEventErasureTenant: ClassToolEvent,
	CacheEventErasureUser:   ClassToolEvent,

	// `talon agents add` (#472): intent before the agent file appears, the
	// completed registration, and a terminal record when it is undone.
	InvocationTypeRegistrationIntent:     ClassOperatorEvent,
	InvocationTypeRegistered:             ClassOperatorEvent,
	InvocationTypeRegistrationRolledBack: ClassOperatorEvent,
}

// Lifecycle record types of a use-case registration (`talon agents add`).
// They are named here because the store has fixed-text statements over them
// (UnresolvedRegistrationIntents and its partial index).
const (
	InvocationTypeRegistrationIntent     = "agent_registration_intent"
	InvocationTypeRegistered             = "agent_registered"
	InvocationTypeRegistrationRolledBack = "agent_registration_rolled_back"
)

// toolActionType is the closed registry of request-class invocation types that
// are intercepted tool actions rather than LLM traffic units: MCP calls Talon
// proxied or served, with their terminal outcome. Session summaries (#271)
// split these out of the request count so "9 requests, 3 tool calls" reads
// truthfully. Registered here, next to nonRequestClass, so a new tool-shaped
// invocation type is classified in one place.
var toolActionType = map[string]struct{}{
	"proxy_tool_call":       {}, // proxied MCP tools/call, allowed and forwarded
	"proxy_tool_blocked":    {}, // proxied MCP tools/call, denied by policy
	"proxy_upstream_error":  {}, // proxied MCP tools/call, upstream failed (#357)
	"proxy_method_rejected": {}, // ungoverned MCP method rejected fail-closed (#356)
	"mcp":                   {}, // Talon MCP server tools/call
}

// RecordClassOf returns the class of an invocation type. Unknown/empty →
// ClassRequest by design (see ClassRequest).
func RecordClassOf(invocationType string) RecordClass {
	if c, ok := nonRequestClass[invocationType]; ok {
		return c
	}
	return ClassRequest
}

// IsToolActionType reports whether a request-class invocation type is an
// intercepted tool action (MCP call) rather than an LLM request.
func IsToolActionType(invocationType string) bool {
	_, ok := toolActionType[invocationType]
	return ok
}

// IsRequestClass reports whether an invocation type counts as request traffic.
func IsRequestClass(invocationType string) bool {
	return RecordClassOf(invocationType) == ClassRequest
}

// nonRequestTypesSorted returns the non-request invocation types in a stable
// order so the generated SQL predicate is deterministic (testable, cache-
// friendly).
func nonRequestTypesSorted() []string {
	out := make([]string, 0, len(nonRequestClass))
	for k := range nonRequestClass {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// RequestClassSQLPredicate returns a SQL boolean expression over the given
// invocation_type column that selects request-class rows. It is generated from
// nonRequestClass, so request-class queries never hand-roll a NOT IN list — the
// registry above is the single point of change (#270). A NULL invocation_type
// is treated as request-class (SQL NOT IN is NULL-unfriendly, so it is guarded
// explicitly). The values are internal constants, never user input, so inlining
// them is safe.
func RequestClassSQLPredicate(column string) string {
	types := nonRequestTypesSorted()
	quoted := make([]string, len(types))
	for i, t := range types {
		quoted[i] = "'" + strings.ReplaceAll(t, "'", "''") + "'"
	}
	return "(" + column + " IS NULL OR " + column + " NOT IN (" + strings.Join(quoted, ", ") + "))"
}

// SpendSQLPredicate selects the records a spend view (per model, per
// provider, token and estimate counts) must include: request-class records,
// and provider attempts that carry a charge. Since #643 a failed attempt the
// provider may have processed records its own estimate, which the total
// spend and the budgets already count; without it here the breakdowns would
// not add up to the total and that estimate would not be counted as one.
// costSQL is the record's cost expression.
func SpendSQLPredicate(column, costSQL string) string {
	var attempts []string
	for _, t := range nonRequestTypesSorted() {
		if nonRequestClass[t] == ClassProviderAttempt {
			attempts = append(attempts, "'"+strings.ReplaceAll(t, "'", "''")+"'")
		}
	}
	return "(" + RequestClassSQLPredicate(column) + " OR (" + column + " IN (" + strings.Join(attempts, ", ") + ") AND COALESCE(" + costSQL + ", 0) <> 0))"
}
