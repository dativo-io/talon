// Types of the /console/v1 JSON contract, mirrored from the Go DTOs in
// internal/console (dto.go, configuration.go, search.go) and the shared
// projections they embed (fleet.AgentRow, costs.PeriodReport, session.*,
// evidence.*). Field names are the Go json tags; nothing here adds meaning.

export type AvailabilityState = "ok" | "partial" | "unavailable" | "unknown" | "empty";

export interface Availability {
  state: AvailabilityState;
  source: string;
  as_of?: string;
  error?: string;
  note?: string;
  unavailable?: string[];
}

export interface Meta {
  contract_version: string;
  generated_at: string;
  tenant_scope: "tenant" | "all_tenants";
  tenant_id?: string;
}

export type RuntimeState = "running" | "stale" | "offline" | "not_configured" | "unknown";

export interface RoleStatus {
  role: string; // gateway | native | mcp (governed MCP endpoint); records of an earlier release may name mcp_proxy
  expected: boolean;
  state: RuntimeState;
  reason: string;
  instance_id?: string;
  last_seen?: string;
}

export interface RuntimeCatalog {
  active_generation: string;
  scan_digest: string;
  activated_at: string;
  reload_enabled: boolean;
  reload_rejected: boolean;
  rejected_digest?: string;
  rejected_at?: string;
  rejected_causes?: string[];
  agents: { name: string; tenant_id: string; enabled: boolean; policy_digest: string }[];
}

export interface RuntimeProcess {
  instance_id: string;
  roles: string[];
  version: string;
  commit?: string;
  pid: number;
  host?: string;
  started_at: string;
  written_at: string;
  sequence: number;
  interval_seconds: number;
  state: "running" | "stopped" | "failed";
  stopped_at?: string;
  // agent_keys: what the process holds for agent-key authentication (names
  // and counts only). Absent from older processes: authentication readiness
  // is then unverified.
  agent_keys?: { declared: number; loaded: number; unloaded?: string[] };
  // startup_failure: set on a "failed" record, a fixed cause, never raw error text.
  startup_failure?: { code: string; reason: string };
  catalog?: RuntimeCatalog;
  gateway_config?: { path: string; digest: string; loaded_at: string };
  assessed_state: RuntimeState;
  reason: string;
  age_seconds: number;
  current: boolean;
}

export interface Runtime {
  availability: Availability;
  active_generation?: string;
  activated_at?: string;
  read_at?: string;
  roles: RoleStatus[] | null;
  processes: RuntimeProcess[] | null;
  rejected?: { file: string; reason: string }[];
}

export type Health = "healthy" | "needs-attention" | "stopped" | "blocked";

export interface Cause {
  kind: string;
  detail: string;
}

export interface UseCaseRecordRow {
  purpose?: string;
  department?: string;
  criticality?: string;
  owner_business?: string;
  owner_technical?: string;
  owner_budget?: string;
  owner_risk?: string;
  references?: string[];
}

export interface AgentRow {
  name: string;
  tenant_id: string;
  state: "enabled" | "stopped";
  health: Health;
  why: string;
  causes?: Cause[];
  spend_month: number;
  monthly_cap: number;
  spend_day: number;
  daily_cap: number;
  currency: string;
  requests: number;
  denied: number;
  // #577: the part of `denied` a spending cap refused, and the distinct
  // governed action operations a policy rule denied in the same window
  // (not requests).
  budget_denied: number;
  denied_actions: number;
  fallbacks: number;
  failed_sessions: number;
  last_run?: string;
  config_path: string;
  policy_digest: string;
  config_error?: string;
  // spend_day / spend_month when that period's priced records are not all in
  // `currency`: the retained number is not a measurement.
  unavailable_fields?: string[];
  use_case?: UseCaseRecordRow;
}

export interface FleetIssue {
  path: string;
  status: string;
  reason: string;
  agent?: string;
}

export interface UseCases {
  availability: Availability;
  health_basis: "projected_from_store" | "runtime";
  rows: AgentRow[] | null;
  issues: FleetIssue[] | null;
  attention: AgentRow[] | null;
  runtime: Runtime;
  counter_windows: { requests_denied: string; fallbacks: string; failed_sessions: string };
  // #565: per-use-case approval counts (AI Use Cases page).
  approvals?: ApprovalsSummary;
  // #575: each row's status (AI Use Cases page); absent on the copy inside Overview.
  statuses?: UseCaseStatuses;
}

// #575: what `talon agents show <name>` leads with, computed in Go
// (effective.StatusOf over the fleet row and the use case's effective
// report). The console prints it; it derives nothing.
export type UseCaseStatusCode =
  | "working"
  | "disabled"
  | "not_active"
  | "runtime_not_confirmed"
  | "waiting_for_first_request"
  | "awaiting_traffic"
  | "needs_attention"
  | "blocked"
  | "not_determined";

export interface UseCaseStatus {
  tenant_id: string;
  name: string;
  code: UseCaseStatusCode;
  headline: string;
  // The step the CLI prints under "Next"; absent when not determined.
  next?: UseCaseNextStep;
  // After a blocking condition: the verification's own step, when it is an action.
  also?: UseCaseNextStep;
  // The connection and verification reading the status rests on.
  reading?: { code: string; text: string };
  // Why the status is not determined.
  error?: string;
}

export interface UseCaseStatuses {
  availability: Availability;
  items: UseCaseStatus[] | null;
}

export interface WindowBounds {
  day_start: string;
  day_end: string;
  month_start: string;
  month_end: string;
  week_start: string;
  week_end: string;
}

export interface Today {
  availability: Availability;
  tenant_scope: string;
  window: WindowBounds;
  requests: number;
  denied: number;
  // The part of `denied` a spending cap refused, and the distinct governed
  // action operations a policy rule denied today (#577); availability
  // .unavailable names "budget_denied" or "denied_actions" when not read.
  budget_denied: number;
  denied_actions: number;
  cost: number;
  currency: string;
  scope: string;
}

export interface OperationalEvent {
  event_id: string;
  evidence_id: string;
  correlation_id?: string;
  timestamp: string;
  tenant_id: string;
  agent?: string;
  agent_id?: string;
  invocation_type?: string;
  decision: string;
  allowed: boolean;
  reason_code?: string;
  reason_text?: string;
  reasons?: string[];
  suggested_fix?: string;
  cost_eur: number;
  model?: string;
  duration_ms: number;
  has_error: boolean;
  primary_explanation_code?: string;
  primary_explanation_reason?: string;
}

export interface RecentEvents {
  availability: Availability;
  tenant_scope: string;
  events: OperationalEvent[] | null;
  cursor?: string;
  limit: number;
}

export type ReadyState = "ok" | "degraded" | "unverified" | "unknown" | "not_configured";
export type OverallReadiness = "operational" | "degraded" | "unverified" | "unknown" | "not_configured";
export type Severity = "critical" | "warning" | "info";

export interface ReadinessDimension {
  key: string; // runtime.gateway | runtime.mcp | configuration.activation | configuration.model_prices | authentication.agent_keys | data.evidence_store | data.session_store | data.runtime_records
  label: string;
  state: ReadyState;
  reason: string;
  source: string;
  observed_at?: string;
}

export interface Finding {
  severity: Severity;
  code: string;
  scope: "installation" | "use_case";
  title: string;
  affected: string;
  why: string;
  source: string;
  observed_at?: string;
  link: string; // console route
  tenant_id?: string;
  use_case?: string;
}

// Readiness is installation-wide: no tenant scope filters it.
export interface Readiness {
  scope: "installation";
  overall: OverallReadiness;
  summary: string;
  assessed_at: string;
  dimensions: ReadinessDimension[];
  findings: Finding[];
}

export interface Overview {
  meta: Meta;
  readiness: Readiness;
  use_cases: UseCases;
  today: Today;
  recent_events: RecentEvents;
  approvals?: ApprovalsSummary;
  findings: Finding[];
}

export interface TenantEntry {
  tenant_id: string;
  use_cases: number;
  has_evidence: boolean;
  has_sessions: boolean;
  configured: boolean;
}

export interface Tenants {
  meta: Meta;
  tenants: TenantEntry[];
  // The reserved namespace of installation events (#593): not a tenant.
  installation?: { tenant_id: string };
  availability: Availability;
}

export interface BudgetUsage {
  used_eur: number;
  limit_eur: number;
  percent: number;
  source: string;
  status: string;
}

// Provider-reported token usage of one window or key (evidence.TokenTotals,
// #580). input is fresh input: cache reads are counted under cache_read.
export interface TokenTotals {
  input: number;
  output: number;
  cache_read: number;
  cache_write: number;
  // the part of cache_write in the provider's extended retention class
  cache_write_extended?: number;
  records_with_usage: number;
  // usage without a cache-token count: zero or not reported, so unknown
  records_without_cache_count: number;
  // a recorded cost with no reported usage: the pre-request estimate
  records_cost_without_usage: number;
}

// Requests a spending cap denied before dispatch in one window (#580).
export interface BudgetDenials {
  total: number;
  by_code?: Record<string, number>;
  newest_evidence_id?: string;
  newest_at?: string;
}

export interface Costs {
  meta: Meta;
  availability: Availability;
  // The period report (#645): the read's `period` (default 7d) and `dimension`.
  period?: PeriodReport;
  budget_note?: string;
}

// The period report (#645), mirrored from internal/costs (period.go,
// period_report.go, period_drivers.go, receipt.go). A figure that cannot be
// derived is absent with reason codes; it is never zero.

export type Preset = "today" | "7d" | "30d" | "month";
export type Dimension = "application" | "model" | "provider" | "consumer_department" | "consumer_team" | "consumer" | "application_team";

// Amounts per recorded currency; never added across currencies.
export interface Amount {
  amounts: Record<string, number>;
  unknown_currency?: { records: number; amount: number };
}

export interface Ratio {
  value?: number;
  currency?: string;
  unavailable?: string[];
}

// The input side of the recorded cost (costs.CacheEconomics, #584): input
// tokens at their recorded rates against the same tokens at the recorded
// fresh-input rate. The second is a price-list estimate; the difference is
// not a saving and may be negative.
export interface CacheCoverage {
  records_with_usage: number;
  records_included: number;
  // left out of the figures
  records_rates_not_recorded: number;
  records_cache_write_estimated: number;
  // late reconciliations: their amount is an increment over an earlier
  // estimate, their usage the whole execution's
  records_settlement_adjustment: number;
  // included, and they qualify the figures
  records_cache_count_unknown: number;
  records_cache_at_input_rate: number;
  records_prompt_tier_estimated: number;
}

export interface CacheEconomics {
  input_cost: Ratio;
  input_cost_uncached_estimate: Ratio;
  difference_estimate: Ratio;
  effective_input_per_1m: Ratio;
  coverage: CacheCoverage;
}

// current − previous. relative only over a positive baseline.
export interface Change {
  absolute?: number;
  relative?: number;
  reasons?: string[];
}

// People and services are counted over the requests that identify their
// consumer; unidentified_requests of requests identify none (shared keys).
export interface ActiveConsumers {
  humans: number;
  services: number;
  requests: number;
  unidentified_requests: number;
}

export interface ReceiptFigures {
  records: number;
  amounts?: Record<string, number>;
  unknown_currency_amount?: number;
}

export interface Receipt {
  scope?: { tenant_id: string; agent_id: string; session_id?: string; from: string; to: string };
  currency: string;
  total?: number;
  amounts: Record<string, number>;
  records: number;
  unknown_currency?: { records: number; amount: number };
  by_source: Record<string, ReceiptFigures>;
  by_pricing: Record<string, ReceiptFigures>;
  by_settlement: Record<string, ReceiptFigures>;
  by_outcome: Record<string, ReceiptFigures>;
  by_sequence: Record<string, ReceiptFigures>;
  pricing: (ReceiptFigures & { revision?: string; digest?: string; provenance: string })[];
  tokens: TokenTotals;
  models: (ReceiptFigures & { provider: string; model: string; tokens: TokenTotals })[];
  completeness: { code: string; records?: number; detail: string }[];
}

export interface PeriodFigures {
  receipt: Receipt;
  model_requests: number;
  refused_requests: number;
  request_cost: Amount;
  other_cost: Amount;
  cost_per_request: Ratio;
  cache_read_share: Ratio;
  cache_economics?: CacheEconomics;
  cache_economics_by_model?: (CacheEconomics & { provider: string; model: string })[];
  settlement: { pending: number; carried_in: number; carried_in_amount: Amount };
  active_consumers: ActiveConsumers;
}

export interface TrendBucket {
  start: string;
  amounts: Record<string, number>;
  unknown_currency_amount?: number;
  model_requests: number;
  tokens: { input: number; output: number; cache_read: number; cache_write: number };
  active_humans: number;
  active_services: number;
  // Governed requests in the bucket and none identifies its consumer: the
  // counts are not measured zeros.
  consumers_unidentified?: boolean;
  provisional?: boolean;
}

export interface BreakdownRow {
  key: string; // "" is a recorded absence
  tenant_id?: string;
  principal_type?: string;
  unknown_consumer?: boolean;
  spend: Amount;
  share?: number;
  model_requests: number;
  cost_per_request: Ratio;
  active_humans?: number;
  // Governed requests on the row and none identifies its consumer.
  consumers_unidentified?: boolean;
  previous_spend: Amount;
  previous_model_requests: number;
  spend_change: Record<string, Change>;
}

export interface SessionCohort {
  records: number;
  spend: Amount;
}

export interface Drivers {
  currency?: string;
  total?: number;
  request_volume?: number;
  model_mix?: number;
  recorded_prices?: number;
  tokens_per_request?: number;
  within_model_not_separated?: number;
  other_activity?: number;
  not_explained?: number;
  models_separated: number;
  models_not_separated: number;
  unavailable?: string[];
}

// One identified session as its member records of the period describe it.
// No owner_principal_id means the owner is unknown.
export interface PeriodSession {
  tenant_id: string;
  agent_id: string;
  session_id: string;
  owner_principal_id?: string;
  owner_type?: string;
  requests: number;
  denied: number;
  failed: number;
  spend: Amount;
  first_activity: string;
  last_activity: string;
  began_earlier?: boolean;
}

export interface PeriodReport {
  report_version: number;
  scope: { tenant_scope: "tenant" | "all_tenants"; tenant_id?: string; agent_id?: string };
  period: { preset: Preset; from: string; to: string; bucket: "1h" | "24h" };
  previous_period: { from: string; to: string; equal_length: boolean };
  generated_at: string;
  currency: string;
  current: PeriodFigures;
  previous: PeriodFigures;
  change: {
    spend: Record<string, Change>;
    model_requests: Change;
    cost_per_request: Change;
    active_humans: Change;
    pricing_identity: "same" | "different" | "unknown";
  };
  trend: TrendBucket[];
  previous_trend: TrendBucket[];
  // currency: the recorded currency rows are ranked and shared in.
  breakdown: { dimension: Dimension; currency: string; rows: BreakdownRow[] };
  sessions: {
    sessions: number;
    ambiguous_identifiers?: number;
    identified: SessionCohort;
    ungrouped: SessionCohort & { request_only: SessionCohort; external_correlation: SessionCohort; ambiguous_identifier: SessionCohort };
    cost_per_session: Ratio;
    coverage: Ratio;
    // Present when the read asked for it (sessions=list): most recently
    // active first, at most 200 of `sessions`.
    list?: PeriodSession[];
  };
  consumers: {
    active_windows: (ActiveConsumers & { window: "1d" | "7d" | "30d"; from: string; to: string })[];
    by_type: { type: string; records: number; model_requests: number; spend: Amount }[];
    attribution_coverage: Ratio;
  };
  drivers: Drivers;
  budget_denials: BudgetDenials | null;
  budgets?: { day_start: string; month_start: string; daily?: BudgetUsage; monthly?: BudgetUsage; unavailable?: string[] };
}

export interface ActivityBucket {
  start: string;
  requests: number;
  denied: number;
  errors: number;
  cost: number;
}

export interface ActivitySeries {
  tenant_id: string;
  agent_id?: string;
  from: string;
  to: string;
  bucket: "5m" | "1h" | "24h";
  scope: string;
  buckets: ActivityBucket[] | null;
}

export interface Activity {
  meta: Meta;
  availability: Availability;
  series?: ActivitySeries;
}

export interface SessionRow {
  id: string;
  tenant_id: string;
  agent_id: string;
  status: string;
  created_at: string;
  updated_at: string;
  completed_at?: string;
  total_cost: number;
  total_tokens: number;
  reserved_cost?: number;
  max_cost?: number;
  reasoning?: string;
  external_session_id?: string;
  source?: string;
}

export interface SessionCursor {
  created_at: string;
  id: string;
}

export interface ObservedSession {
  session_id: string;
  tenant_id: string;
  agent_id: string;
  record_count: number;
  first_seen: string;
  last_seen: string;
  source: string;
}

export interface ObservedCursor {
  last_seen: string;
  session_id: string;
  agent_id: string;
}

export interface SessionList {
  meta: Meta;
  availability: Availability;
  sessions: SessionRow[] | null;
  limit: number;
  next_cursor?: SessionCursor;
  observed_availability: Availability;
  observed: ObservedSession[] | null;
  observed_next_cursor?: ObservedCursor;
}

export interface SessionFailure {
  at: string;
  code: string;
  detail?: string;
}

export interface SessionSummary {
  session_id: string;
  tenant_id: string;
  session_source?: string;
  client?: string;
  agents?: string[];
  providers?: string[];
  models?: string[];
  record_count: number;
  allowed: number;
  denied: number;
  errors: number;
  total_cost: number;
  currency?: string;
  currencies?: Record<string, number>;
  cost_comparable: boolean;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens?: number;
  cache_write_tokens?: number;
  first_seen: string;
  last_seen: string;
  requests: number;
  duration_ms?: number;
  retries?: number;
  failed_attempts?: number;
  fallbacks?: number;
  fail_closed?: number;
  denied_by_reason?: Record<string, number>;
  provider_path?: string[];
  tool_calls?: number;
  tool_calls_denied?: number;
  tool_calls_failed?: number;
  tool_calls_unknown?: number;
  tool_names?: string[];
  tools_filtered?: string[];
  pii_redactions?: number;
  pii_types?: string[];
  last_failure?: SessionFailure;
}

export interface SessionDetailInner {
  session?: SessionRow;
  ambiguous_sessions?: SessionRow[];
  summary: SessionSummary;
}

export type Dispatch = "not_dispatched" | "dispatched" | "unknown" | "not_recorded";
export type Downstream = "none" | "completed" | "rejected" | "failed" | "unknown" | "not_recorded" | "cache";

export interface Outcome {
  // approval_required: an Action Gateway operation waiting for a reviewer.
  decision: "allowed" | "denied" | "approval_required";
  dispatch: Dispatch;
  downstream: Downstream;
  response_withheld?: boolean;
  tool?: string;
  basis: string;
}

export interface EvidenceIndex {
  id: string;
  correlation_id?: string;
  session_id?: string;
  timestamp: string;
  tenant_id: string;
  agent_id: string;
  invocation_type: string;
  allowed: boolean;
  cost: number;
  currency?: string;
  model_used: string;
  duration_ms: number;
  has_error: boolean;
  primary_explanation_code?: string;
  primary_explanation_reason?: string;
  outcome?: Outcome;
}

export interface TimelineCursor {
  timestamp: string;
  id: string;
}

export interface Timeline {
  summary: SessionSummary;
  records: EvidenceIndex[] | null;
  total: number;
  limit?: number;
  next_cursor?: TimelineCursor;
}

export interface SessionDetail {
  meta: Meta;
  availability: Availability;
  detail?: SessionDetailInner;
  timeline?: Timeline;
  // Present when the read names one identified session; without a
  // principal_id its owner is unknown.
  owner?: { principal_id?: string };
  // The session's cost receipt of the period the read named (period=).
  in_period?: Receipt;
}

export interface ExplanationItem {
  code: string;
  decision: string;
  stage: string;
  reason: string;
  trigger?: string;
  fix?: string;
  policy_ref?: string;
  version_identity?: string;
}

// The signed record is shown as stored (its own redaction applies); only
// the fields the page lays out are typed.
export interface EvidenceRecord {
  id: string;
  correlation_id: string;
  session_id?: string;
  stage?: string;
  timestamp: string;
  tenant_id: string;
  agent_id: string;
  invocation_type: string;
  request_source_id?: string;
  policy_decision: { allowed: boolean; action: string; reasons?: string[]; policy_version: string };
  execution: {
    model_used: string;
    tools_called?: string[];
    cost: number;
    currency?: string;
    duration_ms: number;
    error?: string;
    pricing_known?: boolean;
    pricing_basis?: string;
    estimated_cost?: number;
    tokens?: { input?: number; output?: number; cache_read?: number; cache_write?: number };
  };
  // The window a spending-cap decision was made on (#144): a budget_exceeded
  // deny, or a budget_threshold warning record.
  cost_budget?: { period: string; limit: number; spent: number; estimate?: number; threshold_pct?: number };
  // The numbers of a session_budget_exceeded deny (#198).
  session_budget?: { limit: number; spent: number; estimate: number };
  status?: string;
  failure_reason?: string;
  explanations?: ExplanationItem[];
  failover?: { role: string; provider: string; model?: string; error_class?: string; chain_position: number };
  enforcement?: { mechanism: string; boundary: string; decision_authority: string; provenance: string };
  orchestration?: Record<string, unknown>;
  action_lifecycle?: ActionLifecycle;
  signature: string;
  [key: string]: unknown;
}

// One signed Action Gateway lifecycle transition (evidence.ActionLifecycle):
// the decision facts the record carries. Argument values are never part of it.
export interface ActionLifecycle {
  event: string;
  sequence: number;
  operation_id: string;
  action: string;
  policy_digest: string;
  verdict?: string;
  matched_rule_id?: string;
  matched_rule_source?: string;
  operation_status: string;
  approval_id?: string;
  approval_status?: string;
  approver_groups?: string[];
  reviewer_principal?: string;
  reviewer_group?: string;
  // decision_reason is never part of a console response: see WithheldField.
  attempt_status?: string;
  [key: string]: unknown;
}

export interface Verification {
  state: "valid" | "invalid";
  checked_at: string;
}

// One field of the stored record that the console does not return (#565):
// the reviewer's free-text reason on an approval decision record. The
// verification was performed over the complete stored record.
export interface WithheldField {
  field: string;
  why: string;
  read_with?: string;
}

export interface EvidenceDetail {
  meta: Meta;
  availability: Availability;
  detail?: { record: EvidenceRecord; verification: Verification; outcome: Outcome; withheld?: WithheldField[]; installation_event?: boolean };
  // The governed action operation of an action lifecycle record (#577).
  operation?: OperationSection;
}

// OperationSection is action.Investigate over the operation's signed
// lifecycle records under the operational disclosure, and those records
// as index rows, oldest first (#577). Go words every line; the browser lays
// out and links only.
export interface OperationSection {
  availability: Availability;
  investigation?: Investigation;
  lifecycle: { availability: Availability; records: EvidenceIndex[]; limit: number; truncated?: boolean };
}

export interface Investigation {
  operation_id: string;
  tenant: string;
  use_case: string;
  action: string;
  // "" on a partial read: no outcome is stated.
  outcome?: string;
  headline: string;
  lines?: { label: string; text: string; link?: "use_case" | "session" | "approval"; target?: string }[];
  next: { text: string; commands?: string[] };
  verify: string;
}

export interface StoreHealth {
  availability: Availability;
  path: string;
  read_only: boolean;
  size_bytes: number;
  record_count: number;
  newest_record?: string;
}

export interface SystemInfo {
  meta: Meta;
  console: { version: string; commit?: string; started_at: string; currency: string };
  store: StoreHealth;
  runtime: Runtime;
  readiness: Readiness;
  installation_activity?: InstallationActivity;
}

// Talon's own installation events, newest first (#593).
export interface InstallationActivity {
  availability: Availability;
  events: InstallationEvent[] | null;
  limit: number;
}

// One installation event as its signed record states it; reasons are the
// record's own, written by Talon.
export interface InstallationEvent {
  evidence_id: string;
  timestamp: string;
  invocation_type: string;
  recorded_by: string;
  allowed: boolean;
  reasons?: string[];
}

export interface Retry {
  max_attempts: number;
  initial_backoff?: string;
  max_backoff?: string;
}

export interface ProviderView {
  name: string;
  enabled: boolean;
  endpoint?: string;
  region?: string;
  secret_name?: string;
  upstream_auth_mode?: string;
  allowed_models?: string[];
  blocked_models?: string[];
  forbidden_tools?: string[];
  tool_policy_action?: string;
  fallback?: string[];
  // Days the provider keeps a request's data, as the operator declares it:
  // absent when the entry declares none, 0 when it declares 0. Not verified.
  provider_retention_days?: number;
}

// One company action rule; condition is absent for a name-based approval
// rule, which applies to every call of its actions.
export interface CompanyActionRule {
  id: string;
  actions: string[];
  condition?: string;
  type?: string;
  effect: "require_approval" | "deny";
  approver_groups?: string[];
}

export interface OrganizationConfig {
  availability: Availability;
  source_path?: string;
  action_rules?: CompanyActionRule[];
  action_rules_error?: string;
  pii_action?: string;
  response_pii_action?: string;
  daily_cost?: number;
  monthly_cost?: number;
  session_cost?: number;
  tool_policy_action?: string;
  retry?: Retry;
  allowed_providers?: string[];
  allowed_models?: string[];
  blocked_models?: string[];
  allowed_tools?: string[];
  forbidden_tools?: string[];
  max_daily_cost?: number;
  max_monthly_cost?: number;
  max_session_cost?: number;
  /** What the same file's cache block sets for the optional semantic cache (it keeps response text in cache.db): "on", "off" or "unknown". The file, not a running process. */
  semantic_cache?: string;
  /** Keys the gateway config sets that Talon applies on no request path, and what applies instead. */
  unenforced_settings?: { keys: string[]; instead: string };
  cost_webhook_configured: boolean;
  max_provider_retention_days?: number; // absent: no limit
  providers?: ProviderView[];
}

export interface TierRoute {
  tier: number;
  primary?: string;
  fallback?: string;
  fallback_chain?: string[];
  location?: string;
}

export interface UseCaseConfig {
  name: string;
  tenant_id: string;
  description?: string;
  version?: string;
  enabled: boolean;
  source_path: string;
  policy_digest?: string;
  key_secret_name?: string;
  model_tier: number;
  allowed_providers?: string[];
  allowed_models?: string[];
  blocked_models?: string[];
  model_routing?: TierRoute[];
  retry?: Retry;
  cost_per_request?: number;
  cost_daily?: number;
  cost_monthly?: number;
  session_max_cost?: number;
  budget_alert_webhook_configured: boolean;
  requests_per_minute?: number;
  concurrent_executions?: number;
  allowed_tools?: string[];
  forbidden_tools?: string[];
  tool_policy_action?: string;
  input_scan: boolean;
  output_scan: boolean;
  redact_pii: boolean;
  block_on_pii: boolean;
  audit_log_level?: string;
  audit_retention_days?: number;
  audit_include_prompts: boolean;
  audit_include_responses: boolean;
  max_provider_retention_days?: number; // the use case's own limit; absent: none
  // Set when the limit in force leaves the use case no provider entry.
  retention_problem?: string;
  retention_fix?: string;
  use_case?: UseCaseRecordRow;
  active: ActiveStatus;
}


export interface Configuration {
  meta: Meta;
  read_at: string;
  organization: OrganizationConfig;
  use_cases: { availability: Availability; source?: string; items: UseCaseConfig[] };
  effective_policy: Availability;
  active_generation: Availability;
  active: ActiveProcessConfig[];
  issues?: { path: string; status: string; reason: string }[];
}

export interface ActiveFile {
  loaded_path: string;
  loaded_digest: string;
  loaded_at: string;
  current_digest?: string;
  matches: boolean | null;
}

export interface ActiveProcessConfig {
  instance_id: string;
  roles: string[];
  state: RuntimeState;
  active_generation?: string;
  activated_at?: string;
  agent_files_match: boolean | null;
  reload_enabled: boolean;
  reload_rejected: boolean;
  rejected_at?: string;
  rejected_causes?: string[];
  gateway_config?: ActiveFile;
}

export interface ActiveStatus {
  state: "loaded_matches_file" | "loaded_differs_from_file" | "not_in_active_generation" | "unknown";
  reason: string;
  active_policy_digest?: string;
  instance_ids?: string[];
}

export interface UseCaseDetail {
  meta: Meta;
  row: AgentRow | null;
  availability: Availability;
  health_basis: string;
  counter_windows: { requests_denied: string; fallbacks: string; failed_sessions: string };
  runtime: Runtime;
  recent_sessions: SessionList;
  activity: Activity;
  effective_policy: Availability;
  approvals?: ApprovalsSummary;
  // #575: this use case's status, the item the list carries for it.
  statuses?: UseCaseStatuses;
  // #533 PR 2: installation readiness, installation findings plus this use
  // case's own fleet finding, its newest records with outcome, and the
  // configuration issues attributed to its name.
  readiness?: Readiness;
  findings?: Finding[];
  recent_decisions?: { availability: Availability; records: EvidenceIndex[] | null; limit: number };
  issues?: FleetIssue[];
}

export interface SearchResults {
  meta: Meta;
  query: string;
  availability: Availability;
  use_cases: { name: string; tenant_id: string; health: string }[];
  sessions: { session_id: string; tenant_id: string; managed: boolean; record_count: number }[];
  evidence: EvidenceIndex[];
  unsupported: string[];
  notes?: string[];
}

export interface AuthSession {
  paired: boolean;
  expires_at?: string;
}

// Effective policy of one AI use case (#305): effective.Report, the same
// projection `talon agents show <name> --effective --json` prints.
export interface RuleCandidate {
  source: string;
  field: string;
  value: string;
  applied: boolean;
}

export interface RuleProvenance {
  rule: string;
  effective: string;
  winner: string;
  precedence: string;
  candidates: RuleCandidate[];
}

export interface EffectiveFile {
  path: string;
  present: boolean;
  digest?: string;
  error?: string;
}


// Proof that a running process of one enforcement boundary runs exactly the
// current files (#555 review): the gateway and the MCP proxy are proved apart.
export interface BoundaryProof {
  state: "proven_active" | "loaded_differs_from_files" | "no_running_process" | "unknown";
  reason: string;
  instance_ids?: string[];
}

export interface ActionApprovalRule { id: string; source: string; approver_groups: string[]; actions?: string[] }

// One argument rule (#205): a typed condition on one argument with a
// restrictive effect, and the layer (company | use_case) that declared it.
export interface ActionArgumentRule {
  id: string;
  source: string;
  argument: string;
  type: string;
  operator: string;
  value: string;
  condition: string;
  effect: "require_approval" | "deny";
  approver_groups?: string[];
  actions?: string[];
}

// decision_basis "arguments": verdict is only the baseline; a call's
// arguments can make it stricter, never looser.
export interface ActionDecision {
  action: string;
  verdict: string;
  verdict_source?: string;
  decision_basis: "name" | "arguments";
  approval_rules?: ActionApprovalRule[];
  argument_rules?: ActionArgumentRule[];
}

export interface ActionBoundary {
  basis: string;
  proven_active: boolean;
  proof: BoundaryProof; // every running talon serve: agent file + the gateway config its company action policy came from
  policy_digest?: string;
  approval_expires_after?: string;
  forbidden_actions?: string[];
  actions: ActionDecision[];
  approval_rules?: ActionApprovalRule[];
  argument_rules?: ActionArgumentRule[];
  error?: string;
  notes?: string[];
}

export interface EffectiveReport {
  use_case: string;
  tenant_id: string;
  generated_at: string;
  current_files: { agent_file: string; policy_digest: string; gateway_config?: EffectiveFile };
  loaded: ActiveStatus;
  effective: {
    basis: string;
    proven_active: boolean;
    proof: BoundaryProof; // the gateway boundary
    organization_baseline_present: boolean;
    daily_cap?: number;
    monthly_cap?: number;
    session_cap?: number;
    pii_action?: string;
    response_pii_action?: string;
    allowed_models?: string[];
    organization_allowed_models?: string[];
    allowed_providers?: string[];
    forbidden_tools?: string[];
    tool_policy_action?: string;
    rules: RuleProvenance[];
    providers?: { name: string; enabled: boolean; effective_digest: string; forbidden_tools?: string[]; allowed_models?: string[] }[];
  };
  action_boundary?: ActionBoundary;
  // #472: configured state, observed authenticated traffic per boundary and
  // its policy comparison. Computed in Go (effective.Verification); the
  // console renders it and derives nothing.
  verification?: UseCaseVerification;
  last_decision?: {
    evidence_id: string;
    timestamp: string;
    invocation_type: string;
    session_id?: string;
    outcome: Outcome;
    primary_explanation_code?: string;
    primary_explanation_reason?: string;
    recorded_agent_policy_digest?: string;
    recorded_effective_digest?: string;
    verification: "valid" | "invalid";
    agent_file: string; // same | different | not_recorded | unverified
    effective_policy: string; // matches_current:<provider> | differs_from_current | not_recorded
    note: string;
  };
  notes?: string[];
}

export interface EffectivePolicyDTO {
  meta: Meta;
  availability: Availability;
  report?: EffectiveReport;
}

// ---- Connection and verification (#472) -----------------------------------

export interface TrafficObservation {
  boundary: "llm_gateway" | "mcp_proxy" | "action_gateway";
  state: "observed" | "none" | "unavailable";
  establishes: string;
  evidence_id?: string;
  timestamp?: string;
  invocation_type?: string;
  event?: string;
  identity?: string;
  // true when the record establishes that the use case's own credential was
  // presented (LLM gateway, Action Gateway); false for MCP proxy records,
  // which do not record how the caller was identified, for records of the
  // no-key quickstart profile, and for a record whose signature fails.
  identity_proven: boolean;
  // Which credential the request was authenticated with, as far as the
  // recorded times establish it: current | previous | not_established |
  // unknown | not_applicable. Evidence does not record the credential a
  // request presented; the note says what the attribution rests on.
  credential?: string;
  credential_note?: string;
  session_id?: string;
  outcome?: Outcome;
  verification?: "valid" | "invalid";
  // matches_current | differs_from_current | not_recorded | unverified |
  // bound_at_establishment (an Action Gateway record that is not the
  // establishment: it carries the policy bound to the operation then, not
  // one evaluated for this event)
  policy?: string;
  policy_note?: string;
  last_dispatch?: { evidence_id: string; timestamp: string; outcome: Outcome; verification: "valid" | "invalid" };
  error?: string;
}

// What is known about the credential the use case presents now: the
// vault's own record of when a value was written under the secret name
// (never a value), the signed registration record, and what the runtime
// records establish about the running processes.
export interface UseCaseCredential {
  // not_recorded: a key is stored, but the vault holds no record of when its
  // value was written (the vault predates value versions).
  state: "known" | "absent" | "no_key" | "unknown" | "not_recorded";
  secret_name?: string;
  since?: string;
  // Values written under the secret name since the vault records versions.
  generation: number;
  // only_value | only_value_since_record | earlier_values | not_recorded.
  // From the vault's version record, which commits with every write.
  history: string;
  registration?: { evidence_id: string; at: string; verification: "valid" | "invalid" };
  // holds_current | predates_current | not_established | not_running | unknown
  runtime: string;
  runtime_note: string;
  note?: string;
}

// The one thing to do next, or that nothing needs doing: a fixed mapping
// from the report's facts, computed in Go (effective.NextStep). The console
// prints it; it derives nothing.
export interface UseCaseNextStep {
  code: string;
  text: string;
  commands?: string[];
}

export interface UseCaseVerification {
  configured: "enabled" | "disabled";
  credential: UseCaseCredential | null;
  next: UseCaseNextStep;
  // Whether a running process that serves this use case's requests has
  // loaded the current agent file: the loaded proof restricted to the
  // processes with `role` ("gateway" when the requests arrive at the LLM
  // gateway; absent when any Talon process serves them).
  serving: { role?: string; state: string; reason: string; active_policy_digest?: string; instance_ids?: string[] };
  traffic: TrafficObservation[];
  // A presentation summary derived in Go; not a stored state.
  reading: { code: string; text: string };
  not_established: string[];
}

// ---- Approvals (#565) -----------------------------------------------------
// Read-only. Every approval DTO is built under the OPERATIONAL disclosure:
// argument names, never values. Exact values are read by an approver with
// `talon approvals show`.

export type EligibilityClass = "actionable" | "potentially_actionable" | "not_decidable" | "unknown" | "decided";
export type Binding = "unchanged" | "changed" | "unknown";

export interface Eligibility {
  // eligible | expired | stale_definition | stale_policy | use_case_not_served | unknown | decided
  // A binding that differs from files NO process is proven to run is
  // "unknown" (class unknown), with policy/definition "changed": the
  // deciding process may still hold the configuration it was bound to.
  state: string;
  class: EligibilityClass;
  // runtime | runtime_confirmed | current_files | lifetime | record | none
  basis: string;
  explanation: string;
  policy: Binding;
  definition: Binding;
}

export interface ApprovalEligibilityCounts {
  actionable: number;
  potentially_actionable: number;
  not_decidable: number;
  unknown: number;
}

export interface ApprovalCounts {
  // Pending in the store: a persisted fact.
  unresolved: number;
  // Inferred from the current configuration files; absent when it could not
  // be established (never to be read as zero).
  eligibility?: ApprovalEligibilityCounts;
}

export interface UseCaseApprovals extends ApprovalCounts {
  tenant_id: string;
  use_case: string;
}

export interface ApprovalsSummary {
  availability: Availability;
  total?: ApprovalCounts;
  use_cases: UseCaseApprovals[] | null;
  basis: string;
}

export interface ApprovalSummaryRow {
  approval_id: string;
  tenant: string;
  use_case: string;
  action: string;
  status: string;
  unresolved: boolean;
  eligibility: Eligibility;
  approver_groups: string[];
  rule_id?: string;
  created_at: string;
  expires_at: string;
  decided_at?: string;
  decided_by?: string;
}

export interface ApprovalList {
  meta: Meta;
  availability: Availability;
  state: "attention" | "unresolved" | "decided";
  use_case?: string;
  items: ApprovalSummaryRow[];
  next?: string;
  // What this page says about the selection (Go decides it):
  //   empty_selection  first page, no item, no cursor: the selection is empty
  //   continues        a cursor exists; the page itself may hold no item
  //   end              no cursor: the selection is exhausted with this page
  // Absent when the store could not be read.
  page?: "empty_selection" | "continues" | "end";
  limit: number;
  disclosure: string;
}

export interface ApprovalAttempt {
  ordinal: number;
  status: string;
  started_at: string;
  completed_at?: string;
  request_written: boolean;
  response_observed: boolean;
  http_status?: number;
  result_provenance?: string;
  outcome_code?: string;
}

export interface ApprovalView {
  approval_id: string;
  tenant: string;
  use_case: string;
  action: string;
  action_description?: string;
  status: string;
  unresolved: boolean;
  eligibility: Eligibility;
  approver_groups: string[];
  created_at: string;
  expires_at: string;
  disclosure: string;
  // name only: the console DTO has no value field.
  arguments: { name: string }[];
  bound: {
    rule_id?: string;
    rule_source?: string;
    destination: string;
    definition_digest: string;
    policy_digest: string;
    established_at: string;
  };
  current: { basis: string; note?: string; rule?: string; rule_present: boolean; destination?: string };
  // The reviewer's free-text reason is not part of the operational
  // disclosure (it can quote the exact arguments): only that one was recorded.
  decision?: { status: string; decided_at?: string; decided_by?: string; decided_group?: string; reason_recorded: boolean };
  operation: {
    operation_id: string;
    operation_ref: string;
    status: string;
    verdict: string;
    attempt_count: number;
    outcome_code?: string;
    outcome_provenance?: string;
    latest_attempt?: ApprovalAttempt;
    updated_at: string;
    origin?: Record<string, string>;
  };
  after_approval: string;
}

export interface ApprovalDetail {
  meta: Meta;
  availability: Availability;
  approval: ApprovalView;
  // truncated: the operation has more signed records than `limit`; records
  // holds the oldest ones and availability.note says how to read all.
  lifecycle: { availability: Availability; records: EvidenceIndex[]; limit: number; truncated?: boolean };
  session_id?: string;
  commands: { show: string; approve?: string; reject?: string; verify: string };
  arguments_note: string;
}
