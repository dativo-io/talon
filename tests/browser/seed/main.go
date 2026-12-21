// Command seed writes a People Analytics–shaped Talon installation for the
// console's browser tests (#539–#545): agent, gateway and MCP proxy files and
// an evidence store filled through the production write path (records are
// HMAC-signed by evidence.Store exactly as the gateway and MCP proxy sign
// them), plus one managed session row and one deliberately tampered record.
// It prints the fixture's expectations as JSON so the browser tests assert
// against the same facts the seed wrote, not against copies.
package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	_ "github.com/mattn/go-sqlite3"

	"github.com/dativo-io/talon/internal/action"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/explanation"
	"github.com/dativo-io/talon/internal/gateway"
	"github.com/dativo-io/talon/internal/policy"
	"github.com/dativo-io/talon/internal/pricing"
	"github.com/dativo-io/talon/internal/requestctx"
	"github.com/dativo-io/talon/internal/session"
)

type expectations struct {
	Dir             string `json:"dir"`
	UseCase         string `json:"use_case"`
	DisabledUseCase string `json:"disabled_use_case"`
	Session         string `json:"session"`
	ManagedSession  string `json:"managed_session"`
	SharedExternal  string `json:"shared_external"`
	AllowedID       string `json:"allowed_evidence"`
	ExportDeniedID  string `json:"export_denied_evidence"`
	HRRejectedID    string `json:"hr_rejected_evidence"`
	LLMID           string `json:"llm_evidence"`
	StandaloneID    string `json:"standalone_evidence"`
	TamperedID      string `json:"tampered_evidence"`
	CacheHitID      string `json:"cache_hit_evidence"`
	LongSession     string `json:"long_session"`
	// OwnedSession belongs to OwnedPrincipal and began 70 days ago.
	OwnedSession   string `json:"owned_session"`
	OwnedPrincipal string `json:"owned_principal"`
	ForeignUseCase string `json:"foreign_currency_use_case"`
	Records        int    `json:"records"`
	Correlation    string `json:"correlation"`
	LLMCost        string `json:"llm_cost"`
	// Action is the genuine Action Gateway lifecycle of refund-bot.
	Action actionExpectations `json:"action"`
	// Installation names Talon's own installation events (#593).
	Installation installationExpectations `json:"installation"`
	// CostOps is the cost and token operations fixture (#580).
	CostOps costOpsExpectations `json:"cost_ops"`
}

// costOpsExpectations names the #580 fixture: two n8n-style AI use cases
// under the one organization baseline, attributed separately; one of them
// has a tight daily cap and an over-cap request the gateway's own record
// function signed as denied; and a use case no agent file configures any
// more (acme-bot) whose spend must stay in the all-tenants totals.
type costOpsExpectations struct {
	SupportUseCase  string `json:"support_use_case"`
	DocumentUseCase string `json:"document_use_case"`
	CapAllowedID    string `json:"cap_allowed_evidence"`
	CapDeniedID     string `json:"cap_denied_evidence"`
	RetiredUseCase  string `json:"retired_use_case"`
	RetiredTenant   string `json:"retired_tenant"`
}

// installationExpectations are the installation events the seed records,
// in the exact shape their production writers sign (agentcatalog.Reloader,
// `talon backup resume`): the reserved namespace, never a tenant.
type installationExpectations struct {
	Namespace       string `json:"namespace"`
	ReloadActivated string `json:"reload_activated"`
	ReloadRejected  string `json:"reload_rejected"`
	RecoveryResumed string `json:"recovery_resumed"`
}

// actionExpectations names the signed lifecycle records the action service
// wrote and how often the refund service was really called.
type actionExpectations struct {
	UseCase         string `json:"use_case"`
	AllowedID       string `json:"allowed_evidence"`          // 30.00: establishing record, ALLOW
	ApprovalID      string `json:"approval_evidence"`         // 75.00: establishing record, REQUIRE_APPROVAL (use-case rule)
	ApprovalDecided string `json:"approval_decided_evidence"` // 75.00: the reviewer's decision
	ApprovalAttempt string `json:"approval_attempt_evidence"` // 75.00: the completed dispatch
	DeniedID        string `json:"denied_evidence"`           // 900.00: establishing record, DENY (company rule)
	DownstreamCalls int64  `json:"downstream_calls"`
	ApprovedOp      string `json:"approved_operation"`
	// Approvals an operator finds in the console (#565), by approval id.
	Approvals approvalExpectations `json:"approvals"`
}

// approvalExpectations are the approvals of refund-bot after the seed: one
// waiting for a decision, one approved (and dispatched), one rejected, one
// whose lifetime elapsed while it was still pending. ArgumentValues are the
// exact argument values of the waiting request: no console page may show
// them.
type approvalExpectations struct {
	Waiting        string   `json:"waiting"`
	WaitingOp      string   `json:"waiting_operation"`
	Approved       string   `json:"approved"`
	Rejected       string   `json:"rejected"`
	RejectReason   string   `json:"reject_reason"`
	Expired        string   `json:"expired"`
	ArgumentValues []string `json:"argument_values"`
	Unresolved     int      `json:"unresolved"`
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "seed:", err)
		os.Exit(1)
	}
}

func write(path, body string) {
	must(os.MkdirAll(filepath.Dir(path), 0o755))
	must(os.WriteFile(path, []byte(body), 0o600))
}

// seedSlots bounds the fixture timeline: records use at(0)..at(seedSlots-1).
const seedSlots = 100

// fixtureTimeline places the fixture's record slots for a seed run at now.
// The console and `talon agents` cut "today" from their own clock, so every
// slot must lie inside now's UTC day and before now, at any time of day: a
// record from before midnight is yesterday's, and one after now is in no
// window yet (#591). Slots are 20 seconds apart from 90 minutes ago, outside
// the one-hour attention windows; when that would start before midnight,
// they are spread evenly over the part of today that has passed.
func fixtureTimeline(now time.Time) func(slot int) time.Time {
	now = now.UTC()
	start, step := now.Add(-90*time.Minute), 20*time.Second
	if midnight := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC); start.Before(midnight) {
		step = now.Sub(midnight) / (seedSlots + 1)
		start = midnight.Add(step)
	}
	return func(slot int) time.Time { return start.Add(time.Duration(slot) * step) }
}

func main() {
	dir := flag.String("dir", "", "installation directory to create")
	key := flag.String("signing-key", "", "evidence signing key (the console must use the same)")
	addMCP := flag.String("add-mcp-record", "", "only add one signed MCP proxy record, written now, to the seeded installation: <use case>:<evidence id>")
	drop := flag.String("drop-record", "", "only remove the record a test added with -add-mcp-record: <evidence id>")
	flag.Parse()
	if *dir == "" || *key == "" {
		must(fmt.Errorf("-dir and -signing-key are required"))
	}
	ctx := context.Background()
	if *addMCP != "" || *drop != "" {
		must(editSeeded(ctx, *dir, *key, *addMCP, *drop))
		return
	}
	write(filepath.Join(*dir, "agents/hr-analytics-assistant/agent.talon.yaml"), `agent:
  name: hr-analytics-assistant
  description: People Analytics copilot over aggregated workforce data
  version: "1.0.0"
  key:
    secret_name: hr-analytics-assistant-talon-key
  use_case:
    purpose: Answer workforce questions from aggregates only
    department: People
    owners:
      technical: platform-team
capabilities:
  allowed_tools: ["hr_aggregate_sql"]
  forbidden_tools: ["hr_employee_export"]
actions:
  sources:
    hr:
      type: mcp
      url: "https://hr-upstream.example/mcp"
  definitions:
    hr_aggregate_sql:
      source: hr
      read_only: true
      review: {fields: [sql]}
    hr_employee_export:
      source: hr
      review: {fields: [department]}
policies:
  cost_limits:
    daily: 5
    monthly: 50
  data_classification:
    input_scan: true
    output_scan: true
`)
	write(filepath.Join(*dir, "agents/support-bot/agent.talon.yaml"), `agent:
  name: support-bot
  version: "1.0.0"
  enabled: false
policies:
  cost_limits:
    monthly: 20
`)
	// refund-bot: one consequential business action behind the Action
	// Gateway. Its destination is a refund service this program starts on
	// loopback, so the lifecycle below is produced by the real service
	// (establish, approval, claim, dispatch), never written by hand.
	refunds := newRefundService()
	defer refunds.Close()
	write(filepath.Join(*dir, "agents/refund-bot/agent.talon.yaml"), `agent:
  name: refund-bot
  version: "1.0.0"
actions:
  definitions:
    create_refund_request:
      description: "Refund a customer payment"
      input_schema:
        type: object
        additionalProperties: false
        required: [ticket_id, amount, currency]
        properties:
          ticket_id: {type: string}
          amount: {type: number, minimum: 0}
          currency: {type: string, enum: [EUR]}
      review:
        fields: [ticket_id, amount, currency]
      destination: {type: http, url: "`+refunds.URL+`/refunds", method: POST, success: {status_codes: [201]}}
    notify_customer:
      input_schema:
        type: object
        additionalProperties: false
        required: [ticket_id]
        properties: {ticket_id: {type: string}}
      destination: {type: http, url: "`+refunds.URL+`/notify", method: POST, success: {status_codes: [201]}}
policies:
  cost_limits:
    monthly: 20
  approvals:
    expires_after: 30m
    argument_rules:
      refund-needs-approval: {actions: [create_refund_request], argument: amount, type: decimal, operator: gt, value: "50.00", effect: require_approval, approver_groups: [support-leads]}
`)
	write(filepath.Join(*dir, "agents/eu-reports/agent.talon.yaml"), `agent:
  name: eu-reports
  version: "1.0.0"
policies:
  cost_limits:
    daily: 1
    monthly: 10
`)
	// Two n8n-style AI use cases (#580) under the one organization baseline:
	// customer-support keeps the baseline caps; document-processing narrows
	// its daily cap so one over-cap request is denied.
	write(filepath.Join(*dir, "agents/customer-support/agent.talon.yaml"), `agent:
  name: customer-support
  description: Customer Support workflow (n8n acceptance template, fixture)
  version: "1.0.0"
  use_case:
    purpose: Draft answers to customer support tickets from an n8n workflow
policies:
  cost_limits: {} # no own cap: the organization baseline applies
  data_classification:
    input_scan: true
`)
	write(filepath.Join(*dir, "agents/document-processing/agent.talon.yaml"), `agent:
  name: document-processing
  description: Document Processing workflow (n8n acceptance template, fixture)
  version: "1.0.0"
  use_case:
    purpose: Extract fields from inbound documents from an n8n workflow
policies:
  cost_limits:
    daily: 0.001
`)
	write(filepath.Join(*dir, "talon.config.yaml"), `gateway:
  enabled: true
  providers:
    openai:
      enabled: true
      base_url: "https://api.openai.com"
      secret_name: openai-api-key
      allowed_models: ["gpt-4o-mini"]
  organization_policy:
    defaults:
      pii_action: redact
      daily_cost: 100
    constraints:
      forbidden_tools: ["admin_*"]
      action_approvals:
        argument_rules:
          refund-too-large: {actions: [create_refund_request], argument: amount, type: decimal, operator: gt, value: "500.00", effect: deny}
`)

	dbPath := filepath.Join(*dir, "evidence.db")
	store, err := evidence.NewStore(dbPath, *key)
	must(err)
	defer store.Close()
	sessions, err := session.NewStore(dbPath)
	must(err)
	defer sessions.Close()

	at := fixtureTimeline(time.Now())
	const agent, sess, corr = "hr-analytics-assistant", "pa-session-1", "corr-pa-aggregate"
	allow := evidence.PolicyDecision{Allowed: true, Action: "allow"}
	deny := evidence.PolicyDecision{Allowed: false, Action: "deny", Reasons: []string{"forbidden_tools"}}
	put := func(ev *evidence.Evidence) {
		if ev.TenantID == "" {
			ev.TenantID = "default"
		}
		must(store.Store(ctx, ev))
	}
	put(&evidence.Evidence{
		ID: "pa-allowed-aggregate", CorrelationID: corr, SessionID: sess, AgentID: agent, Timestamp: at(0),
		InvocationType: "proxy_tool_call", RequestSourceID: "hr-backend", PolicyDecision: allow,
		Execution:    evidence.Execution{ToolsCalled: []string{"hr_aggregate_sql"}, DurationMS: 84},
		Explanations: []explanation.Item{{Code: "POLICY_ALLOWED", Decision: "allow", Stage: "tool_execution", Reason: "Request allowed by policy.", Trigger: "hr_aggregate_sql"}},
	})
	put(&evidence.Evidence{
		ID: "pa-export-denied", CorrelationID: "corr-pa-export", SessionID: sess, AgentID: agent, Timestamp: at(1),
		InvocationType: "proxy_tool_blocked", RequestSourceID: "hr-backend", PolicyDecision: deny,
		Execution:    evidence.Execution{ToolsCalled: []string{"hr_employee_export"}, Error: "forbidden_tools"},
		Explanations: []explanation.Item{{Code: "POLICY_DENIED_TOOL", Decision: "deny", Stage: "tool_execution", Reason: "Request blocked by tool access policy.", Trigger: "hr_employee_export", Fix: "Use allowed tool or extend allowlist."}},
	})
	put(&evidence.Evidence{
		ID: "pa-hr-rejected", CorrelationID: "corr-pa-badsql", SessionID: sess, AgentID: agent, Timestamp: at(2),
		InvocationType: "proxy_upstream_error", RequestSourceID: "hr-backend", PolicyDecision: allow,
		Status: evidence.StatusFailed, FailureReason: "upstream_error",
		Execution:    evidence.Execution{ToolsCalled: []string{"hr_aggregate_sql"}, Error: "upstream_jsonrpc_error:invalid_params"},
		Explanations: []explanation.Item{{Code: "EXECUTION_FAILED", Decision: "failure", Stage: "tool_execution", Reason: "Request failed during execution.", Trigger: "upstream_jsonrpc_error:invalid_params"}},
	})
	put(&evidence.Evidence{
		ID: "pa-llm-answer", CorrelationID: "corr-pa-llm", SessionID: sess, AgentID: agent, Timestamp: at(3),
		InvocationType: "gateway", PolicyDecision: allow,
		Execution:    evidence.Execution{ModelUsed: "gpt-4o-mini", Cost: 0.0123, Currency: "USD", PricingKnown: true, DurationMS: 640, Tokens: evidence.TokenUsage{Input: 820, Output: 140}},
		Explanations: []explanation.Item{{Code: "POLICY_ALLOWED", Decision: "allow", Stage: "policy_evaluation", Reason: "Request allowed by policy."}},
	})
	put(&evidence.Evidence{
		ID: "pa-standalone", CorrelationID: "corr-pa-standalone", AgentID: agent, Timestamp: at(4),
		InvocationType: "gateway", PolicyDecision: allow,
		Execution: evidence.Execution{ModelUsed: "gpt-4o-mini", Cost: 0.001, Currency: "USD", PricingKnown: true, DurationMS: 210},
	})
	// Two AI use cases asserting the same external session id stay separate.
	put(&evidence.Evidence{ID: "shared-a", CorrelationID: "corr-shared-a", SessionID: "shared-ext", AgentID: agent, Timestamp: at(5), InvocationType: "proxy_tool_call", PolicyDecision: allow, Execution: evidence.Execution{ToolsCalled: []string{"hr_aggregate_sql"}}})
	put(&evidence.Evidence{ID: "shared-b", CorrelationID: "corr-shared-b", SessionID: "shared-ext", AgentID: "support-bot", Timestamp: at(6), InvocationType: "gateway", PolicyDecision: allow, Execution: evidence.Execution{ModelUsed: "gpt-4o-mini"}})
	put(&evidence.Evidence{ID: "pa-tampered", CorrelationID: "corr-pa-tampered", AgentID: agent, Timestamp: at(7), InvocationType: "gateway", PolicyDecision: allow, Execution: evidence.Execution{ModelUsed: "gpt-4o-mini", Cost: 0.002, Currency: "USD", PricingKnown: true}})

	// A cache hit as the gateway writes it: allowed, cache_hit, no provider call.
	put(&evidence.Evidence{
		ID: "pa-cache-hit", CorrelationID: "corr-pa-cache", SessionID: sess, AgentID: agent, Timestamp: at(9),
		InvocationType: "gateway", PolicyDecision: allow, CacheHit: true, CacheEntryID: "cache-entry-1", CostSaved: 0.0123,
		Execution: evidence.Execution{ModelUsed: "gpt-4o-mini", Currency: "USD"},
	})
	// A session with a known owner that began before every preset's period
	// and comparison period (#645): the period list marks it and shows its
	// figures of the period; its page shows the lifetime cost beside them.
	analyst := &requestctx.Consumer{PrincipalID: "p-analyst", PrincipalType: requestctx.ConsumerHuman, CredentialRef: "key-analyst"}
	put(&evidence.Evidence{
		ID: "pa-analyst-earlier", CorrelationID: "corr-pa-owned-0", SessionID: "pa-owned", AgentID: agent, Timestamp: time.Now().UTC().Add(-70 * 24 * time.Hour),
		InvocationType: "gateway", PolicyDecision: allow, Consumer: analyst,
		Execution: evidence.Execution{ModelUsed: "gpt-4o-mini", Cost: 0.02, Currency: "USD", PricingKnown: true},
	})
	put(&evidence.Evidence{
		ID: "pa-analyst-now", CorrelationID: "corr-pa-owned-1", SessionID: "pa-owned", AgentID: agent, Timestamp: at(10),
		InvocationType: "gateway", PolicyDecision: allow, Consumer: analyst,
		Execution: evidence.Execution{ModelUsed: "gpt-4o-mini", Cost: 0.005, Currency: "USD", PricingKnown: true},
	})
	// Spend recorded in EUR while the pricing table is USD: not comparable with the caps.
	put(&evidence.Evidence{
		ID: "eu-spend", CorrelationID: "corr-eu", AgentID: "eu-reports", Timestamp: at(10), InvocationType: "gateway", PolicyDecision: allow,
		Execution: evidence.Execution{ModelUsed: "gpt-4o-mini", Cost: 2.5, Currency: "EUR", PricingKnown: true},
	})
	// Traffic in a second tenant, so the all-tenant Overview and the default
	// tenant differ (one scope per page must hold across its sections).
	for i := 0; i < 3; i++ {
		put(&evidence.Evidence{
			ID: fmt.Sprintf("acme-%d", i), CorrelationID: fmt.Sprintf("corr-acme-%d", i), TenantID: "acme", AgentID: "acme-bot", Timestamp: at(11 + i),
			InvocationType: "gateway", PolicyDecision: allow, Execution: evidence.Execution{ModelUsed: "gpt-4o-mini"},
		})
	}
	// Talon's own installation events (#593), newer than any traffic: a
	// reload activated and one rejected by talon serve, and a recovery hold
	// resumed by talon backup. None of them is a tenant's activity.
	inst := installationExpectations{Namespace: evidence.InstallationTenantID, ReloadActivated: "cr_seed_activated", ReloadRejected: "cr_seed_rejected", RecoveryResumed: "rr_seed_resumed"}
	put(&evidence.Evidence{
		ID: inst.ReloadActivated, CorrelationID: inst.ReloadActivated, Timestamp: at(90), TenantID: evidence.InstallationTenantID, AgentID: "talon-serve",
		InvocationType: evidence.InvocationTypeConfigReload, RequestSourceID: "reload_loop",
		PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow", PolicyVersion: "sha256:5eed0001"},
	})
	put(&evidence.Evidence{
		ID: inst.ReloadRejected, CorrelationID: inst.ReloadRejected, Timestamp: at(91), TenantID: evidence.InstallationTenantID, AgentID: "talon-serve",
		InvocationType: evidence.InvocationTypeConfigReload, RequestSourceID: "reload_loop",
		PolicyDecision: evidence.PolicyDecision{Allowed: false, Action: "deny", PolicyVersion: "sha256:5eed0002", Reasons: []string{"agents/hr-analytics-assistant/agent.talon.yaml: policies.cost_limits.daily must be a number"}},
		Execution:      evidence.Execution{Error: "config_reload_rejected"},
	})
	put(&evidence.Evidence{
		ID: inst.RecoveryResumed, CorrelationID: inst.RecoveryResumed, Timestamp: at(92), TenantID: evidence.InstallationTenantID, AgentID: "talon-backup",
		InvocationType: evidence.InvocationTypeRecoveryResumed, RequestSourceID: "operator",
		PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "recovery_resumed", Reasons: []string{"backups: bk_seed taken 2026-11-20T10:00:00Z", "open operations in the backup: 0"}},
	})
	costOps := recordCostOperations(ctx, store)
	recordEconomicsHistory(put, time.Now())
	recordCacheEconomics(put, time.Now())
	// A long session (60 records) for timeline paging.
	for i := 0; i < 60; i++ {
		put(&evidence.Evidence{
			ID: fmt.Sprintf("long-%02d", i), CorrelationID: fmt.Sprintf("corr-long-%02d", i), SessionID: "pa-long", AgentID: agent,
			Timestamp: at(20 + i), InvocationType: "proxy_tool_call", PolicyDecision: allow, Execution: evidence.Execution{ToolsCalled: []string{"hr_aggregate_sql"}},
		})
	}

	managed, err := sessions.Create(ctx, "default", agent, "guided people analytics run", 1.0)
	must(err)
	put(&evidence.Evidence{ID: "pa-managed-call", CorrelationID: "corr-pa-managed", SessionID: managed.ID, AgentID: agent, Timestamp: at(8), InvocationType: "gateway", PolicyDecision: allow, Execution: evidence.Execution{ModelUsed: "gpt-4o-mini", Cost: 0.004, Currency: "USD", PricingKnown: true}})
	must(sessions.Complete(ctx, managed.ID, "default", agent, 0.004, 120))

	// A genuine Action Gateway lifecycle for refund-bot (#205): the real
	// action service compiles the company and use-case policy from the files
	// above, decides three refunds, takes a reviewer decision and dispatches
	// to the loopback refund service. Every record is signed by the store.
	act := runRefundLifecycle(ctx, *dir, store, refunds)

	// Tamper: change the stored record after signing, as an attacker with
	// file access would. Verification must report invalid.
	raw, err := sql.Open("sqlite3", dbPath)
	must(err)
	_, err = raw.ExecContext(ctx, `UPDATE evidence SET evidence_json = replace(evidence_json, '"cost":0.002', '"cost":0.000') WHERE id = 'pa-tampered'`)
	must(err)
	must(raw.Close())

	count, _, err := store.Stats(ctx)
	must(err)
	out := expectations{
		Dir: *dir, UseCase: agent, DisabledUseCase: "support-bot", Session: sess, ManagedSession: managed.ID, SharedExternal: "shared-ext",
		AllowedID: "pa-allowed-aggregate", ExportDeniedID: "pa-export-denied", HRRejectedID: "pa-hr-rejected", LLMID: "pa-llm-answer",
		StandaloneID: "pa-standalone", TamperedID: "pa-tampered", Correlation: corr, LLMCost: "$0.0123",
		CacheHitID: "pa-cache-hit", LongSession: "pa-long", OwnedSession: "pa-owned", OwnedPrincipal: "p-analyst", ForeignUseCase: "eu-reports", Records: count,
		Action: act, Installation: inst, CostOps: costOps,
	}
	must(json.NewEncoder(os.Stdout).Encode(out))
}

// editSeeded adds or removes one record of a seeded installation, for a test
// that needs a newer record at another boundary than the fixture has and
// leaves the fixture as it found it.
func editSeeded(ctx context.Context, dir, key, addMCP, drop string) error {
	dbPath := filepath.Join(dir, "evidence.db")
	if drop != "" {
		raw, err := sql.Open("sqlite3", dbPath)
		if err != nil {
			return err
		}
		defer raw.Close()
		_, err = raw.ExecContext(ctx, `DELETE FROM evidence WHERE id = ? AND invocation_type = 'proxy_tool_call'`, drop)
		return err
	}
	name, id, ok := strings.Cut(addMCP, ":")
	if !ok || name == "" || id == "" {
		return fmt.Errorf("-add-mcp-record wants <use case>:<evidence id>, got %q", addMCP)
	}
	store, err := evidence.NewStore(dbPath, key)
	if err != nil {
		return err
	}
	defer store.Close()
	return store.Store(ctx, &evidence.Evidence{
		ID: id, CorrelationID: "corr-" + id, TenantID: "default", AgentID: name, Timestamp: time.Now().UTC(), InvocationType: "proxy_tool_call",
		PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow"}, Execution: evidence.Execution{ToolsCalled: []string{"hr_aggregate_sql"}},
	})
}

// recordCostOperations writes the #580 records through the gateway's own
// record function (gateway.RecordGatewayEvidence: the id, explanations and
// signature a real gateway decision carries). Amounts are the embedded
// catalog's gpt-4o-mini rates (0.15 input, 0.075 cache read, 0.60 output per
// 1M tokens) times the usage; the pre-request estimate is 500 in + 500 out.
func recordCostOperations(ctx context.Context, store *evidence.Store) costOpsExpectations {
	const estimate = (500*0.15 + 500*0.60) / 1e6
	call := func(tenant, agent, corr string, in, cacheRead, out int) *evidence.Evidence {
		ev, err := gateway.RecordGatewayEvidence(ctx, store, gateway.RecordGatewayEvidenceParams{
			CorrelationID: corr, TenantID: tenant, AgentName: agent, Provider: "openai", Model: "gpt-4o-mini",
			PolicyAllowed: true, Cost: (float64(in)*0.15 + float64(cacheRead)*0.075 + float64(out)*0.60) / 1e6, EstimatedCost: estimate,
			Currency: "USD", InputTokens: in, CacheReadTokens: cacheRead, OutputTokens: out, PricingBasis: "table", PricingKnown: true, DurationMS: 420,
		})
		must(err)
		return ev
	}
	call("default", "customer-support", "corr-cs-1", 1200, 400, 300)
	call("default", "customer-support", "corr-cs-2", 800, 0, 200)
	allowed := call("default", "document-processing", "corr-dp-1", 1500, 500, 1000) // 0.0008625 of the 0.001 daily cap
	// The next request: 0.0008625 spent + 0.000375 estimated exceeds 0.001,
	// so the gateway denies it before dispatch and books no cost.
	denied, err := gateway.RecordGatewayEvidence(ctx, store, gateway.RecordGatewayEvidenceParams{
		CorrelationID: "corr-dp-2", TenantID: "default", AgentName: "document-processing", Provider: "openai", Model: "gpt-4o-mini",
		PolicyAllowed: false, PolicyReasons: []string{"budget_exceeded: request would exceed agent daily cost limit (0.001)"},
		EstimatedCost: estimate, Currency: "USD",
		CostBudget: &evidence.CostBudget{Period: "daily", Limit: 0.001, Spent: allowed.Execution.Cost, Estimate: estimate},
	})
	must(err)
	// acme-bot has no agent file: its spend is history of a use case the
	// configuration no longer names.
	call("acme", "acme-bot", "corr-acme-priced", 600, 0, 60)
	return costOpsExpectations{
		SupportUseCase: "customer-support", DocumentUseCase: "document-processing",
		CapAllowedID: allowed.ID, CapDeniedID: denied.ID, RetiredUseCase: "acme-bot", RetiredTenant: "acme",
	}
}

// recordEconomicsHistory writes thirteen earlier days of synthetic traffic
// (#645), so the period views have a previous period to compare with: every
// record lies before today and inside the part of its UTC day that has
// already passed today, which places days 1-6 in the last seven days and
// days 7-13 in the equal-length period before, at any time of day. Today's
// records, the caps and the negative cases above are untouched.
//
//   - customer-support (USD): two people, one service and a shared key;
//     more requests and a larger share of gpt-4o in the newer week, with the
//     applied rates recorded, so the change in spend can be decomposed. Each
//     person's requests of a day are one session; the rest is ungrouped.
//   - hr-analytics-assistant (USD): a steady few requests by one analyst.
//   - eu-reports (EUR): a flat daily amount through a shared key.
//   - acme/acme-bot (USD): a declining use case no agent file names, through
//     a shared key only: nobody of that tenant can be counted.
func recordEconomicsHistory(put func(*evidence.Evidence), now time.Time) {
	now = now.UTC()
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	elapsed := now.Sub(today)
	type rate struct{ in, out float64 } // per 1M tokens, as recorded
	rates := map[string]rate{"gpt-4o-mini": {0.15, 0.60}, "gpt-4o": {2.50, 10.00}}
	ada := &requestctx.Consumer{PrincipalID: "p-ada", PrincipalType: requestctx.ConsumerHuman, Department: "Support", Team: "Tier 1", CredentialRef: "key-ada"}
	ben := &requestctx.Consumer{PrincipalID: "p-ben", PrincipalType: requestctx.ConsumerHuman, Department: "Support", Team: "Tier 2", CredentialRef: "key-ben"}
	router := &requestctx.Consumer{PrincipalID: "svc-ticket-router", PrincipalType: requestctx.ConsumerService, Department: "Support", CredentialRef: "key-router"}
	analyst := &requestctx.Consumer{PrincipalID: "p-analyst", PrincipalType: requestctx.ConsumerHuman, CredentialRef: "key-analyst"}
	for d := 1; d <= 13; d++ {
		seq := 0
		call := func(tenant, agent, model, currency string, c *requestctx.Consumer, sess string, in, out int, cost float64) {
			// Spread over the middle half of the part of the day that has passed.
			at := today.AddDate(0, 0, -d).Add(elapsed/4 + elapsed/2*time.Duration(seq)/64)
			ev := &evidence.Evidence{
				ID: fmt.Sprintf("hist-%02d-%02d", d, seq), CorrelationID: fmt.Sprintf("corr-hist-%02d-%02d", d, seq),
				TenantID: tenant, AgentID: agent, SessionID: sess, Timestamp: at, InvocationType: "gateway", Consumer: c,
				PolicyDecision:  evidence.PolicyDecision{Allowed: true, Action: "allow"},
				RoutingDecision: &evidence.RoutingDecision{SelectedProvider: "openai"},
				Execution:       evidence.Execution{ModelUsed: model, Cost: cost, Currency: currency, PricingKnown: true, PricingBasis: "table", Tokens: evidence.TokenUsage{Input: in, Output: out}, DurationMS: 900},
			}
			if r, ok := rates[model]; ok && cost == 0 {
				ev.Execution.Cost = (float64(in)*r.in + float64(out)*r.out) / 1e6
				ev.Execution.PricingRates = &evidence.PricingRates{InputPer1M: r.in, OutputPer1M: r.out}
			}
			seq++
			put(ev)
		}
		newer := d <= 6
		// The older week: 7 to 9 requests a day, every fourth on gpt-4o; the
		// newer one: 10 to 14, every third.
		requests, every := 7+d%3, 4
		if newer {
			requests, every = 10+(d*2)%5, 3
		}
		for i := 0; i < requests; i++ {
			model := "gpt-4o-mini"
			if i%every == 0 {
				model = "gpt-4o"
			}
			var c *requestctx.Consumer
			sess := ""
			switch i % 4 {
			case 0:
				c, sess = ada, fmt.Sprintf("cs-ada-d%02d", d)
			case 1:
				c, sess = ben, fmt.Sprintf("cs-ben-d%02d", d)
			case 2:
				c = router
			}
			call("default", "customer-support", model, "USD", c, sess, 400_000+20_000*i, 90_000, 0)
		}
		for i := 0; i < 3; i++ {
			call("default", "hr-analytics-assistant", "gpt-4o-mini", "USD", analyst, "", 600_000, 120_000, 0)
		}
		for i := 0; i < 2; i++ {
			call("default", "eu-reports", "gpt-4o-mini", "EUR", nil, "", 500_000, 100_000, 1.10+0.05*float64(d%3))
		}
		// One session a day in the second tenant: the all-tenants session
		// list holds sessions tenant default does not.
		for i := 0; i < 2+d/3; i++ {
			sess := ""
			if i == 0 {
				sess = fmt.Sprintf("acme-batch-d%02d", d)
			}
			call("acme", "acme-bot", "gpt-4o-mini", "USD", nil, sess, 300_000, 60_000, 0)
		}
	}
}

// cacheTenant holds the three applications of recordCacheEconomics.
const cacheTenant = "lab"

// recordCacheEconomics writes yesterday's traffic of three applications of
// tenant lab (#584), one per state the "Tokens and cache" disclosure
// has to show. Every amount is the record's tokens at the rates recorded
// with it, through the one pricing calculation (per 1M tokens: input 1.00,
// output 5.00, cache read 0.10, cache write 1.25, extended cache write 2.00).
//
//   - kb-assistant: one call writes a 20,000-token prefix and five read it.
//     Input cost 0.038 against 0.123 for the same tokens uncached: +0.085.
//   - one-shot-summaries: five calls each write 12,000 tokens in the
//     extended class and nothing reads them. 0.122 against 0.062: -0.060.
//   - legacy-batch: ten calls with usage, four of them behind the figures.
//     Five carry no recorded rates and one is unpriced (left out); of the
//     four included, two carry a partial cache count and one had its cache
//     read priced at the input rate, so the estimate, the difference and
//     the effective rate have no value.
func recordCacheEconomics(put func(*evidence.Evidence), now time.Time) {
	now = now.UTC()
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	elapsed := now.Sub(today)
	price := pricing.ModelPricing{InputPer1M: 1, OutputPer1M: 5, CacheReadPer1M: 0.10, CacheWritePer1M: 1.25, CacheWriteExtendedPer1M: 2}
	rates := &evidence.PricingRates{InputPer1M: 1, OutputPer1M: 5, CacheReadPer1M: 0.10, CacheWritePer1M: 1.25, CacheWriteExtendedPer1M: 2}
	seq := 0
	// edit adjusts a record that is not a complete, priced cache report.
	call := func(agent, model string, tok evidence.TokenUsage, edit func(*evidence.Evidence)) {
		cost, _, _ := price.Price(pricing.Tokens{Input: tok.Input, CacheRead: tok.CacheRead, CacheWrite: tok.CacheWrite, CacheWriteExtended: tok.CacheWriteExtended, Output: tok.Output})
		tok.CacheReported = true
		ev := &evidence.Evidence{
			ID: fmt.Sprintf("cache-%02d", seq), CorrelationID: fmt.Sprintf("corr-cache-%02d", seq),
			TenantID: cacheTenant, AgentID: agent, Timestamp: today.AddDate(0, 0, -1).Add(elapsed/4 + elapsed/2*time.Duration(seq)/64),
			InvocationType: "gateway", PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow"},
			RoutingDecision: &evidence.RoutingDecision{SelectedProvider: "anthropic"},
			Execution:       evidence.Execution{ModelUsed: model, Cost: cost, Currency: "USD", PricingKnown: true, PricingBasis: "table", Tokens: tok, PricingRates: rates, DurationMS: 900},
		}
		if edit != nil {
			edit(ev)
		}
		seq++
		put(ev)
	}
	const haiku = "claude-haiku-4-5"

	call("kb-assistant", haiku, evidence.TokenUsage{Input: 500, CacheWrite: 20_000, Output: 300}, nil)
	for i := 0; i < 5; i++ {
		call("kb-assistant", haiku, evidence.TokenUsage{Input: 500, CacheRead: 20_000, Output: 300}, nil)
	}

	for i := 0; i < 5; i++ {
		call("one-shot-summaries", haiku, evidence.TokenUsage{Input: 400, CacheWrite: 12_000, CacheWriteExtended: 12_000, Output: 600}, nil)
	}

	call("legacy-batch", haiku, evidence.TokenUsage{Input: 2_000, CacheRead: 8_000, Output: 500}, nil)
	for i := 0; i < 2; i++ {
		// A read without the provider's write field: a partial report.
		call("legacy-batch", haiku, evidence.TokenUsage{Input: 2_000, CacheRead: 8_000, Output: 500}, func(ev *evidence.Evidence) {
			ev.Execution.Tokens.CacheReported, ev.Execution.Tokens.CacheIncomplete = false, true
		})
	}
	// No cache-read rate was recorded: the read was priced at the input rate.
	call("legacy-batch", haiku, evidence.TokenUsage{Input: 2_000, CacheRead: 8_000, Output: 500}, func(ev *evidence.Evidence) {
		ev.Execution.PricingRates = &evidence.PricingRates{InputPer1M: 1, OutputPer1M: 5}
		ev.Execution.PricingBasis = "cache_fallback_input_rate"
		ev.Execution.Cost = (10_000*1.0 + 500*5.0) / 1e6
	})
	for i := 0; i < 5; i++ {
		// Written before rates were recorded with a record.
		call("legacy-batch", "claude-sonnet-4-6", evidence.TokenUsage{Input: 3_000, Output: 700}, func(ev *evidence.Evidence) {
			ev.Execution.PricingRates, ev.Execution.Tokens.CacheReported = nil, false
			ev.Execution.Cost = (3_000*3.0 + 700*15.0) / 1e6
		})
	}
	// A model the pricing table did not know: usage without a price.
	call("legacy-batch", "claude-internal-preview", evidence.TokenUsage{Input: 3_000, Output: 700}, func(ev *evidence.Evidence) {
		ev.Execution.PricingRates, ev.Execution.Tokens.CacheReported = nil, false
		ev.Execution.Cost, ev.Execution.PricingKnown, ev.Execution.PricingBasis = 0, false, "default_estimate"
	})
}

// refundService is the loopback destination of refund-bot's action: it
// counts what really reaches it.
type refundService struct {
	*httptest.Server
	calls atomic.Int64
}

func newRefundService() *refundService {
	r := &refundService{}
	r.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		_, _ = io.Copy(io.Discard, req.Body)
		r.calls.Add(1)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"refund_id":"rf-1"}`))
	}))
	return r
}

// runRefundLifecycle drives the production action service over the files
// the seed wrote: 30.00 is allowed and dispatched; 75.00 needs approval
// under the use case's rule, is approved by a support lead and dispatched;
// 900.00 is denied by the company's rule and never dispatched.
func runRefundLifecycle(ctx context.Context, dir string, store *evidence.Store, refunds *refundService) actionExpectations {
	const tenant, agent = "default", "refund-bot"
	pol, err := policy.LoadPolicy(ctx, "agent.talon.yaml", false, filepath.Join(dir, "agents", agent))
	must(err)
	gwPath := filepath.Join(dir, "talon.config.yaml")
	gw, err := gateway.LoadGatewayConfig(gwPath)
	must(err)
	cat, err := action.CompileCatalog(pol.Actions, nil)
	must(err)
	ap, err := action.CompileEffectiveActionPolicy(pol, gw.OrganizationPolicy.CompanyActionPolicy(gwPath))
	must(err)
	must(ap.ValidateAgainstCatalog(cat))
	repo, err := action.NewRepository(ctx, store.DB())
	must(err)
	disp := action.NewHTTPDispatcher(&http.Client{})
	disp.Timeout = 5 * time.Second
	cryptor, err := action.NewPayloadCryptor("browser-test-secrets-key-0123456")
	must(err)
	svc, err := action.NewService(tenant, agent, cat, ap, repo, store, disp, cryptor)
	must(err)

	establish := func(op, amount string) *action.EstablishResult {
		res, err := svc.Establish(ctx, action.EstablishRequest{OperationID: op, Action: "create_refund_request", Arguments: json.RawMessage(`{"ticket_id":"T-` + op + `","amount":` + amount + `,"currency":"EUR"}`)})
		must(err)
		return res
	}
	want := func(res *action.EstablishResult, verdict string) {
		if res.Operation.Verdict != verdict {
			must(fmt.Errorf("operation %s: verdict %s, want %s", res.Operation.OperationID, res.Operation.Verdict, verdict))
		}
	}
	allowed := establish("refund-30", "30.00")
	want(allowed, action.VerdictAllow)
	_, err = svc.Execute(ctx, "refund-30")
	must(err)

	pending := establish("refund-75", "75.00")
	want(pending, action.VerdictRequireApproval)
	if _, err := svc.Execute(ctx, "refund-75"); action.CodeOf(err) != action.CodeApprovalPending {
		must(fmt.Errorf("a pending approval must not dispatch: %v", err))
	}
	_, err = svc.Decide(ctx, action.DecideRequest{ApprovalID: pending.Operation.Approval.ID, Approve: true, Reason: "customer verified", Reviewer: action.ReviewerPrincipal{
		PrincipalID: "apr_support_lead", TenantScope: tenant, Subject: "support-lead", Groups: []string{"support-leads"},
		CredentialID: "cred_support_lead", CredentialVersion: 1, Revalidate: func(context.Context) (bool, error) { return true, nil },
	}})
	must(err)
	_, err = svc.Execute(ctx, "refund-75")
	must(err)

	denied := establish("refund-900", "900.00")
	want(denied, action.VerdictDeny)
	if _, err := svc.Execute(ctx, "refund-900"); action.CodeOf(err) != action.CodePolicyDenied {
		must(fmt.Errorf("a denied refund must not dispatch: %v", err))
	}
	// Approvals for the console's approval pages (#565): a request that
	// waits for a decision, one a support lead rejected, and one whose
	// lifetime elapsed while it was still pending. None of them dispatches.
	lead := action.ReviewerPrincipal{
		PrincipalID: "apr_support_lead", TenantScope: tenant, Subject: "support-lead", Groups: []string{"support-leads"},
		CredentialID: "cred_support_lead", CredentialVersion: 1, Revalidate: func(context.Context) (bool, error) { return true, nil },
	}
	expired := establish("refund-expired", "61.75")
	want(expired, action.VerdictRequireApproval)
	rejected := establish("refund-rejected", "99.50")
	want(rejected, action.VerdictRequireApproval)
	// The reviewer quotes the exact arguments in the reason (as people do):
	// the console must never show or return this text.
	const rejectReason = "duplicate of an earlier refund: 99.50 EUR for ticket T-refund-rejected"
	_, err = svc.Decide(ctx, action.DecideRequest{ApprovalID: rejected.Operation.Approval.ID, Approve: false, Reason: rejectReason, Reviewer: lead})
	must(err)
	waiting := establish("refund-waiting", "137.25")
	want(waiting, action.VerdictRequireApproval)
	// The one hand-written change of this fixture: nobody touched this
	// approval before its lifetime ended, so it is still pending in the
	// store. (Talon closes an expired approval only when the decision path
	// reaches it; the console must report it without closing it.)
	_, err = store.DB().ExecContext(ctx, `UPDATE action_approvals SET expires_at = ? WHERE id = ?`, time.Now().UTC().Add(-2*time.Hour), expired.Operation.Approval.ID)
	must(err)
	if got := refunds.calls.Load(); got != 2 {
		must(fmt.Errorf("the refund service was called %d times, want 2 (30.00 and the approved 75.00)", got))
	}

	// The records by lifecycle event, in signed sequence order.
	record := func(op, event string) string {
		recs, err := svc.ListLifecycle(ctx, op)
		must(err)
		for _, r := range recs {
			if r.ActionLifecycle != nil && r.ActionLifecycle.Event == event {
				return r.ID
			}
		}
		must(fmt.Errorf("operation %s has no %s record", op, event))
		return ""
	}
	return actionExpectations{
		UseCase:         agent,
		AllowedID:       record("refund-30", evidence.ActionEventOperationEstablished),
		ApprovalID:      record("refund-75", evidence.ActionEventOperationEstablished),
		ApprovalDecided: record("refund-75", evidence.ActionEventApprovalDecided),
		ApprovalAttempt: record("refund-75", evidence.ActionEventAttemptCompleted),
		DeniedID:        record("refund-900", evidence.ActionEventOperationEstablished),
		DownstreamCalls: refunds.calls.Load(),
		ApprovedOp:      "refund-75",
		Approvals: approvalExpectations{
			Waiting: waiting.Operation.Approval.ID, WaitingOp: "refund-waiting", Approved: pending.Operation.Approval.ID,
			Rejected: rejected.Operation.Approval.ID, RejectReason: rejectReason, Expired: expired.Operation.Approval.ID,
			ArgumentValues: []string{"137.25", "T-refund-waiting"}, Unresolved: 2,
		},
	}
}
