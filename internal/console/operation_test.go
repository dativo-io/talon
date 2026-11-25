package console_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/action"
	"github.com/dativo-io/talon/internal/console"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/session"
)

// The evidence page of any lifecycle record of a governed action carries
// the investigation of its operation (#577): the same projection `talon
// audit verify --operation` prints, under the console's operational
// disclosure (no argument value, no reviewer's text, the destination's
// method, scheme and host), and the operation's records. A record of
// another type carries none.
func TestEvidence_ActionRecordCarriesItsOperation(t *testing.T) {
	ctx := context.Background()
	f := newApprovalsFixture(t)
	d, err := f.svc.Approval(ctx, "", f.approved)
	require.NoError(t, err)
	require.Len(t, d.Lifecycle.Records, 3)

	for _, rec := range d.Lifecycle.Records {
		ev, err := f.svc.Evidence(ctx, rec.ID, "")
		require.NoError(t, err)
		require.NotNil(t, ev.Operation, rec.ID)
		require.Equal(t, "ok", ev.Operation.Availability.State)
		inv := ev.Operation.Investigation
		require.NotNil(t, inv)
		require.Equal(t, "refund-ok", inv.OperationID)
		require.Equal(t, "refund-bot", inv.UseCase)
		require.Equal(t, action.InvestigationApprovedUnclaimed, inv.Outcome, "approved and not claimed: an approval is not a dispatch")
		require.Equal(t, "refund-needs-approval", inv.Decision.RuleID)
		require.Equal(t, action.PolicySourceUseCase, inv.Decision.RuleSource)
		require.Equal(t, "operator", inv.Review.DecidedSubject)
		require.Equal(t, "support-leads", inv.Review.DecidedGroup)
		require.True(t, inv.Review.ReasonRecorded)
		require.Equal(t, evidence.DispatchNotDispatched, inv.Dispatch.State)
		require.Equal(t, "POST http://127.0.0.1:9", inv.Dispatch.Destination, "the operational disclosure keeps method, scheme and host")
		require.Equal(t, "claim", inv.Next.Code)
		require.Equal(t, 3, inv.Evidence.Verified)
		require.Equal(t, action.LifecycleIncomplete, inv.Evidence.Lifecycle)
		require.Len(t, ev.Operation.Lifecycle.Records, 3)
		raw, err := json.Marshal(ev.Operation)
		require.NoError(t, err)
		for _, s := range sentinels {
			require.NotContains(t, string(raw), s, "the operation section exposes an argument value or the reviewer's text")
		}
		require.NotContains(t, string(raw), "internal-path")
	}

	// The application claims; the destination refuses the connection: the
	// request never left Talon and an explicit claim may retry it.
	_, err = f.refund.Execute(ctx, "refund-ok")
	require.NoError(t, err)
	d, err = f.svc.Approval(ctx, "", f.approved)
	require.NoError(t, err)
	last := d.Lifecycle.Records[len(d.Lifecycle.Records)-1]
	ev, err := f.svc.Evidence(ctx, last.ID, "default")
	require.NoError(t, err)
	require.Equal(t, action.InvestigationFailed, ev.Operation.Investigation.Outcome)
	require.Equal(t, "retry_claim", ev.Operation.Investigation.Next.Code)
	require.Equal(t, 1, ev.Operation.Investigation.Claim.Attempts)
	require.Len(t, ev.Operation.Lifecycle.Records, 6)

	// A record of another kind (a registration-free installation has none:
	// write one LLM gateway record) has no operation section.
	gw := &evidence.Evidence{ID: "gw_operation_test", CorrelationID: "gw_corr", TenantID: "default", AgentID: "refund-bot", InvocationType: "gateway", PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow"}}
	require.NoError(t, f.writer.Store(ctx, gw))
	other, err := f.svc.Evidence(ctx, gw.ID, "")
	require.NoError(t, err)
	require.Nil(t, other.Operation)
}

// An operation id resolves in its own tenant only (#577): the newest
// lifecycle record of each operation with that id, whose page carries the
// investigation; another tenant's search finds nothing.
func TestSearch_OperationIDResolvesInItsTenantOnly(t *testing.T) {
	ctx := context.Background()
	f := newApprovalsFixture(t)
	approved, err := f.svc.Approval(ctx, "", f.approved)
	require.NoError(t, err)
	newest := approved.Lifecycle.Records[len(approved.Lifecycle.Records)-1]

	res, err := f.svc.Search(ctx, "", "refund-ok")
	require.NoError(t, err)
	require.Len(t, res.Evidence, 1)
	require.Equal(t, newest.ID, res.Evidence[0].ID)
	require.Equal(t, "default", res.Evidence[0].TenantID)

	res, err = f.svc.Search(ctx, "acme", "refund-ok")
	require.NoError(t, err)
	require.Empty(t, res.Evidence, "another tenant's search does not resolve the operation id")
	require.Equal(t, "empty", res.Availability.State)

	res, err = f.svc.Search(ctx, "acme", "deploy-prod")
	require.NoError(t, err)
	require.Len(t, res.Evidence, 1)
	require.Equal(t, "acme", res.Evidence[0].TenantID)
	res, err = f.svc.Search(ctx, "default", "deploy-prod")
	require.NoError(t, err)
	require.Empty(t, res.Evidence)
}

// deniedActionAgent is a use case with one governed refund action whose
// company-free policy denies an amount above 500.00.
func deniedActionAgent(name, tenant, url string) string {
	return `agent:
  name: ` + name + `
  version: "1.0.0"
  tenant_id: ` + tenant + `
actions:
  definitions:
    create_refund_request:
      input_schema:
        type: object
        additionalProperties: false
        required: [ticket_id, amount]
        properties:
          ticket_id: {type: string}
          amount: {type: string}
      review:
        fields: [ticket_id, amount]
      destination: {type: http, url: "` + url + `/refunds", method: POST, success: {status_codes: [201]}}
policies:
  cost_limits:
    monthly: 20
  approvals:
    expires_after: 30m
    argument_rules:
      refund-too-large: {actions: [create_refund_request], argument: amount, type: decimal, operator: gt, value: "500.00", effect: deny}
`
}

// #577/#590 (D5): the Overview's day and a use case's counters tell denied
// requests, budget denials and denied governed actions apart. One allowed
// model request plus one denied action reads 1 request, 0 denied requests
// and 1 denied governed action; a replay, a conflicting request and an
// UNKNOWN outcome add no denial; another tenant's denial is its own.
func TestDeniedGovernedActions_CountedApartFromDeniedRequests(t *testing.T) {
	ctx := context.Background()
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if hj, ok := w.(http.Hijacker); ok { // the destination drops every answer: UNKNOWN
			if conn, _, err := hj.Hijack(); err == nil {
				_ = conn.Close()
			}
		}
	}))
	defer down.Close()
	f := &approvalsFixture{t: t, dir: t.TempDir()}
	for name, body := range map[string]string{"refund-bot": deniedActionAgent("refund-bot", "acme", down.URL), "billing-bot": deniedActionAgent("billing-bot", "globex", down.URL)} {
		d := filepath.Join(f.dir, "agents", name)
		require.NoError(t, os.MkdirAll(d, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(d, "agent.talon.yaml"), []byte(body), 0o600))
	}
	require.NoError(t, os.WriteFile(filepath.Join(f.dir, "talon.config.yaml"), []byte(approvalsGateway), 0o600))
	f.dbPath = filepath.Join(f.dir, "evidence.db")
	var err error
	f.writer, err = evidence.NewStore(f.dbPath, approvalsKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = f.writer.Close() })
	sw, err := session.NewStore(f.dbPath)
	require.NoError(t, err)
	require.NoError(t, sw.Close())
	refund, billing := f.actionService("acme", "refund-bot"), f.actionService("globex", "billing-bot")
	establish := func(svc *action.Service, op, amount string) {
		_, err := svc.Establish(ctx, action.EstablishRequest{OperationID: op, Action: "create_refund_request", Arguments: json.RawMessage(`{"ticket_id":"T-1","amount":"` + amount + `"}`)})
		if action.CodeOf(err) != action.CodeOperationConflict {
			require.NoError(t, err)
		}
	}
	// One allowed model request of refund-bot, as the LLM gateway records it.
	require.NoError(t, f.writer.Store(ctx, &evidence.Evidence{ID: "gw_allowed", CorrelationID: "gw_c1", Timestamp: time.Now().UTC(), TenantID: "acme", AgentID: "refund-bot", InvocationType: "gateway", PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow"}}))
	establish(refund, "refund-big", "900.00")  // DENY
	establish(refund, "refund-big", "900.00")  // identical replay: no record
	establish(refund, "refund-big", "950.00")  // conflict: a record on the same operation
	establish(refund, "refund-small", "20.00") // ALLOW, then UNKNOWN
	_, err = refund.Execute(ctx, "refund-small")
	require.NoError(t, err)
	establish(billing, "billing-big", "800.00") // another tenant's DENY

	ro, err := evidence.OpenReadOnly(f.dbPath, approvalsKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ro.Close() })
	ss, err := session.OpenReadOnly(f.dbPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ss.Close() })
	agents, gw := filepath.Join(f.dir, "agents"), filepath.Join(f.dir, "talon.config.yaml")
	svc, err := console.New(console.Config{
		Evidence: ro, Sessions: ss, StorePath: f.dbPath, Currency: "USD", Fleet: console.OfflineFleetSource(agents, "", gw, "USD", ro, ss, nil),
		ConfigSources: console.ConfigSources{AgentsDir: agents, GatewayConfig: gw}, DataDir: f.dir, Version: "test",
	})
	require.NoError(t, err)

	uc, err := svc.UseCase(ctx, "acme", "refund-bot")
	require.NoError(t, err)
	require.Equal(t, [4]int{1, 0, 0, 1}, [4]int{uc.Row.Requests, uc.Row.Denied, uc.Row.BudgetDenied, uc.Row.DeniedActions}, "requests, denied requests, budget denials, denied governed actions")
	today := svc.Overview(ctx, "acme").Today
	require.Equal(t, [4]int{1, 0, 0, 1}, [4]int{today.Requests, today.Denied, today.BudgetDenied, today.DeniedActions})
	require.Equal(t, console.StateOK, today.Availability.State)
	require.Equal(t, 1, svc.Overview(ctx, "globex").Today.DeniedActions, "a tenant's denials are its own")
	require.Equal(t, 2, svc.Overview(ctx, "").Today.DeniedActions, "all tenants: both denials, each once")
	other := svc.Overview(ctx, "initech").Today
	require.Zero(t, other.DeniedActions)
	require.Equal(t, console.StateEmpty, other.Availability.State, "a tenant with nothing recorded today is a real zero")
}
