package console_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/action"
	"github.com/dativo-io/talon/internal/evidence"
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
