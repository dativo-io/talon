package console_test

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/console"
)

// D1 (#577 review): the workload itself can give its operation more
// lifecycle records than the console reads (here 55 conflicting replays,
// then a claim whose answer is lost: UNKNOWN). A truncated read states no
// outcome, no dispatch and no lifecycle verdict: it says more records exist
// than were read and gives the full verify command as the next step.
func TestEvidence_TruncatedOperationStatesNoOutcome(t *testing.T) {
	ctx := context.Background()
	f := newLossyFixture(t)
	f.establish(f.refund, "refund-many", "20.00")
	for i := 0; i < 55; i++ {
		f.establish(f.refund, "refund-many", fmt.Sprintf("%d.00", 21+i))
	}
	_, err := f.refund.Execute(ctx, "refund-many")
	require.NoError(t, err)
	recs, err := f.refund.ListLifecycle(ctx, "refund-many")
	require.NoError(t, err)
	require.Len(t, recs, 59)
	svc := f.console()
	ev, err := svc.Evidence(ctx, recs[0].ID, "acme")
	require.NoError(t, err)
	require.NotNil(t, ev.Operation)
	require.Equal(t, console.StatePartial, ev.Operation.Availability.State)
	raw, err := json.Marshal(ev.Operation.Investigation)
	require.NoError(t, err)
	got := string(raw)
	for _, never := range []string{"not dispatched", "not claimed", "authorized_unclaimed", "does not verify", "lifecycle valid", "lifecycle incomplete"} {
		require.NotContains(t, got, never, "a partial read states nothing the unread records could contradict")
	}
	require.Contains(t, got, "More signed records exist than the 50 read here")
	require.Contains(t, got, "talon audit verify --operation refund-many --tenant acme --agent refund-bot")
}
