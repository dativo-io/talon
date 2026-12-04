package console

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/evidence"
)

// A denial count the store could not read is unavailable, never a zero
// (#577): the day reads partial and names the field; a count that was read
// is still added.
func TestTodayDenialCounts_UnreadableIsUnavailableNotZero(t *testing.T) {
	budget := map[evidence.UseCaseKey]map[string]evidence.DenialCount{
		{TenantID: "acme", AgentID: "doc-bot"}: {"budget_exceeded": {Count: 2}, "session_budget_exceeded": {Count: 1}},
	}
	out := Today{Availability: Availability{State: StateOK}}
	addDenialCounts(&out, nil, errors.New("reading lifecycle records"), budget, nil)
	require.Equal(t, StatePartial, out.Availability.State)
	require.Equal(t, []string{"denied_actions"}, out.Availability.Unavailable)
	require.Equal(t, 3, out.BudgetDenied)

	out = Today{Availability: Availability{State: StateOK}}
	addDenialCounts(&out, map[string]int{"refund-bot": 1}, nil, nil, errors.New("reading denials"))
	require.Equal(t, StatePartial, out.Availability.State)
	require.Equal(t, []string{"budget_denied"}, out.Availability.Unavailable)
	require.Equal(t, 1, out.DeniedActions)
}
