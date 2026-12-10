package costs

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/economics"
	"github.com/dativo-io/talon/internal/evidence"
)

// TestBuildReceipt_OneSnapshotUnderConcurrentWrites (#583 Part B): a
// receipt's breakdowns and its pending-settlement count come from one read
// snapshot, so they agree with each other while a gateway keeps writing.
//
// The writer stores delegated decisions and their settlement records in
// order (decision, then settlement), all inside the window. In any one
// snapshot the decisions without a settlement are then exactly the decision
// records minus the settlement records; a receipt that read its groups and
// its pending count at two moments reports a different number.
func TestBuildReceipt_OneSnapshotUnderConcurrentWrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "evidence.db")
	const key = "receipt-snapshot-test-signing-key-01"
	writer, err := evidence.NewStore(path, key)
	require.NoError(t, err)
	defer writer.Close()
	reader, err := evidence.OpenReadOnly(path, key)
	require.NoError(t, err)
	defer reader.Close()
	ctx := context.Background()
	base := time.Date(2026, 3, 15, 10, 0, 0, 0, time.UTC)
	from, to := base, base.Add(24*time.Hour)

	pair := func(i int) (*evidence.Evidence, *evidence.Evidence) {
		at := base.Add(time.Duration(2*i) * time.Millisecond)
		corr := fmt.Sprintf("corr_%05d", i)
		decision := &evidence.Evidence{
			ID: fmt.Sprintf("d%05d", i), CorrelationID: corr, TenantID: "default", AgentID: "snap",
			Timestamp: at, InvocationType: "gateway",
			PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow"},
			Execution:      evidence.Execution{ModelUsed: "gpt-4o-mini", Currency: "USD", PricingBasis: economics.BasisAwaitingSettlement},
		}
		settlement := &evidence.Evidence{
			ID: fmt.Sprintf("s%05d", i), CorrelationID: corr, TenantID: "default", AgentID: "snap",
			Timestamp: at.Add(time.Millisecond), InvocationType: "gateway_response",
			PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow"},
			Execution: evidence.Execution{
				ModelUsed: "gpt-4o-mini", Cost: 0.0002, Currency: "USD", Tokens: evidence.TokenUsage{Input: 100, Output: 10},
				PricingBasis: economics.BasisTable, PricingKnown: true,
			},
		}
		return decision, settlement
	}
	const before, during = 100, 1500
	for i := 0; i < before; i++ {
		d, s := pair(i)
		require.NoError(t, writer.Store(ctx, d))
		require.NoError(t, writer.Store(ctx, s))
	}
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		for i := before; i < before+during; i++ {
			d, s := pair(i)
			_ = writer.Store(ctx, d)
			_ = writer.Store(ctx, s)
		}
	}()
	check := func() int {
		r, err := BuildReceipt(ctx, reader, ReceiptScope{AgentID: "snap", From: from, To: to}, "USD")
		require.NoError(t, err)
		decisions := r.BySettlement[economics.SettlementPending].Records
		settlements := r.Records - decisions
		assert.Equal(t, decisions-settlements, gapCodes(t, r)[economics.IncompletePendingSettlement],
			"pending count and breakdowns read one snapshot (decisions %d, settlements %d)", decisions, settlements)
		return settlements
	}
	overlapped := 0
	for round := 0; round < 40; round++ {
		if check() < before+during {
			overlapped++
		}
	}
	<-writerDone
	assert.Equal(t, before+during, check(), "after the writer stops the receipt reads every pair")
	assert.Positive(t, overlapped, "at least one receipt overlapped the live writer")
}
