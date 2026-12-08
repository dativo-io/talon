package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/costs"
	"github.com/dativo-io/talon/internal/evidence"
)

func runReceiptCLI(t *testing.T, args ...string) (string, error) {
	t.Helper()
	receiptAgent, receiptTenant, receiptSession, receiptFrom, receiptTo, receiptJSON = "", "", "", "", "", false
	t.Cleanup(func() {
		receiptAgent, receiptTenant, receiptSession, receiptFrom, receiptTo, receiptJSON = "", "", "", "", "", false
	})
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs(append([]string{"costs", "receipt"}, args...))
	err := rootCmd.Execute()
	return buf.String(), err
}

// TestCostsReceiptCLI_JSONIsTheSharedProjection (#583): `talon costs receipt
// --json` is costs.BuildReceipt over the same store and scope, byte for byte
// after a round trip, so no consumer re-derives a receipt figure.
func TestCostsReceiptCLI_JSONIsTheSharedProjection(t *testing.T) {
	store := costsParityEnv(t)
	ctx := context.Background()
	from := time.Date(2026, 3, 15, 10, 0, 0, 0, time.UTC)
	put := func(id, session string, cost float64, tok evidence.TokenUsage, mut func(*evidence.Evidence)) {
		ev := &evidence.Evidence{
			ID: id, CorrelationID: "corr_" + id, SessionID: session, TenantID: "default", AgentID: "bench",
			Timestamp: from.Add(time.Minute), InvocationType: "gateway",
			PolicyDecision:  evidence.PolicyDecision{Allowed: true, Action: "allow"},
			RoutingDecision: &evidence.RoutingDecision{SelectedProvider: "openai"},
			Execution:       evidence.Execution{ModelUsed: "gpt-4o-mini", Cost: cost, Currency: "USD", Tokens: tok, PricingBasis: "table", PricingKnown: true, DurationMS: 500},
		}
		if mut != nil {
			mut(ev)
		}
		require.NoError(t, store.Store(ctx, ev))
	}
	put("a", "run-1", 0.00003225, evidence.TokenUsage{Input: 100, Output: 20}, nil)
	put("b", "run-2", 0.0004, evidence.TokenUsage{}, func(ev *evidence.Evidence) {
		ev.InvocationType = "gateway_failover_attempt"
		ev.Execution.PricingBasis, ev.Execution.PricingKnown = "", false
	})

	out, err := runReceiptCLI(t, "--agent", "bench", "--from", "2026-03-15T10:00:00Z", "--to", "2026-03-15", "--json")
	require.NoError(t, err, out)
	var got costs.Receipt
	require.NoError(t, json.Unmarshal([]byte(out), &got), out)

	want, err := costs.BuildReceipt(ctx, store, costs.ReceiptScope{
		AgentID: "bench", From: from, To: time.Date(2026, 3, 16, 0, 0, 0, 0, time.UTC),
	}, "USD")
	require.NoError(t, err)
	wantJSON, err := json.Marshal(want)
	require.NoError(t, err)
	gotJSON, err := json.Marshal(got)
	require.NoError(t, err)
	assert.JSONEq(t, string(wantJSON), string(gotJSON))
	assert.Equal(t, 2, got.Records)

	// The text view states the same facts; a sub-cent amount is never "0.00".
	text, err := runReceiptCLI(t, "--agent", "bench", "--session", "run-1", "--from", "2026-03-15", "--to", "2026-03-15")
	require.NoError(t, err, text)
	assert.Contains(t, text, "default/bench session run-1")
	assert.Contains(t, text, "over 1 records")
	assert.NotContains(t, text, "0.00 ")
	assert.Contains(t, text, "provider_invoice_not_reconciled")
}

func TestCostsReceiptCLI_RefusesUnboundedWindows(t *testing.T) {
	costsParityEnv(t)
	for name, args := range map[string][]string{
		"no use case":  {"--from", "2026-03-15", "--to", "2026-03-15"},
		"no from":      {"--agent", "bench", "--to", "2026-03-15"},
		"no to":        {"--agent", "bench", "--from", "2026-03-15"},
		"bad date":     {"--agent", "bench", "--from", "15/03/2026", "--to", "2026-03-15"},
		"over 31 days": {"--agent", "bench", "--from", "2026-03-01", "--to", "2026-04-01"},
		"reversed":     {"--agent", "bench", "--from", "2026-03-16", "--to", "2026-03-14"},
	} {
		out, err := runReceiptCLI(t, args...)
		assert.Error(t, err, "%s: %s", name, out)
	}
}

func TestParseReceiptBound(t *testing.T) {
	day := time.Date(2026, 3, 15, 0, 0, 0, 0, time.UTC)
	got, err := parseReceiptBound("--from", "2026-03-15", false)
	require.NoError(t, err)
	assert.Equal(t, day, got)
	got, err = parseReceiptBound("--to", "2026-03-15", true)
	require.NoError(t, err)
	assert.Equal(t, day.Add(24*time.Hour), got, "a date as the end includes that day")
	got, err = parseReceiptBound("--to", "2026-03-15T12:30:00+02:00", true)
	require.NoError(t, err)
	assert.Equal(t, time.Date(2026, 3, 15, 10, 30, 0, 0, time.UTC), got, "an instant is exact, in UTC")
}
