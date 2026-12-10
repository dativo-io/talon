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

	readFrom := time.Now().UTC()
	out, err := runReceiptCLI(t, "--agent", "bench", "--from", "2026-03-15T10:00:00Z", "--to", "2026-03-15", "--json")
	require.NoError(t, err, out)
	var got costs.Receipt
	require.NoError(t, json.Unmarshal([]byte(out), &got), out)

	want, err := costs.BuildReceipt(ctx, store, costs.ReceiptScope{
		AgentID: "bench", From: from, To: time.Date(2026, 3, 16, 0, 0, 0, 0, time.UTC),
	}, "USD")
	require.NoError(t, err)
	// The read time is the one field two reads cannot share: it must be
	// when the CLI read, and every other fact must be identical.
	assert.False(t, got.GeneratedAt.Before(readFrom) || got.GeneratedAt.After(want.GeneratedAt),
		"generated_at %s is the CLI's read time, within [%s, %s]", got.GeneratedAt, readFrom, want.GeneratedAt)
	want.GeneratedAt = got.GeneratedAt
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

// TestCostsReceiptCLI_TextListsEveryClassification (#583 final review): the
// human-readable receipt prints every value present in every breakdown of
// the JSON (adjustment and pending included) and never a known zero total
// for unknown-currency expenditure.
func TestCostsReceiptCLI_TextListsEveryClassification(t *testing.T) {
	store := costsParityEnv(t)
	ctx := context.Background()
	at := time.Date(2026, 3, 15, 10, 1, 0, 0, time.UTC)
	put := func(id, typ, basis string, cost float64, cur string, tok evidence.TokenUsage, known bool) {
		require.NoError(t, store.Store(ctx, &evidence.Evidence{
			ID: id, CorrelationID: "corr_" + id, TenantID: "default", AgentID: "bench", Timestamp: at, InvocationType: typ,
			PolicyDecision:  evidence.PolicyDecision{Allowed: true, Action: "allow"},
			RoutingDecision: &evidence.RoutingDecision{SelectedProvider: "openai"},
			Execution:       evidence.Execution{ModelUsed: "gpt-4o-mini", Cost: cost, Currency: cur, Tokens: tok, PricingBasis: basis, PricingKnown: known},
		}))
	}
	put("decision", "gateway", "awaiting_settlement", 0, "USD", evidence.TokenUsage{}, false)
	put("late", "gateway_response", "late_reconciliation", 0.0001, "USD", evidence.TokenUsage{Input: 10, Output: 5}, true)
	put("priced", "gateway", "table", 0.0002, "USD", evidence.TokenUsage{Input: 10, Output: 5}, true)

	out, err := runReceiptCLI(t, "--agent", "bench", "--from", "2026-03-15", "--to", "2026-03-15", "--json")
	require.NoError(t, err, out)
	var r costs.Receipt
	require.NoError(t, json.Unmarshal([]byte(out), &r))
	text, err := runReceiptCLI(t, "--agent", "bench", "--from", "2026-03-15", "--to", "2026-03-15")
	require.NoError(t, err, text)
	keys := []string{}
	for k := range r.BySource {
		keys = append(keys, string(k))
	}
	for k := range r.ByPricing {
		keys = append(keys, string(k))
	}
	for k := range r.BySettlement {
		keys = append(keys, string(k))
	}
	for k := range r.ByOutcome {
		keys = append(keys, string(k))
	}
	for k := range r.BySequence {
		keys = append(keys, string(k))
	}
	for _, k := range keys {
		assert.Contains(t, text, "    "+k+" ", "the text lists %q", k)
	}
	assert.Contains(t, text, "    adjustment ")
	assert.Contains(t, text, "    pending ")

	// Unknown-only expenditure.
	require.NoError(t, store.Store(ctx, &evidence.Evidence{
		ID: "old", CorrelationID: "corr_old", TenantID: "default", AgentID: "legacy-only", Timestamp: at, InvocationType: "manual",
		PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow"},
		Execution:      evidence.Execution{ModelUsed: "gpt-4o-mini", Cost: 0.002, Tokens: evidence.TokenUsage{Input: 100, Output: 10}},
	}))
	text, err = runReceiptCLI(t, "--agent", "legacy-only", "--from", "2026-03-15", "--to", "2026-03-15")
	require.NoError(t, err, text)
	assert.Contains(t, text, "no known-currency total")
	assert.Contains(t, text, "without a recorded currency")
	assert.NotContains(t, text, "$0")
}
