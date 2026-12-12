package evidence

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCacheFacts_SignedAndLegacyRecordsVerify (spec 1.15, #584): the
// extended cache-write count, the reported-cache fact and the extended write
// rate are inside the signature; a record without them has the canonical
// bytes it always had and keeps meaning "cache count unknown".
func TestCacheFacts_SignedAndLegacyRecordsVerify(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	at := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	record := func(id string, tokens TokenUsage, rates *PricingRates) *Evidence {
		return &Evidence{
			ID: id, CorrelationID: "corr_" + id, TenantID: "acme", AgentID: "uc", InvocationType: "gateway", Timestamp: at,
			PolicyDecision: PolicyDecision{Allowed: true, Action: "allow"},
			Execution: Execution{
				ModelUsed: "m", Cost: 0.01, Currency: "USD", Tokens: tokens, PricingBasis: "table", PricingKnown: true,
				PricingRevision: "r1", PricingDigest: "sha256:d", PricingRates: rates,
			},
		}
	}
	oldRates := &PricingRates{InputPer1M: 3, OutputPer1M: 15, CacheReadPer1M: 0.3, CacheWritePer1M: 3.75}

	// As written before the fields existed: usage, no cache count.
	legacy := record("evt_legacy", TokenUsage{Input: 100, Output: 5}, oldRates)
	canonical, err := json.Marshal(legacy)
	require.NoError(t, err)
	for _, field := range []string{"cache_write_extended", "cache_reported", "cache_incomplete"} {
		assert.NotContains(t, string(canonical), field, "absent fields add no bytes")
	}
	// The provider reported zero cache tokens.
	zero := record("evt_zero", TokenUsage{Input: 100, Output: 5, CacheReported: true}, oldRates)
	// Standard and extended writes, at their own rates.
	classed := record("evt_classed", TokenUsage{Input: 100, Output: 5, CacheRead: 1000, CacheWrite: 300, CacheWriteExtended: 100, CacheReported: true},
		&PricingRates{InputPer1M: 3, OutputPer1M: 15, CacheReadPer1M: 0.3, CacheWritePer1M: 3.75, CacheWriteExtendedPer1M: 6})
	// Counts above zero that are not a complete report (a read without the
	// write field, a write in an unknown class).
	partial := record("evt_partial", TokenUsage{Input: 100, Output: 5, CacheRead: 1000, CacheIncomplete: true}, oldRates)
	// Counts above zero written before completeness was recorded: read as
	// they always were.
	legacyCounts := record("evt_legacy_counts", TokenUsage{Input: 100, Output: 5, CacheRead: 1000, CacheWrite: 200}, oldRates)
	for _, ev := range []*Evidence{legacy, zero, classed, partial, legacyCounts} {
		require.NoError(t, store.Store(ctx, ev))
		got, err := store.Get(ctx, ev.ID)
		require.NoError(t, err)
		require.True(t, store.VerifyRecord(got), ev.ID)
		assert.Equal(t, ev.Execution.Tokens, got.Execution.Tokens, ev.ID)
		assert.Equal(t, ev.Execution.PricingRates, got.Execution.PricingRates, ev.ID)
	}

	for name, tamper := range map[string]func(*Evidence){
		"reported zero removed":  func(e *Evidence) { e.Execution.Tokens.CacheReported = false },
		"extended count changed": func(e *Evidence) { e.Execution.Tokens.CacheWriteExtended = 0 },
		"extended rate changed":  func(e *Evidence) { e.Execution.PricingRates.CacheWriteExtendedPer1M = 3.75 },
	} {
		got, err := store.Get(ctx, classed.ID)
		require.NoError(t, err)
		tamper(got)
		assert.False(t, store.VerifyRecord(got), name)
	}
	got, err := store.Get(ctx, legacy.ID)
	require.NoError(t, err)
	got.Execution.Tokens.CacheReported = true
	assert.False(t, store.VerifyRecord(got), "a record cannot be made to say its provider reported zero")
	got, err = store.Get(ctx, partial.ID)
	require.NoError(t, err)
	got.Execution.Tokens.CacheIncomplete = false
	assert.False(t, store.VerifyRecord(got), "a partial report cannot be made to read as complete")

	// The cost read: the record without a count and without the fact, and
	// the partial report, have an unknown cache count; the older record with
	// counts is not reinterpreted; the extended part and its rate are read.
	groups, err := store.CostReceiptGroups(ctx, ReceiptScope{TenantID: "acme", AgentID: "uc", From: at.Add(-time.Hour), To: at.Add(time.Hour)})
	require.NoError(t, err)
	var records, unknown int
	var write, extended int64
	for i := range groups {
		g := &groups[i]
		records += g.Records
		if g.HasUsage && !g.HasCacheCount {
			unknown += g.Records
		}
		write += g.CacheWrite
		extended += g.CacheWriteExtended
	}
	assert.Equal(t, 5, records)
	assert.Equal(t, 2, unknown, "the legacy record without counts and the partial report")
	assert.Equal(t, int64(500), write)
	assert.Equal(t, int64(100), extended)
}
