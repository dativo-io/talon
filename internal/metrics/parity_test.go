package metrics

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/events"
	"github.com/dativo-io/talon/internal/evidence"
)

// TestCLIMetricsAPIParity proves that the CLI path (calling MetricsQuerier
// directly) and the API path (Collector.Snapshot delegating to the
// same MetricsQuerier) produce identical numbers for the same evidence data.
//
// This is the architectural guarantee that matters: both consumers of
// evidence.MetricsQuerier get the same cost totals, model breakdowns,
// budget utilization, and cache savings.
func TestCLIMetricsAPIParity(t *testing.T) {
	for _, now := range utcDayInstants {
		t.Run(now.Format(time.RFC3339), func(t *testing.T) { cliMetricsAPIParityAt(t, now) })
	}
}

// utcDayInstants pin the clock of the UTC-day fixtures in this file (#591):
// just after midnight, the last second of the 00:00-02:00 window in which
// these tests used to fail when CI ran then, midday, the day's last second,
// and an instant given in a zone whose calendar day is already the next one
// (19:00 UTC on March 4): the windows are UTC days whatever zone the clock
// reports.
var utcDayInstants = []time.Time{
	time.Date(2026, time.March, 4, 0, 0, 30, 0, time.UTC),
	time.Date(2026, time.March, 4, 1, 59, 59, 0, time.UTC),
	time.Date(2026, time.March, 4, 12, 0, 0, 0, time.UTC),
	time.Date(2026, time.March, 4, 23, 59, 59, 0, time.UTC),
	time.Date(2026, time.March, 5, 9, 0, 0, 0, time.FixedZone("UTC+14", 14*60*60)),
}

// utcDayStart is 00:00 UTC of the UTC day now falls in.
func utcDayStart(now time.Time) time.Time {
	u := now.UTC()
	return time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
}

// withClock pins the collector's reconcile and accounting windows to now.
func withClock(now time.Time) CollectorOption {
	return func(c *Collector) { c.nowFn = func() time.Time { return now } }
}

// cliMetricsAPIParityAt runs the parity check with every clock pinned to now.
func cliMetricsAPIParityAt(t *testing.T, now time.Time) {
	dir := t.TempDir()
	store, err := evidence.NewStore(filepath.Join(dir, "evidence.db"), "test-hmac-key-that-is-at-least-32-bytes-long")
	require.NoError(t, err)
	defer store.Close()

	ctx := context.Background()
	tenantID := "acme"
	dayStart := utcDayStart(now)
	dayEnd := dayStart.Add(24 * time.Hour)

	// Insert evidence records simulating 3 gateway requests, made in the
	// first seconds of now's UTC day: inside the day both paths aggregate
	// and inside the collector's 24-hour backfill at any time of day.
	records := []evidence.Evidence{
		{
			ID:              "ev-1",
			CorrelationID:   "corr-1",
			Timestamp:       dayStart.Add(1 * time.Second),
			TenantID:        tenantID,
			AgentID:         "sales-bot",
			InvocationType:  "gateway",
			RequestSourceID: "sales-app",
			PolicyDecision:  evidence.PolicyDecision{Allowed: true, Reasons: []string{}},
			Classification:  evidence.Classification{PIIDetected: []string{"email"}, PIIRedacted: true},
			Execution: evidence.Execution{
				ModelUsed:  "gpt-4o",
				Cost:       0.08,
				Tokens:     evidence.TokenUsage{Input: 500, Output: 200},
				DurationMS: 1200,
			},
			Compliance: evidence.Compliance{Frameworks: []string{"gdpr"}},
		},
		{
			ID:              "ev-2",
			CorrelationID:   "corr-2",
			Timestamp:       dayStart.Add(2 * time.Second),
			TenantID:        tenantID,
			AgentID:         "hr-bot",
			InvocationType:  "gateway",
			RequestSourceID: "hr-app",
			PolicyDecision:  evidence.PolicyDecision{Allowed: true, Reasons: []string{}},
			Execution: evidence.Execution{
				ModelUsed:  "claude-3",
				Cost:       0.12,
				Tokens:     evidence.TokenUsage{Input: 800, Output: 400},
				DurationMS: 2000,
			},
			Compliance: evidence.Compliance{Frameworks: []string{"gdpr"}},
		},
		{
			ID:              "ev-3",
			CorrelationID:   "corr-3",
			Timestamp:       dayStart.Add(3 * time.Second),
			TenantID:        tenantID,
			AgentID:         "sales-bot",
			InvocationType:  "gateway",
			RequestSourceID: "sales-app",
			PolicyDecision:  evidence.PolicyDecision{Allowed: true, Reasons: []string{}},
			Execution: evidence.Execution{
				ModelUsed:  "gpt-4o",
				Cost:       0.05,
				Tokens:     evidence.TokenUsage{Input: 300, Output: 100},
				DurationMS: 800,
			},
			Compliance: evidence.Compliance{Frameworks: []string{"gdpr"}},
		},
	}

	for i := range records {
		require.NoError(t, store.Store(ctx, &records[i]))
	}

	// === CLI path: call MetricsQuerier methods directly (same as talon costs) ===

	cliCostTotal, err := store.CostTotal(ctx, tenantID, "", dayStart, dayEnd)
	require.NoError(t, err)

	cliCostByModel, err := store.CostByModel(ctx, tenantID, "", dayStart, dayEnd)
	require.NoError(t, err)

	cliCostByAgent, err := store.CostByAgent(ctx, tenantID, dayStart, dayEnd)
	require.NoError(t, err)

	cliCacheHits, cliCacheSaved, err := store.CacheSavings(ctx, tenantID, dayStart, dayEnd)
	require.NoError(t, err)

	cliCount, err := store.CountInRange(ctx, tenantID, "", dayStart, dayEnd)
	require.NoError(t, err)

	// === API path: Collector with same store as MetricsQuerier ===

	collector := NewCollector(store,
		WithBudgetLimits(10.0, 100.0),
		WithTenantID(tenantID),
		withClock(now),
	)
	defer collector.Close()

	// Backfill so in-memory aggregates match
	require.NoError(t, collector.BackfillFromStore(ctx, store))

	snap := collector.Snapshot(ctx)

	// === PARITY ASSERTIONS: API snapshot must match CLI exactly ===

	// 1. Model breakdown cost must equal CLI CostByModel
	apiModelCost := map[string]float64{}
	for _, ms := range snap.ModelBreakdown {
		apiModelCost[ms.Model] = ms.CostEUR
	}
	assert.Equal(t, len(cliCostByModel), len(apiModelCost),
		"API snapshot and CLI must report same number of models")
	for model, cliCost := range cliCostByModel {
		assert.InDelta(t, cliCost, apiModelCost[model], 0.0001,
			"model %s: CLI cost %.6f != API snapshot cost %.6f", model, cliCost, apiModelCost[model])
	}

	// 2. Budget utilization must use same cost total
	require.NotNil(t, snap.BudgetStatus)
	assert.InDelta(t, cliCostTotal, snap.BudgetStatus.DailyUsed, 0.0001,
		"snapshot daily used must equal CLI CostTotal")
	expectedDailyPct := (cliCostTotal / 10.0) * 100
	assert.InDelta(t, expectedDailyPct, snap.BudgetStatus.DailyPercent, 0.1,
		"snapshot daily percent must equal CLI calculation")

	// 3. Cache savings must match
	if cliCacheHits > 0 {
		require.NotNil(t, snap.CacheStats)
		assert.Equal(t, int(cliCacheHits), snap.CacheStats.Hits)
		assert.InDelta(t, cliCacheSaved, snap.CacheStats.CostSaved, 0.0001)
	}

	// 4. Verify actual values are correct (not just matching)
	assert.Equal(t, 3, cliCount, "3 evidence records inserted")
	assert.InDelta(t, 0.25, cliCostTotal, 0.001, "total cost: 0.08+0.12+0.05")
	assert.InDelta(t, 0.13, cliCostByModel["gpt-4o"], 0.001, "gpt-4o: 0.08+0.05")
	assert.InDelta(t, 0.12, cliCostByModel["claude-3"], 0.001, "claude-3: 0.12")
	assert.InDelta(t, 0.13, cliCostByAgent["sales-bot"], 0.001, "sales-bot: 0.08+0.05")
	assert.InDelta(t, 0.12, cliCostByAgent["hr-bot"], 0.001, "hr-bot: 0.12")

	// 5. In-memory metrics (from backfill) must also be correct
	assert.Equal(t, 3, snap.Summary.TotalRequests)
	assert.InDelta(t, 0.25, snap.Summary.TotalCostEUR, 0.001)
	assert.Equal(t, 0, snap.Summary.BlockedRequests)

	// 6. Cross-checks between summary and breakdowns (same invariants as smoke tests)
	var callerRequests, callerBlocked int
	var callerCost float64
	for i := range snap.AgentStats {
		cs := &snap.AgentStats[i]
		callerRequests += cs.Requests
		callerBlocked += cs.Blocked
		callerCost += cs.CostEUR
	}
	assert.Equal(t, snap.Summary.TotalRequests, callerRequests,
		"total_requests must equal sum of caller_stats[].requests")
	assert.Equal(t, snap.Summary.BlockedRequests, callerBlocked,
		"blocked_requests must equal sum of caller_stats[].blocked")
	assert.InDelta(t, snap.Summary.TotalCostEUR, callerCost, 0.0001,
		"total_cost_eur must equal sum of caller_stats[].cost_eur")
	var modelCostSum float64
	for _, m := range snap.ModelBreakdown {
		modelCostSum += m.CostEUR
	}
	assert.InDelta(t, snap.Summary.TotalCostEUR, modelCostSum, 0.0001,
		"total_cost_eur must equal sum of model_breakdown[].cost_eur")
	var piiSum int
	for _, p := range snap.PIIBreakdown {
		piiSum += p.Count
	}
	assert.Equal(t, snap.Summary.PIIDetections, piiSum,
		"pii_detections must equal sum of pii_breakdown[].count")
	assert.LessOrEqual(t, snap.Summary.PIIRedactions, snap.Summary.PIIDetections,
		"pii_redactions must be <= pii_detections")
	assert.GreaterOrEqual(t, snap.Summary.ErrorRate, 0.0)
	assert.LessOrEqual(t, snap.Summary.ErrorRate, 1.0)
}

// TestSnapshotCountMayLeadPersistedEvidence verifies the known semantic gap:
// snapshot total_requests is event-based in memory, while CLI report counts
// persisted evidence rows. A small positive drift is expected and acceptable.
func TestSnapshotCountMayLeadPersistedEvidence(t *testing.T) {
	for _, now := range utcDayInstants {
		t.Run(now.Format(time.RFC3339), func(t *testing.T) { snapshotCountMayLeadPersistedEvidenceAt(t, now) })
	}
}

func snapshotCountMayLeadPersistedEvidenceAt(t *testing.T, now time.Time) {
	dir := t.TempDir()
	store, err := evidence.NewStore(filepath.Join(dir, "evidence.db"), "test-hmac-key-that-is-at-least-32-bytes-long")
	require.NoError(t, err)
	defer store.Close()

	ctx := context.Background()
	tenantID := "default"

	dayStart := utcDayStart(now)
	dayEnd := dayStart.Add(24 * time.Hour)

	// Seed persisted evidence rows (CLI report source).
	for i := 0; i < 32; i++ {
		ev := evidence.Evidence{
			ID:              "ev-drift-" + intToStr(i+1),
			CorrelationID:   "corr-drift-" + intToStr(i+1),
			Timestamp:       dayStart.Add(time.Second), // today at any pinned time
			TenantID:        tenantID,
			AgentID:         "metrics-caller",
			InvocationType:  "gateway",
			RequestSourceID: "smoke-test",
			PolicyDecision:  evidence.PolicyDecision{Allowed: true},
			Execution: evidence.Execution{
				ModelUsed: "gpt-4o-mini",
				Cost:      0.0001,
			},
		}
		require.NoError(t, store.Store(ctx, &ev))
	}

	collector := NewCollector(store, WithTenantID(tenantID), withClock(now))
	defer collector.Close()

	// Backfill makes the snapshot start from persisted evidence (=32).
	require.NoError(t, collector.BackfillFromStore(ctx, store))

	// Emit extra in-memory events that are not persisted yet.
	for i := 0; i < 4; i++ {
		collector.Record(GatewayEvent{
			Timestamp: now,
			AgentName: "metrics-caller",
			Model:     "gpt-4o-mini",
			CostEUR:   0.0,
		})
	}

	require.Eventually(t, func() bool {
		return collector.Snapshot(ctx).Summary.TotalRequests >= 36
	}, 2*time.Second, 20*time.Millisecond)

	reportCount, err := store.CountInRange(ctx, tenantID, "", dayStart, dayEnd)
	require.NoError(t, err)
	snap := collector.Snapshot(ctx)
	snapshotCount := snap.Summary.TotalRequests

	require.Equal(t, 32, reportCount, "CLI report source should only include persisted evidence")
	require.Equal(t, 36, snapshotCount, "snapshot should include in-memory events")

	// Mirrors smoke-test tolerance: the snapshot can lead by up to 5 events.
	drift := snapshotCount - reportCount
	require.GreaterOrEqual(t, drift, 0)
	require.LessOrEqual(t, drift, 5)
}

func TestParity_EvidenceWriteMatchesMappedEventProjection(t *testing.T) {
	dir := t.TempDir()
	store, err := evidence.NewStore(filepath.Join(dir, "evidence.db"), "test-hmac-key-that-is-at-least-32-bytes-long")
	require.NoError(t, err)
	defer store.Close()

	ctx := context.Background()
	now := time.Now().UTC()
	ev := evidence.Evidence{
		ID:              "ev-proj-1",
		CorrelationID:   "corr-proj-1",
		Timestamp:       now,
		TenantID:        "default",
		AgentID:         "agent-proj",
		RequestSourceID: "caller-proj",
		InvocationType:  "gateway",
		PolicyDecision:  evidence.PolicyDecision{Allowed: true},
		Classification:  evidence.Classification{PIIDetected: []string{"email"}},
		Execution:       evidence.Execution{ModelUsed: "gpt-4o-mini", Cost: 0.07, DurationMS: 210},
	}
	require.NoError(t, store.Store(ctx, &ev))

	records, err := store.List(ctx, "default", "", time.Time{}, now.Add(time.Minute), 10)
	require.NoError(t, err)
	require.Len(t, records, 1)

	fromEvidence := GatewayEventFromEvidence(&records[0])
	fromMap, ok := MapToGatewayEvent(&records[0])
	require.True(t, ok)

	assert.Equal(t, fromEvidence.AgentName, fromMap.AgentName)
	assert.Equal(t, fromEvidence.Model, fromMap.Model)
	assert.Equal(t, fromEvidence.Blocked, fromMap.Blocked)
	assert.Equal(t, fromEvidence.CostEUR, fromMap.CostEUR)
	assert.Equal(t, fromEvidence.LatencyMS, fromMap.LatencyMS)
	assert.Equal(t, fromEvidence.PIIDetected, fromMap.PIIDetected)
}

func TestParity_OperationalEventConversionMatchesEvidenceConversion(t *testing.T) {
	now := time.Now().UTC()
	ev := evidence.Evidence{
		ID:              "ev-op-1",
		CorrelationID:   "corr-op-1",
		Timestamp:       now,
		TenantID:        "default",
		AgentID:         "agent-op",
		RequestSourceID: "caller-op",
		InvocationType:  "gateway",
		PolicyDecision:  evidence.PolicyDecision{Allowed: false, Reasons: []string{"budget denied"}},
		Classification:  evidence.Classification{PIIDetected: []string{"email"}},
		Execution: evidence.Execution{
			ModelUsed:  "gpt-4o-mini",
			Cost:       0.05,
			DurationMS: 250,
			Tokens:     evidence.TokenUsage{Input: 123, Output: 45},
		},
	}

	fromEvidence := GatewayEventFromEvidence(&ev)
	fromOpEvent := GatewayEventFromOperationalEvent(events.FromEvidence(&ev))

	assert.Equal(t, fromEvidence.Timestamp, fromOpEvent.Timestamp)
	assert.Equal(t, fromEvidence.AgentName, fromOpEvent.AgentName)
	assert.Equal(t, fromEvidence.Model, fromOpEvent.Model)
	assert.Equal(t, fromEvidence.Blocked, fromOpEvent.Blocked)
	assert.Equal(t, fromEvidence.CostEUR, fromOpEvent.CostEUR)
	assert.Equal(t, fromEvidence.LatencyMS, fromOpEvent.LatencyMS)
	assert.Equal(t, fromEvidence.HasError, fromOpEvent.HasError)
	assert.Equal(t, fromEvidence.AgentID, fromOpEvent.AgentID)
	assert.Equal(t, fromEvidence.PIIDetected, fromOpEvent.PIIDetected)
}
