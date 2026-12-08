package evidence

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestPricingActivation_RevisionHistoryOfTheInstallation (#583, D23): each
// `talon serve` start records the loaded pricing; a revision that named
// other prices before is found, the same revision and digest is not.
func TestPricingActivation_RevisionHistoryOfTheInstallation(t *testing.T) {
	store := pageStore(t)
	ctx := context.Background()

	got, _, err := store.LatestPricingActivation(ctx)
	require.NoError(t, err)
	assert.Nil(t, got, "no activation recorded yet")

	first := PricingActivation{Source: "file", Path: "/etc/talon/pricing/models.yaml", Version: "1", Revision: "r1", Digest: "sha256:aaa", Currency: "USD"}
	t0 := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)
	ev, err := store.RecordPricingActivation(ctx, first, t0)
	require.NoError(t, err)
	assert.Equal(t, InstallationTenantID, ev.TenantID)
	assert.True(t, IsInstallationEvent(ev.TenantID, ev.InvocationType))
	assert.Equal(t, ClassConfigEvent, RecordClassOf(ev.InvocationType), "not traffic, not spend")

	prior, _, err := store.PriorPricingForRevision(ctx, "r1", "sha256:aaa")
	require.NoError(t, err)
	assert.Nil(t, prior, "same revision, same prices")
	prior, _, err = store.PriorPricingForRevision(ctx, "r1", "sha256:bbb")
	require.NoError(t, err)
	require.NotNil(t, prior, "same revision, other prices")
	assert.Equal(t, "sha256:aaa", prior.Digest)
	prior, _, err = store.PriorPricingForRevision(ctx, "r2", "sha256:bbb")
	require.NoError(t, err)
	assert.Nil(t, prior, "a new revision")
	prior, _, err = store.PriorPricingForRevision(ctx, "", "sha256:bbb")
	require.NoError(t, err)
	assert.Nil(t, prior, "no revision declared: nothing to collide with")

	second := first
	second.Revision, second.Digest = "r2", "sha256:bbb"
	_, err = store.RecordPricingActivation(ctx, second, t0.Add(time.Hour))
	require.NoError(t, err)
	latest, at, err := store.LatestPricingActivation(ctx)
	require.NoError(t, err)
	require.NotNil(t, latest)
	assert.Equal(t, second, *latest)
	assert.Equal(t, t0.Add(time.Hour), at)

	// The activation is signed like any record and verifies.
	rec, err := store.Get(ctx, ev.ID)
	require.NoError(t, err)
	assert.True(t, store.VerifyRecord(rec))
}

// TestPricingActivation_ReadsStayOnTheInstallationIndex: the history reads
// never scan the evidence table.
func TestPricingActivation_ReadsStayOnTheInstallationIndex(t *testing.T) {
	store := pageStore(t)
	ctx := context.Background()
	for _, q := range []string{
		`SELECT evidence_json ` + pricingActivationsSQL + ` AND json_extract(evidence_json, '$.pricing_activation.revision') = ? ORDER BY timestamp LIMIT 1`,
		`SELECT evidence_json ` + pricingActivationsSQL + ` ORDER BY timestamp DESC LIMIT 1`,
	} {
		args := []interface{}{InstallationTenantID, pricingActivationAgent, InvocationTypePricingActivated}
		if strings.Count(q, "?") == 4 {
			args = append(args, "r1")
		}
		lines, err := store.ExplainQueryPlan(ctx, q, args...)
		require.NoError(t, err)
		plan := strings.Join(lines, " | ")
		assert.Contains(t, plan, "idx_evidence_tenant_agent_type_ts", plan)
		assert.NotRegexp(t, `SCAN evidence($| )`, plan, plan)
	}
}

// TestPricingProvenance_SignedAndLegacyRecordsVerify (spec 1.13): the new
// execution fields are covered by the signature, and a record written
// before them has identical canonical bytes and still verifies.
func TestPricingProvenance_SignedAndLegacyRecordsVerify(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	base := Evidence{
		ID: "evt_pricing", CorrelationID: "corr_pricing", TenantID: "acme", AgentID: "bot", InvocationType: "gateway",
		Timestamp:      time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC),
		PolicyDecision: PolicyDecision{Allowed: true, Action: "allow"},
		Execution:      Execution{ModelUsed: "gpt-4o", Cost: 0.0045, Currency: "USD", Tokens: TokenUsage{Input: 1000, Output: 200}, PricingBasis: "table", PricingKnown: true},
	}
	legacy := base
	canonical, err := json.Marshal(&legacy)
	require.NoError(t, err)
	for _, field := range []string{"pricing_revision", "pricing_digest", "pricing_rates", "pricing_activation"} {
		assert.NotContains(t, string(canonical), field, "absent fields add no bytes")
	}
	require.NoError(t, store.Store(ctx, &legacy))
	got, err := store.Get(ctx, legacy.ID)
	require.NoError(t, err)
	assert.True(t, store.VerifyRecord(got), "a record without pricing provenance verifies")

	priced := base
	priced.ID, priced.CorrelationID = "evt_pricing_2", "corr_pricing_2"
	priced.Execution.PricingRevision = "2026-12-08.1"
	priced.Execution.PricingDigest = "sha256:abc"
	priced.Execution.PricingRates = &PricingRates{InputPer1M: 2.5, OutputPer1M: 10, CacheReadPer1M: 1.25}
	require.NoError(t, store.Store(ctx, &priced))
	got, err = store.Get(ctx, priced.ID)
	require.NoError(t, err)
	require.True(t, store.VerifyRecord(got))
	assert.Equal(t, priced.Execution.PricingRates, got.Execution.PricingRates)
	got.Execution.PricingDigest = "sha256:other"
	assert.False(t, store.VerifyRecord(got), "the digest is signed")
	got.Execution.PricingDigest = "sha256:abc"
	got.Execution.PricingRates.InputPer1M = 0.1
	assert.False(t, store.VerifyRecord(got), "the applied rates are signed")
}
