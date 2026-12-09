package evidence

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestPricingActivation_RevisionHistoryOfTheInstallation (#583, D23): each
// start records the loaded pricing; a revision that named other prices
// before is a conflict and records nothing; the same pricing again is
// recorded for serve (activation time) and deduplicated for run.
func TestPricingActivation_RevisionHistoryOfTheInstallation(t *testing.T) {
	store := pageStore(t)
	ctx := context.Background()
	t0 := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)

	got, _, _, err := store.LatestPricingActivation(ctx, PricingProcessServe)
	require.NoError(t, err)
	assert.Nil(t, got, "no activation recorded yet")

	first := PricingActivation{Source: "file", Path: "/etc/talon/pricing/models.yaml", Version: "1", Revision: "r1", Digest: "sha256:aaa", Currency: "USD"}
	res, err := store.ActivatePricing(ctx, first, PricingProcessServe, t0, false)
	require.NoError(t, err)
	require.NotNil(t, res.Recorded)
	assert.Nil(t, res.Conflict)
	assert.Equal(t, InstallationTenantID, res.Recorded.TenantID)
	assert.True(t, IsInstallationEvent(res.Recorded.TenantID, res.Recorded.InvocationType))
	assert.Equal(t, ClassConfigEvent, RecordClassOf(res.Recorded.InvocationType), "not traffic, not spend")
	assert.Equal(t, []string{"revision r1", "currency USD", "source file"}, res.Recorded.PolicyDecision.Reasons,
		"a list of installation events states the loaded prices without opening the record")

	edited := first
	edited.Digest = "sha256:bbb"
	res, err = store.ActivatePricing(ctx, edited, PricingProcessRun, t0.Add(time.Minute), true)
	require.NoError(t, err)
	require.NotNil(t, res.Conflict, "same revision, other prices: also for `talon run`")
	assert.Equal(t, "sha256:aaa", res.Conflict.Digest)
	assert.Equal(t, t0, res.ConflictAt)
	assert.Nil(t, res.Recorded, "a conflict records nothing")

	res, err = store.ActivatePricing(ctx, first, PricingProcessServe, t0.Add(time.Hour), false)
	require.NoError(t, err)
	assert.NotNil(t, res.Recorded, "every serve start records its activation")
	res, err = store.ActivatePricing(ctx, first, PricingProcessRun, t0.Add(2*time.Hour), true)
	require.NoError(t, err)
	assert.NotNil(t, res.Recorded, "the first run of this pricing is recorded")
	res, err = store.ActivatePricing(ctx, first, PricingProcessRun, t0.Add(3*time.Hour), true)
	require.NoError(t, err)
	assert.Nil(t, res.Recorded, "a run of already recorded pricing adds nothing")

	legacy := PricingActivation{Source: "file", Path: "/x", Digest: "sha256:ccc", Currency: "USD"}
	res, err = store.ActivatePricing(ctx, legacy, PricingProcessServe, t0.Add(4*time.Hour), false)
	require.NoError(t, err)
	require.NotNil(t, res.Recorded, "no revision declared: nothing to collide with")
	assert.Equal(t, "no revision declared", res.Recorded.PolicyDecision.Reasons[0])
	assert.Equal(t, []string{"revision r1", "currency USD", "source embedded (configured file missing)"},
		activationFacts(PricingActivation{Source: "embedded", Revision: "r1", Currency: "USD", FallbackReason: "missing"}))

	latest, at, verified, err := store.LatestPricingActivation(ctx, PricingProcessServe)
	require.NoError(t, err)
	require.NotNil(t, latest)
	assert.Equal(t, legacy, *latest)
	assert.Equal(t, t0.Add(4*time.Hour), at)
	assert.True(t, verified)
}

// TestPricingActivation_UnverifiableHistoryIsNotUsed (#583 review): a
// history record whose signature fails (tampered, or written by another
// installation) is never used: it neither creates a conflict nor counts as
// recorded pricing, and it is reported.
func TestPricingActivation_UnverifiableHistoryIsNotUsed(t *testing.T) {
	store := pageStore(t)
	ctx := context.Background()
	t0 := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)
	act := PricingActivation{Source: "file", Revision: "r1", Digest: "sha256:aaa", Currency: "USD"}
	res, err := store.ActivatePricing(ctx, act, PricingProcessServe, t0, false)
	require.NoError(t, err)

	// A forged record claiming r1 named other prices must not refuse a
	// correct start: its signature fails.
	_, err = store.db.ExecContext(ctx, `UPDATE evidence SET evidence_json = json_set(evidence_json, '$.pricing_activation.digest', 'sha256:forged') WHERE id = ?`, res.Recorded.ID)
	require.NoError(t, err)
	res, err = store.ActivatePricing(ctx, act, PricingProcessServe, t0.Add(time.Hour), false)
	require.NoError(t, err)
	assert.Nil(t, res.Conflict, "a forged record does not create a conflict")
	assert.Equal(t, 1, res.Unverified)
	require.NotNil(t, res.Recorded)

	// The genuine activation just written still guards r1.
	other := act
	other.Digest = "sha256:bbb"
	res, err = store.ActivatePricing(ctx, other, PricingProcessServe, t0.Add(2*time.Hour), false)
	require.NoError(t, err)
	require.NotNil(t, res.Conflict, "the verified record establishes the conflict")
	assert.Equal(t, "sha256:aaa", res.Conflict.Digest)

	// An unverifiable record does not count as recorded pricing for a run.
	run := PricingActivation{Source: "file", Revision: "r9", Digest: "sha256:run", Currency: "USD"}
	res, err = store.ActivatePricing(ctx, run, PricingProcessRun, t0, true)
	require.NoError(t, err)
	_, err = store.db.ExecContext(ctx, `UPDATE evidence SET evidence_json = json_set(evidence_json, '$.signature', 'hmac-sha256:00') WHERE id = ?`, res.Recorded.ID)
	require.NoError(t, err)
	res, err = store.ActivatePricing(ctx, run, PricingProcessRun, t0.Add(time.Minute), true)
	require.NoError(t, err)
	require.NotNil(t, res.Recorded, "an unverifiable duplicate is not a recorded activation")

	latest, _, verified, err := store.LatestPricingActivation(ctx, PricingProcessRun)
	require.NoError(t, err)
	require.NotNil(t, latest)
	assert.True(t, verified, "the newest run activation is the genuine one")
	_, err = store.db.ExecContext(ctx, `UPDATE evidence SET evidence_json = json_set(evidence_json, '$.pricing_activation.currency', 'EUR') WHERE id = ?`, res.Recorded.ID)
	require.NoError(t, err)
	_, _, verified, err = store.LatestPricingActivation(ctx, PricingProcessRun)
	require.NoError(t, err)
	assert.False(t, verified, "a tampered latest activation is reported as unverified, never as status")
}

// TestPricingActivation_AnotherInstallationsHistoryIsNotUsed: a process
// with another signing key in the same store cannot verify this
// installation's activations; it does not use them and still starts.
func TestPricingActivation_AnotherInstallationsHistoryIsNotUsed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "evidence.db")
	ours, err := NewStore(path, testSigningKey)
	require.NoError(t, err)
	defer ours.Close()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)
	_, err = ours.ActivatePricing(ctx, PricingActivation{Source: "file", Revision: "r1", Digest: "sha256:aaa", Currency: "USD"}, PricingProcessServe, t0, false)
	require.NoError(t, err)
	theirs, err := NewStore(path, "another-installation-signing-key-0000000000")
	require.NoError(t, err)
	defer theirs.Close()
	res, err := theirs.ActivatePricing(ctx, PricingActivation{Source: "file", Revision: "r1", Digest: "sha256:zzz", Currency: "USD"}, PricingProcessServe, t0.Add(time.Hour), false)
	require.NoError(t, err)
	assert.Nil(t, res.Conflict)
	assert.Equal(t, 1, res.Unverified)
}

// TestPricingActivation_ConcurrentStartsCannotBothClaimARevision: two
// processes activating one revision with different prices at the same time
// serialize on the write lock; exactly one is recorded, the other sees it.
func TestPricingActivation_ConcurrentStartsCannotBothClaimARevision(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "evidence.db")
	a, err := NewStore(path, testSigningKey)
	require.NoError(t, err)
	defer a.Close()
	b, err := NewStore(path, testSigningKey)
	require.NoError(t, err)
	defer b.Close()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)
	for round := 0; round < 20; round++ {
		rev := fmt.Sprintf("r%02d", round)
		start := make(chan struct{})
		results := make([]PricingActivationResult, 2)
		errs := make([]error, 2)
		var wg sync.WaitGroup
		for i, s := range []*Store{a, b} {
			wg.Add(1)
			go func(i int, s *Store) {
				defer wg.Done()
				<-start
				act := PricingActivation{Source: "file", Revision: rev, Digest: fmt.Sprintf("sha256:%d", i), Currency: "USD"}
				results[i], errs[i] = s.ActivatePricing(ctx, act, PricingProcessServe, t0, false)
			}(i, s)
		}
		close(start)
		wg.Wait()
		require.NoError(t, errs[0])
		require.NoError(t, errs[1])
		recorded, conflicts := 0, 0
		for _, r := range results {
			if r.Recorded != nil {
				recorded++
			}
			if r.Conflict != nil {
				conflicts++
			}
		}
		assert.Equal(t, 1, recorded, "round %d: exactly one activation of %s", round, rev)
		assert.Equal(t, 1, conflicts, "round %d: the other start sees it", round)
	}
}

// TestPricingActivation_ReadsStayOnTheInstallationIndex: the history reads
// never scan the evidence table.
func TestPricingActivation_ReadsStayOnTheInstallationIndex(t *testing.T) {
	store := pageStore(t)
	ctx := context.Background()
	lines, err := store.ExplainQueryPlan(ctx, `SELECT `+storedColumnList+` `+pricingActivationsSQL+` AND json_extract(evidence_json, '$.pricing_activation.revision') = ? ORDER BY timestamp, id LIMIT 10`,
		InstallationTenantID, PricingProcessServe, PricingProcessRun, InvocationTypePricingActivated, "r1")
	require.NoError(t, err)
	plan := strings.Join(lines, " | ")
	assert.Contains(t, plan, "idx_evidence_tenant_agent_type_ts", plan)
	assert.NotRegexp(t, `SCAN evidence($| )`, plan, plan)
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
