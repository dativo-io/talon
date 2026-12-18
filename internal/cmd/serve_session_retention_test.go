package cmd

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/agentcatalog"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/policy"
	talonsession "github.com/dativo-io/talon/internal/session"
	"github.com/dativo-io/talon/internal/testutil"
)

// loadRetentionAgent loads an agent file through the runtime's policy loader,
// so the sweep sees the audit block exactly as talon serve does.
func loadRetentionAgent(t *testing.T, dir, tenant, name, audit string) *agentcatalog.RuntimeAgent {
	t.Helper()
	body := "agent:\n  name: " + name + "\n  version: 1.0.0\npolicies:\n  cost_limits:\n    daily: 10.0\n" + audit
	path := filepath.Join(dir, tenant+"-"+name+".talon.yaml")
	require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
	pol, err := policy.LoadPolicy(context.Background(), path, false, dir)
	require.NoError(t, err)
	return &agentcatalog.RuntimeAgent{CatalogAgent: agentcatalog.CatalogAgent{Name: name, TenantID: tenant, Policy: pol}}
}

// TestSweepSessionRetention_PartialAuditBlockGetsDefaultRetention (#713): a
// use case whose audit block omits retention_days is swept under the
// 2555-day default. Explicit values keep their own window, an absent block
// keeps the default it always had, a same-named use case of another tenant
// keeps its rows, and the signed evidence in the same database is untouched.
// The sweep runs at a fixed time over backdated rows, not on the ticker.
func TestSweepSessionRetention_PartialAuditBlockGetsDefaultRetention(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	// talon serve keeps sessions in the evidence database.
	dbPath := filepath.Join(dir, "evidence.db")
	evStore, err := evidence.NewStore(dbPath, testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = evStore.Close() })
	store, err := talonsession.NewStore(dbPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	partial := loadRetentionAgent(t, dir, "default", "partial-audit", "audit:\n  include_prompts: true\n")
	assert.Equal(t, 2555, partial.Policy.Audit.RetentionDays, "an omitted retention_days gets the default")
	assert.Equal(t, "detailed", partial.Policy.Audit.LogLevel, "an omitted log_level gets the default")
	assert.True(t, partial.Policy.Audit.IncludePrompts, "the declared field is kept")
	absent := loadRetentionAgent(t, dir, "default", "no-audit", "")
	short := loadRetentionAgent(t, dir, "default", "short-retention", "audit:\n  retention_days: 30\n  log_level: minimal\n")
	assert.Equal(t, 30, short.Policy.Audit.RetentionDays)
	assert.Equal(t, "minimal", short.Policy.Audit.LogLevel)
	otherTenant := loadRetentionAgent(t, dir, "other", "partial-audit", "audit:\n  retention_days: 3650\n")
	agents := []*agentcatalog.RuntimeAgent{partial, absent, short, otherTenant}

	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	const day = 24 * time.Hour
	backdated := func(tenant, agent string, idle time.Duration) string {
		t.Helper()
		s, err := store.Create(ctx, tenant, agent, "", 0)
		require.NoError(t, err)
		require.NoError(t, store.IncrementStageCount(ctx, s.ID, "generation"))
		_, err = evStore.DB().ExecContext(ctx, `UPDATE sessions SET updated_at = ? WHERE id = ?`, now.Add(-idle), s.ID)
		require.NoError(t, err)
		return s.ID
	}
	partialExpired := backdated("default", "partial-audit", 2556*day)
	partialKept := backdated("default", "partial-audit", 2554*day)
	absentExpired := backdated("default", "no-audit", 2556*day)
	shortExpired := backdated("default", "short-retention", 31*day)
	shortKept := backdated("default", "short-retention", 29*day)
	otherKept := backdated("other", "partial-audit", 2556*day)

	signed, err := evidence.NewGenerator(evStore).Generate(ctx, evidence.GenerateParams{
		CorrelationID: "corr_retention", TenantID: "default", AgentID: "partial-audit", InvocationType: "manual",
		PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow"},
	})
	require.NoError(t, err)

	sweepSessionRetention(ctx, store, agents, 90, now)

	for _, tc := range []struct {
		id, tenant, why string
		purged          bool
	}{
		{partialExpired, "default", "a partial audit block gets the 2555-day default, so its expired row is purged", true},
		{partialKept, "default", "a row inside the default retention is kept", false},
		{absentExpired, "default", "an absent audit block keeps the 2555-day default", true},
		{shortExpired, "default", "an explicit retention_days is kept and applied", true},
		{shortKept, "default", "a row inside an explicit retention is kept", false},
		{otherKept, "other", "another tenant's same-named use case keeps its own retention", false},
	} {
		_, err := store.Get(ctx, tc.id, tc.tenant)
		if tc.purged {
			assert.Error(t, err, tc.why)
			counts, err := store.GetStageCounts(ctx, tc.id)
			require.NoError(t, err)
			assert.Equal(t, talonsession.StageCounts{}, *counts, "the purged session's stage counts are deleted with it")
		} else {
			assert.NoError(t, err, tc.why)
		}
	}

	ok, err := evStore.Verify(ctx, signed.ID)
	require.NoError(t, err, "the sweep never deletes evidence")
	assert.True(t, ok, "the signed record in the same database still verifies")
}
