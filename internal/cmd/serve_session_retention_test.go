package cmd

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/agentcatalog"
	"github.com/dativo-io/talon/internal/policy"
	talonsession "github.com/dativo-io/talon/internal/session"
)

// loadRetentionAgent loads an agent file through the runtime's policy loader,
// so the sweep sees the audit block exactly as talon serve does.
func loadRetentionAgent(t *testing.T, dir, name, audit string) *agentcatalog.RuntimeAgent {
	t.Helper()
	body := "agent:\n  name: " + name + "\n  version: 1.0.0\npolicies:\n  cost_limits:\n    daily: 10.0\n" + audit
	path := filepath.Join(dir, name+".talon.yaml")
	require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
	pol, err := policy.LoadPolicy(context.Background(), path, false, dir)
	require.NoError(t, err)
	return &agentcatalog.RuntimeAgent{CatalogAgent: agentcatalog.CatalogAgent{Name: name, Policy: pol}}
}

// TestSweepSessionRetention_PartialAuditBlockGetsDefaultRetention (#713): a use
// case whose audit block omits retention_days is swept under the 2555-day
// default, while a use case with a longer explicit retention keeps its rows.
// The sweep runs under a test clock, not the 24-hour ticker.
func TestSweepSessionRetention_PartialAuditBlockGetsDefaultRetention(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	store, err := talonsession.NewStore(filepath.Join(dir, "sessions.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	partial := loadRetentionAgent(t, dir, "partial-audit", "audit:\n  include_prompts: true\n")
	longer := loadRetentionAgent(t, dir, "long-retention", "audit:\n  retention_days: 3650\n")
	agents := []*agentcatalog.RuntimeAgent{partial, longer}

	partialSess, err := store.Create(ctx, "default", partial.Name, "", 0)
	require.NoError(t, err)
	require.NoError(t, store.IncrementStageCount(ctx, partialSess.ID, "generation"))
	longerSess, err := store.Create(ctx, "default", longer.Name, "", 0)
	require.NoError(t, err)
	created := partialSess.UpdatedAt
	if longerSess.UpdatedAt.After(created) {
		created = longerSess.UpdatedAt
	}
	const day = 24 * time.Hour

	// Inside the 2555-day default: nothing is purged.
	sweepSessionRetention(ctx, store, agents, 90, created.Add(2554*day))
	_, err = store.Get(ctx, partialSess.ID, "default")
	require.NoError(t, err, "a row inside the default retention is kept")

	// Past 2555 days: the partial-block use case's row and its stage counts
	// are purged; the 3650-day use case's row is kept.
	sweepSessionRetention(ctx, store, agents, 90, created.Add(2556*day))
	_, err = store.Get(ctx, partialSess.ID, "default")
	require.Error(t, err, "a partial audit block must get the 2555-day default, so its expired session row is purged")
	counts, err := store.GetStageCounts(ctx, partialSess.ID)
	require.NoError(t, err)
	require.Equal(t, talonsession.StageCounts{}, *counts, "the purged session's stage counts are deleted with it")
	_, err = store.Get(ctx, longerSess.ID, "default")
	require.NoError(t, err, "a use case with a longer retention keeps its rows")
}
