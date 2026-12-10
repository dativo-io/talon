package session

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	s, err := NewStore(filepath.Join(t.TempDir(), "sessions.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestSessionLifecycle(t *testing.T) {
	db := filepath.Join(t.TempDir(), "evidence.db")
	s, err := NewStore(db)
	require.NoError(t, err)
	defer s.Close()

	ctx := context.Background()
	ss, err := s.Create(ctx, "acme", "agent-a", "because", 0)
	require.NoError(t, err)
	require.Equal(t, StatusActive, ss.Status)

	got, err := s.Join(ctx, ss.ID, "acme")
	require.NoError(t, err)
	require.Equal(t, ss.ID, got.ID)

	err = s.Complete(ctx, ss.ID, "acme", "", 0.12, 123)
	require.NoError(t, err)

	_, err = s.Join(ctx, ss.ID, "acme")
	require.Error(t, err)
}

func TestCheckBudget(t *testing.T) {
	db := filepath.Join(t.TempDir(), "evidence.db")
	s, err := NewStore(db)
	require.NoError(t, err)
	defer s.Close()

	ctx := context.Background()
	ss, err := s.Create(ctx, "acme", "agent-a", "", 10.0)
	require.NoError(t, err)

	require.NoError(t, s.CheckBudget(ctx, ss.ID))

	require.NoError(t, s.AddUsage(ctx, ss.ID, 5.0, 100))
	require.NoError(t, s.CheckBudget(ctx, ss.ID))

	require.NoError(t, s.AddUsage(ctx, ss.ID, 5.0, 100))
	require.ErrorIs(t, s.CheckBudget(ctx, ss.ID), ErrSessionBudgetExceeded)

	ssNoLimit, err := s.Create(ctx, "acme", "agent-b", "", 0)
	require.NoError(t, err)
	require.NoError(t, s.AddUsage(ctx, ssNoLimit.ID, 100.0, 1000))
	require.NoError(t, s.CheckBudget(ctx, ssNoLimit.ID))
}

func TestListByTenant(t *testing.T) {
	db := filepath.Join(t.TempDir(), "evidence.db")
	store, err := NewStore(db)
	require.NoError(t, err)
	defer store.Close()

	ctx := context.Background()
	_, err = store.Create(ctx, "acme", "agent-a", "", 0)
	require.NoError(t, err)
	s2, err := store.Create(ctx, "acme", "agent-a", "", 0)
	require.NoError(t, err)
	s3, err := store.Create(ctx, "acme", "agent-b", "", 0)
	require.NoError(t, err)
	_, err = store.Create(ctx, "globex", "agent-b", "", 0)
	require.NoError(t, err)

	list, err := store.ListByTenant(ctx, "acme", "", "")
	require.NoError(t, err)
	require.Len(t, list, 3)

	listActive, err := store.ListByTenant(ctx, "acme", "", StatusActive)
	require.NoError(t, err)
	require.Len(t, listActive, 3)

	// Agent scope (#286): owner filtering within the tenant.
	listA, err := store.ListByTenant(ctx, "acme", "agent-a", "")
	require.NoError(t, err)
	require.Len(t, listA, 2)
	listB, err := store.ListByTenant(ctx, "acme", "agent-b", "")
	require.NoError(t, err)
	require.Len(t, listB, 1)
	require.Equal(t, s3.ID, listB[0].ID)
	listNone, err := store.ListByTenant(ctx, "acme", "agent-c", "")
	require.NoError(t, err)
	require.Empty(t, listNone, "unknown agent sees nothing, not everything")

	require.NoError(t, store.Complete(ctx, s2.ID, "acme", "", 0, 0))
	listAfter, err := store.ListByTenant(ctx, "acme", "", StatusCompleted)
	require.NoError(t, err)
	require.Len(t, listAfter, 1)
	require.Equal(t, s2.ID, listAfter[0].ID)

	// Agent + status compose.
	listAActive, err := store.ListByTenant(ctx, "acme", "agent-a", StatusActive)
	require.NoError(t, err)
	require.Len(t, listAActive, 1)
}

func TestIncrementStageCountAndGetStageCounts(t *testing.T) {
	db := filepath.Join(t.TempDir(), "evidence.db")
	store, err := NewStore(db)
	require.NoError(t, err)
	defer store.Close()

	ctx := context.Background()
	sess, err := store.Create(ctx, "acme", "agent-a", "", 0)
	require.NoError(t, err)

	require.NoError(t, store.IncrementStageCount(ctx, sess.ID, "generation"))
	require.NoError(t, store.IncrementStageCount(ctx, sess.ID, "generation"))
	require.NoError(t, store.IncrementStageCount(ctx, sess.ID, "judge"))
	require.NoError(t, store.IncrementStageCount(ctx, sess.ID, "commit"))

	counts, err := store.GetStageCounts(ctx, sess.ID)
	require.NoError(t, err)
	require.Equal(t, 2, counts.Generation)
	require.Equal(t, 1, counts.Judge)
	require.Equal(t, 1, counts.Commit)

	empty, err := store.GetStageCounts(ctx, "nonexistent-session")
	require.NoError(t, err)
	require.Equal(t, 0, empty.Generation)
	require.Equal(t, 0, empty.Judge)
	require.Equal(t, 0, empty.Commit)
}

func TestNewStore_MigratesLegacySessionsTable(t *testing.T) {
	db := filepath.Join(t.TempDir(), "evidence.db")

	rawDB, err := sql.Open("sqlite3", db)
	require.NoError(t, err)
	_, err = rawDB.ExecContext(context.Background(), `
	CREATE TABLE sessions (
		id TEXT PRIMARY KEY,
		tenant_id TEXT NOT NULL,
		agent_id TEXT NOT NULL,
		status TEXT NOT NULL,
		created_at DATETIME NOT NULL,
		updated_at DATETIME NOT NULL,
		completed_at DATETIME,
		total_cost REAL NOT NULL DEFAULT 0,
		total_tokens INTEGER NOT NULL DEFAULT 0
	);
	`)
	require.NoError(t, err)
	require.NoError(t, rawDB.Close())

	s, err := NewStore(db)
	require.NoError(t, err)
	defer s.Close()

	ctx := context.Background()
	ss, err := s.Create(ctx, "acme", "agent-a", "legacy table migration", 12.5)
	require.NoError(t, err)
	require.Equal(t, 12.5, ss.MaxCost)
	require.Equal(t, "legacy table migration", ss.Reasoning)

	got, err := s.Get(ctx, ss.ID, "acme")
	require.NoError(t, err)
	require.Equal(t, 12.5, got.MaxCost)
	require.Equal(t, "legacy table migration", got.Reasoning)
}

func TestGetOrCreateExternal_CreateAndReuse(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	a, err := s.GetOrCreateExternal(ctx, "acme", "coder-a", "sess-ext-1", SourceClientAsserted)
	require.NoError(t, err)
	require.NotEmpty(t, a.ID)
	require.NotEqual(t, "sess-ext-1", a.ID, "internal id stays opaque, never the asserted id")
	require.Equal(t, "sess-ext-1", a.ExternalSessionID)
	require.Equal(t, "coder-a", a.AgentID)
	require.Equal(t, SourceClientAsserted, a.Source)
	require.Equal(t, StatusActive, a.Status)

	// Same tuple → same row, not a duplicate.
	again, err := s.GetOrCreateExternal(ctx, "acme", "coder-a", "sess-ext-1", SourceClientAsserted)
	require.NoError(t, err)
	require.Equal(t, a.ID, again.ID)

	list, err := s.ListByTenant(ctx, "acme", "", "")
	require.NoError(t, err)
	require.Len(t, list, 1)
}

func TestGetOrCreateExternal_TupleIsolation(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	a, err := s.GetOrCreateExternal(ctx, "acme", "coder-a", "sess-shared", SourceClientAsserted)
	require.NoError(t, err)
	b, err := s.GetOrCreateExternal(ctx, "acme", "coder-b", "sess-shared", SourceClientAsserted)
	require.NoError(t, err)
	x, err := s.GetOrCreateExternal(ctx, "other", "coder-a", "sess-shared", SourceVendorAsserted)
	require.NoError(t, err)

	require.NotEqual(t, a.ID, b.ID, "same tenant, different caller → separate sessions")
	require.NotEqual(t, a.ID, x.ID, "different tenant → separate sessions")

	// Usage lands on the right row only.
	require.NoError(t, s.AddUsage(ctx, a.ID, 5, 100))
	gotB, err := s.GetByExternal(ctx, "acme", "coder-b", "sess-shared")
	require.NoError(t, err)
	require.Zero(t, gotB.TotalCost)
}

func TestGetByExternal_NotFound(t *testing.T) {
	s := newTestStore(t)
	_, err := s.GetByExternal(context.Background(), "acme", "coder-a", "nope")
	require.ErrorIs(t, err, ErrSessionNotFound)
}

// ListByExternalID (#271): the operator lookup bridging the external-id
// namespace evidence uses to the internal-id primary key — every matching row
// is returned so a cross-agent collision is visible, and tenant scoping holds.
func TestListByExternalID(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	a, err := s.GetOrCreateExternal(ctx, "acme", "coder-a", "sess-shared", SourceClientAsserted)
	require.NoError(t, err)
	b, err := s.GetOrCreateExternal(ctx, "acme", "coder-b", "sess-shared", SourceClientAsserted)
	require.NoError(t, err)
	_, err = s.GetOrCreateExternal(ctx, "other", "coder-a", "sess-shared", SourceVendorAsserted)
	require.NoError(t, err)

	all, err := s.ListByExternalID(ctx, "sess-shared", "")
	require.NoError(t, err)
	require.Len(t, all, 3, "unscoped operator read sees every asserting tuple")

	scoped, err := s.ListByExternalID(ctx, "sess-shared", "acme")
	require.NoError(t, err)
	require.Len(t, scoped, 2)
	ids := []string{scoped[0].ID, scoped[1].ID}
	require.ElementsMatch(t, []string{a.ID, b.ID}, ids)

	none, err := s.ListByExternalID(ctx, "no-such-external", "")
	require.NoError(t, err)
	require.Empty(t, none)

	internal, err := s.ListByExternalID(ctx, a.ID, "")
	require.NoError(t, err)
	require.Empty(t, internal, "internal ids live in a different namespace")
}

// Session-cap reservation lifecycle (#144): the returned view excludes the
// caller's own estimate but includes everyone else's; settle converts the
// estimate to actual spend; release floors at zero.
func TestSessionReservation_Lifecycle(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	sess, err := s.Create(ctx, "acme", "agent-a", "", 0)
	require.NoError(t, err)
	require.NoError(t, s.AddUsage(ctx, sess.ID, 2.0, 10))

	view1, err := s.ReserveSessionCost(ctx, sess.ID, 1.0, 0)
	require.NoError(t, err)
	require.Equal(t, 2.0, view1, "first reservation sees settled spend only (own estimate excluded)")

	view2, err := s.ReserveSessionCost(ctx, sess.ID, 0.5, 0)
	require.NoError(t, err)
	require.Equal(t, 3.0, view2, "second reservation sees the first one (2.0 + 1.0)")

	// Settle the first: estimate 1.0 leaves the reservation, actual 6.0 lands.
	require.NoError(t, s.SettleSessionUsage(ctx, sess.ID, 1.0, 6.0, 100))
	got, err := s.Get(ctx, sess.ID, "acme")
	require.NoError(t, err)
	require.Equal(t, 8.0, got.TotalCost)
	require.Equal(t, 0.5, got.ReservedCost)
	require.Equal(t, 110, got.TotalTokens)

	// Release the second; floor at zero even if released twice.
	require.NoError(t, s.ReleaseSessionReservation(ctx, sess.ID, 0.5))
	require.NoError(t, s.ReleaseSessionReservation(ctx, sess.ID, 0.5))
	got, err = s.Get(ctx, sess.ID, "acme")
	require.NoError(t, err)
	require.Zero(t, got.ReservedCost)

	_, err = s.ReserveSessionCost(ctx, "no-such-session", 1.0, 0)
	require.ErrorIs(t, err, ErrSessionNotFound)
}

// A leaked reservation (crash between reserve and settle) heals on the next
// touch once the row has been idle past staleAfter.
func TestSessionReservation_StaleHeal(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	sess, err := s.Create(ctx, "acme", "agent-a", "", 0)
	require.NoError(t, err)
	_, err = s.ReserveSessionCost(ctx, sess.ID, 3.0, 0)
	require.NoError(t, err)

	// Backdate the row's activity to simulate a crash 1h ago.
	_, err = s.db.ExecContext(ctx, `UPDATE sessions SET updated_at = ? WHERE id = ?`,
		time.Now().UTC().Add(-time.Hour), sess.ID)
	require.NoError(t, err)

	view, err := s.ReserveSessionCost(ctx, sess.ID, 1.0, 15*time.Minute)
	require.NoError(t, err)
	require.Zero(t, view, "stale reservation healed before reserving — view shows settled spend only")

	got, err := s.Get(ctx, sess.ID, "acme")
	require.NoError(t, err)
	require.Equal(t, 1.0, got.ReservedCost, "only the fresh reservation remains")
}

// Concurrent reservations serialize: every reserver sees a distinct,
// monotonically growing view — the property the gateway's hard session cap
// rests on (#144). Run with -race in CI.
func TestSessionReservation_ConcurrentSerialization(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	sess, err := s.Create(ctx, "acme", "agent-a", "", 0)
	require.NoError(t, err)

	const n = 8
	views := make([]float64, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			v, err := s.ReserveSessionCost(ctx, sess.ID, 1.0, 0)
			require.NoError(t, err)
			views[i] = v
		}(i)
	}
	wg.Wait()

	sort.Float64s(views)
	for i, v := range views {
		require.Equal(t, float64(i), v,
			"reserver %d must see exactly the %d prior reservations — identical views would mean a burst slipped the cap", i, i)
	}
}

func TestGet_TenantScoped(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	ss, err := s.Create(ctx, "acme", "agent-a", "r", 0)
	require.NoError(t, err)

	_, err = s.Get(ctx, ss.ID, "other-tenant")
	require.ErrorIs(t, err, ErrSessionNotFound, "cross-tenant read must be indistinguishable from missing (#215)")

	got, err := s.Get(ctx, ss.ID, "acme")
	require.NoError(t, err)
	require.Equal(t, ss.ID, got.ID)

	unscoped, err := s.Get(ctx, ss.ID, "")
	require.NoError(t, err, "empty tenant = admin/internal unscoped read")
	require.Equal(t, ss.ID, unscoped.ID)
}

func TestComplete_TenantScoped(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	ss, err := s.Create(ctx, "acme", "agent-a", "r", 0)
	require.NoError(t, err)

	err = s.Complete(ctx, ss.ID, "other-tenant", "", 0, 0)
	require.ErrorIs(t, err, ErrSessionNotFound, "cross-tenant complete must not mutate (#215)")
	got, err := s.Get(ctx, ss.ID, "acme")
	require.NoError(t, err)
	require.Equal(t, StatusActive, got.Status, "session must remain active after cross-tenant attempt")

	// Agent scope is enforced in the UPDATE itself (#286 review, P1): a
	// non-owning agent cannot complete the session, and the failed attempt
	// is indistinguishable from a missing session.
	err = s.Complete(ctx, ss.ID, "acme", "agent-b", 0, 0)
	require.ErrorIs(t, err, ErrSessionNotFound, "cross-agent complete must not mutate")
	got, err = s.Get(ctx, ss.ID, "acme")
	require.NoError(t, err)
	require.Equal(t, StatusActive, got.Status, "session must remain active after cross-agent attempt")

	require.NoError(t, s.Complete(ctx, ss.ID, "acme", "agent-a", 0, 0))
	got, err = s.Get(ctx, ss.ID, "acme")
	require.NoError(t, err)
	require.Equal(t, StatusCompleted, got.Status)
}

func TestPurgeOlderThan(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	old, err := s.GetOrCreateExternal(ctx, "acme", "coder-a", "sess-old", SourceClientAsserted)
	require.NoError(t, err)
	require.NoError(t, s.IncrementStageCount(ctx, old.ID, "generation"))
	fresh, err := s.GetOrCreateExternal(ctx, "acme", "coder-a", "sess-fresh", SourceClientAsserted)
	require.NoError(t, err)

	// Age the old row.
	_, err = s.db.ExecContext(ctx, `UPDATE sessions SET updated_at = ? WHERE id = ?`,
		time.Now().UTC().Add(-48*time.Hour), old.ID)
	require.NoError(t, err)

	n, err := s.PurgeOlderThan(ctx, time.Now().UTC().Add(-24*time.Hour))
	require.NoError(t, err)
	require.Equal(t, int64(1), n)

	_, err = s.GetByExternal(ctx, "acme", "coder-a", "sess-old")
	require.ErrorIs(t, err, ErrSessionNotFound)
	_, err = s.GetByExternal(ctx, "acme", "coder-a", "sess-fresh")
	require.NoError(t, err)
	_ = fresh
	counts, err := s.GetStageCounts(ctx, old.ID)
	require.NoError(t, err)
	require.Zero(t, counts.Generation, "stage counts purged with the session")
}

func TestValidateExternalID(t *testing.T) {
	// Valid: empty, and token-charset ids the demo uses.
	for _, ok := range []string{"", "sess-governed-1783431294", "sess_abc.123", "A1~b|c"} {
		require.NoError(t, ValidateExternalID(ok), "should accept %q", ok)
	}
	// Invalid: hostile charset (space, angle brackets, injection) and oversize.
	for _, bad := range []string{"bad id", "<script>", "a b\tc", "with/slash"} {
		require.Error(t, ValidateExternalID(bad), "should reject %q", bad)
	}
	require.Error(t, ValidateExternalID(strings.Repeat("a", 129)))
	require.NoError(t, ValidateExternalID(strings.Repeat("a", 128)))
}

// TestPurgeOlderThanForAgent (#267 review): in a fleet each agent's own
// retention governs ITS rows — the scoped purge deletes exactly one
// (tenant, agent)'s expired sessions and never touches a sibling's.
func TestPurgeOlderThanForAgent(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	shortRetention, err := s.Create(ctx, "acme", "support", "", 0)
	require.NoError(t, err)
	longRetention, err := s.Create(ctx, "acme", "coding", "", 0)
	require.NoError(t, err)
	otherTenant, err := s.Create(ctx, "globex", "support", "", 0)
	require.NoError(t, err)

	// Age every row past the cutoff.
	old := time.Now().UTC().Add(-48 * time.Hour)
	for _, id := range []string{shortRetention.ID, longRetention.ID, otherTenant.ID} {
		_, err := s.db.ExecContext(ctx, `UPDATE sessions SET updated_at = ? WHERE id = ?`, old, id)
		require.NoError(t, err)
	}

	// Purge ONLY acme/support with a 24h retention cutoff.
	n, err := s.PurgeOlderThanForAgent(ctx, "acme", "support", time.Now().UTC().Add(-24*time.Hour))
	require.NoError(t, err)
	require.Equal(t, int64(1), n)

	_, err = s.Get(ctx, shortRetention.ID, "acme")
	require.Error(t, err, "the scoped agent's expired session is purged")
	_, err = s.Get(ctx, longRetention.ID, "acme")
	require.NoError(t, err, "a sibling agent's rows survive — its own retention governs them")
	_, err = s.Get(ctx, otherTenant.ID, "globex")
	require.NoError(t, err, "another tenant's same-named agent survives")
}

// ApplyUsageOnce charges a session exactly once per application id, under
// retries and under concurrent appliers (the delegated settlement ledger's
// crash-recovery contract, #482).
func TestApplyUsageOnce_ExactlyOnce(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()
	sess, err := store.GetOrCreateExternal(ctx, "acme", "bot", "ext-1", "client_asserted")
	require.NoError(t, err)
	_, err = store.ReserveSessionCost(ctx, sess.ID, 0.5, time.Minute)
	require.NoError(t, err)

	applied, err := store.ApplyUsageOnce(ctx, "app-1", sess.ID, 0.5, 0.3, 42)
	require.NoError(t, err)
	assert.True(t, applied)
	applied, err = store.ApplyUsageOnce(ctx, "app-1", sess.ID, 0.5, 0.3, 42)
	require.NoError(t, err)
	assert.False(t, applied, "a retry of the same application is a no-op")
	got, err := store.Get(ctx, sess.ID, "acme")
	require.NoError(t, err)
	assert.InDelta(t, 0.3, got.TotalCost, 1e-9)
	assert.Equal(t, 42, got.TotalTokens)
	assert.InDelta(t, 0, got.ReservedCost, 1e-9)

	var wg sync.WaitGroup
	var wins atomic.Int32
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, err := store.ApplyUsageOnce(ctx, "app-2", sess.ID, 0, 0.1, 1)
			if err == nil && ok {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	assert.Equal(t, int32(1), wins.Load(), "sixteen concurrent appliers, one application")
	got, err = store.Get(ctx, sess.ID, "acme")
	require.NoError(t, err)
	assert.InDelta(t, 0.4, got.TotalCost, 1e-9)
	_, err = store.ApplyUsageOnce(ctx, "", sess.ID, 0, 0.1, 1)
	require.Error(t, err)
	ok, err := store.UsageApplied(ctx, "app-2")
	require.NoError(t, err)
	assert.True(t, ok)
}

// ---- session ownership (#644) ---------------------------------------------

// The owner is written with the row and never changes: a later establish
// with another owner, or none, reads the first one back.
func TestEstablishExternal_OwnerIsSetOnceAndNeverChanges(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	owned, err := s.EstablishExternal(ctx, "acme", "uc", "sess-1", SourceClientAsserted, "p-alice")
	require.NoError(t, err)
	require.Equal(t, "p-alice", owned.OwnerPrincipalID)
	for _, other := range []string{"p-bob", "", "p-alice"} {
		again, err := s.EstablishExternal(ctx, "acme", "uc", "sess-1", SourceClientAsserted, other)
		require.NoError(t, err)
		require.Equal(t, owned.ID, again.ID)
		require.Equal(t, "p-alice", again.OwnerPrincipalID, "establish as %q must not change the owner", other)
	}

	// An unknown-owner session stays unknown: it is never bound afterwards.
	unknown, err := s.GetOrCreateExternal(ctx, "acme", "uc", "sess-2", SourceClientAsserted)
	require.NoError(t, err)
	require.Empty(t, unknown.OwnerPrincipalID)
	again, err := s.EstablishExternal(ctx, "acme", "uc", "sess-2", SourceClientAsserted, "p-alice")
	require.NoError(t, err)
	require.Empty(t, again.OwnerPrincipalID)
	// Usage and completion do not touch it either.
	require.NoError(t, s.AddUsage(ctx, owned.ID, 1, 10))
	got, err := s.GetByExternal(ctx, "acme", "uc", "sess-1")
	require.NoError(t, err)
	require.Equal(t, "p-alice", got.OwnerPrincipalID)

	// The same id in another use case or tenant is another session.
	elsewhere, err := s.EstablishExternal(ctx, "acme", "uc-2", "sess-1", SourceClientAsserted, "p-bob")
	require.NoError(t, err)
	require.Equal(t, "p-bob", elsewhere.OwnerPrincipalID)

	owner, found, err := s.SessionOwner(ctx, "acme", "uc", "sess-1")
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, "p-alice", owner)
	owner, found, err = s.SessionOwner(ctx, "acme", "uc", "sess-2")
	require.NoError(t, err)
	require.True(t, found)
	require.Empty(t, owner)
	_, found, err = s.SessionOwner(ctx, "acme", "uc", "never-seen")
	require.NoError(t, err)
	require.False(t, found, "reading an owner never creates a session")
	_, err = s.GetByExternal(ctx, "acme", "uc", "never-seen")
	require.ErrorIs(t, err, ErrSessionNotFound)

	// The owner is management information: it is not in the session's JSON.
	raw, err := json.Marshal(owned)
	require.NoError(t, err)
	require.NotContains(t, string(raw), "p-alice")
	require.NotContains(t, string(raw), "owner")
}

// Concurrent first requests of different consumers for one new session id:
// exactly one becomes the owner, and every caller is told the same owner.
func TestEstablishExternal_ConcurrentFirstRequestsAgreeOnOneOwner(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	owners := []string{"p-alice", "p-bob", "", "p-carol", "p-alice", "", "p-bob", "p-dave"}

	for round := 0; round < 20; round++ {
		id := fmt.Sprintf("sess-race-%d", round)
		seen := make([]string, len(owners))
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i, owner := range owners {
			wg.Add(1)
			go func(i int, owner string) {
				defer wg.Done()
				<-start
				sess, err := s.EstablishExternal(ctx, "acme", "uc", id, SourceClientAsserted, owner)
				require.NoError(t, err)
				seen[i] = sess.ID + "|" + sess.OwnerPrincipalID
			}(i, owner)
		}
		close(start)
		wg.Wait()
		for i := range seen {
			require.Equal(t, seen[0], seen[i], "every caller must read the one established row and owner")
		}
		stored, err := s.GetByExternal(ctx, "acme", "uc", id)
		require.NoError(t, err)
		require.Equal(t, seen[0], stored.ID+"|"+stored.OwnerPrincipalID)
		require.Contains(t, owners, stored.OwnerPrincipalID, "the owner is one of the callers, never a mixture")
	}
}

// A database written before ownership existed: the column is added, every
// existing session reads back as unknown owner and stays that way.
func TestNewStore_MigratesSessionsWithoutOwnerColumn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "evidence.db")
	s, err := NewStore(path)
	require.NoError(t, err)
	ctx := context.Background()
	legacy, err := s.GetOrCreateExternal(ctx, "acme", "uc", "sess-legacy", SourceClientAsserted)
	require.NoError(t, err)
	require.NoError(t, s.AddUsage(ctx, legacy.ID, 2.5, 100))
	require.NoError(t, s.Close())

	// Put the table back into its pre-#644 shape.
	raw, err := sql.Open("sqlite3", path)
	require.NoError(t, err)
	_, err = raw.ExecContext(ctx, `ALTER TABLE sessions DROP COLUMN owner_principal_id`)
	require.NoError(t, err)
	require.NoError(t, raw.Close())

	// A reader that opens it before the writer has upgraded still works.
	reader, err := OpenReadOnly(path)
	require.NoError(t, err)
	got, err := reader.GetByExternal(ctx, "acme", "uc", "sess-legacy")
	require.NoError(t, err)
	require.Empty(t, got.OwnerPrincipalID)
	require.Equal(t, 2.5, got.TotalCost)
	rows, err := reader.ListRecent(ctx, "acme", "", "", Cursor{}, 10)
	require.NoError(t, err)
	require.Len(t, rows, 1)
	require.NoError(t, reader.Close())

	// The writer migrates: additive, nothing rewritten, owner unknown.
	s, err = NewStore(path)
	require.NoError(t, err)
	defer s.Close()
	got, err = s.GetByExternal(ctx, "acme", "uc", "sess-legacy")
	require.NoError(t, err)
	require.Equal(t, legacy.ID, got.ID)
	require.Equal(t, 2.5, got.TotalCost)
	require.Empty(t, got.OwnerPrincipalID, "a legacy session is unknown-owner")
	again, err := s.EstablishExternal(ctx, "acme", "uc", "sess-legacy", SourceClientAsserted, "p-alice")
	require.NoError(t, err)
	require.Empty(t, again.OwnerPrincipalID, "and is never assigned an owner retrospectively")
	fresh, err := s.EstablishExternal(ctx, "acme", "uc", "sess-new", SourceClientAsserted, "p-alice")
	require.NoError(t, err)
	require.Equal(t, "p-alice", fresh.OwnerPrincipalID)
}
