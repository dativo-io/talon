package evidence

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// columnFixture is one store with two signed gateway records of use case
// uca in tenant acme, session s1, written today with a cost of 1.00 each.
// tampered is the record whose row a test changes; other stays as written.
type columnFixture struct {
	store           *Store
	tampered, other *Evidence
	now             time.Time
}

func newColumnFixture(t *testing.T) *columnFixture {
	t.Helper()
	s := newTestStore(t)
	now := time.Now().UTC()
	mk := func(id string, at time.Time) *Evidence {
		ev := &Evidence{
			ID: id, CorrelationID: "corr_" + id, SessionID: "s1", Timestamp: at,
			TenantID: "acme", AgentID: "uca", InvocationType: "gateway",
			PolicyDecision: PolicyDecision{Allowed: true, Action: "allow"},
			Execution:      Execution{Cost: 1.0, Currency: "EUR", ModelUsed: "gpt-4o-mini"},
		}
		require.NoError(t, s.Store(context.Background(), ev))
		return ev
	}
	return &columnFixture{store: s, tampered: mk("req_tampered", now.Add(-time.Second)), other: mk("req_other", now.Add(-2*time.Second)), now: now}
}

// set changes one column of the tampered record's row, as anyone with write
// access to evidence.db can: the signed JSON and the signature are untouched.
func (f *columnFixture) set(t *testing.T, column string, value any) {
	t.Helper()
	_, err := f.store.DB().ExecContext(context.Background(), `UPDATE evidence SET `+column+` = ? WHERE id = ?`, value, f.tampered.ID)
	require.NoError(t, err)
}

// D3, part 1: what a changed indexed column silently changes. The read
// paths that select, group or window by a column trust it; these tests pin
// that (it remains true after the fix: aggregates do not verify records).
func TestIndexedColumns_AggregatesTrustTheColumns(t *testing.T) {
	ctx := context.Background()
	dayStart := time.Date(time.Now().UTC().Year(), time.Now().UTC().Month(), time.Now().UTC().Day(), 0, 0, 0, 0, time.UTC)
	tomorrow := dayStart.Add(24 * time.Hour)

	t.Run("agent_id moves spend, traffic and listings to another use case", func(t *testing.T) {
		f := newColumnFixture(t)
		f.set(t, "agent_id", "ucb")
		byAgent, err := f.store.CostByAgent(ctx, "acme", dayStart, tomorrow) // budget admission and the fleet's spend
		require.NoError(t, err)
		assert.InDelta(t, 1.0, byAgent["uca"], 1e-9)
		assert.InDelta(t, 1.0, byAgent["ucb"], 1e-9)
		total, err := f.store.CostTotal(ctx, "acme", "ucb", dayStart, tomorrow) // talon costs --agent
		require.NoError(t, err)
		assert.InDelta(t, 1.0, total, 1e-9)
		traffic, err := f.store.AgentTrafficStats(ctx, "acme", dayStart, tomorrow) // attention signals
		require.NoError(t, err)
		assert.Equal(t, 1, traffic["ucb"].Requests)
		newest, err := f.store.NewestByType(ctx, "acme", "ucb", "gateway", 1) // a use case's observed traffic and status
		require.NoError(t, err)
		require.Len(t, newest, 1)
		listed, err := f.store.List(ctx, "acme", "ucb", time.Time{}, time.Time{}, 10) // talon audit list --agent ucb
		require.NoError(t, err)
		require.Len(t, listed, 1)
		assert.Equal(t, "uca", listed[0].AgentID, "the listing selects by the column and shows the signed body")
	})

	t.Run("tenant_id moves a record and its spend to another tenant", func(t *testing.T) {
		f := newColumnFixture(t)
		f.set(t, "tenant_id", "globex")
		acme, err := f.store.CostTotal(ctx, "acme", "", dayStart, tomorrow) // tenant daily cap, metrics snapshot
		require.NoError(t, err)
		assert.InDelta(t, 1.0, acme, 1e-9)
		globex, err := f.store.CostTotal(ctx, "globex", "", dayStart, tomorrow)
		require.NoError(t, err)
		assert.InDelta(t, 1.0, globex, 1e-9)
		listed, err := f.store.ListIndex(ctx, "globex", "", time.Time{}, time.Time{}, 10, "", "", "") // console recent decisions
		require.NoError(t, err)
		require.Len(t, listed, 1)
		assert.Equal(t, "acme", listed[0].TenantID, "another tenant's listing returns acme's record")
		inTenant, err := f.store.ListByCorrelationIDLimit(ctx, f.tampered.CorrelationID, "acme", 10) // the console's lifecycle and search reads
		require.NoError(t, err)
		assert.Empty(t, inTenant, "the record left its own tenant's reads")
	})

	t.Run("timestamp moves spend out of its window", func(t *testing.T) {
		f := newColumnFixture(t)
		f.set(t, "timestamp", f.tampered.Timestamp.AddDate(0, 0, -40))
		total, err := f.store.CostTotal(ctx, "acme", "uca", dayStart, tomorrow)
		require.NoError(t, err)
		assert.InDelta(t, 1.0, total, 1e-9, "one of the two records left today's window")
	})

	t.Run("session_id moves a record to another session", func(t *testing.T) {
		f := newColumnFixture(t)
		f.set(t, "session_id", "s2")
		recs, err := f.store.ListBySessionID(ctx, "s2") // talon audit list/verify --session, session views
		require.NoError(t, err)
		require.Len(t, recs, 1)
		assert.Equal(t, "s1", recs[0].SessionID)
		total, err := f.store.CostTotal(ctx, "acme", "uca", dayStart, tomorrow)
		require.NoError(t, err)
		assert.InDelta(t, 2.0, total, 1e-9, "spend is windowed by tenant, use case and time, not by session; session caps read the session store")
		traffic, err := f.store.AgentTrafficStats(ctx, "acme", dayStart, tomorrow)
		require.NoError(t, err)
		assert.Equal(t, 2, traffic["uca"].Requests)
	})
}

// D3, part 2: a record whose stored columns differ from its signed body does
// not verify, on every path that verifies a stored record; the neighbour that
// was not changed still verifies.
func TestIndexedColumns_ARecordMovedAfterSigningDoesNotVerify(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		column string
		value  func(f *columnFixture) any
	}{
		{"tenant_id", func(*columnFixture) any { return "globex" }},
		{"agent_id", func(*columnFixture) any { return "ucb" }},
		{"session_id", func(*columnFixture) any { return "s2" }},
		{"session_id", func(*columnFixture) any { return "" }},
		{"timestamp", func(f *columnFixture) any { return f.tampered.Timestamp.AddDate(0, 0, -40) }},
		{"correlation_id", func(*columnFixture) any { return "corr_req_other" }},
		{"invocation_type", func(*columnFixture) any { return "budget_threshold" }},
	} {
		t.Run(tc.column, func(t *testing.T) {
			f := newColumnFixture(t)
			f.set(t, tc.column, tc.value(f))

			ok, err := f.store.Verify(ctx, f.tampered.ID) // talon audit verify <id>, memory verify
			require.NoError(t, err)
			assert.False(t, ok)
			d, err := f.store.Detail(ctx, f.tampered.ID) // the console's signature status
			require.NoError(t, err)
			assert.Equal(t, "invalid", d.Verification.State)
			assert.Equal(t, tc.column, d.Record.ColumnMismatch(), "the reason names the column, not its values")
			total, invalid, first, err := f.store.VerifyStored(ctx) // talon backup verify
			require.NoError(t, err)
			assert.Equal(t, [2]int{2, 1}, [2]int{total, invalid})
			assert.Equal(t, f.tampered.ID+": stored column(s) "+tc.column+" differ from the signed record", first)
			byCorr, err := f.store.ListByCorrelationID(ctx, f.tampered.CorrelationID) // audit verify --operation, --failover
			require.NoError(t, err)
			for _, r := range byCorr {
				if r.ID == f.tampered.ID {
					assert.False(t, f.store.VerifyRecord(r))
				}
			}

			ok, err = f.store.Verify(ctx, f.other.ID)
			require.NoError(t, err)
			assert.True(t, ok, "the record that was not changed still verifies")
		})
	}
}

// A row written before the session_id column existed (v1.2.x; v1.3 added the
// column without a backfill) holds NULL there while its signed body names
// its session. That is "not recorded", not a change: the record verifies, in
// one read and in the store-wide pass backup verification runs, so an
// installation that started on v1.2.x can still verify its evidence and its
// backups after upgrading. Every later write stores a value (empty
// included), which is compared.
func TestIndexedColumns_RowFromBeforeTheSessionColumnVerifies(t *testing.T) {
	ctx := context.Background()
	f := newColumnFixture(t)
	f.set(t, "session_id", nil)

	ok, err := f.store.Verify(ctx, f.tampered.ID)
	require.NoError(t, err)
	assert.True(t, ok)
	d, err := f.store.Detail(ctx, f.tampered.ID)
	require.NoError(t, err)
	assert.Empty(t, d.Record.ColumnMismatch())
	total, invalid, first, err := f.store.VerifyStored(ctx)
	require.NoError(t, err)
	assert.Equal(t, [2]int{2, 0}, [2]int{total, invalid}, first)
}

// Records that were not read from a store row (an exported file, a record
// being written) carry no columns: only the signature decides.
func TestIndexedColumns_RecordsWithoutARowAreBodyOnly(t *testing.T) {
	f := newColumnFixture(t)
	assert.Empty(t, f.tampered.ColumnMismatch())
	assert.True(t, f.store.VerifyRecord(f.tampered))
	f.set(t, "agent_id", "ucb")
	assert.True(t, f.store.VerifyRecord(f.tampered), "the in-memory record has no row to disagree with")
}

// The same instant in another stored form is not a change: a column written
// with an offset, or without fractional seconds that are zero, verifies.
func TestIndexedColumns_SameInstantInAnotherFormVerifies(t *testing.T) {
	ctx := context.Background()
	f := newColumnFixture(t)
	berlin := time.FixedZone("CET", 3600)
	f.set(t, "timestamp", f.tampered.Timestamp.In(berlin).Format("2006-01-02 15:04:05.999999999-07:00"))
	ok, err := f.store.Verify(ctx, f.tampered.ID)
	require.NoError(t, err)
	assert.True(t, ok)
	f.set(t, "timestamp", f.tampered.Timestamp.Format(time.RFC3339Nano))
	ok, err = f.store.Verify(ctx, f.tampered.ID)
	require.NoError(t, err)
	assert.True(t, ok)
}
