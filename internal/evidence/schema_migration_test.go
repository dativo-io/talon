package evidence

import (
	"context"
	"database/sql"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var addedColumns = []string{"session_id", "stage", "candidate_index", "judge_score", "selected", "plan_id", "graph_run_id"}

func columnsOf(t *testing.T, db *sql.DB, table string) map[string]bool {
	t.Helper()
	rows, err := db.QueryContext(context.Background(), `SELECT name FROM pragma_table_info(?)`, table)
	require.NoError(t, err)
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var n string
		require.NoError(t, rows.Scan(&n))
		out[n] = true
	}
	return out
}

// Several processes opening a new store at once (two `talon agents add` on
// a fresh installation): each must have every column. The columns used to
// be added by an ALTER whose error was ignored, so a process that lost the
// lock race ran without session_id and its registration read failed with
// "no such column" (#575).
func TestNewStore_ConcurrentFirstOpensHaveEveryColumn(t *testing.T) {
	for round := 0; round < 5; round++ {
		path := filepath.Join(t.TempDir(), "evidence.db")
		const n = 8
		var wg sync.WaitGroup
		stores := make([]*Store, n)
		errs := make([]error, n)
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				stores[i], errs[i] = NewStore(path, testSigningKey)
			}(i)
		}
		wg.Wait()
		for i := 0; i < n; i++ {
			require.NoError(t, errs[i], "round %d store %d", round, i)
			for _, table := range []string{"evidence", "step_evidence"} {
				cols := columnsOf(t, stores[i].DB(), table)
				for _, c := range addedColumns {
					assert.True(t, cols[c], "round %d store %d: %s.%s", round, i, table, c)
				}
			}
			_, _, err := stores[i].UnresolvedRegistrationIntents(context.Background(), "", 10)
			assert.NoError(t, err, "the registration read names session_id")
			require.NoError(t, stores[i].Close())
		}
	}
}

// A store created before the columns existed gains them on open, and its
// records still verify.
func TestNewStore_OldSchemaGainsTheColumns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "evidence.db")
	old, err := sql.Open("sqlite3", path)
	require.NoError(t, err)
	_, err = old.ExecContext(context.Background(), `CREATE TABLE evidence (id TEXT PRIMARY KEY, correlation_id TEXT NOT NULL, timestamp TIMESTAMP NOT NULL,
		tenant_id TEXT NOT NULL, agent_id TEXT NOT NULL, invocation_type TEXT NOT NULL, evidence_json TEXT NOT NULL, signature TEXT NOT NULL);
		CREATE TABLE step_evidence (id TEXT PRIMARY KEY, correlation_id TEXT NOT NULL, tenant_id TEXT NOT NULL, agent_id TEXT NOT NULL,
		step_index INTEGER NOT NULL, step_type TEXT NOT NULL, tool_name TEXT, step_json TEXT NOT NULL, signature TEXT NOT NULL, timestamp TIMESTAMP NOT NULL);`)
	require.NoError(t, err)
	require.NoError(t, old.Close())

	s, err := NewStore(path, testSigningKey)
	require.NoError(t, err)
	defer s.Close()
	for _, table := range []string{"evidence", "step_evidence"} {
		cols := columnsOf(t, s.DB(), table)
		for _, c := range addedColumns {
			assert.True(t, cols[c], "%s.%s", table, c)
		}
	}
	ev := &Evidence{ID: "req_old", CorrelationID: "c", Timestamp: time.Now().UTC(), TenantID: "t", AgentID: "a", InvocationType: "gateway", SessionID: "s1"}
	require.NoError(t, s.Store(context.Background(), ev))
	ok, err := s.Verify(context.Background(), "req_old")
	require.NoError(t, err)
	assert.True(t, ok)
}
