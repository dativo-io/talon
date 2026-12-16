package session

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOpenReadOnly_SessionsConcurrentWithWriter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "evidence.db")
	ctx := context.Background()
	writer, err := NewStore(path)
	require.NoError(t, err)
	defer writer.Close()

	reader, err := OpenReadOnly(path)
	require.NoError(t, err)
	defer reader.Close()
	assert.True(t, reader.ReadOnly())

	s1, err := writer.Create(ctx, "default", "bot", "", 0)
	require.NoError(t, err)
	got, err := reader.Get(ctx, s1.ID, "default")
	require.NoError(t, err)
	assert.Equal(t, s1.ID, got.ID)

	rows, err := reader.ListRecent(ctx, "default", "", "", Cursor{}, 10)
	require.NoError(t, err)
	assert.Len(t, rows, 1)

	_, err = reader.Create(ctx, "default", "bot", "", 0)
	require.Error(t, err, "read-only session store refuses writes")

	missing := filepath.Join(t.TempDir(), "none.db")
	_, err = OpenReadOnly(missing)
	require.Error(t, err)
	_, statErr := os.Stat(missing)
	assert.True(t, os.IsNotExist(statErr))
}

// TestOpenForInspection_Sessions (#723): a store without the session table
// is ErrNoSessions and stays without it; a store no process has open is read
// without adding a -wal or -shm file; a live writer's commits are seen.
func TestOpenForInspection_Sessions(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	// Evidence only: a file another store created, no session table.
	other := filepath.Join(dir, "other.db")
	db, err := sql.Open("sqlite3", other+"?_journal_mode=WAL")
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `CREATE TABLE evidence (id TEXT PRIMARY KEY)`)
	require.NoError(t, err)
	require.NoError(t, db.Close())
	_, err = OpenForInspection(other)
	require.ErrorIs(t, err, ErrNoSessions)
	ro, err := OpenReadOnly(other)
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrNoSessions, "OpenReadOnly keeps its error")
	assert.Nil(t, ro)

	path := filepath.Join(dir, "evidence.db")
	writer, err := NewStore(path)
	require.NoError(t, err)
	s1, err := writer.Create(ctx, "default", "bot", "", 0)
	require.NoError(t, err)
	require.NoError(t, writer.Close())
	before, err := os.ReadFile(path)
	require.NoError(t, err)

	reader, err := OpenForInspection(path)
	require.NoError(t, err)
	got, err := reader.Get(ctx, s1.ID, "default")
	require.NoError(t, err)
	assert.Equal(t, s1.ID, got.ID)
	require.NoError(t, reader.Close())
	for _, side := range []string{"-wal", "-shm"} {
		_, err := os.Stat(path + side)
		assert.True(t, os.IsNotExist(err), "inspection created %s", side)
	}
	after, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, before, after, "inspection changed the store file")

	writer, err = NewStore(path)
	require.NoError(t, err)
	defer writer.Close()
	live, err := OpenForInspection(path)
	require.NoError(t, err)
	defer live.Close()
	s2, err := writer.Create(ctx, "default", "bot", "", 0)
	require.NoError(t, err)
	got, err = live.Get(ctx, s2.ID, "default")
	require.NoError(t, err, "a commit made after the inspection opened is seen")
	assert.Equal(t, s2.ID, got.ID)
}
