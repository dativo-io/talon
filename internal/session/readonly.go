package session

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
)

// OpenReadOnly opens an existing session store for reading only (#535): a
// `mode=ro` SQLite connection that runs no schema statement and cannot write;
// a missing file is an error, never a new empty store. WAL readers coexist
// with the writing `talon serve` process. Only the read methods are
// meaningful on the returned Store.
func OpenReadOnly(dbPath string) (*Store, error) {
	return openReadOnly(dbPath, false)
}

// ErrNoSessions means the store file exists but holds no session table yet:
// nothing that records sessions (`talon serve`, `talon run`) has opened it.
// Only OpenForInspection returns it.
var ErrNoSessions = errors.New("no session has been recorded in this store yet")

// OpenForInspection opens an existing session store for one short read by
// a CLI command (#723), as evidence.OpenForInspection does: when no process
// has the store open (no -wal file) the connection is immutable, so the
// read leaves no -wal or -shm file behind; otherwise it is OpenReadOnly. A
// file without the session table is ErrNoSessions.
func OpenForInspection(dbPath string) (*Store, error) {
	_, err := os.Stat(dbPath + "-wal")
	s, err := openReadOnly(dbPath, errors.Is(err, os.ErrNotExist))
	if err != nil && strings.Contains(err.Error(), "no such table: sessions") {
		return nil, ErrNoSessions
	}
	return s, err
}

func openReadOnly(dbPath string, immutable bool) (*Store, error) {
	if strings.TrimSpace(dbPath) == "" || dbPath == ":memory:" || strings.ContainsAny(dbPath, "?#") {
		return nil, fmt.Errorf("session store: read-only open needs a plain file path, got %q", dbPath)
	}
	dsn := "file:" + dbPath + "?mode=ro&_busy_timeout=5000"
	if immutable {
		dsn += "&immutable=1"
	}
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		return nil, fmt.Errorf("opening session database read-only: %w", err)
	}
	if _, err := db.ExecContext(context.Background(), `SELECT 1 FROM sessions LIMIT 0`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("session store at %s is not readable: %w", dbPath, err)
	}
	// A database last written by a release without session ownership (#644)
	// has no owner column, and this connection cannot add it: every row then
	// reads as unknown owner, which is what such a row is.
	cols := sessionColumns
	if _, err := db.ExecContext(context.Background(), `SELECT owner_principal_id FROM sessions LIMIT 0`); err != nil {
		cols = legacySessionColumns
	}
	return &Store{db: db, readOnly: true, cols: cols}, nil
}

// ReadOnly reports whether the store was opened with OpenReadOnly.
func (s *Store) ReadOnly() bool { return s.readOnly }
