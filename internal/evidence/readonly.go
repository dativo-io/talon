package evidence

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
)

// OpenReadOnly opens an existing evidence store for reading only (#535): the
// SQLite connection is `mode=ro`, so no schema statement, migration, index
// creation or write can run through it, and a missing file is an error rather
// than a freshly created empty store. WAL readers coexist with a live writer
// (`talon serve`) without blocking it. The returned Store answers every read
// method; Store and the other writers fail with SQLite's read-only error.
//
// This is the console process's door into the shared store: it must see
// exactly what the CLI sees and never mutate it.
func OpenReadOnly(dbPath, signingKey string) (*Store, error) {
	return openReadOnly(dbPath, signingKey, false)
}

// OpenForInspection opens an existing evidence store for one short read by a
// CLI command (#723); long-lived readers such as the console use
// OpenReadOnly.
//
// It differs from OpenReadOnly only when no process has the store open,
// which SQLite shows by the absence of the -wal file: a mode=ro connection
// to a WAL database would then create the -wal and -shm files and, unable
// to remove them, leave them behind. OpenForInspection opens such a store
// immutable instead, so the read adds no file to the data directory. While
// a writer has the store open (the -wal file exists) it is OpenReadOnly. A
// writer that starts during an immutable read is not seen by it; the read
// never writes to the store either way.
func OpenForInspection(dbPath, signingKey string) (*Store, error) {
	_, err := os.Stat(dbPath + "-wal")
	return openReadOnly(dbPath, signingKey, errors.Is(err, os.ErrNotExist))
}

func openReadOnly(dbPath, signingKey string, immutable bool) (*Store, error) {
	if strings.TrimSpace(dbPath) == "" || dbPath == ":memory:" || strings.ContainsAny(dbPath, "?#") {
		return nil, fmt.Errorf("evidence store: read-only open needs a plain file path, got %q", dbPath)
	}
	dsn := "file:" + dbPath + "?mode=ro&_busy_timeout=5000&_foreign_keys=on"
	if immutable {
		dsn += "&immutable=1"
	}
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		return nil, fmt.Errorf("opening evidence database read-only: %w", err)
	}
	// Probe once: a missing file, a non-database file or a store without the
	// evidence table all surface here instead of as a confusing later query
	// error. The probe reads nothing.
	if _, err := db.ExecContext(context.Background(), `SELECT 1 FROM evidence LIMIT 0`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("evidence store at %s is not readable: %w", dbPath, err)
	}
	signer, err := NewSigner(signingKey)
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("creating signer: %w", err)
	}
	return &Store{db: db, signer: signer, readOnly: true, immutable: immutable, path: dbPath}, nil
}

// ReadOnly reports whether the store was opened with OpenReadOnly.
func (s *Store) ReadOnly() bool { return s.readOnly }

// Immutable reports whether OpenForInspection opened the store immutable:
// such a read does not see a writer that started during it.
func (s *Store) Immutable() bool { return s.immutable }
