package cmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/fleet"
	talonsession "github.com/dativo-io/talon/internal/session"
)

// Read commands (`talon agents`, `talon agents show`, `talon audit list|show|
// verify|export`, `talon secrets list`) read this installation's stores and
// never create, migrate or write one (#723). Write commands keep the
// read-write openers (openEvidenceStore, openSecretsStore).

// noDataYet says on w (stderr, so --json output stays one document) that a
// store does not exist yet and that the command created none.
func noDataYet(w io.Writer, store, path string) {
	fmt.Fprintf(w, "no data yet: no %s at %s (nothing was created)\n", store, path)
}

// openEvidenceForRead returns the evidence store a read command reads and
// the function that releases it. An existing store is opened with
// evidence.OpenForInspection. When there is none, the command reads an
// empty store in a temporary directory that release removes: each read path
// then prints what it prints for an empty store (an empty JSON list, a
// signed export of no records) from the same code, and the data directory
// is left as it is.
func openEvidenceForRead(cfg *config.Config, stderr io.Writer) (*evidence.Store, func(), error) {
	path := cfg.EvidenceDBPath()
	_, statErr := os.Stat(path)
	switch {
	case statErr == nil:
		store, err := evidence.OpenForInspection(path, cfg.SigningKey)
		if err != nil {
			return nil, nil, fmt.Errorf("opening evidence store read-only: %w", err)
		}
		return store, func() { _ = store.Close() }, nil
	case !errors.Is(statErr, os.ErrNotExist):
		return nil, nil, fmt.Errorf("evidence store: %w", statErr)
	}
	noDataYet(stderr, "evidence store", path)
	return emptyEvidenceStore(cfg.SigningKey)
}

// errStoreNeedsUpgrade is returned by a read that needs a table or column
// an older release did not create and that only the read-write open of
// `talon serve` adds. readEvidenceConsistently reports it as
// storeNeedsUpgrade.
var errStoreNeedsUpgrade = errors.New("the store needs a schema upgrade")

// storeNeedsUpgrade is what a read command says instead of SQLite's error
// when the store at path needs the upgrade it must not run itself.
func storeNeedsUpgrade(path string) error {
	return fmt.Errorf("the evidence store at %s was written by an older Talon and needs an upgrade: start \"talon serve\" once (it upgrades the store), then run this command again", path)
}

// afterInspectionRead is a test seam: it runs after a read through
// readEvidenceConsistently and before the check for a writer that started
// during it. nil outside tests.
var afterInspectionRead func()

// readEvidenceConsistently runs read over the evidence store a read command
// reads (openEvidenceForRead) and writes its output to out. A store no
// process had open is read immutable, and such a read does not see a writer
// that starts during it. When the store file's size or modification time
// changed, or a -wal file appeared, during that read, its output and result
// are discarded and read runs again over evidence.OpenReadOnly, which sees
// the writer's commits. A read that returns errStoreNeedsUpgrade prints
// nothing and fails with storeNeedsUpgrade.
func readEvidenceConsistently(cfg *config.Config, stderr, out io.Writer, read func(*evidence.Store, io.Writer) error) error {
	path := cfg.EvidenceDBPath()
	before, statErr := os.Stat(path)
	store, release, err := openEvidenceForRead(cfg, stderr)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	readErr := read(store, &buf)
	immutable := store.Immutable()
	release()
	if afterInspectionRead != nil {
		afterInspectionRead()
	}
	if statErr == nil && immutable && storeChangedSince(path, before) {
		ro, err := evidence.OpenReadOnly(path, cfg.SigningKey)
		if err != nil {
			return fmt.Errorf("opening evidence store read-only: %w", err)
		}
		defer ro.Close()
		buf.Reset()
		readErr = read(ro, &buf)
	}
	if errors.Is(readErr, errStoreNeedsUpgrade) {
		return storeNeedsUpgrade(path)
	}
	if _, err := out.Write(buf.Bytes()); err != nil {
		return err
	}
	return readErr
}

// storeChangedSince reports whether a writer has used the store since
// before was taken: it has a -wal file, or the file's size or modification
// time differs.
func storeChangedSince(path string, before os.FileInfo) bool {
	if _, err := os.Stat(path + "-wal"); err == nil {
		return true
	}
	after, err := os.Stat(path)
	return err != nil || after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime())
}

// emptyEvidenceStore is an empty evidence store outside the data directory,
// signing with key (so `audit verify --file` still verifies a file).
func emptyEvidenceStore(key string) (*evidence.Store, func(), error) {
	dir, err := os.MkdirTemp("", "talon-empty-evidence-")
	if err != nil {
		return nil, nil, fmt.Errorf("creating a temporary empty evidence store: %w", err)
	}
	store, err := evidence.NewStore(filepath.Join(dir, "evidence.db"), key)
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, nil, fmt.Errorf("creating a temporary empty evidence store: %w", err)
	}
	return store, func() { _ = store.Close(); _ = os.RemoveAll(dir) }, nil
}

// openSessionsForRead returns the session source of the fleet projection.
// No store file, or a store no session-recording process has opened yet
// (registration writes evidence only), has no sessions.
func openSessionsForRead(cfg *config.Config) (fleet.SessionSource, func(), error) {
	path := cfg.EvidenceDBPath()
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return noSessions{}, func() {}, nil
	}
	store, err := talonsession.OpenForInspection(path)
	switch {
	case errors.Is(err, talonsession.ErrNoSessions):
		return noSessions{}, func() {}, nil
	case err != nil:
		return nil, nil, fmt.Errorf("opening session store read-only: %w", err)
	}
	return store, func() { _ = store.Close() }, nil
}

// noSessions is a store with no session recorded.
type noSessions struct{}

func (noSessions) FailedSessionCountsByAgent(context.Context, string, time.Time) (map[string]int, error) {
	return nil, nil
}
