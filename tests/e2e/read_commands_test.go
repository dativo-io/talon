//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	_ "github.com/mattn/go-sqlite3"
)

// readCommand is one read command of #723 and the exit code it documents.
type readCommand struct {
	args     []string
	wantExit int
	wantOut  string // a substring of stdout, when the command has data to show
}

// TestE2E_ReadCommands_CreateNothingWithoutStores (#723): right after `talon
// init --gateway`, before the first `talon serve`, the read commands answer
// "no data yet" and create no data directory, no store, no WAL/SHM file and
// no vault. `talon agents` is the documented step after init, so it runs
// first.
func TestE2E_ReadCommands_CreateNothingWithoutStores(t *testing.T) {
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	if _, stderr, code := runInstallation(t, dir, dataDir, "init", "--gateway"); code != 0 {
		t.Fatalf("talon init --gateway exited %d\nstderr: %s", code, stderr)
	}
	assertNoDataDir := func(after string) {
		t.Helper()
		if _, err := os.Stat(dataDir); !os.IsNotExist(err) {
			entries, _ := os.ReadDir(dataDir)
			t.Fatalf("%s created the data directory %s (%v): %v", after, dataDir, err, dirNames(entries))
		}
	}

	stdout, stderr, code := runInstallation(t, dir, dataDir, "agents")
	if code != 0 {
		t.Fatalf("talon agents right after talon init --gateway exited %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "No AI use case is registered") || !strings.Contains(stderr, "no data yet") {
		t.Fatalf("talon agents after init: want the empty listing and \"no data yet\"\nstdout: %s\nstderr: %s", stdout, stderr)
	}
	assertNoDataDir("talon agents")

	// A registered use case, written by a write command into ANOTHER data
	// directory: its file is in agents_dir, this installation has no store.
	if _, stderr, code := runInstallation(t, dir, filepath.Join(dir, "scratch-data"), "agents", "add", "support-bot", "--owner", "qa"); code != 0 {
		t.Fatalf("talon agents add exited %d\nstderr: %s", code, stderr)
	}

	for _, rc := range []readCommand{
		{args: []string{"agents"}, wantOut: "support-bot"},
		{args: []string{"agents", "--json", "--url", ""}, wantOut: `"support-bot"`},
		{args: []string{"agents", "show", "support-bot"}, wantOut: "support-bot"},
		{args: []string{"audit", "list"}},
		{args: []string{"audit", "list", "--json"}},
		{args: []string{"audit", "show"}, wantOut: "No evidence records found"},
		{args: []string{"audit", "export", "--format", "signed-json"}},
		{args: []string{"audit", "verify", "req_absent"}, wantExit: 1},
		{args: []string{"secrets", "list"}, wantOut: "No secrets stored yet"},
	} {
		name := "talon " + strings.Join(rc.args, " ")
		stdout, stderr, code := runInstallation(t, dir, dataDir, rc.args...)
		if code != rc.wantExit {
			t.Fatalf("%s exited %d, want %d\nstdout: %s\nstderr: %s", name, code, rc.wantExit, stdout, stderr)
		}
		if !strings.Contains(stderr, "no data yet") {
			t.Errorf("%s: stderr does not say \"no data yet\": %s", name, stderr)
		}
		if rc.wantOut != "" && !strings.Contains(stdout, rc.wantOut) {
			t.Errorf("%s: stdout lacks %q: %s", name, rc.wantOut, stdout)
		}
		if strings.Contains(strings.Join(rc.args, " "), "--json") {
			var v any
			if err := json.Unmarshal([]byte(stdout), &v); err != nil {
				t.Errorf("%s: stdout is not JSON (the note belongs on stderr): %v\n%s", name, err, stdout)
			}
		}
		assertNoDataDir(name)
	}

	// A write command still writes: the first secret creates the vault.
	if _, stderr, code := runInstallation(t, dir, dataDir, "secrets", "set", "openai-api-key", "sk-test"); code != 0 {
		t.Fatalf("talon secrets set exited %d\nstderr: %s", code, stderr)
	}
	if _, err := os.Stat(filepath.Join(dataDir, "secrets.db")); err != nil {
		t.Fatalf("talon secrets set did not create the vault: %v", err)
	}
}

// TestE2E_ReadCommands_LeaveExistingStoresUnchanged (#723): on an
// installation with an evidence store, sessions and a vault, no read command
// writes, migrates or adds a side file. The data directory holds the same
// files afterwards, each byte for byte (no WAL/SHM file appears beside a
// store nobody has open), and sqlite_master is unchanged. The store was
// written by `talon agents add` only, as before the first `talon serve`: it
// has no session tables, which a read-write open would create.
func TestE2E_ReadCommands_LeaveExistingStoresUnchanged(t *testing.T) {
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	for _, args := range [][]string{
		{"init", "--gateway"},
		{"agents", "add", "support-bot", "--owner", "qa"},
		{"secrets", "set", "openai-api-key", "sk-test"},
	} {
		if _, stderr, code := runInstallation(t, dir, dataDir, args...); code != 0 {
			t.Fatalf("talon %s exited %d\nstderr: %s", strings.Join(args, " "), code, stderr)
		}
	}
	evidencePath := filepath.Join(dataDir, "evidence.db")
	quiesce(t, evidencePath)
	var recordID string
	withImmutable(t, evidencePath, func(db *sql.DB) {
		if err := db.QueryRowContext(context.Background(), `SELECT id FROM evidence ORDER BY timestamp LIMIT 1`).Scan(&recordID); err != nil {
			t.Fatalf("the registration wrote no evidence record: %v", err)
		}
	})
	before := snapshotDataDir(t, dataDir)

	for _, rc := range []readCommand{
		{args: []string{"agents"}, wantOut: "support-bot"},
		{args: []string{"agents", "--json", "--url", ""}, wantOut: `"support-bot"`},
		{args: []string{"agents", "show", "support-bot"}, wantOut: "support-bot"},
		{args: []string{"audit", "list"}, wantOut: recordID},
		{args: []string{"audit", "list", "--json"}, wantOut: recordID},
		{args: []string{"audit", "show", recordID}, wantOut: recordID},
		{args: []string{"audit", "export", "--format", "signed-json"}, wantOut: recordID},
		{args: []string{"audit", "verify", recordID}, wantOut: "VALID"},
		{args: []string{"secrets", "list"}, wantOut: "openai-api-key"},
	} {
		name := "talon " + strings.Join(rc.args, " ")
		stdout, stderr, code := runInstallation(t, dir, dataDir, rc.args...)
		if code != rc.wantExit {
			t.Fatalf("%s exited %d, want %d\nstdout: %s\nstderr: %s", name, code, rc.wantExit, stdout, stderr)
		}
		if !strings.Contains(stdout, rc.wantOut) {
			t.Errorf("%s: stdout lacks %q: %s", name, rc.wantOut, stdout)
		}
		if after := snapshotDataDir(t, dataDir); after != before {
			t.Fatalf("%s changed the data directory:\nbefore:\n%s\nafter:\n%s", name, before, after)
		}
	}
}

// runInstallation runs talon in an installation made by `talon init
// --gateway`: the keys come from its talon.env, so none is set in the
// environment (two different keys are refused), and the data directory is
// dataDir.
func runInstallation(t *testing.T, dir, dataDir string, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	cmd := exec.Command(binaryPath, args...)
	cmd.Dir = dir
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "TALON_") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	cmd.Env = append(cmd.Env, "TALON_DATA_DIR="+dataDir)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	if ee, ok := err.(*exec.ExitError); ok {
		return out.String(), errOut.String(), ee.ExitCode()
	} else if err != nil {
		t.Fatalf("talon %s: %v", strings.Join(args, " "), err)
	}
	return out.String(), errOut.String(), 0
}

// quiesce leaves the store as a cleanly stopped writer does: the last
// connection checkpoints and removes the -wal and -shm files.
func quiesce(t *testing.T, path string) {
	t.Helper()
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(context.Background(), `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	for _, side := range []string{"-wal", "-shm"} {
		if _, err := os.Stat(path + side); !os.IsNotExist(err) {
			t.Fatalf("%s%s is still present after the last connection closed: %v", path, side, err)
		}
	}
}

// withImmutable reads a store without creating side files or taking locks:
// the test's own reads must not change what it measures.
func withImmutable(t *testing.T, path string, f func(*sql.DB)) {
	t.Helper()
	db, err := sql.Open("sqlite3", "file:"+path+"?mode=ro&immutable=1")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	f(db)
}

// snapshotDataDir lists every file of the data directory with its SHA-256,
// and the schema (sqlite_master) of each SQLite store in it.
func snapshotDataDir(t *testing.T, dataDir string) string {
	t.Helper()
	entries, err := os.ReadDir(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, e := range entries {
		p := filepath.Join(dataDir, e.Name())
		if e.IsDir() {
			lines = append(lines, e.Name()+"/")
			continue
		}
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(b)
		lines = append(lines, e.Name()+" "+hex.EncodeToString(sum[:]))
		if strings.HasSuffix(e.Name(), ".db") {
			withImmutable(t, p, func(db *sql.DB) {
				rows, err := db.QueryContext(context.Background(), `SELECT type, name, IFNULL(sql, '') FROM sqlite_master ORDER BY type, name`)
				if err != nil {
					t.Fatalf("reading the schema of %s: %v", p, err)
				}
				defer rows.Close()
				h := sha256.New()
				n := 0
				for rows.Next() {
					var typ, name, stmt string
					if err := rows.Scan(&typ, &name, &stmt); err != nil {
						t.Fatal(err)
					}
					h.Write([]byte(typ + "\x00" + name + "\x00" + stmt + "\x00"))
					n++
				}
				lines = append(lines, fmt.Sprintf("%s schema: %x (%d objects)", e.Name(), h.Sum(nil), n))
			})
		}
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}

func dirNames(entries []os.DirEntry) []string {
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}
