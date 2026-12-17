package cmd

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/evidence"
	talonsession "github.com/dativo-io/talon/internal/session"
)

// TestReadEvidenceConsistently_WriterStartsDuringImmutableRead (#723): a
// read through an immutable inspection that a writer overtakes is read
// again over a read-only connection, so a record the writer committed
// meanwhile is verified, not reported missing. The hook runs after the
// first read and before the check, which is where a writer can start.
func TestReadEvidenceConsistently_WriterStartsDuringImmutableRead(t *testing.T) {
	for _, tc := range []struct {
		name        string
		writerStays bool // the -wal file is present at the check
	}{
		{name: "writer still running", writerStays: true},
		{name: "writer started and stopped", writerStays: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			cfg := &config.Config{DataDir: t.TempDir(), SigningKey: "0123456789abcdef0123456789abcdef0123456789abcdef"}
			first := generateRecord(t, cfg, "corr-first")
			_, err := os.Stat(cfg.EvidenceDBPath() + "-wal")
			require.True(t, os.IsNotExist(err), "the store starts with no process holding it")

			var late *evidence.Evidence
			var writer *evidence.Store
			afterInspectionRead = func() {
				writer, err = evidence.NewStore(cfg.EvidenceDBPath(), cfg.SigningKey)
				require.NoError(t, err)
				late, err = evidence.NewGenerator(writer).Generate(ctx, evidence.GenerateParams{
					CorrelationID: "corr-late", TenantID: "default", AgentID: "bot", InvocationType: "gateway",
					PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow"},
				})
				require.NoError(t, err)
				if !tc.writerStays {
					require.NoError(t, writer.Close())
				}
			}
			t.Cleanup(func() {
				afterInspectionRead = nil
				if writer != nil {
					_ = writer.Close()
				}
			})

			var reads []bool // whether each read was immutable
			var out bytes.Buffer
			err = readEvidenceConsistently(cfg, io.Discard, &out, func(s *evidence.Store, w io.Writer) error {
				reads = append(reads, s.Immutable())
				n, err := s.CountInRange(ctx, "default", "", time.Time{}, time.Time{})
				if err != nil {
					return err
				}
				fmt.Fprintf(w, "records=%d\n", n)
				return nil
			})
			require.NoError(t, err)
			assert.Equal(t, []bool{true, false}, reads, "an immutable read, then a read-only one")
			assert.Equal(t, "records=2\n", out.String(), "only the second read's answer is printed: it counts the writer's record")
			late2, err := evidence.OpenReadOnly(cfg.EvidenceDBPath(), cfg.SigningKey)
			require.NoError(t, err)
			defer late2.Close()
			got, err := late2.Get(ctx, late.ID)
			require.NoError(t, err)
			assert.True(t, late2.VerifyRecord(got))
			assert.NotEqual(t, first.ID, late.ID)
		})
	}
}

// TestReadEvidenceConsistently_NoWriterOneRead: without a writer the
// immutable read is the answer, its output is printed once, and the store
// file is unchanged with no -wal or -shm file beside it.
func TestReadEvidenceConsistently_NoWriterOneRead(t *testing.T) {
	ctx := context.Background()
	cfg := &config.Config{DataDir: t.TempDir(), SigningKey: "0123456789abcdef0123456789abcdef0123456789abcdef"}
	rec := generateRecord(t, cfg, "corr-one")
	before, err := os.ReadFile(cfg.EvidenceDBPath())
	require.NoError(t, err)
	hooked := 0
	afterInspectionRead = func() { hooked++ }
	t.Cleanup(func() { afterInspectionRead = nil })

	reads := 0
	var out bytes.Buffer
	require.NoError(t, readEvidenceConsistently(cfg, io.Discard, &out, func(s *evidence.Store, w io.Writer) error {
		reads++
		ev, err := s.Get(ctx, rec.ID)
		if err != nil {
			return err
		}
		fmt.Fprintf(w, "%s valid=%v\n", ev.ID, s.VerifyRecord(ev))
		return nil
	}))
	assert.Equal(t, 1, reads)
	assert.Equal(t, 1, hooked)
	assert.Equal(t, rec.ID+" valid=true\n", out.String())
	after, err := os.ReadFile(cfg.EvidenceDBPath())
	require.NoError(t, err)
	assert.Equal(t, before, after)
	entries, err := os.ReadDir(filepath.Dir(cfg.EvidenceDBPath()))
	require.NoError(t, err)
	assert.Len(t, entries, 1, "no -wal or -shm file")
}

func generateRecord(t *testing.T, cfg *config.Config, correlationID string) *evidence.Evidence {
	t.Helper()
	store, err := evidence.NewStore(cfg.EvidenceDBPath(), cfg.SigningKey)
	require.NoError(t, err)
	rec, err := evidence.NewGenerator(store).Generate(context.Background(), evidence.GenerateParams{
		CorrelationID: correlationID, TenantID: "default", AgentID: "bot", InvocationType: "gateway",
		PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow"},
	})
	require.NoError(t, err)
	require.NoError(t, store.Close())
	return rec
}

// alterStore runs schema statements on a closed store, as an older
// release's schema would leave it.
func alterStore(t *testing.T, path string, stmts ...string) {
	t.Helper()
	db, err := sql.Open("sqlite3", path)
	require.NoError(t, err)
	for _, stmt := range stmts {
		_, err := db.ExecContext(context.Background(), stmt)
		require.NoError(t, err, stmt)
	}
	require.NoError(t, db.Close())
}

// assertStoreUntouched: the store file is byte for byte as before and no
// -wal or -shm file appeared beside it.
func assertStoreUntouched(t *testing.T, path string, before []byte) {
	t.Helper()
	after, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, before, after, "a read command changed the store")
	for _, side := range []string{"-wal", "-shm"} {
		_, err := os.Stat(path + side)
		assert.True(t, os.IsNotExist(err), "a read command created %s", side)
	}
}

// assertNeedsTalonServe: one error that names the store and `talon serve`,
// never SQLite's own message, and no output.
func assertNeedsTalonServe(t *testing.T, path, out string, err error) {
	t.Helper()
	require.Error(t, err, out)
	assert.Equal(t, `the evidence store at `+path+` was written by an older Talon and needs an upgrade: start "talon serve" once (it upgrades the store), then run this command again`, err.Error())
	assert.NotContains(t, out, "Operation ", "no partial output")
	assert.NotContains(t, out, "Lifecycle:", "no verdict from a store the command cannot read")
}

func resetVerifyOperationFlags(t *testing.T) {
	t.Helper()
	resetAuditFlags(t)
	reset := func() { auditVerifyOperation, auditVerifyTenant = "", "" }
	reset()
	t.Cleanup(reset)
}

// TestReadCommands_OlderStoreNeedsTalonServe (#723): a read command on a
// store an older release wrote, which it cannot read without the upgrade
// `talon serve` runs, fails with one error that names `talon serve`, prints
// nothing and leaves the store as it was. What it can read it still reads.
func TestReadCommands_OlderStoreNeedsTalonServe(t *testing.T) {
	f := newInvestigationFixture(t)
	f.establish(t, "refund-T-200", "900.00", nil)
	require.NoError(t, f.store.Close())
	path := f.storePath
	t.Setenv("TALON_DATA_DIR", filepath.Dir(path))
	t.Setenv("TALON_SIGNING_KEY", investigationSigningKey)
	resetVerifyOperationFlags(t)
	// The action tables as v1.16.1 left them: no recovery-hold tables or
	// triggers, no attribution column.
	alterStore(t, path,
		`DROP TRIGGER recovery_hold_refuses_attempts`,
		`DROP TRIGGER recovery_held_operation_refuses_attempts`,
		`DROP TABLE recovery_held_operations`,
		`DROP TABLE recovery_holds`,
		`ALTER TABLE action_operations DROP COLUMN attribution_json`,
	)
	before, err := os.ReadFile(path)
	require.NoError(t, err)

	out, err := runRoot(t, "audit", "verify", "--operation", "refund-T-200")
	assertNeedsTalonServe(t, path, out, err)
	assertStoreUntouched(t, path, before)

	// The evidence records of the same store need no upgrade: still read.
	resetVerifyOperationFlags(t)
	out, err = runRoot(t, "audit", "list", "--json")
	require.NoError(t, err, out)
	assert.Contains(t, out, `"action_lifecycle"`)
	assertStoreUntouched(t, path, before)
}

// TestReadCommands_ReadableOlderStoresAreRead (#723): what a read command
// reads without an upgrade is never reported as needing one. A session
// table without the owner column (v1.18.3) reads as unknown owner; a store
// on which no governed action was ever established has no operation.
func TestReadCommands_ReadableOlderStoresAreRead(t *testing.T) {
	t.Run("session table of v1.18.3", func(t *testing.T) {
		cfg := &config.Config{DataDir: t.TempDir(), SigningKey: "0123456789abcdef0123456789abcdef0123456789abcdef"}
		path := cfg.EvidenceDBPath()
		ss, err := talonsession.NewStore(path)
		require.NoError(t, err)
		require.NoError(t, ss.Close())
		alterStore(t, path, `ALTER TABLE sessions DROP COLUMN owner_principal_id`)
		src, release, err := openSessionsForRead(cfg)
		require.NoError(t, err)
		defer release()
		_, err = src.FailedSessionCountsByAgent(context.Background(), "default", time.Time{})
		require.NoError(t, err)
	})

	t.Run("no action tables: audit verify --operation", func(t *testing.T) {
		cfg := &config.Config{DataDir: t.TempDir(), SigningKey: "0123456789abcdef0123456789abcdef0123456789abcdef"}
		generateRecord(t, cfg, "corr-no-actions")
		path := cfg.EvidenceDBPath()
		t.Setenv("TALON_DATA_DIR", cfg.DataDir)
		t.Setenv("TALON_SIGNING_KEY", cfg.SigningKey)
		resetVerifyOperationFlags(t)
		before, err := os.ReadFile(path)
		require.NoError(t, err)

		out, err := runRoot(t, "audit", "verify", "--operation", "op-never")
		require.Error(t, err, out)
		assert.Equal(t, `no operation with operation_id "op-never"`, err.Error())
		assertStoreUntouched(t, path, before)
	})
}
