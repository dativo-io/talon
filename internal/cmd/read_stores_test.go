package cmd

import (
	"bytes"
	"context"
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
