package evidence

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Records of the first release (v0.7.0) carry `cost` and no currency. They
// read and verify as they were signed: the amount keeps its value, is given no
// currency and is in no total of a known one (#751).
//
// `execution.cost_eur` is older than the first release: it was renamed three
// days before v0.7.0. Sums still read it.
func TestHistoricalCost_FirstReleaseRecordReadsAndVerifies(t *testing.T) {
	ctx := context.Background()
	store, err := NewStore(filepath.Join(t.TempDir(), "evidence.db"), testSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	// Written by hand, field by field in v0.7.0's order.
	const unsigned = `{"id":"req_v070","correlation_id":"corr_1","timestamp":"2026-02-23T10:00:00Z","tenant_id":"default","agent_id":"support","invocation_type":"manual",` +
		`"policy_decision":{"allowed":true,"action":"allow","policy_version":"1.0.0:sha256:abcd"},` +
		`"classification":{"input_tier":0,"output_tier":0,"pii_redacted":false},` +
		`"execution":{"model_used":"gpt-4o","cost":0.0018,"tokens":{"input":100,"output":20},"duration_ms":900},` +
		`"audit_trail":{"input_hash":"sha256:in","output_hash":"sha256:out"},` +
		`"compliance":{"frameworks":["gdpr"],"data_location":"eu"},"signature":""}`
	signature, err := store.signer.Sign([]byte(unsigned))
	require.NoError(t, err)
	stored := strings.Replace(unsigned, `"signature":""`, `"signature":"`+signature+`"`, 1)
	at := time.Date(2026, 2, 23, 10, 0, 0, 0, time.UTC)
	_, err = store.DB().ExecContext(ctx, `INSERT INTO evidence (id, correlation_id, timestamp, tenant_id, agent_id, invocation_type, evidence_json, signature) VALUES ('req_v070', 'corr_1', ?, 'default', 'support', 'manual', ?, ?)`, at, stored, signature)
	require.NoError(t, err)

	ev, err := store.Get(ctx, "req_v070")
	require.NoError(t, err)
	assert.True(t, store.VerifyRecord(ev))
	assert.Equal(t, 0.0018, ev.Execution.Cost)
	assert.Empty(t, ev.Execution.Currency)
	amounts, err := store.CurrencyAmountsInRange(ctx, "default", "", at.Add(-time.Hour), at.Add(time.Hour))
	require.NoError(t, err)
	assert.Equal(t, map[string]CurrencyAmount{"": {Records: 1, Amount: 0.0018}}, amounts)

	var after string
	require.NoError(t, store.DB().QueryRowContext(ctx, `SELECT evidence_json FROM evidence WHERE id = 'req_v070'`).Scan(&after))
	assert.Equal(t, stored, after, "reading a record never rewrites it")
}
