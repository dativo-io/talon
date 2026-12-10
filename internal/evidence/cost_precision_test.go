package evidence

import (
	"context"
	"fmt"
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCost_StoredAmountRoundTripsExactly (#583 Part B, D33/D34): an amount
// goes through the signed write path (canonical JSON) and back out of SQL
// (json_extract, what every cost sum and cap read uses) as the identical
// float64: storage adds no rounding, for tiny, large and long-mantissa
// values, negatives (a late reconciliation below its estimate) and zero.
func TestCost_StoredAmountRoundTripsExactly(t *testing.T) {
	store := pageStore(t)
	ctx := context.Background()
	ts := time.Date(2026, 3, 15, 10, 0, 0, 0, time.UTC)
	values := []float64{
		0, 1e-12, 1.5e-11, 4.5e-7, 0.00015, 0.000375, 0.1, 1.0 / 3.0, 0.0010000000000000002,
		2.4999999999999996, 12.5, 12345.678901234567, 999999.9999999999, 1e6, 7.205759403792794e+16,
		-0.000123, -1.0 / 7.0, math.SmallestNonzeroFloat64, math.MaxFloat64,
	}
	for i, v := range values {
		require.NoError(t, store.Store(ctx, &Evidence{
			ID: fmt.Sprintf("v%02d", i), CorrelationID: "c", TenantID: "default", AgentID: "prec",
			Timestamp: ts.Add(time.Duration(i) * time.Second), InvocationType: "gateway",
			PolicyDecision: PolicyDecision{Allowed: true, Action: "allow"},
			Execution:      Execution{ModelUsed: "m", Cost: v, Currency: "USD"},
		}), "%v", v)
	}
	for i, want := range values {
		var got float64
		require.NoError(t, store.db.QueryRowContext(ctx,
			`SELECT COALESCE(`+costValueSQL+`, 0) FROM evidence WHERE id = ?`, fmt.Sprintf("v%02d", i)).Scan(&got))
		assert.Equal(t, math.Float64bits(want), math.Float64bits(got), "stored %v read back as %v", want, got)
	}

	// A non-finite amount cannot be written: no record, nothing summed.
	for i, v := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		err := store.Store(ctx, &Evidence{
			ID: fmt.Sprintf("bad%d", i), CorrelationID: "c", TenantID: "default", AgentID: "prec",
			Timestamp: ts, InvocationType: "gateway",
			PolicyDecision: PolicyDecision{Allowed: true, Action: "allow"},
			Execution:      Execution{ModelUsed: "m", Cost: v, Currency: "USD"},
		})
		assert.Error(t, err, "%v is refused", v)
	}
	var n int
	require.NoError(t, store.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM evidence WHERE id LIKE 'bad%'`).Scan(&n))
	assert.Zero(t, n, "a refused amount leaves no record")
}
