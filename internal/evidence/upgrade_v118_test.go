package evidence

import (
	"context"
	_ "embed"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// v118SettlementSchema is the delegated settlement ledger exactly as Talon
// v1.18.1 created it (internal/gateway/settlement_repo.go at v1.18.1),
// without the pricing columns this release adds when the gateway starts.
//
//go:embed testdata/v1.18.1_delegated_settlements.sql
var v118SettlementSchema string

// TestActivatePricing_PreV119LedgerDoesNotBlockStartup (#583 final review):
// pricing activation runs before the gateway migrates its ledger, so on a
// store written by v1.18.1 (pending delegated settlement included) it must
// not read columns that do not exist yet.
func TestActivatePricing_PreV119LedgerDoesNotBlockStartup(t *testing.T) {
	store := pageStore(t)
	ctx := context.Background()
	_, err := store.db.ExecContext(ctx, v118SettlementSchema)
	require.NoError(t, err)
	_, err = store.db.ExecContext(ctx, `INSERT INTO delegated_settlements (runtime_id, sandbox_ref, request_id, correlation_id, tenant_id, agent_name, provider, estimate, started_at, status)
		VALUES ('rt', 'sb', 'r1', 'c1', 'default', 'a', 'openai', 0.002, ?, 'pending')`, time.Now().UTC())
	require.NoError(t, err)
	res, err := store.ActivatePricing(ctx, usd("u1"), PricingProcessServe, time.Now().UTC(), false)
	require.NoError(t, err, "a v1.18.1 ledger must not refuse the start")
	assert.Nil(t, res.CurrencyConflict)
	assert.NotNil(t, res.Recorded)
}
