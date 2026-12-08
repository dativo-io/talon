package evidence

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Times of the boundary tests: March 2026, with February before it.
var (
	cbMarch    = time.Date(2026, 3, 15, 12, 0, 0, 0, time.UTC)
	cbFebruary = time.Date(2026, 2, 20, 12, 0, 0, 0, time.UTC)
	cbApril    = time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC)
)

func usd(rev string) PricingActivation {
	return PricingActivation{Source: "file", Revision: rev, Digest: "sha256:usd-" + rev, Currency: "USD"}
}

func eur(rev string) PricingActivation {
	return PricingActivation{Source: "file", Revision: rev, Digest: "sha256:eur-" + rev, Currency: "EUR"}
}

func putCharge(t *testing.T, s *Store, id, currency string, at time.Time) {
	t.Helper()
	require.NoError(t, s.Store(context.Background(), &Evidence{
		ID: id, CorrelationID: "c_" + id, TenantID: "default", AgentID: "a", Timestamp: at, InvocationType: "gateway",
		PolicyDecision: PolicyDecision{Allowed: true}, Execution: Execution{ModelUsed: "m", Cost: 0.25, Currency: currency},
	}))
}

// TestCurrencyBoundary_NoTwoCurrenciesInOneCapWindow (#583 re-review, D29):
// a pricing currency is refused while anything recorded this UTC month in
// another currency can still be summed against a cap; nothing is recorded,
// and the same currency or a new month activates.
func TestCurrencyBoundary_NoTwoCurrenciesInOneCapWindow(t *testing.T) {
	ctx := context.Background()

	t.Run("an activation of this month in another currency", func(t *testing.T) {
		s := pageStore(t)
		_, err := s.ActivatePricing(ctx, usd("u1"), PricingProcessServe, cbMarch, false)
		require.NoError(t, err)
		res, err := s.ActivatePricing(ctx, eur("e1"), PricingProcessServe, cbMarch.Add(time.Hour), false)
		require.NoError(t, err)
		require.NotNil(t, res.CurrencyConflict)
		assert.Equal(t, "USD", res.CurrencyConflict.Previous)
		assert.Equal(t, CurrencyReasonActivation, res.CurrencyConflict.Reason)
		assert.Equal(t, cbApril, res.CurrencyConflict.Until)
		assert.Nil(t, res.Recorded, "a refused currency records nothing")
		res, err = s.ActivatePricing(ctx, eur("e1"), PricingProcessRun, cbMarch.Add(time.Hour), true)
		require.NoError(t, err)
		assert.NotNil(t, res.CurrencyConflict, "talon run is refused the same way")
		res, err = s.ActivatePricing(ctx, usd("u2"), PricingProcessServe, cbMarch.Add(2*time.Hour), false)
		require.NoError(t, err)
		assert.Nil(t, res.CurrencyConflict, "the same currency under a new revision")
		res, err = s.ActivatePricing(ctx, eur("e1"), PricingProcessServe, cbApril.Add(time.Hour), false)
		require.NoError(t, err)
		assert.Nil(t, res.CurrencyConflict, "a new month without spend in USD")
		assert.NotNil(t, res.Recorded)
	})

	t.Run("the previous month's activation carried into this month's spend", func(t *testing.T) {
		s := pageStore(t)
		_, err := s.ActivatePricing(ctx, usd("u1"), PricingProcessServe, cbFebruary, false)
		require.NoError(t, err)
		res, err := s.ActivatePricing(ctx, eur("e1"), PricingProcessServe, cbMarch, false)
		require.NoError(t, err)
		assert.Nil(t, res.CurrencyConflict, "nothing recorded this month: the change is safe")

		s2 := pageStore(t)
		_, err = s2.ActivatePricing(ctx, usd("u1"), PricingProcessServe, cbFebruary, false)
		require.NoError(t, err)
		putCharge(t, s2, "march-usd", "USD", cbMarch.Add(-time.Hour)) // written by the February process this month
		res, err = s2.ActivatePricing(ctx, eur("e1"), PricingProcessServe, cbMarch, false)
		require.NoError(t, err)
		require.NotNil(t, res.CurrencyConflict)
		assert.Equal(t, CurrencyReasonCarriedOn, res.CurrencyConflict.Reason)
	})

	t.Run("a pending delegated settlement admitted in another currency", func(t *testing.T) {
		s := pageStore(t)
		_, err := s.db.ExecContext(ctx, `CREATE TABLE delegated_settlements (status TEXT NOT NULL, pricing_currency TEXT NOT NULL DEFAULT '')`)
		require.NoError(t, err)
		_, err = s.db.ExecContext(ctx, `INSERT INTO delegated_settlements (status, pricing_currency) VALUES ('pending', 'USD')`)
		require.NoError(t, err)
		res, err := s.ActivatePricing(ctx, eur("e1"), PricingProcessServe, cbApril.AddDate(0, 2, 0), false)
		require.NoError(t, err)
		require.NotNil(t, res.CurrencyConflict, "even months later: the settlement is booked in USD")
		assert.True(t, res.CurrencyConflict.PendingSettlement)
		_, err = s.db.ExecContext(ctx, `UPDATE delegated_settlements SET status = 'settled'`)
		require.NoError(t, err)
		res, err = s.ActivatePricing(ctx, eur("e1"), PricingProcessServe, cbApril.AddDate(0, 2, 0), false)
		require.NoError(t, err)
		assert.Nil(t, res.CurrencyConflict)
	})

	t.Run("first activation after upgrading: this month's stamped records", func(t *testing.T) {
		s := pageStore(t)
		putCharge(t, s, "usd", "USD", cbMarch.Add(-time.Hour))
		putCharge(t, s, "older", "EUR", cbFebruary) // last month: outside every cap window
		res, err := s.ActivatePricing(ctx, eur("e1"), PricingProcessServe, cbMarch, false)
		require.NoError(t, err)
		require.NotNil(t, res.CurrencyConflict)
		assert.Equal(t, CurrencyReasonRecords, res.CurrencyConflict.Reason)
		assert.Equal(t, "USD", res.CurrencyConflict.Previous)
		res, err = s.ActivatePricing(ctx, usd("u1"), PricingProcessServe, cbMarch, false)
		require.NoError(t, err)
		assert.Nil(t, res.CurrencyConflict)
	})

	t.Run("records without a recorded currency are reported, never attributed", func(t *testing.T) {
		s := pageStore(t)
		putCharge(t, s, "native", "", cbMarch.Add(-time.Hour))
		res, err := s.ActivatePricing(ctx, eur("e1"), PricingProcessServe, cbMarch, false)
		require.NoError(t, err)
		assert.Nil(t, res.CurrencyConflict, "no record establishes another currency")
		assert.Equal(t, 1, res.UnknownCurrencyRecords)
	})

	t.Run("a session with spend this month keeps the previous currency", func(t *testing.T) {
		s := pageStore(t)
		_, err := s.ActivatePricing(ctx, usd("u1"), PricingProcessServe, cbFebruary, false)
		require.NoError(t, err)
		_, err = s.db.ExecContext(ctx, `CREATE TABLE sessions (id TEXT, total_cost REAL NOT NULL DEFAULT 0, reserved_cost REAL NOT NULL DEFAULT 0, updated_at DATETIME)`)
		require.NoError(t, err)
		_, err = s.db.ExecContext(ctx, `INSERT INTO sessions VALUES ('s1', 0, 0.4, ?)`, cbMarch.Add(-time.Minute))
		require.NoError(t, err)
		res, err := s.ActivatePricing(ctx, eur("e1"), PricingProcessServe, cbMarch, false)
		require.NoError(t, err)
		require.NotNil(t, res.CurrencyConflict, "a reservation in USD is still summed against the session cap")
	})

	t.Run("an unverifiable activation establishes no currency", func(t *testing.T) {
		s := pageStore(t)
		res, err := s.ActivatePricing(ctx, usd("u1"), PricingProcessServe, cbMarch, false)
		require.NoError(t, err)
		_, err = s.db.ExecContext(ctx, `UPDATE evidence SET evidence_json = json_set(evidence_json, '$.pricing_activation.currency', 'GBP') WHERE id = ?`, res.Recorded.ID)
		require.NoError(t, err)
		res, err = s.ActivatePricing(ctx, usd("u2"), PricingProcessServe, cbMarch.Add(time.Hour), false)
		require.NoError(t, err)
		assert.Nil(t, res.CurrencyConflict, "a forged currency does not refuse a correct start")
	})
}
