package evidence

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Times of the boundary tests.
var (
	cbMarch    = time.Date(2026, 3, 15, 12, 0, 0, 0, time.UTC)
	cbFebruary = time.Date(2026, 2, 20, 12, 0, 0, 0, time.UTC)
	cbNextYear = time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)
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

// TestCurrencyBoundary_OneAccountingCurrencyPerInstallation (#583 final
// review, D29): the first activation establishes the installation's
// accounting currency; later revisions may change rates, never the
// currency, at any time and for every process.
func TestCurrencyBoundary_OneAccountingCurrencyPerInstallation(t *testing.T) {
	ctx := context.Background()
	s := pageStore(t)
	res, err := s.ActivatePricing(ctx, usd("u1"), PricingProcessServe, cbFebruary, false)
	require.NoError(t, err)
	require.NotNil(t, res.Recorded)

	res, err = s.ActivatePricing(ctx, usd("u2"), PricingProcessServe, cbMarch, false)
	require.NoError(t, err)
	assert.Nil(t, res.CurrencyConflict, "a new revision with new rates, same currency")
	assert.NotNil(t, res.Recorded)

	for _, at := range []time.Time{cbMarch.Add(time.Hour), cbNextYear} {
		for _, process := range []string{PricingProcessServe, PricingProcessRun} {
			res, err = s.ActivatePricing(ctx, eur("e1"), process, at, process == PricingProcessRun)
			require.NoError(t, err)
			require.NotNil(t, res.CurrencyConflict, "%s at %s", process, at)
			assert.Equal(t, "USD", res.CurrencyConflict.Accounting)
			assert.Equal(t, CurrencyReasonAccounting, res.CurrencyConflict.Reason)
			assert.Equal(t, cbFebruary, res.CurrencyConflict.EstablishedAt)
			assert.Nil(t, res.Recorded, "a refused currency records nothing")
		}
	}
}

// TestCurrencyBoundary_LegacyInstallationUpgrade defines the first
// activation of an installation written before v1.19: the pricing table's
// currency becomes the accounting currency unless this month's charged
// records (the amounts still summed against a cap) are stamped in another
// one. Older records and records without a currency never decide it, and a
// record without a currency is never attributed one.
func TestCurrencyBoundary_LegacyInstallationUpgrade(t *testing.T) {
	ctx := context.Background()

	t.Run("this month's stamped records in another currency", func(t *testing.T) {
		s := pageStore(t)
		putCharge(t, s, "usd", "USD", cbMarch.Add(-time.Hour))
		res, err := s.ActivatePricing(ctx, eur("e1"), PricingProcessServe, cbMarch, false)
		require.NoError(t, err)
		require.NotNil(t, res.CurrencyConflict)
		assert.Equal(t, "USD", res.CurrencyConflict.Accounting)
		assert.Equal(t, CurrencyReasonRecords, res.CurrencyConflict.Reason)
		res, err = s.ActivatePricing(ctx, usd("u1"), PricingProcessServe, cbMarch, false)
		require.NoError(t, err)
		assert.Nil(t, res.CurrencyConflict, "the stamped currency activates and becomes the accounting currency")
	})

	t.Run("older records in another currency do not decide it", func(t *testing.T) {
		s := pageStore(t)
		putCharge(t, s, "old", "USD", cbFebruary)
		res, err := s.ActivatePricing(ctx, eur("e1"), PricingProcessServe, cbMarch, false)
		require.NoError(t, err)
		assert.Nil(t, res.CurrencyConflict, "February's amounts are outside every cap window: history, listed as foreign in receipts")
		res, err = s.ActivatePricing(ctx, usd("u1"), PricingProcessServe, cbMarch.Add(time.Hour), false)
		require.NoError(t, err)
		assert.NotNil(t, res.CurrencyConflict, "from then on EUR is the accounting currency")
	})

	t.Run("records without a currency are reported, never attributed", func(t *testing.T) {
		s := pageStore(t)
		putCharge(t, s, "native", "", cbMarch.Add(-time.Hour))
		res, err := s.ActivatePricing(ctx, eur("e1"), PricingProcessServe, cbMarch, false)
		require.NoError(t, err)
		assert.Nil(t, res.CurrencyConflict, "no record establishes another currency")
		assert.Equal(t, 1, res.UnknownCurrencyRecords)
		require.NotNil(t, res.Recorded)

		var stamped string
		require.NoError(t, s.db.QueryRowContext(ctx, `SELECT COALESCE(json_extract(evidence_json, '$.execution.currency'), '') FROM evidence WHERE id = 'native'`).Scan(&stamped))
		assert.Empty(t, stamped, "the historical record keeps no currency: nothing is rewritten or attributed")
	})

	t.Run("an empty legacy installation takes the table's currency", func(t *testing.T) {
		s := pageStore(t)
		res, err := s.ActivatePricing(ctx, eur("e1"), PricingProcessServe, cbMarch, false)
		require.NoError(t, err)
		assert.Nil(t, res.CurrencyConflict)
		assert.Zero(t, res.UnknownCurrencyRecords)
	})
}

// TestCurrencyBoundary_UnverifiableActivationEstablishesNothing: a forged or
// foreign activation neither establishes nor changes the accounting
// currency.
func TestCurrencyBoundary_UnverifiableActivationEstablishesNothing(t *testing.T) {
	ctx := context.Background()
	s := pageStore(t)
	res, err := s.ActivatePricing(ctx, usd("u1"), PricingProcessServe, cbMarch, false)
	require.NoError(t, err)
	_, err = s.db.ExecContext(ctx, `UPDATE evidence SET evidence_json = json_set(evidence_json, '$.pricing_activation.currency', 'GBP') WHERE id = ?`, res.Recorded.ID)
	require.NoError(t, err)
	res, err = s.ActivatePricing(ctx, usd("u2"), PricingProcessServe, cbMarch.Add(time.Hour), false)
	require.NoError(t, err)
	assert.Nil(t, res.CurrencyConflict, "a forged currency does not refuse a correct start")
	assert.Equal(t, 1, res.Unverified, "and the start says that it left a record out")
	res, err = s.ActivatePricing(ctx, PricingActivation{Source: "file", Revision: "g1", Digest: "sha256:g", Currency: "GBP"}, PricingProcessServe, cbMarch.Add(2*time.Hour), false)
	require.NoError(t, err)
	require.NotNil(t, res.CurrencyConflict, "the genuine u2 activation established USD")
	assert.Equal(t, "USD", res.CurrencyConflict.Accounting)
}

// TestCheckPricingActivation_SaysWhatActivatingDoes: the read-only check and the
// activation decide alike on every history, and the check leaves no record.
func TestCheckPricingActivation_SaysWhatActivatingDoes(t *testing.T) {
	ctx := context.Background()
	activated := func(act PricingActivation, at time.Time) func(*testing.T, *Store) {
		return func(t *testing.T, s *Store) {
			_, err := s.ActivatePricing(ctx, act, PricingProcessServe, at, false)
			require.NoError(t, err)
		}
	}
	reused := usd("u1")
	reused.Digest = "sha256:edited"
	for name, tc := range map[string]struct {
		history            func(*testing.T, *Store)
		act                PricingActivation
		conflict, currency bool
	}{
		"a first start":                         {func(*testing.T, *Store) {}, eur("e1"), false, false},
		"the same prices":                       {activated(usd("u1"), cbFebruary), usd("u1"), false, false},
		"a revision that named other prices":    {activated(usd("u1"), cbFebruary), reused, true, false},
		"another currency":                      {activated(usd("u1"), cbFebruary), eur("e1"), false, true},
		"another currency in this month's cost": {func(t *testing.T, s *Store) { putCharge(t, s, "c1", "USD", cbMarch.Add(-time.Hour)) }, eur("e1"), false, true},
		"a forged activation": {func(t *testing.T, s *Store) {
			activated(usd("u1"), cbFebruary)(t, s)
			_, err := s.db.ExecContext(ctx, `UPDATE evidence SET evidence_json = json_set(evidence_json, '$.pricing_activation.currency', 'GBP')`)
			require.NoError(t, err)
		}, eur("e1"), false, false},
	} {
		t.Run(name, func(t *testing.T) {
			s := pageStore(t)
			tc.history(t, s)
			count := func() (n int) {
				require.NoError(t, s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM evidence`).Scan(&n))
				return n
			}
			before := count()
			said, err := s.CheckPricingActivation(ctx, tc.act, PricingProcessServe, cbMarch)
			require.NoError(t, err)
			assert.Equal(t, before, count(), "the check records nothing")
			assert.Equal(t, tc.conflict, said.Conflict != nil)
			assert.Equal(t, tc.currency, said.CurrencyConflict != nil)

			did, err := s.ActivatePricing(ctx, tc.act, PricingProcessServe, cbMarch, false)
			require.NoError(t, err)
			assert.Equal(t, !tc.conflict && !tc.currency, did.Recorded != nil)
			did.Recorded = nil
			assert.Equal(t, did, said)
		})
	}
}
