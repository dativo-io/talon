package evidence

import (
	"context"
	"fmt"
	"time"
)

// One accounting currency per installation (#583, D29). Talon never
// converts currencies, and a spending cap sums one unit. The first verified
// pricing activation establishes the installation's accounting currency; a
// later pricing revision may change rates, never the currency. Changing an
// installation's accounting currency is a migration Talon does not perform
// (deferred, like FX conversion). ActivatePricing applies this rule in the
// same immediate transaction as the revision check, so every process that
// records costs (`talon serve`, `talon run`, `talon plan execute`) passes it
// and two processes cannot start in different currencies at once.
//
// Legacy installations (no activation yet, the first start after
// upgrading): the pricing table's currency becomes the accounting currency
// unless this UTC month's charged records, the amounts still summed against
// a cap, are stamped in another one. Records without a recorded currency
// are counted, reported and never attributed a unit.

// CurrencyConflict says why a pricing currency cannot be activated.
type CurrencyConflict struct {
	// Accounting is the installation's accounting currency, or the other
	// currency found in this month's records on a first activation.
	Accounting string
	// Reason names where it was found.
	Reason string
	// EstablishedAt is when the accounting currency was established (the
	// first verified activation); zero for this month's records.
	EstablishedAt time.Time
}

// Reasons of a CurrencyConflict.
const (
	CurrencyReasonAccounting = "the installation's accounting currency"
	CurrencyReasonRecords    = "charged records of this month"
)

func monthStart(t time.Time) time.Time {
	t = t.UTC()
	return time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
}

// currencyBoundary checks act's currency against the installation's
// accounting currency. unknown counts this month's charged records without
// a recorded currency, found on a first activation (reported only). The IDs of
// the activations it could not use are added to unverified.
func (s *Store) currencyBoundary(ctx context.Context, q querier, act PricingActivation, at time.Time, unverified map[string]bool) (*CurrencyConflict, int, error) {
	established, since, err := s.accountingCurrency(ctx, q, unverified)
	if err != nil {
		return nil, 0, err
	}
	if established != "" {
		if established != act.Currency {
			return &CurrencyConflict{Accounting: established, Reason: CurrencyReasonAccounting, EstablishedAt: since}, 0, nil
		}
		return nil, 0, nil
	}
	prev, unknown, err := monthCurrencies(ctx, q, act.Currency, monthStart(at))
	if err != nil || prev == "" {
		return nil, unknown, err
	}
	return &CurrencyConflict{Accounting: prev, Reason: CurrencyReasonRecords}, unknown, nil
}

// accountingCurrency is the currency of the first activation whose
// signature verifies, "" when there is none.
func (s *Store) accountingCurrency(ctx context.Context, q querier, unverified map[string]bool) (string, time.Time, error) {
	//nolint:gosec // G202: constant SQL; values are bound
	rows, err := q.QueryContext(ctx, `SELECT `+storedColumnList+` `+pricingActivationsSQL+` ORDER BY timestamp, id LIMIT ?`,
		InstallationTenantID, PricingProcessServe, PricingProcessRun, InvocationTypePricingActivated, maxPricingHistory)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("reading pricing activations: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		ev, err := scanStored(rows)
		if err != nil {
			return "", time.Time{}, fmt.Errorf("reading pricing activation: %w", err)
		}
		if ev.PricingActivation == nil || !s.VerifyRecord(ev) {
			unverified[ev.ID] = true
			continue
		}
		if ev.PricingActivation.Currency != "" {
			return ev.PricingActivation.Currency, ev.Timestamp.UTC(), nil
		}
	}
	return "", time.Time{}, rows.Err()
}

// monthCurrencies reads, for a first activation, the stamped currencies of
// this month's charged records: another one than currency, and the count of
// charged records without a recorded currency. It reads the evidence table
// only, which every Talon version has.
func monthCurrencies(ctx context.Context, q querier, currency string, from time.Time) (prev string, unknown int, err error) {
	//nolint:gosec // G202: constant SQL; values are bound
	rows, err := q.QueryContext(ctx, `SELECT COALESCE(json_extract(evidence_json, '$.execution.currency'), ''), COUNT(*)
		FROM evidence WHERE timestamp >= ? AND COALESCE(`+costExpr+`, 0) <> 0 GROUP BY 1`, from)
	if err != nil {
		return "", 0, fmt.Errorf("reading this month's currencies: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var cur string
		var n int
		if err := rows.Scan(&cur, &n); err != nil {
			return "", 0, fmt.Errorf("reading this month's currencies: %w", err)
		}
		switch {
		case cur == "":
			unknown = n
		case cur != currency && prev == "":
			prev = cur
		}
	}
	return prev, unknown, rows.Err()
}
