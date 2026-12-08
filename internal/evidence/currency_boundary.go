package evidence

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// Currency-change boundary (#583, D29). Talon never converts currencies, and
// a spending cap compares one sum. So the pricing currency of an
// installation may change only when nothing recorded in another currency
// can still be summed against a cap: not in the current UTC month (the
// widest cap window; the day is inside it), and not as a delegated
// settlement still pending. ActivatePricing applies this boundary in the
// same immediate transaction as the revision check, so every process that
// records costs (`talon serve`, `talon run`, `talon plan execute`) passes it
// and two processes cannot start in different currencies at once.

// CurrencyConflict says why a pricing currency cannot be activated now.
type CurrencyConflict struct {
	// Previous is the other currency found.
	Previous string
	// Reason names where it was found.
	Reason string
	// PendingSettlement: the conflict lasts until the delegated settlements
	// admitted in Previous are settled, not only until Until.
	PendingSettlement bool
	// Until is the start of the next UTC month, when this month's amounts
	// in Previous leave every cap window.
	Until time.Time
}

// Reasons of a CurrencyConflict.
const (
	CurrencyReasonActivation = "an activation of this month"
	CurrencyReasonCarriedOn  = "the previous activation, with spend recorded this month"
	CurrencyReasonRecords    = "charged records of this month"
	CurrencyReasonPending    = "a pending delegated settlement"
)

func monthStart(t time.Time) time.Time {
	t = t.UTC()
	return time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
}

// currencyBoundary checks act's currency against everything still summed
// against a cap. unknown counts this month's charged records without a
// recorded currency, found when no activation history exists yet (their
// currency cannot be established; they are reported, never attributed).
func (s *Store) currencyBoundary(ctx context.Context, tx *sql.Tx, act PricingActivation, at time.Time) (*CurrencyConflict, int, error) {
	from := monthStart(at)
	until := from.AddDate(0, 1, 0)
	found := func(prev, reason string) *CurrencyConflict {
		return &CurrencyConflict{Previous: prev, Reason: reason, Until: until}
	}

	// A pending delegated settlement is booked later in the currency it was
	// admitted in, whatever month that is.
	if prev, err := pendingSettlementCurrency(ctx, tx, act.Currency); err != nil || prev != "" {
		if prev == "" {
			return nil, 0, err
		}
		c := found(prev, CurrencyReasonPending)
		c.PendingSettlement = true
		return c, 0, nil
	}

	// Verified activations of this month in another currency.
	prev, err := s.verifiedActivationCurrency(ctx, tx, `AND timestamp >= ? AND COALESCE(json_extract(evidence_json, '$.pricing_activation.currency'), '') <> ?
		ORDER BY timestamp, id`, from, act.Currency)
	if err != nil || prev != "" {
		if prev == "" {
			return nil, 0, err
		}
		return found(prev, CurrencyReasonActivation), 0, nil
	}

	// The latest verified activation before this month: its process may
	// have recorded spend this month without activating again.
	last, err := s.verifiedActivationCurrency(ctx, tx, `AND timestamp < ? ORDER BY timestamp DESC, id DESC`, from)
	if err != nil {
		return nil, 0, err
	}
	if last != "" && last != act.Currency {
		active, err := spendThisMonth(ctx, tx, from)
		if err != nil {
			return nil, 0, err
		}
		if active {
			return found(last, CurrencyReasonCarriedOn), 0, nil
		}
	}

	prev, unknown, err := firstStartCurrencies(ctx, tx, act.Currency, from)
	if err != nil || prev == "" {
		return nil, unknown, err
	}
	return found(prev, CurrencyReasonRecords), unknown, nil
}

// pendingSettlementCurrency returns another currency a pending delegated
// settlement was admitted in, "" when there is none (or no ledger yet).
func pendingSettlementCurrency(ctx context.Context, tx *sql.Tx, currency string) (string, error) {
	if !hasTable(ctx, tx, "delegated_settlements") {
		return "", nil
	}
	var prev string
	err := tx.QueryRowContext(ctx, `SELECT pricing_currency FROM delegated_settlements
		WHERE status = 'pending' AND pricing_currency <> '' AND pricing_currency <> ? LIMIT 1`, currency).Scan(&prev)
	if err == sql.ErrNoRows {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("reading pending settlements: %w", err)
	}
	return prev, nil
}

// firstStartCurrencies applies when no activation history exists yet (the
// first start after upgrading): this month's charged records say which
// currencies are already summed. It returns another stamped currency found,
// and the count of charged records without a recorded currency.
func firstStartCurrencies(ctx context.Context, tx *sql.Tx, currency string, from time.Time) (prev string, unknown int, err error) {
	var activations int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM (SELECT 1 `+pricingActivationsSQL+` LIMIT 1)`,
		InstallationTenantID, PricingProcessServe, PricingProcessRun, InvocationTypePricingActivated).Scan(&activations); err != nil {
		return "", 0, fmt.Errorf("reading pricing activations: %w", err)
	}
	if activations > 0 {
		return "", 0, nil
	}
	//nolint:gosec // G202: constant SQL; values are bound
	rows, err := tx.QueryContext(ctx, `SELECT COALESCE(json_extract(evidence_json, '$.execution.currency'), ''), COUNT(*)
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

// verifiedActivationCurrency returns the currency of the first activation
// matching the clause whose signature verifies, "" when there is none.
func (s *Store) verifiedActivationCurrency(ctx context.Context, tx *sql.Tx, clause string, args ...interface{}) (string, error) {
	all := append([]interface{}{InstallationTenantID, PricingProcessServe, PricingProcessRun, InvocationTypePricingActivated}, args...)
	all = append(all, maxPricingHistory)
	//nolint:gosec // G202: constant SQL; values are bound
	rows, err := tx.QueryContext(ctx, `SELECT `+storedColumnList+` `+pricingActivationsSQL+` `+clause+` LIMIT ?`, all...)
	if err != nil {
		return "", fmt.Errorf("reading pricing activations: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		ev, err := scanStored(rows)
		if err != nil {
			return "", fmt.Errorf("reading pricing activation: %w", err)
		}
		if ev.PricingActivation != nil && s.VerifyRecord(ev) {
			return ev.PricingActivation.Currency, nil
		}
	}
	return "", rows.Err()
}

// spendThisMonth reports whether anything this month can be summed against
// a cap: a charged evidence record, or a session with recorded or reserved
// spend active this month.
func spendThisMonth(ctx context.Context, tx *sql.Tx, from time.Time) (bool, error) {
	var n int
	//nolint:gosec // G202: constant SQL; values are bound
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM (SELECT 1 FROM evidence WHERE timestamp >= ? AND COALESCE(`+costExpr+`, 0) <> 0 LIMIT 1)`, from).Scan(&n); err != nil {
		return false, fmt.Errorf("reading this month's spend: %w", err)
	}
	if n > 0 || !hasTable(ctx, tx, "sessions") {
		return n > 0, nil
	}
	// reserved_cost exists once the session store has migrated the file.
	query := `SELECT COUNT(*) FROM (SELECT 1 FROM sessions WHERE (total_cost > 0 OR reserved_cost > 0) AND updated_at >= ? LIMIT 1)`
	if !hasColumn(ctx, tx, "sessions", "reserved_cost") {
		query = `SELECT COUNT(*) FROM (SELECT 1 FROM sessions WHERE total_cost > 0 AND updated_at >= ? LIMIT 1)`
	}
	if err := tx.QueryRowContext(ctx, query, from).Scan(&n); err != nil {
		return false, fmt.Errorf("reading session spend: %w", err)
	}
	return n > 0, nil
}

func hasColumn(ctx context.Context, tx *sql.Tx, table, column string) bool {
	var n int
	_ = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?`, table, column).Scan(&n)
	return n > 0
}

func hasTable(ctx context.Context, tx *sql.Tx, name string) bool {
	var n int
	_ = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, name).Scan(&n)
	return n > 0
}
