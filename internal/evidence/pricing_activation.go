package evidence

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
)

// Agents of pricing_activated records: the Talon process that loaded the
// pricing, as "talon-serve" is for config_reload. Not a use case. With
// InstallationTenantID and the invocation type they keep every read of
// these records on idx_evidence_tenant_agent_type_ts.
const (
	PricingProcessServe = "talon-serve"
	PricingProcessRun   = "talon-run"
)

// maxPricingHistory bounds the activations one check reads. A serve start
// writes one, a run writes one only for pricing not yet recorded, so an
// installation reaching this has a history to inspect, not to guess about.
const maxPricingHistory = 10000

// ErrPricingHistoryTooLong is returned instead of deciding on a truncated
// history.
var ErrPricingHistoryTooLong = errors.New("too many pricing activations to check")

// PricingActivationResult is the outcome of ActivatePricing.
type PricingActivationResult struct {
	// Conflict is an earlier, verified activation of the same revision with
	// another digest; nothing was recorded.
	Conflict   *PricingActivation
	ConflictAt time.Time
	// Recorded is the activation written now; nil when there was a conflict
	// or the pricing was already recorded by an earlier activation (dedupe).
	Recorded *Evidence
	// CurrencyConflict is set when act's currency would be summed against a
	// cap with amounts in another currency; nothing was recorded.
	CurrencyConflict *CurrencyConflict
	// UnknownCurrencyRecords counts this month's charged records without a
	// recorded currency, found on the first activation (reported only).
	UnknownCurrencyRecords int
	// Unverified counts history records whose signature does not verify
	// with this store's key (tampered, or written by another installation):
	// they were not used, neither as a conflict nor as recorded pricing.
	Unverified int
}

// ActivatePricing checks this installation's verified activation history
// and records act, in one immediate transaction (#583, D23): concurrent
// processes queue on the write lock, so two of them can never both record
// the same revision for different prices. Every history record read is
// signature-verified first; one that fails is never used (Unverified), as
// any evidence reader treats an invalid record. With
// dedupe, nothing is written when an activation of the same process,
// source, path, revision and digest already exists (`talon run`).
func (s *Store) ActivatePricing(ctx context.Context, act PricingActivation, process string, activatedAt time.Time, dedupe bool) (PricingActivationResult, error) {
	tx, err := s.db.BeginTx(ctx, nil) // _txlock=immediate: the write lock is taken here
	if err != nil {
		return PricingActivationResult{}, fmt.Errorf("pricing activation: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	res, duplicate, err := s.decideActivation(ctx, tx, act, process, activatedAt)
	if err != nil || res.Conflict != nil || res.CurrencyConflict != nil || (dedupe && duplicate) {
		return res, err
	}
	id := "pa_" + uuid.New().String()[:12]
	ev := &Evidence{
		ID:                id,
		CorrelationID:     id,
		Timestamp:         activatedAt.UTC(),
		TenantID:          InstallationTenantID,
		AgentID:           process,
		InvocationType:    InvocationTypePricingActivated,
		RequestSourceID:   process,
		PolicyDecision:    PolicyDecision{Allowed: true, Action: "allow", Reasons: activationFacts(act)},
		PricingActivation: &act,
	}
	w := s.NewTxWriter()
	if err := w.Store(ctx, tx, ev); err != nil {
		return res, fmt.Errorf("recording pricing activation: %w", err)
	}
	if err := tx.Commit(); err != nil {
		w.Discard()
		return res, fmt.Errorf("recording pricing activation: %w", err)
	}
	w.Committed(ctx)
	res.Recorded = ev
	return res, nil
}

// CheckPricingActivation returns what ActivatePricing would decide about act at
// that time, and writes nothing: `talon doctor` and the console say what the
// next start does before it does it. Recorded is always nil.
func (s *Store) CheckPricingActivation(ctx context.Context, act PricingActivation, process string, at time.Time) (PricingActivationResult, error) {
	res, _, err := s.decideActivation(ctx, s.db, act, process, at)
	return res, err
}

// decideActivation is the decision of an activation: the verified history of
// revisions, then the accounting currency. ActivatePricing passes its write
// transaction, so that the decision and the record are one.
func (s *Store) decideActivation(ctx context.Context, q querier, act PricingActivation, process string, at time.Time) (res PricingActivationResult, duplicate bool, err error) {
	h, err := s.pricingHistory(ctx, q, act, process)
	if err != nil {
		return res, false, err
	}
	res.Conflict, res.ConflictAt, res.Unverified = h.conflict, h.conflictAt, len(h.unverified)
	if res.Conflict != nil {
		return res, false, nil
	}
	res.CurrencyConflict, res.UnknownCurrencyRecords, err = s.currencyBoundary(ctx, q, act, at, h.unverified)
	res.Unverified = len(h.unverified)
	return res, h.duplicate, err
}

// activationFacts are the activation's facts as short reasons, so a list of
// installation events (the Console's System page) states which prices were
// loaded without opening the record: revision, currency and source.
func activationFacts(act PricingActivation) []string {
	rev := "no revision declared"
	if act.Revision != "" {
		rev = "revision " + act.Revision
	}
	src := "source " + act.Source
	if act.FallbackReason != "" {
		src += " (configured file " + act.FallbackReason + ")"
	}
	return []string{rev, "currency " + act.Currency, src}
}

// pricingHistoryFacts is what the verified history says about one
// activation: an earlier conflicting one, and whether it is a duplicate.
type pricingHistoryFacts struct {
	conflict   *PricingActivation
	conflictAt time.Time
	duplicate  bool
	unverified map[string]bool // IDs of records that were not used
}

// pricingHistory reads through q the activations that share act's revision or
// digest, verifying each signature before using it.
func (s *Store) pricingHistory(ctx context.Context, q querier, act PricingActivation, process string) (pricingHistoryFacts, error) {
	h := pricingHistoryFacts{unverified: map[string]bool{}}
	//nolint:gosec // G202: constant SQL; values are bound
	rows, err := q.QueryContext(ctx, `SELECT `+storedColumnList+` `+pricingActivationsSQL+`
		AND ((? <> '' AND json_extract(evidence_json, '$.pricing_activation.revision') = ?)
			OR json_extract(evidence_json, '$.pricing_activation.digest') = ?)
		ORDER BY timestamp, id LIMIT ?`,
		InstallationTenantID, PricingProcessServe, PricingProcessRun, InvocationTypePricingActivated,
		act.Revision, act.Revision, act.Digest, maxPricingHistory+1)
	if err != nil {
		return h, fmt.Errorf("reading pricing activations: %w", err)
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		n++
		if n > maxPricingHistory {
			return h, ErrPricingHistoryTooLong
		}
		ev, err := scanStored(rows)
		if err != nil {
			return h, fmt.Errorf("reading pricing activation: %w", err)
		}
		if ev.PricingActivation == nil || !s.VerifyRecord(ev) {
			h.unverified[ev.ID] = true
			continue
		}
		prior := ev.PricingActivation
		if act.Revision != "" && prior.Revision == act.Revision && prior.Digest != act.Digest && h.conflict == nil {
			h.conflict, h.conflictAt = prior, ev.Timestamp.UTC()
		}
		if ev.AgentID == process && *prior == act {
			h.duplicate = true
		}
	}
	if err := rows.Err(); err != nil {
		return h, fmt.Errorf("reading pricing activations: %w", err)
	}
	return h, nil
}

// pricingActivationsSQL selects pricing_activated records by an index range.
const pricingActivationsSQL = `FROM evidence WHERE tenant_id = ? AND agent_id IN (?, ?) AND invocation_type = ?`

// LatestPricingActivation returns the most recent activation by process
// (PricingProcessServe or PricingProcessRun), whether its signature
// verifies, and nil when none was recorded. An unverified activation is
// returned so a caller can say so, never as trustworthy status.
func (s *Store) LatestPricingActivation(ctx context.Context, process string) (act *PricingActivation, at time.Time, verified bool, err error) {
	//nolint:gosec // G202: constant SQL; values are bound
	row := s.db.QueryRowContext(ctx, `SELECT `+storedColumnList+` FROM evidence WHERE tenant_id = ? AND agent_id = ? AND invocation_type = ?
		ORDER BY timestamp DESC, id DESC LIMIT 1`,
		InstallationTenantID, process, InvocationTypePricingActivated)
	ev, err := scanStored(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, time.Time{}, false, nil
	}
	if err != nil {
		return nil, time.Time{}, false, fmt.Errorf("reading pricing activation: %w", err)
	}
	if ev.PricingActivation == nil {
		return &PricingActivation{}, ev.Timestamp.UTC(), false, nil
	}
	return ev.PricingActivation, ev.Timestamp.UTC(), s.VerifyRecord(ev), nil
}
