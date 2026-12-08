package evidence

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
)

// pricingActivationAgent is the agent_id of pricing_activated records, as
// "talon-serve" is for config_reload: the installation process, not a use
// case. With InstallationTenantID and the invocation type it keeps every
// read of these records on idx_evidence_tenant_agent_type_ts.
const pricingActivationAgent = "talon-serve"

// RecordPricingActivation writes the signed installation event that says
// which pricing this process loaded at activatedAt (#583).
func (s *Store) RecordPricingActivation(ctx context.Context, act PricingActivation, activatedAt time.Time) (*Evidence, error) {
	id := "pa_" + uuid.New().String()[:12]
	ev := &Evidence{
		ID:                id,
		CorrelationID:     id,
		Timestamp:         activatedAt.UTC(),
		TenantID:          InstallationTenantID,
		AgentID:           pricingActivationAgent,
		InvocationType:    InvocationTypePricingActivated,
		RequestSourceID:   "serve_start",
		PolicyDecision:    PolicyDecision{Allowed: true, Action: "allow"},
		PricingActivation: &act,
	}
	if err := s.Store(ctx, ev); err != nil {
		return nil, fmt.Errorf("recording pricing activation: %w", err)
	}
	return ev, nil
}

// pricingActivationsSQL selects pricing_activated records by an index range.
const pricingActivationsSQL = `FROM evidence WHERE tenant_id = ? AND agent_id = ? AND invocation_type = ?`

// PriorPricingForRevision returns an earlier activation of this
// installation that declared revision with another digest than digest, or
// nil when there is none. That is the same revision naming two different
// sets of prices, which a caller must refuse (#583, D23).
func (s *Store) PriorPricingForRevision(ctx context.Context, revision, digest string) (*PricingActivation, time.Time, error) {
	if revision == "" {
		return nil, time.Time{}, nil
	}
	//nolint:gosec // G202: constant SQL; values are bound
	row := s.db.QueryRowContext(ctx, `SELECT evidence_json, timestamp `+pricingActivationsSQL+`
		AND json_extract(evidence_json, '$.pricing_activation.revision') = ?
		AND json_extract(evidence_json, '$.pricing_activation.digest') <> ?
		ORDER BY timestamp LIMIT 1`,
		InstallationTenantID, pricingActivationAgent, InvocationTypePricingActivated, revision, digest)
	return scanActivation(row)
}

// LatestPricingActivation returns the most recent pricing activation of
// this installation, or nil when none was recorded.
func (s *Store) LatestPricingActivation(ctx context.Context) (*PricingActivation, time.Time, error) {
	//nolint:gosec // G202: constant SQL; values are bound
	row := s.db.QueryRowContext(ctx, `SELECT evidence_json, timestamp `+pricingActivationsSQL+` ORDER BY timestamp DESC LIMIT 1`,
		InstallationTenantID, pricingActivationAgent, InvocationTypePricingActivated)
	return scanActivation(row)
}

func scanActivation(row *sql.Row) (*PricingActivation, time.Time, error) {
	var raw string
	var ts interface{}
	if err := row.Scan(&raw, &ts); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, time.Time{}, nil
		}
		return nil, time.Time{}, fmt.Errorf("reading pricing activation: %w", err)
	}
	var ev Evidence
	if err := json.Unmarshal([]byte(raw), &ev); err != nil {
		return nil, time.Time{}, fmt.Errorf("decoding pricing activation: %w", err)
	}
	if ev.PricingActivation == nil {
		return nil, time.Time{}, fmt.Errorf("pricing activation record %s carries no activation", ev.ID)
	}
	return ev.PricingActivation, ev.Timestamp.UTC(), nil
}
