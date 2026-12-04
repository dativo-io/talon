package evidence

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// storedColumnList selects a record's signed body and the indexed columns
// stored beside it. Listings, filters, cost windows and lifecycle reads
// select by these columns, and the signature covers only the body, so a
// record read for verification carries them (D3).
const storedColumnList = "evidence_json, id, correlation_id, timestamp, tenant_id, agent_id, invocation_type, session_id"

// storedColumns are the indexed columns of the row a record was read from.
type storedColumns struct {
	id, correlationID, tenantID, agentID, invocationType string
	// sessionID is NULL (Valid false) in rows written before the column
	// existed (v1.2.x; v1.3 added it without a backfill): not recorded, so
	// not compared. Every later write stores a value, empty included.
	sessionID sql.NullString
	timestamp time.Time
}

type rowScanner interface {
	Scan(dest ...any) error
}

// scanStored reads one row selected with storedColumnList.
func scanStored(row rowScanner) (*Evidence, error) {
	var raw string
	var c storedColumns
	if err := row.Scan(&raw, &c.id, &c.correlationID, &c.timestamp, &c.tenantID, &c.agentID, &c.invocationType, &c.sessionID); err != nil {
		return nil, err
	}
	var ev Evidence
	if err := json.Unmarshal([]byte(raw), &ev); err != nil {
		return nil, fmt.Errorf("unmarshaling evidence: %w", err)
	}
	ev.stored = &c
	return &ev, nil
}

// ColumnMismatch names the indexed columns of the store row this record was
// read from that differ from its signed body ("agent_id", "timestamp", ...),
// or "" when they agree. The names only, never the values: a moved row can
// name another tenant. A record not read from a store row (an exported file,
// a record being written) has no columns and reports "". The timestamp is
// compared as an instant, so the same time stored with another offset or
// precision agrees.
func (ev *Evidence) ColumnMismatch() string {
	c := ev.stored
	if c == nil {
		return ""
	}
	var diff []string
	for _, f := range []struct {
		name     string
		col, sig string
	}{
		{"id", c.id, ev.ID},
		{"correlation_id", c.correlationID, ev.CorrelationID},
		{"tenant_id", c.tenantID, ev.TenantID},
		{"agent_id", c.agentID, ev.AgentID},
		{"invocation_type", c.invocationType, ev.InvocationType},
	} {
		if f.col != f.sig {
			diff = append(diff, f.name)
		}
	}
	if c.sessionID.Valid && c.sessionID.String != ev.SessionID {
		diff = append(diff, "session_id")
	}
	if !c.timestamp.Equal(ev.Timestamp) {
		diff = append(diff, "timestamp")
	}
	return strings.Join(diff, ", ")
}

// readStored reads every row of a query that selects storedColumnList.
func readStored(rows *sql.Rows) ([]*Evidence, error) {
	defer rows.Close()
	var out []*Evidence
	for rows.Next() {
		ev, err := scanStored(rows)
		if err != nil {
			return nil, fmt.Errorf("scanning evidence row: %w", err)
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}
