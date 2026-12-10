package session

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	_ "github.com/mattn/go-sqlite3"
)

var (
	ErrSessionBudgetExceeded = errors.New("session budget exceeded")
	// ErrSessionNotFound is returned by tenant-scoped reads/mutations when the
	// session does not exist OR belongs to a different tenant — callers must
	// not be able to distinguish the two (#215).
	ErrSessionNotFound = errors.New("session not found")
)

// Session source values: how the session row came to exist. "talon" rows are
// created by Talon's own flows (agent runner, control plane); asserted rows
// are created by the gateway from a client-asserted session id (#198).
const (
	SourceTalon          = "talon"
	SourceClientAsserted = "client_asserted"
	SourceVendorAsserted = "vendor_asserted"
)

// externalIDMaxLen bounds a client-asserted session id, matching the gateway's
// orchestration-header hygiene so hostile values never reach signed evidence.
const externalIDMaxLen = 128

// externalIDSpecials is the non-alphanumeric subset of the RFC 7230 token
// charset (tchar), used to validate client-asserted session ids.
const externalIDSpecials = "!#$%&'*+-.^_`|~"

// isExternalIDChar reports whether c is allowed in a client-asserted session id
// (an RFC 7230 tchar): alphanumeric or one of externalIDSpecials.
func isExternalIDChar(c byte) bool {
	if (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') {
		return true
	}
	return strings.IndexByte(externalIDSpecials, c) >= 0
}

// ValidateExternalID enforces hygiene on a client-asserted session id: it is
// length-capped and restricted to the RFC 7230 token charset, and rejected —
// never truncated — on violation. Empty is allowed (means "no asserted id").
// This mirrors the gateway's validateOrchValue so both surfaces apply the same
// bound before a client string reaches the signed audit spine.
func ValidateExternalID(v string) error {
	if v == "" {
		return nil
	}
	if len(v) > externalIDMaxLen {
		return fmt.Errorf("session id exceeds %d bytes", externalIDMaxLen)
	}
	for i := 0; i < len(v); i++ {
		if !isExternalIDChar(v[i]) {
			return fmt.Errorf("session id contains a disallowed character")
		}
	}
	return nil
}

type Status string

const (
	StatusActive          Status = "active"
	StatusPendingApproval Status = "pending_approval"
	StatusExecuting       Status = "executing"
	StatusCompleted       Status = "completed"
	StatusFailed          Status = "failed"
	StatusTimedOut        Status = "timed_out"
)

type Session struct {
	ID          string     `json:"id"`
	TenantID    string     `json:"tenant_id"`
	AgentID     string     `json:"agent_id"`
	Status      Status     `json:"status"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
	CompletedAt *time.Time `json:"completed_at,omitempty"`
	TotalCost   float64    `json:"total_cost"`
	TotalTokens int        `json:"total_tokens"`
	// ReservedCost is the sum of in-flight pre-request estimates reserved
	// against this session's cap (#144): admission control counts it, settled
	// requests convert it to TotalCost. Non-zero only while requests are in
	// flight (or briefly after a crash, until the stale heal on next touch).
	ReservedCost float64 `json:"reserved_cost,omitempty"`
	MaxCost      float64 `json:"max_cost,omitempty"`
	Reasoning    string  `json:"reasoning,omitempty"`
	// ExternalSessionID/Source identify gateway sessions created from a
	// client-asserted session id (#198). The internal ID stays the opaque
	// public handle; the external id is only unique per (tenant, agent) —
	// AgentID above carries the identity for native AND gateway sessions (#266).
	ExternalSessionID string `json:"external_session_id,omitempty"`
	Source            string `json:"source,omitempty"` // talon | client_asserted | vendor_asserted
	// OwnerPrincipalID is the consumer principal an identified session
	// belongs to (#644), set once when the row is created and never changed.
	// Empty means unknown: the session was established by a shared use-case
	// key, a verified workload, or before ownership existed. It is who
	// consumed, not a grant, and it never appears in this type's JSON:
	// management surfaces project it explicitly (D71).
	OwnerPrincipalID string `json:"-"`
}

type StageCounts struct {
	Generation int `json:"generation"`
	Judge      int `json:"judge"`
	Commit     int `json:"commit"`
}

type Store struct {
	db *sql.DB
	// readOnly is set by OpenReadOnly: the connection cannot write.
	readOnly bool
	// cols is the SELECT list scanSession reads (sessionColumns, or the
	// legacy list on an unmigrated read-only database).
	cols string
}

func NewStore(dbPath string) (*Store, error) {
	db, err := sql.Open("sqlite3", dbPath)
	if err != nil {
		return nil, fmt.Errorf("opening session database: %w", err)
	}
	s := &Store{db: db, cols: sessionColumns}
	if err := s.init(context.Background()); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) init(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `
	CREATE TABLE IF NOT EXISTS sessions (
		id TEXT PRIMARY KEY,
		tenant_id TEXT NOT NULL,
		agent_id TEXT NOT NULL,
		status TEXT NOT NULL,
		created_at DATETIME NOT NULL,
		updated_at DATETIME NOT NULL,
		completed_at DATETIME,
		total_cost REAL NOT NULL DEFAULT 0,
		total_tokens INTEGER NOT NULL DEFAULT 0,
		max_cost REAL NOT NULL DEFAULT 0,
		reasoning TEXT
	);
	CREATE INDEX IF NOT EXISTS idx_sessions_tenant_status ON sessions(tenant_id, status);
	CREATE INDEX IF NOT EXISTS idx_sessions_tenant_created ON sessions(tenant_id, created_at);
	CREATE TABLE IF NOT EXISTS session_stage_counts (
		session_id TEXT NOT NULL,
		stage TEXT NOT NULL,
		count INTEGER NOT NULL DEFAULT 0,
		PRIMARY KEY (session_id, stage),
		FOREIGN KEY (session_id) REFERENCES sessions(id)
	);
	CREATE TABLE IF NOT EXISTS session_applications (
		application_id TEXT PRIMARY KEY,
		session_id TEXT NOT NULL,
		estimate REAL NOT NULL DEFAULT 0,
		cost REAL NOT NULL DEFAULT 0,
		tokens INTEGER NOT NULL DEFAULT 0,
		applied_at DATETIME NOT NULL
	);
	`)
	if err != nil {
		return fmt.Errorf("creating sessions table: %w", err)
	}
	if err := s.ensureSessionColumns(ctx); err != nil {
		return err
	}
	return nil
}

func (s *Store) ensureSessionColumns(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, `PRAGMA table_info(sessions)`)
	if err != nil {
		return fmt.Errorf("reading sessions schema: %w", err)
	}
	defer rows.Close()

	cols := map[string]bool{}
	for rows.Next() {
		var (
			cid       int
			name      string
			ctype     string
			notNull   int
			dfltValue sql.NullString
			pk        int
		)
		if scanErr := rows.Scan(&cid, &name, &ctype, &notNull, &dfltValue, &pk); scanErr != nil {
			return fmt.Errorf("scanning sessions schema: %w", scanErr)
		}
		cols[name] = true
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterating sessions schema: %w", err)
	}

	// Additive column migrations. The #198 columns key gateway sessions by
	// (tenant, caller, external id) so two callers asserting the same external
	// id can never share a session; pre-existing rows read back as source
	// "talon".
	migrations := []struct{ column, ddl string }{
		{"max_cost", `ALTER TABLE sessions ADD COLUMN max_cost REAL NOT NULL DEFAULT 0`},
		{"reasoning", `ALTER TABLE sessions ADD COLUMN reasoning TEXT`},
		{"external_session_id", `ALTER TABLE sessions ADD COLUMN external_session_id TEXT`},
		{"caller_id", `ALTER TABLE sessions ADD COLUMN caller_id TEXT`},
		{"source", `ALTER TABLE sessions ADD COLUMN source TEXT NOT NULL DEFAULT 'talon'`},
		{"reserved_cost", `ALTER TABLE sessions ADD COLUMN reserved_cost REAL NOT NULL DEFAULT 0`},
		// #644: nullable, so every pre-existing row reads back as unknown
		// owner and is never bound afterwards.
		{"owner_principal_id", `ALTER TABLE sessions ADD COLUMN owner_principal_id TEXT`},
	}
	for _, m := range migrations {
		if cols[m.column] {
			continue
		}
		if _, err := s.db.ExecContext(ctx, m.ddl); err != nil {
			return fmt.Errorf("adding sessions.%s column: %w", m.column, err)
		}
	}
	if _, err := s.db.ExecContext(ctx, `CREATE UNIQUE INDEX IF NOT EXISTS idx_sessions_external_tuple
		ON sessions(tenant_id, caller_id, external_session_id) WHERE external_session_id IS NOT NULL`); err != nil {
		return fmt.Errorf("creating sessions external-tuple index: %w", err)
	}
	return nil
}

func (s *Store) Create(ctx context.Context, tenantID, agentID, reasoning string, maxCost float64) (*Session, error) {
	now := time.Now().UTC()
	out := &Session{
		ID:        "sess_" + uuid.New().String()[:12],
		TenantID:  tenantID,
		AgentID:   agentID,
		Status:    StatusActive,
		CreatedAt: now,
		UpdatedAt: now,
		MaxCost:   maxCost,
		Reasoning: reasoning,
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO sessions (id, tenant_id, agent_id, status, created_at, updated_at, max_cost, reasoning) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		out.ID, out.TenantID, out.AgentID, string(out.Status), out.CreatedAt, out.UpdatedAt, out.MaxCost, out.Reasoning,
	)
	if err != nil {
		return nil, fmt.Errorf("creating session: %w", err)
	}
	return out, nil
}

// sessionColumns is the canonical SELECT list scanned by scanSession.
// The read-only store substitutes legacySessionColumns when it opens a
// database the writing process has not yet migrated (#644).
const (
	sessionColumnsBase   = `id, tenant_id, agent_id, status, created_at, updated_at, completed_at, total_cost, total_tokens, max_cost, reasoning, external_session_id, caller_id, source, reserved_cost`
	sessionColumns       = sessionColumnsBase + `, owner_principal_id`
	legacySessionColumns = sessionColumnsBase + `, NULL`
)

type rowScanner interface{ Scan(dest ...any) error }

func scanSession(row rowScanner) (*Session, error) {
	var out Session
	var status string
	var completed sql.NullTime
	// tupleAgent is the caller_id storage column — kept under its historical
	// name for the (tenant, caller_id, external_session_id) unique index; it
	// mirrors agent_id for gateway sessions (#266).
	var reasoning, external, tupleAgent, source, owner sql.NullString
	err := row.Scan(&out.ID, &out.TenantID, &out.AgentID, &status, &out.CreatedAt, &out.UpdatedAt, &completed,
		&out.TotalCost, &out.TotalTokens, &out.MaxCost, &reasoning, &external, &tupleAgent, &source, &out.ReservedCost, &owner)
	if err != nil {
		return nil, err
	}
	out.Status = Status(status)
	if completed.Valid {
		t := completed.Time
		out.CompletedAt = &t
	}
	out.Reasoning = reasoning.String
	out.ExternalSessionID = external.String
	if out.AgentID == "" {
		out.AgentID = tupleAgent.String
	}
	out.Source = source.String
	out.OwnerPrincipalID = owner.String
	return &out, nil
}

// Get returns a session by internal id. A non-empty tenantID scopes the read
// to that tenant: a session owned by another tenant is ErrSessionNotFound,
// indistinguishable from a missing one (#215). Empty tenantID is unscoped and
// reserved for admin/internal use.
func (s *Store) Get(ctx context.Context, id, tenantID string) (*Session, error) {
	query := `SELECT ` + s.cols + ` FROM sessions WHERE id = ?`
	args := []any{id}
	if tenantID != "" {
		query += ` AND tenant_id = ?`
		args = append(args, tenantID)
	}
	out, err := scanSession(s.db.QueryRowContext(ctx, query, args...))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrSessionNotFound
	}
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) Join(ctx context.Context, id, tenantID string) (*Session, error) {
	ss, err := s.Get(ctx, id, tenantID)
	if err != nil {
		return nil, err
	}
	if ss.Status == StatusCompleted || ss.Status == StatusFailed || ss.Status == StatusTimedOut {
		return nil, fmt.Errorf("session is closed")
	}
	_, _ = s.db.ExecContext(ctx, `UPDATE sessions SET updated_at = ? WHERE id = ?`, time.Now().UTC(), id)
	return ss, nil
}

// GetByExternal returns the session identified by the agent-scoped tuple
// (tenant, agent, external session id), or ErrSessionNotFound. This is the
// ONLY gateway read path: a raw client-asserted id is never used to look up
// another tenant's or agent's session state (#215). The tuple's storage
// column keeps its historical caller_id name (#266).
func (s *Store) GetByExternal(ctx context.Context, tenantID, agentID, externalID string) (*Session, error) {
	out, err := scanSession(s.db.QueryRowContext(ctx,
		`SELECT `+s.cols+` FROM sessions WHERE tenant_id = ? AND caller_id = ? AND external_session_id = ?`,
		tenantID, agentID, externalID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrSessionNotFound
	}
	if err != nil {
		return nil, err
	}
	return out, nil
}

// SessionOwner reports the ownership state of an identified session without
// creating it: the owner principal ("" = unknown owner) and whether the
// session exists. Read-only callers that must never establish a session
// (the Action Gateway, #644) use this.
func (s *Store) SessionOwner(ctx context.Context, tenantID, agentID, externalID string) (owner string, found bool, err error) {
	sess, err := s.GetByExternal(ctx, tenantID, agentID, externalID)
	if errors.Is(err, ErrSessionNotFound) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return sess.OwnerPrincipalID, true, nil
}

// ListByExternalID returns every session row carrying the given external
// (client/vendor-asserted) session id, newest activity first. Operator/CLI
// use: evidence records key sessions by the EXTERNAL id while the store's
// primary key is the internal opaque id, and `talon session show` must accept
// either (#271). More than one row is possible when different agents assert
// the same external id — callers must surface that instead of silently
// picking one. A non-empty tenantID scopes the read (#215 semantics).
func (s *Store) ListByExternalID(ctx context.Context, externalID, tenantID string) ([]*Session, error) {
	//nolint:gosec // G202: s.cols is one of two internal constants (sessionColumns, legacySessionColumns); values are bound
	query := `SELECT ` + s.cols + ` FROM sessions WHERE external_session_id = ?`
	args := []any{externalID}
	if tenantID != "" {
		query += ` AND tenant_id = ?`
		args = append(args, tenantID)
	}
	query += ` ORDER BY updated_at DESC`
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("listing sessions by external id: %w", err)
	}
	defer rows.Close()
	var out []*Session
	for rows.Next() {
		sess, err := scanSession(rows)
		if err != nil {
			return nil, fmt.Errorf("scanning session row: %w", err)
		}
		out = append(out, sess)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterating session rows: %w", err)
	}
	return out, nil
}

// GetOrCreateExternal returns the session for the caller-scoped tuple,
// creating it (internal opaque id, status active) on first sight (#198,
// create-if-absent). source must be client_asserted or vendor_asserted —
// synthetic session ids must never reach this method. Safe under concurrent
// first-request races via the unique tuple index.
func (s *Store) GetOrCreateExternal(ctx context.Context, tenantID, agentID, externalID, source string) (*Session, error) {
	return s.EstablishExternal(ctx, tenantID, agentID, externalID, source, "")
}

// EstablishExternal is GetOrCreateExternal with the session's owner (#644):
// when this call creates the row, ownerPrincipalID ("" = unknown) is
// written with it in the one INSERT, so ownership is established atomically
// with the session. An existing row is returned unchanged, whatever owner
// the caller passed: ownership is set once and never updated. Under
// concurrent first requests exactly one INSERT wins the unique tuple index
// and every caller reads that winner's row back; comparing its
// OwnerPrincipalID with their own is how the losers learn they lost.
func (s *Store) EstablishExternal(ctx context.Context, tenantID, agentID, externalID, source, ownerPrincipalID string) (*Session, error) {
	if externalID == "" {
		return nil, fmt.Errorf("external session id is required")
	}
	if sess, err := s.GetByExternal(ctx, tenantID, agentID, externalID); err == nil {
		return sess, nil
	} else if !errors.Is(err, ErrSessionNotFound) {
		return nil, err
	}
	var owner any
	if ownerPrincipalID != "" {
		owner = ownerPrincipalID
	}
	now := time.Now().UTC()
	out := &Session{
		ID:                "sess_" + uuid.New().String()[:12],
		TenantID:          tenantID,
		AgentID:           agentID,
		Status:            StatusActive,
		CreatedAt:         now,
		UpdatedAt:         now,
		ExternalSessionID: externalID,
		Source:            source,
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO sessions (id, tenant_id, agent_id, status, created_at, updated_at, external_session_id, caller_id, source, owner_principal_id)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(tenant_id, caller_id, external_session_id) WHERE external_session_id IS NOT NULL DO NOTHING`,
		out.ID, out.TenantID, out.AgentID, string(out.Status), out.CreatedAt, out.UpdatedAt,
		out.ExternalSessionID, out.AgentID, out.Source, owner)
	if err != nil {
		return nil, fmt.Errorf("creating external session: %w", err)
	}
	// Re-read: covers both our insert and a concurrent winner's row.
	return s.GetByExternal(ctx, tenantID, agentID, externalID)
}

func (s *Store) AddUsage(ctx context.Context, id string, cost float64, tokens int) error {
	now := time.Now().UTC()
	_, err := s.db.ExecContext(ctx, `UPDATE sessions SET updated_at = ?, total_cost = total_cost + ?, total_tokens = total_tokens + ? WHERE id = ?`,
		now, cost, tokens, id)
	return err
}

// Complete marks a session completed. A non-empty tenantID scopes the
// mutation: another tenant's session is ErrSessionNotFound, never completed
// cross-tenant (#215).
// Complete marks a session completed. A non-empty tenantID scopes the
// mutation to that tenant (#215) and a non-empty agentID to the session's
// OWNING agent (#286 review, P1): reads were agent-scoped but completion was
// not, so agent A could close agent B's session by id. The scope lives in
// the UPDATE's WHERE clause — a non-owned session is ErrSessionNotFound,
// indistinguishable from a missing one. Empty agentID is the admin/internal
// (runner lifecycle) path.
func (s *Store) Complete(ctx context.Context, id, tenantID, agentID string, cost float64, tokens int) error {
	now := time.Now().UTC()
	query := `UPDATE sessions SET status = ?, updated_at = ?, completed_at = ?, total_cost = total_cost + ?, total_tokens = total_tokens + ? WHERE id = ?`
	args := []any{string(StatusCompleted), now, now, cost, tokens, id}
	if tenantID != "" {
		query += ` AND tenant_id = ?`
		args = append(args, tenantID)
	}
	if agentID != "" {
		query += ` AND agent_id = ?`
		args = append(args, agentID)
	}
	res, err := s.db.ExecContext(ctx, query, args...)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("completing session %s: %w", id, err)
	}
	if n == 0 {
		return ErrSessionNotFound
	}
	return nil
}

// ReserveSessionCost atomically adds a pre-request estimate to the session's
// in-flight reservation and returns the spend the admission decision must see:
// settled spend plus every OTHER request's reservation (the caller's own
// estimate is excluded — the policy rule adds it back as estimated_cost).
// This is the session-cap hardening of #144: concurrent requests serialize
// against reserved+settled spend instead of all reading the same pre-burst
// total. staleAfter > 0 first heals a leaked reservation (a crash between
// reserve and settle) when the row has seen no activity for that long —
// heal-on-touch, so an abandoned session cannot stay blocked forever.
func (s *Store) ReserveSessionCost(ctx context.Context, id string, estimate float64, staleAfter time.Duration) (float64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("beginning reservation: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	now := time.Now().UTC()
	if staleAfter > 0 {
		if _, err := tx.ExecContext(ctx,
			`UPDATE sessions SET reserved_cost = 0 WHERE id = ? AND reserved_cost > 0 AND updated_at < ?`,
			id, now.Add(-staleAfter)); err != nil {
			return 0, fmt.Errorf("healing stale reservation: %w", err)
		}
	}
	res, err := tx.ExecContext(ctx,
		`UPDATE sessions SET reserved_cost = reserved_cost + ?, updated_at = ? WHERE id = ?`,
		estimate, now, id)
	if err != nil {
		return 0, fmt.Errorf("reserving session cost: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return 0, ErrSessionNotFound
	}
	var view float64
	if err := tx.QueryRowContext(ctx,
		`SELECT total_cost + reserved_cost - ? FROM sessions WHERE id = ?`, estimate, id).Scan(&view); err != nil {
		return 0, fmt.Errorf("reading reserved session spend: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("committing reservation: %w", err)
	}
	return view, nil
}

// ReleaseSessionReservation returns an unconsumed reservation (denied request,
// pre-provider failure). Floored at zero: a heal or purge may already have
// dropped it.
func (s *Store) ReleaseSessionReservation(ctx context.Context, id string, estimate float64) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE sessions SET reserved_cost = MAX(0, reserved_cost - ?), updated_at = ? WHERE id = ?`,
		estimate, time.Now().UTC(), id)
	if err != nil {
		return fmt.Errorf("releasing session reservation: %w", err)
	}
	return nil
}

// SettleSessionUsage converts a reservation into settled spend in one atomic
// statement: the estimate leaves reserved_cost (floored at zero) and the
// ACTUAL cost/tokens land on the totals — the reservation bounds admission,
// the settled numbers stay truthful to what the provider charged.
func (s *Store) SettleSessionUsage(ctx context.Context, id string, estimate, actualCost float64, tokens int) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE sessions SET reserved_cost = MAX(0, reserved_cost - ?),
			total_cost = total_cost + ?, total_tokens = total_tokens + ?, updated_at = ? WHERE id = ?`,
		estimate, actualCost, tokens, time.Now().UTC(), id)
	if err != nil {
		return fmt.Errorf("settling session usage: %w", err)
	}
	return nil
}

// ApplyUsageOnce settles usage on a session EXACTLY ONCE per applicationID:
// the application record and the balance update commit in one transaction,
// so a caller that crashed after this returned (before it could acknowledge
// the application elsewhere) retries into a no-op (applied == false) instead
// of a second charge. The delegated settlement ledger (#482) keys its
// applications by the ledger transition; two Talon processes or a sweeper
// and a callback racing on the same transition cannot apply it twice. The
// estimate leaves reserved_cost (floored at zero); cost/tokens land on the
// totals.
func (s *Store) ApplyUsageOnce(ctx context.Context, applicationID, id string, estimate, cost float64, tokens int) (applied bool, err error) {
	if applicationID == "" {
		return false, fmt.Errorf("session application id is required")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("beginning session application: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	now := time.Now().UTC()
	res, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO session_applications (application_id, session_id, estimate, cost, tokens, applied_at) VALUES (?, ?, ?, ?, ?, ?)`,
		applicationID, id, estimate, cost, tokens, now)
	if err != nil {
		return false, fmt.Errorf("recording session application: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return false, nil // already applied by an earlier attempt or another process
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE sessions SET reserved_cost = MAX(0, reserved_cost - ?),
			total_cost = total_cost + ?, total_tokens = total_tokens + ?, updated_at = ? WHERE id = ?`,
		estimate, cost, tokens, now, id); err != nil {
		return false, fmt.Errorf("applying session usage: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("committing session application: %w", err)
	}
	return true, nil
}

// UsageApplied reports whether applicationID has been applied (diagnostics).
func (s *Store) UsageApplied(ctx context.Context, applicationID string) (bool, error) {
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM session_applications WHERE application_id = ?`, applicationID).Scan(&n); err != nil {
		return false, err
	}
	return n > 0, nil
}

func (s *Store) CheckBudget(ctx context.Context, id string) error {
	ss, err := s.Get(ctx, id, "")
	if err != nil {
		return fmt.Errorf("checking session budget: %w", err)
	}
	if ss.MaxCost > 0 && ss.TotalCost >= ss.MaxCost {
		return ErrSessionBudgetExceeded
	}
	return nil
}

// PurgeOlderThan deletes sessions (and their stage counts) not updated since
// cutoff. Minimal retention sweep aligned with audit.retention_days (#214) —
// not a lifecycle framework. Returns the number of sessions deleted.
//
// Expiry semantics: a session idle past the retention window that receives a
// new request afterwards (or concurrently with the sweep) is recreated fresh —
// prior spend is retained data and is deleted with the row, so the budget
// restarts. That is retention doing its job, not a cap bypass; every request's
// own spend remains in signed evidence regardless.
func (s *Store) PurgeOlderThan(ctx context.Context, cutoff time.Time) (int64, error) {
	if _, err := s.db.ExecContext(ctx,
		`DELETE FROM session_stage_counts WHERE session_id IN (SELECT id FROM sessions WHERE updated_at < ?)`, cutoff); err != nil {
		return 0, fmt.Errorf("purging stage counts: %w", err)
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE updated_at < ?`, cutoff)
	if err != nil {
		return 0, fmt.Errorf("purging sessions: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// DistinctAgents lists every (tenant_id, agent_id) pair present in the
// session store — the seam the retention sweep uses to find ORPHANED rows
// whose agent left the catalog (#269): removed agents must still age out.
func (s *Store) DistinctAgents(ctx context.Context) ([][2]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT tenant_id, agent_id FROM sessions`)
	if err != nil {
		return nil, fmt.Errorf("listing session agents: %w", err)
	}
	defer rows.Close()
	var out [][2]string
	for rows.Next() {
		var tenant, agent string
		if err := rows.Scan(&tenant, &agent); err != nil {
			return nil, fmt.Errorf("scanning session agent: %w", err)
		}
		out = append(out, [2]string{tenant, agent})
	}
	return out, rows.Err()
}

// PurgeOlderThanForAgent deletes ONE (tenant, agent)'s sessions idle past the
// cutoff (#267 review): in a fleet, each agent's own audit.retention_days
// governs its rows — a store-wide sweep under one policy would either delete
// rows another agent still retains or retain rows past an agent's declared
// data-minimisation window. Same expiry semantics as PurgeOlderThan.
func (s *Store) PurgeOlderThanForAgent(ctx context.Context, tenantID, agentID string, cutoff time.Time) (int64, error) {
	if _, err := s.db.ExecContext(ctx,
		`DELETE FROM session_stage_counts WHERE session_id IN (SELECT id FROM sessions WHERE tenant_id = ? AND agent_id = ? AND updated_at < ?)`,
		tenantID, agentID, cutoff); err != nil {
		return 0, fmt.Errorf("purging stage counts: %w", err)
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE tenant_id = ? AND agent_id = ? AND updated_at < ?`,
		tenantID, agentID, cutoff)
	if err != nil {
		return 0, fmt.Errorf("purging sessions: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}

func (s *Store) IncrementStageCount(ctx context.Context, sessionID, stage string) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO session_stage_counts (session_id, stage, count) VALUES (?, ?, 1)
		ON CONFLICT(session_id, stage) DO UPDATE SET count = count + 1`,
		sessionID, stage)
	if err != nil {
		return fmt.Errorf("incrementing stage count for session %s stage %s: %w", sessionID, stage, err)
	}
	return nil
}

func (s *Store) GetStageCounts(ctx context.Context, sessionID string) (*StageCounts, error) {
	counts := &StageCounts{}
	rows, err := s.db.QueryContext(ctx, `SELECT stage, count FROM session_stage_counts WHERE session_id = ?`, sessionID)
	if err != nil {
		return nil, fmt.Errorf("querying stage counts for session %s: %w", sessionID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var stage string
		var count int
		if err := rows.Scan(&stage, &count); err != nil {
			return nil, fmt.Errorf("scanning stage count: %w", err)
		}
		switch stage {
		case "generation":
			counts.Generation = count
		case "judge":
			counts.Judge = count
		case "commit":
			counts.Commit = count
		}
	}
	return counts, rows.Err()
}

// ListByTenant lists a tenant's sessions, newest first. A non-empty agentID
// additionally scopes to sessions OWNED by that agent (#286): ownership is
// the one agent that created the row — external session ids are unique per
// (tenant, agent) tuple, so two agents asserting the same external id hold
// separate rows and owner filtering IS participation filtering here. Empty
// agentID is the tenant-wide (admin) view.
// Cursor is a keyset position in the newest-first session list: the
// (created_at, id) of the last row of a page. Paging on created_at alone
// loses rows that share a timestamp with the boundary row (#535 review);
// the id tie-break makes the walk deterministic and lossless.
type Cursor struct {
	CreatedAt time.Time `json:"created_at"`
	ID        string    `json:"id"`
}

// IsZero reports an unset cursor (first page).
func (c Cursor) IsZero() bool { return c.CreatedAt.IsZero() && c.ID == "" }

// CursorOf returns the cursor that continues after sess.
func CursorOf(sess *Session) Cursor { return Cursor{CreatedAt: sess.CreatedAt, ID: sess.ID} }

// ListRecent is the bounded form of ListByTenant (#535): the same filters and
// the same order (created_at DESC, then id DESC), at most limit rows, and
// only rows strictly after the cursor in that order. limit <= 0 is rejected:
// the point of this query is the bound. Walking pages with the last row's
// CursorOf visits every row exactly once, timestamps collisions included.
func (s *Store) ListRecent(ctx context.Context, tenantID, agentID string, status Status, after Cursor, limit int) ([]*Session, error) {
	if limit <= 0 {
		return nil, fmt.Errorf("listing sessions for tenant %s: limit must be positive, got %d", tenantID, limit)
	}
	//nolint:gosec // G202: s.cols is one of two internal constants (sessionColumns, legacySessionColumns); values are bound
	query := `SELECT ` + s.cols + ` FROM sessions WHERE tenant_id = ?`
	args := []any{tenantID}
	if agentID != "" {
		query += ` AND agent_id = ?`
		args = append(args, agentID)
	}
	if status != "" {
		query += ` AND status = ?`
		args = append(args, string(status))
	}
	if !after.IsZero() {
		query += ` AND (created_at < ? OR (created_at = ? AND id < ?))`
		args = append(args, after.CreatedAt.UTC(), after.CreatedAt.UTC(), after.ID)
	}
	query += ` ORDER BY created_at DESC, id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("listing recent sessions for tenant %s: %w", tenantID, err)
	}
	defer rows.Close()

	var out []*Session
	for rows.Next() {
		ss, err := scanSession(rows)
		if err != nil {
			return nil, fmt.Errorf("scanning session row: %w", err)
		}
		out = append(out, ss)
	}
	return out, rows.Err()
}

// OwnersOf reports, for each id in ids (matched as internal id OR external
// session id, within tenant), the set of agent ids that own a session row
// for it — one query for a whole page, so a caller can tell a row-backed
// (session, agent) pair from an evidence-only one without a lookup per row.
// Ids with no row are absent from the result. An error means the store could
// not answer and the caller must not treat the ids as evidence-only.
func (s *Store) OwnersOf(ctx context.Context, tenantID string, ids []string) (map[string]map[string]bool, error) {
	out := map[string]map[string]bool{}
	if len(ids) == 0 {
		return out, nil
	}
	const chunk = 400 // two placeholders per id, well under SQLite's default limit
	for start := 0; start < len(ids); start += chunk {
		end := start + chunk
		if end > len(ids) {
			end = len(ids)
		}
		part := ids[start:end]
		placeholders := strings.TrimSuffix(strings.Repeat("?,", len(part)), ",")
		//nolint:gosec // G202: placeholders is a generated list of "?" tokens; every value is bound
		query := `SELECT id, external_session_id, agent_id FROM sessions WHERE tenant_id = ? AND (id IN (` + placeholders + `) OR external_session_id IN (` + placeholders + `))`
		args := make([]any, 0, 1+2*len(part))
		args = append(args, tenantID)
		for _, id := range part {
			args = append(args, id)
		}
		for _, id := range part {
			args = append(args, id)
		}
		rows, err := s.db.QueryContext(ctx, query, args...)
		if err != nil {
			return nil, fmt.Errorf("resolving session owners for tenant %s: %w", tenantID, err)
		}
		for rows.Next() {
			var id, agent string
			var external sql.NullString
			if err := rows.Scan(&id, &external, &agent); err != nil {
				_ = rows.Close()
				return nil, fmt.Errorf("scanning session owner: %w", err)
			}
			for _, key := range []string{id, external.String} {
				if key == "" {
					continue
				}
				if out[key] == nil {
					out[key] = map[string]bool{}
				}
				out[key][agent] = true
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, err
		}
		_ = rows.Close()
	}
	return out, nil
}

func (s *Store) ListByTenant(ctx context.Context, tenantID, agentID string, status Status) ([]*Session, error) {
	//nolint:gosec // G202: s.cols is one of two internal constants (sessionColumns, legacySessionColumns); values are bound
	query := `SELECT ` + s.cols + ` FROM sessions WHERE tenant_id = ?`
	args := []any{tenantID}
	if agentID != "" {
		query += ` AND agent_id = ?`
		args = append(args, agentID)
	}
	if status != "" {
		query += ` AND status = ?`
		args = append(args, string(status))
	}
	query += ` ORDER BY created_at DESC`
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("listing sessions for tenant %s: %w", tenantID, err)
	}
	defer rows.Close()

	var out []*Session
	for rows.Next() {
		ss, err := scanSession(rows)
		if err != nil {
			return nil, fmt.Errorf("scanning session row: %w", err)
		}
		out = append(out, ss)
	}
	return out, rows.Err()
}
