package evidence

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/dativo-io/talon/internal/economics"
	"github.com/dativo-io/talon/internal/requestctx"
)

// The read behind a workload cost receipt (#583): the records of one AI use
// case in an exact window, optionally narrowed to one session, aggregated by
// the facts that decide how their cost may be read. It returns aggregates,
// never record bodies or prompts; internal/costs owns the interpretation.

// ReceiptScope selects the records of one receipt. Tenant, agent and both
// window ends are required: a receipt describes one use case over a bounded
// window, read on that use case's (tenant, agent) index range. SessionID is
// the client-asserted session attribution (X-Talon-Session-ID), a narrowing
// filter inside the use case, never an authorization boundary.
type ReceiptScope struct {
	TenantID  string
	AgentID   string
	SessionID string
	From, To  time.Time // [From, To), UTC
	// ByConsumer splits every group by the consumer its records were
	// signed with (#644): the same records, classification and amounts,
	// with one more key. A management read: who consumed is not a fact a
	// usage credential may read.
	ByConsumer bool
}

// ReceiptGroup is one group of a receipt's records: those sharing every key
// field, with their summed token categories, cost and duration.
type ReceiptGroup struct {
	InvocationType string
	Allowed        bool
	CacheHit       bool
	// Retry is set when the caller declared the request a retry
	// (X-Talon-Retry-Attempt): client-asserted, not observed by Talon.
	Retry bool
	// Status is "failed", "unknown" or "" (any other status).
	Status   string
	HasModel bool
	Model    string // "unknown" when not recorded, as in CostByModel
	Provider string // "unknown" when not recorded, as in CostByProvider
	Currency string // stamped currency; "" for records written before the field
	// PricingRevision/PricingDigest: the recorded pricing identity; both ""
	// for records written before pricing provenance (#583).
	PricingRevision string
	PricingDigest   string
	PricingBasis    string
	PricingKnown    bool
	Rates           economics.RatesState
	// HasUsage: the records carry a provider-reported token count (any
	// category above zero). HasCacheCount: a cache-read or cache-write count.
	HasUsage      bool
	HasCacheCount bool
	// Consumer is the event-time attribution of the group's records in a
	// ByConsumer read: principal, type, department and team as they were
	// configured when the records were written (a transfer starts new
	// groups). The zero value is the unknown consumer — a shared use-case
	// key, a path that establishes none, a record older than the field — and
	// is never folded into a principal. Always zero in other reads.
	Consumer requestctx.Consumer

	Records    int
	Input      int64
	Output     int64
	CacheRead  int64
	CacheWrite int64
	Cost       float64
	// Timed counts the records with a recorded duration; DurationMS, MinMS
	// and MaxMS range over those only (a record without one is not 0 ms).
	Timed      int
	DurationMS int64
	MinMS      int64
	MaxMS      int64
}

// MaxReceiptGroups bounds the groups one receipt read returns. The model and
// provider strings come from requests, so their distinct values are bounded
// here rather than trusted; a scope with more groups is refused, never
// truncated into a partial receipt.
const MaxReceiptGroups = 2000

// maxConsumerReceiptGroups bounds a ByConsumer read, whose groups also
// multiply by the consumers active in the window.
const maxConsumerReceiptGroups = 10 * MaxReceiptGroups

// ErrReceiptTooManyGroups is returned when a scope holds more than
// MaxReceiptGroups distinct groups.
var ErrReceiptTooManyGroups = errors.New("the receipt scope holds too many distinct model, provider and pricing combinations; narrow the window or the session")

// groupKeys are the optional grouping keys of the grouped cost read, on top
// of the facts that decide how a record's cost may be read. A receipt uses
// the consumer key only; the period economics read (economics_read.go) the
// others. A key that is off is a constant column, so every read returns the
// same columns.
type groupKeys struct {
	consumer        bool
	useCase         bool  // tenant and use case
	bucketSecs      int64 // UTC bucket of the record's timestamp; 0 = none
	applicationTeam bool  // the team configured on the use case, as recorded
	sessionGroup    bool  // sessionGroupSQL
}

// costReceiptQuery is the grouped cost read of one receipt scope.
func costReceiptQuery(scope ReceiptScope) (query string, args []interface{}) {
	return groupedCostQuery(scope.TenantID, scope.AgentID, scope.From, scope.To, scope.SessionID, groupKeys{consumer: scope.ByConsumer}, scope.maxGroups())
}

// groupedCostQuery selects the spend-view records of the scope (request-class
// records and charged provider attempts, SpendSQLPredicate) and any other
// record that carries a cost, so the groups add up to CostTotal for the same
// scope, and groups them by the classification facts and the keys asked for.
// It returns at most limit+1 groups: one more than limit says the scope is
// too wide.
func groupedCostQuery(tenantID, agentID string, from, to time.Time, sessionID string, keys groupKeys, limit int) (query string, args []interface{}) {
	consumerKeys := `'' AS cp, '' AS ct, '' AS cd, '' AS cm`
	if keys.consumer {
		consumerKeys = consumerKeySQL("principal_id") + ` AS cp, ` + consumerKeySQL("principal_type") + ` AS ct, ` +
			consumerKeySQL("department") + ` AS cd, ` + consumerKeySQL("team") + ` AS cm`
	}
	useCaseKeys, bucketKey, teamKey, sessionKey := `'' AS kt, '' AS ka`, `0 AS kb`, `'' AS km`, `'' AS ks`
	if keys.useCase {
		useCaseKeys = `tenant_id AS kt, COALESCE(agent_id, '') AS ka`
	}
	if keys.bucketSecs > 0 {
		bucketKey = utcBucketSQL + ` AS kb`
		args = append(args, keys.bucketSecs, keys.bucketSecs)
	}
	if keys.applicationTeam {
		teamKey = applicationTeamKeySQL + ` AS km`
	}
	if keys.sessionGroup {
		sessionKey = sessionGroupSQL + ` AS ks`
	}
	//nolint:gosec // G202: the predicate, key and column SQL are internal constants; values are bound
	rows := `SELECT COALESCE(invocation_type, '') AS t,
		CASE WHEN ` + allowedSQL + ` THEN 1 ELSE 0 END AS a,
		CASE WHEN ` + cacheHitSQL + ` THEN 1 ELSE 0 END AS ch,
		CASE WHEN COALESCE(json_extract(evidence_json, '$.retry_attempt'), '') <> '' THEN 1 ELSE 0 END AS rt,
		` + classifiedStatusSQL + ` AS st,
		CASE WHEN ` + hasModelSQL + ` THEN 1 ELSE 0 END AS hm,
		` + modelKeySQL + ` AS m,
		` + providerKeySQL + ` AS p,
		COALESCE(json_extract(evidence_json, '$.execution.currency'), '') AS cur,
		COALESCE(json_extract(evidence_json, '$.execution.pricing_revision'), '') AS pr,
		COALESCE(json_extract(evidence_json, '$.execution.pricing_digest'), '') AS pd,
		` + pricingBasisSQL + ` AS b,
		CASE WHEN ` + pricingKnownSQL + ` THEN 1 ELSE 0 END AS k,
		` + ratesStateSQL + ` AS rs,
		` + consumerKeys + `, ` + useCaseKeys + `, ` + bucketKey + `, ` + teamKey + `, ` + sessionKey + `,
		COALESCE(json_extract(evidence_json, '$.execution.duration_ms'), 0) AS d,
		` + usageRowSQL + `
		FROM evidence WHERE (` + SpendSQLPredicate("invocation_type", costValueSQL) + ` OR COALESCE(` + costValueSQL + `, 0) <> 0)`
	rows, args = scopeSQL(rows, args, tenantID, agentID, from, to)
	if sessionID != "" {
		rows += ` AND session_id = ? AND ` + sessionRecordSQL("evidence")
		args = append(args, sessionID, sessionID)
	}
	query = `WITH r AS MATERIALIZED (` + rows + `)
		SELECT t, a, ch, rt, st, hm, m, p, cur, pr, pd, b, k, rs,
			(i > 0 OR o > 0 OR cr > 0 OR cw > 0) AS u, (cr > 0 OR cw > 0) AS hc, cp, ct, cd, cm, kt, ka, kb, km, ks,
			COUNT(*), COALESCE(SUM(i), 0), COALESCE(SUM(o), 0), COALESCE(SUM(cr), 0), COALESCE(SUM(cw), 0),
			COALESCE(SUM(c), 0), COALESCE(SUM(d > 0), 0), COALESCE(SUM(d), 0), COALESCE(MIN(NULLIF(d, 0)), 0), COALESCE(MAX(d), 0)
		FROM r GROUP BY 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25
		ORDER BY 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25 LIMIT ?`
	return query, append(args, limit+1)
}

func (scope ReceiptScope) maxGroups() int {
	if scope.ByConsumer {
		return maxConsumerReceiptGroups
	}
	return MaxReceiptGroups
}

// ReceiptSnapshot is what one receipt reads: its groups and the count of its
// delegated decisions still awaiting settlement, from the same snapshot.
type ReceiptSnapshot struct {
	Groups     []ReceiptGroup
	Unresolved int
}

// CostReceiptSnapshot performs both reads of a receipt inside ONE deferred
// read transaction on one connection (WAL snapshot isolation, as
// SessionSnapshotRead), so the pending-settlement count agrees with the
// groups while a gateway keeps writing (#583 Part B). It is read-only by
// construction (BEGIN DEFERRED ... ROLLBACK): it runs on a read-only store
// and never blocks the writer.
func (s *Store) CostReceiptSnapshot(ctx context.Context, scope ReceiptScope) (*ReceiptSnapshot, error) {
	if err := checkReceiptScope(scope); err != nil {
		return nil, err
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return nil, fmt.Errorf("cost receipt snapshot: acquiring connection: %w", err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `BEGIN DEFERRED`); err != nil {
		return nil, fmt.Errorf("cost receipt snapshot: begin: %w", err)
	}
	defer func() { _, _ = conn.ExecContext(context.WithoutCancel(ctx), `ROLLBACK`) }()
	groups, err := costReceiptGroups(ctx, conn, scope)
	if err != nil {
		return nil, err
	}
	unresolved, err := unresolvedSettlements(ctx, conn, scope)
	if err != nil {
		return nil, err
	}
	return &ReceiptSnapshot{Groups: groups, Unresolved: unresolved}, nil
}

func checkReceiptScope(scope ReceiptScope) error {
	if scope.TenantID == "" || scope.AgentID == "" || scope.From.IsZero() || scope.To.IsZero() || !scope.From.Before(scope.To) {
		return fmt.Errorf("a cost receipt needs a tenant, an AI use case and a window [from, to) with from before to")
	}
	return nil
}

// CostReceiptGroups reads the grouped records of one receipt scope, in a
// deterministic order. It refuses a scope without a tenant, a use case or
// both window ends, and one with more than MaxReceiptGroups groups. A
// receipt reads it through CostReceiptSnapshot.
func (s *Store) CostReceiptGroups(ctx context.Context, scope ReceiptScope) ([]ReceiptGroup, error) {
	if err := checkReceiptScope(scope); err != nil {
		return nil, err
	}
	return costReceiptGroups(ctx, s.db, scope)
}

func costReceiptGroups(ctx context.Context, q querier, scope ReceiptScope) ([]ReceiptGroup, error) {
	query, args := costReceiptQuery(scope)
	keyed, err := scanGroupedCost(ctx, q, query, args, scope.maxGroups())
	if err != nil {
		return nil, err
	}
	var out []ReceiptGroup
	for i := range keyed {
		out = append(out, keyed[i].ReceiptGroup)
	}
	return out, nil
}

// scanGroupedCost runs a groupedCostQuery and refuses a result of more than
// limit groups.
func scanGroupedCost(ctx context.Context, q querier, query string, args []interface{}, limit int) ([]EconomicsGroup, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("querying cost receipt: %w", err)
	}
	defer rows.Close()
	var out []EconomicsGroup
	for rows.Next() {
		if len(out) == limit {
			return nil, ErrReceiptTooManyGroups
		}
		var g EconomicsGroup
		var bucket int64
		if err := rows.Scan(&g.InvocationType, &g.Allowed, &g.CacheHit, &g.Retry, &g.Status, &g.HasModel, &g.Model, &g.Provider,
			&g.Currency, &g.PricingRevision, &g.PricingDigest, &g.PricingBasis, &g.PricingKnown, &g.Rates, &g.HasUsage, &g.HasCacheCount,
			&g.Consumer.PrincipalID, &g.Consumer.PrincipalType, &g.Consumer.Department, &g.Consumer.Team,
			&g.TenantID, &g.AgentID, &bucket, &g.ApplicationTeam, &g.Session,
			&g.Records, &g.Input, &g.Output, &g.CacheRead, &g.CacheWrite, &g.Cost, &g.Timed, &g.DurationMS, &g.MinMS, &g.MaxMS); err != nil {
			return nil, fmt.Errorf("scanning cost receipt: %w", err)
		}
		if bucket != 0 {
			g.Bucket = time.Unix(bucket, 0).UTC()
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// invocationTypeSettlement is the settlement record of a delegated decision
// (gateway.InvocationTypeGatewayResponse), sharing the decision's
// correlation id.
const invocationTypeSettlement = "gateway_response"

// UnresolvedSettlements counts the delegated decisions of a receipt scope
// that await settlement and have no settlement record before the end of
// the window: their cost is not in a receipt of this scope (#583). Each
// lookup is one correlation-id index probe.
func (s *Store) UnresolvedSettlements(ctx context.Context, scope ReceiptScope) (int, error) {
	if err := checkReceiptScope(scope); err != nil {
		return 0, err
	}
	return unresolvedSettlements(ctx, s.db, scope)
}

func unresolvedSettlements(ctx context.Context, q querier, scope ReceiptScope) (int, error) {
	//nolint:gosec // G202: constant SQL; values are bound
	query := `SELECT COUNT(*) FROM evidence AS e
		WHERE e.tenant_id = ? AND e.agent_id = ? AND e.timestamp >= ? AND e.timestamp < ?
		AND json_extract(e.evidence_json, '$.execution.pricing_basis') = ?`
	args := []interface{}{scope.TenantID, scope.AgentID, scope.From.UTC(), scope.To.UTC(), economics.BasisAwaitingSettlement}
	if scope.SessionID != "" {
		query += ` AND e.session_id = ? AND ` + sessionRecordSQL("e")
		args = append(args, scope.SessionID, scope.SessionID)
	}
	query += ` AND NOT EXISTS (SELECT 1 FROM evidence AS r
			WHERE r.correlation_id = e.correlation_id AND r.invocation_type = ? AND r.tenant_id = e.tenant_id AND r.timestamp < ?)`
	args = append(args, invocationTypeSettlement, scope.To.UTC())
	var n int
	if err := q.QueryRowContext(ctx, query, args...).Scan(&n); err != nil {
		return 0, fmt.Errorf("counting unresolved settlements: %w", err)
	}
	return n, nil
}
