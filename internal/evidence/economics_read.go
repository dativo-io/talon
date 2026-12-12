package evidence

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/dativo-io/talon/internal/economics"
)

// The reads behind the period economics projection (#645). They are the
// receipt's record selection and classification facts (cost_receipt.go)
// over one use case, one tenant or the installation, grouped by the keys the
// projection asks for, plus the counts a sum of groups cannot give: distinct
// consumers, distinct identified sessions, and the settlement records that
// cross a period boundary. They return aggregates, never record bodies;
// internal/costs owns the interpretation.
//
// Consumer keys make these management reads: who consumed is not a fact a
// usage credential may read (docs/reference/authentication-and-key-scopes.md).

// EconomicsScope selects the records of one economics read: a tenant ("" =
// every tenant), optionally one use case of it, and an exact window.
type EconomicsScope struct {
	TenantID string
	AgentID  string
	From, To time.Time // [From, To), UTC
}

func (scope EconomicsScope) check() error {
	switch {
	case scope.From.IsZero() || scope.To.IsZero() || !scope.From.Before(scope.To):
		return fmt.Errorf("an economics read needs a window [from, to) with from before to")
	case scope.AgentID != "" && scope.TenantID == "":
		return fmt.Errorf("an economics read of one AI use case needs its tenant")
	}
	return nil
}

// EconomicsKeys are the grouping keys of one economics read, on top of the
// classification facts every group has. Each key multiplies the groups, so a
// read asks only for the keys of the view it builds.
type EconomicsKeys struct {
	// UseCase keys by tenant and AI use case.
	UseCase bool
	// Bucket keys by the UTC bucket of the record's timestamp: 0 (none),
	// time.Hour or 24 hours.
	Bucket time.Duration
	// Consumer keys by the whole event-time consumer (ReceiptGroup.Consumer):
	// principal, type, department and team.
	Consumer bool
	// ApplicationTeam keys by the team configured on the use case as the
	// record carries it (Evidence.Team): the application's owner, not the
	// consumer's organization.
	ApplicationTeam bool
	// SessionGroup keys by SessionGrouping.
	SessionGroup bool
	// ConsumerType, ConsumerDepartment and ConsumerTeam key by one recorded
	// field of the consumer each, without one group per principal: the
	// principal type (human, service, "" = unknown consumer), the department
	// and the team. Consumer includes all three.
	ConsumerType       bool
	ConsumerDepartment bool
	ConsumerTeam       bool
	// Rates keys by the per-1M-token rates applied to the record
	// (EconomicsGroup.AppliedRates). ReceiptGroup.Rates says whether a
	// record carries them.
	Rates bool
}

// SessionGrouping says how a record relates to an identified session.
type SessionGrouping string

// Session groupings. Every record has exactly one.
const (
	// SessionIdentified: a verified member of an identified session
	// (sessionMemberSQL).
	SessionIdentified SessionGrouping = "identified_session"
	// SessionRequestOnly: no session id, or the request's own synthetic one.
	SessionRequestOnly SessionGrouping = "request_only"
	// SessionExternalCorrelation: an action or MCP record that names an id it
	// was never verified against. Correlation, not membership.
	SessionExternalCorrelation SessionGrouping = "external_correlation"
)

// sessionGroupSQL is a record's SessionGrouping.
var sessionGroupSQL = `CASE WHEN ` + sessionMemberSQL("") + ` THEN '` + string(SessionIdentified) + `'
	WHEN COALESCE(session_id, '') <> '' AND session_id <> 'sess_' || COALESCE(correlation_id, '') THEN '` + string(SessionExternalCorrelation) + `'
	ELSE '` + string(SessionRequestOnly) + `' END`

const (
	// utcBucketSQL is the start of a record's UTC bucket in Unix seconds; it
	// binds the bucket size twice.
	utcBucketSQL = `(CAST(strftime('%s', timestamp) AS INTEGER) / ?) * ?`
	// applicationTeamKeySQL is the team recorded on the record ("" = none).
	applicationTeamKeySQL = `COALESCE(json_extract(evidence_json, '$.team'), '')`
)

// appliedRateSQL is one recorded per-1M-token rate of a record (0 = none).
func appliedRateSQL(field string) string {
	return `COALESCE(json_extract(evidence_json, '$.execution.pricing_rates.` + field + `'), 0)`
}

// EconomicsGroup is one group of an economics read: a receipt group with
// the values of the keys asked for (zero values for the others).
type EconomicsGroup struct {
	ReceiptGroup
	TenantID        string
	AgentID         string
	Bucket          time.Time
	ApplicationTeam string
	Session         SessionGrouping
	// AppliedRates are the recorded rates of the group in a Rates read; all
	// zero when ReceiptGroup.Rates is RatesNotRecorded or RatesZero.
	AppliedRates PricingRates
}

// MaxEconomicsGroups bounds one economics read. A scope with more groups is
// refused (ErrReceiptTooManyGroups), never truncated into a partial figure.
const MaxEconomicsGroups = 10 * MaxReceiptGroups

// EconomicsRead is one read snapshot of the evidence store: every method
// sees the same records, whatever a gateway writes meanwhile.
type EconomicsRead struct {
	q querier
}

// ReadEconomics runs read inside ONE deferred read transaction on one
// connection (WAL snapshot isolation, as CostReceiptSnapshot), so the
// figures of a period, of its previous period and of every breakdown agree
// with one another. It is read-only by construction and never blocks the
// writer.
func (s *Store) ReadEconomics(ctx context.Context, read func(*EconomicsRead) error) error {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("economics read: acquiring connection: %w", err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `BEGIN DEFERRED`); err != nil {
		return fmt.Errorf("economics read: begin: %w", err)
	}
	defer func() { _, _ = conn.ExecContext(context.WithoutCancel(ctx), `ROLLBACK`) }()
	return read(&EconomicsRead{q: conn})
}

// Groups reads the grouped records of the scope in a deterministic order.
// With no key it is the receipt read over a wider scope: the groups add up
// to CostTotal for the same scope and window.
func (r *EconomicsRead) Groups(ctx context.Context, scope EconomicsScope, keys EconomicsKeys) ([]EconomicsGroup, error) {
	if err := scope.check(); err != nil {
		return nil, err
	}
	if keys.Bucket != 0 && keys.Bucket != time.Hour && keys.Bucket != 24*time.Hour {
		return nil, fmt.Errorf("an economics bucket is one hour or one day")
	}
	query, args := groupedCostQuery(scope.TenantID, scope.AgentID, scope.From, scope.To, "", groupKeys{
		consumerPrincipal: keys.Consumer, consumerType: keys.Consumer || keys.ConsumerType,
		consumerDepartment: keys.Consumer || keys.ConsumerDepartment, consumerTeam: keys.Consumer || keys.ConsumerTeam,
		useCase: keys.UseCase, bucketSecs: int64(keys.Bucket / time.Second),
		applicationTeam: keys.ApplicationTeam, sessionGroup: keys.SessionGroup, rates: keys.Rates,
	}, MaxEconomicsGroups)
	return scanGroupedCost(ctx, r.q, query, args, MaxEconomicsGroups)
}

// TimeWindow is [From, To).
type TimeWindow struct {
	From, To time.Time
}

// ActiveConsumers counts the distinct consumer principals with qualifying
// activity. A principal id is scoped to its tenant, so over every tenant
// the count is of (tenant, principal) pairs.
type ActiveConsumers struct {
	Humans   int `json:"humans"`
	Services int `json:"services"`
	// Requests counts the governed requests that are a consumer's own
	// activity, admitted or refused, and Unidentified those of them that
	// establish no consumer (a shared use-case key, a path that establishes
	// none, records older than consumer attribution). When every request is
	// unidentified nobody could be counted: Humans is then not a measured
	// zero (Unmeasured).
	Requests     int `json:"requests"`
	Unidentified int `json:"unidentified_requests"`
}

// Unmeasured reports governed requests none of which identifies its
// consumer: Humans and Services are then not measured zeros.
func (c ActiveConsumers) Unmeasured() bool { return c.Requests > 0 && c.Unidentified == c.Requests }

// consumerActivitySQL selects the records that are a consumer's own governed
// activity (#645): a request-class record, allowed or denied by policy, or
// the establishment of a governed action. A settlement record, a provider
// sub-attempt and the later lifecycle records of an action (approval
// decisions, attempts, recovery) carry the originating consumer too, but
// are the system's or somebody else's activity: a reviewer deciding on
// Tuesday does not make the requester active on Tuesday. A request with an
// invalid credential establishes no consumer and has none to count.
var consumerActivitySQL = `((` + RequestClassSQLPredicate("invocation_type") + ` AND COALESCE(invocation_type, '') <> '` + InvocationTypeSettlement + `')
	OR (invocation_type = '` + InvocationTypeActionLifecycle + `'
		AND json_extract(evidence_json, '$.action_lifecycle.event') = '` + ActionEventOperationEstablished + `'))`

// consumerIdentitySQL is the distinct-count key of a record's consumer.
var consumerIdentitySQL = `tenant_id || char(0) || ` + consumerKeySQL("principal_id")

// activeConsumerColumnsSQL counts the distinct humans and services of the
// rows that satisfy cond.
func activeConsumerColumnsSQL(cond string) string {
	count := func(ptype string) string {
		return `COUNT(DISTINCT CASE WHEN ct = '` + ptype + `' AND ` + cond + ` THEN k END)`
	}
	return count("human") + `, ` + count("service")
}

// ActiveConsumers counts, for each window, the distinct consumers of the
// tenant ("" = every tenant) and use case ("" = all) with qualifying
// activity in it. The windows are read in one scan of their common range,
// from signed records only: the current principal mapping is not consulted,
// so a principal retired since still counts in the windows it was active in.
func (r *EconomicsRead) ActiveConsumers(ctx context.Context, tenantID, agentID string, windows ...TimeWindow) ([]ActiveConsumers, error) {
	if len(windows) == 0 {
		return nil, nil
	}
	if agentID != "" && tenantID == "" {
		return nil, fmt.Errorf("an economics read of one AI use case needs its tenant")
	}
	span := windows[0]
	var flags, counts string
	var args []interface{}
	for i, w := range windows {
		if w.From.IsZero() || w.To.IsZero() || !w.From.Before(w.To) {
			return nil, fmt.Errorf("an active-consumer window needs from before to")
		}
		if w.From.Before(span.From) {
			span.From = w.From
		}
		if w.To.After(span.To) {
			span.To = w.To
		}
		flags += fmt.Sprintf(`, (timestamp >= ? AND timestamp < ?) AS w%d`, i)
		args = append(args, w.From.UTC(), w.To.UTC())
		if i > 0 {
			counts += `, `
		}
		counts += activeConsumerColumnsSQL(fmt.Sprintf(`w%d AND known`, i)) +
			fmt.Sprintf(`, COALESCE(SUM(w%d), 0), COALESCE(SUM(w%d AND NOT known), 0)`, i, i)
	}
	// Records without a consumer stay in the read: they are what the count
	// of people could not see.
	//nolint:gosec // G202: the predicate and key SQL are internal constants; values are bound
	rows := `SELECT ` + consumerIdentitySQL + ` AS k, ` + consumerKeySQL("principal_type") + ` AS ct, ` + consumerKeySQL("principal_id") + ` <> '' AS known` + flags + `
		FROM evidence WHERE ` + consumerActivitySQL
	rows, args = scopeSQL(rows, args, tenantID, agentID, span.From, span.To)
	dest := make([]interface{}, 0, 4*len(windows))
	out := make([]ActiveConsumers, len(windows))
	for i := range out {
		dest = append(dest, &out[i].Humans, &out[i].Services, &out[i].Requests, &out[i].Unidentified)
	}
	if err := r.q.QueryRowContext(ctx, `WITH r AS MATERIALIZED (`+rows+`) SELECT `+counts+` FROM r`, args...).Scan(dest...); err != nil {
		return nil, fmt.Errorf("counting active consumers: %w", err)
	}
	return out, nil
}

// ConsumerActivityKey names what ActiveConsumersBy counts consumers per.
type ConsumerActivityKey string

// Consumer activity keys.
const (
	// ActivityByUseCase keys by UseCaseActivityKey: tenant, NUL, use case.
	ActivityByUseCase ConsumerActivityKey = "use_case"
	// ActivityByDepartment and ActivityByTeam key by the consumer's
	// event-time organization ("" = none recorded).
	ActivityByDepartment ConsumerActivityKey = "consumer_department"
	ActivityByTeam       ConsumerActivityKey = "consumer_team"
	// ActivityByApplicationTeam keys by the team configured on the use case.
	ActivityByApplicationTeam ConsumerActivityKey = "application_team"
)

// UseCaseActivityKey is the ActivityByUseCase key of a tenant's use case.
func UseCaseActivityKey(tenantID, agentID string) string { return tenantID + "\x00" + agentID }

func (k ConsumerActivityKey) sql() (string, error) {
	switch k {
	case ActivityByUseCase:
		return `tenant_id || char(0) || COALESCE(agent_id, '')`, nil
	case ActivityByDepartment:
		return consumerKeySQL("department"), nil
	case ActivityByTeam:
		return consumerKeySQL("team"), nil
	case ActivityByApplicationTeam:
		return applicationTeamKeySQL, nil
	}
	return "", fmt.Errorf("unknown consumer activity key %q", string(k))
}

// ActiveConsumersBy counts the distinct consumers of the scope per key
// value, with the governed requests each count was measured over. A
// consumer active under two values counts in both: the counts are not
// additive, and a transferred person is in each department recorded in
// the window.
func (r *EconomicsRead) ActiveConsumersBy(ctx context.Context, scope EconomicsScope, key ConsumerActivityKey) (map[string]ActiveConsumers, error) {
	keySQL, err := key.sql()
	if err != nil {
		return nil, err
	}
	out := map[string]ActiveConsumers{}
	err = r.activeConsumersKeyed(ctx, scope, keySQL, nil, func() (interface{}, func(ActiveConsumers)) {
		var k string
		return &k, func(c ActiveConsumers) { out[k] = c }
	})
	return out, err
}

// ActiveConsumersByBucket counts the distinct consumers of the scope per
// UTC bucket (one hour or one day). A bucket without a governed request is absent. The
// buckets of a window do not add up to the window: the same person is
// counted in every bucket they were active in.
func (r *EconomicsRead) ActiveConsumersByBucket(ctx context.Context, scope EconomicsScope, bucket time.Duration) (map[time.Time]ActiveConsumers, error) {
	if bucket != time.Hour && bucket != 24*time.Hour {
		return nil, fmt.Errorf("an economics bucket is one hour or one day")
	}
	secs := int64(bucket / time.Second)
	out := map[time.Time]ActiveConsumers{}
	err := r.activeConsumersKeyed(ctx, scope, utcBucketSQL, []interface{}{secs, secs}, func() (interface{}, func(ActiveConsumers)) {
		var start int64
		return &start, func(c ActiveConsumers) { out[time.Unix(start, 0).UTC()] = c }
	})
	return out, err
}

func (r *EconomicsRead) activeConsumersKeyed(ctx context.Context, scope EconomicsScope, keySQL string, args []interface{}, row func() (key interface{}, add func(ActiveConsumers))) error {
	if err := scope.check(); err != nil {
		return err
	}
	//nolint:gosec // G202: the predicate and key SQL are internal constants; values are bound
	// As in ActiveConsumers, records without a consumer stay in the read:
	// a key whose requests identify nobody has no count of people.
	rows := `SELECT ` + keySQL + ` AS g, ` + consumerIdentitySQL + ` AS k, ` + consumerKeySQL("principal_type") + ` AS ct, ` + consumerKeySQL("principal_id") + ` <> '' AS known
		FROM evidence WHERE ` + consumerActivitySQL
	rows, args = scopeSQL(rows, args, scope.TenantID, scope.AgentID, scope.From, scope.To)
	res, err := r.q.QueryContext(ctx, `WITH r AS MATERIALIZED (`+rows+`) SELECT g, `+activeConsumerColumnsSQL(`known`)+`, COUNT(*), COALESCE(SUM(NOT known), 0) FROM r GROUP BY 1`, args...)
	if err != nil {
		return fmt.Errorf("counting active consumers: %w", err)
	}
	defer res.Close()
	for res.Next() {
		key, add := row()
		var c ActiveConsumers
		if err := res.Scan(key, &c.Humans, &c.Services, &c.Requests, &c.Unidentified); err != nil {
			return fmt.Errorf("scanning active consumers: %w", err)
		}
		add(c)
	}
	return res.Err()
}

// IdentifiedSessions is the distinct identified sessions of a scope, read
// from the same records as the SessionIdentified groups.
type IdentifiedSessions struct {
	// Sessions counts the (tenant, use case, session id) with a member
	// record in the window and one owner state.
	Sessions int
	// Ambiguous counts the identifiers whose member records in the window
	// disagree on the owning consumer. One identifier is one session: such
	// an identifier is neither counted as one nor divided into several, and
	// its records are listed apart.
	Ambiguous int
	// AmbiguousAmounts is their member records and recorded cost per
	// currency ("" = no recorded currency).
	AmbiguousAmounts map[string]CurrencyAmount
}

// BudgetDenialsByUseCase is Store.BudgetDenialsByUseCase inside the
// snapshot: the requests a spending cap denied before dispatch in scope.
func (r *EconomicsRead) BudgetDenialsByUseCase(ctx context.Context, scope EconomicsScope) (map[UseCaseKey]map[string]DenialCount, error) {
	if err := scope.check(); err != nil {
		return nil, err
	}
	return budgetDenialsByUseCase(ctx, r.q, scope.TenantID, scope.AgentID, scope.From, scope.To)
}

// Amounts is the recorded cost of the scope per recorded currency ("" = no
// recorded currency), over the records the grouped read selects: the sum of
// Groups without its classification, for a figure that needs the amount
// only (the spend a cap is compared with).
func (r *EconomicsRead) Amounts(ctx context.Context, scope EconomicsScope) (map[string]CurrencyAmount, error) {
	if err := scope.check(); err != nil {
		return nil, err
	}
	//nolint:gosec // G202: constant SQL; values are bound
	query := `SELECT COALESCE(json_extract(evidence_json, '$.execution.currency'), ''), COUNT(*), COALESCE(SUM(` + costValueSQL + `), 0)
		FROM evidence WHERE ` + spendRecordSQL + ` AND COALESCE(` + costValueSQL + `, 0) <> 0`
	query, args := scopeSQL(query, nil, scope.TenantID, scope.AgentID, scope.From, scope.To)
	rows, err := r.q.QueryContext(ctx, query+` GROUP BY 1`, args...)
	if err != nil {
		return nil, fmt.Errorf("reading recorded amounts: %w", err)
	}
	defer rows.Close()
	out := map[string]CurrencyAmount{}
	for rows.Next() {
		var cur string
		var a CurrencyAmount
		if err := rows.Scan(&cur, &a.Records, &a.Amount); err != nil {
			return nil, fmt.Errorf("scanning recorded amounts: %w", err)
		}
		out[cur] = a
	}
	return out, rows.Err()
}

// spendRecordSQL is the record selection of the grouped cost read.
var spendRecordSQL = `(` + SpendSQLPredicate("invocation_type", costValueSQL) + ` OR COALESCE(` + costValueSQL + `, 0) <> 0)`

// IdentifiedSessions counts the identified sessions of the scope. Nothing
// is inferred: a session is an identifier that records were admitted to
// (sessionMemberSQL), never a guess from timing or inactivity.
func (r *EconomicsRead) IdentifiedSessions(ctx context.Context, scope EconomicsScope) (IdentifiedSessions, error) {
	var out IdentifiedSessions
	if err := scope.check(); err != nil {
		return out, err
	}
	// perSession is one row per identified session of the scope, with the
	// number of distinct owners its member records name ("" is the unknown
	// owner: one owner state like any other).
	//nolint:gosec // G202: the predicate and key SQL are internal constants; values are bound
	perSession := `SELECT tenant_id, agent_id, session_id, COUNT(DISTINCT ` + consumerKeySQL("principal_id") + `) AS owners
		FROM evidence WHERE ` + spendRecordSQL + ` AND ` + sessionMemberSQL("")
	perSession, args := scopeSQL(perSession, nil, scope.TenantID, scope.AgentID, scope.From, scope.To)
	perSession += ` GROUP BY 1, 2, 3`
	var total int
	if err := r.q.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(owners > 1), 0) FROM (`+perSession+`)`, args...).Scan(&total, &out.Ambiguous); err != nil {
		return out, fmt.Errorf("counting identified sessions: %w", err)
	}
	out.Sessions = total - out.Ambiguous
	if out.Ambiguous == 0 {
		return out, nil
	}
	//nolint:gosec // G202: as above
	query := `SELECT COALESCE(json_extract(evidence_json, '$.execution.currency'), ''), COUNT(*), COALESCE(SUM(` + costValueSQL + `), 0)
		FROM evidence WHERE ` + spendRecordSQL + ` AND ` + sessionMemberSQL("")
	query, queryArgs := scopeSQL(query, nil, scope.TenantID, scope.AgentID, scope.From, scope.To)
	query += ` AND (tenant_id, agent_id, session_id) IN (SELECT tenant_id, agent_id, session_id FROM (` + perSession + `) WHERE owners > 1) GROUP BY 1`
	rows, err := r.q.QueryContext(ctx, query, append(queryArgs, args...)...)
	if err != nil {
		return out, fmt.Errorf("reading ambiguous session identifiers: %w", err)
	}
	defer rows.Close()
	out.AmbiguousAmounts = map[string]CurrencyAmount{}
	for rows.Next() {
		var cur string
		var a CurrencyAmount
		if err := rows.Scan(&cur, &a.Records, &a.Amount); err != nil {
			return out, fmt.Errorf("scanning ambiguous session identifiers: %w", err)
		}
		out.AmbiguousAmounts[cur] = a
	}
	return out, rows.Err()
}

// MaxPeriodSessions bounds the session list of one period read.
const MaxPeriodSessions = 200

// PeriodSession is one identified session as its member records of a window
// describe it. Every figure is of the window, not of the session's life.
type PeriodSession struct {
	TenantID  string
	AgentID   string
	SessionID string
	// OwnerPrincipalID and OwnerType are the consumer the member records
	// name; "" is the unknown owner (a shared key, a verified workload, or a
	// record older than consumer attribution).
	OwnerPrincipalID string
	OwnerType        string
	// Records counts the member records of the window; Requests those that
	// are requests (not provider attempts, not settlements), Denied the
	// requests Talon refused, Failed the allowed requests that recorded an
	// error.
	Records, Requests, Denied, Failed int
	// Amounts holds the recorded cost per currency ("" = no recorded
	// currency), never added across them.
	Amounts map[string]CurrencyAmount
	// FirstSeen and LastSeen are the first and last member record of the
	// window.
	FirstSeen, LastSeen time.Time
	// BeganEarlier reports a member record before the window: the figures
	// here are then a part of the session.
	BeganEarlier bool
}

// PeriodSessions lists the identified sessions of the scope, most recently
// active first, at most limit of them, and how many there are. The sessions
// are the ones IdentifiedSessions counts: an identifier whose member records
// name more than one owner is not a session and is not listed.
func (r *EconomicsRead) PeriodSessions(ctx context.Context, scope EconomicsScope, limit int) (sessions []PeriodSession, total int, err error) {
	if err := scope.check(); err != nil {
		return nil, 0, err
	}
	if limit <= 0 || limit > MaxPeriodSessions {
		return nil, 0, fmt.Errorf("period sessions: limit must be in 1..%d, got %d", MaxPeriodSessions, limit)
	}
	request := `(` + RequestClassSQLPredicate("invocation_type") + ` AND invocation_type <> '` + InvocationTypeSettlement + `')`
	denied := `(json_extract(evidence_json, '$.policy_decision.allowed') = 0 OR json_extract(evidence_json, '$.policy_decision.allowed') = 0.0)`
	owner := consumerKeySQL("principal_id")
	//nolint:gosec // G202: the predicate and key SQL are internal constants; values are bound
	query := `SELECT tenant_id, agent_id, session_id, COALESCE(json_extract(evidence_json, '$.execution.currency'), ''),
			COUNT(*), COALESCE(SUM(` + costValueSQL + `), 0),
			COALESCE(SUM(` + request + `), 0), COALESCE(SUM(` + request + ` AND ` + denied + `), 0),
			COALESCE(SUM(` + request + ` AND NOT ` + denied + ` AND COALESCE(json_extract(evidence_json, '$.execution.error'), '') <> ''), 0),
			MIN(timestamp), MAX(timestamp), MIN(` + owner + `), MAX(` + owner + `), MAX(` + consumerKeySQL("principal_type") + `)
		FROM evidence WHERE ` + spendRecordSQL + ` AND ` + sessionMemberSQL("")
	query, args := scopeSQL(query, nil, scope.TenantID, scope.AgentID, scope.From, scope.To)
	rows, err := r.q.QueryContext(ctx, query+` GROUP BY 1, 2, 3, 4`, args...)
	if err != nil {
		return nil, 0, fmt.Errorf("reading the sessions of the period: %w", err)
	}
	defer rows.Close()
	sessions, err = scanPeriodSessions(rows)
	if err != nil {
		return nil, 0, err
	}
	sort.Slice(sessions, func(i, j int) bool {
		a, b := &sessions[i], &sessions[j]
		if !a.LastSeen.Equal(b.LastSeen) {
			return a.LastSeen.After(b.LastSeen)
		}
		return a.key().less(b.key())
	})
	total = len(sessions)
	if len(sessions) > limit {
		sessions = sessions[:limit]
	}
	return sessions, total, r.markBeganEarlier(ctx, scope, sessions)
}

type periodSessionKey struct{ tenant, agent, session string }

func (k periodSessionKey) less(o periodSessionKey) bool {
	if k.tenant != o.tenant {
		return k.tenant < o.tenant
	}
	if k.agent != o.agent {
		return k.agent < o.agent
	}
	return k.session < o.session
}

func (ps *PeriodSession) key() periodSessionKey {
	return periodSessionKey{ps.TenantID, ps.AgentID, ps.SessionID}
}

// scanPeriodSessions folds the per-currency groups of PeriodSessions into
// one entry per session and drops the identifiers with more than one owner.
func scanPeriodSessions(rows *sql.Rows) ([]PeriodSession, error) {
	byKey := map[periodSessionKey]*PeriodSession{}
	ambiguous := map[periodSessionKey]bool{}
	for rows.Next() {
		var k periodSessionKey
		var cur, first, last, ownerMin, ownerMax, ownerType string
		var a CurrencyAmount
		var requests, denied, failed int
		if err := rows.Scan(&k.tenant, &k.agent, &k.session, &cur, &a.Records, &a.Amount, &requests, &denied, &failed, &first, &last, &ownerMin, &ownerMax, &ownerType); err != nil {
			return nil, fmt.Errorf("scanning the sessions of the period: %w", err)
		}
		from, err := parseStoredTime(first)
		if err != nil {
			return nil, err
		}
		to, err := parseStoredTime(last)
		if err != nil {
			return nil, err
		}
		ps := byKey[k]
		if ps == nil {
			ps = &PeriodSession{TenantID: k.tenant, AgentID: k.agent, SessionID: k.session, OwnerPrincipalID: ownerMin, OwnerType: ownerType, Amounts: map[string]CurrencyAmount{}, FirstSeen: from, LastSeen: to}
			byKey[k] = ps
		}
		if ownerMin != ownerMax || ownerMin != ps.OwnerPrincipalID {
			ambiguous[k] = true
		}
		ps.Records += a.Records
		ps.Requests += requests
		ps.Denied += denied
		ps.Failed += failed
		if a.Amount != 0 {
			ps.Amounts[cur] = a
		}
		if from.Before(ps.FirstSeen) {
			ps.FirstSeen = from
		}
		if to.After(ps.LastSeen) {
			ps.LastSeen = to
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var out []PeriodSession
	for k, ps := range byKey {
		if !ambiguous[k] {
			out = append(out, *ps)
		}
	}
	return out, nil
}

// markBeganEarlier sets BeganEarlier on the sessions that have a member
// record before the scope's window.
func (r *EconomicsRead) markBeganEarlier(ctx context.Context, scope EconomicsScope, sessions []PeriodSession) error {
	if len(sessions) == 0 {
		return nil
	}
	//nolint:gosec // G202: the predicate SQL is internal constants; values are bound
	query := `SELECT DISTINCT tenant_id, agent_id, session_id FROM evidence WHERE ` + spendRecordSQL + ` AND ` + sessionMemberSQL("") + ` AND timestamp < ?`
	args := []interface{}{scope.From.UTC()}
	if scope.TenantID != "" {
		query += ` AND tenant_id = ?`
		args = append(args, scope.TenantID)
	}
	if scope.AgentID != "" {
		query += ` AND agent_id = ?`
		args = append(args, scope.AgentID)
	}
	query += ` AND session_id IN (?` + strings.Repeat(`, ?`, len(sessions)-1) + `)`
	for i := range sessions {
		args = append(args, sessions[i].SessionID)
	}
	rows, err := r.q.QueryContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("reading sessions that began before the period: %w", err)
	}
	defer rows.Close()
	began := map[periodSessionKey]bool{}
	for rows.Next() {
		var k periodSessionKey
		if err := rows.Scan(&k.tenant, &k.agent, &k.session); err != nil {
			return fmt.Errorf("scanning sessions that began before the period: %w", err)
		}
		began[k] = true
	}
	for i := range sessions {
		sessions[i].BeganEarlier = began[sessions[i].key()]
	}
	return rows.Err()
}

// SettlementBoundary is what a window's amounts and requests do not share
// because settlement crossed one of its ends. Amounts stay in the window of
// the record that carries them; this says how many records that affects.
type SettlementBoundary struct {
	// Pending counts the delegated decisions of the window with no
	// settlement record before its end: their cost is not in the window.
	Pending int
	// CarriedIn holds the settlement records of the window whose decision
	// was recorded before it started, per currency ("" = no recorded
	// currency): their amount is in the window, their request is not.
	CarriedIn map[string]CurrencyAmount
}

// SettlementBoundary reads both sides of the scope's settlement boundary.
// Each lookup is one correlation-id index probe.
func (r *EconomicsRead) SettlementBoundary(ctx context.Context, scope EconomicsScope) (SettlementBoundary, error) {
	var out SettlementBoundary
	if err := scope.check(); err != nil {
		return out, err
	}
	//nolint:gosec // G202: constant SQL; values are bound
	pending := `SELECT COUNT(*) FROM evidence AS e
		WHERE json_extract(e.evidence_json, '$.execution.pricing_basis') = ?
		AND NOT EXISTS (SELECT 1 FROM evidence AS r
			WHERE ` + sameExecutionSQL("r", "e") + ` AND r.invocation_type = ? AND r.timestamp < ?)`
	pending, args := scopeSQL(pending, []interface{}{economics.BasisAwaitingSettlement, InvocationTypeSettlement, scope.To.UTC()},
		scope.TenantID, scope.AgentID, scope.From, scope.To)
	if err := r.q.QueryRowContext(ctx, pending, args...).Scan(&out.Pending); err != nil {
		return out, fmt.Errorf("counting unresolved settlements: %w", err)
	}
	//nolint:gosec // G202: constant SQL; values are bound
	carried := `SELECT COALESCE(json_extract(e.evidence_json, '$.execution.currency'), ''), COUNT(*), COALESCE(SUM(` + costValueSQL + `), 0)
		FROM evidence AS e WHERE e.invocation_type = ?
		AND EXISTS (SELECT 1 FROM evidence AS d
			WHERE ` + sameExecutionSQL("d", "e") + `
			AND COALESCE(d.invocation_type, '') <> ? AND d.timestamp < ?)`
	carried, args = scopeSQL(carried, []interface{}{InvocationTypeSettlement, InvocationTypeSettlement, scope.From.UTC()},
		scope.TenantID, scope.AgentID, scope.From, scope.To)
	rows, err := r.q.QueryContext(ctx, carried+` GROUP BY 1`, args...)
	if err != nil {
		return out, fmt.Errorf("reading carried-in settlements: %w", err)
	}
	defer rows.Close()
	out.CarriedIn = map[string]CurrencyAmount{}
	for rows.Next() {
		var cur string
		var a CurrencyAmount
		if err := rows.Scan(&cur, &a.Records, &a.Amount); err != nil {
			return out, fmt.Errorf("scanning carried-in settlements: %w", err)
		}
		out.CarriedIn[cur] = a
	}
	return out, rows.Err()
}
