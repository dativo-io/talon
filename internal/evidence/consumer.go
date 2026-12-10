package evidence

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Consumer facts read from signed evidence (#644). Signed records are the
// one durable place the consumer of an event is kept (Evidence.Consumer):
// these reads derive from them and store nothing. They return identifiers
// and aggregates, never record bodies or prompts.
//
// Both are management reads. A usage credential must not reach them: who
// consumed what is not a fact a workload may read about its colleagues
// (docs/reference/authentication-and-key-scopes.md).

// sessionMemberSQL selects the records that are verified members of an
// identified session, as opposed to records that merely carry a session id:
//
//   - a per-request synthetic id ("sess_" + the record's own correlation id)
//     is not a session;
//   - a governed-action lifecycle record is a member only when its session
//     reference was verified at establishment
//     (action_lifecycle.session_association). Otherwise the id is the MCP or
//     HTTP client's own correlation and proves nothing about the session,
//     including on every lifecycle record written before the marker existed;
//   - an MCP adapter record (invocation type "mcp") carries the MCP client's
//     session id as correlation and is never a member.
//
// Every other record with a session id was written by a path that admits
// the request to the session it names before recording it. Session ownership (SessionOwner) and session grouping
// read through this one predicate, so correlation can never become
// membership in one of them and not the other.
const sessionMemberSQL = `(session_id IS NOT NULL AND session_id <> ''
	AND session_id <> 'sess_' || COALESCE(correlation_id, '')
	AND (COALESCE(invocation_type, '') NOT IN ('` + InvocationTypeActionLifecycle + `', 'mcp')
		OR json_extract(evidence_json, '$.action_lifecycle.session_association') = '` + SessionAssociationValidated + `'))`

const consumerPrincipalSQL = `COALESCE(json_extract(evidence_json, '$.consumer.principal_id'), '')`

// SessionOwner reports who signed evidence says the identified session
// (tenant, use case, session id) belongs to: the consumer principal of its
// most recent member record, or "" when that record has none (unknown
// owner). found is false when no member record exists.
//
// The session store holds a session's owner only as long as its row is
// retained; evidence outlives the row. The gateway therefore asks here
// before it creates a row for a session id that has none, so an id whose
// row retention removed cannot be taken over by another consumer and its
// earlier records regrouped under a new owner. Members of one session all
// carry the same owner (every one was admitted against it), which is why
// the most recent one answers for all.
func (s *Store) SessionOwner(ctx context.Context, tenantID, agentID, sessionID string) (owner string, found bool, err error) {
	if tenantID == "" || agentID == "" || sessionID == "" {
		return "", false, fmt.Errorf("session owner needs a tenant, an AI use case and a session id")
	}
	//nolint:gosec // G202: the predicate and key SQL are internal constants; values are bound
	err = s.db.QueryRowContext(ctx, `SELECT `+consumerPrincipalSQL+` FROM evidence
		WHERE tenant_id = ? AND session_id = ? AND agent_id = ? AND `+sessionMemberSQL+`
		ORDER BY timestamp DESC LIMIT 1`, tenantID, sessionID, agentID).Scan(&owner)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("reading session owner: %w", err)
	}
	return owner, true, nil
}

// ConsumerActivityScope selects the records of one consumer-activity read:
// a bounded window, optionally one tenant ("" = every tenant) and one use
// case inside it.
type ConsumerActivityScope struct {
	TenantID string
	AgentID  string
	From, To time.Time // [From, To), UTC
}

// Consumer activity kinds.
const (
	// ConsumerActivityRequest is a request-class record: one governed model
	// request (or native run) with its policy decision.
	ConsumerActivityRequest = "request"
	// ConsumerActivityToolCall is an intercepted tool action (an MCP call
	// Talon served or proxied), the same split session summaries make: it is
	// request-class, and not a model request.
	ConsumerActivityToolCall = "tool_call"
	// ConsumerActivityAttempt is a provider sub-attempt that carries a
	// charge. It adds cost to its request, never a second request.
	ConsumerActivityAttempt = "provider_attempt"
	// ConsumerActivityAction is one governed action operation, counted at
	// its establishment (the policy decision on the action).
	ConsumerActivityAction = "action"
)

// Consumer activity outcomes.
const (
	ConsumerOutcomeAllowed = "allowed"
	ConsumerOutcomeDenied  = "denied"
	// ConsumerOutcomeFailed: allowed by policy, then failed or ended with an
	// unknown result.
	ConsumerOutcomeFailed = "failed"
)

// ConsumerActivityGroup is the canonical consumer fact of a set of records
// (#644): the records of one UTC day, use case, kind and outcome that carry
// the same event-time attribution. PrincipalID "" is the unknown consumer
// (shared use-case key, an execution path that establishes none, or a record
// older than the field), reported as its own group and never folded into a
// principal. Department and Team are what was configured when the records
// were written: a later transfer starts new groups and leaves these alone.
//
// It deliberately carries no adoption figure. Distinct-consumer counts,
// coverage and period comparisons are projections over these groups (#645).
type ConsumerActivityGroup struct {
	Day           string // "2006-01-02", UTC
	TenantID      string
	AgentID       string
	Kind          string // ConsumerActivity*
	PrincipalID   string
	PrincipalType string // human | service | "" for unknown
	Department    string // "" = unallocated
	Team          string // "" = unallocated
	Outcome       string // ConsumerOutcome*
	Currency      string // stamped currency; "" when the records carry none

	Records int
	Cost    float64
	// SessionRecords counts the records that are verified members of an
	// identified session (sessionMemberSQL); the rest are request-level only.
	SessionRecords int
}

// MaxConsumerActivityGroups bounds one read. A scope with more groups is
// refused, never truncated into a partial answer: narrow the window, the
// tenant or the use case.
const MaxConsumerActivityGroups = 20000

// ErrConsumerActivityTooManyGroups is returned when a scope holds more than
// MaxConsumerActivityGroups distinct groups.
var ErrConsumerActivityTooManyGroups = errors.New("the consumer activity scope holds too many distinct groups; narrow the window, the tenant or the use case")

func consumerActivityQuery(scope ConsumerActivityScope, maxGroups int) (query string, args []interface{}) {
	tools := make([]string, 0, len(toolActionType))
	for t := range toolActionType {
		tools = append(tools, "'"+strings.ReplaceAll(t, "'", "''")+"'")
	}
	sort.Strings(tools)
	toolCall := `(COALESCE(invocation_type, '') IN (` + strings.Join(tools, ", ") + `))`
	established := `(invocation_type = '` + InvocationTypeActionLifecycle + `' AND json_extract(evidence_json, '$.action_lifecycle.event') = '` + ActionEventOperationEstablished + `')`
	request := RequestClassSQLPredicate("invocation_type")
	//nolint:gosec // G202: predicates and key SQL are internal constants; values are bound
	rows := `SELECT ` + utcDayKeySQL + ` AS day, tenant_id AS t, agent_id AS a,
		CASE WHEN ` + established + ` THEN '` + ConsumerActivityAction + `' WHEN ` + toolCall + ` THEN '` + ConsumerActivityToolCall + `'
			WHEN ` + request + ` THEN '` + ConsumerActivityRequest + `' ELSE '` + ConsumerActivityAttempt + `' END AS kind,
		` + consumerPrincipalSQL + ` AS pid,
		COALESCE(json_extract(evidence_json, '$.consumer.principal_type'), '') AS ptype,
		COALESCE(json_extract(evidence_json, '$.consumer.department'), '') AS dept,
		COALESCE(json_extract(evidence_json, '$.consumer.team'), '') AS team,
		CASE WHEN NOT ` + allowedSQL + ` THEN '` + ConsumerOutcomeDenied + `'
			WHEN ` + classifiedStatusSQL + ` <> '' THEN '` + ConsumerOutcomeFailed + `' ELSE '` + ConsumerOutcomeAllowed + `' END AS outcome,
		COALESCE(json_extract(evidence_json, '$.execution.currency'), '') AS cur,
		COALESCE(` + costValueSQL + `, 0) AS c,
		CASE WHEN ` + sessionMemberSQL + ` THEN 1 ELSE 0 END AS member
		FROM evidence WHERE (` + SpendSQLPredicate("invocation_type", costValueSQL) + ` OR ` + established + `)`
	rows, args = scopeSQL(rows, nil, scope.TenantID, scope.AgentID, scope.From, scope.To)
	query = `WITH r AS MATERIALIZED (` + rows + `)
		SELECT day, t, a, kind, pid, ptype, dept, team, outcome, cur, COUNT(*), COALESCE(SUM(c), 0), COALESCE(SUM(member), 0)
		FROM r GROUP BY 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 ORDER BY 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 LIMIT ?`
	return query, append(args, maxGroups+1)
}

// ConsumerActivity reads the consumer activity groups of a scope, in a
// deterministic order. The window is required and bounded by both ends: the
// read ranges over it, not over everything a tenant ever recorded.
//
// What it covers: request-class records (model requests and tool calls),
// charged provider attempts and established governed actions. A request that failed authentication wrote
// no record and is therefore not activity; operator, configuration and
// reviewer records are not consumption and are excluded.
func (s *Store) ConsumerActivity(ctx context.Context, scope ConsumerActivityScope) ([]ConsumerActivityGroup, error) {
	return s.consumerActivity(ctx, scope, MaxConsumerActivityGroups)
}

func (s *Store) consumerActivity(ctx context.Context, scope ConsumerActivityScope, maxGroups int) ([]ConsumerActivityGroup, error) {
	if scope.From.IsZero() || scope.To.IsZero() || !scope.From.Before(scope.To) {
		return nil, fmt.Errorf("consumer activity needs a window [from, to) with from before to")
	}
	if scope.AgentID != "" && scope.TenantID == "" {
		return nil, fmt.Errorf("consumer activity for one AI use case needs its tenant")
	}
	query, args := consumerActivityQuery(scope, maxGroups)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("querying consumer activity: %w", err)
	}
	defer rows.Close()
	var out []ConsumerActivityGroup
	for rows.Next() {
		var g ConsumerActivityGroup
		if err := rows.Scan(&g.Day, &g.TenantID, &g.AgentID, &g.Kind, &g.PrincipalID, &g.PrincipalType,
			&g.Department, &g.Team, &g.Outcome, &g.Currency, &g.Records, &g.Cost, &g.SessionRecords); err != nil {
			return nil, fmt.Errorf("scanning consumer activity: %w", err)
		}
		if len(out) == maxGroups {
			return nil, ErrConsumerActivityTooManyGroups
		}
		out = append(out, g)
	}
	return out, rows.Err()
}
