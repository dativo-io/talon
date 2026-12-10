package evidence

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// Consumer facts read from signed evidence (#644). Signed records are the
// one durable place the consumer of an event is kept (Evidence.Consumer):
// the reads derive from them and store nothing. Amounts and counts per
// consumer are the receipt read with ReceiptScope.ByConsumer; this file
// holds what tells whose an identified session is. Both are management
// reads: who consumed is not a fact a usage credential may read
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
// the request to the session it names before recording it.
const sessionMemberSQL = `(session_id IS NOT NULL AND session_id <> ''
	AND session_id <> 'sess_' || COALESCE(correlation_id, '')
	AND (COALESCE(invocation_type, '') NOT IN ('` + InvocationTypeActionLifecycle + `', 'mcp')
		OR json_extract(evidence_json, '$.action_lifecycle.session_association') = '` + SessionAssociationValidated + `'))`

// consumerKeySQL reads one field of a record's signed consumer block ("" when
// the record has none): the key of SessionOwner and of a ByConsumer receipt.
func consumerKeySQL(field string) string {
	return `COALESCE(json_extract(evidence_json, '$.consumer.` + field + `'), '')`
}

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
	err = s.db.QueryRowContext(ctx, `SELECT `+consumerKeySQL("principal_id")+` FROM evidence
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
