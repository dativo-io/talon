package action

import (
	"context"
	"encoding/json"

	"github.com/rs/zerolog/log"

	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/requestctx"
)

// Consumer identity on governed actions (#644).
//
// An operation belongs to the consumer whose credential established it: a
// principal, or unknown for a shared use-case key and for a verified
// workload. That is recorded once, with the operation, and stamped on every
// lifecycle record — including the ones a reviewer, an expiry or recovery
// causes, whose own actor stays in action_lifecycle. A request that presents
// the use case's credentials under another consumer state cannot reuse the
// operation id or claim an attempt on it (callerConflict).

// SessionOwners reads the ownership state of an identified session: the
// owner principal ("" = unknown owner) and whether the session exists.
// session.Store implements it. The Action Gateway only reads it: an action
// never creates a session and never sets an owner.
type SessionOwners interface {
	SessionOwner(ctx context.Context, tenantID, agentID, sessionID string) (owner string, found bool, err error)
}

// SetSessionOwners wires session-ownership verification. ownersPossible says
// whether the serving generation binds any principal credential: with one, a
// session whose ownership cannot be read may belong to a principal, and an
// establish that names it is refused store_unavailable; with none, the
// request proceeds and the session id stays external correlation.
func (s *Service) SetSessionOwners(sessions SessionOwners, ownersPossible bool) {
	s.sessions, s.ownersPossible = sessions, ownersPossible
}

// origin is what Talon itself established about the request that created an
// operation, as stored in origin_json: the verified external-runtime
// identity (hop), the consumer principal of the credential, and the session
// whose ownership was verified. Never a token, never client-asserted
// metadata (that is Attribution). Rows written before #644 hold the
// workload facts alone and decode unchanged.
type origin struct {
	*requestctx.WorkloadFacts
	Consumer *requestctx.Consumer `json:"consumer,omitempty"`
	// ValidatedSession is the session id that existed, with this
	// operation's consumer as its owner, when the operation was established.
	// Empty when the request named no session or one Talon does not know:
	// the id on the records is then the client's correlation only, and it
	// stays that even if a session with that id is created later.
	ValidatedSession string `json:"validated_session,omitempty"`
}

func (o origin) encode() []byte {
	if o.WorkloadFacts == nil && o.Consumer == nil && o.ValidatedSession == "" {
		return nil
	}
	b, err := json.Marshal(o)
	if err != nil {
		return nil
	}
	return b
}

func decodeOrigin(raw []byte) origin {
	var o origin
	if len(raw) == 0 {
		return o
	}
	if err := json.Unmarshal(raw, &o); err != nil {
		return origin{}
	}
	return o
}

// callerConsumer is the consumer of the authenticated credential behind the
// request. ok is false when the request carries no use-case credential at
// all: a reviewer decision, an operator command and Talon's own recovery and
// expiry authenticate on their own and are not consumers.
func callerConsumer(ctx context.Context) (c *requestctx.Consumer, ok bool) {
	id, ok := requestctx.AgentIdentityFrom(ctx)
	if !ok {
		return nil, false
	}
	return id.Consumer, true
}

// callerConflict reports whether the request's credential is in another
// consumer state than the one the operation was established under.
func callerConflict(ctx context.Context, op *Operation) bool {
	c, ok := callerConsumer(ctx)
	return ok && c.OwnerID() != decodeOrigin(op.OriginJSON).Consumer.OwnerID()
}

// establishOrigin builds the origin of a new operation and verifies the
// session it names (D68). The session id comes from the verified hop or, on
// the agent-key path, from the client's attribution; either way it is an
// association only when Talon already holds that session with the same
// owner:
//
//	no session id                         → no association
//	session exists, same owner            → validated association
//	session exists, other ownership state → session_owner_conflict
//	session does not exist                → external correlation only
//	state unreadable                      → store_unavailable when a
//	                                        principal could own it
//
// Nothing is created or bound here.
func (s *Service) establishOrigin(ctx context.Context, req EstablishRequest) (origin, error) {
	var o origin
	sessionID := ""
	if f, ok := requestctx.WorkloadFactsFrom(ctx); ok {
		o.WorkloadFacts, sessionID = &f, f.SessionID
	} else if req.Attribution != nil {
		sessionID = req.Attribution.SessionID
	}
	caller, _ := callerConsumer(ctx)
	o.Consumer = caller.Clone()
	if sessionID == "" || s.sessions == nil {
		return o, nil
	}
	owner, found, err := s.sessions.SessionOwner(ctx, s.TenantID, s.AgentID, sessionID)
	switch {
	case err != nil:
		if caller == nil && !s.ownersPossible {
			log.Warn().Err(err).Str("agent", s.AgentID).Msg("action_session_ownership_unverified")
			return o, nil
		}
		return o, &Error{Code: CodeStoreUnavailable, Message: "the ownership of the session could not be verified; nothing was established", Err: err}
	case !found:
		return o, nil
	case owner != caller.OwnerID():
		log.Warn().Str("agent", s.AgentID).Str("session_id", sessionID).Bool("principal_bound", caller != nil).Msg("action_session_owner_conflict")
		return o, newErr(CodeSessionOwnerConflict, "this session id belongs to a different consumer identity than the presented credential; nothing was established: use a new session id")
	}
	o.ValidatedSession = sessionID
	return o, nil
}

// attachOrigin stamps the operation's consumer on one of its lifecycle
// records and marks the record's session id as a validated association when
// it is the session verified at establishment. A record that carries
// another session id (a later hop request's own) or an unverified one stays
// unmarked: correlation, not session membership.
func attachOrigin(op *Operation, rec *evidence.Evidence) {
	o := decodeOrigin(op.OriginJSON)
	rec.Consumer = o.Consumer.Clone()
	if rec.ActionLifecycle != nil && o.ValidatedSession != "" && rec.SessionID == o.ValidatedSession {
		rec.ActionLifecycle.SessionAssociation = evidence.SessionAssociationValidated
	}
}
