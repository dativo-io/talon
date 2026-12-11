package gateway

import (
	"context"
	"errors"
	"net/http"

	"github.com/rs/zerolog/log"

	"github.com/dativo-io/talon/internal/classifier"
	"github.com/dativo-io/talon/internal/govcode"
	"github.com/dativo-io/talon/internal/session"
)

// Session ownership (#644, D67).
//
// An identified session — one whose id the client or a vendor adapter
// asserted — is used only by the consumer identity it was established
// under. That identity is the principal of the credential, or unknown for a
// shared use-case key and for a verified workload; unknown is an ownership
// state like any other, and none of them ever changes:
//
//	same principal, any of its credentials for the use case   → joins
//	a different principal                                      → refused
//	a shared key on a principal's session                      → refused
//	a principal's credential on an unknown-owner session       → refused
//
// The rule does not depend on what is configured now: a session keeps its
// owner after the mapping that named the principal is removed. Ownership is
// who consumed, for attribution and grouping. It is not authentication
// (every request is authenticated on its own), not a grant, and it does not
// change what the use case may do.

// CodeSessionOwnerConflict refuses a request that names a session of another
// consumer identity (409; the caller starts a new session id). Nothing is
// evaluated, reserved or dispatched.
const CodeSessionOwnerConflict = govcode.SessionOwnerConflict

var errSessionOwnerConflict = errors.New("session owner conflict")

// ownedSession returns the row of an identified session for a request of
// agent, creating it with the request's consumer as owner when it has none.
// It is the one place a session row is obtained for a request — admission,
// budget reservation and settlement all come through here — so no request
// is admitted to, or accounted against, a session of another consumer.
//
// The owner is written in the INSERT that creates the row, under the
// (tenant, use case, session id) unique index: of concurrent first requests
// exactly one sets it and the others read that row back.
func (g *Gateway) ownedSession(ctx context.Context, agent *ResolvedIdentity, sessionID, sessionSource string) (*session.Session, error) {
	sess, err := g.sessionStore.EstablishExternal(ctx, agent.TenantID, agent.Name, sessionID, sessionSource, agent.Consumer.OwnerID())
	if err != nil {
		return nil, err
	}
	if sess.OwnerPrincipalID != agent.Consumer.OwnerID() {
		return nil, errSessionOwnerConflict
	}
	return sess, nil
}

// admitSession verifies that the request may use the identified session it
// names and establishes the session when it is new — before any record of
// the request names that session and before anything else is decided. It
// returns nil, or the denial to answer with. Both surfaces (ServeHTTP,
// EvaluateDelegated) call it where they resolve the session id; a
// per-request synthetic id is not a session and is never checked.
//
// Until this returns nil the request context carries the synthetic id, so a
// refused request leaves no record under a session it was not admitted to.
// That is what lets signed evidence answer "whose session is this" once the
// row is gone: a session id without a row (a new id, or one whose row
// retention removed) is checked against the owner its member records carry
// (evidence.Store.SessionOwner) before a row is created, so an id is never
// taken over by another consumer and its earlier records regrouped.
//
// When the state cannot be read the request is refused store_unavailable
// (retriable, D69): always when the signed history is unreadable, and for an
// unreadable row whenever a principal could own it — the request is
// principal-bound, or its generation binds principal credentials
// (ownersPossible). Otherwise a shared-key request whose history names no
// principal proceeds without session state, as before #644 (#198).
func (g *Gateway) admitSession(ctx context.Context, agent *ResolvedIdentity, sessionID, sessionSource string, ownersPossible bool) *decisionDeny {
	if g.sessionStore == nil || !isAssertedSessionSource(sessionSource) {
		return nil
	}
	owner := agent.Consumer.OwnerID()
	sess, err := g.sessionStore.GetByExternal(ctx, agent.TenantID, agent.Name, sessionID)
	if err != nil {
		if g.evidenceStore != nil {
			prior, found, histErr := g.evidenceStore.SessionOwner(ctx, agent.TenantID, agent.Name, sessionID)
			if histErr != nil {
				return sessionUnverifiedDeny(agent, sessionID, histErr)
			}
			if found && prior != owner {
				return sessionOwnerConflictDeny(agent, sessionID)
			}
		}
		if errors.Is(err, session.ErrSessionNotFound) {
			sess, err = g.ownedSession(ctx, agent, sessionID, sessionSource)
		}
	}
	switch {
	case errors.Is(err, errSessionOwnerConflict), err == nil && sess.OwnerPrincipalID != owner:
		return sessionOwnerConflictDeny(agent, sessionID)
	case err != nil && (owner != "" || ownersPossible):
		return sessionUnverifiedDeny(agent, sessionID, err)
	case err != nil:
		log.Warn().Err(err).Str("agent", agent.Name).Str("session_id", sessionID).Msg("gateway_session_state_unavailable")
	}
	return nil
}

// sessionUnverifiedDeny refuses a request whose session ownership could not
// be read: nothing is forwarded.
func sessionUnverifiedDeny(agent *ResolvedIdentity, sessionID string, cause error) *decisionDeny {
	log.Warn().Err(cause).Str("agent", agent.Name).Str("session_id", sessionID).Msg("gateway_session_ownership_unverified")
	return &decisionDeny{
		Status: http.StatusServiceUnavailable, ErrorCode: CodeStoreUnavailable, MetricsError: true,
		Message:        CodeStoreUnavailable + ": the ownership of the session could not be verified; the request is not forwarded (fail-closed)",
		Reasons:        []string{"session ownership could not be verified: session state unavailable"},
		Classification: &classifier.Classification{},
	}
}

// sessionOwnerConflictDeny answers a request that named a session in another
// ownership state. The message never says who the owner is: the caller
// learns only that its own credential does not match. The signed record
// keeps the refused id in its reason and stays outside the session.
func sessionOwnerConflictDeny(agent *ResolvedIdentity, sessionID string) *decisionDeny {
	log.Warn().Str("agent", agent.Name).Str("session_id", sessionID).Bool("principal_bound", agent.Consumer != nil).Msg("gateway_session_owner_conflict")
	return &decisionDeny{
		Status: http.StatusConflict, ErrorCode: CodeSessionOwnerConflict,
		Message:        CodeSessionOwnerConflict + ": this session id belongs to a different consumer identity than the presented credential; start a new session id",
		Reasons:        []string{"session owner conflict: session " + sessionID + " is not owned by the consumer this credential authenticates"},
		Classification: &classifier.Classification{},
	}
}

// sessionTaken reports that the session id names another consumer's session
// by now. A request holds its row from the reservation on (retention removes
// rows by age and the reservation marks the row as in use), so this is true
// only when the row was removed by other means while the provider worked and
// another consumer established the id since.
func (g *Gateway) sessionTaken(ctx context.Context, agent *ResolvedIdentity, sessionID, sessionSource string) bool {
	if g.sessionStore == nil || !isAssertedSessionSource(sessionSource) {
		return false
	}
	sess, err := g.sessionStore.GetByExternal(ctx, agent.TenantID, agent.Name, sessionID)
	return err == nil && sess.OwnerPrincipalID != agent.Consumer.OwnerID()
}
