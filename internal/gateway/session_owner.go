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
// asserted — has exactly one ownership state, set when the session is first
// seen and never changed: the consumer principal whose credential
// established it, or unknown when a shared use-case key (or a verified
// workload) did. A request may join a session only in that same state:
//
//	same principal, any of its credentials for the use case   → joins
//	a different principal                                      → refused
//	a shared key on a principal's session                      → refused
//	a principal's credential on an unknown-owner session       → refused
//
// Ownership is who consumed, for attribution and grouping. It is not
// authentication (every request is authenticated on its own), not a grant,
// and it does not change what the use case may do.

// CodeSessionOwnerConflict refuses a request that names a session in a
// different ownership state than its own credential (409; the caller starts
// a new session id). Nothing is evaluated, reserved or dispatched.
const CodeSessionOwnerConflict = govcode.SessionOwnerConflict

// admitSession verifies the ownership of an identified session and, when the
// session is new, establishes it — before any record of the request names
// that session and before anything else is decided. It returns nil when the
// request may use the session id, or the denial to answer with. Both
// surfaces (ServeHTTP, EvaluateDelegated) call it where they resolve the
// session id; a per-request synthetic id is not a session and is never
// checked.
//
// Order matters: until this returns nil the request context still carries
// the synthetic id, so a refused request (and anything recorded before this
// point) leaves no record under a session it was not admitted to. That is
// what lets evidence answer "whose session is this" after the session row
// is gone (evidence.Store.SessionOwner).
//
// Establishment is one INSERT under the (tenant, use case, session id)
// unique index (session.Store.EstablishExternal): of concurrent first
// requests exactly one sets the owner, and the others compare themselves
// with it. A session id whose row retention already removed is checked
// against the owner its signed records carry, so the id cannot be taken
// over by another consumer once the row is gone.
//
// ownersPossible is IdentityRegistry.HasConsumerCredentials for the
// generation the request authenticated against. When the state cannot be
// read (session store or evidence store failure) and a principal could own
// the session — the request is principal-bound, or the generation binds
// principal credentials at all — the request is refused store_unavailable
// (retriable, D69).
//
// With no principal credential configured in that generation and a shared
// key, the request proceeds as it did before session ownership existed: a
// session that has no row is not established here (its row is created by
// the first budget reservation or usage update, as before), signed evidence
// is not consulted, and a store failure refuses nothing. The one check that
// stays is the row's owner, read from the row the budget path reads anyway:
// a session a principal owns is still refused to the shared key after the
// mapping was removed, for as long as its row is retained.
func (g *Gateway) admitSession(ctx context.Context, agent *ResolvedIdentity, sessionID, sessionSource string, ownersPossible bool) *decisionDeny {
	if g.sessionStore == nil || sessionID == "" || !isAssertedSessionSource(sessionSource) {
		return nil
	}
	owner := agent.Consumer.OwnerID()
	sess, err := g.sessionStore.GetByExternal(ctx, agent.TenantID, agent.Name, sessionID)
	if errors.Is(err, session.ErrSessionNotFound) {
		if owner == "" && !ownersPossible {
			return nil
		}
		sess, err = g.establishSession(ctx, agent, sessionID, sessionSource, owner)
	}
	switch {
	case errors.Is(err, errSessionOwnerConflict):
		return sessionOwnerConflictDeny(agent, sessionID)
	case err != nil:
		log.Warn().Err(err).Str("agent", agent.Name).Str("session_id", sessionID).Bool("ownership_required", owner != "" || ownersPossible).Msg("gateway_session_ownership_unverified")
		if owner == "" && !ownersPossible {
			return nil
		}
		return &decisionDeny{
			Status: http.StatusServiceUnavailable, ErrorCode: CodeStoreUnavailable, MetricsError: true,
			Message:        CodeStoreUnavailable + ": the ownership of the session could not be verified; the request is not forwarded (fail-closed)",
			Reasons:        []string{"session ownership could not be verified: session state unavailable"},
			Classification: &classifier.Classification{},
		}
	case sess.OwnerPrincipalID != owner:
		return sessionOwnerConflictDeny(agent, sessionID)
	}
	return nil
}

var errSessionOwnerConflict = errors.New("session owner conflict")

// establishSession creates the row of a session id that has none. Signed
// evidence is consulted first: member records of that id (a row that
// retention removed) fix its ownership state, and a request in another state
// is a conflict, not a new session.
func (g *Gateway) establishSession(ctx context.Context, agent *ResolvedIdentity, sessionID, sessionSource, owner string) (*session.Session, error) {
	if g.evidenceStore != nil {
		prior, found, err := g.evidenceStore.SessionOwner(ctx, agent.TenantID, agent.Name, sessionID)
		if err != nil {
			return nil, err
		}
		if found && prior != owner {
			return nil, errSessionOwnerConflict
		}
	}
	return g.sessionStore.EstablishExternal(ctx, agent.TenantID, agent.Name, sessionID, sessionSource, owner)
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
