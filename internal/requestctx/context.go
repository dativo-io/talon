// Package requestctx provides request-scoped values (e.g. tenant_id) set by middleware.
package requestctx

import "context"

// contextKey is an int-valued key type so each key has a DISTINCT value.
// (A pointer-to-empty-struct key aliases: Go may place every &struct{}{} at
// the same address, so distinct zero-size keys compare equal and clobber each
// other in context.WithValue — which silently dropped tenant_id once a third
// key was added, #266 review round 4.)
type contextKey int

const (
	tenantIDKey contextKey = iota
	isAdminKey
	agentIdentityKey
	workloadFactsKey
)

// AgentIdentity is the identity an agent traffic key resolves to (#266): the
// agent name, its derived tenant, and team. It is set on the request context
// by the tenant-key middleware when a request authenticates with an AGENT
// key (not the admin key), so native handlers can bind attribution to the
// authenticated identity instead of trusting a client-asserted agent name.
type AgentIdentity struct {
	AgentID  string
	TenantID string
	Team     string
	// Generation is the runtime-catalog generation the key authenticated
	// against (#267): execution fails closed when the generation changed
	// between authentication and run resolution — a key rotated or a policy
	// replaced in a newer generation can never be exercised by a request
	// authenticated under the older one.
	Generation string
	// Consumer is the consumer principal the presented credential is bound to
	// (#644). Nil for the use case's shared key, a workload hop and admin
	// requests: the consumer is unknown, never inferred.
	Consumer *Consumer
}

// Consumer principal types (#644).
const (
	ConsumerHuman   = "human"
	ConsumerService = "service"
)

// Consumer is the one representation of an authenticated consumer principal
// (#644): who consumes an AI use case, established only by a Talon credential
// the operator bound to that principal in trusted configuration. It is
// attribution for evidence and session ownership, never a policy input and
// never a grant: governance stays keyed on the use case.
//
// The JSON form is the `consumer` block of signed evidence and of a stored
// action-operation origin, so fields are append-only and optional ones are
// omitempty (docs/reference/evidence-integrity-spec.md §2). Department and
// Team are the values configured when the event happened.
type Consumer struct {
	// PrincipalID is the stable, opaque, tenant-scoped identifier the
	// operator assigned. Never an email address or a display name.
	PrincipalID string `json:"principal_id"`
	// PrincipalType is human or service.
	PrincipalType string `json:"principal_type"`
	Department    string `json:"department,omitempty"`
	Team          string `json:"team,omitempty"`
	// CredentialRef names the vault secret the presented credential resolved
	// from. A reference, never key material.
	CredentialRef string `json:"credential_ref,omitempty"`
}

// OwnerID is the session-ownership identity of a possibly-nil consumer: the
// principal ID, or "" for unknown (a shared key).
func (c *Consumer) OwnerID() string {
	if c == nil {
		return ""
	}
	return c.PrincipalID
}

// Clone returns an independent copy (nil stays nil).
func (c *Consumer) Clone() *Consumer {
	if c == nil {
		return nil
	}
	out := *c
	return &out
}

// SetAgentIdentity stores the resolved agent identity in the context.
func SetAgentIdentity(ctx context.Context, id AgentIdentity) context.Context {
	return context.WithValue(ctx, agentIdentityKey, id)
}

// AgentIdentityFrom returns the resolved agent identity and true when the
// request authenticated with an agent key. Returns (zero, false) for admin
// or dev-mode (unauthenticated) requests.
func AgentIdentityFrom(ctx context.Context) (AgentIdentity, bool) {
	id, ok := ctx.Value(agentIdentityKey).(AgentIdentity)
	return id, ok && id.AgentID != ""
}

// SetTenantID stores tenant_id in the context.
func SetTenantID(ctx context.Context, tenantID string) context.Context {
	return context.WithValue(ctx, tenantIDKey, tenantID)
}

// TenantID returns the tenant_id from context, or "" if not set.
func TenantID(ctx context.Context) string {
	v, _ := ctx.Value(tenantIDKey).(string)
	return v
}

// SetIsAdmin stores whether request auth is admin-scoped.
func SetIsAdmin(ctx context.Context, isAdmin bool) context.Context {
	return context.WithValue(ctx, isAdminKey, isAdmin)
}

// IsAdmin returns true when request auth is admin-scoped.
func IsAdmin(ctx context.Context) bool {
	v, _ := ctx.Value(isAdminKey).(bool)
	return v
}

// WorkloadFacts are the SAFE identity facts of a request whose agent
// identity was established through a verified external-runtime principal
// (a workload hop assertion, #457/#482) rather than an agent key. They are
// recorded in evidence and never used as authority beyond the agent
// binding the middleware already resolved. No token material is kept.
type WorkloadFacts struct {
	Runtime       string
	RuntimeIssuer string
	Subject       string
	PrincipalID   string
	AuthMethod    string
	// SandboxRef and RequestID are the runtime's own references (correlation).
	SandboxRef string
	RequestID  string
	// SessionID is the client-asserted session seen at the hop (attribution).
	SessionID  string
	VerifiedAt string
}

// SetWorkloadFacts stores the verified workload facts in the context.
func SetWorkloadFacts(ctx context.Context, f WorkloadFacts) context.Context {
	return context.WithValue(ctx, workloadFactsKey, f)
}

// WorkloadFactsFrom returns the verified workload facts and true when the
// request authenticated through a workload hop assertion.
func WorkloadFactsFrom(ctx context.Context) (WorkloadFacts, bool) {
	f, ok := ctx.Value(workloadFactsKey).(WorkloadFacts)
	return f, ok && f.Subject != ""
}
