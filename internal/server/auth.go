// Package server provides the HTTP API server, middleware, and handlers for Talon.
package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/requestctx"
	"github.com/dativo-io/talon/internal/tenant"
)

// SetTenantID stores tenant_id in the request context.
func SetTenantID(ctx context.Context, tenantID string) context.Context {
	return requestctx.SetTenantID(ctx, tenantID)
}

// TenantIDFromContext returns the tenant_id from context, or "" if not set.
func TenantIDFromContext(ctx context.Context) string {
	return requestctx.TenantID(ctx)
}

// IsAdminFromContext returns true when the request is authenticated as admin.
func IsAdminFromContext(ctx context.Context) bool {
	return requestctx.IsAdmin(ctx)
}

// AgentIdentityFromContext returns the resolved agent identity and true when
// the request authenticated with an agent key (#266).
func AgentIdentityFromContext(ctx context.Context) (requestctx.AgentIdentity, bool) {
	return requestctx.AgentIdentityFrom(ctx)
}

// resolveRunAttribution decides the (tenant, agent) a native run/chat records
// under (#266 review round 4). When the request authenticated with an agent
// key, that resolved identity is AUTHORITATIVE: a body/header agent name or
// tenant that differs is rejected (spoofing), and neither ever defaults to
// "default". "default" (like empty) is the UNSET sentinel — the same rule
// `talon run --agent default` and the runner apply (#290) — so a client
// sending the conventional placeholder attributes to the authenticated
// agent instead of being rejected for "spoofing" the placeholder. An agent
// literally named "default" matches either way. Admin requests
// keep the client-asserted values, defaulting to "default", so operator
// tooling can still attribute a run to any agent.
func resolveRunAttribution(ctx context.Context, requestedTenant, requestedAgent string) (tenant, agent, generation string, err error) {
	if id, ok := requestctx.AgentIdentityFrom(ctx); ok {
		if requestedAgent != "" && requestedAgent != "default" && requestedAgent != id.AgentID {
			return "", "", "", fmt.Errorf("agent %q does not match the authenticated agent key (bound to %q) — an agent key may only act as its own agent", requestedAgent, id.AgentID)
		}
		if requestedTenant != "" && requestedTenant != id.TenantID {
			return "", "", "", fmt.Errorf("tenant %q does not match the authenticated agent's tenant %q", requestedTenant, id.TenantID)
		}
		// The generation the key authenticated against travels into the run
		// (#267): execution fails closed if the fleet changed in between.
		return id.TenantID, id.AgentID, id.Generation, nil
	}
	tenant = requestctx.TenantID(ctx)
	if tenant == "" {
		tenant = requestedTenant
	}
	if tenant == "" {
		tenant = "default"
	}
	agent = requestedAgent
	if agent == "" {
		agent = "default"
	}
	return tenant, agent, "", nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// agentReadScope returns the agent_id a tenant-API READ must be confined to
// (#266 review round 4 — agent-scoped reads). An agent key may read only its
// OWN agent's records: the returned filter is the authenticated agent name,
// overriding any client-supplied agent_id. Admin requests use
// the caller-supplied filter (tenant-wide operator visibility). The bool is
// true when the request is agent-scoped.
func agentReadScope(ctx context.Context, requestedAgentID string) (string, bool) {
	if id, ok := requestctx.AgentIdentityFrom(ctx); ok {
		return id.AgentID, true
	}
	return requestedAgentID, false
}

// recordVisibleToCaller reports whether a fetched-by-id record may be returned
// to the caller: an agent key sees only records for its own agent (#266). The
// tenant check is applied separately by each handler.
func recordVisibleToCaller(ctx context.Context, recordAgentID string) bool {
	if id, ok := requestctx.AgentIdentityFrom(ctx); ok {
		return recordAgentID == id.AgentID
	}
	return true
}

// evidenceForCaller returns the record a caller may read by id (#644, D71).
// Consumer facts — which individual or service consumed, and its department
// and team — are management information: a usage credential, shared or
// principal-bound, never receives them, including about its own requests.
// For such a caller a record that carries a consumer block is returned as a
// copy without the block and WITHOUT a signature: the copy is not the signed
// record and must not look verifiable as one (the stored record still
// verifies through GET /v1/evidence/{id}/verify). Records without a consumer
// block, and every read by an admin key, are returned unchanged.
func evidenceForCaller(ctx context.Context, ev *evidence.Evidence) *evidence.Evidence {
	if _, usage := requestctx.AgentIdentityFrom(ctx); !usage || ev == nil || ev.Consumer == nil {
		return ev
	}
	out := *ev
	out.Consumer, out.Signature = nil, ""
	return &out
}

// AgentKeyAuth is the outcome of authenticating one presented key against
// ONE identity snapshot. Both facts a middleware needs — did the key resolve,
// and are any keys configured at all (#280) — come from the same snapshot, so
// an authentication decision can never straddle a registry reload swap (#289
// review).
type AgentKeyAuth struct {
	Identity       requestctx.AgentIdentity
	Found          bool
	KeysConfigured bool
}

// AgentKeyResolver authenticates presented agent keys. Implementations read
// the CURRENT identity snapshot exactly once per call (#289): the middleware
// holds the resolver, never a copied key map, so a registry reload (#269)
// propagates to server auth without middleware rebuilds.
type AgentKeyResolver interface {
	AuthenticateAgentKey(key string) AgentKeyAuth
}

// StaticAgentKeys adapts a fixed key → identity map into an AgentKeyResolver:
// the native-serve path without a live registry, and tests. nil is valid (no
// keys configured).
func StaticAgentKeys(m map[string]requestctx.AgentIdentity) AgentKeyResolver {
	return staticAgentKeys(m)
}

type staticAgentKeys map[string]requestctx.AgentIdentity

func (m staticAgentKeys) AuthenticateAgentKey(key string) AgentKeyAuth {
	id, found := lookupAgentIdentity(m, key)
	return AgentKeyAuth{Identity: id, Found: found, KeysConfigured: len(m) > 0}
}

// normalizeResolver makes a nil resolver read as "no keys configured" so
// every middleware path is nil-safe.
func normalizeResolver(r AgentKeyResolver) AgentKeyResolver {
	if r == nil {
		return staticAgentKeys(nil)
	}
	return r
}

// What a caller reads when the server has no key that could open the route.
// Such a server refuses: a request without a credential is never let through
// because the operator set no key. The messages name the way out.
const (
	noAdminKeyMessage = "This route needs TALON_ADMIN_KEY, and this server was started without it. Set it and restart talon serve."
	noAgentKeyMessage = "This route needs an agent key, and this server was started without any and without TALON_ADMIN_KEY. Give the AI use case a key, set TALON_ADMIN_KEY and restart talon serve."
)

// TenantKeyMiddleware returns a middleware that validates
// Authorization: Bearer <agent key> and sets the resolved agent identity
// (agent name, tenant, team) in context. agentKeys resolves against the
// identity registry's CURRENT snapshot (#289). Only a key that resolves
// passes: an empty agent registry opens nothing (#266, #280), and neither does
// a server that was started without any key.
func TenantKeyMiddleware(agentKeys AgentKeyResolver, adminKey string) func(http.Handler) http.Handler {
	agentKeys = normalizeResolver(agentKeys)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// ONE resolver call per request: both facts come from the same
			// registry snapshot (#289 review).
			auth := agentKeys.AuthenticateAgentKey(bearerToken(r))
			if adminKey == "" && !auth.KeysConfigured {
				writeError(w, http.StatusUnauthorized, "unauthorized", noAgentKeyMessage)
				return
			}
			if !auth.Found {
				writeError(w, http.StatusUnauthorized, "unauthorized", "Invalid or missing agent key")
				return
			}
			next.ServeHTTP(w, r.WithContext(withAgentAuth(r.Context(), auth.Identity)))
		})
	}
}

// withAgentAuth records both the derived tenant and the full resolved agent
// identity so native handlers can bind attribution to the authenticated
// agent, not a client-asserted name (#266 review round 4).
func withAgentAuth(ctx context.Context, id requestctx.AgentIdentity) context.Context {
	ctx = requestctx.SetTenantID(ctx, id.TenantID)
	return requestctx.SetAgentIdentity(ctx, id)
}

// AdminKeyMiddleware returns a middleware that validates X-Talon-Admin-Key
// (or Authorization: Bearer fallback) against the configured admin key.
func AdminKeyMiddleware(adminKey string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if adminKey == "" {
				writeError(w, http.StatusUnauthorized, "unauthorized", noAdminKeyMessage)
				return
			}
			if !isValidAdminKeyValue(adminKeyFromRequest(r), adminKey) {
				writeError(w, http.StatusUnauthorized, "unauthorized", "Invalid or missing admin key. Provide the X-Talon-Admin-Key header (or Authorization: Bearer <admin key>)")
				return
			}
			r = r.WithContext(requestctx.SetIsAdmin(r.Context(), true))
			next.ServeHTTP(w, r)
		})
	}
}

// RequireAdminKeyMiddleware is AdminKeyMiddleware with an answer of its own
// for a server without an admin key. It guards the native execution routes
// when a gateway is served: those routes run outside
// gateway.organization_policy and the resolved effective policy, so agent
// traffic must use /v1/proxy, and the answer says so (#266 review round 6).
func RequireAdminKeyMiddleware(adminKey string) func(http.Handler) http.Handler {
	inner := AdminKeyMiddleware(adminKey)
	return func(next http.Handler) http.Handler {
		guarded := inner(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if adminKey == "" {
				writeError(w, http.StatusUnauthorized, "unauthorized",
					"Native execution routes require TALON_ADMIN_KEY when a gateway is served (agent traffic must use /v1/proxy). Set TALON_ADMIN_KEY to enable them.")
				return
			}
			guarded.ServeHTTP(w, r)
		})
	}
}

// TenantOrAdminMiddleware allows either an admin key or an agent key.
// Admin auth checks X-Talon-Admin-Key first, then Bearer fallback.
// Agent auth checks Authorization: Bearer <agent key> (#266), resolved
// against the identity registry's CURRENT snapshot (#289).
func TenantOrAdminMiddleware(agentKeys AgentKeyResolver, adminKey string) func(http.Handler) http.Handler {
	agentKeys = normalizeResolver(agentKeys)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// ONE resolver call per request (#289 review) — see
			// TenantKeyMiddleware.
			auth := agentKeys.AuthenticateAgentKey(bearerToken(r))
			if adminKey == "" && !auth.KeysConfigured {
				writeError(w, http.StatusUnauthorized, "unauthorized", noAdminKeyMessage)
				return
			}
			if isValidAdminKeyValue(adminKeyFromRequest(r), adminKey) {
				r = r.WithContext(requestctx.SetIsAdmin(r.Context(), true))
				next.ServeHTTP(w, r)
				return
			}
			if auth.Found {
				next.ServeHTTP(w, r.WithContext(withAgentAuth(r.Context(), auth.Identity)))
				return
			}
			writeError(w, http.StatusUnauthorized, "unauthorized", "Invalid or missing agent/admin key. Use Authorization: Bearer <agent key> or the X-Talon-Admin-Key header")
		})
	}
}

// RateLimitMiddleware returns a middleware that calls tenantManager.ValidateRequest(tenantID)
// and returns 429 with Retry-After and X-RateLimit-* headers when exceeded.
func RateLimitMiddleware(tm *tenant.Manager) func(http.Handler) http.Handler {
	if tm == nil {
		return func(next http.Handler) http.Handler { return next }
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tenantID := TenantIDFromContext(r.Context())
			if tenantID == "" {
				next.ServeHTTP(w, r)
				return
			}
			err := tm.ValidateRequest(r.Context(), tenantID)
			if err == nil {
				next.ServeHTTP(w, r)
				return
			}
			switch err {
			case tenant.ErrRateLimitExceeded:
				w.Header().Set("Retry-After", "1")
				w.Header().Set("X-RateLimit-Limit", "0")
				w.Header().Set("X-RateLimit-Remaining", "0")
				writeError(w, http.StatusTooManyRequests, "rate_limit_exceeded", err.Error())
			case tenant.ErrTenantNotFound:
				writeError(w, http.StatusForbidden, "forbidden", err.Error())
			case tenant.ErrDailyBudgetExceeded, tenant.ErrMonthlyBudgetExceeded:
				w.Header().Set("Retry-After", "3600") // suggest retry next hour
				writeError(w, http.StatusTooManyRequests, "budget_exceeded", err.Error())
			default:
				writeError(w, http.StatusInternalServerError, "internal", err.Error())
			}
		})
	}
}

// CORSMiddleware returns a middleware that sets CORS headers. allowedOrigins can be ["*"] for any.
func CORSMiddleware(allowedOrigins []string) func(http.Handler) http.Handler {
	allowAll := false
	for _, o := range allowedOrigins {
		if o == "*" {
			allowAll = true
			break
		}
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			origin := r.Header.Get("Origin")
			if allowAll {
				w.Header().Set("Access-Control-Allow-Origin", "*")
			} else if origin != "" {
				for _, o := range allowedOrigins {
					if o == origin {
						w.Header().Set("Access-Control-Allow-Origin", origin)
						break
					}
				}
			}
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Accept, Authorization, Content-Type, X-Talon-Admin-Key, X-Talon-Tenant, X-Talon-Agent, X-Talon-Session-ID, X-Correlation-ID, MCP-Protocol-Version, Mcp-Method, Mcp-Name")
			w.Header().Set("Access-Control-Expose-Headers", "X-Talon-Session-ID, X-Correlation-ID")
			w.Header().Set("Access-Control-Max-Age", "300")
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// writeError writes a JSON error response. Defined here so AuthMiddleware can use it;
// handlers.go will use the same helper.
func writeError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code, "message": message})
}

func bearerToken(r *http.Request) string {
	if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
	}
	return ""
}

// lookupAgentIdentity resolves a presented key to its authenticated identity.
// Both sides are SHA-256 digested to a fixed length before the constant-time
// compare, so timing does not vary with key length (#266 review round 4).
// Returns (zero, false) for unknown keys.
func lookupAgentIdentity(agentKeys map[string]requestctx.AgentIdentity, key string) (requestctx.AgentIdentity, bool) {
	if key == "" {
		return requestctx.AgentIdentity{}, false
	}
	presentedDigest := sha256.Sum256([]byte(key))
	var match requestctx.AgentIdentity
	found := false
	for configuredKey, id := range agentKeys {
		cfgDigest := sha256.Sum256([]byte(configuredKey))
		if subtle.ConstantTimeCompare(cfgDigest[:], presentedDigest[:]) == 1 {
			match = id
			found = true
		}
	}
	return match, found
}

func isValidAdminKeyValue(provided, adminKey string) bool {
	return provided != "" && subtle.ConstantTimeCompare([]byte(provided), []byte(adminKey)) == 1
}

// adminKeyFromRequest returns the admin key presented in the X-Talon-Admin-Key
// header or as an Authorization: Bearer token. Those are the only carriers:
// the query-string (`talon_admin_key`, `token`) and HTTP-only session-cookie
// forms existed for the retired browser dashboards and were removed with them
// (#533) — a key in a URL lands in logs, history and referrers, and a cookie
// copy of TALON_ADMIN_KEY turned every same-site page load into an admin call.
func adminKeyFromRequest(r *http.Request) string {
	if k := r.Header.Get("X-Talon-Admin-Key"); k != "" {
		return k
	}
	return bearerToken(r)
}
