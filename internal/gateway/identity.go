package gateway

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/dativo-io/talon/internal/requestctx"
	"github.com/dativo-io/talon/internal/secrets"
)

// ErrAdminKeyCollision marks an agent key resolving to the same value as the
// admin key — a config error that must fail startup in every serve mode that
// loads agent keys (gateway and plain serve; --proxy-quickstart never builds
// the registry, so no agent key is loaded there at all). It would grant a
// workload operator authority, unlike an unminted secret which is tolerable
// for native-only runs.
var ErrAdminKeyCollision = errors.New("agent key collides with admin key")

// Agent identity model (#266): one agent.talon.yaml = one AI use case = one
// Talon traffic identity = one active vault-bound key.
//
//	[]LoadedAgent ──► BuildIdentityRegistry(agents, vault) ──► immutable IdentityRegistry
//	                                                                 │
//	                                       presented key ──► ResolveKey ──► *ResolvedIdentity
//
// A presented key resolves to exactly one agent or the request is rejected;
// the only non-key identity is the explicit quickstart synthetic identity.
// tenant_id is derived key → agent → tenant_id — the only tenant derivation.
//
// Consumer credentials (#644) extend this without changing it: a use case
// may carry further vault-bound keys, each bound to one consumer principal
// by trusted configuration. Such a key resolves to the SAME use case (same
// tenant, policy, budgets) plus that consumer; the agent's own key stays the
// shared, use-case-only key.

// LoadedAgent is one agent config as loaded from an agent.talon.yaml, mapped
// to gateway-native types by the serve-time bridge (the gateway package stays
// free of the policy loader). Single-file mode loads the one default agent
// policy; agents_dir discovery (#267, internal/agentcatalog) feeds the same
// slice with every agent found under the directory.
type LoadedAgent struct {
	// Path is the config file the agent was loaded from (surfaced by the
	// fleet view, #270).
	Path string
	// Name is the agent's operational identity, unique per installation.
	Name string
	// TenantID the agent belongs to. Empty means "default".
	TenantID string
	// KeySecretName is the vault secret holding the agent's one active Talon
	// key. Required for every agent loaded into the gateway registry.
	KeySecretName string
	// Team attributes spend/evidence to a team (evidence.Team, the application_team dimension of the cost report).
	Team string
	// PolicyDigest is the agent policy's canonical content hash (policy.Hash),
	// recorded in signed evidence so a decision names the exact agent-policy
	// version it was made against (#266 review round 4).
	PolicyDigest string
	// Tags classify telemetry (e.g. "copaw" drives OTel attributes and /v1/copaw/*).
	Tags []string
	// AcceptClientMetadata gates recording of client-asserted orchestration
	// identity (#194). nil = true.
	AcceptClientMetadata *bool
	// Enabled is the operational on/off switch (#268). nil = true. Disabled
	// agents still pass every registry build check and still RESOLVE — the
	// deny happens after resolution (attributed 403 + signed evidence), never
	// as an unattributable unknown-key 401.
	Enabled *bool
	// Override is the agent's explicit policy override — exactly one override
	// layer over the organization baseline.
	Override *PolicyOverride
	// WorkloadBindings lists the verified external principals that resolve
	// to this agent (#457/#482): (runtime, exact verified subject). A
	// subject binds to at most one agent per installation.
	WorkloadBindings []WorkloadBinding
	// ConsumerCredentials are the further traffic keys of this use case, each
	// bound to one consumer principal (#644). Empty keeps the one-key model.
	ConsumerCredentials []ConsumerCredential
}

// ConsumerCredential is one principal-bound traffic key of a use case from
// the trusted principal mapping (#644): the vault secret that holds it and
// the consumer it authenticates. The registry sets Consumer.CredentialRef.
type ConsumerCredential struct {
	SecretName string
	Consumer   requestctx.Consumer
}

// WorkloadBinding is one verified-principal → agent binding from trusted
// agent configuration. Runtime names the configured verification source
// (e.g. "openshell"); Subject is the exact subject that source presents.
type WorkloadBinding struct {
	Runtime string
	Subject string
}

// PolicyOverride is the canonical per-agent policy override. It is the ONLY
// override vocabulary the gateway consumes; the bridge adapts the agent-file
// fields (cost_limits, session_limits, capabilities, data_classification,
// models, egress) into it. Zero/empty fields inherit the organization
// baseline — see ResolveEffectivePolicy for the per-field contract.
type PolicyOverride struct {
	MaxDailyCost   float64 // replace baseline when > 0
	MaxMonthlyCost float64 // replace baseline when > 0
	// MaxSessionCost is a soft cap on accumulated spend per coding session
	// (#198): a new request is denied once session spend + the pre-request
	// estimate exceeds it. Applies to client/vendor-asserted sessions.
	MaxSessionCost float64 // set when > 0

	PIIAction         string // block | redact | warn | allow; empty inherits
	ResponsePIIAction string // block | redact | warn | allow; empty inherits

	AllowedModels []string // replace baseline when non-empty (org lists stay hard constraints)
	BlockedModels []string // replace baseline when non-empty (org lists stay hard constraints)
	MaxDataTier   *TierLevel

	// AllowedProviders restricts which gateway providers this agent may
	// reach. Empty = all; the organization's allowed_providers list remains
	// a hard constraint either way (see EffectivePolicy.ProviderAllowed).
	AllowedProviders []string

	AllowedTools     []string // most-specific non-empty list wins
	ForbiddenTools   []string // union with baseline + provider
	ToolPolicyAction string   // filter | block; most-specific wins

	// Egress is a second boundary evaluated ALONGSIDE the organization egress:
	// a destination must pass BOTH (logical intersection) — the agent narrows
	// within the org boundary, never widens or replaces it (#266 review r5).
	Egress *EgressPolicyConfig

	// Retry replaces the organization retry baseline as a WHOLE block when
	// set (#139): same-provider retries for transient failures. Validated at
	// registry build with the same bounds as the org config.
	Retry *RetryConfig
}

// ResolvedIdentity is the runtime identity of one AI use case, produced by
// the registry from a presented key (or synthesized for quickstart mode).
type ResolvedIdentity struct {
	Name         string
	TenantID     string
	Team         string
	ConfigPath   string
	PolicyDigest string // agent policy canonical content hash (#266 review r4)
	Tags         []string
	// Enabled is the operational on/off switch (#268): false denies NEW work
	// after resolution — a hard platform boundary.
	Enabled bool

	AcceptClientMetadata *bool
	Override             *PolicyOverride

	// Consumer is the consumer principal the presented credential is bound
	// to (#644). Nil for the use case's shared key, a verified workload and
	// quickstart: unknown, never inferred. It is attribution only; nothing in
	// the effective policy reads it.
	Consumer *requestctx.Consumer

	// workloadBindings are copied from the loaded agent for projections.
	workloadBindings []WorkloadBinding
	// key is the resolved traffic key material. Unexported: it exists only
	// so projections can hand the server middleware a key → identity map; it
	// is never persisted or logged. keyDigest is the SHA-256 of key, used for
	// fixed-length constant-time matching (#266 review round 4).
	key       []byte
	keyDigest [sha256.Size]byte
	// keySecretName is the vault secret this key resolved from. Reload reuses
	// already-resolved key material for an agent whose (name, keySecretName)
	// is unchanged, so an emergency disable never depends on re-reading the
	// vault binding it is disabling (#269 review).
	keySecretName string
}

// AcceptsClientMetadata reports whether client-asserted orchestration
// identity is recorded for this agent. Default true when unset (#194).
func (id *ResolvedIdentity) AcceptsClientMetadata() bool {
	return id == nil || id.AcceptClientMetadata == nil || *id.AcceptClientMetadata
}

// HasTag reports whether the identity carries the given telemetry tag.
func (id *ResolvedIdentity) HasTag(tag string) bool {
	if id == nil {
		return false
	}
	for _, t := range id.Tags {
		if t == tag {
			return true
		}
	}
	return false
}

// NewQuickstartIdentity returns the synthetic identity for --proxy-quickstart
// mode — the ONLY identity not backed by a vault key. It is injected via
// request context by the quickstart facade and cannot be reached through
// normal key resolution, so it is impossible to confuse with production
// authentication. Its budget caps come from the quickstart organization
// baseline (QuickstartConfig); the openai-only restriction rides the same
// override channel every real agent uses.
func NewQuickstartIdentity() *ResolvedIdentity {
	return &ResolvedIdentity{
		Name:     quickstartAgentName,
		TenantID: quickstartTenantID,
		Tags:     []string{"quickstart"},
		Enabled:  true,
		Override: &PolicyOverride{AllowedProviders: []string{"openai"}},
	}
}

// IdentityRegistry is the immutable key → agent registry, built once after
// the vault is available and shared by the gateway data plane, server
// tenant-API auth, and metrics/cache tenant scoping. Periodic reload (#269)
// swaps whole registries atomically; nothing mutates one in place.
type IdentityRegistry struct {
	identities []*ResolvedIdentity
	// credentials are the principal-bound keys (#644): one view of a use
	// case's identity per credential, differing only in key material and
	// Consumer. Kept apart from identities so everything that counts or
	// lists use cases is unaffected.
	credentials []*ResolvedIdentity
	// byWorkload indexes verified (runtime, subject) bindings → identity
	// (#457/#482). Built once with the registry; exact-match lookup only.
	byWorkload map[workloadKey]*ResolvedIdentity
}

type workloadKey struct{ runtime, subject string }

// PriorKey is a previously-resolved identity's key material plus the context
// needed to decide whether reusing it is SAFE (#269 review round 5): reuse
// must not bypass a vault ACL check on a tenant move, nor reactivate a
// revoked key on re-enable.
type PriorKey struct {
	Key      []byte
	TenantID string
	Enabled  bool
	// PrincipalID is the consumer the key was bound to ("" for the use
	// case's shared key). Reuse requires it unchanged: a secret re-bound to
	// another principal always needs a fresh, ACL-checked vault read (#644).
	PrincipalID string
}

// PriorKeyLookup returns the previous generation's resolved key for an agent
// whose (name, secretName) is unchanged. The caller decides whether reuse is
// permitted (see resolveAgentKey).
type PriorKeyLookup func(name, secretName string) (PriorKey, bool)

// BuildOptions tunes registry construction for the reload path.
type BuildOptions struct {
	// AllowUnkeyed skips agents that cannot be gateway-keyed — no key binding,
	// OR a configured binding whose secret is unminted or momentarily
	// unresolvable — instead of failing the build. Plain (native-only) serve
	// sets this so such agents run natively while never entering the gateway
	// registry; gateway mode leaves it false (a keyless or unminted agent is a
	// startup/reload error). Covering the unminted case keeps a single-file
	// plain boot and its reloads consistent: startup degrades an unminted
	// configured key to a keyless boot, so a reload must not REJECT the same
	// config (#300 review round 5, blocker 5).
	AllowUnkeyed bool
	// PriorKeys reuses unchanged key material without vault access.
	PriorKeys PriorKeyLookup
}

// BuildIdentityRegistry resolves every agent's key binding through the vault
// and validates the set fail-closed (see BuildIdentityRegistryWith).
func BuildIdentityRegistry(ctx context.Context, agents []LoadedAgent, vault *secrets.SecretStore, adminKey string) (*IdentityRegistry, error) {
	return BuildIdentityRegistryWith(ctx, agents, vault, adminKey, BuildOptions{})
}

// BuildIdentityRegistryWith resolves every keyed agent and validates the set
// fail-closed. Errors name the offending agents so an operator can fix config
// without guessing:
//   - duplicate agent name
//   - missing key binding (gateway-loaded agents must be keyed; AllowUnkeyed
//     relaxes this for native-only serve)
//   - missing / ACL-denied secret (vault access is audit-logged either way)
//   - empty resolved key material
//   - two keys resolving to the same material (agent keys and consumer
//     credentials alike: a key identifies exactly one use case and at most
//     one consumer)
//   - a consumer credential that cannot be resolved, in every mode: it is
//     never skipped, so its holder can never be served as the shared key
//   - an agent key colliding with the admin key (adminKey; "" = none
//     configured). The server's tenant-or-admin middleware checks the admin
//     bearer first, so a collision would silently elevate that agent's
//     traffic to operator authority — fail startup instead.
func BuildIdentityRegistryWith(ctx context.Context, agents []LoadedAgent, vault *secrets.SecretStore, adminKey string, opts BuildOptions) (*IdentityRegistry, error) {
	reg := &IdentityRegistry{identities: make([]*ResolvedIdentity, 0, len(agents)), byWorkload: make(map[workloadKey]*ResolvedIdentity)}
	byName := make(map[string]string, len(agents))   // name → path
	byWorkload := make(map[workloadKey]string)       // binding → agent name (dup check)
	byKey := make(map[string]string, len(agents))    // raw key → agent name (build-time dup check only)
	bySecret := make(map[string]string, len(agents)) // secret name → agent name

	for i := range agents {
		a := &agents[i]
		keyed, err := registerAgentNames(a, byName, bySecret, opts.AllowUnkeyed)
		if err != nil {
			return nil, err
		}
		if !keyed {
			// Native-only agent: never enters the gateway registry.
			continue
		}

		tenantID := strings.TrimSpace(a.TenantID)
		if tenantID == "" {
			tenantID = "default"
		}

		if err := a.Override.finalize("agent " + a.Name); err != nil {
			return nil, fmt.Errorf("agent %q (%s): %w", a.Name, a.Path, err)
		}

		newEnabled := a.Enabled == nil || *a.Enabled
		keyMaterial, err := resolveAgentKey(ctx, a, a.KeySecretName, "", tenantID, newEnabled, vault, opts.PriorKeys)
		if err != nil {
			if opts.AllowUnkeyed && len(a.ConsumerCredentials) == 0 {
				// Native-only serve: a configured key that is unminted or
				// momentarily unresolvable is not fatal — the agent simply never
				// enters the gateway registry and runs natively, exactly as
				// single-file boot degrades an unminted key. Without this, reload
				// would reject a config startup accepted (#300 review round 5,
				// blocker 5).
				continue
			}
			return nil, err
		}
		if err := checkKeyCollisions(a, a.KeySecretName, keyMaterial, adminKey, byKey); err != nil {
			return nil, err
		}
		byKey[keyMaterial] = a.Name
		bindings, err := validateWorkloadBindings(a, byWorkload)
		if err != nil {
			return nil, err
		}

		id := &ResolvedIdentity{
			Name:                 a.Name,
			TenantID:             tenantID,
			Team:                 a.Team,
			ConfigPath:           a.Path,
			PolicyDigest:         a.PolicyDigest,
			Tags:                 append([]string(nil), a.Tags...),
			Enabled:              a.Enabled == nil || *a.Enabled,
			AcceptClientMetadata: cloneBoolPtr(a.AcceptClientMetadata),
			Override:             a.Override.clone(),
			workloadBindings:     bindings,
			key:                  []byte(keyMaterial),
			keyDigest:            sha256.Sum256([]byte(keyMaterial)),
			keySecretName:        a.KeySecretName,
		}
		reg.identities = append(reg.identities, id)
		for _, b := range bindings {
			reg.byWorkload[workloadKey{b.Runtime, b.Subject}] = id
		}
		views, err := resolveConsumerCredentials(ctx, a, id, vault, adminKey, opts.PriorKeys, byKey, bySecret)
		if err != nil {
			return nil, err
		}
		reg.credentials = append(reg.credentials, views...)
	}
	return reg, nil
}

// resolveConsumerCredentials resolves one use case's principal-bound keys
// (#644) into per-credential views of its identity. Each is read from the
// vault under the use case's own ACL and passes the same collision checks as
// an agent key. Any failure fails the build: an unresolved or ambiguous
// credential is never dropped, because its holder must not be served under
// another identity.
func resolveConsumerCredentials(ctx context.Context, a *LoadedAgent, base *ResolvedIdentity, vault *secrets.SecretStore, adminKey string, priorKeys PriorKeyLookup, byKey, bySecret map[string]string) ([]*ResolvedIdentity, error) {
	views := make([]*ResolvedIdentity, 0, len(a.ConsumerCredentials))
	for i := range a.ConsumerCredentials {
		c := &a.ConsumerCredentials[i]
		if c.SecretName == "" || c.Consumer.PrincipalID == "" {
			return nil, fmt.Errorf("agent %q (%s): consumer credential %d needs a secret name and a principal id", a.Name, a.Path, i)
		}
		switch c.Consumer.PrincipalType {
		case requestctx.ConsumerHuman, requestctx.ConsumerService:
		default:
			return nil, fmt.Errorf("agent %q (%s): principal %q: type must be human or service, got %q", a.Name, a.Path, c.Consumer.PrincipalID, c.Consumer.PrincipalType)
		}
		if prev, dup := bySecret[c.SecretName]; dup {
			return nil, fmt.Errorf("vault secret %q is bound twice (agents %q and %q) — one secret is one credential", c.SecretName, prev, a.Name)
		}
		bySecret[c.SecretName] = a.Name
		keyMaterial, err := resolveAgentKey(ctx, a, c.SecretName, c.Consumer.PrincipalID, base.TenantID, base.Enabled, vault, priorKeys)
		if err != nil {
			return nil, fmt.Errorf("principal %q: %w", c.Consumer.PrincipalID, err)
		}
		if err := checkKeyCollisions(a, c.SecretName, keyMaterial, adminKey, byKey); err != nil {
			return nil, err
		}
		byKey[keyMaterial] = a.Name
		view := *base
		consumer := c.Consumer
		consumer.CredentialRef = c.SecretName
		view.Consumer = &consumer
		view.key = []byte(keyMaterial)
		view.keyDigest = sha256.Sum256([]byte(keyMaterial))
		view.keySecretName = c.SecretName
		views = append(views, &view)
	}
	return views, nil
}

// validateWorkloadBindings checks one agent's verified-principal bindings
// (#457/#482) fail-closed: runtime and subject are required, subjects are
// bounded, and a (runtime, subject) pair binds to exactly one agent per
// installation — otherwise a verified sandbox could resolve to two use
// cases with different policies.
func validateWorkloadBindings(a *LoadedAgent, byWorkload map[workloadKey]string) ([]WorkloadBinding, error) {
	out := make([]WorkloadBinding, 0, len(a.WorkloadBindings))
	for i, b := range a.WorkloadBindings {
		runtime := strings.TrimSpace(b.Runtime)
		subject := strings.TrimSpace(b.Subject)
		if runtime == "" || subject == "" {
			return nil, fmt.Errorf("agent %q (%s): workload_identity.bindings[%d]: runtime and subject are required", a.Name, a.Path, i)
		}
		if len(subject) > 512 {
			return nil, fmt.Errorf("agent %q (%s): workload_identity.bindings[%d]: subject exceeds 512 bytes", a.Name, a.Path, i)
		}
		k := workloadKey{runtime, subject}
		if prev, dup := byWorkload[k]; dup && prev != a.Name {
			return nil, fmt.Errorf("agents %q and %q both bind %s subject %q — a verified workload principal resolves to exactly one AI use case", prev, a.Name, runtime, subject)
		}
		byWorkload[k] = a.Name
		out = append(out, WorkloadBinding{Runtime: runtime, Subject: subject})
	}
	return out, nil
}

// ResolveWorkload resolves a VERIFIED (runtime, subject) pair to the agent
// bound to it in trusted configuration (#457/#482). The caller must have
// verified the subject cryptographically before calling; this is an exact
// lookup, never a pattern match, and unknown subjects fail closed.
func (r *IdentityRegistry) ResolveWorkload(runtime, subject string) (*ResolvedIdentity, bool) {
	if r == nil || runtime == "" || subject == "" {
		return nil, false
	}
	id, ok := r.byWorkload[workloadKey{runtime, subject}]
	return id, ok
}

// WorkloadBindings returns a copy of the identity's verified-principal
// bindings for projections.
func (id *ResolvedIdentity) WorkloadBindings() []WorkloadBinding {
	if id == nil {
		return nil
	}
	return append([]WorkloadBinding(nil), id.workloadBindings...)
}

// registerAgentNames validates the agent's name and key binding against
// the registry-wide uniqueness maps. keyed=false means the agent has no
// key binding and unkeyed agents are allowed (native-only serve).
func registerAgentNames(a *LoadedAgent, byName, bySecret map[string]string, allowUnkeyed bool) (keyed bool, err error) {
	if strings.TrimSpace(a.Name) == "" {
		return false, fmt.Errorf("agent config %s: agent.name is required", a.Path)
	}
	if prev, dup := byName[a.Name]; dup {
		return false, fmt.Errorf("duplicate agent name %q: defined in both %s and %s — agent names are unique per installation", a.Name, prev, a.Path)
	}
	byName[a.Name] = a.Path
	if a.KeySecretName == "" {
		if len(a.ConsumerCredentials) > 0 {
			return false, fmt.Errorf("agent %q (%s): principal credentials need agent.key.secret_name — they extend a keyed use case, they do not replace its shared key", a.Name, a.Path)
		}
		if allowUnkeyed {
			return false, nil
		}
		return false, fmt.Errorf("agent %q (%s): agent.key.secret_name is required for gateway-loaded agents — bind the traffic key via `talon secrets set <name> <key>` and reference it, or run the agent natively only", a.Name, a.Path)
	}
	if prev, dup := bySecret[a.KeySecretName]; dup {
		return false, fmt.Errorf("agents %q and %q both bind vault secret %q — one active key per agent, one agent per key", prev, a.Name, a.KeySecretName)
	}
	bySecret[a.KeySecretName] = a.Name
	return true, nil
}

// checkKeyCollisions fails closed when a resolved key duplicates another agent's
// key (a key identifies exactly one agent) or collides with the admin key (which
// the tenant-or-admin middleware checks first, so a collision would silently
// elevate that agent's traffic to operator authority).
func checkKeyCollisions(a *LoadedAgent, secretName, keyMaterial, adminKey string, byKey map[string]string) error {
	if prev, dup := byKey[keyMaterial]; dup {
		return fmt.Errorf("agents %q and %q resolve to the same key material — a key identifies exactly one AI use case", prev, a.Name)
	}
	if adminKey != "" && subtle.ConstantTimeCompare([]byte(keyMaterial), []byte(adminKey)) == 1 {
		return fmt.Errorf("agent %q (%s): key secret %q resolves to the same value as TALON_ADMIN_KEY — an agent key must never carry admin authority; rotate one of them: %w", a.Name, a.Path, secretName, ErrAdminKeyCollision)
	}
	return nil
}

// resolveAgentKey resolves one agent's key material. The CURRENT vault value
// is ALWAYS preferred, so an in-place rotation (`talon secrets set <same-name>
// <new>`) is picked up on the next rebuild and every ACL check runs against
// the CURRENT tenant (#269 review rounds 4–5).
//
// Prior-key reuse falls into two cases, distinguished by the NEW state and by
// whether the vault answer is a transient outage or an authoritative absence
// (ErrSecretNotFound / ErrSecretAccessDenied / empty value):
//
//   - DISABLING (newEnabled == false): reuse the prior key as a DENIAL-ONLY
//     identity even when the secret is authoritatively absent (#300 review round
//     6, P1). This lets an operator actually STOP an agent whose key was deleted
//     or revoked: the disabled generation activates, the gateway returns an
//     attributed 403, and the tenant-API surface rejects the disabled key (see
//     holderKeyResolver) — so the old credential authorizes nothing. Without
//     this the registry build would fail, the reload would reject the disabled
//     generation, and last-known-good would keep the enabled agent + old key
//     alive — the opposite of a stop.
//
//   - STAYING ENABLED (newEnabled == true): reuse ONLY on a TRANSIENT outage,
//     never on authoritative absence — a revoked key must stop serving. This
//     also covers unchanged enabled SIBLINGS during a transient outage, so
//     rebuilding the registry to disable ONE agent does not fail on a sibling's
//     vault read (round 5, blocker 1). NOTE: for an enabled agent whose secret
//     is authoritatively deleted, this refuses reuse → the build fails → the
//     reload rejects → last-known-good keeps the OLD key active. Secret deletion
//     alone is therefore NOT a hot revocation for an enabled agent: to revoke
//     it, DISABLE the agent (hot, via the case above) or restart.
//
// Every case additionally requires an unchanged (name, secretName) prior
// identity with key material and an UNCHANGED tenant (a tenant move must
// ACL-recheck), and refuses a RE-ENABLE (prior disabled → new enabled): granting
// NEW access always needs a fresh, ACL-checked vault read.
//
// secretName is the agent's own key secret or one of its consumer
// credentials (#644); principalID is the consumer that secret is bound to
// ("" for the agent key). Reuse also requires the SAME principal: a secret
// the configuration moved to another consumer is a new binding. A binding
// the previous ACTIVE generation did not hold is never found here, so a
// credential a successful activation removed cannot come back by reuse.
func resolveAgentKey(ctx context.Context, a *LoadedAgent, secretName, principalID, tenantID string, newEnabled bool, vault *secrets.SecretStore, priorKeys PriorKeyLookup) (string, error) {
	var vaultErr error
	authoritativeAbsent := false
	if vault != nil {
		secret, err := vault.Get(ctx, secretName, tenantID, a.Name)
		switch {
		case err == nil:
			if km := strings.TrimSpace(string(secret.Value)); km != "" {
				return km, nil // fresh, ACL-checked value — rotation & tenant moves land here
			}
			// An empty value is an authoritative revocation, not an outage.
			vaultErr = fmt.Errorf("key secret %q resolved to an empty value", secretName)
			authoritativeAbsent = true
		case errors.Is(err, secrets.ErrSecretNotFound), errors.Is(err, secrets.ErrSecretAccessDenied):
			// The secret is gone or this tenant/agent is no longer authorized.
			vaultErr = err
			authoritativeAbsent = true
		default:
			// Transient/unknown failure: the key may still exist, so an unchanged
			// binding is eligible for reuse below.
			vaultErr = err
		}
	} else {
		vaultErr = fmt.Errorf("no vault configured")
	}
	if priorKeys != nil {
		if prior, ok := priorKeys(a.Name, secretName); ok {
			reEnabling := !prior.Enabled && newEnabled
			unchanged := prior.TenantID == tenantID && len(prior.Key) > 0 && prior.PrincipalID == principalID
			// Disabling reuses regardless of the vault outcome (denial-only);
			// staying enabled reuses only on a transient outage.
			if !reEnabling && unchanged && (!newEnabled || !authoritativeAbsent) {
				return string(prior.Key), nil
			}
		}
	}
	// The cause only: "set it" would be the wrong advice for a secret that
	// exists (ACL-denied, undecryptable), and the name is configuration, not
	// shell syntax. `talon doctor` gives the fix for each cause.
	return "", fmt.Errorf("agent %q (%s): resolving key secret %q: %w", a.Name, a.Path, secretName, vaultErr)
}

// PriorKeys returns a lookup over this registry's resolved key material,
// matched by (agent name, key secret name), carrying the tenant and enabled
// state so the caller can gate reuse. A nil registry yields a lookup that
// never matches. The returned closure hands back the live key bytes; callers
// must not mutate them.
func (r *IdentityRegistry) PriorKeys() PriorKeyLookup {
	return func(name, secretName string) (PriorKey, bool) {
		if r == nil {
			return PriorKey{}, false
		}
		for _, id := range r.keyed() {
			if id.Name == name && id.keySecretName == secretName && len(id.key) > 0 {
				return PriorKey{Key: id.key, TenantID: id.TenantID, Enabled: id.Enabled, PrincipalID: id.Consumer.OwnerID()}, true
			}
		}
		return PriorKey{}, false
	}
}

// keyed returns every key-bearing identity: the use cases' shared keys, then
// the principal-bound credentials (#644).
func (r *IdentityRegistry) keyed() []*ResolvedIdentity {
	if len(r.credentials) == 0 {
		return r.identities
	}
	out := make([]*ResolvedIdentity, 0, len(r.identities)+len(r.credentials))
	return append(append(out, r.identities...), r.credentials...)
}

// cloneBoolPtr deep-copies a *bool so registry identities never alias the
// loader's structs (reload snapshot safety, #269).
func cloneBoolPtr(b *bool) *bool {
	if b == nil {
		return nil
	}
	v := *b
	return &v
}

// ResolveKey matches a presented key against the registry. Both sides are
// SHA-256 digested to a fixed 32-byte length before the constant-time
// compare, so the comparison time does not vary with key length
// (subtle.ConstantTimeCompare short-circuits on a length mismatch, #266
// review round 4). Returns (nil, false) for unknown keys.
//
// A principal-bound credential (#644) resolves to its use case's identity
// with Consumer set. There is no fallback between the two kinds: a key that
// matches nothing is unknown, whatever it was bound to before.
func (r *IdentityRegistry) ResolveKey(presented string) (*ResolvedIdentity, bool) {
	if r == nil || presented == "" {
		return nil, false
	}
	presentedDigest := sha256.Sum256([]byte(presented))
	var match *ResolvedIdentity
	for _, id := range r.identities {
		if subtle.ConstantTimeCompare(id.keyDigest[:], presentedDigest[:]) == 1 {
			match = id
		}
	}
	for _, id := range r.credentials {
		if subtle.ConstantTimeCompare(id.keyDigest[:], presentedDigest[:]) == 1 {
			match = id
		}
	}
	if match == nil {
		return nil, false
	}
	return match, true
}

// HasConsumerCredentials reports whether this generation binds any
// principal-bound credential (#644). While it does, an identified session
// may belong to a principal, so its ownership must be verifiable before a
// request joins it (see Gateway.admitSession).
func (r *IdentityRegistry) HasConsumerCredentials() bool {
	return r != nil && len(r.credentials) > 0
}

// Len reports how many traffic-bound agents the registry holds.
func (r *IdentityRegistry) Len() int {
	if r == nil {
		return 0
	}
	return len(r.identities)
}

// TenantIDs returns the sorted distinct tenant IDs across all agents — the
// source for metrics tenant scoping and cache tenant canonicalization.
func (r *IdentityRegistry) TenantIDs() []string {
	if r == nil {
		return nil
	}
	seen := make(map[string]struct{}, len(r.identities))
	for _, id := range r.identities {
		seen[id.TenantID] = struct{}{}
	}
	out := make([]string, 0, len(seen))
	for t := range seen {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

// MetricsTenantScope returns the tenant_id filter for metrics snapshot SQL
// aggregates: single-tenant installations scope to that tenant, multi-tenant
// ones use "" (all tenants).
func (r *IdentityRegistry) MetricsTenantScope() string {
	ids := r.TenantIDs()
	if len(ids) == 1 {
		return ids[0]
	}
	return ""
}

// CanonicalTenantID returns the registry's own string for a tenant it knows
// (so cache-key scope always originates from config, never from request
// data) and reports whether the tenant is registered. Allocation-free — it
// runs on the per-request cache path (#289).
func (r *IdentityRegistry) CanonicalTenantID(tenantID string) (string, bool) {
	if r == nil {
		return "", false
	}
	for _, id := range r.identities {
		if id.TenantID == tenantID {
			return id.TenantID, true
		}
	}
	return "", false
}

// AuthPrincipal is the identity a presented agent key resolves to on the
// tenant-API surface (#266): the agent name, its derived tenant, and team.
// It is the value type of AuthKeyIdentityProjection — an immutable snapshot,
// never a pointer into the registry, so consumers cannot mutate an identity.
type AuthPrincipal struct {
	AgentID  string
	TenantID string
	Team     string
}

// AuthKeyIdentityProjection projects the registry into the key → AuthPrincipal
// map consumed by the server tenant-API middleware. The registry is the
// single source; this is a projection, kept only because the middleware wants
// a plain map. The full identity (not just tenant) travels through so native
// handlers can bind attribution to the AUTHENTICATED agent instead of a
// client-asserted name (#266 review round 4). Auth openness is governed by
// the admin-key dev rule, never by this map being empty.
func (r *IdentityRegistry) AuthKeyIdentityProjection() map[string]AuthPrincipal {
	m := make(map[string]AuthPrincipal)
	if r == nil {
		return m
	}
	for _, id := range r.keyed() {
		m[string(id.key)] = AuthPrincipal{AgentID: id.Name, TenantID: id.TenantID, Team: id.Team}
	}
	return m
}

// AuthKeyTenantProjection projects the registry into the key → tenant_id map.
// Retained for callers that need only the tenant; new code should prefer
// AuthKeyIdentityProjection.
func (r *IdentityRegistry) AuthKeyTenantProjection() map[string]string {
	m := make(map[string]string)
	if r == nil {
		return m
	}
	for _, id := range r.keyed() {
		m[string(id.key)] = id.TenantID
	}
	return m
}

// Identities returns DEEP COPIES of the resolved identities (for fleet views
// and preflight checks). Copies — not shared pointers — so a consumer cannot
// mutate an identity, its override, or nested slices out from under the
// registry (#266 review round 4: structural immutability, not by convention).
func (r *IdentityRegistry) Identities() []*ResolvedIdentity {
	if r == nil {
		return nil
	}
	out := make([]*ResolvedIdentity, len(r.identities))
	for i, id := range r.identities {
		out[i] = id.clone()
	}
	return out
}

// clone deep-copies a resolved identity, including its override, tags, and
// metadata pointer. The traffic key material is intentionally NOT copied out
// (it stays unexported inside the registry).
func (id *ResolvedIdentity) clone() *ResolvedIdentity {
	if id == nil {
		return nil
	}
	c := *id
	c.Tags = append([]string(nil), id.Tags...)
	c.AcceptClientMetadata = cloneBoolPtr(id.AcceptClientMetadata)
	c.Override = id.Override.clone()
	c.Consumer = id.Consumer.Clone()
	c.key = append([]byte(nil), id.key...)
	return &c
}

// finalize normalizes the override in place and validates its semantic
// constraints. It runs for every agent at registry build, regardless of how
// the LoadedAgent was produced (serve bridge, #267 scanner, tests).
func (o *PolicyOverride) finalize(scope string) error {
	if o == nil {
		return nil
	}
	switch o.PIIAction {
	case "", "block", "redact", "warn", "allow":
	default:
		return fmt.Errorf("%s: pii action must be block, redact, warn, or allow, got %q", scope, o.PIIAction)
	}
	switch o.ResponsePIIAction {
	case "", "block", "redact", "warn", "allow":
	default:
		return fmt.Errorf("%s: response pii action must be block, redact, warn, or allow, got %q", scope, o.ResponsePIIAction)
	}
	switch o.ToolPolicyAction {
	case "", "filter", "block":
	default:
		return fmt.Errorf("%s: tool_policy_action must be filter or block, got %q", scope, o.ToolPolicyAction)
	}
	if o.MaxDataTier != nil && (*o.MaxDataTier < 0 || *o.MaxDataTier > 2) {
		return fmt.Errorf("%s: max_data_tier must be 0, 1, or 2, got %d", scope, int(*o.MaxDataTier))
	}
	if o.MaxDailyCost < 0 || o.MaxMonthlyCost < 0 || o.MaxSessionCost < 0 {
		return fmt.Errorf("%s: cost caps must not be negative", scope)
	}
	// ALLOW lists match literally, so "*" would deny every concrete value
	// rather than allow all — the same fail-closed footgun as the org/provider
	// model lists (#266 review round 5). An empty list already means
	// unrestricted. Blocked lists are exempt: blocked_models: ["*"] is the
	// supported deny-all.
	if err := rejectWildcardInAllowList(scope, "policies.models.allowed", o.AllowedModels); err != nil {
		return err
	}
	if err := rejectWildcardInAllowList(scope, "policies.allowed_providers", o.AllowedProviders); err != nil {
		return err
	}
	// Agent tool allowlists match by exact name in EvaluateToolPolicy —
	// the same literal-membership footgun (#291 review). Forbidden lists
	// stay exempt: they are glob patterns and "*" is the supported deny-all.
	if err := rejectWildcardInAllowList(scope, "capabilities.allowed_tools", o.AllowedTools); err != nil {
		return err
	}
	o.Egress.applyDefaults()
	return validateEgressPolicy(scope, o.Egress)
}

// rejectWildcardInAllowList fails when an agent ALLOW list contains "*":
// matching is literal, so the wildcard silently denies everything.
func rejectWildcardInAllowList(scope, field string, values []string) error {
	for _, v := range values {
		if strings.TrimSpace(v) == "*" {
			return fmt.Errorf("%s: %s must not contain \"*\": an allow list matches literally, so \"*\" denies every value — leave the list empty to allow all", scope, field)
		}
	}
	return nil
}

// clone deep-copies the override so registry identities never alias the
// loader's structs (reload snapshot safety, #269).
func (o *PolicyOverride) clone() *PolicyOverride {
	if o == nil {
		return nil
	}
	c := *o
	c.AllowedModels = append([]string(nil), o.AllowedModels...)
	c.BlockedModels = append([]string(nil), o.BlockedModels...)
	c.AllowedProviders = append([]string(nil), o.AllowedProviders...)
	c.AllowedTools = append([]string(nil), o.AllowedTools...)
	c.ForbiddenTools = append([]string(nil), o.ForbiddenTools...)
	if o.MaxDataTier != nil {
		t := *o.MaxDataTier
		c.MaxDataTier = &t
	}
	c.Egress = cloneEgressPolicy(o.Egress)
	return &c
}

// cloneEgressPolicy deep-copies an egress policy (rules, tiers, lists).
func cloneEgressPolicy(p *EgressPolicyConfig) *EgressPolicyConfig {
	if p == nil {
		return nil
	}
	c := &EgressPolicyConfig{DefaultAction: p.DefaultAction, MaxProviderRetentionDays: cloneDays(p.MaxProviderRetentionDays)}
	if len(p.Rules) > 0 {
		c.Rules = make([]EgressRule, len(p.Rules))
		for i := range p.Rules {
			r := p.Rules[i]
			cr := EgressRule{
				AllowedProviders: append([]string(nil), r.AllowedProviders...),
				AllowedRegions:   append([]string(nil), r.AllowedRegions...),
			}
			if r.Tier != nil {
				t := *r.Tier
				cr.Tier = &t
			}
			c.Rules[i] = cr
		}
	}
	return c
}
