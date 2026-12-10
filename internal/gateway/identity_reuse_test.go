package gateway

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/requestctx"
	"github.com/dativo-io/talon/internal/secrets"
)

// boolPtr is a local helper for the *bool Enabled field.
func boolPtr(b bool) *bool { return &b }

// TestBuildIdentityRegistry_VaultOutageReusesUnchangedSiblings covers #300
// review round 5, blocker 1: rebuilding the registry to disable ONE agent
// during a vault outage must not fail because unchanged ENABLED siblings also
// need a vault read. A closed vault stands in for a transient outage (its Get
// returns a non-sentinel error, not ErrSecretNotFound).
func TestBuildIdentityRegistry_VaultOutageReusesUnchangedSiblings(t *testing.T) {
	vault := newTestVault(t)
	setSecret(t, vault, "k-a", "key-a")
	setSecret(t, vault, "k-b", "key-b")
	ctx := context.Background()

	gen1, err := BuildIdentityRegistry(ctx, []LoadedAgent{
		{Path: "a/agent.talon.yaml", Name: "a", KeySecretName: "k-a", Enabled: boolPtr(true)},
		{Path: "b/agent.talon.yaml", Name: "b", KeySecretName: "k-b", Enabled: boolPtr(true)},
	}, vault, "")
	require.NoError(t, err)

	require.NoError(t, vault.Close()) // vault outage begins

	gen2, err := BuildIdentityRegistryWith(ctx, []LoadedAgent{
		{Path: "a/agent.talon.yaml", Name: "a", KeySecretName: "k-a", Enabled: boolPtr(false)}, // stopping a
		{Path: "b/agent.talon.yaml", Name: "b", KeySecretName: "k-b", Enabled: boolPtr(true)},  // unchanged sibling
	}, vault, "", BuildOptions{PriorKeys: gen1.PriorKeys()})
	require.NoError(t, err, "rebuild must reuse unchanged prior keys through the outage")

	ida, ok := gen2.ResolveKey("key-a")
	require.True(t, ok)
	assert.False(t, ida.Enabled, "a is disabled but still resolvable (resolve-then-deny)")
	idb, ok := gen2.ResolveKey("key-b")
	require.True(t, ok)
	assert.True(t, idb.Enabled, "the unchanged enabled sibling keeps serving through the outage")
}

// TestBuildIdentityRegistry_RevokedKeyReuse covers blocker 2 (round 5) and P1
// (round 6): an authoritatively-absent secret is never reused to keep an ENABLED
// agent serving, but IS carried forward as a denial-only key when the agent is
// being DISABLED — so an operator can stop an agent whose key was revoked.
func TestBuildIdentityRegistry_RevokedKeyReuse(t *testing.T) {
	ctx := context.Background()
	vault := newTestVault(t)
	setSecret(t, vault, "k-a", "key-a")
	gen1, err := BuildIdentityRegistry(ctx, []LoadedAgent{
		{Path: "a/agent.talon.yaml", Name: "a", KeySecretName: "k-a", Enabled: boolPtr(true)},
	}, vault, "")
	require.NoError(t, err)

	// A fresh vault that never held k-a returns ErrSecretNotFound — authoritative
	// absence, distinct from a transient outage.
	revoked := newTestVault(t)

	// Staying ENABLED: a revoked key must NOT be reused — the enabled agent's
	// credential stops working.
	_, err = BuildIdentityRegistryWith(ctx, []LoadedAgent{
		{Path: "a/agent.talon.yaml", Name: "a", KeySecretName: "k-a", Enabled: boolPtr(true)},
	}, revoked, "", BuildOptions{PriorKeys: gen1.PriorKeys()})
	require.Error(t, err, "a revoked secret must never be reused to keep an enabled agent serving")

	// DISABLING: the prior key IS carried forward as a denial-only identity, so
	// the stop takes effect even though the secret is gone.
	reg, err := BuildIdentityRegistryWith(ctx, []LoadedAgent{
		{Path: "a/agent.talon.yaml", Name: "a", KeySecretName: "k-a", Enabled: boolPtr(false)},
	}, revoked, "", BuildOptions{PriorKeys: gen1.PriorKeys()})
	require.NoError(t, err, "disabling must carry the prior key forward as denial-only, not fail")
	id, ok := reg.ResolveKey("key-a")
	require.True(t, ok, "the disabled agent still resolves for an attributed 403")
	require.False(t, id.Enabled)
}

// TestBuildIdentityRegistry_ReEnableNeverReuses covers blocker 2: re-enabling a
// disabled agent grants NEW access, so it must force a fresh ACL-checked vault
// read — a stale prior key can never re-enable, even during an outage.
func TestBuildIdentityRegistry_ReEnableNeverReuses(t *testing.T) {
	ctx := context.Background()
	vault := newTestVault(t)
	setSecret(t, vault, "k-a", "key-a")
	gen1, err := BuildIdentityRegistry(ctx, []LoadedAgent{
		{Path: "a/agent.talon.yaml", Name: "a", KeySecretName: "k-a", Enabled: boolPtr(false)}, // disabled but keyed
	}, vault, "")
	require.NoError(t, err)

	require.NoError(t, vault.Close()) // outage
	_, err = BuildIdentityRegistryWith(ctx, []LoadedAgent{
		{Path: "a/agent.talon.yaml", Name: "a", KeySecretName: "k-a", Enabled: boolPtr(true)}, // re-enable
	}, vault, "", BuildOptions{PriorKeys: gen1.PriorKeys()})
	require.Error(t, err, "re-enabling must not reuse a prior key; granting access needs a fresh vault read")
}

// TestBuildIdentityRegistry_AllowUnkeyedSkipsUnmintedKey covers blocker 5:
// AllowUnkeyed skips an agent whose CONFIGURED key is unminted (not only ones
// with no binding), so a single-file plain reload tolerates exactly what boot
// tolerates instead of rejecting it.
func TestBuildIdentityRegistry_AllowUnkeyedSkipsUnmintedKey(t *testing.T) {
	ctx := context.Background()
	vault := newTestVault(t)
	agents := []LoadedAgent{
		{Path: "a/agent.talon.yaml", Name: "a", KeySecretName: "k-unminted"},
	}
	// Strict (gateway / agents_dir): an unminted configured key is fatal.
	_, err := BuildIdentityRegistryWith(ctx, agents, vault, "", BuildOptions{})
	require.Error(t, err)
	// Native-only: skipped, not fatal — the agent runs natively.
	reg, err := BuildIdentityRegistryWith(ctx, agents, vault, "", BuildOptions{AllowUnkeyed: true})
	require.NoError(t, err)
	assert.Equal(t, 0, reg.Len(), "an unminted agent never enters the gateway registry")
}

// ---- consumer credentials (#644) ------------------------------------------

func consumerCred(secret, principal, kind string) ConsumerCredential {
	return ConsumerCredential{SecretName: secret, Consumer: requestctx.Consumer{PrincipalID: principal, PrincipalType: kind, Department: "finance", Team: "ap"}}
}

// A principal-bound credential resolves to the SAME use case as the shared
// key plus its consumer; the shared key stays valid and establishes none; a
// key that matches nothing is unknown. Use-case counts are unaffected.
func TestBuildIdentityRegistry_ConsumerCredentialsResolveToUseCaseAndConsumer(t *testing.T) {
	vault := newTestVault(t)
	for name, value := range map[string]string{"k-uc": "key-shared", "k-alice": "key-alice", "k-alice-2": "key-alice-laptop", "k-svc": "key-svc"} {
		setSecret(t, vault, name, value)
	}
	reg, err := BuildIdentityRegistry(context.Background(), []LoadedAgent{{
		Path: "uc/agent.talon.yaml", Name: "uc", TenantID: "acme", KeySecretName: "k-uc", Team: "platform",
		ConsumerCredentials: []ConsumerCredential{
			consumerCred("k-alice", "alice", requestctx.ConsumerHuman),
			consumerCred("k-alice-2", "alice", requestctx.ConsumerHuman),
			consumerCred("k-svc", "batch", requestctx.ConsumerService),
		},
	}}, vault, "")
	require.NoError(t, err)
	assert.True(t, reg.HasConsumerCredentials())
	assert.Equal(t, 1, reg.Len(), "credentials are not use cases")

	shared, ok := reg.ResolveKey("key-shared")
	require.True(t, ok)
	assert.Nil(t, shared.Consumer, "the shared use-case key establishes no consumer")

	for key, want := range map[string]requestctx.Consumer{
		"key-alice":        {PrincipalID: "alice", PrincipalType: "human", Department: "finance", Team: "ap", CredentialRef: "k-alice"},
		"key-alice-laptop": {PrincipalID: "alice", PrincipalType: "human", Department: "finance", Team: "ap", CredentialRef: "k-alice-2"},
		"key-svc":          {PrincipalID: "batch", PrincipalType: "service", Department: "finance", Team: "ap", CredentialRef: "k-svc"},
	} {
		id, ok := reg.ResolveKey(key)
		require.True(t, ok, key)
		require.NotNil(t, id.Consumer, key)
		assert.Equal(t, want, *id.Consumer, key)
		// Same use case in every other respect: no extra authority.
		assert.Equal(t, shared.Name, id.Name)
		assert.Equal(t, shared.TenantID, id.TenantID)
		assert.Equal(t, shared.Team, id.Team)
		assert.Equal(t, shared.Enabled, id.Enabled)
	}

	for _, forged := range []string{"key-alice ", "key-alic", "alice", "k-alice", ""} {
		_, ok := reg.ResolveKey(forged)
		assert.False(t, ok, "%q must not resolve", forged)
	}
}

// Every invalid principal binding fails the build, in every mode: an
// unresolved or ambiguous credential is never skipped, so its holder is never
// served as the shared key or as someone else.
func TestBuildIdentityRegistry_ConsumerCredentialsFailClosed(t *testing.T) {
	const admin = "admin-key-value"
	cases := []struct {
		name    string
		secrets map[string]string
		agents  []LoadedAgent
		wantErr string
	}{
		{
			"secret missing from the vault",
			map[string]string{"k-uc": "s"},
			[]LoadedAgent{{Name: "uc", KeySecretName: "k-uc", ConsumerCredentials: []ConsumerCredential{consumerCred("k-gone", "alice", "human")}}},
			`principal "alice"`,
		},
		{
			"same material as the shared key",
			map[string]string{"k-uc": "same", "k-a": "same"},
			[]LoadedAgent{{Name: "uc", KeySecretName: "k-uc", ConsumerCredentials: []ConsumerCredential{consumerCred("k-a", "alice", "human")}}},
			"same",
		},
		{
			"same material as the admin key",
			map[string]string{"k-uc": "s", "k-a": admin},
			[]LoadedAgent{{Name: "uc", KeySecretName: "k-uc", ConsumerCredentials: []ConsumerCredential{consumerCred("k-a", "alice", "human")}}},
			"TALON_ADMIN_KEY",
		},
		{
			"two principals, one key value",
			map[string]string{"k-uc": "s", "k-a": "dup", "k-b": "dup"},
			[]LoadedAgent{{Name: "uc", KeySecretName: "k-uc", ConsumerCredentials: []ConsumerCredential{consumerCred("k-a", "alice", "human"), consumerCred("k-b", "bob", "human")}}},
			"same",
		},
		{
			"one secret bound in two use cases",
			map[string]string{"k-1": "s1", "k-2": "s2", "k-a": "a"},
			[]LoadedAgent{
				{Name: "uc1", KeySecretName: "k-1", ConsumerCredentials: []ConsumerCredential{consumerCred("k-a", "alice", "human")}},
				{Name: "uc2", KeySecretName: "k-2", ConsumerCredentials: []ConsumerCredential{consumerCred("k-a", "alice", "human")}},
			},
			"bound twice",
		},
		{
			"use case without a shared key",
			map[string]string{"k-a": "a"},
			[]LoadedAgent{{Name: "uc", ConsumerCredentials: []ConsumerCredential{consumerCred("k-a", "alice", "human")}}},
			"agent.key.secret_name",
		},
		{
			"unknown principal type",
			map[string]string{"k-uc": "s", "k-a": "a"},
			[]LoadedAgent{{Name: "uc", KeySecretName: "k-uc", ConsumerCredentials: []ConsumerCredential{consumerCred("k-a", "alice", "admin")}}},
			"human or service",
		},
		{
			"no principal id",
			map[string]string{"k-uc": "s", "k-a": "a"},
			[]LoadedAgent{{Name: "uc", KeySecretName: "k-uc", ConsumerCredentials: []ConsumerCredential{consumerCred("k-a", "", "human")}}},
			"principal id",
		},
	}
	for _, tc := range cases {
		for _, allowUnkeyed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/allow_unkeyed=%v", tc.name, allowUnkeyed), func(t *testing.T) {
				vault := newTestVault(t)
				for name, value := range tc.secrets {
					setSecret(t, vault, name, value)
				}
				for i := range tc.agents {
					tc.agents[i].Path = tc.agents[i].Name + "/agent.talon.yaml"
				}
				_, err := BuildIdentityRegistryWith(context.Background(), tc.agents, vault, admin, BuildOptions{AllowUnkeyed: allowUnkeyed})
				require.ErrorContains(t, err, tc.wantErr)
			})
		}
	}
}

// Prior-key reuse (D73). Through a vault outage an UNCHANGED binding keeps
// serving; a binding the previous active generation did not hold, or held
// for another principal or use case, is never satisfied from memory.
func TestBuildIdentityRegistry_ConsumerCredentialReuse(t *testing.T) {
	ctx := context.Background()
	agent := func(name string, creds ...ConsumerCredential) LoadedAgent {
		return LoadedAgent{Path: name + "/agent.talon.yaml", Name: name, KeySecretName: "k-" + name, Enabled: boolPtr(true), ConsumerCredentials: creds}
	}
	seed := func(t *testing.T) *secrets.SecretStore {
		vault := newTestVault(t)
		for name, value := range map[string]string{"k-uc": "key-shared", "k-other": "key-other", "k-alice": "key-alice", "k-bob": "key-bob"} {
			setSecret(t, vault, name, value)
		}
		return vault
	}
	alice, bob := consumerCred("k-alice", "alice", "human"), consumerCred("k-bob", "bob", "human")

	t.Run("unchanged binding survives a vault outage", func(t *testing.T) {
		vault := seed(t)
		gen1, err := BuildIdentityRegistry(ctx, []LoadedAgent{agent("uc", alice, bob)}, vault, "")
		require.NoError(t, err)
		require.NoError(t, vault.Close())
		gen2, err := BuildIdentityRegistryWith(ctx, []LoadedAgent{agent("uc", alice, bob)}, vault, "", BuildOptions{PriorKeys: gen1.PriorKeys()})
		require.NoError(t, err)
		id, ok := gen2.ResolveKey("key-alice")
		require.True(t, ok)
		assert.Equal(t, "alice", id.Consumer.PrincipalID)
	})

	t.Run("revocation removes the key; it cannot come back by reuse", func(t *testing.T) {
		vault := seed(t)
		gen1, err := BuildIdentityRegistry(ctx, []LoadedAgent{agent("uc", alice, bob)}, vault, "")
		require.NoError(t, err)
		// Activation without alice's credential: revoked.
		gen2, err := BuildIdentityRegistryWith(ctx, []LoadedAgent{agent("uc", bob)}, vault, "", BuildOptions{PriorKeys: gen1.PriorKeys()})
		require.NoError(t, err)
		_, ok := gen2.ResolveKey("key-alice")
		require.False(t, ok, "a credential removed by an activated generation no longer authenticates")
		shared, ok := gen2.ResolveKey("key-shared")
		require.True(t, ok)
		assert.Nil(t, shared.Consumer, "and its holder is not served as the shared key either: the shared key is a different secret")
		bobID, ok := gen2.ResolveKey("key-bob")
		require.True(t, ok, "unaffected credentials keep working")
		assert.Equal(t, "bob", bobID.Consumer.PrincipalID)
		// The binding returns while the vault is down: gen2 never held it, so
		// nothing in memory can satisfy it.
		require.NoError(t, vault.Close())
		_, err = BuildIdentityRegistryWith(ctx, []LoadedAgent{agent("uc", alice, bob)}, vault, "", BuildOptions{PriorKeys: gen2.PriorKeys()})
		require.Error(t, err, "a revoked credential must not be resurrected from a prior key")
	})

	t.Run("a secret moved to another principal needs a fresh vault read", func(t *testing.T) {
		vault := seed(t)
		gen1, err := BuildIdentityRegistry(ctx, []LoadedAgent{agent("uc", alice)}, vault, "")
		require.NoError(t, err)
		require.NoError(t, vault.Close())
		_, err = BuildIdentityRegistryWith(ctx, []LoadedAgent{agent("uc", consumerCred("k-alice", "bob", "human"))}, vault, "", BuildOptions{PriorKeys: gen1.PriorKeys()})
		require.Error(t, err, "prior-key reuse must not bind an existing secret to a different principal")
	})

	t.Run("a secret moved to another use case needs a fresh vault read", func(t *testing.T) {
		vault := seed(t)
		gen1, err := BuildIdentityRegistry(ctx, []LoadedAgent{agent("uc", alice), agent("other")}, vault, "")
		require.NoError(t, err)
		require.NoError(t, vault.Close())
		_, err = BuildIdentityRegistryWith(ctx, []LoadedAgent{agent("uc"), agent("other", alice)}, vault, "", BuildOptions{PriorKeys: gen1.PriorKeys()})
		require.Error(t, err, "prior-key reuse must not bind an existing secret to a different use case")
	})

	t.Run("rotation keeps the principal and retires the old value", func(t *testing.T) {
		vault := seed(t)
		gen1, err := BuildIdentityRegistry(ctx, []LoadedAgent{agent("uc", alice)}, vault, "")
		require.NoError(t, err)
		setSecret(t, vault, "k-alice", "key-alice-rotated")
		gen2, err := BuildIdentityRegistryWith(ctx, []LoadedAgent{agent("uc", alice)}, vault, "", BuildOptions{PriorKeys: gen1.PriorKeys()})
		require.NoError(t, err)
		id, ok := gen2.ResolveKey("key-alice-rotated")
		require.True(t, ok)
		assert.Equal(t, "alice", id.Consumer.PrincipalID, "rotation preserves the stable principal identity")
		_, ok = gen2.ResolveKey("key-alice")
		assert.False(t, ok, "the previous value stops authenticating on activation")
	})
}
