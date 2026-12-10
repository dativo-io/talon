package agentcatalog

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/secrets"
)

// principalsSource is a valid two-use-case set (support in the default
// tenant, billing in tenant acme) plus a mapping file with the given body.
func principalsSource(t *testing.T, mapping string) Source {
	t.Helper()
	dir := t.TempDir()
	writeAgentFile(t, dir, "support", "support", "support-key")
	writeRawFile(t, dir, "billing", AgentConfigFilename, "agent:\n  name: billing\n  version: \"1.0.0\"\n  tenant_id: acme\n  key:\n    secret_name: billing-key\npolicies:\n  cost_limits:\n    daily: 10\n")
	writeAgentFile(t, dir, "native", "native", "") // no traffic key
	path := filepath.Join(t.TempDir(), "principals.yaml")
	require.NoError(t, os.WriteFile(path, []byte(mapping), 0o600))
	return Source{Dir: dir, Principals: path}
}

// The mapping binds credentials to principals per use case; a principal may
// hold several credentials and consume several use cases of its tenant.
func TestSourceScan_PrincipalsFile(t *testing.T) {
	src := principalsSource(t, `principals:
  - id: p-alice
    type: human
    department: Finance
    team: AP Automation
    credentials:
      - use_case: support
        secret_name: support-alice
      - use_case: support
        secret_name: support-alice-laptop
  - id: svc-batch
    type: service
    credentials:
      - use_case: support
        secret_name: support-batch
  - id: p-carol
    tenant_id: acme
    type: human
    credentials:
      - use_case: billing
        secret_name: billing-carol
  - id: p-gone
    retired: true
`)
	scan, err := src.Scan(context.Background())
	require.NoError(t, err)
	require.Empty(t, scan.Issues)
	assert.Equal(t, []Principal{
		{ID: "p-alice", TenantID: "default", Type: "human"},
		{ID: "svc-batch", TenantID: "default", Type: "service"},
		{ID: "p-carol", TenantID: "acme", Type: "human"},
		{ID: "p-gone", TenantID: "default", Retired: true},
	}, scan.Principals)

	byName := map[string][]string{}
	for _, a := range scan.LoadedAgents() {
		for _, c := range a.ConsumerCredentials {
			byName[a.Name] = append(byName[a.Name], c.SecretName+"="+c.Consumer.PrincipalID+"/"+c.Consumer.PrincipalType+"/"+c.Consumer.Department+"/"+c.Consumer.Team)
		}
	}
	assert.Equal(t, map[string][]string{
		"support": {"support-alice=p-alice/human/Finance/AP Automation", "support-alice-laptop=p-alice/human/Finance/AP Automation", "support-batch=svc-batch/service//"},
		"billing": {"billing-carol=p-carol/human//"},
	}, byName)
}

// An invalid mapping rejects the scan like an invalid agent file: nothing of
// it is used, and the issue names the file.
func TestSourceScan_PrincipalsFileRejected(t *testing.T) {
	entry := func(body string) string { return "principals:\n" + body }
	cases := []struct{ name, mapping, want string }{
		{"email address as id", entry("  - id: alice@example.com\n    type: human\n"), "opaque identifier"},
		{"display name as id", entry("  - id: Alice Smith\n    type: human\n"), "opaque identifier"},
		{"missing id", entry("  - type: human\n"), "opaque identifier"},
		{"duplicate id in one tenant", entry("  - id: p-a\n    type: human\n  - id: p-a\n    type: service\n"), "defined twice"},
		{"missing type", entry("  - id: p-a\n"), "type is required"},
		{"unknown type", entry("  - id: p-a\n    type: admin\n"), "human or service"},
		{"hierarchical department", entry("  - id: p-a\n    type: human\n    department: finance/emea\n"), "one flat identifier"},
		{"unknown use case", entry("  - id: p-a\n    type: human\n    credentials:\n      - use_case: nope\n        secret_name: k\n"), "not a loaded AI use case"},
		{"use case of another tenant", entry("  - id: p-a\n    type: human\n    credentials:\n      - use_case: billing\n        secret_name: k\n"), "of its own tenant only"},
		{"use case without a traffic key", entry("  - id: p-a\n    type: human\n    credentials:\n      - use_case: native\n        secret_name: k\n"), "agent.key.secret_name"},
		{"one secret, two principals", entry("  - id: p-a\n    type: human\n    credentials:\n      - use_case: support\n        secret_name: k\n  - id: p-b\n    type: human\n    credentials:\n      - use_case: support\n        secret_name: k\n"), "one secret is one credential"},
		{"credential without a secret", entry("  - id: p-a\n    type: human\n    credentials:\n      - use_case: support\n"), "use_case and secret_name are required"},
		{"retired entry with credentials", entry("  - id: p-a\n    retired: true\n    credentials:\n      - use_case: support\n        secret_name: k\n"), "authenticates nothing"},
		{"unknown field", entry("  - id: p-a\n    type: human\n    email: a@example.com\n"), "field email not found"},
		{"key material instead of a secret name field", entry("  - id: p-a\n    type: human\n    credentials:\n      - use_case: support\n        key: tk-raw\n"), "field key not found"},
		{"not YAML", "principals: [", "parsing"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := principalsSource(t, tc.mapping)
			scan, err := src.Scan(context.Background())
			require.ErrorContains(t, err, tc.want)
			require.NotNil(t, scan)
			require.Len(t, scan.Issues, 1)
			assert.Equal(t, src.Principals, scan.Issues[0].Path)
			assert.Empty(t, scan.Principals)
			for _, a := range scan.LoadedAgents() {
				assert.Empty(t, a.ConsumerCredentials, "nothing of a rejected mapping is bound")
			}
		})
	}

	t.Run("configured file is missing", func(t *testing.T) {
		src := principalsSource(t, "principals: []\n")
		require.NoError(t, os.Remove(src.Principals))
		_, err := src.Scan(context.Background())
		require.ErrorContains(t, err, "principals_file")
	})
}

// No mapping configured is the unchanged generation: the same digest as
// before the feature. With one, its bytes are part of the generation, and
// the cheap tick digest equals the scan digest.
func TestSource_PrincipalsFileDigest(t *testing.T) {
	ctx := context.Background()
	src := principalsSource(t, "principals: []\n")
	without := Source{Dir: src.Dir}

	legacy, err := DiscoverAgents(ctx, src.Dir)
	require.NoError(t, err)
	plain, err := without.Scan(ctx)
	require.NoError(t, err)
	assert.Equal(t, legacy.Digest, plain.Digest, "no principals_file: the generation digest is unchanged")

	with, err := src.Scan(ctx)
	require.NoError(t, err)
	assert.NotEqual(t, plain.Digest, with.Digest, "the mapping is part of the generation")
	tick, err := src.Digest(ctx)
	require.NoError(t, err)
	assert.Equal(t, with.Digest, tick, "the reload tick sees exactly what a scan would")

	require.NoError(t, os.WriteFile(src.Principals, []byte("principals:\n  - id: p-a\n    type: human\n"), 0o600))
	edited, err := src.Digest(ctx)
	require.NoError(t, err)
	assert.NotEqual(t, tick, edited, "an edit of the mapping changes the generation")

	// An invalid mapping still has a digest, so its fix is seen as a change.
	require.NoError(t, os.WriteFile(src.Principals, []byte("principals: ["), 0o600))
	broken, _ := src.Scan(ctx)
	require.NotNil(t, broken)
	brokenTick, err := src.Digest(ctx)
	require.NoError(t, err)
	assert.Equal(t, broken.Digest, brokenTick)
	assert.NotEqual(t, edited, brokenTick)
}

// ---- reload: activation, revocation, rejection (D66, D72, D73) ------------

type principalsFixture struct {
	*reloadFixture
	path string
}

// newPrincipalsFixture is the reload fixture (use case "support", shared key
// tk-support) served through a Source that names a mapping file. The boot
// generation has no mapping yet.
func newPrincipalsFixture(t testing.TB) *principalsFixture {
	t.Helper()
	f := newReloadFixture(t, true)
	p := &principalsFixture{reloadFixture: f, path: filepath.Join(t.TempDir(), "principals.yaml")}
	for name, value := range map[string]string{"alice-key": "tk-alice", "alice-key-2": "tk-alice-2", "bob-key": "tk-bob"} {
		require.NoError(t, f.vault.Set(context.Background(), name, []byte(value), secrets.ACL{}))
	}
	f.source = &countingSource{ScanSource: Source{Dir: f.agentsDir, Principals: p.path}}
	f.reloader = NewReloader(ReloadConfig{
		Source: f.source, Deps: BundleDeps{}, Vault: f.vault, Holder: f.holder, Evidence: f.evStore, RequireNonEmpty: true,
	})
	return p
}

func (p *principalsFixture) write(t testing.TB, mapping string) {
	t.Helper()
	require.NoError(t, os.WriteFile(p.path, []byte(mapping), 0o600))
}

// principal resolves a presented key on the ACTIVE generation: the principal
// id ("" for the shared key) and whether the key authenticates at all.
func (p *principalsFixture) principal(key string) (string, bool) {
	id, ok := p.holder.Current().Registry.ResolveKey(key)
	if !ok {
		return "", false
	}
	return id.Consumer.OwnerID(), true
}

const (
	mapAliceBob = `principals:
  - id: p-alice
    type: human
    department: finance
    credentials:
      - {use_case: support, secret_name: alice-key}
  - id: p-bob
    type: human
    credentials:
      - {use_case: support, secret_name: bob-key}
`
	mapBobOnly = `principals:
  - id: p-alice
    type: human
    department: finance
  - id: p-bob
    type: human
    credentials:
      - {use_case: support, secret_name: bob-key}
`
)

func TestReloader_PrincipalsActivateHot(t *testing.T) {
	ctx := context.Background()
	p := newPrincipalsFixture(t)
	p.write(t, mapAliceBob)
	require.Equal(t, ReloadActivated, p.reloader.ReloadOnce(ctx))

	who, ok := p.principal("tk-alice")
	require.True(t, ok)
	assert.Equal(t, "p-alice", who)
	who, ok = p.principal("tk-support")
	require.True(t, ok, "the shared use-case key stays valid")
	assert.Empty(t, who, "and establishes no consumer")
	assert.Len(t, p.holder.Current().Principals, 2)

	rows := p.reloadRows(t)
	require.Len(t, rows, 1)
	assert.True(t, rows[0].PolicyDecision.Allowed)
	assert.True(t, p.evStore.VerifyRecord(&rows[0]))
	assert.Equal(t, ReloadUnchanged, p.reloader.ReloadOnce(ctx), "an unchanged mapping costs nothing")

	// A department transfer is an ordinary activation: later requests carry
	// the new value, the principal id is the same.
	p.write(t, `principals:
  - id: p-alice
    type: human
    department: treasury
    credentials:
      - {use_case: support, secret_name: alice-key}
  - id: p-bob
    type: human
    credentials:
      - {use_case: support, secret_name: bob-key}
`)
	require.Equal(t, ReloadActivated, p.reloader.ReloadOnce(ctx))
	id, ok := p.holder.Current().Registry.ResolveKey("tk-alice")
	require.True(t, ok)
	assert.Equal(t, "p-alice", id.Consumer.PrincipalID)
	assert.Equal(t, "treasury", id.Consumer.Department)
}

// Revocation takes effect when the generation without the credential
// activates; a rejected reload revokes nothing and says so.
func TestReloader_PrincipalRevocationAndRejectedReload(t *testing.T) {
	ctx := context.Background()
	p := newPrincipalsFixture(t)
	p.write(t, mapAliceBob)
	require.Equal(t, ReloadActivated, p.reloader.ReloadOnce(ctx))

	// A rejected edit: alice's credential is gone from the FILE, but the file
	// is invalid, so nothing activates and her key still authenticates.
	p.write(t, `principals:
  - id: p-bob
    type: human
    credentials:
      - {use_case: no-such-use-case, secret_name: bob-key}
`)
	require.Equal(t, ReloadRejected, p.reloader.ReloadOnce(ctx))
	_, ok := p.principal("tk-alice")
	assert.True(t, ok, "a failed activation is not a revocation: last-known-good keeps serving")
	st := p.reloader.State()
	require.True(t, st.Rejected, "and the rejection is visible")
	require.NotEmpty(t, st.Issues)
	assert.Contains(t, st.Issues[0].Reason, "principals_file")

	// The valid edit activates: revoked.
	p.write(t, mapBobOnly)
	require.Equal(t, ReloadActivated, p.reloader.ReloadOnce(ctx))
	_, ok = p.principal("tk-alice")
	assert.False(t, ok, "a credential removed by an activated generation stops authenticating")
	who, ok := p.principal("tk-bob")
	require.True(t, ok, "unaffected credentials keep working")
	assert.Equal(t, "p-bob", who)
	assert.False(t, p.reloader.State().Rejected)

	// Re-granting while the vault is down is rejected: the active generation
	// holds no key for alice, and none is taken from an earlier one.
	require.NoError(t, p.vault.Close())
	p.write(t, mapAliceBob)
	require.Equal(t, ReloadRejected, p.reloader.ReloadOnce(ctx))
	_, ok = p.principal("tk-alice")
	assert.False(t, ok, "a revoked credential is not resurrected through prior-key reuse")
	_, ok = p.principal("tk-bob")
	assert.True(t, ok)
}

// Each kind of mapping the registry (not the file validation) refuses also
// rejects the generation and leaves the active one serving.
func TestReloader_PrincipalRegistryRejections(t *testing.T) {
	ctx := context.Background()
	cases := []struct{ name, secret, value string }{
		{"secret not in the vault", "never-minted", ""},
		{"same key value as the shared key", "dup-of-shared", "tk-support"},
		{"same key value as another principal", "dup-of-bob", "tk-bob"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := newPrincipalsFixture(t)
			p.write(t, mapAliceBob)
			require.Equal(t, ReloadActivated, p.reloader.ReloadOnce(ctx))
			if tc.value != "" {
				require.NoError(t, p.vault.Set(ctx, tc.secret, []byte(tc.value), secrets.ACL{}))
			}
			p.write(t, mapAliceBob+"  - id: p-carol\n    type: human\n    credentials:\n      - {use_case: support, secret_name: "+tc.secret+"}\n")
			require.Equal(t, ReloadRejected, p.reloader.ReloadOnce(ctx))
			who, ok := p.principal("tk-alice")
			require.True(t, ok)
			assert.Equal(t, "p-alice", who)
			who, ok = p.principal("tk-support")
			require.True(t, ok)
			assert.Empty(t, who, "the shared key was not re-bound to a principal")
			assert.True(t, p.reloader.State().Rejected)
		})
	}
}

// A vault outage does not stop an unchanged mapping from re-activating, and
// does not stop a revocation.
func TestReloader_PrincipalsThroughVaultOutage(t *testing.T) {
	ctx := context.Background()
	p := newPrincipalsFixture(t)
	p.write(t, mapAliceBob)
	require.Equal(t, ReloadActivated, p.reloader.ReloadOnce(ctx))
	require.NoError(t, p.vault.Close())

	// An unrelated edit (the use case's version): bindings unchanged, reused.
	p.writeAgentVersion(t, "support", "support-key", true, "1.0.1")
	require.Equal(t, ReloadActivated, p.reloader.ReloadOnce(ctx))
	who, ok := p.principal("tk-alice")
	require.True(t, ok)
	assert.Equal(t, "p-alice", who)

	// Revoking needs no vault.
	p.write(t, mapBobOnly)
	require.Equal(t, ReloadActivated, p.reloader.ReloadOnce(ctx))
	_, ok = p.principal("tk-alice")
	assert.False(t, ok)

	// Moving bob's secret to alice needs one: rejected, bob keeps his key.
	p.write(t, `principals:
  - id: p-alice
    type: human
    credentials:
      - {use_case: support, secret_name: bob-key}
  - id: p-bob
    type: human
`)
	require.Equal(t, ReloadRejected, p.reloader.ReloadOnce(ctx))
	who, ok = p.principal("tk-bob")
	require.True(t, ok)
	assert.Equal(t, "p-bob", who, "prior-key reuse never binds a secret to a different principal")
}

// Rotation: a second credential for the same principal, then the first one
// removed. The principal id is the same throughout.
func TestReloader_PrincipalCredentialRotation(t *testing.T) {
	ctx := context.Background()
	p := newPrincipalsFixture(t)
	p.write(t, mapAliceBob)
	require.Equal(t, ReloadActivated, p.reloader.ReloadOnce(ctx))

	both := `principals:
  - id: p-alice
    type: human
    credentials:
      - {use_case: support, secret_name: alice-key}
      - {use_case: support, secret_name: alice-key-2}
`
	p.write(t, both)
	require.Equal(t, ReloadActivated, p.reloader.ReloadOnce(ctx))
	for _, key := range []string{"tk-alice", "tk-alice-2"} {
		who, ok := p.principal(key)
		require.True(t, ok, key)
		assert.Equal(t, "p-alice", who, key)
	}
	_, ok := p.principal("tk-bob")
	assert.False(t, ok, "bob's entry was removed with the same activation")

	p.write(t, `principals:
  - id: p-alice
    type: human
    credentials:
      - {use_case: support, secret_name: alice-key-2}
`)
	require.Equal(t, ReloadActivated, p.reloader.ReloadOnce(ctx))
	_, ok = p.principal("tk-alice")
	assert.False(t, ok, "the rotated-out credential stops authenticating")
	who, ok := p.principal("tk-alice-2")
	require.True(t, ok)
	assert.Equal(t, "p-alice", who)
}

// Tombstones and type stability (D72): what the active configuration can
// detect as a reassigned id is refused.
func TestReloader_PrincipalContinuity(t *testing.T) {
	ctx := context.Background()
	p := newPrincipalsFixture(t)
	p.write(t, mapAliceBob)
	require.Equal(t, ReloadActivated, p.reloader.ReloadOnce(ctx))

	// alice changes type: refused.
	p.write(t, `principals:
  - id: p-alice
    type: service
    credentials:
      - {use_case: support, secret_name: alice-key}
`)
	require.Equal(t, ReloadRejected, p.reloader.ReloadOnce(ctx))
	require.Contains(t, p.reloader.State().RejectedCauses[0], "changes type")
	who, _ := p.principal("tk-alice")
	assert.Equal(t, "p-alice", who)

	// alice is retired: her credential is gone, her id stays reserved.
	retired := "principals:\n  - id: p-alice\n    retired: true\n"
	p.write(t, retired)
	require.Equal(t, ReloadActivated, p.reloader.ReloadOnce(ctx))
	_, ok := p.principal("tk-alice")
	assert.False(t, ok)

	// The id comes back for someone else: refused while the tombstone is active.
	p.write(t, `principals:
  - id: p-alice
    type: human
    credentials:
      - {use_case: support, secret_name: bob-key}
`)
	require.Equal(t, ReloadRejected, p.reloader.ReloadOnce(ctx))
	require.Contains(t, p.reloader.State().RejectedCauses[0], "retired")
	_, ok = p.principal("tk-bob")
	assert.False(t, ok, "nothing of the refused reassignment is served")

	// A new id for the new consumer activates.
	p.write(t, retired+"  - id: p-alice-2\n    type: human\n    credentials:\n      - {use_case: support, secret_name: bob-key}\n")
	require.Equal(t, ReloadActivated, p.reloader.ReloadOnce(ctx))
	who, ok = p.principal("tk-bob")
	require.True(t, ok)
	assert.Equal(t, "p-alice-2", who)
}

// BenchmarkPrincipalsActivation qualifies a large mapping (#644): what an
// operator waits for when an edit — a transfer, a new or a revoked
// credential — activates, and what an unchanged reload tick costs. Every
// activation reads each bound credential from the vault again (an audited
// read), so the time is linear in the number of credentials.
func BenchmarkPrincipalsActivation(b *testing.B) {
	ctx := context.Background()
	const perPrincipal = 5
	for _, principals := range []int{100, 1000} {
		p := newPrincipalsFixture(b)
		mapping := func(firstDepartment string) string {
			var m strings.Builder
			m.WriteString("principals:\n")
			for i := 0; i < principals; i++ {
				department := fmt.Sprintf("dept-%02d", i%40)
				if i == 0 {
					department = firstDepartment
				}
				fmt.Fprintf(&m, "  - id: p-%04d\n    type: human\n    department: %s\n    credentials:\n", i, department)
				for j := 0; j < perPrincipal; j++ {
					fmt.Fprintf(&m, "      - {use_case: support, secret_name: scale-%04d-%d}\n", i, j)
				}
			}
			return m.String()
		}
		for i := 0; i < principals; i++ {
			for j := 0; j < perPrincipal; j++ {
				require.NoError(b, p.vault.Set(ctx, fmt.Sprintf("scale-%04d-%d", i, j), []byte(fmt.Sprintf("tk-scale-%04d-%d", i, j)), secrets.ACL{}))
			}
		}
		p.write(b, mapping("dept-00"))
		require.Equal(b, ReloadActivated, p.reloader.ReloadOnce(ctx))
		require.Len(b, p.holder.Current().Principals, principals)
		who, ok := p.principal(fmt.Sprintf("tk-scale-%04d-%d", principals-1, perPrincipal-1))
		require.True(b, ok)
		require.Equal(b, fmt.Sprintf("p-%04d", principals-1), who)

		size := fmt.Sprintf("%dx%d", principals, perPrincipal)
		b.Run("edit/"+size, func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				p.write(b, mapping(fmt.Sprintf("moved-%d-%d", b.N, i)))
				require.Equal(b, ReloadActivated, p.reloader.ReloadOnce(ctx))
			}
		})
		b.Run("unchanged_tick/"+size, func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				require.Equal(b, ReloadUnchanged, p.reloader.ReloadOnce(ctx))
			}
		})
	}
}
