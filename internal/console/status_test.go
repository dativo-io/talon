package console

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/agentbridge"
	"github.com/dativo-io/talon/internal/effective"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/fleet"
	"github.com/dativo-io/talon/internal/fleetview"
	"github.com/dativo-io/talon/internal/gateway"
	"github.com/dativo-io/talon/internal/runtimestatus"
	"github.com/dativo-io/talon/internal/secrets"
	"github.com/dativo-io/talon/internal/session"
)

// statusFixture is an installation for the use-case status (#575): a
// gateway config that enables one provider and two use cases without a key,
// support-bot (daily cap 1) and fresh-bot. The clock is fixed, so every
// budget window is known.
type statusFixture struct {
	dir, agents, gw string
	writer          *evidence.Store
	now             time.Time
	svc             *Service
}

func newStatusFixture(t testing.TB) *statusFixture {
	t.Helper()
	dir := t.TempDir()
	f := &statusFixture{dir: dir, agents: filepath.Join(dir, "agents"), gw: filepath.Join(dir, "talon.config.yaml"), now: time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)}
	f.writeAgent(t, "support-bot", "policies:\n  cost_limits:\n    daily: 1\n    monthly: 100\n")
	f.writeAgent(t, "fresh-bot", "policies:\n  cost_limits:\n    monthly: 50\n")
	require.NoError(t, os.WriteFile(f.gw, []byte("gateway:\n  enabled: true\n  providers:\n    openai:\n      enabled: true\n      base_url: \"https://api.openai.com\"\n      secret_name: openai-api-key\n"), 0o600))
	dbPath := filepath.Join(dir, "evidence.db")
	writer, err := evidence.NewStore(dbPath, testKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = writer.Close() })
	sw, err := session.NewStore(dbPath)
	require.NoError(t, err)
	require.NoError(t, sw.Close())
	f.writer = writer
	ro, err := evidence.OpenReadOnly(dbPath, testKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ro.Close() })
	ss, err := session.OpenReadOnly(dbPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ss.Close() })
	clock := func() time.Time { return f.now }
	fleetSrc := OfflineFleetSource(f.agents, "", f.gw, "USD", ro, ss, clock)
	f.svc, err = New(Config{
		Evidence: ro, Sessions: ss, StorePath: dbPath, Currency: "USD", Fleet: fleetSrc, Budgets: FleetCapsBudgets{Fleet: fleetSrc},
		ConfigSources: ConfigSources{AgentsDir: f.agents, GatewayConfig: f.gw},
		DataDir:       dir, InstallationFingerprint: runtimestatus.Fingerprint(testKey), Version: "test", Now: clock,
	})
	require.NoError(t, err)
	return f
}

func (f *statusFixture) writeAgent(t testing.TB, name, body string) {
	t.Helper()
	d := filepath.Join(f.agents, name)
	require.NoError(t, os.MkdirAll(d, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(d, "agent.talon.yaml"), []byte("agent:\n  name: "+name+"\n  version: \"1.0.0\"\n"+body), 0o600))
}

// digests are what the current files compile to for a use case, computed
// with the scanner and the gateway's resolver directly: the agent policy
// digest and the effective digest toward openai.
func (f *statusFixture) digests(t testing.TB, name string) (agent, eff string) {
	t.Helper()
	scan, err := fleetview.Scan(context.Background(), f.agents, "")
	require.NoError(t, err)
	gw, err := gateway.LoadGatewayConfig(f.gw)
	require.NoError(t, err)
	for _, a := range scan.Agents {
		if a.Name == name {
			override := agentbridge.LoadedAgentFromPolicy(a.Policy, a.Path).Override
			return a.PolicyDigest, gateway.EffectivePolicyDigest(gw.OrganizationPolicy, gw.Providers["openai"], override)
		}
	}
	t.Fatalf("no agent %s", name)
	return "", ""
}

// gatewayRuns writes the runtime record of a running `talon serve
// --gateway` that loaded the current files of the named use cases.
func (f *statusFixture) gatewayRuns(t testing.TB, names ...string) {
	t.Helper()
	rec := runtimestatus.Record{
		InstanceID: "gw1", Installation: runtimestatus.Installation{KeyFingerprint: runtimestatus.Fingerprint(testKey)}, Roles: []string{runtimestatus.RoleGateway},
		Version: "v-test", StartedAt: f.now.Add(-time.Hour), WrittenAt: f.now.Add(-2 * time.Second), State: runtimestatus.StateRunning, Sequence: 1,
		GatewayConfig: &runtimestatus.ConfigRef{Path: f.gw, Digest: fileDigest(f.gw)},
		Catalog:       &runtimestatus.Catalog{ActiveGeneration: "g1", ActivatedAt: f.now.Add(-time.Hour)},
	}
	for _, n := range names {
		d, _ := f.digests(t, n)
		rec.Catalog.Agents = append(rec.Catalog.Agents, runtimestatus.Agent{Name: n, TenantID: "default", Enabled: true, PolicyDigest: d})
	}
	putRuntime(t, f.dir, rec)
}

// request writes the record an authenticated LLM gateway request of the use
// case leaves, evaluated under the current files when current is true.
func (f *statusFixture) request(t testing.TB, id, name string, ago time.Duration, cost float64, current bool) {
	t.Helper()
	ev := &evidence.Evidence{
		ID: id, CorrelationID: "c-" + id, TenantID: "default", AgentID: name, InvocationType: "gateway", Timestamp: f.now.Add(-ago),
		PolicyDecision:  evidence.PolicyDecision{Allowed: true, Action: "allow"},
		Execution:       evidence.Execution{ModelUsed: "gpt-4o-mini", Cost: cost, Currency: "USD", PricingKnown: cost > 0},
		RoutingDecision: &evidence.RoutingDecision{SelectedProvider: "openai"},
	}
	if current {
		agent, eff := f.digests(t, name)
		ev.PolicyDecision.PolicyDigests = &evidence.PolicyDigests{Agent: agent, Effective: eff}
	}
	require.NoError(t, f.writer.Store(context.Background(), ev))
}

// statuses reads the list and each use case's page and returns the statuses
// by name, after checking that the page carries the list's item.
func (f *statusFixture) statuses(t *testing.T) (map[string]UseCaseStatus, UseCases) {
	t.Helper()
	ctx := context.Background()
	_, uc := f.svc.UseCases(ctx, "")
	require.NotNil(t, uc.Statuses, "the list carries the statuses")
	require.Len(t, uc.Statuses.Items, len(uc.Rows), "one status per row")
	out := map[string]UseCaseStatus{}
	for i, item := range uc.Statuses.Items {
		assert.Equal(t, uc.Rows[i].Name, item.Name, "in the rows' order")
		assert.Equal(t, uc.Rows[i].TenantID, item.TenantID)
		d, err := f.svc.UseCase(ctx, "", item.Name)
		require.NoError(t, err)
		require.NotNil(t, d.Statuses)
		require.Len(t, d.Statuses.Items, 1)
		assert.Equal(t, item, d.Statuses.Items[0], "the page shows the list's status for %s", item.Name)
		out[item.Name] = item
	}
	return out, uc
}

func rowOf(t *testing.T, uc UseCases, name string) fleet.AgentRow {
	t.Helper()
	for i := range uc.Rows {
		if uc.Rows[i].Name == name {
			return uc.Rows[i]
		}
	}
	t.Fatalf("no row %s", name)
	return fleet.AgentRow{}
}

// The three states an operator meets after registering an application, with
// a fleet row that reads healthy in every one of them: healthy fleet health
// is not "working". And verified traffic of the past does not read as a
// connection now.
func TestUseCaseStatus_NotActiveWaitingWorking(t *testing.T) {
	f := newStatusFixture(t)

	// Registered, nothing runs: not active.
	st, uc := f.statuses(t)
	assert.Equal(t, fleet.HealthHealthy, rowOf(t, uc, "fresh-bot").Health)
	s := st["fresh-bot"]
	assert.Equal(t, effective.StatusNotActive, s.Code)
	assert.Equal(t, "Not active", s.Headline)
	require.NotNil(t, s.Next)
	assert.Equal(t, effective.NextStartRuntime, s.Next.Code)
	assert.Contains(t, s.Next.Text, "No Talon process of this installation is running")
	require.NotNil(t, s.Reading)
	assert.Equal(t, effective.ReadingLoadUnknown, s.Reading.Code)
	assert.Equal(t, StateOK, uc.Statuses.Availability.State)

	// A gateway runs and loaded the file; no request yet: waiting.
	f.gatewayRuns(t, "fresh-bot", "support-bot")
	st, uc = f.statuses(t)
	assert.Equal(t, fleet.HealthHealthy, rowOf(t, uc, "fresh-bot").Health)
	s = st["fresh-bot"]
	assert.Equal(t, effective.StatusWaitingFirstRequest, s.Code)
	assert.Equal(t, "Waiting for its first request", s.Headline)
	assert.Equal(t, effective.NextSendRequest, s.Next.Code)
	assert.Contains(t, s.Next.Text, "<talon-url>/v1/proxy/openai/v1")
	assert.Equal(t, effective.ReadingLoadedNoTraffic, s.Reading.Code)

	// An authenticated request evaluated under the current files: working.
	f.request(t, "fb-1", "fresh-bot", time.Minute, 0.01, true)
	st, _ = f.statuses(t)
	s = st["fresh-bot"]
	assert.Equal(t, effective.StatusWorking, s.Code)
	assert.Equal(t, "Working", s.Headline)
	assert.Equal(t, effective.NextNone, s.Next.Code)
	assert.Contains(t, s.Next.Text, "Nothing to do")
	assert.Equal(t, effective.ReadingTrafficMatches, s.Reading.Code)
	assert.Nil(t, s.Also)

	// The gateway stops: the verified request is history, not a connection.
	stopped := f.now.Add(-30 * time.Second)
	putRuntime(t, f.dir, runtimestatus.Record{
		InstanceID: "gw1", Installation: runtimestatus.Installation{KeyFingerprint: runtimestatus.Fingerprint(testKey)}, Roles: []string{runtimestatus.RoleGateway},
		StartedAt: f.now.Add(-time.Hour), WrittenAt: stopped, StoppedAt: &stopped, State: runtimestatus.StateStopped, Sequence: 2,
	})
	st, uc = f.statuses(t)
	s = st["fresh-bot"]
	assert.Equal(t, effective.StatusNotActive, s.Code, "a request verified earlier says nothing about now")
	assert.Contains(t, s.Next.Text, "The newest request verified, but that was earlier.")
	assert.Equal(t, fleet.HealthHealthy, rowOf(t, uc, "fresh-bot").Health, "fleet health is not changed by the status")
}

// A BLOCKED fleet health leads over verified traffic, as in the CLI; a
// verification that needs attention says so whatever the fleet health; the
// list keeps fleet's order (blocked and needs-attention rows first) and its
// health and why, unchanged.
func TestUseCaseStatus_BlockedAndNeedsAttentionLead(t *testing.T) {
	f := newStatusFixture(t)
	f.gatewayRuns(t, "fresh-bot", "support-bot")
	// support-bot: verified traffic that spent its daily cap of 1.
	f.request(t, "sb-1", "support-bot", time.Minute, 1.5, true)
	// fresh-bot: traffic whose record does not carry the policy it was
	// evaluated under.
	f.request(t, "fb-1", "fresh-bot", time.Minute, 0.01, false)

	st, uc := f.statuses(t)
	require.Len(t, uc.Rows, 2)
	assert.Equal(t, "support-bot", uc.Rows[0].Name, "fleet's order: blocked first")
	sb := rowOf(t, uc, "support-bot")
	assert.Equal(t, fleet.HealthBlocked, sb.Health)
	assert.Contains(t, sb.Why, "daily budget exhausted")

	s := st["support-bot"]
	assert.Equal(t, effective.StatusBlocked, s.Code, "verified traffic does not make a use case that is refused every request 'Working'")
	assert.Equal(t, "Blocked", s.Headline)
	require.NotNil(t, s.Next)
	assert.Equal(t, effective.NextBlocked, s.Next.Code)
	assert.Contains(t, s.Next.Text, "New requests of this use case are refused: daily budget exhausted")
	assert.Equal(t, []string{"talon costs --agent support-bot"}, s.Next.Commands)
	assert.Nil(t, s.Also, "'nothing to do' is not repeated after a blocking condition")
	assert.Equal(t, effective.ReadingTrafficMatches, s.Reading.Code, "the verification itself is unchanged")

	s = st["fresh-bot"]
	assert.Equal(t, fleet.HealthHealthy, rowOf(t, uc, "fresh-bot").Health)
	assert.Equal(t, effective.StatusNeedsAttention, s.Code, "a healthy fleet row does not hide what the verification says")
	assert.Equal(t, effective.NextCheckPolicy, s.Next.Code)

	// Blocked with a verification step that is itself an action: stated after it.
	require.NoError(t, os.RemoveAll(filepath.Join(f.dir, runtimestatus.DirName)))
	st, _ = f.statuses(t)
	s = st["support-bot"]
	assert.Equal(t, effective.StatusBlocked, s.Code)
	require.NotNil(t, s.Also)
	assert.Equal(t, effective.NextStartRuntime, s.Also.Code)
}

// Unknown stays unknown: unreadable runtime records never read as working,
// a status that cannot be built is not determined (never a default), and a
// request that ends while the statuses are read leaves the section unavailable.
func TestUseCaseStatus_UnknownIsNeverWorking(t *testing.T) {
	f := newStatusFixture(t)
	f.request(t, "fb-1", "fresh-bot", time.Minute, 0.01, true)

	// The runtime directory exists but cannot be read.
	rd := filepath.Join(f.dir, runtimestatus.DirName)
	require.NoError(t, os.MkdirAll(rd, 0o750))
	require.NoError(t, os.Chmod(rd, 0o000))
	t.Cleanup(func() { _ = os.Chmod(rd, 0o750) })
	if _, err := os.ReadDir(rd); err == nil {
		t.Skip("running with privileges that read a mode-000 directory")
	}
	st, _ := f.statuses(t)
	s := st["fresh-bot"]
	assert.Equal(t, effective.StatusRuntimeNotConfirmed, s.Code, "verified traffic, but whether a process serves it now is not known")
	assert.Equal(t, "Runtime not confirmed", s.Headline)
	assert.Contains(t, s.Next.Text, "The newest request verified, but that was earlier.")
	assert.Equal(t, effective.StatusRuntimeNotConfirmed, st["support-bot"].Code, "no traffic and unreadable runtime records: not confirmed")
	require.NoError(t, os.Chmod(rd, 0o750))

	// A row whose report cannot be built: not in the scan the rows came from
	// (a file removed since), or not in the files at all.
	uc, scan := f.svc.useCasesAndScan(context.Background(), "")
	require.NotNil(t, scan, "the offline fleet source hands over the scan its rows came from")
	rows := append(append([]fleet.AgentRow{}, uc.Rows...), fleet.AgentRow{Name: "ghost", TenantID: "default", Health: fleet.HealthHealthy})
	got := f.svc.useCaseStatuses(context.Background(), rows, uc.Runtime, scan)
	require.Len(t, got.Items, 3)
	assert.NotEqual(t, effective.StatusNotDetermined, got.Items[0].Code)
	ghost := got.Items[2]
	assert.Equal(t, effective.StatusNotDetermined, ghost.Code)
	assert.Nil(t, ghost.Next)
	assert.Nil(t, ghost.Reading)
	assert.Contains(t, ghost.Error, "unknown AI use case")
	assert.Equal(t, StatePartial, got.Availability.State)
	assert.Equal(t, []string{"items.status"}, got.Availability.Unavailable)
	assert.Contains(t, got.Availability.Note, "ghost")

	// A request that ends while the statuses are read: the section is
	// unavailable, never a partial list read as complete.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got = f.svc.useCaseStatuses(ctx, uc.Rows, uc.Runtime, scan)
	assert.Equal(t, StateUnavailable, got.Availability.State)
	assert.Empty(t, got.Items)
}

// An old request is attributed as the CLI attributes it: runtime records are
// kept for a limited time, so for a request older than that the processes
// still on record are not all that can have served it. Here the key was
// replaced 20 days ago, the gateway has run for 10 days, and the newest
// request is 8 days old: which key it used is not established, so the use
// case needs attention, never "Working" (the console read it as working
// when its runtime view lacked the time it was read at).
func TestUseCaseStatus_OldTrafficIsAttributedAsTheCLIDoes(t *testing.T) {
	f := newStatusFixture(t)
	const secret, vaultKey = "fresh-bot-talon-key", "0123456789abcdef0123456789abcdef"
	f.writeAgent(t, "fresh-bot", "  key:\n    secret_name: "+secret+"\npolicies:\n  cost_limits:\n    monthly: 50\n")
	vault := filepath.Join(f.dir, "secrets.db")
	vs, err := secrets.NewSecretStore(vault, vaultKey)
	require.NoError(t, err)
	_, err = vs.Create(context.Background(), secret, []byte("first-key"), secrets.ACL{})
	require.NoError(t, err)
	require.NoError(t, vs.Set(context.Background(), secret, []byte("second-key"), secrets.ACL{}))
	require.NoError(t, vs.Close())
	db, err := sql.Open("sqlite3", vault)
	require.NoError(t, err)
	_, err = db.ExecContext(context.Background(), `UPDATE vault_meta SET value = ? WHERE key = 'value_versions_since'`, f.now.Add(-30*24*time.Hour).Format(time.RFC3339Nano))
	require.NoError(t, err)
	_, err = db.ExecContext(context.Background(), `UPDATE secret_value_versions SET written_at = ? WHERE name = ?`, f.now.Add(-20*24*time.Hour-time.Millisecond).Format("2006-01-02T15:04:05.000Z"), secret)
	require.NoError(t, err)
	require.NoError(t, db.Close())

	agentDigest, _ := f.digests(t, "fresh-bot")
	started := f.now.Add(-10 * 24 * time.Hour)
	putRuntime(t, f.dir, runtimestatus.Record{
		InstanceID: "gw1", Installation: runtimestatus.Installation{KeyFingerprint: runtimestatus.Fingerprint(testKey)}, Roles: []string{runtimestatus.RoleGateway},
		Version: "v-test", StartedAt: started, WrittenAt: f.now.Add(-2 * time.Second), State: runtimestatus.StateRunning, Sequence: 1,
		GatewayConfig: &runtimestatus.ConfigRef{Path: f.gw, Digest: fileDigest(f.gw)},
		Catalog:       &runtimestatus.Catalog{ActiveGeneration: "g1", ActivatedAt: started, Agents: []runtimestatus.Agent{{Name: "fresh-bot", TenantID: "default", Enabled: true, PolicyDigest: agentDigest}}},
	})
	f.request(t, "fb-old", "fresh-bot", 8*24*time.Hour, 0.01, true)

	st, uc := f.statuses(t)
	s := st["fresh-bot"]
	assert.Equal(t, effective.StatusNeedsAttention, s.Code)
	assert.Equal(t, effective.ReadingTrafficCredentialUnproven, s.Reading.Code)
	assert.Equal(t, effective.NextSendNewRequest, s.Next.Code)

	// The report the CLI builds (agents_view.go buildUseCaseReport: the
	// runtime view as the reader assesses it) says the same.
	view := runtimestatus.NewReader().Assess(f.dir, runtimestatus.Fingerprint(testKey), nil, f.now)
	r, err := effective.Build(context.Background(), effective.Inputs{
		AgentsDir: f.agents, GatewayConfig: f.gw, Name: "fresh-bot", Tenant: "default", Evidence: f.writer,
		Runtime: &view, RuntimeReadable: view.Err == "", SecretsDB: vault, Now: f.now,
	})
	require.NoError(t, err)
	assert.Equal(t, effective.StatusOf(func() *fleet.AgentRow { r := rowOf(t, uc, "fresh-bot"); return &r }(), r.Verification), s.Status)
}

// The Overview's embedded copy of the use-case rows carries no statuses:
// they are computed for the AI Use Cases list and page only.
func TestUseCaseStatus_OnlyOnTheListAndThePage(t *testing.T) {
	f := newStatusFixture(t)
	ov := f.svc.Overview(context.Background(), "")
	assert.Nil(t, ov.UseCases.Statuses)
	_, uc := f.svc.UseCases(context.Background(), "default")
	require.NotNil(t, uc.Statuses)
	assert.Len(t, uc.Statuses.Items, 2)
}

// Two tenants (#575 review): each status is that of its own (tenant, use
// case) row. A list scoped to one tenant carries that tenant's statuses
// only, the page answers for the use case's own tenant, and a running
// process that loaded the name under another tenant does not serve it.
func TestUseCaseStatus_TwoTenants(t *testing.T) {
	f := newStatusFixture(t)
	f.writeAgent(t, "acme-bot", "  tenant_id: acme\npolicies:\n  cost_limits:\n    monthly: 20\n")
	ctx := context.Background()
	serve := func(seq uint64, acmeTenant string) {
		acme, _ := f.digests(t, "acme-bot")
		fresh, _ := f.digests(t, "fresh-bot")
		putRuntime(t, f.dir, runtimestatus.Record{
			InstanceID: "gw1", Installation: runtimestatus.Installation{KeyFingerprint: runtimestatus.Fingerprint(testKey)}, Roles: []string{runtimestatus.RoleGateway},
			Version: "v-test", StartedAt: f.now.Add(-time.Hour), WrittenAt: f.now.Add(-2 * time.Second), State: runtimestatus.StateRunning, Sequence: seq,
			GatewayConfig: &runtimestatus.ConfigRef{Path: f.gw, Digest: fileDigest(f.gw)},
			Catalog: &runtimestatus.Catalog{ActiveGeneration: "g1", ActivatedAt: f.now.Add(-time.Hour), Agents: []runtimestatus.Agent{
				{Name: "acme-bot", TenantID: acmeTenant, Enabled: true, PolicyDigest: acme},
				{Name: "fresh-bot", TenantID: "default", Enabled: true, PolicyDigest: fresh},
			}},
		})
	}

	serve(1, "acme")
	st, _ := f.statuses(t) // every tenant; each item is checked against its row
	assert.Equal(t, "acme", st["acme-bot"].TenantID)
	assert.Equal(t, effective.StatusWaitingFirstRequest, st["acme-bot"].Code)
	assert.Equal(t, effective.StatusWaitingFirstRequest, st["fresh-bot"].Code)
	assert.Equal(t, effective.StatusNotActive, st["support-bot"].Code, "not loaded by the running process")

	_, acme := f.svc.UseCases(ctx, "acme")
	require.NotNil(t, acme.Statuses)
	require.Len(t, acme.Statuses.Items, 1)
	assert.Equal(t, st["acme-bot"], acme.Statuses.Items[0])
	_, def := f.svc.UseCases(ctx, "default")
	require.NotNil(t, def.Statuses)
	for _, item := range def.Statuses.Items {
		assert.Equal(t, "default", item.TenantID, "tenant default's list carries no other tenant's status")
	}
	d, err := f.svc.UseCase(ctx, "acme", "acme-bot")
	require.NoError(t, err)
	require.NotNil(t, d.Statuses)
	assert.Equal(t, st["acme-bot"], d.Statuses.Items[0])
	_, err = f.svc.UseCase(ctx, "default", "acme-bot")
	assert.ErrorIs(t, err, ErrNotFound)

	// The running process loaded the name under tenant default only.
	serve(2, "default")
	st, _ = f.statuses(t)
	assert.Equal(t, effective.StatusNotActive, st["acme-bot"].Code, "loaded under another tenant is not served")
	assert.Equal(t, effective.StatusWaitingFirstRequest, st["fresh-bot"].Code)
}

// policyChange is the installation an operator looks at after a policy file
// changed and before the application sent its next request (#674): support-bot
// has one verified request, recorded two hours ago under the files of that
// time, and fresh-bot one under its current files.
type policyChange struct {
	*statusFixture
	oldAgent, oldGateway string // digests the earlier request was evaluated under and the gateway config of that time
}

const policyA = "policies:\n  cost_limits:\n    daily: 5\n    monthly: 100\n"

func newPolicyChange(t *testing.T) *policyChange {
	t.Helper()
	f := newStatusFixture(t)
	f.writeAgent(t, "support-bot", policyA)
	f.request(t, "sb-under-a", "support-bot", 2*time.Hour, 0.01, true)
	f.request(t, "fb-current", "fresh-bot", 2*time.Hour, 0.01, true)
	agent, _ := f.digests(t, "support-bot")
	return &policyChange{statusFixture: f, oldAgent: agent, oldGateway: fileDigest(f.gw)}
}

// serves writes the record of a running gateway whose active generation was
// activated `ago` before now; mod adjusts what it reports.
func (p *policyChange) serves(t *testing.T, ago time.Duration, mod func(*runtimestatus.Record)) {
	t.Helper()
	support, _ := p.digests(t, "support-bot")
	fresh, _ := p.digests(t, "fresh-bot")
	rec := runtimestatus.Record{
		InstanceID: "gw1", Installation: runtimestatus.Installation{KeyFingerprint: runtimestatus.Fingerprint(testKey)}, Roles: []string{runtimestatus.RoleGateway},
		Version: "v-test", StartedAt: p.now.Add(-3 * time.Hour), WrittenAt: p.now.Add(-2 * time.Second), State: runtimestatus.StateRunning, Sequence: 1,
		GatewayConfig: &runtimestatus.ConfigRef{Path: p.gw, Digest: fileDigest(p.gw)},
		Catalog: &runtimestatus.Catalog{ActiveGeneration: "g2", ActivatedAt: p.now.Add(-ago), ReloadEnabled: true, ReloadIntervalMs: 2000, Agents: []runtimestatus.Agent{
			{Name: "support-bot", TenantID: "default", Enabled: true, PolicyDigest: support},
			{Name: "fresh-bot", TenantID: "default", Enabled: true, PolicyDigest: fresh},
		}},
	}
	if mod != nil {
		mod(&rec)
	}
	putRuntime(t, p.dir, rec)
}

// A policy file changed and the application has not sent a request since.
// What the operator does next depends on facts that are independent of each
// other: whether the running process loaded the change, whether it could,
// and whether the last verified request came before or after that. Only one
// of these cases is "send a request"; none of them is decided by the digest
// of the old request differing alone, and the use case next to it is not
// touched by any of them.
func TestUseCaseStatus_PolicyChangeBeforeTheNextRequest(t *testing.T) {
	const policyB = "policies:\n  cost_limits:\n    daily: 3\n    monthly: 100\n"
	const sameEffective = "the agent file digest on the record differs from the current file's, and its effective policy digest equals the current one"
	const withBaseline = "gateway:\n  enabled: true\n  organization_policy:\n    defaults:\n      daily_cost: 4\n  providers:\n    openai:\n      enabled: true\n      base_url: \"https://api.openai.com\"\n      secret_name: openai-api-key\n"
	cases := []struct {
		name     string
		arrange  func(t *testing.T, p *policyChange)
		status   string
		next     string
		says     []string
		saysNot  []string
		commands []string
		reading  []string // default: a different policy, both digests
	}{
		{
			name: "the change is loaded and the last verified request came before it",
			arrange: func(t *testing.T, p *policyChange) {
				p.writeAgent(t, "support-bot", policyB)
				p.serves(t, time.Hour, nil)
			},
			status: effective.StatusAwaitingTraffic, next: effective.NextSendCheckRequest,
			says:     []string{"Send one safe test request with synthetic data from support-bot", "through the LLM gateway", "sb-under-a", "2026-11-20T10:00:00Z", "activated its generation at 2026-11-20T11:00:00Z", "both differ from the current ones", "no restart is needed"},
			saysNot:  []string{"Restart `talon serve`", "Nothing is wrong"},
			commands: []string{"talon agents show support-bot --effective"},
		},
		{
			name: "an equivalent rewrite: the file changed, the effective policy did not",
			arrange: func(t *testing.T, p *policyChange) {
				_, before := p.digests(t, "support-bot")
				p.writeAgent(t, "support-bot", "  description: rewritten\n"+policyA)
				agent, after := p.digests(t, "support-bot")
				require.NotEqual(t, p.oldAgent, agent, "the rewrite changes the agent file's digest")
				require.Equal(t, before, after, "and not the effective policy")
				p.serves(t, time.Hour, nil)
			},
			status: effective.StatusAwaitingTraffic, next: effective.NextSendCheckRequest,
			says:    []string{"sb-under-a", sameEffective, "no restart is needed"},
			saysNot: []string{"differs from the current one", "both differ", "another policy"},
			reading: []string{"under another version of the agent file, with the same effective policy", sameEffective},
		},
		{
			name: "disabled and enabled again: the original observation",
			arrange: func(t *testing.T, p *policyChange) {
				_, before := p.digests(t, "support-bot")
				// The file `talon agents disable` and `enable` leave behind;
				// the commands themselves run in TestConsoleParity_UseCaseStatus.
				p.writeAgent(t, "support-bot", "  enabled: true\n"+policyA)
				agent, after := p.digests(t, "support-bot")
				require.NotEqual(t, p.oldAgent, agent, "the two commands leave another file")
				require.Equal(t, before, after, "with the same effective policy")
				p.serves(t, time.Hour, nil)
			},
			status: effective.StatusAwaitingTraffic, next: effective.NextSendCheckRequest,
			says:    []string{"sb-under-a", sameEffective},
			saysNot: []string{"both differ", "another policy"},
			reading: []string{"with the same effective policy", sameEffective},
		},
		{
			name: "the agent file changed and the running process has not re-scanned yet",
			arrange: func(t *testing.T, p *policyChange) {
				p.serves(t, 150*time.Minute, nil)
				p.writeAgent(t, "support-bot", policyB)
			},
			status: effective.StatusNotActive, next: effective.NextWaitReload,
			says:    []string{"recorded under other policy files", "both differ from the current ones", "has not loaded the current version of this use case yet", "every 2s", "without a restart"},
			saysNot: []string{"send a new request"},
		},
		{
			name: "the re-scan rejected the change: the earlier generation serves",
			arrange: func(t *testing.T, p *policyChange) {
				p.serves(t, 150*time.Minute, func(r *runtimestatus.Record) {
					r.Catalog.ReloadRejected, r.Catalog.RejectedCauses = true, []string{"agents/support-bot/agent.talon.yaml: daily exceeds the company cap"}
				})
				p.writeAgent(t, "support-bot", policyB)
			},
			status: effective.StatusNotActive, next: effective.NextFixReload,
			says:     []string{"rejected the last change to the fleet and keeps serving the previous one", "daily exceeds the company cap"},
			saysNot:  []string{"send a new request", "Restart `talon serve`"},
			commands: []string{"talon validate"},
		},
		{
			name: "the company file was saved and the running process has not been restarted",
			arrange: func(t *testing.T, p *policyChange) {
				// A use case that inherits the company's daily default, so
				// the company file changes its effective policy.
				p.writeAgent(t, "support-bot", "policies:\n  cost_limits:\n    monthly: 100\n")
				p.request(t, "sb-under-a-inherited", "support-bot", 90*time.Minute, 0.01, true)
				_, before := p.digests(t, "support-bot")
				p.serves(t, 150*time.Minute, nil)
				require.NoError(t, os.WriteFile(p.gw, []byte(withBaseline), 0o600))
				require.NotEqual(t, p.oldGateway, fileDigest(p.gw))
				_, after := p.digests(t, "support-bot")
				require.NotEqual(t, before, after, "the company default changes the effective policy")
			},
			status: effective.StatusNeedsAttention, next: effective.NextRestartRuntime,
			says:    []string{"the running gateway gw1 loaded another version", "read only when the process starts", "restart `talon serve`", "restore the file"},
			saysNot: []string{"Send one safe test request"},
			reading: []string{"the agent file digest on the record equals the current file's, and its effective policy digest differs from the current one", "gw1 loaded another gateway config than the one on disk"},
		},
		{
			name: "the gateway stopped after the change",
			arrange: func(t *testing.T, p *policyChange) {
				p.writeAgent(t, "support-bot", policyB)
				p.serves(t, time.Hour, func(r *runtimestatus.Record) {
					at := p.now.Add(-time.Minute)
					r.State, r.StoppedAt = runtimestatus.StateStopped, &at
				})
			},
			status: effective.StatusNotActive, next: effective.NextStartRuntime,
			says:    []string{"recorded under other policy files", "nothing serves this use case"},
			saysNot: []string{"send a new request"},
		},
		{
			name: "the last verified request came after the activation and still differs",
			arrange: func(t *testing.T, p *policyChange) {
				p.writeAgent(t, "support-bot", policyB)
				p.serves(t, 150*time.Minute, nil)
			},
			status: effective.StatusNeedsAttention, next: effective.NextCheckPolicy,
			says:     []string{"sb-under-a", "was recorded after the running process activated its current files", "A change that waits for traffic does not explain that"},
			saysNot:  []string{"no restart is needed"},
			commands: []string{"talon agents show support-bot --effective", "talon audit show sb-under-a"},
		},
		{
			name: "the running process does not report when it activated its generation",
			arrange: func(t *testing.T, p *policyChange) {
				p.writeAgent(t, "support-bot", policyB)
				p.serves(t, time.Hour, func(r *runtimestatus.Record) { r.Catalog.ActivatedAt = time.Time{} })
			},
			status: effective.StatusNeedsAttention, next: effective.NextSendNewRequest,
			says:    []string{"is not established: a time is missing", "Send one safe test request", "compare sections 2 and 3"},
			saysNot: []string{"no restart is needed"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := newPolicyChange(t)
			tc.arrange(t, p)
			st, uc := p.statuses(t)
			s := st["support-bot"]
			assert.Equal(t, tc.status, s.Code)
			require.NotNil(t, s.Next)
			assert.Equal(t, tc.next, s.Next.Code)
			for _, want := range tc.says {
				assert.Contains(t, s.Next.Text, want)
			}
			for _, not := range tc.saysNot {
				assert.NotContains(t, s.Next.Text, not)
			}
			if tc.commands != nil {
				assert.Equal(t, tc.commands, s.Next.Commands)
			}
			assert.NotEqual(t, effective.StatusWorking, s.Code, "an earlier request is never proof of the current policy")
			require.NotNil(t, s.Reading)
			assert.Equal(t, effective.ReadingTrafficDiffers, s.Reading.Code, "the reading keeps saying what was compared")
			assert.Contains(t, s.Reading.Text, "sb-under-a")
			if tc.reading == nil {
				tc.reading = []string{"under a DIFFERENT policy", "both differ from the current ones"}
			}
			for _, want := range tc.reading {
				assert.Contains(t, s.Reading.Text, want, "the reading and the step say the same")
			}
			assert.Equal(t, fleet.HealthHealthy, rowOf(t, uc, "support-bot").Health, "fleet health is not derived from the comparison")
		})
	}
}

// What the policy change does not touch: the use case next to it, a blocking
// cap, and a request that was refused under the current policy.
func TestUseCaseStatus_PolicyChangeLeavesIndependentFactsAlone(t *testing.T) {
	p := newPolicyChange(t)
	p.writeAgent(t, "support-bot", "policies:\n  cost_limits:\n    daily: 3\n    monthly: 100\n")
	p.serves(t, time.Hour, nil)
	st, _ := p.statuses(t)
	assert.Equal(t, effective.StatusAwaitingTraffic, st["support-bot"].Code)
	assert.Equal(t, "Policy active · Awaiting traffic", st["support-bot"].Headline)
	assert.Equal(t, effective.StatusWorking, st["fresh-bot"].Code, "the other use case's verified request stands")

	// A refusal recorded under the current policy is a match: the outcome
	// is on the record, and the status does not turn it into a failure.
	denied := &evidence.Evidence{
		ID: "sb-denied-under-b", CorrelationID: "c-sb-denied", TenantID: "default", AgentID: "support-bot", InvocationType: "gateway", Timestamp: p.now.Add(-10 * time.Minute),
		PolicyDecision: evidence.PolicyDecision{Allowed: false, Action: "deny"}, RoutingDecision: &evidence.RoutingDecision{SelectedProvider: "openai"},
	}
	agent, eff := p.digests(t, "support-bot")
	denied.PolicyDecision.PolicyDigests = &evidence.PolicyDigests{Agent: agent, Effective: eff}
	require.NoError(t, p.writer.Store(context.Background(), denied))
	st, _ = p.statuses(t)
	assert.Equal(t, effective.StatusWorking, st["support-bot"].Code)
	assert.Equal(t, effective.ReadingTrafficMatches, st["support-bot"].Reading.Code)

	// An exhausted cap leads; the step of the change follows it.
	q := newPolicyChange(t)
	q.request(t, "sb-spend", "support-bot", 3*time.Hour, 2.5, true)
	q.writeAgent(t, "support-bot", "policies:\n  cost_limits:\n    daily: 2\n    monthly: 100\n")
	q.serves(t, time.Hour, nil)
	st, _ = q.statuses(t)
	s := st["support-bot"]
	assert.Equal(t, effective.StatusBlocked, s.Code)
	require.NotNil(t, s.Also)
	assert.Equal(t, effective.NextSendCheckRequest, s.Also.Code)

	// And so does a pending gateway config, which the cap does not hide.
	q.serves(t, time.Hour, func(gw *runtimestatus.Record) { gw.GatewayConfig.Digest = "earlier" })
	st, _ = q.statuses(t)
	s = st["support-bot"]
	assert.Equal(t, effective.StatusBlocked, s.Code)
	require.NotNil(t, s.Also)
	assert.Equal(t, effective.NextRestartRuntime, s.Also.Code)
	assert.Contains(t, s.Also.Text, "The gateway config on disk is not the one in force")
}

// Requests that a fallback provider answered raise a fleet signal, which
// clears when they leave its window. Neither the signal nor its clearing says
// which policy is active, and neither stands for a request under it (#692):
// the row's health and the status change independently of each other.
func TestUseCaseStatus_RecoveredFallbackIsNotAPolicyFact(t *testing.T) {
	f := newStatusFixture(t)
	require.NoError(t, os.WriteFile(f.gw, []byte("gateway:\n  enabled: true\n  providers:\n    openai:\n      enabled: true\n      base_url: \"https://api.openai.com\"\n      secret_name: openai-api-key\n    mistral:\n      enabled: true\n      base_url: \"https://api.mistral.ai\"\n      secret_name: mistral-api-key\n"), 0o600))
	f.writeAgent(t, "support-bot", policyA)
	p := &policyChange{statusFixture: f}
	start := f.now

	// Three requests: openai failed, mistral answered, under the policy of
	// that time.
	scan, err := fleetview.Scan(context.Background(), f.agents, "")
	require.NoError(t, err)
	gw, err := gateway.LoadGatewayConfig(f.gw)
	require.NoError(t, err)
	var underA *evidence.PolicyDigests
	for _, a := range scan.Agents {
		if a.Name == "support-bot" {
			underA = &evidence.PolicyDigests{Agent: a.PolicyDigest, Effective: gateway.EffectivePolicyDigest(gw.OrganizationPolicy, gw.Providers["mistral"], agentbridge.LoadedAgentFromPolicy(a.Policy, a.Path).Override)}
		}
	}
	require.NotNil(t, underA)
	for i, n := range []string{"1", "2", "3"} {
		at := start.Add(-40*time.Minute + time.Duration(i)*time.Minute)
		for _, ev := range []*evidence.Evidence{
			{
				ID: "sb-failed-" + n, InvocationType: "gateway_failover_attempt", Timestamp: at,
				RoutingDecision: &evidence.RoutingDecision{SelectedProvider: "openai"},
				Execution:       evidence.Execution{ModelUsed: "gpt-4o-mini", Error: "upstream status 503"},
				Failover:        &evidence.FailoverContext{Role: evidence.FailoverRoleFailedAttempt, FailoverGroupID: "fog_" + n, Provider: "openai", Model: "gpt-4o-mini", UpstreamStatus: 503},
			},
			{
				ID: "sb-fallback-" + n, InvocationType: "gateway", Timestamp: at.Add(time.Second),
				RoutingDecision: &evidence.RoutingDecision{SelectedProvider: "mistral"},
				Execution:       evidence.Execution{ModelUsed: "mistral-small-latest", Cost: 0.01, Currency: "USD", PricingKnown: true},
				Failover:        &evidence.FailoverContext{Role: evidence.FailoverRoleFallbackDecision, FailoverGroupID: "fog_" + n, Provider: "mistral", Model: "mistral-small-latest", ChainPosition: 1, FailedAttemptIDs: []string{"sb-failed-" + n}},
			},
		} {
			ev.CorrelationID, ev.TenantID, ev.AgentID = "c-sb-"+n, "default", "support-bot"
			ev.PolicyDecision = evidence.PolicyDecision{Allowed: true, Action: "allow", PolicyDigests: underA}
			require.NoError(t, f.writer.Store(context.Background(), ev))
		}
	}
	check := func(phase, code, next, health string) UseCaseStatus {
		t.Helper()
		st, uc := p.statuses(t)
		s, row := st["support-bot"], rowOf(t, uc, "support-bot")
		assert.Equal(t, code, s.Code, phase)
		require.NotNil(t, s.Next, phase)
		assert.Equal(t, next, s.Next.Code, phase)
		assert.Equal(t, health, string(row.Health), "%s: %s", phase, row.Why)
		if health == string(fleet.HealthNeedsAttention) {
			assert.Contains(t, row.Why, "3 fallbacks in 1h", phase)
		}
		assert.Equal(t, string(fleet.HealthHealthy), string(rowOf(t, uc, "fresh-bot").Health), "%s: the other use case has no signal", phase)
		return s
	}

	p.serves(t, 2*time.Hour, nil)
	check("fallbacks under the loaded policy", effective.StatusWorking, effective.NextNone, string(fleet.HealthNeedsAttention))

	p.writeAgent(t, "support-bot", "policies:\n  cost_limits:\n    daily: 3\n    monthly: 100\n")
	p.serves(t, 10*time.Minute, nil)
	s := check("the policy changed, the signal is still there", effective.StatusAwaitingTraffic, effective.NextSendCheckRequest, string(fleet.HealthNeedsAttention))
	assert.Contains(t, s.Next.Text, "sb-fallback-3", "the request a fallback answered is the last verified one")

	// The fallbacks leave the window; no request arrived meanwhile.
	f.now = start.Add(45 * time.Minute)
	p.serves(t, 55*time.Minute, nil)
	check("recovered, no request since the change", effective.StatusAwaitingTraffic, effective.NextSendCheckRequest, string(fleet.HealthHealthy))

	p.request(t, "sb-primary", "support-bot", time.Minute, 0.01, true)
	check("a request under the new policy", effective.StatusWorking, effective.NextNone, string(fleet.HealthHealthy))
}

// The company file changed on disk and the running gateway still enforces
// the one it read at start (#674). The newest signed request matching the
// files on disk is then no proof of what decides the next one: the agent
// file is loaded, the record's digests are current, and the policy in force
// is another. The operator is told about the pending file, never "Working".
func TestUseCaseStatus_PendingCompanyFileIsNeverWorking(t *testing.T) {
	company := func(daily string) string {
		return "gateway:\n  enabled: true\n  organization_policy:\n    defaults:\n      daily_cost: " + daily + "\n  providers:\n    openai:\n      enabled: true\n      base_url: \"https://api.openai.com\"\n      secret_name: openai-api-key\n"
	}
	p := newPolicyChange(t)
	write := func(body string) { require.NoError(t, os.WriteFile(p.gw, []byte(body), 0o600)) }
	// support-bot inherits the company's daily default; quiet-bot too, and
	// has never sent a request.
	p.writeAgent(t, "support-bot", "policies:\n  cost_limits:\n    monthly: 100\n")
	p.writeAgent(t, "quiet-bot", "policies:\n  cost_limits:\n    monthly: 100\n")
	agentFile := filepath.Join(p.agents, "support-bot", "agent.talon.yaml")
	agentBytes, err := os.ReadFile(agentFile)
	require.NoError(t, err)
	loads := func(cfgDigest string, ago time.Duration) {
		p.serves(t, ago, func(r *runtimestatus.Record) {
			r.GatewayConfig.Digest = cfgDigest
			quiet, _ := p.digests(t, "quiet-bot")
			r.Catalog.Agents = append(r.Catalog.Agents, runtimestatus.Agent{Name: "quiet-bot", TenantID: "default", Enabled: true, PolicyDigest: quiet})
		})
	}

	// 1. File A, and a verified request decided under it.
	write(company("4"))
	digestA := fileDigest(p.gw)
	agentA, effA := p.digests(t, "support-bot")
	p.request(t, "sb-under-company-a", "support-bot", 90*time.Minute, 0.01, true)
	loads(digestA, 100*time.Minute)
	st, _ := p.statuses(t)
	require.Equal(t, effective.StatusWorking, st["support-bot"].Code)

	// 2. File B is written and loaded; no request under it.
	write(company("3"))
	digestB := fileDigest(p.gw)
	agentB, effB := p.digests(t, "support-bot")
	require.Equal(t, agentA, agentB)
	require.NotEqual(t, effA, effB, "the inherited daily default changes the effective policy")
	loads(digestB, time.Hour)
	st, _ = p.statuses(t)
	require.Equal(t, effective.StatusAwaitingTraffic, st["support-bot"].Code)

	// 3. Only A is restored, without a restart.
	write(company("4"))
	report := func(name string) *effective.Report {
		view := runtimestatus.NewReader().Assess(p.dir, runtimestatus.Fingerprint(testKey), nil, p.now)
		r, err := effective.Build(context.Background(), effective.Inputs{
			AgentsDir: p.agents, GatewayConfig: p.gw, Name: name, Tenant: "default", Evidence: p.writer,
			Runtime: &view, RuntimeReadable: view.Err == "", Now: p.now,
		})
		require.NoError(t, err)
		return r
	}
	r := report("support-bot")
	assert.Equal(t, effective.PolicyMatchesCurrent, r.Verification.Traffic[0].Policy, "fact 1: the newest signed request matches the files on disk")
	assert.Equal(t, runtimestatus.LoadedMatchesFile, r.Loaded.State, "fact 2: the agent file is loaded")
	assert.Equal(t, runtimestatus.BoundaryDiffers, r.Effective.Proof.State, "fact 3: the gateway enforces file B")
	st, uc := p.statuses(t)
	s := st["support-bot"]
	assert.Equal(t, effective.StatusNeedsAttention, s.Code)
	require.NotNil(t, s.Next)
	assert.Equal(t, effective.NextRestartRuntime, s.Next.Code)
	for _, want := range []string{"gateway config on disk", "gw1", "read only when the process starts", "restart `talon serve`", "restore the file"} {
		assert.Contains(t, s.Next.Text, want)
	}
	assert.NotContains(t, s.Next.Text, "Nothing to do")
	assert.Equal(t, effective.ReadingTrafficMatches, s.Reading.Code, "what the record says is unchanged")
	assert.Contains(t, s.Reading.Text, "gw1 loaded another gateway config than the one on disk")
	assert.Equal(t, fleet.HealthHealthy, rowOf(t, uc, "support-bot").Health)

	// 4. The same pending file and no request yet: no traffic is observed,
	// and the first request is not invited under a policy nobody chose.
	q := st["quiet-bot"]
	assert.Equal(t, effective.ReadingLoadedNoTraffic, q.Reading.Code)
	assert.Equal(t, effective.StatusNeedsAttention, q.Code)
	assert.Equal(t, effective.NextRestartRuntime, q.Next.Code)
	assert.Contains(t, q.Next.Text, "No request with its use-case key is recorded yet")
	assert.NotContains(t, q.Next.Text, "Point the application at")

	// The gateway loads A: both recover, without fresh traffic.
	loads(digestA, time.Minute)
	st, _ = p.statuses(t)
	assert.Equal(t, effective.StatusWorking, st["support-bot"].Code, "the policy is the one the record was decided under: no new request is demanded")
	assert.Equal(t, effective.StatusWaitingFirstRequest, st["quiet-bot"].Code)
	assert.Equal(t, effective.NextSendRequest, st["quiet-bot"].Next.Code)
	assert.Contains(t, st["quiet-bot"].Next.Text, "Point the application at <talon-url>/v1/proxy/openai/v1")

	// Nothing above touched the signed record or the agent file.
	det, err := p.writer.Detail(context.Background(), "sb-under-company-a")
	require.NoError(t, err)
	assert.Equal(t, "valid", det.Verification.State)
	assert.Equal(t, &evidence.PolicyDigests{Agent: agentA, Effective: effA}, det.Record.PolicyDecision.PolicyDigests)
	after, err := os.ReadFile(agentFile)
	require.NoError(t, err)
	assert.Equal(t, agentBytes, after)
}

// Two current gateways that loaded the same gateway config, one of which
// does not have the use case: that is not a pending company file, and a
// restart is not the advice. The step names the gateway to look at.
func TestUseCaseStatus_OneGatewayWithoutTheUseCase(t *testing.T) {
	second := func(p *policyChange, mod func(*runtimestatus.Record)) {
		p.serves(t, 150*time.Minute, nil)
		p.serves(t, 150*time.Minute, func(r *runtimestatus.Record) {
			r.InstanceID = "gw2"
			mod(r)
		})
	}
	without := func(r *runtimestatus.Record) { r.Catalog.Agents = r.Catalog.Agents[1:] } // no support-bot

	p := newPolicyChange(t)
	second(p, without)
	st, _ := p.statuses(t)
	s := st["support-bot"]
	assert.Equal(t, effective.StatusNeedsAttention, s.Code)
	assert.Equal(t, effective.NextCheckPolicy, s.Next.Code)
	assert.Contains(t, s.Next.Text, "gw2")
	assert.NotContains(t, s.Next.Text, "gw1")
	assert.Contains(t, s.Next.Text, "does not have this use case in its active generation")
	assert.NotContains(t, s.Next.Text, "gateway config on disk")
	assert.Equal(t, []string{"talon agents show support-bot --effective", "talon validate"}, s.Next.Commands)
	assert.Equal(t, effective.StatusWorking, st["fresh-bot"].Code, "both gateways serve the other use case")

	// The second gateway also runs another gateway config: that is
	// established, and only then a restart is the step. Both are named.
	p = newPolicyChange(t)
	second(p, func(r *runtimestatus.Record) { without(r); r.GatewayConfig.Digest = "another" })
	st, _ = p.statuses(t)
	s = st["support-bot"]
	assert.Equal(t, effective.NextRestartRuntime, s.Next.Code)
	assert.Contains(t, s.Next.Text, "gw2 loaded another version")
	assert.Contains(t, s.Next.Text, "does not have this use case in its active generation")
	assert.Equal(t, effective.NextRestartRuntime, st["fresh-bot"].Next.Code)
}

// Two running gateways: one does not report which gateway config it loaded,
// the other reports an earlier one. The next request may be decided by the
// other, so the use case is not "Working", whichever record is read first.
func TestUseCaseStatus_AnUnreportedConfigHidesNoPendingOne(t *testing.T) {
	read := func(t *testing.T, silentID, otherID, otherDigest string) (map[string]UseCaseStatus, string) {
		p := newPolicyChange(t)
		p.serves(t, 150*time.Minute, func(r *runtimestatus.Record) { r.InstanceID, r.GatewayConfig = silentID, nil })
		p.serves(t, 150*time.Minute, func(r *runtimestatus.Record) {
			r.InstanceID = otherID
			if otherDigest != "" {
				r.GatewayConfig.Digest = otherDigest
			}
		})
		view := runtimestatus.NewReader().Assess(p.dir, runtimestatus.Fingerprint(testKey), nil, p.now)
		require.Len(t, view.Processes, 2)
		st, _ := p.statuses(t)
		return st, view.Processes[0].InstanceID
	}
	firsts := map[string]bool{}
	for _, ids := range [][2]string{{"gw1", "gw2"}, {"gw2", "gw1"}} {
		silent, other := ids[0], ids[1]
		t.Run(silent+" does not report, "+other+" loaded an earlier one", func(t *testing.T) {
			st, first := read(t, silent, other, "earlier")
			firsts[first] = true
			for _, name := range []string{"support-bot", "fresh-bot"} {
				s := st[name]
				assert.Equal(t, effective.StatusNeedsAttention, s.Code, name)
				require.NotNil(t, s.Next)
				assert.Equal(t, effective.NextRestartRuntime, s.Next.Code, name)
				assert.Contains(t, s.Next.Text, "the running gateway "+other+" loaded another version")
				assert.NotContains(t, s.Next.Text, "Nothing to do")
			}
		})
		// Nothing is established to differ: said, and not made a finding.
		t.Run(silent+" does not report, "+other+" loaded the current one", func(t *testing.T) {
			st, _ := read(t, silent, other, "")
			assert.Equal(t, effective.StatusWorking, st["support-bot"].Code)
			assert.Contains(t, st["support-bot"].Next.Text, "Not established here: which gateway config decides the next request")
		})
	}
	assert.Equal(t, map[string]bool{"gw1": true}, firsts, "the records are read in one order, so each gateway was the silent one in it")
}
