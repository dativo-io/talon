package effective

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/action"
	"github.com/dativo-io/talon/internal/agentbridge"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/fleetview"
	"github.com/dativo-io/talon/internal/gateway"
	"github.com/dativo-io/talon/internal/runtimestatus"
)

const signingKey = "effective-test-signing-key-0000000001"

type fixture struct {
	dir, agents, gw string
	store           *evidence.Store
}

// peopleAnalytics writes the People Analytics shape: an organization
// baseline and the hr-analytics-assistant agent file that forbids
// hr_employee_export.
func peopleAnalytics(t *testing.T) fixture {
	t.Helper()
	dir := t.TempDir()
	f := fixture{dir: dir, agents: filepath.Join(dir, "agents"), gw: filepath.Join(dir, "talon.config.yaml")}
	a := filepath.Join(f.agents, "hr-analytics-assistant")
	require.NoError(t, os.MkdirAll(a, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(a, "agent.talon.yaml"), []byte(`agent:
  name: hr-analytics-assistant
  version: "1.0.0"
capabilities:
  allowed_tools: ["hr_aggregate_sql"]
  forbidden_tools: ["hr_employee_export"]
policies:
  cost_limits:
    daily: 5
    monthly: 50
`), 0o600))
	require.NoError(t, os.WriteFile(f.gw, []byte(`gateway:
  enabled: true
  providers:
    openai:
      enabled: true
      base_url: "https://api.openai.com"
      secret_name: openai-api-key
  organization_policy:
    defaults:
      pii_action: redact
      daily_cost: 100
      monthly_cost: 2000
    constraints:
      forbidden_tools: ["admin_*"]
`), 0o600))
	s, err := evidence.NewStore(filepath.Join(dir, "evidence.db"), signingKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })
	f.store = s
	return f
}

func (f fixture) inputs() Inputs {
	return Inputs{AgentsDir: f.agents, GatewayConfig: f.gw, Name: "hr-analytics-assistant", Evidence: f.store}
}

func rule(r *Report, name string) gateway.RuleProvenance {
	for _, x := range r.Effective.Rules {
		if x.Rule == name {
			return x
		}
	}
	return gateway.RuleProvenance{}
}

func TestBuild_PeopleAnalyticsLayers(t *testing.T) {
	f := peopleAnalytics(t)
	ctx := context.Background()
	r, err := Build(ctx, f.inputs())
	require.NoError(t, err)

	assert.Equal(t, "default", r.TenantID)
	assert.NotEmpty(t, r.CurrentFiles.PolicyDigest)
	require.NotNil(t, r.CurrentFiles.GatewayConfig)
	assert.True(t, r.Effective.BaselinePresent)

	// Effective: use-case caps replace the org defaults; PII from the org floor.
	assert.InDelta(t, 5, r.Effective.DailyCap, 1e-9)
	assert.InDelta(t, 50, r.Effective.MonthlyCap, 1e-9)
	assert.Equal(t, "redact", r.Effective.PIIAction)
	assert.Equal(t, gateway.SourceUseCase, rule(r, "daily_cost").Winner)
	assert.Equal(t, gateway.SourceOrgDefaults, rule(r, "pii_action").Winner)
	assert.ElementsMatch(t, []string{"admin_*", "hr_employee_export"}, r.Effective.ForbiddenTools, "union of organization and use-case lists")
	require.Len(t, r.Effective.Providers, 1)
	assert.Equal(t, "openai", r.Effective.Providers[0].Name)
	assert.Empty(t, r.CurrentFiles.GatewayConfig.Error)

	// Without runtime records nothing is proven active.
	assert.Equal(t, runtimestatus.LoadedUnknown, r.Loaded.State)
	assert.False(t, r.Effective.ProvenActive)
	assert.Contains(t, r.Effective.Basis, "not proven")
	assert.Nil(t, r.LastDecision)
	assert.Contains(t, r.Notes, "no request of this use case is recorded yet at any interception boundary (registration, enable/disable and reload records are operator events, not decisions)")
}

func TestBuild_LoadedProofAndHistoricalDecision(t *testing.T) {
	f := peopleAnalytics(t)
	ctx := context.Background()
	in := f.inputs()
	first, err := Build(ctx, in)
	require.NoError(t, err)
	digest := first.CurrentFiles.PolicyDigest

	// A running gateway reports the current agent file's digest and the
	// current gateway config's digest: proven active.
	now := time.Now().UTC()
	view := runtimestatus.View{Processes: []runtimestatus.Process{
		runningRecord("gw1", []string{runtimestatus.RoleGateway}, digest, first.CurrentFiles.GatewayConfig.Digest),
	}}
	in.Runtime, in.RuntimeReadable = &view, true
	r, err := Build(ctx, in)
	require.NoError(t, err)
	assert.Equal(t, runtimestatus.LoadedMatchesFile, r.Loaded.State)
	assert.True(t, r.Effective.ProvenActive)

	// A decision recorded by the gateway under the current file and the
	// current effective policy toward openai.
	scan, err := fleetview.Scan(ctx, f.agents, "")
	require.NoError(t, err)
	override := agentbridge.LoadedAgentFromPolicy(scan.Agents[0].Policy, scan.Agents[0].Path).Override
	gw, err := gateway.LoadGatewayConfig(f.gw)
	require.NoError(t, err)
	effDigest := gateway.EffectivePolicyDigest(gw.OrganizationPolicy, gw.Providers["openai"], override)
	require.NoError(t, f.store.Store(ctx, &evidence.Evidence{
		ID: "old", CorrelationID: "c-old", TenantID: "default", AgentID: "hr-analytics-assistant", Timestamp: now.Add(-time.Hour), InvocationType: "gateway",
		PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow", PolicyDigests: &evidence.PolicyDigests{Agent: "an-older-file", Effective: "an-older-effective"}},
	}))
	require.NoError(t, f.store.Store(ctx, &evidence.Evidence{
		ID: "new", CorrelationID: "c-new", TenantID: "default", AgentID: "hr-analytics-assistant", Timestamp: now, InvocationType: "gateway",
		PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow", PolicyDigests: &evidence.PolicyDigests{Agent: digest, Effective: effDigest}},
	}))
	r, err = Build(ctx, in)
	require.NoError(t, err)
	require.NotNil(t, r.LastDecision)
	assert.Equal(t, "new", r.LastDecision.EvidenceID, "the newest record")
	assert.Equal(t, "same", r.LastDecision.AgentFile)
	assert.Equal(t, "matches_current:openai", r.LastDecision.EffectivePolicy)

	// A proxy record carries no policy digests: not recorded, never assumed.
	require.NoError(t, f.store.Store(ctx, &evidence.Evidence{
		ID: "mcp", CorrelationID: "c-mcp", TenantID: "default", AgentID: "hr-analytics-assistant", Timestamp: now.Add(time.Second), InvocationType: "proxy_tool_blocked",
		PolicyDecision: evidence.PolicyDecision{Allowed: false, Action: "deny"}, Execution: evidence.Execution{ToolsCalled: []string{"hr_employee_export"}, Error: "forbidden_tools"},
	}))
	r, err = Build(ctx, in)
	require.NoError(t, err)
	assert.Equal(t, "mcp", r.LastDecision.EvidenceID)
	assert.Equal(t, "not_recorded", r.LastDecision.AgentFile)
	assert.Equal(t, "not_recorded", r.LastDecision.EffectivePolicy)
	assert.Equal(t, evidence.DispatchNotDispatched, r.LastDecision.Outcome.Dispatch)

	// A comment-only edit keeps the canonical policy digest: still loaded.
	agentFile := filepath.Join(f.agents, "hr-analytics-assistant", "agent.talon.yaml")
	raw, _ := os.ReadFile(agentFile)
	require.NoError(t, os.WriteFile(agentFile, append(raw, []byte("# a comment\n")...), 0o600))
	r, err = Build(ctx, in)
	require.NoError(t, err)
	assert.Equal(t, runtimestatus.LoadedMatchesFile, r.Loaded.State, "the digest is canonical: comments are not policy")

	// A policy change: the running process loaded a different version.
	require.NoError(t, os.WriteFile(agentFile, []byte(strings.Replace(string(raw), "daily: 5", "daily: 7", 1)), 0o600))
	r, err = Build(ctx, in)
	require.NoError(t, err)
	assert.Equal(t, runtimestatus.LoadedDiffersFromFile, r.Loaded.State)
	assert.False(t, r.Effective.ProvenActive)
}

func TestBuild_FailClosed(t *testing.T) {
	f := peopleAnalytics(t)
	ctx := context.Background()
	in := f.inputs()
	in.Name = "nope"
	_, err := Build(ctx, in)
	require.ErrorIs(t, err, ErrUnknownUseCase)

	require.NoError(t, os.WriteFile(f.gw, []byte("gateway: [broken"), 0o600))
	r, err := Build(ctx, f.inputs())
	require.NoError(t, err)
	assert.False(t, r.Effective.BaselinePresent)
	require.NotNil(t, r.CurrentFiles.GatewayConfig)
	assert.NotEmpty(t, r.CurrentFiles.GatewayConfig.Error)
	assert.Contains(t, r.Notes[0], "no organization baseline")
	assert.InDelta(t, 5, r.Effective.DailyCap, 1e-9, "the use case's own cap still compiles")
}

// runningRecord is a running process of this installation as Assess shows it.
func runningRecord(id string, roles []string, agentDigest, gwDigest string) runtimestatus.Process {
	r := runtimestatus.Record{InstanceID: id, Roles: roles, Catalog: &runtimestatus.Catalog{Agents: []runtimestatus.Agent{{Name: "hr-analytics-assistant", PolicyDigest: agentDigest}}}}
	if gwDigest != "" {
		r.GatewayConfig = &runtimestatus.ConfigRef{Digest: gwDigest}
	}
	return runtimestatus.Process{Record: r, Assessed: runtimestatus.Running, Current: true}
}

// TestBuild_ProofIsPerEnforcementBoundary (#555 review): the gateway policy is
// proven active only when a running gateway loaded the current agent file AND
// the current gateway config. A process without the gateway role (a native
// serve) does not prove it.
func TestBuild_ProofIsPerEnforcementBoundary(t *testing.T) {
	f := peopleAnalytics(t)
	ctx := context.Background()
	in := f.inputs()
	first, err := Build(ctx, in)
	require.NoError(t, err)
	agent, gw := first.CurrentFiles.PolicyDigest, first.CurrentFiles.GatewayConfig.Digest

	// Only a native serve runs: the gateway policy is not proven (no
	// gateway enforces it).
	view := runtimestatus.View{Processes: []runtimestatus.Process{runningRecord("native", []string{runtimestatus.RoleNative}, agent, "")}}
	in.Runtime, in.RuntimeReadable = &view, true
	r, err := Build(ctx, in)
	require.NoError(t, err)
	assert.Equal(t, runtimestatus.LoadedMatchesFile, r.Loaded.State, "the agent file itself is loaded by the native serve")
	assert.False(t, r.Effective.ProvenActive, "a native serve does not enforce the gateway policy")
	assert.Equal(t, runtimestatus.BoundaryNotRunning, r.Effective.Proof.State)

	// A gateway runs with the current files: proven.
	view.Processes = append(view.Processes, runningRecord("gw", []string{runtimestatus.RoleGateway}, agent, gw))
	r, err = Build(ctx, in)
	require.NoError(t, err)
	assert.True(t, r.Effective.ProvenActive)

	// talon.config.yaml edited without restarting the gateway: the report
	// computes the new policy but must not call it active.
	raw, err := os.ReadFile(f.gw)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(f.gw, []byte(strings.Replace(string(raw), "daily_cost: 100", "daily_cost: 90", 1)), 0o600))
	r, err = Build(ctx, in)
	require.NoError(t, err)
	assert.Equal(t, runtimestatus.LoadedMatchesFile, r.Loaded.State, "the agent file did not change")
	assert.False(t, r.Effective.ProvenActive, "the running gateway loaded an older gateway config")
	assert.Equal(t, runtimestatus.BoundaryDiffers, r.Effective.Proof.State)
	assert.Contains(t, r.Effective.Basis, "not proven")
}

// TestBuild_LastDecisionIsVerified (#555 review): the last decision is shown
// as authenticated history only when its signature verifies; a record changed
// after signing is flagged and its digests are not compared.
func TestBuild_LastDecisionIsVerified(t *testing.T) {
	f := peopleAnalytics(t)
	ctx := context.Background()
	first, err := Build(ctx, f.inputs())
	require.NoError(t, err)
	require.NoError(t, f.store.Store(ctx, &evidence.Evidence{
		ID: "ld1", CorrelationID: "c-ld1", TenantID: "default", AgentID: "hr-analytics-assistant", Timestamp: time.Now().UTC(), InvocationType: "gateway",
		PolicyDecision: evidence.PolicyDecision{Allowed: false, Action: "deny", PolicyDigests: &evidence.PolicyDigests{Agent: first.CurrentFiles.PolicyDigest}},
	}))

	r, err := Build(ctx, f.inputs())
	require.NoError(t, err)
	require.NotNil(t, r.LastDecision)
	assert.Equal(t, "valid", r.LastDecision.Verification)
	assert.Equal(t, "same", r.LastDecision.AgentFile)

	// Make the denial look allowed, without re-signing.
	db, err := sql.Open("sqlite3", filepath.Join(f.dir, "evidence.db"))
	require.NoError(t, err)
	defer db.Close()
	var js string
	require.NoError(t, db.QueryRowContext(ctx, `SELECT evidence_json FROM evidence WHERE id = 'ld1'`).Scan(&js))
	changed := strings.Replace(js, `"allowed":false`, `"allowed":true`, 1)
	require.NotEqual(t, js, changed)
	_, err = db.ExecContext(ctx, `UPDATE evidence SET evidence_json = ? WHERE id = 'ld1'`, changed)
	require.NoError(t, err)

	r, err = Build(ctx, f.inputs())
	require.NoError(t, err)
	require.NotNil(t, r.LastDecision)
	assert.Equal(t, "ld1", r.LastDecision.EvidenceID, "the record is still pointed at, never hidden")
	assert.Equal(t, "invalid", r.LastDecision.Verification)
	assert.Equal(t, "unverified", r.LastDecision.AgentFile, "no digest comparison on a record that fails verification")
	assert.Equal(t, "unverified", r.LastDecision.EffectivePolicy)
	assert.Contains(t, r.LastDecision.Note, "signature")
}

// TestBuild_DuplicateNameAcrossTenantsIsNotGuessed (#555 review 2): two
// tenants define a use case with the same name. Agent names are unique per
// installation, so the catalog rejects both files (#267) and the report
// resolves neither, in any tenant: it never returns one tenant's policy for
// the other. The error names the duplicate and both files.
func TestBuild_DuplicateNameAcrossTenantsIsNotGuessed(t *testing.T) {
	f := peopleAnalytics(t)
	ctx := context.Background()
	acme := filepath.Join(f.agents, "acme-hr")
	require.NoError(t, os.MkdirAll(acme, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(acme, "agent.talon.yaml"), []byte(`agent:
  name: hr-analytics-assistant
  tenant_id: acme
  version: "1.0.0"
policies:
  cost_limits:
    daily: 9
    monthly: 90
`), 0o600))

	for _, tenant := range []string{"", "default", "acme"} {
		in := f.inputs()
		in.Tenant = tenant
		r, err := Build(ctx, in)
		require.ErrorIs(t, err, ErrUnknownUseCase, "tenant %q", tenant)
		assert.Nil(t, r)
		assert.Contains(t, err.Error(), "more than one file")
		assert.Contains(t, err.Error(), filepath.Join("acme-hr", "agent.talon.yaml"))
		assert.Contains(t, err.Error(), filepath.Join("hr-analytics-assistant", "agent.talon.yaml"))
	}
}

// The action boundary is the one compiler's output for the current files:
// each rule carries the layer that declared it, an action with argument
// rules is never reported as an unconditional ALLOW, and an unreadable
// company layer yields no policy at all.
func TestBuild_ActionBoundary(t *testing.T) {
	f := peopleAnalytics(t)
	ctx := context.Background()
	r, err := Build(ctx, f.inputs())
	require.NoError(t, err)
	assert.Nil(t, r.ActionBoundary, "a use case without actions has no action boundary")

	agentFile := filepath.Join(f.agents, "hr-analytics-assistant", "agent.talon.yaml")
	raw, err := os.ReadFile(agentFile)
	require.NoError(t, err)
	body := strings.Replace(string(raw), "policies:\n", `actions:
  definitions:
    create_refund_request:
      input_schema:
        type: object
        additionalProperties: false
        required: [ticket_id, amount]
        properties: {ticket_id: {type: string}, amount: {type: number}}
      destination: {type: http, url: "https://refunds.example.com/refunds", method: POST}
    deploy_service:
      input_schema:
        type: object
        additionalProperties: false
        required: [environment]
        properties: {environment: {type: string}}
      destination: {type: http, url: "https://deploy.example.com/deploy", method: POST}
    notify_customer:
      input_schema: {type: object, additionalProperties: false, required: [ticket_id], properties: {ticket_id: {type: string}}}
      destination: {type: http, url: "https://notify.example.com/notify", method: POST}
    admin_reset:
      input_schema: {type: object, additionalProperties: false, properties: {}}
      destination: {type: http, url: "https://admin.example.com/reset", method: POST}
policies:
  approvals:
    expires_after: 30m
    argument_rules:
      prod-deploy-needs-approval: {actions: [deploy_service], argument: environment, type: string, operator: eq, value: production, effect: require_approval, approver_groups: [release-managers]}
`, 1)
	require.NoError(t, os.WriteFile(agentFile, []byte(body), 0o600))
	gw, err := os.ReadFile(f.gw)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(f.gw, append(gw, []byte(`      action_approvals:
        argument_rules:
          refund-too-large: {actions: [create_refund_request], argument: amount, type: decimal, operator: gt, value: "500.00", effect: deny}
`)...), 0o600))

	r, err = Build(ctx, f.inputs())
	require.NoError(t, err)
	b := r.ActionBoundary
	require.NotNil(t, b)
	require.Empty(t, b.Error)
	assert.False(t, b.ProvenActive, "no running process: compiled from the files only")
	assert.Contains(t, b.Basis, "not proven")
	assert.Equal(t, runtimestatus.BoundaryUnknown, b.Proof.State, "no runtime view was given")

	// Activation is the ACTION policy's own proof. A running gateway that
	// loaded this agent file and this gateway config proves it; the same
	// gateway beside a serve that does not report the config it read the
	// company action policy from does not, although the LLM gateway's own
	// proof still holds.
	agentDigest, gwDigestNow := r.CurrentFiles.PolicyDigest, r.CurrentFiles.GatewayConfig.Digest
	proc := func(id, role string, withConfig bool) runtimestatus.Process {
		p := runtimestatus.Process{Record: runtimestatus.Record{InstanceID: id, Roles: []string{role}, Catalog: &runtimestatus.Catalog{Agents: []runtimestatus.Agent{{Name: "hr-analytics-assistant", PolicyDigest: agentDigest}}}}, Assessed: runtimestatus.Running, Current: true}
		if withConfig {
			p.GatewayConfig = &runtimestatus.ConfigRef{Digest: gwDigestNow}
		}
		return p
	}
	in := f.inputs()
	in.Runtime, in.RuntimeReadable = &runtimestatus.View{Processes: []runtimestatus.Process{proc("gw", runtimestatus.RoleGateway, true)}}, true
	proven, err := Build(ctx, in)
	require.NoError(t, err)
	assert.True(t, proven.ActionBoundary.ProvenActive, proven.ActionBoundary.Proof.Reason)
	in.Runtime = &runtimestatus.View{Processes: []runtimestatus.Process{proc("gw", runtimestatus.RoleGateway, true), proc("native", runtimestatus.RoleNative, false)}}
	mixed, err := Build(ctx, in)
	require.NoError(t, err)
	assert.True(t, mixed.Effective.ProvenActive, "the LLM gateway boundary is still proven")
	assert.False(t, mixed.ActionBoundary.ProvenActive, "the action policy is not: one serve does not report its company policy source")
	assert.Equal(t, runtimestatus.BoundaryUnknown, mixed.ActionBoundary.Proof.State)
	assert.Contains(t, mixed.ActionBoundary.Basis, "not proven")
	assert.NotEmpty(t, b.PolicyDigest)
	assert.Equal(t, "30m0s", b.ExpiresAfter)

	byName := map[string]action.DecisionView{}
	for _, d := range b.Actions {
		byName[d.Action] = d
	}
	require.Len(t, byName, 4)
	refund := byName["create_refund_request"]
	assert.Equal(t, action.VerdictAllow, refund.Verdict)
	assert.Equal(t, action.DecisionByArguments, refund.DecisionBasis, "a name-only ALLOW with argument rules is not unconditional")
	require.Len(t, refund.ArgumentRules, 1)
	assert.Equal(t, "company:refund-too-large", refund.ArgumentRules[0].ID)
	assert.Equal(t, action.PolicySourceCompany, refund.ArgumentRules[0].Source)
	assert.Equal(t, "amount gt 500", refund.ArgumentRules[0].Condition)
	deploy := byName["deploy_service"]
	assert.Equal(t, action.DecisionByArguments, deploy.DecisionBasis)
	assert.Equal(t, action.PolicySourceUseCase, deploy.ArgumentRules[0].Source)
	assert.Equal(t, []string{"release-managers"}, deploy.ArgumentRules[0].ApproverGroups)
	assert.Equal(t, action.DecisionByName, byName["notify_customer"].DecisionBasis)
	assert.Equal(t, action.VerdictAllow, byName["notify_customer"].Verdict)
	assert.Equal(t, action.VerdictDeny, byName["admin_reset"].Verdict, "the company forbidden pattern admin_* applies")
	assert.Equal(t, action.PolicySourceCompany, byName["admin_reset"].VerdictSource)

	require.Len(t, b.ArgumentRules, 2)
	assert.Equal(t, []string{"create_refund_request"}, b.ArgumentRules[0].Actions)
	assert.Equal(t, action.EffectDeny, b.ArgumentRules[0].Effect)
	assert.Equal(t, action.EffectRequireApproval, b.ArgumentRules[1].Effect)

	raw, err = json.Marshal(r)
	require.NoError(t, err)
	assert.Contains(t, string(raw), `"action_boundary"`)
	assert.Contains(t, string(raw), `"decision_basis":"arguments"`)

	// A company rule this use case's catalog cannot evaluate truthfully
	// (the argument is not a required property here) is refused by validate
	// and serve; the report says so instead of presenting it as effective.
	require.NoError(t, os.WriteFile(f.gw, append(gw, []byte(`      action_approvals:
        argument_rules:
          service-guard: {actions: [deploy_service], argument: service, type: string, operator: ne, value: api, effect: deny}
`)...), 0o600))
	in = f.inputs()
	in.Runtime, in.RuntimeReadable = &runtimestatus.View{Processes: []runtimestatus.Process{proc("gw", runtimestatus.RoleGateway, true)}}, true
	r, err = Build(ctx, in)
	require.NoError(t, err)
	require.NotNil(t, r.ActionBoundary)
	assert.Contains(t, r.ActionBoundary.Error, `company argument rule "company:service-guard" on action "deploy_service"`)
	assert.Contains(t, r.ActionBoundary.Basis, "refused at load")
	assert.False(t, r.ActionBoundary.ProvenActive)
	assert.Empty(t, r.ActionBoundary.Actions)
	assert.Empty(t, r.ActionBoundary.ArgumentRules)

	// An unreadable company layer: no effective action policy is shown.
	require.NoError(t, os.WriteFile(f.gw, []byte("gateway: [broken"), 0o600))
	r, err = Build(ctx, f.inputs())
	require.NoError(t, err)
	require.NotNil(t, r.ActionBoundary)
	assert.Contains(t, r.ActionBoundary.Error, "company action policy is unknown")
	assert.Empty(t, r.ActionBoundary.Actions)
	assert.Empty(t, r.ActionBoundary.ArgumentRules)
}

// Model lists and the explanation of them (#577). The rules are explained
// without a provider, so the report must not say that no layer restricts
// models when a company block list or a provider's own lists refuse some:
// that is the report an operator opens to understand a model denial.
func TestBuild_ModelRestrictionsAreNamed(t *testing.T) {
	gatewayConfig := func(t *testing.T, f fixture, provider, constraints string) {
		t.Helper()
		require.NoError(t, os.WriteFile(f.gw, []byte(`gateway:
  enabled: true
  providers:
    openai:
      enabled: true
      base_url: "https://api.openai.com"
      secret_name: openai-api-key
`+provider+`    unused:
      enabled: false
      base_url: "https://example.invalid"
      secret_name: unused-key
      blocked_models: ["only-on-a-disabled-provider"]
  organization_policy:
    defaults:
      pii_action: redact
    constraints:
      forbidden_tools: ["admin_*"]
`+constraints), 0o600))
	}
	build := func(t *testing.T, provider, constraints string) *Report {
		t.Helper()
		f := peopleAnalytics(t)
		gatewayConfig(t, f, provider, constraints)
		r, err := Build(context.Background(), f.inputs())
		require.NoError(t, err)
		return r
	}

	t.Run("nothing restricts models", func(t *testing.T) {
		r := build(t, "", "")
		assert.Equal(t, "none: no layer restricts models", rule(r, "allowed_models").Winner, "a disabled provider's list restricts nothing")
		assert.Empty(t, rule(r, "blocked_models").Rule)
	})
	t.Run("the company blocks a model", func(t *testing.T) {
		r := build(t, "", "      blocked_models: [\"gpt-4-turbo\"]\n")
		assert.Equal(t, "gpt-4-turbo", rule(r, "blocked_models").Effective)
		assert.Equal(t, "none: no layer lists allowed models (blocked_models applies)", rule(r, "allowed_models").Winner)
	})
	providerCandidate := func(r gateway.RuleProvenance) gateway.RuleCandidate {
		for _, c := range r.Candidates {
			if c.Source == gateway.SourceProvider {
				return c
			}
		}
		t.Fatalf("rule %s has no provider candidate", r.Rule)
		return gateway.RuleCandidate{}
	}
	const ownList = "none at the organization or the use case; a provider's own list applies to that provider (provider layer)"
	t.Run("a provider allows only some models", func(t *testing.T) {
		r := build(t, "      allowed_models: [\"gpt-4o-mini\"]\n", "")
		am := rule(r, "allowed_models")
		assert.Equal(t, ownList, am.Winner, "never \"no layer restricts models\"")
		assert.Equal(t, gateway.RuleCandidate{Source: gateway.SourceProvider, Field: "allowed_models", Value: "openai: gpt-4o-mini", Applied: true}, providerCandidate(am),
			"the provider's own list, never \"unset\"; a disabled provider's list is not named")
		assert.Empty(t, am.Effective, "the effective value stays the resolver's: what every provider applies")
		assert.Empty(t, rule(r, "blocked_models").Rule, "nothing blocks a model")
		assert.Equal(t, []string{"gpt-4o-mini"}, r.Effective.Providers[0].AllowedModels)
	})
	t.Run("only a provider blocks a model", func(t *testing.T) {
		r := build(t, "      blocked_models: [\"o1\"]\n", "")
		bm := rule(r, "blocked_models")
		require.Equal(t, "blocked_models", bm.Rule, "a provider's block list is explained even when no other layer blocks")
		assert.Empty(t, bm.Effective, "nothing is refused for every provider")
		assert.Equal(t, ownList, bm.Winner)
		assert.Equal(t, "openai: o1", providerCandidate(bm).Value)
		assert.True(t, providerCandidate(bm).Applied)
		assert.Contains(t, bm.Precedence, "refused for that provider in addition")
		am := rule(r, "allowed_models")
		assert.Equal(t, "none: no layer lists allowed models (blocked_models applies)", am.Winner)
		assert.False(t, providerCandidate(am).Applied, "the provider has no allow list")
		assert.Equal(t, []string{"o1"}, r.Effective.Providers[0].BlockedModels)
	})
	t.Run("a provider blocks a model and the company blocks another", func(t *testing.T) {
		r := build(t, "      blocked_models: [\"o1\"]\n", "      blocked_models: [\"gpt-4-turbo\"]\n")
		assert.Equal(t, "none: no layer lists allowed models (blocked_models applies)", rule(r, "allowed_models").Winner)
		bm := rule(r, "blocked_models")
		assert.Equal(t, "gpt-4-turbo", bm.Effective, "refused for every provider: the organization's list")
		assert.Equal(t, "union", bm.Winner)
		assert.Equal(t, "openai: o1", providerCandidate(bm).Value, "refused for that provider in addition")
		assert.Contains(t, bm.Precedence, "refused for every provider")
		assert.Equal(t, []string{"o1"}, r.Effective.Providers[0].BlockedModels)
	})
	t.Run("a provider allows some models and the company blocks one", func(t *testing.T) {
		r := build(t, "      allowed_models: [\"gpt-4o-mini\", \"gpt-4o\"]\n", "      blocked_models: [\"gpt-4o\"]\n")
		assert.Equal(t, ownList+"; blocked_models applies", rule(r, "allowed_models").Winner)
		assert.Equal(t, "gpt-4o", rule(r, "blocked_models").Effective)
	})
}
