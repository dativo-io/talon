package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/cache"
	"github.com/dativo-io/talon/internal/classifier"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/modelgov/modelgovtest"
	"github.com/dativo-io/talon/internal/secrets"
	"github.com/dativo-io/talon/internal/session"
	"github.com/dativo-io/talon/internal/testutil"
)

// Provider retention limits (#766) at the gateway: the rows of the issue, run
// against workspaces of one provider that serve one model, each over its own
// counting upstream. What reaches a workspace is counted there, so a refusal
// is proven by the upstream that was not asked and not by the status alone.

const (
	retentionAgentKey = "talon-gw-retention-001"
	retentionAgent    = "retention-bot"
	retentionTenant   = "test-tenant"
	retentionSession  = "sess-retention"
)

// Bodies of the three data tiers, as the classifier reads them.
var retentionBodies = map[int]string{
	0: `{"model":"` + modelgovtest.RetentionModel + `","max_tokens":32,"messages":[{"role":"user","content":"Summarize our public roadmap"}]}`,
	1: `{"model":"` + modelgovtest.RetentionModel + `","max_tokens":32,"messages":[{"role":"user","content":"Follow up with jane.doe@example.com about the roadmap"}]}`,
	2: `{"model":"` + modelgovtest.RetentionModel + `","max_tokens":32,"messages":[{"role":"user","content":"Customer IBAN is DE89370400440532013000"}]}`,
}

// retentionWorkspace stands in for one workspace of the provider: it counts
// what it is asked, remembers the key it was asked with, and fails when told
// to.
type retentionWorkspace struct {
	server *httptest.Server
	calls  atomic.Int64
	// status is what the workspace answers: 200, the status of a failure, or
	// 0 to drop the connection without an answer.
	status atomic.Int64
	// recoverAfter, when > 0, fails that many requests and answers afterwards.
	recoverAfter atomic.Int64
	lastKey      atomic.Value
}

func newRetentionWorkspace(t *testing.T, name string) *retentionWorkspace {
	t.Helper()
	ws := &retentionWorkspace{}
	ws.status.Store(http.StatusOK)
	ws.lastKey.Store("")
	ws.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := ws.calls.Add(1)
		key := r.Header.Get("x-api-key")
		if key == "" {
			key = strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		}
		ws.lastKey.Store(key)
		st := int(ws.status.Load())
		if ra := ws.recoverAfter.Load(); ra > 0 && n > ra {
			st = http.StatusOK
		}
		if st == 0 {
			// The request arrived and the connection dies without an answer:
			// the workspace may have processed it.
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					_ = conn.Close()
				}
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(st)
		if st != http.StatusOK {
			_, _ = w.Write([]byte(`{"type":"error","error":{"type":"overloaded_error","message":"workspace ` + name + ` is unavailable"}}`))
			return
		}
		if strings.HasSuffix(r.URL.Path, "/chat/completions") {
			_, _ = w.Write([]byte(`{"id":"cmpl_1","model":"` + modelgovtest.RetentionModel + `","choices":[{"message":{"role":"assistant","content":"answered by ` + name + `"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`))
			return
		}
		_, _ = w.Write([]byte(`{"id":"msg_1","type":"message","role":"assistant","model":"` + modelgovtest.RetentionModel + `","content":[{"type":"text","text":"answered by ` + name + `"}],"usage":{"input_tokens":10,"output_tokens":5}}`))
	}))
	t.Cleanup(ws.server.Close)
	return ws
}

// retentionSetup is what a test changes about the installation.
type retentionSetup struct {
	// orgMax and agentMax are max_provider_retention_days of the company and
	// of the use case; nil sets none.
	orgMax, agentMax *int
	// fallback is the chain of an entry, by entry name.
	fallback map[string][]string
	// config and override adjust the installation before the gateway is built.
	config   func(*GatewayConfig)
	override func(*PolicyOverride)
}

type retentionGateway struct {
	gw       *Gateway
	registry *RegistryHolder
	store    *evidence.Store
	sessions *session.Store
	ws       map[string]*retentionWorkspace
	handler  http.Handler
}

var retentionWorkspaces = []string{
	modelgovtest.WorkspaceZDR, modelgovtest.WorkspaceZDRBackup, modelgovtest.Workspace30d, modelgovtest.WorkspaceUndeclared,
}

func days(n int) *int { return &n }

// setupRetentionGateway is a gateway whose provider entries are the
// workspaces of the shared case table: each its own upstream and its own key,
// each declaring what the table says and nothing more.
func setupRetentionGateway(t *testing.T, setup retentionSetup) *retentionGateway {
	t.Helper()
	dir := t.TempDir()
	out := &retentionGateway{ws: map[string]*retentionWorkspace{}}
	providers := map[string]ProviderConfig{}
	for _, name := range retentionWorkspaces {
		ws := newRetentionWorkspace(t, name)
		out.ws[name] = ws
		p := ProviderConfig{Enabled: true, BaseURL: ws.server.URL, SecretName: name + "-key", APIFamily: "anthropic", Region: "US"}
		if d, ok := modelgovtest.RetentionDeclarations[name]; ok {
			p.ProviderRetentionDays = days(d)
		}
		for _, target := range setup.fallback[name] {
			p.Fallback = append(p.Fallback, FallbackTarget{Provider: target})
		}
		providers[name] = p
	}
	cfg := &GatewayConfig{
		Enabled:            true,
		ListenPrefix:       "/v1/proxy",
		Providers:          providers,
		OrganizationPolicy: OrganizationPolicy{Defaults: OrgDefaults{PIIAction: "warn", ResponsePIIAction: "allow", DailyCost: 100, MonthlyCost: 2000}},
		Timeouts:           TimeoutsConfig{ConnectTimeout: "5s", RequestTimeout: "30s", StreamIdleTimeout: "60s"},
		RateLimits:         RateLimitsConfig{GlobalRequestsPerMin: DefaultGlobalRPM, PerAgentRequestsPerMin: DefaultPerAgentRPM},
	}
	if setup.orgMax != nil {
		cfg.OrganizationPolicy.Constraints.Egress = &EgressPolicyConfig{MaxProviderRetentionDays: setup.orgMax}
	}
	override := &PolicyOverride{PIIAction: "warn", MaxDailyCost: 100, MaxMonthlyCost: 2000, MaxSessionCost: 50}
	if setup.agentMax != nil {
		override.Egress = &EgressPolicyConfig{MaxProviderRetentionDays: setup.agentMax}
	}
	if setup.config != nil {
		setup.config(cfg)
	}
	if setup.override != nil {
		setup.override(override)
	}
	require.NoError(t, cfg.Validate())

	var err error
	out.store, err = evidence.NewStore(filepath.Join(dir, "e.db"), testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = out.store.Close() })
	secStore, err := secrets.NewSecretStore(filepath.Join(dir, "s.db"), testutil.TestEncryptionKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = secStore.Close() })
	acl := secrets.ACL{Tenants: []string{retentionTenant}, Agents: []string{"*"}}
	for name := range providers {
		require.NoError(t, secStore.Set(context.Background(), name+"-key", []byte("sk-ant-test-"+name), acl))
	}
	out.sessions, err = session.NewStore(filepath.Join(dir, "sess.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = out.sessions.Close() })

	out.registry = NewRegistryHolder(testRegistry(testIdentity(retentionAgent, retentionTenant, retentionAgentKey, override)))
	out.gw, err = NewGateway(cfg, out.registry, classifier.MustNewScanner(), out.store, secStore, testGatewayPolicy(t), testTableEstimator)
	require.NoError(t, err)
	out.gw.SetSessionStore(out.sessions)
	out.gw.SetPricingCurrency("USD")
	r := chi.NewRouter()
	r.Route("/v1/proxy", func(r chi.Router) { r.Handle("/*", out.gw) })
	out.handler = r
	return out
}

// ask sends a request to an entry on the endpoint of its API family, in one
// session.
func (g *retentionGateway) ask(entry, body string) *httptest.ResponseRecorder {
	path := "/v1/messages"
	if g.gw.config.providerAPIFamily(entry) == "openai" {
		path = "/v1/chat/completions"
	}
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/proxy/"+entry+path, bytes.NewBufferString(body))
	req.Header.Set("Authorization", "Bearer "+retentionAgentKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Talon-Session-ID", retentionSession)
	rec := httptest.NewRecorder()
	g.handler.ServeHTTP(rec, req)
	return rec
}

// calls is what each workspace was asked, by entry name.
func (g *retentionGateway) calls() map[string]int64 {
	out := map[string]int64{}
	for name, ws := range g.ws {
		if n := ws.calls.Load(); n > 0 {
			out[name] = n
		}
	}
	return out
}

// final is the request's own record, the last one written.
func (g *retentionGateway) final(t *testing.T) *evidence.Evidence {
	t.Helper()
	records, err := g.store.List(context.Background(), retentionTenant, retentionAgent, time.Time{}, time.Time{}, 50)
	require.NoError(t, err)
	for i := range records {
		if records[i].InvocationType == "gateway" {
			return &records[i]
		}
	}
	require.FailNow(t, "no gateway record")
	return nil
}

// assertNothingHeld: a request that ended holds no claim on the agent's caps
// and no reservation on the session's.
func (g *retentionGateway) assertNothingHeld(t *testing.T) {
	t.Helper()
	assert.Zero(t, g.gw.agentInflight.pending(agentInflightKey(testIdentity(retentionAgent, retentionTenant, "", nil))), "no claim on the agent's caps is left")
	sess, err := g.sessions.GetByExternal(context.Background(), retentionTenant, retentionAgent, retentionSession)
	if err == nil && sess != nil {
		assert.Zero(t, sess.ReservedCost, "no session reservation is left")
	}
}

// sessionSpend is what the session has been charged.
func (g *retentionGateway) sessionSpend(t *testing.T) float64 {
	t.Helper()
	sess, err := g.sessions.GetByExternal(context.Background(), retentionTenant, retentionAgent, retentionSession)
	if err != nil || sess == nil {
		return 0
	}
	return sess.TotalCost
}

func retentionErrorType(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var body struct {
		Error struct {
			Type string `json:"type"`
		} `json:"error"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body), rec.Body.String())
	return body.Error.Type
}

// retentionLevel is where a row's limit is set.
func retentionLevel(row modelgovtest.RetentionCase, level modelgovtest.Level) (orgMax, agentMax *int) {
	if row.Max == nil {
		return nil, nil
	}
	if level == modelgovtest.Company || level == modelgovtest.Both {
		orgMax = days(*row.Max)
	}
	if level == modelgovtest.UseCase || level == modelgovtest.Both {
		agentMax = days(*row.Max)
	}
	return orgMax, agentMax
}

// TestRetention_AcceptanceMatrix runs the nine rows of the issue, each with
// its limit at the company, at the use case and at both. An allowed row is
// one request to the workspace that was asked and none to any other; a
// refused row is no request to any workspace, nothing charged, nothing held
// and a signed record that names the declaration, the limit and its layer.
func TestRetention_AcceptanceMatrix(t *testing.T) {
	for _, row := range modelgovtest.RetentionCases {
		for _, level := range row.Levels() {
			t.Run(row.Name+"/"+string(level), func(t *testing.T) {
				orgMax, agentMax := retentionLevel(row, level)
				setup := retentionSetup{orgMax: orgMax, agentMax: agentMax}
				if row.Backup != "" {
					setup.fallback = map[string][]string{row.Asked: {row.Backup}}
				}
				g := setupRetentionGateway(t, setup)
				if row.Backup != "" {
					g.ws[row.Asked].status.Store(http.StatusServiceUnavailable)
				}

				rec := g.ask(row.Asked, retentionBodies[0])
				ev := g.final(t)
				require.True(t, g.store.VerifyRecord(ev), "the record verifies")
				g.assertNothingHeld(t)
				t.Logf("row %q at %s: status %d, upstream calls %v", row.Name, level, rec.Code, g.calls())

				switch {
				case row.Backup != "" && row.Recovers:
					require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
					assert.Equal(t, map[string]int64{row.Asked: 1, row.Backup: 1}, g.calls(), "the entry that failed, then the eligible backup")
					assert.Contains(t, rec.Body.String(), "answered by "+row.Backup)
					assert.Equal(t, "sk-ant-test-"+row.Backup, g.ws[row.Backup].lastKey.Load(), "the backup is asked with its own key")
					require.NotNil(t, ev.EgressDecision)
					assert.Equal(t, row.Backup, ev.EgressDecision.Provider, "the record is about the entry that answered")
					require.NotNil(t, ev.EgressDecision.Retention)
					assert.Equal(t, modelgovtest.RetentionEntry(row.Backup).RetentionDays, ev.EgressDecision.Retention.DeclaredDays)
					assert.Equal(t, EgressActionAllow, ev.EgressDecision.Retention.Decision)
					require.NotNil(t, ev.Failover)
					assert.Empty(t, ev.Failover.SkippedCandidates)
				case row.Backup != "":
					require.Equal(t, http.StatusServiceUnavailable, rec.Code, "the caller is told the failure of the entry it asked: %s", rec.Body.String())
					assert.Equal(t, map[string]int64{row.Asked: 1}, g.calls(), "the backup outside the limit is not asked")
					require.NotNil(t, ev.Failover)
					require.Len(t, ev.Failover.SkippedCandidates, 1)
					skipped := ev.Failover.SkippedCandidates[0]
					assert.Equal(t, row.Backup, skipped.Provider, "the skipped candidate is named")
					assert.Equal(t, "gateway_policy", skipped.Filter)
					assert.True(t, strings.HasPrefix(skipped.Reason, EgressReasonRetention+":"), skipped.Reason)
					assert.Contains(t, skipped.Reason, "30 days")
					assert.Equal(t, evidence.FailoverRoleFailClosed, ev.Failover.Role)
				case row.Allowed:
					require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
					assert.Equal(t, map[string]int64{row.Asked: 1}, g.calls(), "one request, to the entry that was asked")
					assert.Equal(t, "sk-ant-test-"+row.Asked, g.ws[row.Asked].lastKey.Load())
					assert.True(t, ev.PolicyDecision.Allowed)
					if row.Max == nil {
						assert.Nil(t, ev.EgressDecision, "without a limit or a rule the record has no egress section, as before")
						break
					}
					require.NotNil(t, ev.EgressDecision)
					assert.Equal(t, EgressActionAllow, ev.EgressDecision.Decision)
					require.NotNil(t, ev.EgressDecision.Retention)
					assert.Equal(t, row.Entry().RetentionDays, ev.EgressDecision.Retention.DeclaredDays)
					assert.Equal(t, *row.Max, ev.EgressDecision.Retention.MaxDays)
					assert.Equal(t, EgressActionAllow, ev.EgressDecision.Retention.Decision)
				default:
					require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
					assert.Empty(t, g.calls(), "no workspace is asked")
					assert.Equal(t, EgressReasonRetention, retentionErrorType(t, rec))
					assert.False(t, ev.PolicyDecision.Allowed)
					require.NotEmpty(t, ev.PolicyDecision.Reasons)
					assert.True(t, strings.HasPrefix(ev.PolicyDecision.Reasons[0], EgressReasonRetention+":"), ev.PolicyDecision.Reasons[0])
					assert.Zero(t, ev.Execution.Cost, "nothing is charged")
					assert.Zero(t, g.sessionSpend(t), "nothing is charged to the session")
					require.NotNil(t, ev.EgressDecision)
					assert.Equal(t, row.Asked, ev.EgressDecision.Provider)
					assert.Equal(t, EgressActionDeny, ev.EgressDecision.Decision)
					assert.Equal(t, EgressReasonRetention, ev.EgressDecision.Reason)
					assert.Equal(t, "max_provider_retention_days", ev.EgressDecision.MatchedRule)
					r := ev.EgressDecision.Retention
					require.NotNil(t, r)
					assert.Equal(t, row.Entry().RetentionDays, r.DeclaredDays, "the declaration as it was made; none is recorded as none")
					assert.Equal(t, *row.Max, r.MaxDays)
					assert.Equal(t, EgressActionDeny, r.Decision)
					wantSource := evidence.EgressSourceOrganization
					if level == modelgovtest.UseCase {
						wantSource = evidence.EgressSourceAgent
					}
					assert.Equal(t, wantSource, r.Source)
					assert.Equal(t, wantSource, ev.EgressDecision.Source)
				}
			})
		}
	}
}

// The stricter of the company's and the use case's limit is the one in
// force, whichever layer it is, and the record names that layer.
func TestRetention_StricterLayerWins(t *testing.T) {
	for _, tc := range []struct {
		name            string
		org, agent      int
		asked           string
		allowed         bool
		wantMax         int
		wantSource      string
		wantReasonLayer string
	}{
		{"company 0, use case 30: the 30-day workspace", 0, 30, modelgovtest.Workspace30d, false, 0, evidence.EgressSourceOrganization, "the organization policy"},
		{"company 30, use case 0: the 30-day workspace", 30, 0, modelgovtest.Workspace30d, false, 0, evidence.EgressSourceAgent, "the agent egress policy"},
		{"company 0, use case 30: the 0-day workspace", 0, 30, modelgovtest.WorkspaceZDR, true, 0, evidence.EgressSourceOrganization, ""},
		{"company 30, use case 0: the 0-day workspace", 30, 0, modelgovtest.WorkspaceZDR, true, 0, evidence.EgressSourceAgent, ""},
		{"company 30, use case 90: a looser use case does not widen", 7, 90, modelgovtest.Workspace30d, false, 7, evidence.EgressSourceOrganization, "the organization policy"},
		{"company 90, use case 30: both within", 90, 30, modelgovtest.Workspace30d, true, 30, evidence.EgressSourceAgent, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := setupRetentionGateway(t, retentionSetup{orgMax: days(tc.org), agentMax: days(tc.agent)})
			rec := g.ask(tc.asked, retentionBodies[0])
			ev := g.final(t)
			require.NotNil(t, ev.EgressDecision)
			r := ev.EgressDecision.Retention
			require.NotNil(t, r)
			assert.Equal(t, tc.wantMax, r.MaxDays, "the limit in force")
			assert.Equal(t, tc.wantSource, r.Source, "the layer whose limit it is")
			if tc.allowed {
				require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
				assert.Equal(t, map[string]int64{tc.asked: 1}, g.calls())
				return
			}
			require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
			assert.Empty(t, g.calls())
			assert.Contains(t, rec.Body.String(), tc.wantReasonLayer)
		})
	}
}

// The limit holds for every data tier: it is no tier rule, and content that
// classifies lower does not get past it.
func TestRetention_EveryDataTier(t *testing.T) {
	for tier := 0; tier <= 2; tier++ {
		for _, layer := range []string{"company", "use case"} {
			t.Run(layer+"/tier "+string(rune('0'+tier)), func(t *testing.T) {
				setup := retentionSetup{orgMax: days(0)}
				if layer == "use case" {
					setup = retentionSetup{agentMax: days(0)}
				}
				g := setupRetentionGateway(t, setup)

				refused := g.ask(modelgovtest.Workspace30d, retentionBodies[tier])
				require.Equal(t, http.StatusForbidden, refused.Code, refused.Body.String())
				assert.Equal(t, EgressReasonRetention, retentionErrorType(t, refused))
				ev := g.final(t)
				assert.Equal(t, tier, ev.Classification.InputTier, "the body is of the tier the case names")
				require.NotNil(t, ev.EgressDecision)
				assert.Equal(t, tier, ev.EgressDecision.Tier)
				assert.Empty(t, g.calls())

				allowed := g.ask(modelgovtest.WorkspaceZDR, retentionBodies[tier])
				require.Equal(t, http.StatusOK, allowed.Code, allowed.Body.String())
				assert.Equal(t, map[string]int64{modelgovtest.WorkspaceZDR: 1}, g.calls())
			})
		}
	}
}

// A retention limit and the other destination rules are separate conditions:
// a destination must pass each, none stands in for another, and a rule that
// names the entry, a wildcard or a region does not answer for its retention.
func TestRetention_BesideOtherDestinationRules(t *testing.T) {
	t0 := TierPublic
	tierRule := func(rule EgressRule) *EgressPolicyConfig {
		rule.Tier = &t0
		return &EgressPolicyConfig{DefaultAction: EgressActionAllow, MaxProviderRetentionDays: days(0), Rules: []EgressRule{rule}}
	}
	for _, tc := range []struct {
		name     string
		egress   *EgressPolicyConfig
		override func(*PolicyOverride)
		asked    string
		status   int
		code     string
		// retentionRecorded: the record carries what the limit made of the
		// entry, whoever refused.
		retentionRecorded bool
	}{
		{"a rule naming the 30-day workspace does not admit it", tierRule(EgressRule{AllowedProviders: []string{modelgovtest.Workspace30d}}), nil, modelgovtest.Workspace30d, http.StatusForbidden, EgressReasonRetention, true},
		{"a wildcard rule does not admit it", tierRule(EgressRule{AllowedProviders: []string{"*"}}), nil, modelgovtest.Workspace30d, http.StatusForbidden, EgressReasonRetention, true},
		{"a region rule does not admit it", tierRule(EgressRule{AllowedRegions: []string{"US"}}), nil, modelgovtest.Workspace30d, http.StatusForbidden, EgressReasonRetention, true},
		{"an undeclared workspace in an allowed region is refused", tierRule(EgressRule{AllowedRegions: []string{"US"}}), nil, modelgovtest.WorkspaceUndeclared, http.StatusForbidden, EgressReasonRetention, true},
		{"a 0-day workspace the tier rule refuses stays refused, by the tier rule", tierRule(EgressRule{AllowedRegions: []string{"EU"}}), nil, modelgovtest.WorkspaceZDR, http.StatusForbidden, EgressReasonTierDestination, true},
		{"refused by both: the tier rule is the code, as before the limit", tierRule(EgressRule{AllowedRegions: []string{"EU"}}), nil, modelgovtest.Workspace30d, http.StatusForbidden, EgressReasonTierDestination, true},
		{"a 0-day workspace both permit is asked", tierRule(EgressRule{AllowedRegions: []string{"US"}}), nil, modelgovtest.WorkspaceZDR, http.StatusOK, "", true},
		{"a 0-day workspace off the use case's provider list is refused by the list", tierRule(EgressRule{AllowedProviders: []string{"*"}}), func(o *PolicyOverride) {
			o.AllowedProviders = []string{modelgovtest.Workspace30d}
		}, modelgovtest.WorkspaceZDR, http.StatusForbidden, "provider_not_allowed", false},
		{"a 30-day workspace on the use case's provider list is refused by the limit", tierRule(EgressRule{AllowedProviders: []string{"*"}}), func(o *PolicyOverride) {
			o.AllowedProviders = []string{modelgovtest.Workspace30d}
		}, modelgovtest.Workspace30d, http.StatusForbidden, EgressReasonRetention, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := setupRetentionGateway(t, retentionSetup{
				config:   func(c *GatewayConfig) { c.OrganizationPolicy.Constraints.Egress = tc.egress },
				override: tc.override,
			})
			rec := g.ask(tc.asked, retentionBodies[0])
			require.Equal(t, tc.status, rec.Code, rec.Body.String())
			ev := g.final(t)
			if tc.status == http.StatusOK {
				assert.Equal(t, map[string]int64{tc.asked: 1}, g.calls())
			} else {
				assert.Empty(t, g.calls(), "no workspace is asked")
				assert.Equal(t, tc.code, retentionErrorType(t, rec))
			}
			if !tc.retentionRecorded {
				assert.Nil(t, ev.EgressDecision, "a refusal by another control says nothing about the egress rules")
				return
			}
			require.NotNil(t, ev.EgressDecision)
			require.NotNil(t, ev.EgressDecision.Retention)
			assert.Equal(t, modelgovtest.RetentionEntry(tc.asked).RetentionDays, ev.EgressDecision.Retention.DeclaredDays)
			if tc.code == EgressReasonTierDestination {
				assert.Equal(t, EgressReasonTierDestination, ev.EgressDecision.Reason, "the tier rule is the decisive one")
				assert.Equal(t, "tier_0", ev.EgressDecision.MatchedRule)
			}
		})
	}
}

// The limit is one number for every data tier and nothing chooses an entry by
// content. Keeping content with personal data on the zero-retention workspace
// while other content may use the 30-day one is a tier rule that names the
// workspace: the rule refuses, the caller picks the entry. A refused request
// reaches no workspace, also with a permitted, healthy backup in the chain,
// and a failing zero-retention workspace does not hand such content to the
// 30-day one.
func TestRetention_PersonalDataOnOneWorkspaceIsATierRule(t *testing.T) {
	t0, t1, t2 := TierPublic, TierInternal, TierConfidential
	byTier := func(c *GatewayConfig) {
		c.OrganizationPolicy.Defaults.Retry = &RetryConfig{MaxAttempts: 1, InitialBackoff: "1ms", MaxBackoff: "2ms"}
		c.OrganizationPolicy.Constraints.Egress = &EgressPolicyConfig{
			DefaultAction: EgressActionDeny,
			Rules: []EgressRule{
				{Tier: &t0, AllowedProviders: []string{modelgovtest.Workspace30d, modelgovtest.WorkspaceZDR}},
				{Tier: &t1, AllowedProviders: []string{modelgovtest.WorkspaceZDR}},
				{Tier: &t2, AllowedProviders: []string{modelgovtest.WorkspaceZDR}},
			},
		}
	}

	t.Run("content without personal data is answered by the 30-day workspace", func(t *testing.T) {
		g := setupRetentionGateway(t, retentionSetup{config: byTier})
		rec := g.ask(modelgovtest.Workspace30d, retentionBodies[0])
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Equal(t, map[string]int64{modelgovtest.Workspace30d: 1}, g.calls())
		assert.Nil(t, g.final(t).EgressDecision.Retention, "no limit is set: the record carries no retention fact")
	})

	for tier := 1; tier <= 2; tier++ {
		t.Run("content of tier "+string(rune('0'+tier))+" is refused there and not moved", func(t *testing.T) {
			g := setupRetentionGateway(t, retentionSetup{
				config:   byTier,
				fallback: map[string][]string{modelgovtest.Workspace30d: {modelgovtest.WorkspaceZDR}},
			})
			rec := g.ask(modelgovtest.Workspace30d, retentionBodies[tier])
			require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
			assert.Equal(t, EgressReasonTierDestination, retentionErrorType(t, rec))
			assert.Empty(t, g.calls(), "neither the refused workspace nor the permitted one behind it is asked")
			ev := g.final(t)
			require.NotNil(t, ev.EgressDecision)
			assert.Equal(t, tier, ev.EgressDecision.Tier)
			assert.Nil(t, ev.Failover, "a refusal starts no failover")
			g.assertNothingHeld(t)

			sent := g.ask(modelgovtest.WorkspaceZDR, retentionBodies[tier])
			require.Equal(t, http.StatusOK, sent.Code, "the caller sends it to the permitted entry: %s", sent.Body.String())
			assert.Equal(t, map[string]int64{modelgovtest.WorkspaceZDR: 1}, g.calls())
		})
	}

	t.Run("a failing zero-retention workspace does not hand personal data to the 30-day one", func(t *testing.T) {
		g := setupRetentionGateway(t, retentionSetup{
			config:   byTier,
			fallback: map[string][]string{modelgovtest.WorkspaceZDR: {modelgovtest.Workspace30d}},
		})
		g.ws[modelgovtest.WorkspaceZDR].status.Store(http.StatusServiceUnavailable)

		for tier := 1; tier <= 2; tier++ {
			rec := g.ask(modelgovtest.WorkspaceZDR, retentionBodies[tier])
			require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
			assert.Equal(t, map[string]int64{modelgovtest.WorkspaceZDR: int64(2 * tier)}, g.calls(), "the failure and its retry; the backup is not asked")
			ev := g.final(t)
			require.NotNil(t, ev.Failover)
			require.Len(t, ev.Failover.SkippedCandidates, 1)
			assert.Equal(t, modelgovtest.Workspace30d, ev.Failover.SkippedCandidates[0].Provider)
			assert.True(t, strings.HasPrefix(ev.Failover.SkippedCandidates[0].Reason, EgressReasonTierDestination+":"), ev.Failover.SkippedCandidates[0].Reason)
			assert.True(t, g.store.VerifyRecord(ev))
			g.assertNothingHeld(t)
		}

		// Control: the same failure with content the 30-day workspace may
		// receive is answered by it.
		plain := g.ask(modelgovtest.WorkspaceZDR, retentionBodies[0])
		require.Equal(t, http.StatusOK, plain.Code, plain.Body.String())
		assert.Equal(t, int64(1), g.ws[modelgovtest.Workspace30d].calls.Load())
	})
}

// Two entries at one address serve one model with one key and are told apart
// by nothing but their names and what the operator declares for each: the
// request is judged by the declaration of the entry it names.
func TestRetention_AliasesAreJudgedByTheirOwnDeclaration(t *testing.T) {
	const strict, loose = "claude-zdr", "claude-default"
	shared := newRetentionWorkspace(t, "shared")
	g := setupRetentionGateway(t, retentionSetup{orgMax: days(0), config: func(c *GatewayConfig) {
		for name, declared := range map[string]*int{strict: days(0), loose: nil} {
			c.Providers[name] = ProviderConfig{
				Enabled: true, BaseURL: shared.server.URL, SecretName: modelgovtest.WorkspaceZDR + "-key",
				APIFamily: "anthropic", Region: "US", ProviderRetentionDays: declared,
			}
		}
	}})

	refused := g.ask(loose, retentionBodies[0])
	require.Equal(t, http.StatusForbidden, refused.Code, refused.Body.String())
	assert.Equal(t, EgressReasonRetention, retentionErrorType(t, refused))
	assert.Contains(t, refused.Body.String(), loose, "the refusal names the entry that was asked")
	assert.Contains(t, refused.Body.String(), "declares no retention period")
	assert.Zero(t, shared.calls.Load(), "the address is not asked through the entry that declares nothing")

	allowed := g.ask(strict, retentionBodies[0])
	require.Equal(t, http.StatusOK, allowed.Code, allowed.Body.String())
	assert.Equal(t, int64(1), shared.calls.Load(), "the same address is asked through the entry that declares 0 days")
	ev := g.final(t)
	require.NotNil(t, ev.EgressDecision)
	assert.Equal(t, strict, ev.EgressDecision.Provider)
	assert.Empty(t, g.calls(), "no other workspace is asked")
}

// A name alone says nothing about retention: an entry called "anthropic", or
// one whose name says "zdr", declares nothing until the operator does.
func TestRetention_IsNeverInferredFromAName(t *testing.T) {
	up := newRetentionWorkspace(t, "named")
	g := setupRetentionGateway(t, retentionSetup{orgMax: days(30), config: func(c *GatewayConfig) {
		for _, name := range []string{"anthropic", "anthropic-zero-data-retention"} {
			c.Providers[name] = ProviderConfig{Enabled: true, BaseURL: up.server.URL, SecretName: modelgovtest.WorkspaceZDR + "-key", APIFamily: "anthropic", Region: "US"}
		}
	}})
	for _, name := range []string{"anthropic", "anthropic-zero-data-retention"} {
		rec := g.ask(name, retentionBodies[0])
		require.Equal(t, http.StatusForbidden, rec.Code, "%s: %s", name, rec.Body.String())
		assert.Equal(t, EgressReasonRetention, retentionErrorType(t, rec))
		assert.Nil(t, g.gw.config.DestinationEntry(name).RetentionDays)
	}
	assert.Zero(t, up.calls.Load())
}

// A refusal is final: the request is not sent to another entry, however
// healthy and however eligible the chain's next one is.
func TestRetention_ADeniedPrimaryIsNotRerouted(t *testing.T) {
	g := setupRetentionGateway(t, retentionSetup{
		orgMax:   days(0),
		fallback: map[string][]string{modelgovtest.Workspace30d: {modelgovtest.WorkspaceZDR}},
	})
	rec := g.ask(modelgovtest.Workspace30d, retentionBodies[0])
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Equal(t, EgressReasonRetention, retentionErrorType(t, rec))
	assert.Empty(t, g.calls(), "neither the refused entry nor its healthy, eligible backup is asked")
	ev := g.final(t)
	assert.Nil(t, ev.Failover, "a refusal starts no failover")
	g.assertNothingHeld(t)
}

// Retries and fallback under a limit: a retry asks the same entry again, the
// chain passes over every entry outside the limit and stops at the first
// eligible one, and a chain with no eligible entry left answers the failure of
// the entry that was asked.
func TestRetention_RetriesAndExhaustedChains(t *testing.T) {
	retry := func(c *GatewayConfig) {
		c.OrganizationPolicy.Defaults.Retry = &RetryConfig{MaxAttempts: 1, InitialBackoff: "1ms", MaxBackoff: "2ms"}
	}

	t.Run("a retry stays on the entry that was asked", func(t *testing.T) {
		g := setupRetentionGateway(t, retentionSetup{
			orgMax: days(0), config: retry,
			fallback: map[string][]string{modelgovtest.WorkspaceZDR: {modelgovtest.Workspace30d, modelgovtest.WorkspaceZDRBackup}},
		})
		g.ws[modelgovtest.WorkspaceZDR].status.Store(http.StatusServiceUnavailable)
		g.ws[modelgovtest.WorkspaceZDR].recoverAfter.Store(1)
		rec := g.ask(modelgovtest.WorkspaceZDR, retentionBodies[0])
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Equal(t, map[string]int64{modelgovtest.WorkspaceZDR: 2}, g.calls(), "the failure and the retry; no backup")
		g.assertNothingHeld(t)
	})

	t.Run("the chain passes over the 30-day and the undeclared entry and stops at the eligible one", func(t *testing.T) {
		g := setupRetentionGateway(t, retentionSetup{
			orgMax: days(0), config: retry,
			fallback: map[string][]string{modelgovtest.WorkspaceZDR: {modelgovtest.Workspace30d, modelgovtest.WorkspaceUndeclared, modelgovtest.WorkspaceZDRBackup}},
		})
		g.ws[modelgovtest.WorkspaceZDR].status.Store(http.StatusServiceUnavailable)
		rec := g.ask(modelgovtest.WorkspaceZDR, retentionBodies[0])
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Equal(t, map[string]int64{modelgovtest.WorkspaceZDR: 2, modelgovtest.WorkspaceZDRBackup: 1}, g.calls(), "the failure, its retry, then the first eligible backup")
		ev := g.final(t)
		require.NotNil(t, ev.Failover)
		require.Len(t, ev.Failover.SkippedCandidates, 2)
		assert.Equal(t, modelgovtest.Workspace30d, ev.Failover.SkippedCandidates[0].Provider)
		assert.Contains(t, ev.Failover.SkippedCandidates[0].Reason, "is declared to keep data for 30 days")
		assert.Equal(t, modelgovtest.WorkspaceUndeclared, ev.Failover.SkippedCandidates[1].Provider)
		assert.Contains(t, ev.Failover.SkippedCandidates[1].Reason, "declares no retention period")
		for _, s := range ev.Failover.SkippedCandidates {
			assert.True(t, strings.HasPrefix(s.Reason, EgressReasonRetention+":"), s.Reason)
		}
		require.NotNil(t, ev.EgressDecision)
		assert.Equal(t, modelgovtest.WorkspaceZDRBackup, ev.EgressDecision.Provider)
		assert.True(t, g.store.VerifyRecord(ev))
		g.assertNothingHeld(t)
	})

	t.Run("no eligible entry is left", func(t *testing.T) {
		g := setupRetentionGateway(t, retentionSetup{
			orgMax: days(0), config: retry,
			fallback: map[string][]string{modelgovtest.WorkspaceZDR: {modelgovtest.Workspace30d, modelgovtest.WorkspaceUndeclared}},
		})
		g.ws[modelgovtest.WorkspaceZDR].status.Store(http.StatusServiceUnavailable)
		rec := g.ask(modelgovtest.WorkspaceZDR, retentionBodies[0])
		require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
		assert.Equal(t, map[string]int64{modelgovtest.WorkspaceZDR: 2}, g.calls(), "only the entry that was asked, and its retry")
		ev := g.final(t)
		require.NotNil(t, ev.Failover)
		assert.Equal(t, evidence.FailoverRoleFailClosed, ev.Failover.Role)
		assert.Len(t, ev.Failover.SkippedCandidates, 2)
		g.assertNothingHeld(t)
	})

	t.Run("the eligible backup fails too", func(t *testing.T) {
		g := setupRetentionGateway(t, retentionSetup{
			orgMax:   days(0),
			fallback: map[string][]string{modelgovtest.WorkspaceZDR: {modelgovtest.Workspace30d, modelgovtest.WorkspaceZDRBackup}},
		})
		g.ws[modelgovtest.WorkspaceZDR].status.Store(http.StatusServiceUnavailable)
		g.ws[modelgovtest.WorkspaceZDRBackup].status.Store(http.StatusServiceUnavailable)
		rec := g.ask(modelgovtest.WorkspaceZDR, retentionBodies[0])
		require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
		assert.Equal(t, map[string]int64{modelgovtest.WorkspaceZDR: 1, modelgovtest.WorkspaceZDRBackup: 1}, g.calls(), "the 30-day entry is not asked even when every eligible one fails")
		g.assertNothingHeld(t)
	})
}

// What #778 decides stays decided first: a request that cannot move to
// another entry does not move, and the limit is not even put to a candidate.
func TestRetention_FallbackPortabilityComesFirst(t *testing.T) {
	g := setupRetentionGateway(t, retentionSetup{
		orgMax:   days(0),
		fallback: map[string][]string{modelgovtest.WorkspaceZDR: {modelgovtest.WorkspaceZDRBackup}},
	})
	g.ws[modelgovtest.WorkspaceZDR].status.Store(http.StatusServiceUnavailable)
	// A file the entry holds: the backup, another workspace, cannot read it.
	body := `{"model":"` + modelgovtest.RetentionModel + `","max_tokens":32,"messages":[{"role":"user","content":[{"type":"document","source":{"type":"file","file_id":"file_011CNha8iCJcU1wXNR6q4V8w"}},{"type":"text","text":"Summarize"}]}]}`
	rec := g.ask(modelgovtest.WorkspaceZDR, body)
	require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	assert.Equal(t, map[string]int64{modelgovtest.WorkspaceZDR: 1}, g.calls(), "an eligible backup is still not asked for a request bound to the entry")
	ev := g.final(t)
	require.NotNil(t, ev.Failover)
	require.Len(t, ev.Failover.SkippedCandidates, 1)
	assert.Equal(t, portabilityFilter, ev.Failover.SkippedCandidates[0].Filter)
}

// A request the limit refuses does not read the semantic cache: an answer the
// entry gave while it was within the limit is not served once it is not.
func TestRetention_RefusedRequestDoesNotReadTheCache(t *testing.T) {
	// The cache keeps answers of chat completions that were scanned.
	g := setupRetentionGateway(t, retentionSetup{orgMax: days(0), config: func(c *GatewayConfig) {
		c.OrganizationPolicy.Defaults.ResponsePIIAction = "warn"
		for _, name := range retentionWorkspaces {
			p := c.Providers[name]
			p.APIFamily = "openai"
			c.Providers[name] = p
		}
	}})
	cacheStore, err := cache.NewStore(filepath.Join(t.TempDir(), "c.db"), testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = cacheStore.Close() })
	cachePolicy, err := cache.NewEvaluator(context.Background())
	require.NoError(t, err)
	g.gw.SetCache(cacheStore, cache.NewBM25(), nil, cachePolicy, true, 3600, nil, 0.9, 100)

	first := g.ask(modelgovtest.WorkspaceZDR, retentionBodies[0])
	require.Equal(t, http.StatusOK, first.Code, first.Body.String())
	entries, err := cacheStore.ListByTenant(context.Background(), retentionTenant)
	require.NoError(t, err)
	require.Len(t, entries, 1, "the answer is cached")
	hit := g.ask(modelgovtest.WorkspaceZDR, retentionBodies[0])
	require.Equal(t, http.StatusOK, hit.Code)
	require.Equal(t, map[string]int64{modelgovtest.WorkspaceZDR: 1}, g.calls(), "the second request is answered from the cache")

	// The operator corrects the declaration: the workspace keeps data 30 days.
	p := g.gw.config.Providers[modelgovtest.WorkspaceZDR]
	p.ProviderRetentionDays = days(30)
	g.gw.config.Providers[modelgovtest.WorkspaceZDR] = p

	refused := g.ask(modelgovtest.WorkspaceZDR, retentionBodies[0])
	require.Equal(t, http.StatusForbidden, refused.Code, "the cached answer is not served: %s", refused.Body.String())
	assert.Equal(t, EgressReasonRetention, retentionErrorType(t, refused))
	assert.NotContains(t, refused.Body.String(), "answered by")
	assert.Equal(t, map[string]int64{modelgovtest.WorkspaceZDR: 1}, g.calls())
	ev := g.final(t)
	assert.False(t, ev.PolicyDecision.Allowed)
	assert.False(t, ev.CacheHit, "the record is a refusal, not a cache hit")
}

// A refused request and a skipped candidate cost nothing: the day's spend,
// the session's spend and the claims on both caps are what the answered
// requests left.
func TestRetention_NothingChargedOrHeldForRefusals(t *testing.T) {
	g := setupRetentionGateway(t, retentionSetup{
		agentMax: days(0),
		fallback: map[string][]string{modelgovtest.WorkspaceZDR: {modelgovtest.Workspace30d}},
	})
	agent := testIdentity(retentionAgent, retentionTenant, "", nil)

	for i := 0; i < 3; i++ {
		rec := g.ask(modelgovtest.Workspace30d, retentionBodies[0])
		require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	}
	daily, _, unavailable := g.gw.agentCostTotals(context.Background(), agent)
	require.False(t, unavailable)
	assert.Zero(t, daily, "three refusals charge nothing")
	assert.Zero(t, g.sessionSpend(t))
	g.assertNothingHeld(t)

	// The entry that was asked fails and its only backup is outside the
	// limit: the failed attempt is all there is, and the backup adds nothing.
	g.ws[modelgovtest.WorkspaceZDR].status.Store(http.StatusServiceUnavailable)
	rec := g.ask(modelgovtest.WorkspaceZDR, retentionBodies[0])
	require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	assert.Equal(t, map[string]int64{modelgovtest.WorkspaceZDR: 1}, g.calls())
	g.assertNothingHeld(t)
	records, err := g.store.List(context.Background(), retentionTenant, retentionAgent, time.Time{}, time.Time{}, 50)
	require.NoError(t, err)
	for i := range records {
		if f := records[i].Failover; f != nil {
			assert.NotEqual(t, modelgovtest.Workspace30d, f.Provider, "no attempt is attributed to the entry outside the limit: %s", records[i].ID)
		}
		assert.True(t, g.store.VerifyRecord(&records[i]))
	}
	byProvider, err := g.store.CostByProvider(context.Background(), retentionTenant, "", time.Time{}, time.Now().Add(time.Hour))
	require.NoError(t, err)
	assert.Zero(t, byProvider[modelgovtest.Workspace30d], "no spend is attributed to the entry outside the limit")

	// An answered request after them is charged once, as ever.
	g.ws[modelgovtest.WorkspaceZDR].status.Store(http.StatusOK)
	ok := g.ask(modelgovtest.WorkspaceZDR, retentionBodies[0])
	require.Equal(t, http.StatusOK, ok.Code, ok.Body.String())
	g.assertNothingHeld(t)
	assert.Positive(t, g.sessionSpend(t), "the answered request is the session's spend")
}

// What an earlier attempt cost stays accounted when the next destination is
// refused. The entry that was asked receives the request and drops the
// connection: it may have processed it, so the attempt is charged its
// estimate. Its backup is outside the limit: it is skipped, receives nothing,
// is charged nothing and holds nothing, and it does not take the first
// attempt's charge with it.
func TestRetention_AnEarlierBillableAttemptStaysCharged(t *testing.T) {
	g := setupRetentionGateway(t, retentionSetup{
		agentMax: days(0),
		fallback: map[string][]string{modelgovtest.WorkspaceZDR: {modelgovtest.Workspace30d}},
	})
	agent := testIdentity(retentionAgent, retentionTenant, "", nil)
	g.ws[modelgovtest.WorkspaceZDR].status.Store(0)

	rec := g.ask(modelgovtest.WorkspaceZDR, retentionBodies[0])
	require.GreaterOrEqual(t, rec.Code, http.StatusInternalServerError, rec.Body.String())
	assert.Equal(t, map[string]int64{modelgovtest.WorkspaceZDR: 1}, g.calls(), "the entry outside the limit is not asked")

	daily, _, unavailable := g.gw.agentCostTotals(context.Background(), agent)
	require.False(t, unavailable)
	assert.Positive(t, daily, "the attempt that may have been processed is charged")
	assert.InDelta(t, daily, g.sessionSpend(t), 1e-9, "and is the session's spend")
	g.assertNothingHeld(t)

	byProvider, err := g.store.CostByProvider(context.Background(), retentionTenant, "", time.Time{}, time.Now().Add(time.Hour))
	require.NoError(t, err)
	assert.InDelta(t, daily, byProvider[modelgovtest.WorkspaceZDR], 1e-9, "the charge is the asked entry's")
	assert.Zero(t, byProvider[modelgovtest.Workspace30d], "no spend is attributed to the entry outside the limit")

	final := g.final(t)
	require.NotNil(t, final.Failover)
	require.Len(t, final.Failover.SkippedCandidates, 1)
	assert.Equal(t, modelgovtest.Workspace30d, final.Failover.SkippedCandidates[0].Provider)
	assert.Contains(t, final.Failover.SkippedCandidates[0].Reason, EgressReasonRetention)
	assert.True(t, g.store.VerifyRecord(final))
}

// The model list of an entry the limit refuses names nothing, and the
// provider is not asked for it.
func TestRetention_ModelListOfARefusedEntry(t *testing.T) {
	g := setupRetentionGateway(t, retentionSetup{orgMax: days(0), config: func(c *GatewayConfig) {
		for _, name := range retentionWorkspaces {
			p := c.Providers[name]
			p.APIFamily = "openai"
			c.Providers[name] = p
		}
	}})
	list := func(entry string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/proxy/"+entry+"/v1/models", nil)
		req.Header.Set("Authorization", "Bearer "+retentionAgentKey)
		rec := httptest.NewRecorder()
		g.handler.ServeHTTP(rec, req)
		return rec
	}
	for _, entry := range []string{modelgovtest.Workspace30d, modelgovtest.WorkspaceUndeclared} {
		rec := list(entry)
		require.Equal(t, http.StatusForbidden, rec.Code, "%s: %s", entry, rec.Body.String())
		assert.Equal(t, EgressReasonRetention, retentionErrorType(t, rec))
	}
	assert.Empty(t, g.calls(), "the provider is not asked for a list nothing on it may be used from")
	_ = list(modelgovtest.WorkspaceZDR)
	assert.Equal(t, map[string]int64{modelgovtest.WorkspaceZDR: 1}, g.calls(), "an entry within the limit is asked for its list")
}

// What the configuration accepts: a declaration and a limit are whole numbers
// of days from 0 up, 0 is a value of its own and not the absence of one, and
// an entry declared to keep nothing is not one Talon makes store responses.
func TestRetention_ConfigurationValues(t *testing.T) {
	// The file as an operator writes it, read by the loader serve uses:
	// strict decoding, defaults and validation.
	parse := func(t *testing.T, provider, constraints string) (*GatewayConfig, error) {
		t.Helper()
		indent := func(block string) string {
			if block == "" {
				return ""
			}
			return "  " + strings.ReplaceAll(strings.TrimSuffix(block, "\n"), "\n", "\n  ") + "\n"
		}
		file := "gateway:\n  enabled: true\n  providers:\n    acme:\n      enabled: true\n      base_url: https://llm.example.com\n      secret_name: acme-key\n" + indent(provider) +
			"  organization_policy:\n    constraints:\n" + indent(constraints)
		path := filepath.Join(t.TempDir(), "talon.config.yaml")
		require.NoError(t, os.WriteFile(path, []byte(file), 0o600))
		return LoadGatewayConfig(path)
	}
	noLimit := "    max_data_tier: 2\n"

	t.Run("omitted is not zero", func(t *testing.T) {
		cfg, err := parse(t, "", noLimit)
		require.NoError(t, err)
		assert.Nil(t, cfg.Providers["acme"].ProviderRetentionDays, "an entry that declares nothing declares nothing")
		assert.Nil(t, cfg.OrganizationPolicy.Constraints.Egress, "no limit is no egress block")
		assert.Nil(t, cfg.DestinationEntry("acme").RetentionDays)
		dest := cfg.CompanyDestinations("talon.config.yaml").Organization
		assert.Nil(t, dest.Egress)
	})
	t.Run("zero is declared", func(t *testing.T) {
		cfg, err := parse(t, "    provider_retention_days: 0\n", "    egress:\n      max_provider_retention_days: 0\n")
		require.NoError(t, err)
		require.NotNil(t, cfg.Providers["acme"].ProviderRetentionDays)
		assert.Zero(t, *cfg.Providers["acme"].ProviderRetentionDays)
		require.NotNil(t, cfg.OrganizationPolicy.Constraints.Egress)
		require.NotNil(t, cfg.OrganizationPolicy.Constraints.Egress.MaxProviderRetentionDays)
		assert.Zero(t, *cfg.OrganizationPolicy.Constraints.Egress.MaxProviderRetentionDays)
		require.NotNil(t, cfg.DestinationEntry("acme").RetentionDays)
		dest := cfg.CompanyDestinations("talon.config.yaml").Organization
		require.NotNil(t, dest.Egress)
		require.NotNil(t, dest.Egress.MaxProviderRetentionDays)
		assert.Zero(t, *dest.Egress.MaxProviderRetentionDays)
	})
	t.Run("a limit beside rules", func(t *testing.T) {
		cfg, err := parse(t, "    provider_retention_days: 30\n", "    egress:\n      default_action: deny\n      max_provider_retention_days: 30\n      rules:\n        - tier: public\n          allowed_providers: [\"*\"]\n")
		require.NoError(t, err)
		e := cfg.OrganizationPolicy.Constraints.Egress
		assert.Equal(t, EgressActionDeny, e.DefaultAction)
		assert.Len(t, e.Rules, 1)
		assert.Equal(t, 30, *e.MaxProviderRetentionDays)
	})

	for _, tc := range []struct {
		name, provider, constraints, want string
	}{
		{"a negative declaration", "    provider_retention_days: -1\n", noLimit, `provider "acme": provider_retention_days must be 0 or more, got -1`},
		{"a negative limit", "", "    egress:\n      max_provider_retention_days: -30\n", "organization_policy.constraints.egress: max_provider_retention_days must be 0 or more, got -30"},
		{"a declaration in words", "    provider_retention_days: thirty\n", noLimit, `provider "acme": provider_retention_days must be a whole number of days, got thirty`},
		{"a limit in words", "", "    egress:\n      max_provider_retention_days: none\n", "max_provider_retention_days must be a whole number of days, got none"},
		{"a quoted declaration", "    provider_retention_days: \"0\"\n", noLimit, "provider_retention_days must be a whole number of days, got 0"},
		// The decoder would make 1 day of 1.5 and 0 days of 0.5.
		{"a declaration of part of a day", "    provider_retention_days: 1.5\n", noLimit, "provider_retention_days must be a whole number of days, got 1.5"},
		{"a declaration of half a day is not 0 days", "    provider_retention_days: 0.5\n", noLimit, "provider_retention_days must be a whole number of days, got 0.5"},
		{"a limit of part of a day", "", "    egress:\n      max_provider_retention_days: 0.5\n", "max_provider_retention_days must be a whole number of days, got 0.5"},
		{"a declaration that is a list", "    provider_retention_days: [0]\n", noLimit, "provider_retention_days must be a whole number of days"},
		// An empty value would decode as no declaration and no limit.
		{"a declaration without a value", "    provider_retention_days:\n", noLimit, "provider_retention_days must be a whole number of days, got no value"},
		{"a limit without a value", "", "    egress:\n      max_provider_retention_days:\n", "max_provider_retention_days must be a whole number of days, got no value"},
		{"a limit that is true", "", "    egress:\n      max_provider_retention_days: true\n", "max_provider_retention_days must be a whole number of days, got true"},
		{"a misspelt declaration", "    provider_retention_day: 0\n", noLimit, "field provider_retention_day not found"},
		{"a misspelt limit", "", "    egress:\n      max_retention_days: 0\n", "field max_retention_days not found"},
		{"0 days beside force_true", "    provider_retention_days: 0\n    responses_store_mode: force_true\n", noLimit, "provider_retention_days: 0 cannot stand beside responses_store_mode: force_true"},
		{"0 days beside force_if_absent", "    provider_retention_days: 0\n    responses_store_mode: force_if_absent\n", noLimit, "provider_retention_days: 0 cannot stand beside responses_store_mode: force_if_absent"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parse(t, tc.provider, tc.constraints)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}

	for _, tc := range []struct{ name, provider string }{
		{"0 days beside preserve", "    provider_retention_days: 0\n    responses_store_mode: preserve\n"},
		{"0 days and no store mode", "    provider_retention_days: 0\n"},
		{"30 days beside force_true", "    provider_retention_days: 30\n    responses_store_mode: force_true\n"},
		{"30 days beside force_if_absent", "    provider_retention_days: 30\n    responses_store_mode: force_if_absent\n"},
		{"no declaration beside force_true", "    responses_store_mode: force_true\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parse(t, tc.provider, noLimit)
			require.NoError(t, err)
		})
	}

	// An entry that is switched off is exempt from what only a request
	// needs (an address, a key, an auth mode, a known store mode). What it
	// declares about retention is read without a request: the Console and
	// doctor show it, and switching the entry on must not be the moment a
	// false statement is found (#766 review).
	parked := func(t *testing.T, body string) (*GatewayConfig, error) {
		t.Helper()
		file := "gateway:\n  enabled: true\n  providers:\n    acme:\n      enabled: true\n      base_url: https://llm.example.com\n      secret_name: acme-key\n" +
			"    parked:\n      enabled: false\n" + body + "  organization_policy:\n    constraints:\n      max_data_tier: 2\n"
		path := filepath.Join(t.TempDir(), "talon.config.yaml")
		require.NoError(t, os.WriteFile(path, []byte(file), 0o600))
		return LoadGatewayConfig(path)
	}
	for _, tc := range []struct{ name, body, want string }{
		{"switched off: a negative declaration", "      provider_retention_days: -1\n", `provider "parked": provider_retention_days must be 0 or more, got -1`},
		{"switched off: 0 days beside force_true", "      provider_retention_days: 0\n      responses_store_mode: force_true\n", `provider "parked": provider_retention_days: 0 cannot stand beside responses_store_mode: force_true`},
		{"switched off: 0 days beside force_if_absent", "      provider_retention_days: 0\n      responses_store_mode: force_if_absent\n", `provider "parked": provider_retention_days: 0 cannot stand beside responses_store_mode: force_if_absent`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parked(t, tc.body)
			require.Error(t, err, "a switched-off entry's retention statement is checked like any other")
			assert.Contains(t, err.Error(), tc.want)
		})
	}
	for _, tc := range []struct {
		name, body string
		declared   *int
	}{
		{"switched off: nothing else written", "", nil},
		{"switched off: 0 days", "      provider_retention_days: 0\n", days(0)},
		{"switched off: 0 days beside preserve", "      provider_retention_days: 0\n      responses_store_mode: preserve\n", days(0)},
		{"switched off: 30 days beside force_true", "      provider_retention_days: 30\n      responses_store_mode: force_true\n", days(30)},
		{"switched off: no declaration beside force_if_absent", "      responses_store_mode: force_if_absent\n", nil},
		// What only a request needs stays unchecked while the entry is off.
		{"switched off: no address and no key", "      provider_retention_days: 30\n", days(30)},
		{"switched off: an auth mode that is not one", "      upstream_auth_mode: not-a-mode\n      provider_retention_days: 0\n", days(0)},
		{"switched off: a store mode that is not one", "      responses_store_mode: not-a-mode\n      provider_retention_days: 0\n", days(0)},
		{"switched off: a fallback to an entry that does not exist", "      provider_retention_days: 0\n      fallback:\n        - provider: nowhere\n", days(0)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := parked(t, tc.body)
			require.NoError(t, err)
			assert.False(t, cfg.Providers["parked"].Enabled)
			assert.Equal(t, tc.declared, cfg.Providers["parked"].ProviderRetentionDays)
		})
	}

	t.Run("a use case's negative limit", func(t *testing.T) {
		err := validateEgressPolicy("agent policies", &EgressPolicyConfig{MaxProviderRetentionDays: days(-1)})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "max_provider_retention_days must be 0 or more")
	})
}

// A copy of an egress policy keeps its limit and shares no pointer with the
// original: a generation of use cases cannot change another's limit.
func TestRetention_CloneKeepsTheLimit(t *testing.T) {
	orig := &EgressPolicyConfig{DefaultAction: EgressActionAllow, MaxProviderRetentionDays: days(0)}
	c := cloneEgressPolicy(orig)
	require.NotNil(t, c.MaxProviderRetentionDays)
	assert.Zero(t, *c.MaxProviderRetentionDays)
	*c.MaxProviderRetentionDays = 90
	assert.Zero(t, *orig.MaxProviderRetentionDays, "the copy is its own")
	assert.Nil(t, cloneEgressPolicy(&EgressPolicyConfig{}).MaxProviderRetentionDays, "no limit stays no limit")
}

// Signatures of existing installations: a configuration that sets none of
// the new keys has the digests it had, since a key that is not set is not
// written into what is digested.
func TestRetention_UnsetKeysLeaveDigestsAlone(t *testing.T) {
	prov := ProviderConfig{Enabled: true, BaseURL: "https://llm.example.com", SecretName: "k", Region: "EU"}
	raw, err := json.Marshal(prov)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "provider_retention_days")
	raw, err = json.Marshal(EgressPolicyConfig{DefaultAction: EgressActionAllow})
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "max_provider_retention_days")
	raw, err = json.Marshal(evidence.EgressDecision{Tier: 1, Provider: "openai", Region: "EU", Decision: EgressActionAllow})
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "retention", "a record without a limit has the bytes it had")

	prov.ProviderRetentionDays = days(0)
	raw, err = json.Marshal(prov)
	require.NoError(t, err)
	assert.Contains(t, string(raw), `"provider_retention_days":0`, "a declared 0 is written as 0")
}

// The delegated path, where a runtime asks Talon before it sends the request
// itself, is held to the limit by the same decision: for the one entry the
// destination host is bound to. A host that two entries share is bound to
// neither, so no declaration is picked for it.
func TestRetention_DelegatedPath(t *testing.T) {
	body := `{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`
	limit := func(declared *int) func(*GatewayConfig) {
		return func(c *GatewayConfig) {
			p := c.Providers["openai"]
			p.ProviderRetentionDays = declared
			c.Providers["openai"] = p
			c.OrganizationPolicy.Constraints.Egress = &EgressPolicyConfig{MaxProviderRetentionDays: days(0)}
		}
	}

	for _, tc := range []struct {
		name     string
		declared *int
	}{{"declared 30 days", days(30)}, {"nothing declared", nil}} {
		t.Run(tc.name+": refused", func(t *testing.T) {
			gw, store := setupDelegatedGatewayWith(t, "warn", nil, limit(tc.declared))
			dec := gw.EvaluateDelegated(context.Background(), delegatedReq(delegatedPrincipal(delegatedSubject), body))
			require.False(t, dec.Allowed)
			require.Equal(t, EgressReasonRetention, dec.Code, dec.Message)
			require.Equal(t, http.StatusForbidden, dec.Status)
			require.Nil(t, dec.Body, "the runtime is handed nothing to forward")
			recs := listDelegated(t, store, "sandboxed-agent")
			require.Len(t, recs, 1)
			require.True(t, store.VerifyRecord(&recs[0]))
			require.NotNil(t, recs[0].EgressDecision)
			require.NotNil(t, recs[0].EgressDecision.Retention)
			assert.Equal(t, tc.declared, recs[0].EgressDecision.Retention.DeclaredDays)
			assert.Equal(t, EgressActionDeny, recs[0].EgressDecision.Retention.Decision)
			assert.Equal(t, evidence.MechanismDelegate, recs[0].Enforcement.Mechanism)
		})
	}

	t.Run("declared 0 days: allowed", func(t *testing.T) {
		gw, store := setupDelegatedGatewayWith(t, "warn", nil, limit(days(0)))
		dec := gw.EvaluateDelegated(context.Background(), delegatedReq(delegatedPrincipal(delegatedSubject), body))
		require.True(t, dec.Allowed, dec.Message)
		recs := listDelegated(t, store, "sandboxed-agent")
		require.Len(t, recs, 1)
		require.NotNil(t, recs[0].EgressDecision)
		require.NotNil(t, recs[0].EgressDecision.Retention)
		assert.Equal(t, EgressActionAllow, recs[0].EgressDecision.Retention.Decision)
	})

	t.Run("a host two entries share is bound to neither", func(t *testing.T) {
		gw, store := setupDelegatedGatewayWith(t, "warn", nil, func(c *GatewayConfig) {
			limit(days(30))(c)
			c.Providers["openai-zdr"] = ProviderConfig{Enabled: true, BaseURL: "https://api.openai.com", SecretName: "openai-api-key", ProviderRetentionDays: days(0)}
		})
		dec := gw.EvaluateDelegated(context.Background(), delegatedReq(delegatedPrincipal(delegatedSubject), body))
		require.False(t, dec.Allowed, "the 0-day declaration of one entry does not admit a request that may be the other's")
		require.Equal(t, CodeDestinationNotGoverned, dec.Code, dec.Message)
		recs := listDelegated(t, store, "sandboxed-agent")
		require.Len(t, recs, 1)
		assert.Nil(t, recs[0].EgressDecision, "no entry was judged, so the record claims nothing about retention")
	})
}

// A new generation of use cases takes its retention limit with it: a limit
// added to, tightened in or removed from an agent file is what the next
// request is held to, without a restart.
func TestRetention_AgentReloadChangesTheLimit(t *testing.T) {
	g := setupRetentionGateway(t, retentionSetup{})
	swap := func(max *int) {
		override := &PolicyOverride{PIIAction: "warn", MaxDailyCost: 100, MaxMonthlyCost: 2000, MaxSessionCost: 50}
		if max != nil {
			override.Egress = &EgressPolicyConfig{MaxProviderRetentionDays: max}
		}
		g.registry.Swap(testRegistry(testIdentity(retentionAgent, retentionTenant, retentionAgentKey, override)))
	}

	require.Equal(t, http.StatusOK, g.ask(modelgovtest.Workspace30d, retentionBodies[0]).Code, "no limit: as before")
	swap(days(0))
	refused := g.ask(modelgovtest.Workspace30d, retentionBodies[0])
	require.Equal(t, http.StatusForbidden, refused.Code, refused.Body.String())
	assert.Equal(t, EgressReasonRetention, retentionErrorType(t, refused))
	swap(days(30))
	require.Equal(t, http.StatusOK, g.ask(modelgovtest.Workspace30d, retentionBodies[0]).Code, "a limit the entry is within")
	swap(nil)
	require.Equal(t, http.StatusOK, g.ask(modelgovtest.WorkspaceUndeclared, retentionBodies[0]).Code, "the limit removed")
	assert.Equal(t, map[string]int64{modelgovtest.Workspace30d: 2, modelgovtest.WorkspaceUndeclared: 1}, g.calls())
}

// What a limit leaves a use case of the provider entries: the diagnosis
// validate, doctor and the Console show is the rule the request path enforces.
func TestRetention_Reach(t *testing.T) {
	config := func(orgMax *int, allowed ...string) *GatewayConfig {
		c := &GatewayConfig{Providers: map[string]ProviderConfig{
			modelgovtest.WorkspaceZDR:        {Enabled: true, ProviderRetentionDays: days(0)},
			modelgovtest.Workspace30d:        {Enabled: true, ProviderRetentionDays: days(30)},
			modelgovtest.WorkspaceUndeclared: {Enabled: true},
			"switched-off":                   {Enabled: false, ProviderRetentionDays: days(0)},
		}}
		c.OrganizationPolicy.Constraints.AllowedProviders = allowed
		if orgMax != nil {
			c.OrganizationPolicy.Constraints.Egress = &EgressPolicyConfig{MaxProviderRetentionDays: orgMax}
		}
		return c
	}
	limit := func(n int) *PolicyOverride {
		return &PolicyOverride{Egress: &EgressPolicyConfig{MaxProviderRetentionDays: days(n)}}
	}

	t.Run("no limit, no finding", func(t *testing.T) {
		assert.Nil(t, config(nil).RetentionReach(nil))
		assert.Nil(t, config(nil).RetentionReach(&PolicyOverride{Egress: &EgressPolicyConfig{DefaultAction: EgressActionDeny}}))
		assert.False(t, (*RetentionReach)(nil).Blocked())
	})
	t.Run("the company's limit", func(t *testing.T) {
		r := config(days(0)).RetentionReach(nil)
		require.NotNil(t, r)
		assert.Equal(t, 0, r.MaxDays)
		assert.Equal(t, evidence.EgressSourceOrganization, r.Source)
		assert.Equal(t, []string{modelgovtest.WorkspaceZDR}, r.Eligible, "a disabled entry is no destination")
		assert.Equal(t, []RetentionRefused{{Provider: modelgovtest.Workspace30d, DeclaredDays: days(30)}, {Provider: modelgovtest.WorkspaceUndeclared}}, r.Refused)
		assert.False(t, r.Blocked())
		assert.Empty(t, r.Problem())
	})
	t.Run("the use case's stricter limit", func(t *testing.T) {
		r := config(days(30)).RetentionReach(limit(0))
		require.NotNil(t, r)
		assert.Equal(t, 0, r.MaxDays)
		assert.Equal(t, evidence.EgressSourceAgent, r.Source)
		assert.Equal(t, []string{modelgovtest.WorkspaceZDR}, r.Eligible)
	})
	t.Run("the use case's looser limit does not widen", func(t *testing.T) {
		r := config(days(0)).RetentionReach(limit(90))
		assert.Equal(t, 0, r.MaxDays)
		assert.Equal(t, evidence.EgressSourceOrganization, r.Source)
	})
	t.Run("blocked: the only allowed entries are outside the limit", func(t *testing.T) {
		r := config(days(0), modelgovtest.Workspace30d, modelgovtest.WorkspaceUndeclared).RetentionReach(nil)
		require.True(t, r.Blocked())
		assert.Equal(t, "every gateway request is refused (egress_provider_retention_disallowed): the retention limit is 0 days (gateway.organization_policy.constraints.egress.max_provider_retention_days) and no provider entry it may use is declared within it: anthropic-30d declares 30 days; anthropic-plain declares none", r.Problem())
		assert.Contains(t, r.Fix("talon.config.yaml"), "gateway.providers.<name>.provider_retention_days in talon.config.yaml")
		assert.Contains(t, r.Fix(""), "does not check it with the provider")
	})
	t.Run("blocked by the use case's own list and limit", func(t *testing.T) {
		o := limit(7)
		o.AllowedProviders = []string{modelgovtest.Workspace30d}
		r := config(nil).RetentionReach(o)
		require.True(t, r.Blocked())
		assert.Contains(t, r.Problem(), "the retention limit is 7 days (policies.egress.max_provider_retention_days of the use case)")
		assert.Contains(t, r.Problem(), "anthropic-30d declares 30 days")
		assert.NotContains(t, r.Problem(), modelgovtest.WorkspaceUndeclared, "an entry off the use case's list is not named")
	})
	t.Run("a use case with no entry at all is not the limit's finding", func(t *testing.T) {
		o := limit(0)
		o.AllowedProviders = []string{"somewhere-else"}
		r := config(nil).RetentionReach(o)
		require.NotNil(t, r)
		assert.False(t, r.Blocked())
		assert.True(t, r.NoEntry())
	})
	// Nothing eligible and nothing refused is a state of its own: the limit
	// blocks nothing, and nothing says that a provider can be reached.
	t.Run("no entry: the two provider lists have none in common", func(t *testing.T) {
		o := limit(0)
		o.AllowedProviders = []string{modelgovtest.Workspace30d}
		r := config(days(0), modelgovtest.WorkspaceZDR).RetentionReach(o)
		require.NotNil(t, r)
		assert.Empty(t, r.Eligible)
		assert.Empty(t, r.Refused)
		assert.True(t, r.NoEntry())
		assert.False(t, r.Blocked(), "the limit refuses nothing of this use case")
		assert.Empty(t, r.Problem(), "and is not named as what stops it")
	})
	t.Run("no entry: the only entry on the lists is switched off", func(t *testing.T) {
		r := config(days(0), "switched-off").RetentionReach(nil)
		require.NotNil(t, r)
		assert.True(t, r.NoEntry())
		assert.False(t, r.Blocked())
	})
	t.Run("an entry, eligible or refused, is not no entry", func(t *testing.T) {
		assert.False(t, config(days(0)).RetentionReach(nil).NoEntry(), "an eligible entry")
		assert.False(t, config(days(0), modelgovtest.Workspace30d).RetentionReach(nil).NoEntry(), "blocked is the limit's finding")
		assert.False(t, (*RetentionReach)(nil).NoEntry(), "no limit, no finding")
	})
	t.Run("a limit of one day is worded as one", func(t *testing.T) {
		r := config(days(1), modelgovtest.Workspace30d).RetentionReach(nil)
		assert.Contains(t, r.Problem(), "the retention limit is 1 day (")
	})

	// The diagnosis and the request path agree, entry by entry.
	t.Run("agrees with the request path", func(t *testing.T) {
		g := setupRetentionGateway(t, retentionSetup{orgMax: days(0)})
		r := g.gw.config.RetentionReach(g.registry.Current().identities[0].Override)
		require.NotNil(t, r)
		for _, name := range r.Eligible {
			assert.Equal(t, http.StatusOK, g.ask(name, retentionBodies[0]).Code, name)
		}
		for _, e := range r.Refused {
			assert.Equal(t, http.StatusForbidden, g.ask(e.Provider, retentionBodies[0]).Code, e.Provider)
		}
		assert.Len(t, r.Eligible, 2)
		assert.Len(t, r.Refused, 2)
	})
}
