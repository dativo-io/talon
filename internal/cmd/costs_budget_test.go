package cmd

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/agentcatalog"
	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/gateway"
)

// disableServerBudgetProbe makes a costs-command test hermetic: the default
// --url probes localhost:8080, and whatever happens to listen there on the
// test host must not change LOCAL-resolution test outcomes.
func disableServerBudgetProbe(t *testing.T) {
	t.Helper()
	prev := costsServerURL
	costsServerURL = ""
	t.Cleanup(func() { costsServerURL = prev })
}

// TestAgentCapsLookupFor_ParityWithEnforcement (#288): the budget API/attention-
// queue budget denominator is EXACTLY the cap enforcement gates on — the same
// ResolveEffectivePolicy over the agent's own policy override, including the org
// budget ceilings (#287) via the binding-cap rule. The resolver now reads the
// active runtime BUNDLES, so it covers keyless native agents too (#270 review).
func TestAgentCapsLookupFor_ParityWithEnforcement(t *testing.T) {
	orgPolicy := gateway.OrganizationPolicy{
		Defaults:    gateway.OrgDefaults{DailyCost: 100, MonthlyCost: 2000},
		Constraints: gateway.OrgConstraints{MaxDailyCost: 50},
	}

	// Empty holder: nothing resolves.
	empty := agentCapsLookupFor(agentcatalog.NewRuntimeHolder(nil), orgPolicy)
	_, _, ok := empty("acme", "support")
	assert.False(t, ok)

	// One agent whose own policy carries daily 80 / monthly 400.
	holder := capsTestHolder(t, "support", "acme", 80, 400)
	lookup := agentCapsLookupFor(holder, orgPolicy)

	daily, monthly, ok := lookup("acme", "support")
	require.True(t, ok)
	override := LoadedAgentFromPolicy(holder.Current().List()[0].Policy, holder.Current().List()[0].Path).Override
	eff := gateway.ResolveEffectivePolicy(orgPolicy, gateway.ProviderConfig{}, override)
	assert.Equal(t, eff.BindingDailyCap(), daily, "denominator == enforcement's binding daily cap")
	assert.Equal(t, eff.BindingMonthlyCap(), monthly)
	assert.Equal(t, 50.0, daily, "org ceiling (50) binds below the agent override (80)")
	assert.Equal(t, 400.0, monthly, "agent override (400) binds below the org default (2000)")

	// Empty agentID resolves the tenant's single agent (#288).
	daily, _, ok = lookup("acme", "")
	require.True(t, ok)
	assert.Equal(t, 50.0, daily)

	// Unknown agent and wrong tenant do not resolve — no guessing.
	_, _, ok = lookup("acme", "other")
	assert.False(t, ok)
	_, _, ok = lookup("globex", "support")
	assert.False(t, ok)
}

// capsTestHolder builds a one-agent runtime holder through the real discovery →
// bundle path so the test exercises production wiring (the agent's own policy
// cost_limits become the override the resolver reads).
func capsTestHolder(t *testing.T, name, tenant string, daily, monthly float64) *agentcatalog.RuntimeHolder {
	t.Helper()
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "agents", name)
	require.NoError(t, os.MkdirAll(dir, 0o755))
	y := fmt.Sprintf("agent:\n  name: %s\n  version: \"1.0.0\"\n  tenant_id: %s\npolicies:\n  cost_limits:\n    daily: %g\n    monthly: %g\n", name, tenant, daily, monthly)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "agent.talon.yaml"), []byte(y), 0o600))
	scan, err := agentcatalog.DiscoverAgents(ctx, filepath.Dir(dir))
	require.NoError(t, err)
	bundles, err := agentcatalog.BuildRuntimeAgents(ctx, scan, agentcatalog.BundleDeps{})
	require.NoError(t, err)
	reg, err := gateway.BuildIdentityRegistryWith(ctx, scan.LoadedAgents(), nil, "", gateway.BuildOptions{AllowUnkeyed: true})
	require.NoError(t, err)
	return agentcatalog.NewRuntimeHolder(agentcatalog.NewRuntimeSnapshot(scan, bundles, reg, time.Now().UTC()))
}

// TestFetchServerBudget (#288, tri-state per the #291 review): a reachable
// server's answer is AUTHORITATIVE — including answers without caps
// (unknown_agent, unresolved_multi_agent, uncapped) — an unreachable server
// permits offline fallback, and a reachable-but-failing server (auth,
// unexpected shape) is an explicit error, never a silent local guess.
func TestFetchServerBudget(t *testing.T) {
	ctx := context.Background()

	t.Run("answered: caps with server-labeled source", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "/v1/costs/budget", r.URL.Path)
			assert.Equal(t, "acme", r.URL.Query().Get("tenant_id"))
			assert.Equal(t, "support", r.URL.Query().Get("agent_id"))
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"tenant_id":"acme","daily_used":12.5,"monthly_used":100,"daily_limit":50,"monthly_limit":400,"budget_source":"agent_effective_cap"}`))
		}))
		defer srv.Close()

		res, outcome, err := fetchServerBudget(ctx, srv.URL, "acme", "support")
		require.NoError(t, err)
		require.Equal(t, serverBudgetAnswered, outcome)
		require.NotNil(t, res.daily)
		assert.Equal(t, 50.0, res.daily.LimitEUR)
		assert.Equal(t, 12.5, res.daily.UsedEUR)
		assert.Equal(t, "server_agent_effective_cap", res.daily.Source)
		require.NotNil(t, res.monthly)
		assert.Equal(t, 400.0, res.monthly.LimitEUR)
	})

	t.Run("answered: unknown_agent is authoritative — no caps, no fallback", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"tenant_id":"acme","daily_used":1,"monthly_used":2,"budget_source":"unknown_agent","note":"agent \"x\" is not in the identity registry"}`))
		}))
		defer srv.Close()
		res, outcome, err := fetchServerBudget(ctx, srv.URL, "acme", "x")
		require.NoError(t, err)
		require.Equal(t, serverBudgetAnswered, outcome,
			"a definitive no-caps answer must be trusted, not treated as a failure to fall back from")
		assert.Nil(t, res.daily)
		assert.Nil(t, res.monthly)
		assert.Equal(t, "unknown_agent", res.source)
		assert.Contains(t, res.note, "identity registry")
	})

	t.Run("answered: unresolved_multi_agent is authoritative too", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"tenant_id":"acme","daily_used":1,"monthly_used":2,"budget_source":"unresolved_multi_agent","note":"multiple agents in this tenant"}`))
		}))
		defer srv.Close()
		res, outcome, err := fetchServerBudget(ctx, srv.URL, "acme", "")
		require.NoError(t, err)
		assert.Equal(t, serverBudgetAnswered, outcome)
		assert.Nil(t, res.daily)
	})

	t.Run("unreachable: classified unavailable WITH the network error preserved", func(t *testing.T) {
		_, outcome, err := fetchServerBudget(ctx, "http://127.0.0.1:1", "acme", "support")
		assert.Equal(t, serverBudgetUnavailable, outcome)
		require.Error(t, err, "the connection error must be preserved so an explicit --url can say WHY (#291 r2)")
	})

	t.Run("reachable but 401: explicit failure, never a silent local answer", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
		}))
		defer srv.Close()
		_, outcome, err := fetchServerBudget(ctx, srv.URL, "acme", "support")
		assert.Equal(t, serverBudgetFailed, outcome)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "401")
	})

	t.Run("reachable but malformed: explicit failure", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`not json`))
		}))
		defer srv.Close()
		_, outcome, err := fetchServerBudget(ctx, srv.URL, "acme", "support")
		assert.Equal(t, serverBudgetFailed, outcome)
		require.Error(t, err)
	})

	t.Run("empty URL disables the server path", func(t *testing.T) {
		_, outcome, err := fetchServerBudget(ctx, "", "acme", "support")
		require.NoError(t, err)
		assert.Equal(t, serverBudgetUnavailable, outcome)
	})
}

// TestResolveBudgetUsage_ServerAuthority (#291 review round 2, P1): the
// resolution-level contract, not just the fetch classification. An operator
// who EXPLICITLY named a server gets that runtime's answer or an error —
// never local files; the implicit localhost probe keeps offline fallback.
func TestResolveBudgetUsage_ServerAuthority(t *testing.T) {
	ctx := context.Background()

	// Local resolution fixture: a default policy with cost_limits so the
	// fallback path is DISTINGUISHABLE (it yields policy_cost_limits
	// budgets; refusing to fall back yields nil budgets or an error).
	dir := t.TempDir()
	policyYAML := `
agent:
  name: budget-agent
  description: test
  version: "1.0.0"
  model_tier: 0
policies:
  cost_limits:
    per_request: 1.0
    daily: 100.0
    monthly: 500.0
  model_routing:
    tier_0: { primary: gpt-4o-mini, location: any }
    tier_1: { primary: gpt-4o-mini, location: any }
    tier_2: { primary: gpt-4o-mini, location: any }
audit: { log_level: detailed, retention_days: 2555 }
compliance: { frameworks: [gdpr], data_residency: eu }
metadata: { owner: "", tags: [] }
`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "agent.talon.yaml"), []byte(policyYAML), 0o600))
	prevWd, _ := os.Getwd()
	require.NoError(t, os.Chdir(dir))
	t.Cleanup(func() { _ = os.Chdir(prevWd) })
	cfg := &config.Config{DefaultPolicy: "agent.talon.yaml"}

	setServer := func(t *testing.T, url string, explicit bool) {
		t.Helper()
		prevURL, prevExplicit := costsServerURL, costsServerURLExplicit
		costsServerURL, costsServerURLExplicit = url, explicit
		t.Cleanup(func() { costsServerURL, costsServerURLExplicit = prevURL, prevExplicit })
	}

	t.Run("explicit --url unreachable → error, never local numbers", func(t *testing.T) {
		setServer(t, "http://127.0.0.1:1", true)
		_, _, err := resolveBudgetUsage(ctx, cfg, io.Discard, "default", "", 1, 2)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "unreachable")
		assert.Contains(t, err.Error(), "--url was explicitly supplied")
	})

	t.Run("implicit default unreachable → local fallback", func(t *testing.T) {
		setServer(t, "http://127.0.0.1:1", false)
		daily, monthly, err := resolveBudgetUsage(ctx, cfg, io.Discard, "default", "", 1, 2)
		require.NoError(t, err)
		require.NotNil(t, daily, "offline default probe must fall back to local resolution")
		assert.Equal(t, "policy_cost_limits", daily.Source)
		assert.Equal(t, 100.0, daily.LimitEUR)
		require.NotNil(t, monthly)
	})

	t.Run("explicit --url returning 401 → error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
		}))
		defer srv.Close()
		setServer(t, srv.URL, true)
		_, _, err := resolveBudgetUsage(ctx, cfg, io.Discard, "default", "", 1, 2)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "401")
	})

	// #293: the implicit probe identifies WHAT rejected it before falling
	// back. A real Talon server (proven by the /health marker) returning 401
	// is authoritative — hard error, never local numbers; a non-Talon port
	// squatter keeps the warned local fallback so offline use survives.
	t.Run("implicit probe, 401 from a server with the Talon /health marker → error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/health" {
				w.Header().Set("X-Talon-Service", "talon")
				_, _ = w.Write([]byte(`{"service":"talon","status":"ok"}`))
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
		}))
		defer srv.Close()
		setServer(t, srv.URL, false)
		_, _, err := resolveBudgetUsage(ctx, cfg, io.Discard, "default", "", 1, 2)
		require.Error(t, err, "a real Talon's rejection must not end in local numbers even on the implicit probe (#293)")
		assert.Contains(t, err.Error(), "401")
		assert.Contains(t, err.Error(), "identifies itself as Talon")
	})

	t.Run("implicit probe, 401 from a non-Talon squatter → local fallback", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusUnauthorized) // rejects everything, no Talon marker on /health
		}))
		defer srv.Close()
		setServer(t, srv.URL, false)
		daily, _, err := resolveBudgetUsage(ctx, cfg, io.Discard, "default", "", 1, 2)
		require.NoError(t, err)
		require.NotNil(t, daily, "a port squatter must not brick the default probe's local fallback")
		assert.Equal(t, "policy_cost_limits", daily.Source)
	})

	t.Run("authoritative no-cap answer → no local fallback", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"tenant_id":"default","daily_used":1,"monthly_used":2,"budget_source":"unresolved_multi_agent","note":"multiple agents in this tenant"}`))
		}))
		defer srv.Close()
		setServer(t, srv.URL, false) // even the implicit probe must honor an answer
		daily, monthly, err := resolveBudgetUsage(ctx, cfg, io.Discard, "default", "", 1, 2)
		require.NoError(t, err)
		assert.Nil(t, daily, "an authoritative no-cap answer must not be replaced by local policy numbers")
		assert.Nil(t, monthly)
	})
}

// runCostsWithServer runs `talon costs` with the server URL in the given
// state, as cobra leaves it between Execute calls in one process: the value
// and whether --url counts as given. It returns stdout and stderr apart.
func runCostsWithServer(t *testing.T, serverURL string, explicit bool, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	flag := costsCmd.Flags().Lookup("url")
	prevURL, prevChanged := costsServerURL, flag.Changed
	t.Cleanup(func() { costsServerURL, flag.Changed = prevURL, prevChanged })
	costsServerURL, flag.Changed = serverURL, explicit
	var out, errOut bytes.Buffer
	costsCmd.SetOut(&out)
	costsCmd.SetErr(&errOut)
	t.Cleanup(func() { costsCmd.SetOut(nil); costsCmd.SetErr(nil) })
	if explicit {
		args = append(args, "--url", serverURL)
	}
	rootCmd.SetArgs(append([]string{"costs"}, args...))
	err = rootCmd.Execute()
	return out.String(), errOut.String(), err
}

// TestCostsCLI_ExplicitURLReachesAServerOnANonDefaultPort (#721): a gateway
// on another port than :8080 (the fleet quickstart's 18080) is reached with
// --url, and the report shows the caps it enforces, labelled server_*.
func TestCostsCLI_ExplicitURLReachesAServerOnANonDefaultPort(t *testing.T) {
	costsParityEnv(t)
	var queried []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		queried = append(queried, r.URL.Path+"?"+r.URL.RawQuery)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"tenant_id":"default","daily_used":0,"monthly_used":0,"daily_limit":10,"monthly_limit":100,"budget_source":"agent_effective_cap"}`))
	}))
	defer srv.Close()
	require.NotContains(t, srv.URL, ":8080", "the server must not be on the default port")

	out, errOut, err := runCostsWithServer(t, srv.URL, true, "--agent", "document-processing")
	require.NoError(t, err, errOut)
	assert.Equal(t, []string{"/v1/costs/budget?tenant_id=default&agent_id=document-processing"}, queried)
	assert.Contains(t, out, "Daily budget:   0.0% ($0.000000 / $10.000000) [server_agent_effective_cap]")
	assert.Contains(t, out, "Monthly budget: 0.0% ($0.000000 / $100.000000) [server_agent_effective_cap]")
	assert.NotContains(t, errOut, "no server answered", "an answered query is not a fallback")
}

// TestCostsCLI_ImplicitProbeFailureIsStated (#721): when the implicit probe
// finds no server, the CLI still resolves locally (#293), and it says so on
// stderr: which local caps it used, or that none are available, and the
// --url that reaches a gateway on another port. Explicit --url "" (skip the
// server) stays quiet; stdout and --json are unchanged.
func TestCostsCLI_ImplicitProbeFailureIsStated(t *testing.T) {
	const unreachable = "http://127.0.0.1:1" // loopback, nothing listens: connection refused
	policyYAML := `
agent:
  name: budget-agent
  description: test
  version: "1.0.0"
  model_tier: 0
policies:
  cost_limits:
    per_request: 1.0
    daily: 100.0
    monthly: 500.0
  model_routing:
    tier_0: { primary: gpt-4o-mini, location: any }
    tier_1: { primary: gpt-4o-mini, location: any }
    tier_2: { primary: gpt-4o-mini, location: any }
audit: { log_level: detailed, retention_days: 2555 }
compliance: { frameworks: [gdpr], data_residency: eu }
metadata: { owner: "", tags: [] }
`
	for _, c := range []struct {
		name       string
		policy     bool
		url        string
		explicit   bool
		args       []string
		wantOut    []string
		wantErr    []string
		notWantErr []string
	}{
		{
			name: "caps resolved locally", policy: true, url: unreachable,
			wantOut: []string{"Daily budget:   0.0% ($0.000000 / $100.000000) [policy_cost_limits]"},
			wantErr: []string{"no Talon server answered at " + unreachable, "budget caps were resolved locally (policy_cost_limits)", "talon costs --url http://<host>:<port>"},
		},
		{
			name: "no caps available", url: unreachable, args: []string{"--agent", "document-processing"},
			wantErr: []string{"no Talon server answered at " + unreachable, "budget caps are unavailable", "talon costs --url http://<host>:<port>"},
		},
		{
			name: "--json: the note is on stderr only", policy: true, url: unreachable, args: []string{"--json"},
			wantOut: []string{`"source": "policy_cost_limits"`},
			wantErr: []string{"budget caps were resolved locally (policy_cost_limits)"},
		},
		{
			name: `explicit --url "" skips the server without a note`, policy: true, url: "", explicit: true,
			wantOut:    []string{"[policy_cost_limits]"},
			notWantErr: []string{"no Talon server answered"},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			costsParityEnv(t)
			dir := t.TempDir()
			if c.policy {
				require.NoError(t, os.WriteFile(filepath.Join(dir, "agent.talon.yaml"), []byte(policyYAML), 0o600))
			}
			prevWd, _ := os.Getwd()
			require.NoError(t, os.Chdir(dir))
			t.Cleanup(func() { _ = os.Chdir(prevWd) })

			out, errOut, err := runCostsWithServer(t, c.url, c.explicit, append([]string{"--tenant", "default"}, c.args...)...)
			require.NoError(t, err, errOut)
			for _, want := range c.wantOut {
				assert.Contains(t, out, want)
			}
			for _, want := range c.wantErr {
				assert.Contains(t, errOut, want)
			}
			for _, notWant := range c.notWantErr {
				assert.NotContains(t, errOut, notWant)
			}
			assert.NotContains(t, out, "no Talon server answered", "the note goes to stderr, never into the report or --json")
		})
	}
}
