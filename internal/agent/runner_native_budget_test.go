package agent

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/attachment"
	"github.com/dativo-io/talon/internal/classifier"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/llm"
	"github.com/dativo-io/talon/internal/policy"
	"github.com/dativo-io/talon/internal/secrets"
	"github.com/dativo-io/talon/internal/testutil"
)

// nativeBudgetHarness is a native runner over a real evidence store with a
// counting provider: every call costs 0.001 and the pre-run estimate is
// 0.001, so a cap of 0.0015 admits exactly one run.
type nativeBudgetHarness struct {
	dir    string
	runner *Runner
	store  *evidence.Store
	prov   *countingProvider
}

func newNativeBudgetHarness(t *testing.T, cfg ...func(*RunnerConfig)) *nativeBudgetHarness {
	t.Helper()
	dir := t.TempDir()
	prov := &countingProvider{MockProvider: &testutil.MockProvider{ProviderName: "openai", Content: "ok"}}
	tier := &policy.TierConfig{Primary: "gpt-4"}
	router := llm.NewRouter(&policy.ModelRoutingConfig{Tier0: tier, Tier1: tier, Tier2: tier}, map[string]llm.Provider{"openai": prov}, nil)

	secretsStore, err := secrets.NewSecretStore(filepath.Join(dir, "secrets.db"), testutil.TestEncryptionKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = secretsStore.Close() })
	store, err := evidence.NewStore(filepath.Join(dir, "evidence.db"), testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	rc := RunnerConfig{
		PolicyDir: dir, Classifier: classifier.MustNewScanner(), AttScanner: attachment.MustNewScanner(),
		Extractor: attachment.NewExtractor(10), Router: router, Secrets: secretsStore, Evidence: store,
	}
	for _, set := range cfg {
		set(&rc)
	}
	return &nativeBudgetHarness{dir: dir, runner: NewRunner(rc), store: store, prov: prov}
}

// policy writes an agent file whose policies block is the given YAML
// (indented under "policies:") and returns its path.
func (h *nativeBudgetHarness) policy(t *testing.T, agent, policies string) string {
	t.Helper()
	path := filepath.Join(h.dir, agent+".talon.yaml")
	content := "agent:\n  name: \"" + agent + "\"\n  version: \"1.0.0\"\npolicies:\n" + policies +
		"  model_routing:\n    tier_0:\n      primary: \"gpt-4\"\n    tier_1:\n      primary: \"gpt-4\"\n    tier_2:\n      primary: \"gpt-4\"\n"
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

func (h *nativeBudgetHarness) run(t *testing.T, agent, policyPath string, edit ...func(*RunRequest)) *RunResponse {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	req := &RunRequest{TenantID: "acme", AgentName: agent, Prompt: "hello", InvocationType: "manual", PolicyPath: policyPath}
	for _, set := range edit {
		set(req)
	}
	resp, err := h.runner.Run(ctx, req)
	require.NoError(t, err)
	return resp
}

// failRead makes exactly the named admission read fail; every other read
// and every evidence write keeps working.
func (h *nativeBudgetHarness) failRead(read string) {
	h.runner.admissionReadHook = func(_ context.Context, got string) error {
		if got == read {
			return errors.New("injected: " + read + " unreadable")
		}
		return nil
	}
}

// breakSpendSums makes the tenant's spend sums fail the way a damaged store
// does (malformed JSON in one record) while plain row reads and writes keep
// working. The returned func removes the damage.
func (h *nativeBudgetHarness) breakSpendSums(t *testing.T, agent string) (repair func()) {
	t.Helper()
	ctx := context.Background()
	db := h.store.DB()
	rows, err := db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'evidence' AND sql LIKE '%json_extract%'`)
	require.NoError(t, err)
	var indexes []string
	for rows.Next() {
		var name string
		require.NoError(t, rows.Scan(&name))
		indexes = append(indexes, name)
	}
	require.NoError(t, rows.Err())
	require.NoError(t, rows.Close())
	for _, name := range indexes {
		_, err := db.ExecContext(ctx, `DROP INDEX "`+name+`"`)
		require.NoError(t, err)
	}
	_, err = db.ExecContext(ctx, `INSERT INTO evidence (id, correlation_id, timestamp, tenant_id, agent_id, invocation_type, evidence_json, signature)
		VALUES ('ev_damaged', 'corr_damaged', ?, 'acme', ?, 'manual', '{not json', 'x')`, time.Now().UTC(), agent)
	require.NoError(t, err)
	return func() {
		_, err := db.ExecContext(ctx, `DELETE FROM evidence WHERE id = 'ev_damaged'`)
		require.NoError(t, err)
	}
}

// deniedRecords returns the signed deny records of agent whose first reason
// starts with prefix.
func (h *nativeBudgetHarness) deniedRecords(t *testing.T, agent, prefix string) []evidence.Evidence {
	t.Helper()
	records, err := h.store.List(context.Background(), "acme", agent, time.Time{}, time.Time{}, 50)
	require.NoError(t, err)
	var out []evidence.Evidence
	for i := range records {
		if d := records[i].PolicyDecision; !d.Allowed && len(d.Reasons) > 0 && strings.HasPrefix(d.Reasons[0], prefix) {
			out = append(out, records[i])
		}
	}
	return out
}

// requireSignedDenial asserts exactly one deny record for agent carries the
// reason prefix, and that its signature verifies.
func (h *nativeBudgetHarness) requireSignedDenial(t *testing.T, agent, prefix string) {
	t.Helper()
	denials := h.deniedRecords(t, agent, prefix)
	require.Len(t, denials, 1, "one signed deny record names the unavailable state")
	ok, err := h.store.Verify(context.Background(), denials[0].ID)
	require.NoError(t, err)
	assert.True(t, ok, "the deny record verifies")
}

// #712 against a real store fault: a spend sum that fails must not count as
// zero spend. With a daily cap binding, the run is denied
// budget_unavailable before dispatch and the denial is signed. The control
// beforehand is the existing over-limit denial, unchanged.
func TestRun_BudgetSpendUnreadable_FailClosed(t *testing.T) {
	h := newNativeBudgetHarness(t)
	pol := h.policy(t, "capped", "  cost_limits:\n    per_request: 1.0\n    daily: 0.0015\n    monthly: 10.0\n")

	first := h.run(t, "capped", pol)
	require.True(t, first.PolicyAllow, first.DenyReason)
	require.Equal(t, int64(1), h.prov.calls.Load())

	control := h.run(t, "capped", pol)
	require.False(t, control.PolicyAllow)
	require.Contains(t, control.DenyReason, "Request would exceed daily budget: 0.0020/0.0015")
	require.Equal(t, int64(1), h.prov.calls.Load())

	repair := h.breakSpendSums(t, "capped")
	now := time.Now().UTC()
	day := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	_, readErr := h.store.CostTotal(context.Background(), "acme", "", day, day.Add(24*time.Hour))
	require.Error(t, readErr, "the fault must make the tenant's spend read fail")

	resp := h.run(t, "capped", pol)
	assert.False(t, resp.PolicyAllow, "an unreadable spend must not admit the run")
	assert.True(t, strings.HasPrefix(resp.DenyReason, "budget_unavailable: "), resp.DenyReason)
	assert.Equal(t, int64(1), h.prov.calls.Load(), "the provider must not be reached")

	repair()
	h.requireSignedDenial(t, "capped", "budget_unavailable: ")
}

// Each admission read on its own: when the limit that depends on it binds,
// the run is denied before dispatch with the stable reason code and a signed
// record; when that limit is not configured, the failed read is not an input
// to any rule and the run is dispatched as before.
func TestRun_AdmissionReadUnreadable_PerRead(t *testing.T) {
	for _, tc := range []struct {
		read, binding, unbound, wantPrefix string
	}{
		{read: "daily spend", binding: "  cost_limits:\n    per_request: 1.0\n    daily: 10.0\n", unbound: "  cost_limits:\n    per_request: 1.0\n    monthly: 10.0\n", wantPrefix: "budget_unavailable: daily spend could not be read"},
		{read: "monthly spend", binding: "  cost_limits:\n    per_request: 1.0\n    monthly: 10.0\n", unbound: "  cost_limits:\n    per_request: 1.0\n    daily: 10.0\n", wantPrefix: "budget_unavailable: monthly spend could not be read"},
		{read: "tenant request count", binding: "  cost_limits:\n    per_request: 1.0\n  rate_limits:\n    requests_per_minute: 100\n", unbound: "  cost_limits:\n    per_request: 1.0\n  rate_limits:\n    per_agent_requests_per_minute: 100\n", wantPrefix: "store_unavailable: tenant request count could not be read"},
		{read: "use-case request count", binding: "  cost_limits:\n    per_request: 1.0\n  rate_limits:\n    per_agent_requests_per_minute: 100\n", unbound: "  cost_limits:\n    per_request: 1.0\n  rate_limits:\n    requests_per_minute: 100\n", wantPrefix: "store_unavailable: use-case request count could not be read"},
	} {
		t.Run(tc.read+"/binding limit denies", func(t *testing.T) {
			h := newNativeBudgetHarness(t)
			pol := h.policy(t, "rated", tc.binding)

			healthy := h.run(t, "rated", pol)
			require.True(t, healthy.PolicyAllow, "healthy control: %s", healthy.DenyReason)
			require.Equal(t, int64(1), h.prov.calls.Load())

			h.failRead(tc.read)
			resp := h.run(t, "rated", pol)
			assert.False(t, resp.PolicyAllow, "an unreadable %s must not admit the run", tc.read)
			assert.True(t, strings.HasPrefix(resp.DenyReason, tc.wantPrefix), resp.DenyReason)
			assert.Equal(t, int64(1), h.prov.calls.Load(), "the provider must not be reached")

			h.runner.admissionReadHook = nil
			h.requireSignedDenial(t, "rated", strings.SplitN(tc.wantPrefix, " ", 2)[0])
		})
		t.Run(tc.read+"/limit not configured", func(t *testing.T) {
			h := newNativeBudgetHarness(t)
			pol := h.policy(t, "rated", tc.unbound)
			h.failRead(tc.read)

			resp := h.run(t, "rated", pol)
			assert.True(t, resp.PolicyAllow, resp.DenyReason)
			assert.Equal(t, int64(1), h.prov.calls.Load())
			h.runner.admissionReadHook = nil
			assert.Empty(t, h.deniedRecords(t, "rated", "budget_unavailable"), "no new denial")
			assert.Empty(t, h.deniedRecords(t, "rated", "store_unavailable"), "no new denial")
		})
	}
}

// The unbound control against a real store fault: without a daily or
// monthly cap the failed spend sums are not a reason to refuse.
func TestRun_BudgetSpendUnreadable_NoCapStillRuns(t *testing.T) {
	h := newNativeBudgetHarness(t)
	pol := h.policy(t, "uncapped", "  cost_limits:\n    per_request: 1.0\n")
	repair := h.breakSpendSums(t, "uncapped")
	defer repair()

	resp := h.run(t, "uncapped", pol)
	assert.True(t, resp.PolicyAllow, resp.DenyReason)
	assert.Equal(t, int64(1), h.prov.calls.Load())
}

// #712, rate limits, against the request counters as a whole: a counter
// that cannot be read must not count as zero requests while a rate limit
// depends on it.
func TestRun_RequestCountUnreadable_FailClosed(t *testing.T) {
	for name, tc := range map[string]struct {
		rateLimits string
		wantDeny   bool
	}{
		"tenant requests_per_minute binds":           {rateLimits: "  rate_limits:\n    requests_per_minute: 100\n", wantDeny: true},
		"per_agent_requests_per_minute binds":        {rateLimits: "  rate_limits:\n    per_agent_requests_per_minute: 100\n", wantDeny: true},
		"no request-rate limit: the count is unused": {rateLimits: "  rate_limits:\n    concurrent_executions: 5\n", wantDeny: false},
	} {
		t.Run(name, func(t *testing.T) {
			h := newNativeBudgetHarness(t)
			h.runner.admissionReadHook = func(_ context.Context, read string) error {
				if strings.HasSuffix(read, "request count") {
					return errors.New("injected: evidence store unreachable")
				}
				return nil
			}
			pol := h.policy(t, "rated", "  cost_limits:\n    per_request: 1.0\n"+tc.rateLimits)

			resp := h.run(t, "rated", pol)
			if !tc.wantDeny {
				assert.True(t, resp.PolicyAllow, resp.DenyReason)
				assert.Equal(t, int64(1), h.prov.calls.Load())
				return
			}
			assert.False(t, resp.PolicyAllow, "an unreadable request count must not admit the run")
			assert.True(t, strings.HasPrefix(resp.DenyReason, "store_unavailable: "), resp.DenyReason)
			assert.Equal(t, int64(0), h.prov.calls.Load(), "the provider must not be reached")

			h.runner.admissionReadHook = nil
			h.requireSignedDenial(t, "rated", "store_unavailable: ")
		})
	}
}

// When the evidence store can neither answer the spend read nor record the
// denial, the run is still refused before dispatch; the failed evidence
// write is logged as such and no record claims the run was evaluated.
func TestRun_BudgetSpendUnreadable_EvidenceWriteAlsoFails(t *testing.T) {
	h := newNativeBudgetHarness(t)
	pol := h.policy(t, "capped", "  cost_limits:\n    per_request: 1.0\n    daily: 10.0\n")
	h.failRead("daily spend")
	_, err := h.store.DB().ExecContext(context.Background(), `CREATE TRIGGER reject_evidence BEFORE INSERT ON evidence BEGIN SELECT RAISE(ABORT, 'injected: evidence write unavailable'); END`)
	require.NoError(t, err)

	var buf bytes.Buffer
	prev := log.Logger
	log.Logger = zerolog.New(&buf)
	resp := h.run(t, "capped", pol)
	log.Logger = prev

	assert.False(t, resp.PolicyAllow)
	assert.True(t, strings.HasPrefix(resp.DenyReason, "budget_unavailable: "), resp.DenyReason)
	assert.Equal(t, int64(0), h.prov.calls.Load(), "the provider must not be reached")
	assert.Contains(t, buf.String(), `"message":"evidence_write_failed_early_termination"`, "the failed evidence write is surfaced")
	_, err = h.store.DB().ExecContext(context.Background(), `DROP TRIGGER reject_evidence`)
	require.NoError(t, err)
	h.runner.admissionReadHook = nil
	assert.Empty(t, h.deniedRecords(t, "capped", "budget_unavailable"), "no record exists for a write that failed")
}

// TestRun_BudgetFallbackKeepsConfidentialDataLocal: past the threshold of
// cost_limits.degradation, a run moves to the fallback model only where the
// routing policy lets its data go. The cloud provider gets no call otherwise.
func TestRun_BudgetFallbackKeepsConfidentialDataLocal(t *testing.T) {
	const agent = "thrifty"
	for _, mode := range []string{"global", "eu_preferred", "eu_strict"} {
		t.Run(mode, func(t *testing.T) {
			local := &flakyProvider{name: "ollama", jurisdiction: "LOCAL"}
			cloud := &flakyProvider{name: "openai", jurisdiction: "EU"}
			tier := &policy.TierConfig{Primary: "llama3:70b"}
			h := newNativeBudgetHarness(t, func(rc *RunnerConfig) {
				rc.Router = llm.NewRouter(&policy.ModelRoutingConfig{Tier0: tier, Tier1: tier, Tier2: tier},
					map[string]llm.Provider{"ollama": local, "openai": cloud},
					&policy.CostLimitsConfig{Daily: 10, Degradation: &policy.DegradationConfig{Enabled: true, ThresholdPercent: 50, FallbackModel: "gpt-4o-mini"}})
			})
			pol := h.policy(t, agent, "  cost_limits:\n    per_request: 1.0\n    daily: 10.0\n    monthly: 100.0\n")
			_, err := evidence.NewGenerator(h.store).Generate(context.Background(), evidence.GenerateParams{
				CorrelationID: "seed", TenantID: "acme", AgentID: agent, InvocationType: "manual",
				PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow"}, Cost: 6,
			})
			require.NoError(t, err)

			run := func(prompt string) *evidence.Evidence {
				t.Helper()
				resp := h.run(t, agent, pol, func(req *RunRequest) { req.Prompt, req.SovereigntyMode = prompt, mode })
				require.True(t, resp.PolicyAllow, resp.DenyReason)
				ev, err := h.store.Get(context.Background(), resp.EvidenceID)
				require.NoError(t, err)
				require.NotNil(t, ev.RoutingDecision)
				return ev
			}

			ev := run("Refund IBAN DE89370400440532013000, card 4111 1111 1111 1111")
			assert.Equal(t, 2, ev.Classification.InputTier)
			assert.Zero(t, cloud.calls, "confidential data must not reach the cloud provider")
			assert.Equal(t, 1, local.calls)
			assert.Equal(t, "llama3:70b", ev.Execution.ModelUsed)
			assert.False(t, ev.Execution.Degraded)
			assert.Equal(t, "ollama", ev.RoutingDecision.SelectedProvider)
			assert.Contains(t, ev.RoutingDecision.RejectedCandidates, evidence.RejectedCandidate{
				ProviderID: "openai", Reason: "policies.cost_limits.degradation.fallback_model: confidential tier blocks cloud providers",
			})

			ev = run("Say hello")
			assert.Equal(t, 1, cloud.calls, "public data still moves to the fallback model")
			assert.Equal(t, 1, local.calls)
			assert.Equal(t, "gpt-4o-mini", ev.Execution.ModelUsed)
			assert.True(t, ev.Execution.Degraded)
			assert.Empty(t, ev.RoutingDecision.RejectedCandidates)
		})
	}
}
