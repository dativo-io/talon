package cmd

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/agent"
	"github.com/dativo-io/talon/internal/testutil"
)

const (
	unenforcedRunAgent = "agent:\n  name: support\n  version: \"1.0.0\"\npolicies:\n  cost_limits:\n    per_request: 0.000001\n    daily: 0.000001\n    monthly: 0.000001\n"
	unenforcedRunKeys  = "tool_policies:\n  _default:\n    argument_default: redact\ncopaw:\n  skills:\n    web_search: deny\n"
	unenforcedRunMark  = "accepted and has no effect (deprecated)"
)

// unenforcedRunDir is a working directory with one agent policy, setting
// the accepted-but-unenforced keys when withKeys is true.
func unenforcedRunDir(t *testing.T, withKeys bool) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("TALON_DATA_DIR", filepath.Join(dir, "data"))
	t.Setenv("TALON_SIGNING_KEY", testutil.TestSigningKey)
	body := unenforcedRunAgent
	if withKeys {
		body += unenforcedRunKeys
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, "agent.talon.yaml"), []byte(body), 0o600))
	prevWd, err := os.Getwd()
	require.NoError(t, err)
	require.NoError(t, os.Chdir(dir))
	t.Cleanup(func() { _ = os.Chdir(prevWd) })
	return dir
}

// TestRun_WarnsUnenforcedSettings (#714, #715): `talon run` warns on stderr
// when the policy it runs under sets keys no request path applies, as
// talon validate does, and says nothing otherwise. The result is the same
// either way.
func TestRun_WarnsUnenforcedSettings(t *testing.T) {
	run := func(t *testing.T, withKeys bool) (string, error) {
		unenforcedRunDir(t, withKeys)
		var stderr bytes.Buffer
		rootCmd.SetOut(new(bytes.Buffer))
		rootCmd.SetErr(&stderr)
		t.Cleanup(func() {
			rootCmd.SetOut(nil)
			rootCmd.SetErr(nil)
			runPolicyPath, runDryRun, runAgentName = "", false, "default"
		})
		rootCmd.SetArgs([]string{"run", "--dry-run", "--policy", "agent.talon.yaml", "hello"})
		err := rootCmd.Execute()
		return stderr.String(), err
	}

	var errs [2]error
	for i, withKeys := range []bool{false, true} {
		t.Run(map[bool]string{false: "not set", true: "set"}[withKeys], func(t *testing.T) {
			stderr, err := run(t, withKeys)
			errs[i] = err
			if !withKeys {
				assert.NotContains(t, stderr, unenforcedRunMark)
				return
			}
			assert.Equal(t, 1, bytes.Count([]byte(stderr), []byte(unenforcedRunMark)), stderr)
			assert.Contains(t, stderr, "agent.talon.yaml: tool_policies, copaw: "+unenforcedRunMark)
		})
	}
	assert.Equal(t, errs[0], errs[1], "the warning changes nothing else")
}

// TestPlanExecute_WarnsUnenforcedSettings (#714, #715): `talon plan execute`
// resolves the same agent policy as `talon run` and warns the same way; the
// execution result is unchanged (denied by the cost cap either way).
func TestPlanExecute_WarnsUnenforcedSettings(t *testing.T) {
	var errs [2]string
	for i, withKeys := range []bool{false, true} {
		t.Run(map[bool]string{false: "not set", true: "set"}[withKeys], func(t *testing.T) {
			dir := unenforcedRunDir(t, withKeys)
			store, evStore, dbPlan, _, err := openPlanReviewStore()
			require.NoError(t, err)
			defer evStore.Close()
			defer dbPlan.Close()
			ctx := context.Background()
			plan := &agent.ExecutionPlan{
				ID: "plan_unenforced", CorrelationID: "corr_unenforced",
				TenantID: "default", AgentID: "support", Status: agent.PlanPending,
				Prompt: "do the thing", PolicyPath: filepath.Join(dir, "agent.talon.yaml"),
				CreatedAt: time.Now().UTC(), TimeoutAt: time.Now().UTC().Add(time.Hour),
			}
			require.NoError(t, store.Save(ctx, plan))
			require.NoError(t, store.Approve(ctx, plan.ID, "default", "reviewer"))

			var stderr bytes.Buffer
			planExecuteCmd.SetErr(&stderr)
			t.Cleanup(func() { planExecuteCmd.SetErr(nil) })
			planTenantID = "default"
			planExecuteCmd.SetContext(ctx)
			err = runPlanExecute(planExecuteCmd, []string{plan.ID})
			require.Error(t, err)
			errs[i] = err.Error()
			if !withKeys {
				assert.NotContains(t, stderr.String(), unenforcedRunMark)
				return
			}
			assert.Equal(t, 1, bytes.Count(stderr.Bytes(), []byte(unenforcedRunMark)), stderr.String())
			assert.Contains(t, stderr.String(), "tool_policies, copaw: "+unenforcedRunMark)
		})
	}
	assert.Contains(t, errs[0], "denied")
	assert.Equal(t, errs[0], errs[1], "the warning changes nothing else")
}
