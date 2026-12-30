//go:build e2e

package e2e

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/dativo-io/talon/internal/modelgov/modelgovtest"
)

// TestE2E_NativeDestinationRules_UpgradeFromThePreviousStable (#432): an
// installation the PREVIOUS stable release wrote and ran native calls on is
// taken over by the binary under test.
//
// The installation serves existing applications through the gateway and runs
// two use cases natively. Its company policy blocks one model, which until
// this release bound gateway traffic only: the previous release sent native
// runs of the use case "support" to that model.
//
//	previous release: init, the gateway block, a second use case; one native
//	run of each use case reaches the provider → a backup of the installation
//	binary under test, same directory:
//	  - talon validate names the tier and the rule before any run;
//	  - the dry run and the run of "support" are refused, nothing is sent;
//	  - the use case "faq", which the rule does not touch, still runs;
//	  - every record the previous release signed still verifies;
//	  - recovery by policy: with the rule changed "support" runs again; with
//	    the original configuration restored it is refused again. Restoring
//	    the configuration does not bring the previous behaviour back, because
//	    the configuration never changed: the binary did;
//	  - recovery by rollback: the previous release on the restored backup
//	    runs "support" as it did before the upgrade.
//
// TALON_PREVIOUS_STABLE_BINARY must be the stable release immediately
// preceding the one under test. Without it the test is skipped, which is NOT
// RUN, not a pass.
//
//nolint:gocyclo // one sequential upgrade: each step depends on the installation the previous one left
func TestE2E_NativeDestinationRules_UpgradeFromThePreviousStable(t *testing.T) {
	prev := os.Getenv("TALON_PREVIOUS_STABLE_BINARY")
	if prev == "" {
		t.Skip("TALON_PREVIOUS_STABLE_BINARY is not set: the upgrade of native destination rules from the preceding stable release was NOT RUN")
	}
	if out, err := exec.Command(prev, "version").Output(); err != nil {
		t.Fatalf("previous binary %s does not run: %v", prev, err)
	} else {
		t.Logf("upgrading from: %s", strings.SplitN(string(out), "\n", 2)[0])
	}
	current := binaryPath
	defer func() { binaryPath = current }()

	var calls atomic.Int64
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(chatAnswer("openai")))
	}))
	defer provider.Close()
	env := map[string]string{
		"OPENAI_API_KEY": "openai-test-key", "OPENAI_BASE_URL": provider.URL,
		"ANTHROPIC_API_KEY": "", "AZURE_OPENAI_KEY": "", "MISTRAL_API_KEY": "", "COHERE_API_KEY": "", "DASHSCOPE_API_KEY": "",
		"AWS_REGION": "", "GOOGLE_CLOUD_PROJECT": "",
	}
	dir := t.TempDir()
	const blocked, free = "gpt-4o", "gpt-4o-mini"
	configPath := filepath.Join(dir, "talon.config.yaml")

	// run asks one use case and says whether it was allowed, what it was
	// told and how many requests reached the provider.
	run := func(t *testing.T, at string, args ...string) (allowed bool, out string, sent int64) {
		t.Helper()
		calls.Store(0)
		stdout, stderr, code := RunTalon(t, at, env, append([]string{"run", "--no-memory"}, args...)...)
		if code != 0 {
			t.Fatalf("talon run %v: exit %d\n%s%s", args, code, stdout, stderr)
		}
		return strings.Contains(stdout, "Policy check: ALLOWED"), stdout, calls.Load()
	}
	support := []string{"--agent", "support", modelgovtest.Prompt}
	faq := []string{"--policy", "faq.talon.yaml", "--agent", "faq", modelgovtest.Prompt}

	// ---- the previous stable release writes and uses the installation ----
	binaryPath = prev
	if out, stderr, code := RunTalon(t, dir, env, "init", "--provider", "openai", "--name", "support", "--data-sovereignty", "global"); code != 0 {
		t.Fatalf("previous: talon init: %d\n%s%s", code, out, stderr)
	}
	agentFile, err := os.ReadFile(filepath.Join(dir, "agent.talon.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(agentFile), "primary: "+blocked) || !strings.Contains(string(agentFile), free) {
		t.Fatalf("the previous release's scaffold does not route to %s and %s; the fixture needs both:\n%s", blocked, free, agentFile)
	}
	// The second use case sends every tier to the model the rule leaves alone.
	other := strings.ReplaceAll(strings.ReplaceAll(string(agentFile), free, "\x00"), blocked, free)
	other = strings.Replace(strings.ReplaceAll(other, "\x00", free), "name: support", "name: faq", 1)
	if err := os.WriteFile(filepath.Join(dir, "faq.talon.yaml"), []byte(other), 0o600); err != nil {
		t.Fatal(err)
	}
	generated, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	gatewayBlock := func(constraints string) []byte {
		return []byte(string(generated) + `
gateway:
  enabled: true
  listen_prefix: /v1/proxy
  providers:
    openai:
      enabled: true
      secret_name: openai-api-key
      base_url: ` + provider.URL + `
  organization_policy:
    defaults:
      pii_action: warn
      daily_cost: 1000
      monthly_cost: 10000
    constraints:` + constraints + "\n")
	}
	original := gatewayBlock("\n      blocked_models: [" + blocked + "]")
	if err := os.WriteFile(configPath, original, 0o600); err != nil {
		t.Fatal(err)
	}
	if allowed, out, sent := run(t, dir, support...); !allowed || sent != 1 {
		t.Fatalf("previous: the use case under the gateway-only rule must reach the provider (this is what the upgrade changes): allowed=%t sent=%d\n%s", allowed, sent, out)
	}
	if allowed, out, sent := run(t, dir, faq...); !allowed || sent != 1 {
		t.Fatalf("previous: the second use case must run: allowed=%t sent=%d\n%s", allowed, sent, out)
	}

	// ---- the backup taken before the upgrade: the whole installation ----
	backup := t.TempDir()
	if err := os.CopyFS(backup, os.DirFS(dir)); err != nil {
		t.Fatalf("pre-upgrade backup: %v", err)
	}

	// ---- the binary under test takes the installation over ----
	binaryPath = current
	stdout, stderr, code := RunTalon(t, dir, env, "validate")
	if code != 0 {
		t.Fatalf("upgraded: talon validate fails on a configuration the previous release ran: %d\n%s%s", code, stdout, stderr)
	}
	for _, want := range []string{"talon run refuses every run with tier 1 data", "model_not_allowed", "gateway.organization_policy.constraints in talon.config.yaml"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("upgraded: talon validate does not say %q before a run is refused:\n%s", want, stderr)
		}
	}
	if allowed, out, sent := run(t, dir, append([]string{"--dry-run"}, support...)...); allowed || sent != 0 || !strings.Contains(out, "model_not_allowed") {
		t.Errorf("upgraded: the dry run must report the refusal and send nothing: allowed=%t sent=%d\n%s", allowed, sent, out)
	}
	if allowed, out, sent := run(t, dir, support...); allowed || sent != 0 || !strings.Contains(out, "model_not_allowed") {
		t.Errorf("upgraded: the company's blocked model must stop the native run: allowed=%t sent=%d\n%s", allowed, sent, out)
	}
	if allowed, out, sent := run(t, dir, faq...); !allowed || sent != 1 {
		t.Errorf("upgraded: the use case the rule does not touch must still run: allowed=%t sent=%d\n%s", allowed, sent, out)
	}
	assertEveryRecordVerifies(t, dir, env, 2)

	// ---- recovery by policy ----
	if err := os.WriteFile(configPath, gatewayBlock(" {}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if allowed, out, sent := run(t, dir, support...); !allowed || sent != 1 {
		t.Errorf("upgraded, rule changed: the use case must run again: allowed=%t sent=%d\n%s", allowed, sent, out)
	}
	if err := os.WriteFile(configPath, original, 0o600); err != nil {
		t.Fatal(err)
	}
	if allowed, out, sent := run(t, dir, support...); allowed || sent != 0 {
		t.Errorf("upgraded, original configuration restored: the rule binds again; restoring the configuration is not a rollback: allowed=%t sent=%d\n%s", allowed, sent, out)
	}

	// ---- recovery by rollback: the previous release on the backup ----
	binaryPath = prev
	if allowed, out, sent := run(t, backup, support...); !allowed || sent != 1 {
		t.Errorf("rolled back to the previous release on the pre-upgrade backup: the use case must run as before: allowed=%t sent=%d\n%s", allowed, sent, out)
	}
}

// assertEveryRecordVerifies checks the signature of every record of the
// installation, the ones an earlier release signed included, and that there
// are at least atLeast of them.
func assertEveryRecordVerifies(t *testing.T, dir string, env map[string]string, atLeast int) {
	t.Helper()
	list, errOut, code := RunTalon(t, dir, env, "audit", "list", "--json", "--limit", "100")
	var rows []struct{ ID string }
	if err := json.Unmarshal([]byte(list), &rows); err != nil || code != 0 || len(rows) < atLeast {
		t.Fatalf("audit list: exit %d, %v, %d record(s)\n%s%s", code, err, len(rows), list, errOut)
	}
	for _, row := range rows {
		shown, errOut, code := RunTalon(t, dir, env, "audit", "show", row.ID, "--json")
		var answer struct{ Verification struct{ State string } }
		if err := json.Unmarshal([]byte(shown), &answer); err != nil || code != 0 || answer.Verification.State != "valid" {
			t.Errorf("record %s does not verify: exit %d, %v, state %q\n%s", row.ID, code, err, answer.Verification.State, errOut)
		}
	}
}
