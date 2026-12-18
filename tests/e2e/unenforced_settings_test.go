//go:build e2e

package e2e

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Accepted-but-unenforced settings (#714, #715): talon validate and talon
// serve warn when a file sets tool_policies / tool_governance (agent) or
// response_scanning / network_interception (gateway), and say nothing
// otherwise. Exit codes and startup are the same either way.

const (
	unenforcedAgentYAML = "agent:\n  name: support\n  version: \"1.0.0\"\npolicies:\n  cost_limits:\n    daily: 10\n"
	unenforcedAgentKeys = "tool_policies:\n  _default:\n    argument_default: redact\n    result: redact\ntool_governance:\n  send_email:\n    on_duplicate: fail\n"
	unenforcedGateway   = "gateway:\n  enabled: true\n  providers:\n    openai:\n      enabled: true\n      secret_name: openai-api-key\n      base_url: https://api.openai.com\n"
	unenforcedGwKeys    = "  response_scanning:\n    enabled: false\n  network_interception:\n    enabled: false\n"
	unenforcedMarker    = "accepted and has no effect (deprecated)"
)

func writeUnenforcedFixture(t *testing.T, withKeys bool) string {
	t.Helper()
	dir := t.TempDir()
	agent, gw := unenforcedAgentYAML, unenforcedGateway
	if withKeys {
		agent, gw = agent+unenforcedAgentKeys, gw+unenforcedGwKeys
	}
	if err := os.WriteFile(filepath.Join(dir, "agent.talon.yaml"), []byte(agent), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "talon.config.yaml"), []byte(gw), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestE2E_Validate_WarnsUnenforcedSettings(t *testing.T) {
	t.Run("not set: no warning", func(t *testing.T) {
		dir := writeUnenforcedFixture(t, false)
		stdout, stderr, code := RunTalon(t, dir, nil, "validate", "--file", "agent.talon.yaml")
		if code != 0 || !strings.Contains(stdout, "Policy valid") {
			t.Fatalf("validate exited %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
		}
		if strings.Contains(stderr, unenforcedMarker) {
			t.Fatalf("unexpected warning:\n%s", stderr)
		}
	})
	t.Run("set: one warning per file, exit 0", func(t *testing.T) {
		dir := writeUnenforcedFixture(t, true)
		stdout, stderr, code := RunTalon(t, dir, nil, "validate", "--file", "agent.talon.yaml")
		if code != 0 || !strings.Contains(stdout, "Policy valid") {
			t.Fatalf("validate exited %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
		}
		if strings.Contains(stdout, unenforcedMarker) {
			t.Fatalf("the warning belongs on stderr, never stdout:\n%s", stdout)
		}
		for _, want := range []string{
			"⚠ agent.talon.yaml: tool_policies, tool_governance: " + unenforcedMarker,
			"⚠ talon.config.yaml: gateway.response_scanning, gateway.network_interception: " + unenforcedMarker,
		} {
			if strings.Count(stderr, want) != 1 {
				t.Errorf("want exactly one %q in stderr:\n%s", want, stderr)
			}
		}
	})
	t.Run("directory mode: only the file that sets a key", func(t *testing.T) {
		dir := writeUnenforcedFixture(t, false)
		for name, extra := range map[string]string{"support": unenforcedAgentKeys, "coding": ""} {
			sub := filepath.Join(dir, "agents", name)
			if err := os.MkdirAll(sub, 0o700); err != nil {
				t.Fatal(err)
			}
			body := strings.Replace(unenforcedAgentYAML, "name: support", "name: "+name, 1) + extra
			if err := os.WriteFile(filepath.Join(sub, "agent.talon.yaml"), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		stdout, stderr, code := RunTalon(t, dir, nil, "validate", "--dir", "agents")
		if code != 0 || !strings.Contains(stdout, "2 agent(s) valid") {
			t.Fatalf("validate --dir exited %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
		}
		if strings.Count(stderr, unenforcedMarker) != 1 || !strings.Contains(stderr, filepath.Join("agents", "support", "agent.talon.yaml")+": tool_policies") {
			t.Fatalf("want one warning naming agents/support:\n%s", stderr)
		}
	})
}

func TestE2E_Serve_WarnsUnenforcedSettingsAtStart(t *testing.T) {
	for _, withKeys := range []bool{false, true} {
		dir := writeUnenforcedFixture(t, withKeys)
		stop := startServeWithEnv(t, dir, freePort(t), nil) // healthy start either way
		stop()
		logs, err := os.ReadFile(filepath.Join(dir, "serve.log"))
		if err != nil {
			t.Fatal(err)
		}
		got := strings.Count(string(logs), unenforcedMarker)
		want := 0
		if withKeys {
			// One for the use case, one for the gateway config.
			want = 2
			for _, k := range []string{"tool_policies, tool_governance:", "gateway.response_scanning, gateway.network_interception:"} {
				if !strings.Contains(string(logs), k) {
					t.Errorf("serve log lacks %q", k)
				}
			}
		}
		if got != want {
			t.Fatalf("keys=%v: %d warnings, want %d; log:\n%s", withKeys, got, want, logs)
		}
	}
}

// The machine-readable doctor report (`talon doctor --format json`) gains
// only the two warn entries when the keys are set: the same exit code, the
// same shape, and every other check with the same status.
func TestE2E_Doctor_JSONAddsOnlyTheUnenforcedWarnings(t *testing.T) {
	type check struct {
		Name, Category, Status string
	}
	type report struct {
		Status  string
		Checks  []check
		Summary struct{ Pass, Warn, Fail int }
	}
	run := func(withKeys bool) (report, int) {
		dir := writeUnenforcedFixture(t, withKeys)
		stdout, stderr, code := RunTalon(t, dir, nil, "doctor", "--format", "json", "--skip-upstream", "--gateway-config", "talon.config.yaml")
		var r report
		if err := json.Unmarshal([]byte(stdout), &r); err != nil {
			t.Fatalf("doctor stdout is not one JSON report: %v\nstdout: %s\nstderr: %s", err, stdout, stderr)
		}
		return r, code
	}
	clean, cleanCode := run(false)
	set, setCode := run(true)
	if cleanCode != setCode {
		t.Fatalf("exit code changed: %d without the keys, %d with them", cleanCode, setCode)
	}
	before := make(map[string]string, len(clean.Checks))
	for _, c := range clean.Checks {
		before[c.Name] = c.Status
	}
	var added []string
	for _, c := range set.Checks {
		status, ok := before[c.Name]
		if !ok {
			added = append(added, c.Name+"="+c.Status)
			continue
		}
		if status != c.Status {
			t.Errorf("check %s changed from %s to %s", c.Name, status, c.Status)
		}
	}
	if strings.Join(added, ",") != "settings_enforced:support=warn,gateway_settings_enforced=warn" &&
		strings.Join(added, ",") != "gateway_settings_enforced=warn,settings_enforced:support=warn" {
		t.Errorf("want exactly the two warn entries added, got %v", added)
	}
	if set.Summary.Fail != clean.Summary.Fail || set.Summary.Warn != clean.Summary.Warn+2 {
		t.Errorf("summary: %+v without the keys, %+v with them", clean.Summary, set.Summary)
	}
}
