//go:build e2e

package e2e

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dativo-io/talon/internal/modelgov/modelgovtest"
)

// elsewhere is a working directory that holds no talon.config.yaml: only the
// use case's agent file, as a project directory does whose operator config is
// machine-wide or named with --config.
func (f *twoPaths) elsewhere(t *testing.T) (dir string, env map[string]string) {
	t.Helper()
	dir = t.TempDir()
	agent, err := os.ReadFile(filepath.Join(f.dir, "agent.talon.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "agent.talon.yaml"), agent, 0o600); err != nil {
		t.Fatal(err)
	}
	env = map[string]string{"TALON_DATA_DIR": f.dir}
	for k, v := range f.env {
		env[k] = v
	}
	return dir, env
}

// runFrom is `talon run --no-memory` started in dir, counted at the stand-ins.
func (f *twoPaths) runFrom(t *testing.T, dir string, env map[string]string, args ...string) (o outcome, out string) {
	t.Helper()
	f.count(outcome{})
	out, errOut, code := RunTalon(t, dir, env, append([]string{"run", "--no-memory", "--agent", twoPathsAgent}, args...)...)
	if code != 0 {
		t.Fatalf("talon run: exit %d\n%s%s", code, out, errOut)
	}
	o = outcome{allowed: strings.Contains(out, "Policy check: ALLOWED")}
	if !o.allowed {
		if !strings.Contains(out, "Policy check: DENIED") {
			t.Fatalf("talon run said neither ALLOWED nor DENIED:\n%s%s", out, errOut)
		}
		// The reason is one line; a dry run names the company file below it.
		_, o.reason, _ = strings.Cut(out, "Reason: ")
		o.reason, _, _ = strings.Cut(o.reason, "\n")
		o.reason = strings.TrimSpace(o.reason)
	}
	return f.count(o), out
}

// The company rules bind a run wherever the operator config was found (#432
// review): in the working directory, at a path given with --config, or in
// ~/.talon. The installation lets the company send to Ollama only and routes
// every tier to gpt-4o, so each run must be refused before anything is sent.
// A run that finds no company file is the control: it is sent, and its dry
// run says no company file was found.
func TestE2E_NativeRun_CompanyRulesFollowTheConfigThatWasRead(t *testing.T) {
	f := newTwoPaths(t, "", modelgovtest.OpenAIModel, map[string]any{"allowed_providers": []string{modelgovtest.Ollama}}, nil)
	config := filepath.Join(f.dir, "talon.config.yaml")
	// The price list is named relative to the working directory.
	editYAML(t, config, func(cfg map[string]any) {
		cfg["llm"].(map[string]any)["pricing_file"] = filepath.Join(f.dir, "pricing", "models.yaml")
	})
	refused := func(t *testing.T, where string, o outcome) {
		t.Helper()
		if o.allowed || o.openAI != 0 || o.ollama != 0 {
			t.Errorf("%s: the company allows only %s, the run went to %s: %s", where, modelgovtest.Ollama, modelgovtest.OpenAI, o)
		}
		if !o.allowed && !strings.Contains(o.reason, "provider_not_allowed") {
			t.Errorf("%s: refused with %q, want provider_not_allowed", where, o.reason)
		}
	}
	names := func(t *testing.T, where, out, file string) {
		t.Helper()
		if !strings.Contains(out, "Company rules: read from "+file+"\n") {
			t.Errorf("%s: the dry run does not name the company file %s it judged by:\n%s", where, file, out)
		}
	}

	t.Run("in the working directory", func(t *testing.T) {
		o, _ := f.runFrom(t, f.dir, f.env, modelgovtest.Prompt)
		refused(t, "talon run", o)
		dry, out := f.runFrom(t, f.dir, f.env, "--dry-run", modelgovtest.Prompt)
		refused(t, "talon run --dry-run", dry)
		names(t, "talon run --dry-run", out, "talon.config.yaml")
	})

	t.Run("named with --config, from another directory", func(t *testing.T) {
		dir, env := f.elsewhere(t)
		o, _ := f.runFrom(t, dir, env, "--config", config, "--policy", "agent.talon.yaml", modelgovtest.Prompt)
		refused(t, "talon run --config", o)
		dry, out := f.runFrom(t, dir, env, "--config", config, "--policy", "agent.talon.yaml", "--dry-run", modelgovtest.Prompt)
		refused(t, "talon run --config --dry-run", dry)
		names(t, "talon run --config --dry-run", out, config)
	})

	t.Run("in ~/.talon, from another directory", func(t *testing.T) {
		dir, env := f.elsewhere(t)
		home := t.TempDir()
		raw, err := os.ReadFile(config)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(home, ".talon"), 0o700); err != nil {
			t.Fatal(err)
		}
		machineWide := filepath.Join(home, ".talon", "talon.config.yaml")
		if err := os.WriteFile(machineWide, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		env["HOME"] = home
		o, _ := f.runFrom(t, dir, env, "--policy", "agent.talon.yaml", modelgovtest.Prompt)
		refused(t, "talon run", o)
		dry, out := f.runFrom(t, dir, env, "--policy", "agent.talon.yaml", "--dry-run", modelgovtest.Prompt)
		refused(t, "talon run --dry-run", dry)
		names(t, "talon run --dry-run", out, machineWide)
	})

	t.Run("TALON_GATEWAY_CONFIG names it before the config that was read", func(t *testing.T) {
		// The operator config read has no company rule; the file the
		// variable names has the one above.
		dir, env := f.elsewhere(t)
		open := filepath.Join(dir, "operator.yaml")
		raw, err := os.ReadFile(config)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(open, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		editYAML(t, open, func(cfg map[string]any) {
			delete(cfg["gateway"].(map[string]any)["organization_policy"].(map[string]any), "constraints")
		})
		env["TALON_GATEWAY_CONFIG"] = config
		o, _ := f.runFrom(t, dir, env, "--config", open, "--policy", "agent.talon.yaml", modelgovtest.Prompt)
		refused(t, "talon run", o)
	})

	t.Run("served without the gateway, from another directory", func(t *testing.T) {
		dir, env := f.elsewhere(t)
		f.count(outcome{})
		port := freePort(t)
		stop := startServeWithEnv(t, dir, port, env, "--config", config)
		defer stop()
		// Without the gateway the run API takes the use case's own key.
		req, err := http.NewRequest(http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d/v1/agents/run", port),
			strings.NewReader(fmt.Sprintf(`{"agent_name":%q,"prompt":%q}`, twoPathsAgent, modelgovtest.Prompt)))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+f.key)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		status, body := resp.StatusCode, string(raw)
		o := f.count(outcome{allowed: status == http.StatusOK, reason: body})
		if status != http.StatusForbidden {
			t.Fatalf("the run API answered %d, want the 403 of a refused destination:\n%s", status, body)
		}
		refused(t, "run API", o)
	})

	t.Run("no company file anywhere", func(t *testing.T) {
		// The control: the operator config that was read has no company
		// rule, and the file the variable names does not exist. The run is
		// sent, and its dry run says that it found no company file.
		dir, env := f.elsewhere(t)
		open := filepath.Join(dir, "operator.yaml")
		raw, err := os.ReadFile(config)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(open, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		missing := filepath.Join(dir, "no-such-file.yaml")
		env["TALON_GATEWAY_CONFIG"] = missing
		o, _ := f.runFrom(t, dir, env, "--config", open, "--policy", "agent.talon.yaml", modelgovtest.Prompt)
		if !o.allowed || o.openAI != 1 || o.ollama != 0 {
			t.Errorf("without a company rule the run goes to %s once: %s", modelgovtest.OpenAI, o)
		}
		dry, out := f.runFrom(t, dir, env, "--config", open, "--policy", "agent.talon.yaml", "--dry-run", modelgovtest.Prompt)
		if !dry.allowed || dry.openAI != 0 || dry.ollama != 0 {
			t.Errorf("the dry run without a company rule: %s", dry)
		}
		if !strings.Contains(out, "Company rules: none, no file at "+missing+"\n") {
			t.Errorf("the dry run does not say that it found no company file at %s:\n%s", missing, out)
		}
	})
}
