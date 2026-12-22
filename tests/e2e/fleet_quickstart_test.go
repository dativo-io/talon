//go:build e2e

package e2e

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// The fleet quickstart (#575): `talon init --pack fleet-quickstart` and the
// quickstart.sh it writes, run with the binary under test as the `talon` on
// PATH, the way a person runs them after installing. With TALON_E2E_BINARY
// the binary, and therefore the pack and the helper embedded in it, is the
// one from a release archive.

var (
	fleetVerifiedRE = regexp.MustCompile(`PASS signature verified: (gw_[0-9a-f-]+)`)
	fleetKeyRE      = regexp.MustCompile(`talon_uc_[0-9a-f]{48}`)
	fleetLaterRE    = regexp.MustCompile(`(?m)^  Look at it later:   (.+)$`)
	fleetUseCases   = []string{"coding-assistant", "customer-support", "document-processing"}
	// What the helper says Talon created in the directory, and all of it.
	fleetCreated = []string{".quickstart", ".talon", "agents", "pricing", "quickstart.sh", "talon.config.yaml", "talon.env"}
)

type fleetProject struct {
	t                         *testing.T
	dir, home, binDir         string
	gwPort, uiPort, synthPort int
}

// newFleetProject installs the binary as `talon` in a directory of its own,
// runs the init in an empty project directory, and moves the three ports to
// free ones (the provider's by editing base_url, the remedy the helper names).
func newFleetProject(t *testing.T) *fleetProject {
	t.Helper()
	p, _ := newFleetProjectIn(t, "talon-fleet")
	return p
}

// newFleetProjectIn is newFleetProject in a directory of the given name, with
// the init run in a shell that also carries initEnv; it returns the init's
// output too.
func newFleetProjectIn(t *testing.T, name string, initEnv ...string) (*fleetProject, string) {
	t.Helper()
	p := &fleetProject{t: t, home: t.TempDir(), binDir: t.TempDir(), gwPort: freePort(t), uiPort: freePort(t), synthPort: freePort(t)}
	p.dir = filepath.Join(t.TempDir(), name)
	if err := os.Mkdir(p.dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(binaryPath, filepath.Join(p.binDir, "talon")); err != nil {
		t.Fatal(err)
	}
	init := exec.Command(filepath.Join(p.binDir, "talon"), "init", "--pack", "fleet-quickstart")
	init.Dir = p.dir
	init.Env = p.env(initEnv...)
	out, err := init.CombinedOutput()
	if err != nil {
		t.Fatalf("talon init --pack fleet-quickstart: %v\n%s", err, out)
	}
	p.editConfig(`base_url: "http://127.0.0.1:18081"`, fmt.Sprintf(`base_url: "http://127.0.0.1:%d"`, p.synthPort))
	return p, string(out)
}

// entries are the names in the project directory.
func (p *fleetProject) entries() []string {
	p.t.Helper()
	list, err := os.ReadDir(p.dir)
	if err != nil {
		p.t.Fatal(err)
	}
	var names []string
	for _, e := range list {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names
}

// fleetTree is every file under root with its content, to prove a directory
// was left as it was.
func fleetTree(t *testing.T, root string) map[string]string {
	t.Helper()
	tree := map[string]string{}
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		tree[path] = string(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return tree
}

func (p *fleetProject) editConfig(old, replacement string) {
	p.t.Helper()
	path := filepath.Join(p.dir, "talon.config.yaml")
	raw, err := os.ReadFile(path)
	if err != nil {
		p.t.Fatal(err)
	}
	if strings.Count(string(raw), old) != 1 {
		p.t.Fatalf("the generated talon.config.yaml must contain %q once:\n%s", old, raw)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(string(raw), old, replacement, 1)), 0o600); err != nil {
		p.t.Fatal(err)
	}
}

// env is a person's shell after installing: talon on PATH, no TALON_*
// variable (extra adds some), and the helper's ports.
func (p *fleetProject) env(extra ...string) []string {
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "TALON_") && !strings.HasPrefix(kv, "PATH=") && !strings.HasPrefix(kv, "HOME=") {
			env = append(env, kv)
		}
	}
	env = append(env, "PATH="+p.binDir+string(os.PathListSeparator)+os.Getenv("PATH"), "HOME="+p.home,
		fmt.Sprintf("TALON_QUICKSTART_PORT=%d", p.gwPort), fmt.Sprintf("TALON_QUICKSTART_UI_PORT=%d", p.uiPort))
	return append(env, extra...)
}

func (p *fleetProject) talon(args ...string) (string, error) {
	cmd := exec.Command(filepath.Join(p.binDir, "talon"), args...)
	cmd.Dir = p.dir
	cmd.Env = p.env()
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// headless runs the helper to the end of its checks, without the console.
func (p *fleetProject) headless(extra ...string) (string, error) {
	cmd := exec.Command("bash", "./quickstart.sh")
	cmd.Dir = p.dir
	cmd.Env = p.env(append([]string{"TALON_QUICKSTART_CONSOLE=0"}, extra...)...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// fleetRun is a helper started with the console, in a process group of its
// own (what a terminal gives it), writing to a file the test reads.
type fleetRun struct {
	t    *testing.T
	cmd  *exec.Cmd
	log  string
	done chan error
}

func (p *fleetProject) startWithConsole() *fleetRun {
	p.t.Helper()
	r := &fleetRun{t: p.t, log: filepath.Join(p.t.TempDir(), "quickstart.out"), done: make(chan error, 1)}
	f, err := os.OpenFile(r.log, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		p.t.Fatal(err)
	}
	r.cmd = exec.Command("bash", "./quickstart.sh")
	r.cmd.Dir = p.dir
	r.cmd.Env = p.env("TALON_QUICKSTART_NO_BROWSER=1")
	r.cmd.Stdout, r.cmd.Stderr = f, f
	r.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := r.cmd.Start(); err != nil {
		p.t.Fatal(err)
	}
	pgid := r.cmd.Process.Pid
	go func() { r.done <- r.cmd.Wait() }()
	p.t.Cleanup(func() {
		_ = syscall.Kill(-pgid, syscall.SIGKILL) // whatever the test left of the group
		_ = f.Close()
	})
	return r
}

func (r *fleetRun) output() string {
	b, _ := os.ReadFile(r.log)
	return string(b)
}

func (r *fleetRun) pairingCode() string {
	r.t.Helper()
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		if m := pairingCodeRE.FindStringSubmatch(r.output()); m != nil {
			return m[1]
		}
		select {
		case err := <-r.done:
			r.t.Fatalf("the helper exited before the console started: %v\n%s", err, r.output())
		case <-time.After(150 * time.Millisecond):
		}
	}
	r.t.Fatalf("no pairing code:\n%s", r.output())
	return ""
}

func (r *fleetRun) waitExit() int {
	r.t.Helper()
	select {
	case <-r.done:
		return r.cmd.ProcessState.ExitCode()
	case <-time.After(60 * time.Second):
		r.t.Fatalf("the helper did not exit:\n%s", r.output())
		return -1
	}
}

func fleetPortOpen(port int) bool {
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

func (p *fleetProject) requireStopped() {
	p.t.Helper()
	for name, port := range map[string]int{"gateway": p.gwPort, "console": p.uiPort, "synthetic provider": p.synthPort} {
		if fleetPortOpen(port) {
			p.t.Errorf("the %s is still listening on 127.0.0.1:%d after the helper exited", name, port)
		}
	}
}

func requireFleetMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Errorf("%s has mode %o, want %o", path, got, want)
	}
}

func (p *fleetProject) providerRequests() int {
	p.t.Helper()
	b, err := os.ReadFile(filepath.Join(p.dir, ".quickstart", "synthetic.requests"))
	if err != nil {
		p.t.Fatal(err)
	}
	return strings.Count(string(b), "\n")
}

// requireNoKey fails if a use-case key or one of the installation's keys is
// in text a person or a log collector sees.
func (p *fleetProject) requireNoKey(what, text string) {
	p.t.Helper()
	if fleetKeyRE.MatchString(text) {
		p.t.Errorf("%s contains a use-case key", what)
	}
	raw, err := os.ReadFile(filepath.Join(p.dir, "talon.env"))
	if err != nil {
		p.t.Fatal(err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if _, value, ok := strings.Cut(line, "="); ok && !strings.HasPrefix(line, "#") && len(value) >= 32 && strings.Contains(text, value) {
			p.t.Errorf("%s contains a key of talon.env", what)
		}
	}
}

// runBrowser runs tests/browser/live/fleet-quickstart.spec.js in Chromium
// against the console the running helper started. The state file tells the
// browser helpers where the installation is, where pairing codes appear (the
// helper's output: talon ui prints them there) and which talon to ask for
// CLI parity; its env is empty because this installation's keys come from
// its own talon.env.
func (p *fleetProject) runBrowser(run *fleetRun, fixture map[string]any) {
	p.t.Helper()
	browserDir, err := filepath.Abs("../browser")
	if err != nil {
		p.t.Fatal(err)
	}
	state := map[string]any{"dir": p.dir, "uiLogPath": run.log, "uiPort": fmt.Sprint(p.uiPort), "bin": filepath.Join(p.binDir, "talon"), "env": map[string]string{}, "fixture": fixture}
	raw, _ := json.Marshal(state)
	statePath := filepath.Join(p.t.TempDir(), "browser-state.json")
	if err := os.WriteFile(statePath, raw, 0o600); err != nil {
		p.t.Fatal(err)
	}
	const spec = "live/fleet-quickstart.spec.js"
	cmd := exec.Command("npx", "playwright", "test", "--config", "playwright.live.config.js", spec)
	cmd.Dir = browserDir
	for _, kv := range os.Environ() {
		// The developer's own TALON_* keys must not reach the CLI calls of
		// the spec; the screenshot directory is the one setting it reads.
		if !strings.HasPrefix(kv, "TALON_") || strings.HasPrefix(kv, "TALON_FLEET_SCREENSHOTS=") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	cmd.Env = append(cmd.Env, "TALON_BROWSER_STATE="+statePath, fmt.Sprintf("TALON_CONSOLE_URL=http://127.0.0.1:%d", p.uiPort))
	out, err := cmd.CombinedOutput()
	p.t.Logf("live browser run (%s):\n%s", spec, out)
	if err != nil {
		p.t.Fatalf("live browser spec %s failed: %v", spec, err)
	}
}

func TestE2E_FleetQuickstart_Headless(t *testing.T) {
	p := newFleetProject(t)
	requireFleetMode(t, filepath.Join(p.dir, "talon.env"), 0o600)
	requireFleetMode(t, filepath.Join(p.dir, "talon.config.yaml"), 0o600)
	requireFleetMode(t, filepath.Join(p.dir, "quickstart.sh"), 0o700)
	requireFleetMode(t, filepath.Join(p.dir, "agents"), 0o700)

	// A shell that carries another installation's keys and data directory:
	// the helper uses none of them.
	elsewhere := t.TempDir()
	hostile := []string{"TALON_SECRETS_KEY=" + testSecretsKey, "TALON_SIGNING_KEY=" + testSigningKey, "TALON_ADMIN_KEY=another-installations-admin-key", "TALON_DATA_DIR=" + elsewhere}
	out, err := p.headless(hostile...)
	if err != nil {
		t.Fatalf("quickstart failed: %v\n%s", err, out)
	}
	for _, want := range []string{
		"Ignored from your shell",
		"PASS an administrative request without a credential is refused",
		"PASS a request within the company policy is allowed and forwarded",
		"PASS the answer is the synthetic provider's, labeled as such",
		"PASS a request carrying an IBAN and an email address is blocked (company policy: pii_action block)",
		"PASS a model outside the company list (gpt-5.4-mini) is denied",
		"PASS gpt-4o, which the company allows, is forwarded",
		"PASS gpt-4o is denied here: this use case's own file allows gpt-4o-mini only",
		"PASS gpt-4o-mini is forwarded",
		"PASS is refused",
		"PASS the synthetic provider received three requests in all: the allowed ones",
		"PASS customer-support: one allowed and one denied decision are recorded",
		"PASS coding-assistant: one allowed and one denied decision are recorded",
		"PASS document-processing: one allowed and one denied decision are recorded",
		"PASS six evidence records verified",
		"nothing was charged",
		// Step 6 checks the effective policy it shows (#716), from
		// `talon agents show --effective --json`.
		"PASS document-processing: pii_action is block, from the company default (organization.defaults)",
		"PASS document-processing: allowed_models is gpt-4o-mini, narrower than the company list",
		"Timing: registration ",
		"PASS talon quickstart in ",
		"Stopped the processes this script started",
		"Remove it:          delete what Talon created here: talon.config.yaml, talon.env, quickstart.sh, agents/, pricing/,",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("quickstart output missing %q", want)
		}
	}
	// No deletion command is printed, and what the helper names as Talon's is
	// everything Talon put in the directory.
	if strings.Contains(out, "rm -rf") {
		t.Errorf("the helper printed a recursive deletion command")
	}
	if got := p.entries(); !reflect.DeepEqual(got, fleetCreated) {
		t.Errorf("the directory holds %v, the helper names %v as created by Talon", got, fleetCreated)
	}
	if strings.Contains(out, "FAIL") {
		t.Errorf("quickstart reported a failure")
	}
	// Four requests were refused before any provider: the count is the
	// provider's own, one line per request it received.
	if n := strings.Count(out, "PASS the provider did not receive it"); n != 3 {
		t.Errorf("want three refusals checked against the provider's count, got %d", n)
	}
	if got := p.providerRequests(); got != 3 {
		t.Errorf("the synthetic provider received %d requests, want 3", got)
	}
	if t.Failed() {
		t.Logf("output:\n%s", out)
	}

	// The six records verify with the CLI, run by the test, not the helper.
	ids := fleetVerifiedRE.FindAllStringSubmatch(out, -1)
	if len(ids) != 6 {
		t.Fatalf("want 6 verified records, got %d:\n%s", len(ids), out)
	}
	for _, m := range ids {
		if verify, err := p.talon("audit", "verify", m[1]); err != nil {
			t.Errorf("talon audit verify %s: %v\n%s", m[1], err, verify)
		}
	}

	// Nothing keeps running; everything it made is kept, owner-only, inside
	// the directory; the other installation's data directory was not used.
	p.requireStopped()
	if left, _ := os.ReadDir(elsewhere); len(left) != 0 {
		t.Errorf("the data directory named by the caller's shell was written to: %v", left)
	}
	requireFleetMode(t, filepath.Join(p.dir, ".quickstart"), 0o700)
	requireFleetMode(t, filepath.Join(p.dir, ".talon"), 0o700)
	for _, name := range fleetUseCases {
		requireFleetMode(t, filepath.Join(p.dir, ".quickstart", "keys", name), 0o600)
		if _, err := os.Stat(filepath.Join(p.dir, "agents", name, "agent.talon.yaml")); err != nil {
			t.Error(err)
		}
	}
	for _, db := range []string{"evidence.db", "secrets.db"} {
		if _, err := os.Stat(filepath.Join(p.dir, ".talon", db)); err != nil {
			t.Errorf("the installation's data must be kept in the directory: %v", err)
		}
	}
	p.requireNoKey("the helper's output", out)
	for _, log := range []string{"serve.log", "synthetic.log", "body", "verify.txt"} {
		b, _ := os.ReadFile(filepath.Join(p.dir, ".quickstart", log))
		p.requireNoKey(".quickstart/"+log, string(b))
	}

	// A second run in the same directory: nothing is registered twice, the
	// stricter rule is not appended twice, and the same checks pass.
	if again, err := p.talon("init", "--pack", "fleet-quickstart"); err != nil || !strings.Contains(again, "everything exists, nothing was changed") {
		t.Errorf("a second init must change nothing: %v\n%s", err, again)
	}
	out, err = p.headless()
	if err != nil {
		t.Fatalf("second run failed: %v\n%s", err, out)
	}
	if n := strings.Count(out, "registered by an earlier run"); n != 3 {
		t.Errorf("the second run must reuse the three registrations, got %d:\n%s", n, out)
	}
	if !strings.Contains(out, "PASS talon quickstart in ") || strings.Contains(out, "FAIL") || strings.Contains(out, "talon agents add ") {
		t.Errorf("second run:\n%s", out)
	}
	doc, err := os.ReadFile(filepath.Join(p.dir, "agents", "document-processing", "agent.talon.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(doc), "allowed: [\"gpt-4o-mini\"]"); n != 1 {
		t.Errorf("the stricter rule must be in the file once, got %d:\n%s", n, doc)
	}
	// A shell without TALON_* variables gets the plain command.
	if want := "  Look at it later:   cd " + p.dir + " && talon audit list && talon agents\n"; !strings.Contains(out, want) {
		t.Errorf("second run: missing %q:\n%s", want, out)
	}
	p.requireStopped()
}

// A shell behind a proxy: every proxy variable curl reads, and the home's
// .curlrc, name a proxy. Every request of the helper is to 127.0.0.1 and must
// go there directly: the run passes and the proxy receives nothing (before
// the fix the first probe went to the proxy, a free port looked taken, and
// the run stopped; nothing kept a request with a use case's key off that
// route).
func TestE2E_FleetQuickstart_BehindAProxy(t *testing.T) {
	var received atomic.Int64
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received.Add(1)
		t.Logf("the proxy received %s %s", r.Method, r.RequestURI)
		http.Error(w, "proxy: not for loopback requests", http.StatusBadGateway)
	}))
	defer proxy.Close()

	p := newFleetProject(t)
	if err := os.WriteFile(filepath.Join(p.home, ".curlrc"), []byte("proxy = \""+proxy.URL+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var env []string
	for _, name := range []string{"http_proxy", "https_proxy", "all_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"} {
		env = append(env, name+"="+proxy.URL)
	}
	env = append(env, "no_proxy=", "NO_PROXY=")
	out, err := p.headless(env...)
	if err != nil || !strings.Contains(out, "PASS talon quickstart in ") || strings.Contains(out, "FAIL") {
		t.Errorf("the quickstart behind a proxy: %v\n%s", err, out)
	}
	if got := p.providerRequests(); got != 3 {
		t.Errorf("the synthetic provider received %d requests, want 3", got)
	}
	if n := received.Load(); n != 0 {
		t.Errorf("the proxy received %d requests of a script that only talks to 127.0.0.1", n)
	}
	p.requireStopped()
}

// A shell that belongs to another installation (its TALON_DATA_DIR holds that
// installation's evidence, its keys are exported), and a project directory
// whose name needs quoting and which also holds a file of the person's own.
// Init and the helper agree: the project's data is in the project, the other
// installation is neither inspected for keys nor written to, no deletion
// command is printed, and the command the helper prints for later works when
// pasted into that same shell.
func TestE2E_FleetQuickstart_ShellOfAnotherInstallation(t *testing.T) {
	other := t.TempDir()
	if err := os.WriteFile(filepath.Join(other, "evidence.db"), []byte("another installation's evidence"), 0o600); err != nil {
		t.Fatal(err)
	}
	before := fleetTree(t, other)
	shell := []string{"TALON_SECRETS_KEY=" + testSecretsKey, "TALON_SIGNING_KEY=" + testSigningKey, "TALON_ADMIN_KEY=another-installations-admin-key", "TALON_DATA_DIR=" + other}

	p, initOut := newFleetProjectIn(t, "talon fleet (it's mine)", shell...)
	for _, want := range []string{
		"will be in " + filepath.Join(p.dir, ".talon") + " (data_dir of talon.config.yaml)",
		"TALON_DATA_DIR is set in this shell (" + other + ") and names another data directory. Init did not use it",
	} {
		if !strings.Contains(initOut, want) {
			t.Errorf("init output missing %q:\n%s", want, initOut)
		}
	}
	mine := filepath.Join(p.dir, "my notes.txt")
	if err := os.WriteFile(mine, []byte("not Talon's"), 0o600); err != nil {
		t.Fatal(err)
	}

	out, err := p.headless(shell...)
	if err != nil || !strings.Contains(out, "PASS talon quickstart in ") || strings.Contains(out, "FAIL") {
		t.Fatalf("quickstart: %v\n%s", err, out)
	}
	if strings.Contains(out, "rm -rf") {
		t.Errorf("the helper printed a recursive deletion command:\n%s", out)
	}
	if b, err := os.ReadFile(mine); err != nil || string(b) != "not Talon's" {
		t.Errorf("the person's own file: %v %q", err, b)
	}
	if got, want := p.entries(), append([]string{}, fleetCreated...); !reflect.DeepEqual(got, sortedWith(want, "my notes.txt")) {
		t.Errorf("the directory holds %v", got)
	}
	for _, db := range []string{"evidence.db", "secrets.db"} {
		if _, err := os.Stat(filepath.Join(p.dir, ".talon", db)); err != nil {
			t.Errorf("the installation's data must be in the project: %v", err)
		}
	}

	// The printed command, pasted into the same shell: it reads this
	// installation (its six records, its three use cases) although the shell
	// names another one, and it needs no quoting by hand.
	m := fleetLaterRE.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no command for later in the output:\n%s", out)
	}
	if !strings.HasPrefix(m[1], "(cd ") || !strings.Contains(m[1], " && unset ") || !strings.Contains(m[1], "TALON_DATA_DIR") {
		t.Errorf("the command for later must unset the shell's TALON_* variables for itself: %s", m[1])
	}
	later := exec.Command("bash", "-c", m[1])
	later.Dir = t.TempDir()
	later.Env = p.env(shell...)
	listing, err := later.CombinedOutput()
	if err != nil {
		t.Fatalf("the printed command %q failed: %v\n%s", m[1], err, listing)
	}
	if n := len(regexp.MustCompile(`gw_[0-9a-f-]+`).FindAllString(string(listing), -1)); n < 6 {
		t.Errorf("the printed command lists %d records of this installation, want its six:\n%s", n, listing)
	}
	for _, name := range fleetUseCases {
		if !strings.Contains(string(listing), name) {
			t.Errorf("the printed command does not show %s:\n%s", name, listing)
		}
	}
	p.requireNoKey("the printed command's output", string(listing))

	if after := fleetTree(t, other); !reflect.DeepEqual(before, after) {
		t.Errorf("the other installation's data directory changed: %v", after)
	}
	p.requireStopped()
}

func sortedWith(names []string, more ...string) []string {
	out := append(names, more...)
	sort.Strings(out)
	return out
}

// fleetModels reads, through the console, the model rule of one use case: its
// effective list, and the company's list (the provider's allowed_models).
func fleetModels(t *testing.T, get func(path string) (int, string), name string) (effective, company []string) {
	t.Helper()
	status, body := get("/console/v1/use-cases/" + name + "/effective-policy")
	var doc struct {
		Report struct {
			Effective struct {
				AllowedModels []string `json:"allowed_models"`
				Providers     []struct {
					Name          string   `json:"name"`
					AllowedModels []string `json:"allowed_models"`
				} `json:"providers"`
			} `json:"effective"`
		} `json:"report"`
	}
	if err := json.Unmarshal([]byte(body), &doc); status != http.StatusOK || err != nil {
		t.Fatalf("console effective policy of %s = %d (%v)\n%s", name, status, err, body)
	}
	for _, provider := range doc.Report.Effective.Providers {
		if provider.Name == "openai" {
			company = provider.AllowedModels
		}
	}
	return doc.Report.Effective.AllowedModels, company
}

// The console stays up next to the running gateway: a browser's pairing over
// HTTP works, the console shows what the CLI shows, new traffic appears, and
// Ctrl-C stops what the helper started and nothing else.
func TestE2E_FleetQuickstart_ConsoleParityAndInterrupt(t *testing.T) {
	p := newFleetProject(t)
	run := p.startWithConsole()
	code := run.pairingCode()
	base := fmt.Sprintf("http://127.0.0.1:%d", p.uiPort)

	// The console page is served, and its data needs the pairing.
	stranger := newConsoleClient(t, base)
	if status, body, _ := stranger.do(http.MethodGet, "/", "", nil); status != http.StatusOK || !strings.Contains(strings.ToLower(body), "<html") {
		t.Errorf("GET / = %d, want the console page", status)
	}
	if status, _, _ := stranger.do(http.MethodGet, "/console/v1/use-cases", "", nil); status != http.StatusUnauthorized {
		t.Errorf("the console's data without a pairing = %d, want 401", status)
	}
	browser := newConsoleClient(t, base)
	if status, body := browser.pair(code); status != http.StatusOK {
		t.Fatalf("pairing = %d %s", status, body)
	}

	consoleRows := func() map[string]map[string]any {
		t.Helper()
		status, body, _ := browser.do(http.MethodGet, "/console/v1/use-cases", "", nil)
		if status != http.StatusOK {
			t.Fatalf("console use cases = %d %s", status, body)
		}
		var doc struct {
			UseCases struct {
				Rows []map[string]any `json:"rows"`
			} `json:"use_cases"`
		}
		if err := json.Unmarshal([]byte(body), &doc); err != nil {
			t.Fatal(err)
		}
		rows := map[string]map[string]any{}
		for _, r := range doc.UseCases.Rows {
			rows[fmt.Sprint(r["name"])] = r
		}
		return rows
	}
	cliRows := func() map[string]map[string]any {
		t.Helper()
		out, err := p.talon("agents", "--json")
		if err != nil {
			t.Fatalf("talon agents --json: %v\n%s", err, out)
		}
		var doc struct {
			Agents []map[string]any `json:"agents"`
		}
		if err := json.Unmarshal([]byte(out[strings.Index(out, "{"):]), &doc); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		rows := map[string]map[string]any{}
		for _, r := range doc.Agents {
			rows[fmt.Sprint(r["name"])] = r
		}
		return rows
	}

	// Console and CLI report the same fleet, field by field.
	fromConsole, fromCLI := consoleRows(), cliRows()
	if len(fromConsole) != 3 || len(fromCLI) != 3 {
		t.Fatalf("want three use cases in both, console %d, CLI %d", len(fromConsole), len(fromCLI))
	}
	for _, name := range fleetUseCases {
		for _, field := range []string{"state", "health", "requests", "denied", "spend_month", "monthly_cap", "daily_cap", "policy_digest", "last_run", "config_path"} {
			if c, l := fmt.Sprint(fromConsole[name][field]), fmt.Sprint(fromCLI[name][field]); c != l {
				t.Errorf("%s %s: console %s, CLI %s", name, field, c, l)
			}
		}
		if got := fmt.Sprint(fromConsole[name]["requests"]) + "/" + fmt.Sprint(fromConsole[name]["denied"]); got != "2/1" {
			t.Errorf("%s: requests/denied = %s, want 2/1", name, got)
		}
	}

	// The console verifies the same six records the helper verified.
	ids := fleetVerifiedRE.FindAllStringSubmatch(run.output(), -1)
	if len(ids) != 6 {
		t.Fatalf("want 6 verified records, got %d:\n%s", len(ids), run.output())
	}
	for _, m := range ids {
		status, body, _ := browser.do(http.MethodGet, "/console/v1/evidence/"+m[1], "", nil)
		var doc struct {
			Detail struct {
				Verification struct {
					State string `json:"state"`
				} `json:"verification"`
			} `json:"detail"`
		}
		_ = json.Unmarshal([]byte(body), &doc)
		if status != http.StatusOK || doc.Detail.Verification.State != "valid" {
			t.Errorf("console evidence %s = %d, verification %q", m[1], status, doc.Detail.Verification.State)
		}
	}
	// And the stricter rule of the one use case, told apart from the company
	// list it narrows: the company allows two models for every use case,
	// document-processing's own list is the one model, and a use case without
	// a list of its own has none (the company list alone applies to it).
	get := func(path string) (int, string) {
		status, body, _ := browser.do(http.MethodGet, path, "", nil)
		return status, body
	}
	companyList := []string{"gpt-4o-mini", "gpt-4o"}
	if own, company := fleetModels(t, get, "document-processing"); !reflect.DeepEqual(own, []string{"gpt-4o-mini"}) || !reflect.DeepEqual(company, companyList) {
		t.Errorf("document-processing: effective model list %v (want [gpt-4o-mini]), company list %v (want %v)", own, company, companyList)
	}
	if own, company := fleetModels(t, get, "customer-support"); len(own) != 0 || !reflect.DeepEqual(company, companyList) {
		t.Errorf("customer-support: effective model list %v (want none of its own), company list %v (want %v)", own, company, companyList)
	}

	// The same console in a real browser (scripts/fleet-quickstart-browser.sh):
	// pairing typed into the page, the rendered pages against the CLI, and,
	// with TALON_FLEET_SCREENSHOTS, the screenshots of this run.
	if os.Getenv("TALON_FLEET_BROWSER") == "1" {
		allowed := regexp.MustCompile(`(gw_[0-9a-f-]+) \|[^\n]*\[POLICY_ALLOWED\]`).FindStringSubmatch(run.output())
		denied := regexp.MustCompile(`(gw_[0-9a-f-]+) \|[^\n]*\[POLICY_DENIED`).FindStringSubmatch(run.output())
		if allowed == nil || denied == nil {
			t.Fatalf("no allowed and denied record in the helper's output:\n%s", run.output())
		}
		p.runBrowser(run, map[string]any{"use_cases": fleetUseCases, "allowed": allowed[1], "denied": denied[1]})
	}

	// The gateway and the synthetic provider are still running: a request
	// sent now is answered and shows in the console.
	key, err := os.ReadFile(filepath.Join(p.dir, ".quickstart", "keys", "customer-support"))
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d/v1/proxy/openai/v1/chat/completions", p.gwPort),
		strings.NewReader(`{"model":"gpt-4o-mini","messages":[{"role":"user","content":"One more."}]}`))
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(key)))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("the gateway must keep running while the console is open: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("request while the console is open = %d", resp.StatusCode)
	}
	if got := p.providerRequests(); got != 4 {
		t.Errorf("the synthetic provider received %d requests, want 4", got)
	}
	deadline := time.Now().Add(15 * time.Second)
	for fmt.Sprint(consoleRows()["customer-support"]["requests"]) != "3" {
		if time.Now().After(deadline) {
			t.Fatalf("the console does not show the new request: %v", consoleRows()["customer-support"])
		}
		time.Sleep(200 * time.Millisecond)
	}

	// The helper prints the exact `talon costs --url` for its gateway, which
	// is not on the default :8080 (#721); run as printed, from elsewhere, it
	// shows the caps that gateway enforces, not a local fallback.
	costsLine := regexp.MustCompile(`(?m)^  Spend against the caps this gateway enforces, from another terminal: (.+)$`).FindStringSubmatch(run.output())
	if costsLine == nil {
		t.Fatalf("no talon costs command in the output:\n%s", run.output())
	}
	if want := fmt.Sprintf("talon costs --agent document-processing --url http://127.0.0.1:%d", p.gwPort); !strings.HasSuffix(costsLine[1], want) {
		t.Errorf("printed costs command %q, want it to end with %q", costsLine[1], want)
	}
	costsCmd := exec.Command("bash", "-c", costsLine[1])
	costsCmd.Dir = t.TempDir()
	costsCmd.Env = p.env()
	costsOut, err := costsCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("the printed command %q failed: %v\n%s", costsLine[1], err, costsOut)
	}
	for _, want := range []string{"Daily budget:", "Monthly budget:", "[server_agent_effective_cap]"} {
		if !strings.Contains(string(costsOut), want) {
			t.Errorf("the printed costs command does not show %q:\n%s", want, costsOut)
		}
	}
	if strings.Contains(string(costsOut), "no Talon server answered") {
		t.Errorf("the printed costs command fell back to local resolution:\n%s", costsOut)
	}

	// Ctrl-C in the terminal: the interrupt goes to the foreground group.
	if err := syscall.Kill(-run.cmd.Process.Pid, syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	if code := run.waitExit(); code != 130 {
		t.Errorf("exit code after an interrupt = %d, want 130", code)
	}
	out := run.output()
	if !strings.Contains(out, "Stopped the processes this script started") || !strings.Contains(out, "PASS talon quickstart in ") {
		t.Errorf("output:\n%s", out)
	}
	p.requireStopped()
	p.requireNoKey("the helper's output", out)
	if strings.Contains(out, strings.TrimSpace(string(key))) {
		t.Error("the helper printed a use-case key")
	}
	for _, kept := range []string{"talon.env", "talon.config.yaml", ".talon/evidence.db", ".quickstart/keys/customer-support", "agents/customer-support/agent.talon.yaml"} {
		if _, err := os.Stat(filepath.Join(p.dir, kept)); err != nil {
			t.Errorf("%s must be kept after the helper exits: %v", kept, err)
		}
	}
	// What it kept is a normal installation: the CLI reads it afterwards.
	if listing, err := p.talon("audit", "list", "--limit", "20"); err != nil || strings.Count(listing, "gw_") < 7 {
		t.Errorf("talon audit list after the helper exited: %v\n%s", err, listing)
	}
}

// A helper that was killed leaves its gateway, provider and console behind;
// the next run in the directory stops exactly those and passes.
func TestE2E_FleetQuickstart_RecoversFromAKilledRun(t *testing.T) {
	p := newFleetProject(t)
	run := p.startWithConsole()
	run.pairingCode()
	if err := run.cmd.Process.Kill(); err != nil { // the helper only, not its group
		t.Fatal(err)
	}
	run.waitExit()
	if !fleetPortOpen(p.gwPort) || !fleetPortOpen(p.synthPort) || !fleetPortOpen(p.uiPort) {
		t.Fatal("the killed helper's processes were expected to be still running")
	}

	out, err := p.headless()
	if err != nil {
		t.Fatalf("the run after a killed one failed: %v\n%s", err, out)
	}
	for _, want := range []string{
		"Stopping the ui process an interrupted run left behind",
		"Stopping the serve process an interrupted run left behind",
		"Stopping the synthetic process an interrupted run left behind",
		"PASS talon quickstart in ",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	p.requireStopped()
}

// What the helper refuses, it refuses before it starts or registers anything.
func TestE2E_FleetQuickstart_RefusesBeforeStartingAnything(t *testing.T) {
	requireNothingDone := func(t *testing.T, p *fleetProject) {
		t.Helper()
		if left, _ := os.ReadDir(filepath.Join(p.dir, "agents")); len(left) != 0 {
			t.Errorf("use cases were registered: %v", left)
		}
		if _, err := os.Stat(filepath.Join(p.dir, ".talon")); err == nil {
			t.Error("the data directory was created")
		}
	}
	listen := func(t *testing.T, port int) {
		t.Helper()
		l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				_ = c.Close()
			}
		}()
	}

	t.Run("the gateway port is taken", func(t *testing.T) {
		p := newFleetProject(t)
		listen(t, p.gwPort)
		out, err := p.headless()
		if err == nil || !strings.Contains(out, fmt.Sprintf("port %d on 127.0.0.1 is in use, and the gateway needs it", p.gwPort)) || !strings.Contains(out, "TALON_QUICKSTART_PORT=") || !strings.Contains(out, "Nothing was started") {
			t.Errorf("want a refusal naming the port and the remedy: %v\n%s", err, out)
		}
		requireNothingDone(t, p)
		if fleetPortOpen(p.synthPort) {
			t.Error("the synthetic provider was started")
		}
	})
	t.Run("the synthetic provider's port is taken", func(t *testing.T) {
		p := newFleetProject(t)
		listen(t, p.synthPort)
		out, err := p.headless()
		if err == nil || !strings.Contains(out, fmt.Sprintf("port %d on 127.0.0.1 is in use, and the synthetic provider needs it", p.synthPort)) || !strings.Contains(out, "base_url in talon.config.yaml") {
			t.Errorf("want a refusal naming the port and the remedy: %v\n%s", err, out)
		}
		requireNothingDone(t, p)
		if fleetPortOpen(p.gwPort) {
			t.Error("the gateway was started")
		}
	})
	t.Run("the console port is taken", func(t *testing.T) {
		p := newFleetProject(t)
		listen(t, p.uiPort)
		cmd := exec.Command("bash", "./quickstart.sh")
		cmd.Dir = p.dir
		cmd.Env = p.env("TALON_QUICKSTART_NO_BROWSER=1")
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), fmt.Sprintf("port %d on 127.0.0.1 is in use, and the console needs it", p.uiPort)) {
			t.Errorf("want a refusal naming the port: %v\n%s", err, out)
		}
		requireNothingDone(t, p)
	})
	t.Run("a provider outside this machine", func(t *testing.T) {
		p := newFleetProject(t)
		p.editConfig(fmt.Sprintf(`base_url: "http://127.0.0.1:%d"`, p.synthPort), `base_url: "https://api.openai.com"`)
		out, err := p.headless()
		if err == nil || !strings.Contains(out, "points a provider at https://api.openai.com") || !strings.Contains(out, "runs only against the synthetic provider") {
			t.Errorf("the helper must refuse a real provider address: %v\n%s", err, out)
		}
		requireNothingDone(t, p)
	})
	t.Run("an init that did not finish", func(t *testing.T) {
		p := newFleetProject(t)
		if err := os.Remove(filepath.Join(p.dir, "talon.env")); err != nil {
			t.Fatal(err)
		}
		out, err := p.headless()
		if err == nil || !strings.Contains(out, "talon.env is missing") || !strings.Contains(out, "talon init --pack fleet-quickstart") {
			t.Errorf("want a refusal that names the init: %v\n%s", err, out)
		}
		requireNothingDone(t, p)
		// The init completes it (the edited configuration is kept), and
		// the helper then passes.
		if again, err := p.talon("init", "--pack", "fleet-quickstart"); err != nil || !strings.Contains(again, "talon.env") {
			t.Fatalf("completing the init: %v\n%s", err, again)
		}
		if out, err := p.headless(); err != nil || !strings.Contains(out, "PASS talon quickstart in ") {
			t.Errorf("the helper after the completed init: %v\n%s", err, out)
		}
		p.requireStopped()
	})
	t.Run("a registration whose key was not saved", func(t *testing.T) {
		p := newFleetProject(t)
		if out, err := p.headless(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		if err := os.Remove(filepath.Join(p.dir, ".quickstart", "keys", "coding-assistant")); err != nil {
			t.Fatal(err)
		}
		out, err := p.headless()
		if err == nil || !strings.Contains(out, "coding-assistant is registered but its key was never saved here") {
			t.Errorf("want a refusal that says why: %v\n%s", err, out)
		}
		p.requireStopped()
	})
	t.Run("another installation's directory", func(t *testing.T) {
		p := newFleetProject(t)
		other := filepath.Join(t.TempDir(), "gateway")
		if err := os.Mkdir(other, 0o755); err != nil {
			t.Fatal(err)
		}
		script, err := os.ReadFile(filepath.Join(p.dir, "quickstart.sh"))
		if err != nil {
			t.Fatal(err)
		}
		init := exec.Command(filepath.Join(p.binDir, "talon"), "init", "--gateway")
		init.Dir = other
		init.Env = p.env("TALON_DATA_DIR=" + filepath.Join(other, ".talon"))
		if out, err := init.CombinedOutput(); err != nil {
			t.Fatalf("talon init --gateway: %v\n%s", err, out)
		}
		if err := os.WriteFile(filepath.Join(other, "quickstart.sh"), script, 0o700); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("bash", "./quickstart.sh")
		cmd.Dir = other
		cmd.Env = p.env("TALON_QUICKSTART_CONSOLE=0")
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "is not the one 'talon init --pack fleet-quickstart' writes") {
			t.Errorf("the helper must refuse another installation: %v\n%s", err, out)
		}
		if left, _ := os.ReadDir(filepath.Join(other, "agents")); len(left) != 0 {
			t.Errorf("use cases were registered in another installation: %v", left)
		}
	})
}

// stubTalon replaces the project's `talon` with a script that runs the
// binary under test, except for the commands whose arguments match the
// case pattern, which run action instead.
func (p *fleetProject) stubTalon(pattern, action string) {
	p.t.Helper()
	stub := fmt.Sprintf("#!/usr/bin/env bash\nreal=%q\ncase \"$*\" in\n  %s) %s ;;\nesac\nexec \"$real\" \"$@\"\n", binaryPath, pattern, action)
	path := filepath.Join(p.binDir, "talon")
	if err := os.Remove(path); err != nil {
		p.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(stub), 0o700); err != nil {
		p.t.Fatal(err)
	}
}

// A command the helper shows as part of its demonstration is a check (#716):
// when it fails, or reports a policy other than the one the helper set up,
// the run prints FAIL with the command's own error and exits non-zero.
func TestE2E_FleetQuickstart_ShownCommandsAreChecks(t *testing.T) {
	const simulated = "Error: simulated failure for this test"
	fails := `echo "` + simulated + `" >&2; exit 1`
	for _, tc := range []struct {
		name, pattern, action string
		want                  []string
	}{
		{
			name: "talon agents fails", pattern: `"agents"`, action: fails,
			want: []string{"  FAIL talon agents (exit status 1):\n    " + simulated},
		},
		{
			name: "the effective report fails", pattern: `"agents show document-processing --effective"*`, action: fails,
			want: []string{
				"  FAIL talon agents show document-processing --effective (exit status 1):\n    " + simulated,
				"  FAIL talon agents show document-processing --effective --json (exit status 1):\n    " + simulated,
				"  FAIL document-processing: pii_action is block, from the company default (organization.defaults) (got: (none), want: block from organization.defaults)",
				"  FAIL document-processing: allowed_models is gpt-4o-mini, narrower than the company list (got: (none), want: gpt-4o-mini)",
			},
		},
		{
			// The report answers, with another value than the configuration
			// gives: the check compares the value, not only the exit status.
			name: "the effective report names another pii_action", pattern: `"agents show document-processing --effective --json"`,
			action: `"$real" "$@" | sed 's/{"rule":"pii_action","effective":"block"/{"rule":"pii_action","effective":"warn"/'; exit "${PIPESTATUS[0]}"`,
			want:   []string{"  FAIL document-processing: pii_action is block, from the company default (organization.defaults) (got: warn from organization.defaults, want: block from organization.defaults)"},
		},
		{
			name: "talon audit list fails", pattern: `"audit list --agent coding-assistant "*`, action: fails,
			want: []string{
				"  FAIL talon audit list --agent coding-assistant (exit status 1):\n    " + simulated,
				"  FAIL six evidence records verified (got: 4, want: 6)",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newFleetProject(t)
			p.stubTalon(tc.pattern, tc.action)
			out, err := p.headless()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 1 {
				t.Errorf("want exit status 1, got %v", err)
			}
			for _, want := range append(tc.want, "\nFAIL talon quickstart after ") {
				if !strings.Contains(out, want) {
					t.Errorf("output missing %q", want)
				}
			}
			if strings.Contains(out, "PASS talon quickstart in ") {
				t.Error("the run reported PASS")
			}
			if t.Failed() {
				t.Logf("output:\n%s", out)
			}
			p.requireStopped()
		})
	}
}
