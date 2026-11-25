package doctor

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/runtimestatus"
)

// The administrative boundary of a running `talon serve`, checked from
// outside the process (#575): what the two documented curl requests
// established, plus that a use-case key carries no administrative
// authority. For every running process of this installation (runtime
// records matched by the signing-key fingerprint) doctor reads the address
// the process reports it listens on and, when that is this machine, sends:
//
//   - an administrative request without a credential: it must be refused
//     (401). An answer proves the process runs without TALON_ADMIN_KEY, in
//     development mode;
//   - the same request with a registered use-case key (as bearer token and
//     as admin header): both must be refused;
//   - the same request with this environment's TALON_ADMIN_KEY: it must be
//     answered (200), so the operator holds the running process's key.
//
// It also states the interface: loopback passes; every interface or a
// network address is reported, and contradicting the config's serve.host
// fails. A key is never sent over plain HTTP to a network address, and no
// key is printed.

// runningProbePath is an administrative route that only reads (secret
// metadata, never a value): the route the documented check calls.
const runningProbePath = "/v1/secrets"

// runningProbeTimeout bounds each request to a local process.
var runningProbeTimeout = 3 * time.Second

func checkRunningGateway(ctx context.Context, cfg *config.Config) []CheckResult {
	view := runtimestatus.NewReader().Assess(cfg.DataDir, runtimestatus.Fingerprint(cfg.SigningKey), nil, time.Now())
	if view.Err != "" {
		return []CheckResult{{Name: "running_gateway", Category: runtimeCategory, Status: "warn", Message: "not checked: " + view.Err}}
	}
	var running []runtimestatus.Process
	for i := range view.Processes {
		if p := view.Processes[i]; p.Current && p.Assessed == runtimestatus.Running {
			running = append(running, p)
		}
	}
	if len(running) == 0 {
		return []CheckResult{{
			Name: "running_gateway", Category: runtimeCategory, Status: "pass",
			Message: "no talon serve of this installation is running: nothing to check (start it, then run talon doctor again to check its administrative routes)",
		}}
	}
	sort.Slice(running, func(i, j int) bool { return running[i].Listen < running[j].Listen })
	useCase, useCaseKey := firstUseCaseKey(ctx, cfg)
	var out []CheckResult
	for i := range running {
		listen, probeBase := listenResult(&running[i])
		out = append(out, listen)
		if probeBase != "" {
			out = append(out, probeRunningProcess(ctx, probeBase, running[i].Listen, useCase, useCaseKey)...)
		}
	}
	return out
}

const runtimeCategory = "runtime"

func runningCheck(what string) string { return "running_gateway:" + what }

// listenResult states the interface a process listens on, and returns the
// loopback base URL to probe it at ("" when it must not be probed).
func listenResult(p *runtimestatus.Process) (r CheckResult, probeBase string) {
	r = CheckResult{Name: runningCheck("listen"), Category: runtimeCategory, Status: "pass"}
	if p.Listen == "" {
		r.Status, r.Message, r.Fix = "warn", fmt.Sprintf("process %d (talon %s) does not report its address (an earlier release): its administrative routes were not checked", p.PID, p.Version), "Restart it with this release, then run talon doctor again"
		return r, ""
	}
	host, port, err := net.SplitHostPort(p.Listen)
	if err != nil {
		r.Status, r.Message = "warn", fmt.Sprintf("process %d reports an address that cannot be read (%q): not checked", p.PID, p.Listen)
		return r, ""
	}
	probeHost := host
	r.Message = fmt.Sprintf("talon serve (process %d) listens on %s: this machine only", p.PID, p.Listen)
	switch {
	case host == "" || host == "0.0.0.0" || host == "::":
		probeHost = "127.0.0.1"
		r.Status = "warn"
		r.Message = fmt.Sprintf("talon serve (process %d) listens on every network interface (%s): other machines can reach its administrative routes over plain HTTP", p.PID, p.Listen)
		r.Fix = "Bind it to 127.0.0.1 (serve.host in talon.config.yaml, or --host 127.0.0.1) and serve other machines through a TLS proxy"
	case !loopbackHost(host):
		probeHost = ""
		r.Status = "warn"
		r.Message = fmt.Sprintf("talon serve (process %d) listens on %s, a network address: not probed (doctor never sends a key over plain HTTP to a network address)", p.PID, p.Listen)
		r.Fix = "Check it through the TLS proxy in front of it; never expose Talon's port directly"
	}
	if intended, _, err := config.ServeListen(); err == nil && intended != "" && intended != host {
		r.Status = "fail"
		r.Message = fmt.Sprintf("talon serve (process %d) listens on %s, but serve.host in the config is %s", p.PID, p.Listen, intended)
		r.Fix = "Restart it without --host (it then uses serve.host), or change serve.host deliberately"
	}
	if probeHost == "" {
		return r, ""
	}
	return r, "http://" + net.JoinHostPort(probeHost, port)
}

// probeRunningProcess sends the three administrative probes to a loopback
// address.
func probeRunningProcess(ctx context.Context, base, listen, useCase, useCaseKey string) []CheckResult {
	auth, ok := probeNoCredential(ctx, base, listen)
	out := []CheckResult{auth}
	if !ok {
		return out
	}
	return append(out, probeUseCaseKey(ctx, base, useCase, useCaseKey), probeOperatorKey(ctx, base))
}

// probeNoCredential: an administrative request without a credential must be
// refused, or the process runs in development mode. ok is false when the
// later probes would mean nothing.
func probeNoCredential(ctx context.Context, base, listen string) (CheckResult, bool) {
	r := CheckResult{Name: runningCheck("admin_auth"), Category: runtimeCategory, Status: "fail"}
	switch st, err := probeAdmin(ctx, base, "", ""); {
	case err != nil:
		r.Message, r.Fix = fmt.Sprintf("the administrative routes of %s could not be checked: %v", listen, err), "Is talon serve still running? Run talon doctor again"
	case st == http.StatusUnauthorized:
		r.Status, r.Message = "pass", "an administrative request without a credential is refused (401): not development mode"
		return r, true
	case st == http.StatusOK:
		r.Message = "an administrative request without a credential is answered (200): talon serve runs without TALON_ADMIN_KEY (development mode) and its administrative routes accept every request"
		r.Fix = "Stop it and start it with the admin key: in an installation from talon init --gateway it is loaded from talon.env; otherwise set TALON_ADMIN_KEY"
	default:
		r.Message = fmt.Sprintf("an administrative request without a credential got HTTP %d, not 401: %s may not be this Talon", st, listen)
	}
	return r, false
}

// probeUseCaseKey: a registered use-case key opens nothing administrative,
// as bearer token or as admin key.
func probeUseCaseKey(ctx context.Context, base, useCase, key string) CheckResult {
	r := CheckResult{Name: runningCheck("use_case_key"), Category: runtimeCategory, Status: "fail"}
	if key == "" {
		r.Status, r.Message = "pass", "no use-case key to check yet (register an application, then run talon doctor again)"
		return r
	}
	bearer, bErr := probeAdmin(ctx, base, "Authorization", "Bearer "+key)
	header, hErr := probeAdmin(ctx, base, "X-Talon-Admin-Key", key)
	switch {
	case bErr != nil || hErr != nil:
		r.Message = fmt.Sprintf("the use-case key check could not be made: %v", firstErr(bErr, hErr))
	case bearer == http.StatusUnauthorized && header == http.StatusUnauthorized:
		r.Status, r.Message = "pass", fmt.Sprintf("the use-case key of %s is refused on administrative routes (401, as bearer token and as admin key)", useCase)
	default:
		r.Message = fmt.Sprintf("the use-case key of %s got HTTP %d as bearer token and %d as admin key on an administrative route, not 401: an application key must carry no administrative authority", useCase, bearer, header)
	}
	return r
}

// probeOperatorKey: this environment's TALON_ADMIN_KEY is the running
// process's admin key.
func probeOperatorKey(ctx context.Context, base string) CheckResult {
	r := CheckResult{Name: runningCheck("operator_key"), Category: runtimeCategory, Status: "fail"}
	adminKey := os.Getenv("TALON_ADMIN_KEY")
	if adminKey == "" {
		r.Status, r.Message = "warn", "TALON_ADMIN_KEY is not set for this command: whether you hold the running process's admin key was not checked"
		r.Fix = "Run talon doctor where the installation's keys are loaded (an installation from talon init --gateway loads them from talon.env)"
		return r
	}
	switch st, err := probeAdmin(ctx, base, "X-Talon-Admin-Key", adminKey); {
	case err != nil:
		r.Message = fmt.Sprintf("the admin key check could not be made: %v", err)
	case st == http.StatusOK:
		r.Status, r.Message = "pass", "this installation's TALON_ADMIN_KEY is accepted (200): you hold the running process's admin key"
	default:
		r.Message, r.Fix = fmt.Sprintf("this installation's TALON_ADMIN_KEY got HTTP %d: the running process was started with another admin key", st), "Restart talon serve with this installation's keys"
	}
	return r
}

// probeAdmin sends one administrative read and returns the status. The
// response body is discarded unread.
func probeAdmin(ctx context.Context, base, header, value string) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, runningProbeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+runningProbePath, nil)
	if err != nil {
		return 0, err
	}
	if header != "" {
		req.Header.Set(header, value)
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req) //nolint:gosec // G107: a loopback address this installation's own runtime record reports
	if err != nil {
		return 0, transportError(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}

// transportError keeps the category of a failed request (refused, timeout)
// without echoing anything the server sent.
func transportError(err error) error {
	switch msg := err.Error(); {
	case strings.Contains(msg, "connection refused"):
		return fmt.Errorf("connection refused")
	case strings.Contains(msg, "deadline exceeded"), strings.Contains(msg, "timeout"):
		return fmt.Errorf("no answer within %s", runningProbeTimeout)
	}
	return fmt.Errorf("request failed")
}

func firstErr(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}

func loopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

// firstUseCaseKey returns a registered use case and its key, read from the
// vault read-only, to show that an application key opens nothing
// administrative; "" when none resolves.
func firstUseCaseKey(ctx context.Context, cfg *config.Config) (useCase, key string) {
	agents, err := useCases(ctx, cfg)
	if err != nil || len(agents) == 0 {
		return "", ""
	}
	vault, err := openReadOnlyVault(cfg)
	if err != nil || vault == nil {
		return "", ""
	}
	defer vault.Close()
	sort.Slice(agents, func(i, j int) bool { return agents[i].Name < agents[j].Name })
	for _, a := range agents {
		if a.Policy == nil || a.Policy.Agent.Key == nil || a.Policy.Agent.Key.SecretName == "" || !a.Enabled {
			continue
		}
		s, err := vault.Get(ctx, a.Policy.Agent.Key.SecretName, tenantOf(a.TenantID), a.Name)
		if err == nil && len(s.Value) > 0 {
			return a.Name, string(s.Value)
		}
	}
	return "", ""
}
