package doctor

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/runtimestatus"
)

// checkRunningGateway states, for every running talon serve of this
// installation (runtime records matched by the signing-key fingerprint),
// the address it listens on, and sends it one administrative request
// without a credential (#575). Doctor sends no credential: the use-case key
// and admin key boundaries are reproduced by the guide's three requests and
// the end-to-end tests.
//
// Verdicts follow how talon serve treats the same facts. In an installation
// whose config names its key file, an answered request and an address that
// contradicts serve.host fail; elsewhere they warn. Only talon serve v1.18.5
// or older, started without TALON_ADMIN_KEY, answers such a request.
func checkRunningGateway(ctx context.Context, cfg *config.Config) []CheckResult {
	view := runtimestatus.NewReader().Assess(cfg.DataDir, runtimestatus.Fingerprint(cfg.SigningKey), nil, time.Now())
	notSafe := "warn"
	if config.CredentialsFile() != "" {
		notSafe = "fail"
	}
	var out []CheckResult
	for i := range view.Processes {
		p := &view.Processes[i]
		host, port, err := net.SplitHostPort(p.Listen)
		if !p.Current || p.Assessed != runtimestatus.Running || err != nil {
			continue // not running, or a record of a release that did not report its address
		}
		listen := CheckResult{
			Name: "running_gateway:listen", Category: "runtime", Status: "pass",
			Message: fmt.Sprintf("talon serve (process %d) listens on %s", p.PID, p.Listen),
		}
		if intended := config.ServeHost(); intended != "" && intended != host {
			listen.Status, listen.Fix = notSafe, "Restart it without --host (it then uses serve.host), or change serve.host deliberately"
			listen.Message += ", but serve.host in the config is " + intended
		}
		if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
			host = "127.0.0.1"
		}
		out = append(out, listen, probeWithoutCredential(ctx, "http://"+net.JoinHostPort(host, port), notSafe))
	}
	return out
}

// probeWithoutCredential sends GET /v1/secrets (an administrative read of
// secret names) with no credential and no redirect.
func probeWithoutCredential(ctx context.Context, base, notSafe string) CheckResult {
	r := CheckResult{Name: "running_gateway:admin_auth", Category: "runtime", Status: "warn"}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/secrets", nil)
	if err != nil {
		r.Message = "not checked: " + err.Error()
		return r
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req) //nolint:gosec // G107: the address this installation's own runtime record reports
	if err != nil {
		r.Message = "an administrative request without a credential got no answer: is talon serve still running?"
		return r
	}
	_ = resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusUnauthorized:
		r.Status, r.Message = "pass", "an administrative request without a credential is refused (401)"
	case http.StatusOK:
		r.Status = notSafe
		r.Message = "an administrative request without a credential is answered (200): this talon serve is v1.18.5 or older and runs without TALON_ADMIN_KEY"
		r.Fix = "Restart it from this release. Until then start it with the admin key (an installation from talon init --gateway loads it from talon.env)"
	default:
		r.Message = fmt.Sprintf("an administrative request without a credential got HTTP %d, not 401", resp.StatusCode)
	}
	return r
}
