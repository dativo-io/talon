//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Provider retention limit (#766) against the real binary. Each workspace is
// its own counting stand-in of one provider in the Anthropic Messages format,
// serves the same model and demands its own key, so a call it answers proves
// which entry was used, and a count that did not move proves that the entry
// was not reached.

const retentionE2EModel = "claude-opus-5-6"

type retentionWorkspace struct {
	name  string
	srv   *httptest.Server
	calls atomic.Int64
	// fault: 0 answers; a status answers that error.
	fault atomic.Int64
}

func newRetentionWorkspace(t *testing.T, name string) *retentionWorkspace {
	t.Helper()
	w := &retentionWorkspace{name: name}
	w.srv = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		w.calls.Add(1)
		raw, _ := io.ReadAll(r.Body)
		var body struct {
			Model string `json:"model"`
		}
		_ = json.Unmarshal(raw, &body)
		rw.Header().Set("Content-Type", "application/json")
		if r.Header.Get("x-api-key") != w.key() {
			rw.WriteHeader(http.StatusUnauthorized)
			_, _ = fmt.Fprintf(rw, `{"type":"error","error":{"type":"authentication_error","message":"%s: not this workspace's key"}}`, name)
			return
		}
		if fault := int(w.fault.Load()); fault != 0 {
			rw.WriteHeader(fault)
			_, _ = fmt.Fprintf(rw, `{"type":"error","error":{"type":"overloaded_error","message":"%s answered %d"}}`, name, fault)
			return
		}
		_, _ = fmt.Fprintf(rw, `{"id":"msg_1","type":"message","role":"assistant","model":%q,"content":[{"type":"text","text":%q}],"stop_reason":"end_turn","usage":{"input_tokens":12,"output_tokens":6}}`, body.Model, name)
	}))
	t.Cleanup(w.srv.Close)
	return w
}

func (w *retentionWorkspace) key() string { return "key-of-" + w.name }

// retentionInstall is one installation under test: its directory, the
// workspaces behind its provider entries and the keys of its use cases.
type retentionInstall struct {
	t          *testing.T
	dir        string
	port       int
	workspaces map[string]*retentionWorkspace
}

// retentionEntries: the provider entries of the gateway file. declared is
// provider_retention_days as written ("" leaves the key out).
var retentionEntries = []struct{ name, workspace, declared, fallback string }{
	{"anthropic-zdr", "zdr", "0", "anthropic-30d"},
	{"anthropic-zdr-alt", "zdr", "0", "anthropic-zdr-b"},
	{"anthropic-zdr-b", "zdr-b", "0", ""},
	{"anthropic-30d", "30d", "30", ""},
	{"anthropic-plain", "plain", "", ""},
}

// gatewayFile writes talon.config.yaml. withDeclarations false leaves every
// provider_retention_days out: the file an installation had before the keys
// existed. companyLimit "" sets no company limit.
func (in *retentionInstall) gatewayFile(withDeclarations bool, companyLimit string) {
	in.t.Helper()
	var b strings.Builder
	b.WriteString("agents_dir: ./agents\nagents_reload_interval: 1s\ngateway:\n  enabled: true\n  providers:\n")
	for _, e := range retentionEntries {
		fmt.Fprintf(&b, "    %s:\n      enabled: true\n      api_family: anthropic\n      region: US\n      secret_name: %q\n      base_url: %q\n",
			e.name, "key-"+e.workspace, in.workspaces[e.workspace].srv.URL)
		if withDeclarations && e.declared != "" {
			fmt.Fprintf(&b, "      provider_retention_days: %s\n", e.declared)
		}
		if e.fallback != "" {
			fmt.Fprintf(&b, "      fallback:\n        - provider: %s\n", e.fallback)
		}
	}
	b.WriteString("  organization_policy:\n    defaults:\n      pii_action: warn\n      daily_cost: 50\n      monthly_cost: 500\n")
	if companyLimit != "" {
		fmt.Fprintf(&b, "    constraints:\n      egress:\n        max_provider_retention_days: %s\n", companyLimit)
	}
	if err := os.WriteFile(filepath.Join(in.dir, "talon.config.yaml"), []byte(b.String()), 0o600); err != nil {
		in.t.Fatal(err)
	}
}

// agentFile writes the file of one use case. limit "" sets no limit; extra is
// appended under policies.
func (in *retentionInstall) agentFile(name, limit, extra string) {
	in.t.Helper()
	d := filepath.Join(in.dir, "agents", name)
	if err := os.MkdirAll(d, 0o700); err != nil {
		in.t.Fatal(err)
	}
	y := fmt.Sprintf("agent:\n  name: %s\n  version: 1.0.0\n  key:\n    secret_name: %s-key\npolicies:\n  cost_limits:\n    daily: 10\n    monthly: 100\n%s", name, name, extra)
	if limit != "" {
		y += fmt.Sprintf("  egress:\n    max_provider_retention_days: %s\n", limit)
	}
	if err := os.WriteFile(filepath.Join(d, "agent.talon.yaml"), []byte(y), 0o600); err != nil {
		in.t.Fatal(err)
	}
}

func newRetentionInstall(t *testing.T, useCases ...string) *retentionInstall {
	t.Helper()
	in := &retentionInstall{t: t, dir: t.TempDir(), workspaces: map[string]*retentionWorkspace{}}
	for _, name := range []string{"zdr", "zdr-b", "30d", "plain"} {
		in.workspaces[name] = newRetentionWorkspace(t, name)
	}
	// Every entry is priced like Anthropic under its own name; changed
	// prices need a revision of their own (#583).
	prices, err := os.ReadFile("../../pricing/models.yaml")
	if err != nil {
		t.Fatal(err)
	}
	list := regexp.MustCompile(`(?m)^revision: .*$`).ReplaceAllString(string(prices), `revision: "e2e-provider-retention"`)
	for _, e := range retentionEntries {
		list += fmt.Sprintf("  %s:\n    inherit: anthropic\n", e.name)
	}
	if err := os.MkdirAll(filepath.Join(in.dir, "pricing"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(in.dir, "pricing", "models.yaml"), []byte(list), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := talonCmd(t, in.dir)
	for name, w := range in.workspaces {
		cmd("secrets", "set", "key-"+name, w.key())
	}
	for _, uc := range useCases {
		cmd("secrets", "set", uc+"-key", "talon-key-of-"+uc)
	}
	return in
}

type retentionAnswer struct {
	status      int
	code        string // error.type of the Anthropic wire format
	text        string // the workspace that answered, or the error message
	correlation string
}

func (in *retentionInstall) ask(useCase, entry string) retentionAnswer {
	in.t.Helper()
	body := fmt.Sprintf(`{"model":%q,"max_tokens":32,"messages":[{"role":"user","content":"Summarise the notice period clause."}]}`, retentionE2EModel)
	req, _ := http.NewRequest(http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d/v1/proxy/%s/v1/messages", in.port, entry), strings.NewReader(body))
	req.Header.Set("x-api-key", "talon-key-of-"+useCase)
	req.Header.Set("anthropic-version", "2023-06-01")
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		in.t.Fatalf("%s via %s: %v", useCase, entry, err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	a := retentionAnswer{status: resp.StatusCode, correlation: strings.TrimPrefix(resp.Header.Get("X-Talon-Session-ID"), "sess_")}
	var parsed struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
		Error struct {
			Type    string `json:"type"`
			Message string `json:"message"`
		} `json:"error"`
	}
	_ = json.Unmarshal(raw, &parsed)
	a.code, a.text = parsed.Error.Type, parsed.Error.Message
	if len(parsed.Content) == 1 {
		a.text = parsed.Content[0].Text
	}
	return a
}

type retentionRecord struct {
	Verification struct {
		State string `json:"state"`
	} `json:"verification"`
	Record struct {
		PolicyDecision struct {
			Allowed bool     `json:"allowed"`
			Reasons []string `json:"reasons"`
		} `json:"policy_decision"`
		Execution struct {
			Cost float64 `json:"cost"`
		} `json:"execution"`
		EgressDecision *struct {
			Provider    string `json:"provider"`
			Decision    string `json:"decision"`
			MatchedRule string `json:"matched_rule"`
			Reason      string `json:"reason"`
			Source      string `json:"source"`
			Retention   *struct {
				DeclaredDays *int   `json:"declared_days"`
				MaxDays      int    `json:"max_days"`
				Source       string `json:"source"`
				Decision     string `json:"decision"`
			} `json:"retention"`
		} `json:"egress_decision"`
		Failover *struct {
			Role              string `json:"role"`
			Provider          string `json:"provider"`
			SkippedCandidates []struct {
				Provider string `json:"provider"`
				Filter   string `json:"filter"`
				Reason   string `json:"reason"`
			} `json:"skipped_candidates"`
		} `json:"failover"`
	} `json:"record"`
}

// record returns the signed request record of one answer, verified.
func (in *retentionInstall) record(useCase string, a retentionAnswer) (retentionRecord, string) {
	in.t.Helper()
	var rows []struct {
		ID             string `json:"id"`
		CorrelationID  string `json:"correlation_id"`
		InvocationType string `json:"invocation_type"`
	}
	if err := json.Unmarshal([]byte(talonCmd(in.t, in.dir)("audit", "list", "--agent", useCase, "--json", "--limit", "500")), &rows); err != nil {
		in.t.Fatalf("audit list: %v", err)
	}
	for _, r := range rows {
		if r.CorrelationID != a.correlation || r.InvocationType != "gateway" {
			continue
		}
		raw := talonCmd(in.t, in.dir)("audit", "show", r.ID, "--json")
		var rec retentionRecord
		if err := json.Unmarshal([]byte(raw), &rec); err != nil {
			in.t.Fatalf("audit show %s: %v", r.ID, err)
		}
		if rec.Verification.State != "valid" {
			in.t.Errorf("record %s does not verify (%s)", r.ID, rec.Verification.State)
		}
		return rec, raw
	}
	in.t.Fatalf("no request record of %s for correlation %q", useCase, a.correlation)
	return retentionRecord{}, ""
}

const retentionCode = "egress_provider_retention_disallowed"

// TestE2E_ProviderRetention (#766) is the acceptance matrix of the issue on
// one binary: which workspace each request reached is read from the
// workspaces' own counters, and what Talon decided from the signed records.
func TestE2E_ProviderRetention(t *testing.T) {
	in := newRetentionInstall(t, "uc-zero", "uc-thirty", "uc-none")
	in.gatewayFile(true, "")
	in.agentFile("uc-zero", "0", "")
	in.agentFile("uc-thirty", "30", "")
	in.agentFile("uc-none", "", "")
	in.port = freePort(t)
	stop := startServe(t, in.dir, in.port)
	stopped := false
	defer func() {
		if !stopped {
			stop()
		}
	}()

	// days is a declared period for the comparison with the record: -1 none.
	rows := []struct {
		name, useCase, entry string
		declared             int
		limit                string // "" none
		fault                string // workspace that answers 503
		status               int
		answeredBy           string
		arrivals             map[string]int64
		skipped              string // fallback entry the record must list as skipped
		recorded             string // entry the record's decision names when it is not the one asked
	}{
		{"declared 0, limit 0", "uc-zero", "anthropic-zdr", 0, "0", "", 200, "zdr", map[string]int64{"zdr": 1}, "", ""},
		{"declared 30, limit 0", "uc-zero", "anthropic-30d", 30, "0", "", 403, "", nil, "", ""},
		{"undeclared, limit 0", "uc-zero", "anthropic-plain", -1, "0", "", 403, "", nil, "", ""},
		{"declared 30, limit 30", "uc-thirty", "anthropic-30d", 30, "30", "", 200, "30d", map[string]int64{"30d": 1}, "", ""},
		{"declared 0, limit 30", "uc-thirty", "anthropic-zdr", 0, "30", "", 200, "zdr", map[string]int64{"zdr": 1}, "", ""},
		{"undeclared, no limit", "uc-none", "anthropic-plain", -1, "", "", 200, "plain", map[string]int64{"plain": 1}, "", ""},
		{"declared 30, no limit", "uc-none", "anthropic-30d", 30, "", "", 200, "30d", map[string]int64{"30d": 1}, "", ""},
		{"fallback from 0 to 30, limit 0", "uc-zero", "anthropic-zdr", 0, "0", "zdr", 503, "", map[string]int64{"zdr": 1}, "anthropic-30d", ""},
		// The record of a recovery names the candidate that answered.
		{"fallback from 0 to 0, limit 0", "uc-zero", "anthropic-zdr-alt", 0, "0", "zdr", 200, "zdr-b", map[string]int64{"zdr": 1, "zdr-b": 1}, "", "anthropic-zdr-b"},
		{"fallback from 0 to 30, no limit", "uc-none", "anthropic-zdr", 0, "", "zdr", 200, "30d", map[string]int64{"zdr": 1, "30d": 1}, "", ""},
	}
	var evidenceOfRefusal string
	for _, row := range rows {
		before := map[string]int64{}
		for name, w := range in.workspaces {
			before[name] = w.calls.Load()
		}
		if row.fault != "" {
			in.workspaces[row.fault].fault.Store(503)
		}
		got := in.ask(row.useCase, row.entry)
		if row.fault != "" {
			in.workspaces[row.fault].fault.Store(0)
		}
		var moved []string
		for _, name := range []string{"zdr", "zdr-b", "30d", "plain"} {
			delta := in.workspaces[name].calls.Load() - before[name]
			if delta != row.arrivals[name] {
				t.Errorf("%s: workspace %s received %d request(s), want %d", row.name, name, delta, row.arrivals[name])
			}
			if delta != 0 {
				moved = append(moved, fmt.Sprintf("%s+%d", name, delta))
			}
		}
		if len(moved) == 0 {
			moved = []string{"none"}
		}
		t.Logf("%-34s %-9s via %-17s HTTP %d  upstream calls: %s", row.name, row.useCase, row.entry, got.status, strings.Join(moved, " "))
		if got.status != row.status {
			t.Errorf("%s: HTTP %d, want %d (%s %s)", row.name, got.status, row.status, got.code, got.text)
			continue
		}
		if row.status == 200 && got.text != row.answeredBy {
			t.Errorf("%s: answered by %q, want %q", row.name, got.text, row.answeredBy)
		}
		rec, raw := in.record(row.useCase, got)
		eg := rec.Record.EgressDecision
		switch {
		case row.limit == "":
			// No limit: the record carries no retention fact, as before.
			if eg != nil && eg.Retention != nil {
				t.Errorf("%s: a record without a limit carries retention: %+v", row.name, eg.Retention)
			}
		case eg == nil || eg.Retention == nil:
			t.Errorf("%s: the record carries no retention fact", row.name)
		default:
			r := eg.Retention
			declared := -1
			if r.DeclaredDays != nil {
				declared = *r.DeclaredDays
			}
			wantDecision := "allow"
			if row.status == 403 {
				wantDecision = "deny"
			}
			wantEntry := row.entry
			if row.recorded != "" {
				wantEntry = row.recorded
				if fo := rec.Record.Failover; fo == nil || fo.Role != "fallback_decision" || fo.Provider != row.recorded {
					t.Errorf("%s: the record is not the fallback decision for %s: %+v", row.name, row.recorded, fo)
				}
			}
			if eg.Provider != wantEntry || declared != row.declared || fmt.Sprint(r.MaxDays) != row.limit || r.Source != "agent" || r.Decision != wantDecision {
				t.Errorf("%s: record says entry %s declared %d, limit %d of %s, %s; want entry %s declared %d, limit %s of agent, %s",
					row.name, eg.Provider, declared, r.MaxDays, r.Source, r.Decision, wantEntry, row.declared, row.limit, wantDecision)
			}
		}
		if row.status == 403 {
			if got.code != retentionCode {
				t.Errorf("%s: refused with %q, want %s", row.name, got.code, retentionCode)
			}
			if eg == nil || eg.Decision != "deny" || eg.MatchedRule != "max_provider_retention_days" || eg.Reason != retentionCode {
				t.Errorf("%s: egress_decision is not the retention refusal: %+v", row.name, eg)
			}
			if rec.Record.PolicyDecision.Allowed || rec.Record.Execution.Cost != 0 {
				t.Errorf("%s: a refused request is recorded as allowed=%v with cost %v", row.name, rec.Record.PolicyDecision.Allowed, rec.Record.Execution.Cost)
			}
			if row.declared == 30 {
				evidenceOfRefusal = raw
			}
		}
		if row.skipped != "" {
			fo := rec.Record.Failover
			if fo == nil || fo.Role != "fail_closed" || len(fo.SkippedCandidates) != 1 {
				t.Errorf("%s: the record is not a fail-closed outcome with one skipped candidate: %+v", row.name, fo)
			} else if s := fo.SkippedCandidates[0]; s.Provider != row.skipped || s.Filter != "gateway_policy" || !strings.HasPrefix(s.Reason, retentionCode+": provider "+row.skipped+" is declared to keep data for 30 days") {
				t.Errorf("%s: the skipped candidate is not the backup the limit refused: %+v", row.name, s)
			}
			if out, stderr, code := RunTalon(t, in.dir, nil, "audit", "verify", "--failover", got.correlation); code != 0 {
				t.Errorf("%s: audit verify --failover: exit %d\n%s%s", row.name, code, out, stderr)
			}
		}
	}
	if evidenceOfRefusal != "" {
		var pretty struct {
			Record struct {
				EgressDecision json.RawMessage `json:"egress_decision"`
			} `json:"record"`
		}
		_ = json.Unmarshal([]byte(evidenceOfRefusal), &pretty)
		t.Logf("signed egress_decision of a refusal: %s", pretty.Record.EgressDecision)
	}

	t.Run("a limit added to an agent file applies after the reload, and its removal too", func(t *testing.T) {
		if got := in.ask("uc-none", "anthropic-30d"); got.status != 200 {
			t.Fatalf("before the change: HTTP %d", got.status)
		}
		in.agentFile("uc-none", "0", "")
		in.waitFor(t, "uc-none", "anthropic-30d", 403)
		before := in.workspaces["30d"].calls.Load()
		if got := in.ask("uc-none", "anthropic-30d"); got.status != 403 || got.code != retentionCode {
			t.Errorf("after the limit was added: HTTP %d %s", got.status, got.code)
		}
		if n := in.workspaces["30d"].calls.Load() - before; n != 0 {
			t.Errorf("the refused request reached the workspace %d time(s)", n)
		}
		in.agentFile("uc-none", "", "")
		in.waitFor(t, "uc-none", "anthropic-30d", 200)
	})

	t.Run("validate and doctor name the use case left without a provider entry", func(t *testing.T) {
		// A file of its own directory, so that the served fleet is unchanged.
		side := filepath.Join(in.dir, "side", "uc-stuck")
		if err := os.MkdirAll(side, 0o700); err != nil {
			t.Fatal(err)
		}
		y := "agent:\n  name: uc-stuck\n  version: 1.0.0\n  key:\n    secret_name: uc-zero-key\npolicies:\n  cost_limits:\n    daily: 10\n    monthly: 100\n  allowed_providers: [anthropic-30d, anthropic-plain]\n  egress:\n    max_provider_retention_days: 0\n"
		file := filepath.Join(side, "agent.talon.yaml")
		if err := os.WriteFile(file, []byte(y), 0o600); err != nil {
			t.Fatal(err)
		}
		out, stderr, _ := RunTalon(t, in.dir, nil, "validate", "-f", file)
		for _, want := range []string{
			"every gateway request is refused (" + retentionCode + ")",
			"the retention limit is 0 days (policies.egress.max_provider_retention_days of the use case)",
			"anthropic-30d declares 30 days; anthropic-plain declares none",
			"provider_retention_days",
		} {
			if !strings.Contains(out+stderr, want) {
				t.Errorf("talon validate does not say %q:\n%s%s", want, out, stderr)
			}
		}
		// The use cases that are served each have an entry: doctor passes
		// the check, and fails it for a fleet that uc-stuck belongs to.
		out, stderr, _ = RunTalon(t, in.dir, nil, "doctor", "--gateway-config", filepath.Join(in.dir, "talon.config.yaml"))
		if !regexp.MustCompile(`✓ gateway_retention\s+2 use case\(s\) under a retention limit can each use a provider entry declared within it`).MatchString(out + stderr) {
			t.Errorf("talon doctor does not pass gateway_retention for the served fleet:\n%s%s", out, stderr)
		}
		fleet := filepath.Join(in.dir, "side", "fleet")
		if err := os.MkdirAll(filepath.Join(fleet, "agents", "uc-stuck"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(fleet, "agents", "uc-stuck", "agent.talon.yaml"), []byte(y), 0o600); err != nil {
			t.Fatal(err)
		}
		raw, _ := os.ReadFile(filepath.Join(in.dir, "talon.config.yaml"))
		if err := os.WriteFile(filepath.Join(fleet, "talon.config.yaml"), raw, 0o600); err != nil {
			t.Fatal(err)
		}
		// Run from that directory, which its agents_dir is relative to.
		out, stderr, code := RunTalon(t, fleet, nil, "doctor", "--gateway-config", filepath.Join(fleet, "talon.config.yaml"))
		if code == 0 || !regexp.MustCompile(`✗ gateway_retention\s+Use case uc-stuck: every gateway request is refused`).MatchString(out+stderr) {
			t.Errorf("talon doctor (exit %d) does not fail gateway_retention for uc-stuck:\n%s%s", code, out, stderr)
		}
	})

	// The company's limit is read at start: a restart with a company limit
	// of 0 refuses what the use case's own 30 days allowed.
	stop()
	stopped = true
	in.gatewayFile(true, "0")
	in.port = freePort(t)
	stopCompany := startServe(t, in.dir, in.port)
	defer stopCompany()
	t.Run("the company's stricter limit wins after a restart", func(t *testing.T) {
		before := in.workspaces["30d"].calls.Load()
		got := in.ask("uc-thirty", "anthropic-30d")
		if got.status != 403 || got.code != retentionCode {
			t.Fatalf("HTTP %d %s, want 403 %s", got.status, got.code, retentionCode)
		}
		if n := in.workspaces["30d"].calls.Load() - before; n != 0 {
			t.Errorf("the refused request reached the workspace %d time(s)", n)
		}
		rec, _ := in.record("uc-thirty", got)
		if eg := rec.Record.EgressDecision; eg == nil || eg.Retention == nil || eg.Retention.MaxDays != 0 || eg.Retention.Source != "organization" || eg.Source != "organization" {
			t.Errorf("the record does not name the company's limit: %+v", eg)
		}
		if got := in.ask("uc-none", "anthropic-zdr"); got.status != 200 || got.text != "zdr" {
			t.Errorf("an entry declared 0 under the company's limit: HTTP %d %s", got.status, got.text)
		}
	})
	assertEveryRecordVerifies(t, in.dir, nil, 12)
}

// waitFor asks until the use case gets want for the entry: an agent file
// change applies at the next re-scan, which nothing announces to a client.
func (in *retentionInstall) waitFor(t *testing.T, useCase, entry string, want int) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		got := in.ask(useCase, entry)
		if got.status == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s via %s still gets HTTP %d, want %d, 30s after the agent file changed", useCase, entry, got.status, want)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// TestE2E_ProviderRetention_UpgradeFromThePreviousStable (#766): an
// installation written by the preceding stable release keeps its behaviour
// and its records under the binary under test while it sets none of the
// keys; the keys then apply; and the preceding release refuses a file that
// sets one, and serves again once they are removed.
//
// Without TALON_PREVIOUS_STABLE_BINARY the test is skipped, which is NOT RUN,
// not a pass.
func TestE2E_ProviderRetention_UpgradeFromThePreviousStable(t *testing.T) {
	prev := os.Getenv("TALON_PREVIOUS_STABLE_BINARY")
	if prev == "" {
		t.Skip("TALON_PREVIOUS_STABLE_BINARY is not set: the upgrade from the immediately preceding stable release was NOT RUN")
	}
	if out, err := exec.Command(prev, "version").Output(); err != nil {
		t.Fatalf("previous binary %s does not run: %v", prev, err)
	} else {
		t.Logf("upgrading from: %s", strings.SplitN(string(out), "\n", 2)[0])
	}
	current := binaryPath
	defer func() { binaryPath = current }()

	binaryPath = prev
	in := newRetentionInstall(t, "uc-none")
	in.gatewayFile(false, "")
	in.agentFile("uc-none", "", "")
	in.port = freePort(t)
	stop := startServe(t, in.dir, in.port)
	if got := in.ask("uc-none", "anthropic-30d"); got.status != 200 || got.text != "30d" {
		stop()
		t.Fatalf("previous release: HTTP %d %s", got.status, got.text)
	}
	stop()

	// The binary under test, same directory, same files.
	binaryPath = current
	in.port = freePort(t)
	stop = startServe(t, in.dir, in.port)
	assertEveryRecordVerifies(t, in.dir, nil, 1)
	got := in.ask("uc-none", "anthropic-30d")
	if got.status != 200 || got.text != "30d" {
		t.Errorf("after the upgrade, without the keys: HTTP %d %s, want the answer of the 30d workspace", got.status, got.text)
	}
	if rec, _ := in.record("uc-none", got); rec.Record.EgressDecision != nil {
		t.Errorf("after the upgrade, without the keys, a record carries an egress decision: %+v", rec.Record.EgressDecision)
	}
	stop()

	// The keys, on the upgraded installation.
	in.gatewayFile(true, "")
	in.agentFile("uc-none", "0", "")
	in.port = freePort(t)
	stop = startServe(t, in.dir, in.port)
	before := in.workspaces["30d"].calls.Load()
	if got := in.ask("uc-none", "anthropic-30d"); got.status != 403 || got.code != retentionCode {
		t.Errorf("with the keys: HTTP %d %s, want 403 %s", got.status, got.code, retentionCode)
	}
	if n := in.workspaces["30d"].calls.Load() - before; n != 0 {
		t.Errorf("the refused request reached the workspace %d time(s)", n)
	}
	if got := in.ask("uc-none", "anthropic-zdr"); got.status != 200 || got.text != "zdr" {
		t.Errorf("with the keys, an entry declared 0: HTTP %d %s", got.status, got.text)
	}
	stop()

	// Going back: the preceding release refuses each file that sets a key,
	// and names the key.
	binaryPath = prev
	out, stderr, code := RunTalon(t, in.dir, nil, "validate", "-f", filepath.Join(in.dir, "agents", "uc-none", "agent.talon.yaml"))
	if code == 0 || !strings.Contains(out+stderr, "provider_retention_days") {
		t.Errorf("previous release, gateway file with the keys: exit %d\n%s%s", code, out, stderr)
	}
	in.gatewayFile(false, "")
	out, stderr, code = RunTalon(t, in.dir, nil, "validate", "-f", filepath.Join(in.dir, "agents", "uc-none", "agent.talon.yaml"))
	if code == 0 || !strings.Contains(out+stderr, "max_provider_retention_days") {
		t.Errorf("previous release, agent file with the key: exit %d\n%s%s", code, out, stderr)
	}
	// Without the keys it serves the installation again.
	in.agentFile("uc-none", "", "")
	in.port = freePort(t)
	stop = startServe(t, in.dir, in.port)
	defer stop()
	if got := in.ask("uc-none", "anthropic-30d"); got.status != 200 || got.text != "30d" {
		t.Errorf("previous release, keys removed: HTTP %d %s", got.status, got.text)
	}
}

// TestE2E_ProviderRetentionExample runs examples/provider-retention/demo.sh
// with the binary under test and holds its output to the block the example's
// README prints as expected.
func TestE2E_ProviderRetentionExample(t *testing.T) {
	for _, tool := range []string{"bash", "curl", "jq"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatalf("%s is required by examples/provider-retention/demo.sh: %v", tool, err)
		}
	}
	readme, err := os.ReadFile("../../examples/provider-retention/README.md")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile("(?s)<!-- provider-retention-example: output -->\n```text\n(.*?)\n```").FindSubmatch(readme)
	if m == nil {
		t.Fatal("the README has no expected-output block")
	}
	cmd := exec.Command("bash", "../../examples/provider-retention/demo.sh")
	cmd.Env = append(os.Environ(),
		"TALON_BINARY="+binaryPath,
		fmt.Sprintf("ZDR_PORT=%d", freePort(t)),
		fmt.Sprintf("STANDARD_PORT=%d", freePort(t)),
		fmt.Sprintf("TALON_PORT=%d", freePort(t)),
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("demo.sh: %v\n%s", err, out)
	}
	// The record id differs on each run.
	got := regexp.MustCompile(`talon audit show \S+ --json`).ReplaceAllString(strings.TrimSpace(string(out)), "talon audit show <id> --json")
	if want := string(m[1]); got != want {
		t.Errorf("demo.sh printed\n%s\n\nthe README expects\n%s", got, want)
	}
}

// TestE2E_Doctor_ProviderKeyUnderARetentionLimit (#766 with #764): a use case
// whose provider lists name two workspaces and whose retention limit refuses
// one of them is never sent to that one, so it does not need its key. Doctor
// passes a key that is kept from it and does not advise opening the key; the
// request the lists alone would allow is refused, and the workspace's own
// counter shows that it was not asked. When the limit is raised the workspace
// is the use case's again, and the same key is then the finding.
func TestE2E_Doctor_ProviderKeyUnderARetentionLimit(t *testing.T) {
	in := newRetentionInstall(t, "legal-review", "archive")
	cmd := talonCmd(t, in.dir)
	// The key of each workspace, kept to the use case that is sent to it.
	scope := func(workspace string, useCases ...string) {
		t.Helper()
		args := []string{"secrets", "set", "key-" + workspace, in.workspaces[workspace].key()}
		for _, uc := range useCases {
			args = append(args, "--agent", uc)
		}
		cmd(args...)
	}
	keyCheck := func(t *testing.T, entry string) (status, message, fix string) {
		t.Helper()
		r, raw := runDoctor(t, in.dir, nil)
		for name, w := range in.workspaces {
			if strings.Contains(raw, w.key()) {
				t.Fatalf("doctor printed the key of workspace %s", name)
			}
		}
		status, message, fix, ok := r.check("gateway_secrets_" + entry)
		if !ok {
			t.Fatalf("doctor has no gateway_secrets_%s check", entry)
		}
		t.Logf("doctor gateway_secrets_%s: %s: %s", entry, status, message)
		return status, message, fix
	}
	// asked serves the installation as it is now and sends one request.
	asked := func(t *testing.T, useCase, entry, workspace string) (retentionAnswer, int64) {
		t.Helper()
		in.port = freePort(t)
		stop := startServe(t, in.dir, in.port)
		defer stop()
		before := in.workspaces[workspace].calls.Load()
		a := in.ask(useCase, entry)
		arrived := in.workspaces[workspace].calls.Load() - before
		t.Logf("%s via %s: HTTP %d %s, workspace %s +%d", useCase, entry, a.status, a.code, workspace, arrived)
		return a, arrived
	}
	const bothLists = "  allowed_providers: [anthropic-zdr, anthropic-30d]\n"

	t.Run("both entries on its lists, a 0-day limit, the 30-day key kept from it", func(t *testing.T) {
		in.gatewayFile(true, "")
		in.agentFile("legal-review", "0", bothLists)
		in.agentFile("archive", "", "  allowed_providers: [anthropic-30d]\n")
		scope("zdr", "legal-review")
		scope("30d", "archive")

		status, message, fix := keyCheck(t, "anthropic-30d")
		if status != "pass" || fix != "" {
			t.Errorf("anthropic-30d: %s %q → %q, want pass and no fix: the limit keeps legal-review off this entry", status, message, fix)
		}
		if !strings.Contains(message, "every use case that may use it (1)") || strings.Contains(message+fix, "legal-review") {
			t.Errorf("anthropic-30d: %q, want the one use case that is sent there counted and legal-review not named", message)
		}
		if status, message, _ := keyCheck(t, "anthropic-zdr"); status != "pass" || !strings.Contains(message, "every use case that may use it (1)") {
			t.Errorf("anthropic-zdr: %s %q, want pass for legal-review", status, message)
		}

		a, arrived := asked(t, "legal-review", "anthropic-30d", "30d")
		if a.status != http.StatusForbidden || a.code != retentionCode || arrived != 0 {
			t.Errorf("legal-review via anthropic-30d: HTTP %d %s, workspace +%d; want 403 %s and no request", a.status, a.code, arrived, retentionCode)
		}
		if a, arrived := asked(t, "legal-review", "anthropic-zdr", "zdr"); a.status != http.StatusOK || arrived != 1 {
			t.Errorf("legal-review via anthropic-zdr: HTTP %d, workspace +%d; want 200 and one request", a.status, arrived)
		}
		if a, arrived := asked(t, "archive", "anthropic-30d", "30d"); a.status != http.StatusOK || arrived != 1 {
			t.Errorf("archive via anthropic-30d: HTTP %d, workspace +%d; want 200 and one request", a.status, arrived)
		}
	})

	t.Run("an entry that declares nothing, under the company's limit", func(t *testing.T) {
		in.gatewayFile(true, "30")
		in.agentFile("legal-review", "", "  allowed_providers: [anthropic-zdr, anthropic-plain]\n")
		scope("plain", "not-a-use-case")

		status, message, fix := keyCheck(t, "anthropic-plain")
		if status != "pass" || fix != "" || !strings.Contains(message, "no loaded use case may use this provider") {
			t.Errorf("anthropic-plain: %s %q → %q, want pass: an entry that declares nothing is refused under any limit", status, message, fix)
		}
		a, arrived := asked(t, "legal-review", "anthropic-plain", "plain")
		if a.status != http.StatusForbidden || a.code != retentionCode || arrived != 0 {
			t.Errorf("legal-review via anthropic-plain: HTTP %d %s, workspace +%d; want 403 %s and no request", a.status, a.code, arrived, retentionCode)
		}
	})

	t.Run("the limit raised to 30 days: the kept key is now the finding", func(t *testing.T) {
		in.gatewayFile(true, "")
		in.agentFile("legal-review", "30", bothLists)

		status, message, fix := keyCheck(t, "anthropic-30d")
		if status != "fail" || !strings.Contains(message, "1 of 2 use case(s) that may use this provider: legal-review") {
			t.Errorf("anthropic-30d: %s %q, want fail naming legal-review as 1 of 2", status, message)
		}
		if strings.Contains(message, "archive") {
			t.Errorf("anthropic-30d: %q names archive, which can read the key", message)
		}
		if !strings.Contains(fix, "take the provider out of the use case's policies.allowed_providers") || !strings.Contains(fix, "add it to the stored secret's ACL") {
			t.Errorf("the fix names one of the two settings only: %q", fix)
		}
		// The limit no longer refuses the entry. The key it cannot read
		// still stops the request: the workspace is not asked.
		a, arrived := asked(t, "legal-review", "anthropic-30d", "30d")
		if a.status == http.StatusOK || a.code == retentionCode || arrived != 0 {
			t.Errorf("legal-review via anthropic-30d: HTTP %d %s, workspace +%d; want a failure that is not the limit's, and no request", a.status, a.code, arrived)
		}
	})
}
