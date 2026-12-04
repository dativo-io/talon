//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/dativo-io/talon/internal/action"
	"github.com/dativo-io/talon/internal/console"
)

// TestE2E_ActionGateway_Investigation is the CI regression of #577: one
// denied and one ambiguous (UNKNOWN) governed action through a persistent
// `talon serve`, set up as the n8n refund reference documents it (company
// policy from examples/n8n-refund, `talon agents add`, the reference's
// action), each sent with the orchestrator's execution and workflow ids,
// and then investigated with the existing CLI and the read-only Console
// alone. It proves, against the built binary:
//
//	denied:  403, the company rule; zero refund-service calls; the CLI and
//	         the Console name the rule and its layer, "not dispatched", the
//	         n8n execution, and the next step; a replay and a conflicting
//	         request add no denial
//	UNKNOWN: one refund-service call; the CLI and the Console read UNKNOWN
//	         (never denied), the idempotency key the refund service itself
//	         received (the independent downstream observation) and
//	         "reconcile downstream"; a second claim dispatches nothing
//	counts:  talon agents --json and the Console's day: 0 denied requests,
//	         1 denied governed action
//	tenant:  the operation id and the execution id resolve in their tenant
//	         only; no console answer carries an argument value
func TestE2E_ActionGateway_Investigation(t *testing.T) {
	var calls atomic.Int64
	var lossy atomic.Bool
	var mu sync.Mutex
	var keys []string
	refunds := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		calls.Add(1)
		mu.Lock()
		keys = append(keys, r.Header.Get("Idempotency-Key"))
		mu.Unlock()
		if lossy.Load() { // the refund is booked; the answer never arrives
			if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
				_ = conn.Close()
			}
			return
		}
		w.WriteHeader(http.StatusCreated)
	}))
	t.Cleanup(refunds.Close)

	dir := t.TempDir()
	agentsDir := filepath.Join(dir, "agents")
	cfg, err := os.ReadFile(filepath.Join("..", "..", "examples", "n8n-refund", "talon.config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	gwConfig := filepath.Join(dir, "talon.config.yaml")
	if err := os.WriteFile(gwConfig, cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TALON_AGENTS_DIR", agentsDir)
	t.Setenv("TALON_GATEWAY_CONFIG", gwConfig)
	run := func(args ...string) string {
		t.Helper()
		out, stderr, code := RunTalon(t, dir, map[string]string{"TALON_AGENTS_DIR": agentsDir, "TALON_GATEWAY_CONFIG": gwConfig}, args...)
		if code != 0 {
			t.Fatalf("talon %s: %d\n%s\n%s", strings.Join(args, " "), code, out, stderr)
		}
		return out
	}
	key := regexp.MustCompile(`talon_uc_[0-9a-f]{48}`).FindString(run("agents", "add", "refund-bot", "--tenant", "acme", "--owner", "support-operations"))
	if key == "" {
		t.Fatal("the registration issued no use-case key")
	}
	fragment, err := os.ReadFile(filepath.Join("..", "..", "examples", "n8n-refund", "use-case-action.append.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	agentFile := filepath.Join(agentsDir, "refund-bot", "agent.talon.yaml")
	f, err := os.OpenFile(agentFile, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.WriteString(strings.Replace(string(fragment), "https://refunds.internal/v1/refunds", refunds.URL+"/refunds", 1))
	_ = f.Close()
	if err != nil {
		t.Fatal(err)
	}
	run("validate")

	port := freePort(t)
	stop := startServeWithEnv(t, dir, port, map[string]string{"TALON_AGENTS_DIR": agentsDir, "TALON_ADMIN_KEY": agAdminKey}, "--gateway", "--gateway-config", gwConfig)
	defer stop()
	base := fmt.Sprintf("http://127.0.0.1:%d", port)
	post := func(path, body, execution string) (int, map[string]any, http.Header) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, base+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("Content-Type", "application/json")
		if execution != "" {
			req.Header.Set("X-Talon-Session-ID", "n8n-exec-"+execution)
			req.Header.Set("X-Correlation-ID", "n8n-wf-refund-approval")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		var out map[string]any
		_ = json.Unmarshal(raw, &out)
		return resp.StatusCode, out, resp.Header
	}
	// The ticket ids are argument values no answer may carry; the operation
	// ids are the caller's own identifiers and are shown.
	ticket := map[string]string{"refund-T-900": "TKT-77001", "refund-T-20": "TKT-77002"}
	refund := func(op, amount string) string {
		return `{"operation_id":"` + op + `","action":"create_refund_request","arguments":{"ticket_id":"` + ticket[op] + `","amount":"` + amount + `","currency":"EUR"}}`
	}

	// Denied: the company rule (no refund above 500.00), before dispatch.
	st, res, hdr := post("/v1/action-operations", refund("refund-T-900", "900.00"), "9001")
	if st != http.StatusForbidden || dig(res, "operation", "verdict") != "DENY" || dig(res, "operation", "matched_rule_id") != "company:refund-too-large" {
		t.Fatalf("900.00: %d %v", st, res)
	}
	if hdr.Get("X-Talon-Session-ID") != "" {
		t.Fatalf("nothing is echoed: %v", hdr)
	}
	if st, res, _ = post("/v1/action-operations/refund-T-900/attempts", "", "9001"); st != http.StatusForbidden || errCode(res) != "policy_denied" {
		t.Fatalf("claiming the denied refund: %d %v", st, res)
	}
	if st, _, _ = post("/v1/action-operations", refund("refund-T-900", "900.00"), "9001"); st != http.StatusForbidden {
		t.Fatalf("replay of the denied refund: %d", st)
	}
	if st, res, _ = post("/v1/action-operations", refund("refund-T-900", "950.00"), "9001"); st != http.StatusConflict || errCode(res) != "operation_conflict" {
		t.Fatalf("conflicting request on the denied refund: %d %v", st, res)
	}
	if calls.Load() != 0 {
		t.Fatalf("a denied refund reached the refund service %d times", calls.Load())
	}

	// UNKNOWN: allowed, claimed, the refund service drops its answer.
	lossy.Store(true)
	if st, res, _ = post("/v1/action-operations", refund("refund-T-20", "20.00"), "9002"); st != http.StatusCreated {
		t.Fatalf("20.00: %d %v", st, res)
	}
	if st, res, _ = post("/v1/action-operations/refund-T-20/attempts", "", "9002"); st != http.StatusOK || dig(res, "attempt", "status") != "unknown" {
		t.Fatalf("claiming 20.00: %d %v", st, res)
	}
	if st, res, _ = post("/v1/action-operations/refund-T-20/attempts", "", "9002"); st != http.StatusConflict || errCode(res) != "operation_outcome_unknown" {
		t.Fatalf("a second claim of an UNKNOWN operation: %d %v", st, res)
	}
	mu.Lock()
	downstreamKeys := append([]string(nil), keys...)
	mu.Unlock()
	if calls.Load() != 1 || len(downstreamKeys) != 1 || downstreamKeys[0] == "" {
		t.Fatalf("the UNKNOWN refund reached the refund service once with an idempotency key: calls=%d keys=%v", calls.Load(), downstreamKeys)
	}

	// The CLI: talon audit verify --operation explains each.
	out := run("audit", "verify", "--operation", "refund-T-900")
	for _, want := range []string{
		"Denied before dispatch by company rule refund-too-large",
		"Decision     DENY by company rule refund-too-large · company argument rule company:refund-too-large",
		"Correlation  session n8n-exec-9001 (client-asserted) · correlation id n8n-wf-refund-approval (client-asserted)",
		"Dispatch     not dispatched: no request left Talon",
		"request(s) with other arguments refused (operation_conflict)",
		"talon agents show refund-bot --effective",
		"\nLifecycle: VALID\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("audit verify --operation refund-T-900 is missing %q:\n%s", want, out)
		}
	}
	out = run("audit", "verify", "--operation", "refund-T-20")
	for _, want := range []string{
		"Outcome UNKNOWN — the request may have reached the destination (dispatch_response_lost)",
		"Dispatch     UNKNOWN · request written, no response observed",
		"Idempotency-Key " + downstreamKeys[0],
		"Next         Reconcile downstream:",
		"\nLifecycle: VALID\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("audit verify --operation refund-T-20 is missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(strings.ToLower(out), "denied") {
		t.Errorf("an UNKNOWN outcome must never read as denied:\n%s", out)
	}
	var fleetOut struct {
		Agents []struct {
			Name          string `json:"name"`
			Requests      int    `json:"requests"`
			Denied        int    `json:"denied"`
			DeniedActions int    `json:"denied_actions"`
		} `json:"agents"`
	}
	if err := json.Unmarshal([]byte(run("agents", "--json")), &fleetOut); err != nil {
		t.Fatal(err)
	}
	if len(fleetOut.Agents) != 1 || fleetOut.Agents[0].Name != "refund-bot" || fleetOut.Agents[0].Denied != 0 || fleetOut.Agents[0].DeniedActions != 1 {
		t.Fatalf("talon agents --json: 0 denied requests and 1 denied governed action, got %+v", fleetOut.Agents)
	}

	// The read-only Console reads the same records the same way.
	ui := startConsoleUI(t, dir, freePort(t), "--gateway-config", gwConfig)
	cc := newConsoleClient(t, ui.base)
	if st, body := cc.pair(ui.waitCodes(t, 1)[0]); st != http.StatusOK {
		t.Fatalf("pairing the console: %d %s", st, body)
	}
	get := func(path string, v any) string {
		t.Helper()
		st, body, _ := cc.do(http.MethodGet, path, "", nil)
		if st != http.StatusOK {
			t.Fatalf("GET %s: %d %s", path, st, body)
		}
		for _, value := range []string{"900.00", "950.00", "20.00", "TKT-77001", "TKT-77002"} {
			if strings.Contains(body, value) {
				t.Errorf("GET %s returns the argument value %q", path, value)
			}
		}
		if v != nil {
			if err := json.Unmarshal([]byte(body), v); err != nil {
				t.Fatalf("GET %s: %v", path, err)
			}
		}
		return body
	}
	investigate := func(op string) *console.EvidenceDetail {
		t.Helper()
		var sr console.SearchResults
		get("/console/v1/search?q="+op+"&tenant=acme", &sr)
		if len(sr.Evidence) != 1 {
			t.Fatalf("search %s in its tenant: %+v", op, sr)
		}
		var ev console.EvidenceDetail
		get("/console/v1/evidence/"+sr.Evidence[0].ID+"?tenant=acme", &ev)
		if ev.Operation == nil || ev.Operation.Investigation == nil {
			t.Fatalf("evidence of %s carries no operation: %+v", op, ev)
		}
		return &ev
	}
	// The Console shows the lines the CLI printed above, worded once.
	lines := func(inv *action.Investigation) map[string]string {
		out := map[string]string{}
		for _, l := range inv.Lines {
			out[l.Label] = l.Text
		}
		return out
	}
	denied := investigate("refund-T-900").Operation.Investigation
	dl := lines(denied)
	if denied.Outcome != "denied" || !strings.HasPrefix(dl["Decision"], "DENY by company rule refund-too-large") ||
		dl["Correlation"] != "session n8n-exec-9001 (client-asserted) · correlation id n8n-wf-refund-approval (client-asserted)" ||
		!strings.Contains(denied.Next.Text, "change company rule refund-too-large") {
		t.Errorf("console investigation of the denied refund: %+v", denied)
	}
	unknown := investigate("refund-T-20").Operation.Investigation
	ul := lines(unknown)
	if unknown.Outcome != "unknown" || !strings.HasPrefix(unknown.Next.Text, "Reconcile downstream") ||
		ul["Destination"] != "POST "+refunds.URL+" · Idempotency-Key "+downstreamKeys[0] {
		t.Errorf("console investigation of the UNKNOWN refund: %+v", unknown)
	}
	var other console.SearchResults
	get("/console/v1/search?q=refund-T-900&tenant=globex", &other)
	if len(other.Evidence) != 0 {
		t.Errorf("another tenant's search resolves the operation id: %+v", other)
	}
	var bySession console.SearchResults
	get("/console/v1/search?q=n8n-exec-9002&tenant=acme", &bySession)
	if len(bySession.Sessions) != 1 || bySession.Sessions[0].RecordCount != 4 {
		t.Errorf("the n8n execution finds the UNKNOWN operation's four records: %+v", bySession)
	}
	get("/console/v1/search?q=n8n-exec-9002&tenant=globex", &other)
	if len(other.Sessions) != 0 {
		t.Errorf("another tenant's search finds the execution: %+v", other)
	}
	var ov console.Overview
	get("/console/v1/overview?tenant=acme", &ov)
	if ov.Today.Denied != 0 || ov.Today.DeniedActions != 1 {
		t.Errorf("the Console's day: 0 denied requests and 1 denied governed action, got %+v", ov.Today)
	}
	if calls.Load() != 1 {
		t.Fatalf("investigating dispatched nothing more: refund-service calls %d", calls.Load())
	}
}
