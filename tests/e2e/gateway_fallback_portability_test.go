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
)

// fallbackStandIn is a counting OpenAI-compatible endpoint with a fault switch.
// It refuses a request without the provider key, so a call it answers proves
// that the entry had a usable credential.
type fallbackStandIn struct {
	name   string
	vector string // the embedding it answers with: [a,b]
	// fault: 0 answers, a status answers that error, -1 drops the connection.
	fault atomic.Int64
	srv   *httptest.Server

	mu   sync.Mutex
	seen []fallbackCall
}

type fallbackCall struct{ path, model string }

func newFallbackStandIn(t *testing.T, name, key, vector string) *fallbackStandIn {
	t.Helper()
	s := &fallbackStandIn{name: name, vector: vector}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body struct {
			Model string `json:"model"`
		}
		_ = json.Unmarshal(raw, &body)
		s.mu.Lock()
		s.seen = append(s.seen, fallbackCall{path: r.URL.Path, model: body.Model})
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("Authorization") != "Bearer "+key {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = fmt.Fprintf(w, `{"error":{"message":"%s: no provider key","type":"invalid_request_error"}}`, name)
			return
		}
		switch fault := int(s.fault.Load()); {
		case fault < 0:
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_ = conn.Close()
			}
			return
		case fault > 0:
			w.WriteHeader(fault)
			_, _ = fmt.Fprintf(w, `{"error":{"message":"%s answered %d","type":"server_error"}}`, name, fault)
			return
		}
		switch r.URL.Path {
		case "/v1/embeddings":
			_, _ = fmt.Fprintf(w, `{"object":"list","data":[{"object":"embedding","index":0,"embedding":%s}],"model":%q,"usage":{"prompt_tokens":4,"total_tokens":4}}`, s.vector, body.Model)
		case "/v1/chat/completions":
			_, _ = fmt.Fprintf(w, `{"id":"c1","object":"chat.completion","model":%q,"choices":[{"index":0,"message":{"role":"assistant","content":%q},"finish_reason":"stop"}],"usage":{"prompt_tokens":11,"completion_tokens":3}}`, body.Model, name)
		case "/v1/responses":
			_, _ = fmt.Fprintf(w, `{"id":"resp_standin","object":"response","status":"completed","model":%q,"output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":%q}]}],"usage":{"input_tokens":11,"output_tokens":3,"total_tokens":14}}`, body.Model, name)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = fmt.Fprintf(w, `{"error":{"message":"%s: no such route","type":"invalid_request_error"}}`, name)
		}
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *fallbackStandIn) calls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.seen)
}

func (s *fallbackStandIn) last() fallbackCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.seen) == 0 {
		return fallbackCall{}
	}
	return s.seen[len(s.seen)-1]
}

// TestE2E_GatewayFallbackPortability (#778): a transient failure of the entry
// that was asked must not move an embeddings request, or a request that
// refers to state that entry holds, to another entry of the fallback chain;
// a self-contained chat request under the same fault still recovers there.
//
// One real binary on the bundled price table, which prices every entry and
// model used here. Each entry is its own counting stand-in that demands the
// provider key, and the chat control reaches the backup through the same
// chain: what stops the unsafe request is the portability rule, not a price,
// a credential or a dead backup. What moved is read from what each stand-in
// received and from the signed records.
func TestE2E_GatewayFallbackPortability(t *testing.T) {
	const providerKey = "mock-provider-key-e2e"
	const primaryVector, backupVector = "[0.125,0.25]", "[0.5,0.75]"
	// openai falls back to ollama with a model override; azure-openai falls
	// back to local-llama and keeps the model that was asked.
	primary := newFallbackStandIn(t, "primary", providerKey, primaryVector)
	backup := newFallbackStandIn(t, "backup", providerKey, backupVector)
	plainPrimary := newFallbackStandIn(t, "plain-primary", providerKey, primaryVector)
	plainBackup := newFallbackStandIn(t, "plain-backup", providerKey, backupVector)

	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "agents"), 0o700); err != nil {
		t.Fatal(err)
	}
	// No retry block: same-entry retries are off, so every primary arrival is
	// one client request.
	cfg := fmt.Sprintf(`agents_dir: ./agents
gateway:
  enabled: true
  providers:
    openai:
      enabled: true
      secret_name: "provider-key"
      base_url: %q
      fallback:
        - provider: ollama
          model: nomic-embed-text
    ollama: {enabled: true, secret_name: "provider-key", base_url: %q}
    azure-openai:
      enabled: true
      secret_name: "provider-key"
      base_url: %q
      fallback:
        - provider: local-llama
    local-llama: {enabled: true, secret_name: "provider-key", base_url: %q}
  organization_policy:
    defaults:
      pii_action: warn
      daily_cost: 50
      monthly_cost: 500
`, primary.srv.URL, backup.srv.URL, plainPrimary.srv.URL, plainBackup.srv.URL)
	if err := os.WriteFile(filepath.Join(dir, "talon.config.yaml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := talonCmd(t, dir)
	cmd("secrets", "set", "provider-key", providerKey)
	const uc = "uc-portability"
	m := regexp.MustCompile(`Application key[^\n]*\n\s*(talon_uc_\S+)`).FindStringSubmatch(
		cmd("agents", "add", uc, "--owner", "qa", "--description", "fallback portability"))
	if m == nil {
		t.Fatal("agents add printed no key")
	}
	key := m[1]

	port := freePort(t)
	stop := startServe(t, dir, port)
	defer stop()

	type answer struct {
		status      int
		body        string
		correlation string
		model       string
		vector      string
	}
	post := func(entry, path, body string) answer {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d/v1/proxy/%s%s", port, entry, path), strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST %s%s: %v", entry, path, err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		a := answer{status: resp.StatusCode, body: string(raw), correlation: strings.TrimPrefix(resp.Header.Get("X-Talon-Session-ID"), "sess_")}
		var parsed struct {
			Model string `json:"model"`
			Data  []struct {
				Embedding json.RawMessage `json:"embedding"`
			} `json:"data"`
		}
		if json.Unmarshal(raw, &parsed) == nil {
			a.model = parsed.Model
			if len(parsed.Data) == 1 {
				a.vector = string(parsed.Data[0].Embedding)
			}
		}
		return a
	}

	type skipped struct {
		Provider      string `json:"provider"`
		Model         string `json:"model"`
		ChainPosition int    `json:"chain_position"`
		Filter        string `json:"filter"`
		Reason        string `json:"reason"`
	}
	type record struct {
		Verification struct {
			State string `json:"state"`
		} `json:"verification"`
		Record struct {
			Status        string `json:"status"`
			FailureReason string `json:"failure_reason"`
			Execution     struct {
				Cost float64 `json:"cost"`
			} `json:"execution"`
			RoutingDecision struct {
				SelectedProvider string `json:"selected_provider"`
			} `json:"routing_decision"`
			Failover *struct {
				Role              string    `json:"role"`
				Provider          string    `json:"provider"`
				FailedAttemptIDs  []string  `json:"failed_attempt_ids"`
				SkippedCandidates []skipped `json:"skipped_candidates"`
			} `json:"failover"`
		} `json:"record"`
	}
	// trail returns the request record of one correlation id and the entries
	// its failed-attempt records name.
	trail := func(correlation string) (request record, attempted []string) {
		t.Helper()
		var rows []struct {
			ID             string `json:"id"`
			CorrelationID  string `json:"correlation_id"`
			InvocationType string `json:"invocation_type"`
		}
		if err := json.Unmarshal([]byte(cmd("audit", "list", "--agent", uc, "--json", "--limit", "500")), &rows); err != nil {
			t.Fatalf("audit list: %v", err)
		}
		found := false
		for _, r := range rows {
			if r.CorrelationID != correlation {
				continue
			}
			var rec record
			if err := json.Unmarshal([]byte(cmd("audit", "show", r.ID, "--json")), &rec); err != nil {
				t.Fatalf("audit show %s: %v", r.ID, err)
			}
			if rec.Verification.State != "valid" {
				t.Errorf("record %s does not verify (%s)", r.ID, rec.Verification.State)
			}
			switch r.InvocationType {
			case "gateway":
				request, found = rec, true
			case "gateway_failover_attempt":
				if rec.Record.Failover != nil {
					attempted = append(attempted, rec.Record.Failover.Provider)
				}
			}
		}
		if !found {
			t.Fatalf("no request record for %s", correlation)
		}
		return request, attempted
	}
	verdict := func(correlation string) string {
		t.Helper()
		out, stderr, _ := RunTalon(t, dir, nil, "audit", "verify", "--failover", correlation)
		return out + stderr
	}

	const embeddings = `{"model":"text-embedding-3-small","input":"synthetic fixture sentence for the index"}`
	const chat = `{"model":"gpt-4o-mini","messages":[{"role":"user","content":"Say hello."}]}`

	// pinned sends a request that must stay on the entry that was asked while
	// that entry fails, and holds every account of it to that: the client,
	// both stand-ins, the signed records and the verifier.
	pinned := func(t *testing.T, name string, front, back *fallbackStandIn, entry, backupEntry, backupModel, path, body string, fault, wantStatus int, wantReason string) {
		t.Helper()
		frontBefore, backBefore := front.calls(), back.calls()
		front.fault.Store(int64(fault))
		got := post(entry, path, body)
		front.fault.Store(0)
		t.Logf("%-58s fault=%-4d client=%d primary+%d backup+%d", name, fault, got.status, front.calls()-frontBefore, back.calls()-backBefore)
		if got.status != wantStatus {
			t.Errorf("%s: client got HTTP %d, want %d: %s", name, got.status, wantStatus, got.body)
		}
		if fault > 0 && !strings.Contains(got.body, front.name+" answered") {
			t.Errorf("%s: the client did not get the answer of the entry it asked: %s", name, got.body)
		}
		if front.calls() != frontBefore+1 || back.calls() != backBefore {
			t.Errorf("%s: primary %d -> %d, backup %d -> %d; want one primary arrival and no backup arrival", name, frontBefore, front.calls(), backBefore, back.calls())
		}
		rec, attempted := trail(got.correlation)
		fo := rec.Record.Failover
		if fo == nil || fo.Role != "fail_closed" || rec.Record.Status != "failed" || rec.Record.FailureReason != "no_valid_fallback_candidate" {
			t.Errorf("%s: request record is not the fail-closed outcome: %+v", name, rec.Record)
			return
		}
		if len(attempted) != 1 || attempted[0] != entry || len(fo.FailedAttemptIDs) != 1 {
			t.Errorf("%s: failed attempts %v (linked %v), want the one on %s", name, attempted, fo.FailedAttemptIDs, entry)
		}
		want := skipped{Provider: backupEntry, Model: backupModel, ChainPosition: 1, Filter: "portability", Reason: wantReason}
		if len(fo.SkippedCandidates) != 1 || fo.SkippedCandidates[0] != want {
			t.Errorf("%s: skipped candidates %+v, want %+v", name, fo.SkippedCandidates, want)
		}
		if rec.Record.RoutingDecision.SelectedProvider == backupEntry {
			t.Errorf("%s: the record selects the backup", name)
		}
		// An error status bills nothing; a connection that broke off may have
		// been processed, and that charge is the failed attempt's own.
		if rec.Record.Execution.Cost != 0 {
			t.Errorf("%s: the request record carries a cost of %v", name, rec.Record.Execution.Cost)
		}
		if out := verdict(got.correlation); !strings.Contains(out, "verdict=valid_fail_closed") {
			t.Errorf("%s: audit verify --failover: %s", name, out)
		}
	}
	// moves sends a self-contained request while the entry that was asked
	// fails: the same chain must deliver it to the backup.
	moves := func(t *testing.T, name string, front, back *fallbackStandIn, entry, backupEntry, backupModel, path, body string, fault int) {
		t.Helper()
		frontBefore, backBefore := front.calls(), back.calls()
		front.fault.Store(int64(fault))
		got := post(entry, path, body)
		front.fault.Store(0)
		t.Logf("%-58s fault=%-4d client=%d primary+%d backup+%d", name, fault, got.status, front.calls()-frontBefore, back.calls()-backBefore)
		if got.status != http.StatusOK || !strings.Contains(got.body, back.name) {
			t.Errorf("%s: client got HTTP %d, want the backup's answer: %s", name, got.status, got.body)
		}
		if front.calls() != frontBefore+1 || back.calls() != backBefore+1 || back.last() != (fallbackCall{path: path, model: backupModel}) {
			t.Errorf("%s: primary %d -> %d, backup %d -> %d, backup received %+v", name, frontBefore, front.calls(), backBefore, back.calls(), back.last())
		}
		rec, _ := trail(got.correlation)
		if fo := rec.Record.Failover; fo == nil || fo.Role != "fallback_decision" || rec.Record.RoutingDecision.SelectedProvider != backupEntry {
			t.Errorf("%s: request record is not a fallback to %s: %+v", name, backupEntry, rec.Record)
		}
		if out := verdict(got.correlation); !strings.Contains(out, "verdict=valid_fallback") {
			t.Errorf("%s: audit verify --failover: %s", name, out)
		}
	}

	const (
		operationPinned = "operation_not_portable: only chat completions, completions, responses and messages requests move to a fallback entry; embeddings and every other operation stay on the entry that was asked"
		previousPinned  = "provider_state_referenced: the request continues a previous response that the entry that was asked holds"
		filePinned      = "provider_state_referenced: the request refers to an uploaded file that the entry that was asked holds"
	)

	// The reproduction of #778: one index, three embeddings requests, the
	// middle one meets a rate limit. Every vector must come from the entry
	// that was asked.
	for _, tc := range []struct {
		name        string
		entry       string
		front, back *fallbackStandIn
		backupEntry string
		backupModel string
	}{
		{name: "embeddings, model override", entry: "openai", front: primary, back: backup, backupEntry: "ollama", backupModel: "nomic-embed-text"},
		{name: "embeddings, no model override", entry: "azure-openai", front: plainPrimary, back: plainBackup, backupEntry: "local-llama", backupModel: "text-embedding-3-small"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			frontBefore, backBefore := tc.front.calls(), tc.back.calls()
			t.Logf("request  primary  client  returned model            vector          primary calls  backup calls")
			var middle answer
			for i, fault := range []int{0, http.StatusTooManyRequests, 0} {
				tc.front.fault.Store(int64(fault))
				got := post(tc.entry, "/v1/embeddings", embeddings)
				tc.front.fault.Store(0)
				primaryStatus := http.StatusOK
				if fault != 0 {
					primaryStatus = fault
				}
				t.Logf("%-8d %-8d %-7d %-25s %-15s %-14d %d", i+1, primaryStatus, got.status, got.model, got.vector, tc.front.calls()-frontBefore, tc.back.calls()-backBefore)
				if got.status != primaryStatus {
					t.Errorf("request %d: client got HTTP %d, want the primary's %d", i+1, got.status, primaryStatus)
				}
				if got.status == http.StatusOK && (got.model != "text-embedding-3-small" || got.vector != primaryVector) {
					t.Errorf("request %d: vector %s of model %q is not the primary's", i+1, got.vector, got.model)
				}
				if i == 1 {
					middle = got
				}
			}
			if p, b := tc.front.calls()-frontBefore, tc.back.calls()-backBefore; p != 3 || b != 0 {
				t.Errorf("primary arrivals %d, backup arrivals %d; want 3 and 0", p, b)
			}
			rec, attempted := trail(middle.correlation)
			fo := rec.Record.Failover
			want := skipped{Provider: tc.backupEntry, Model: tc.backupModel, ChainPosition: 1, Filter: "portability", Reason: operationPinned}
			if fo == nil || fo.Role != "fail_closed" || len(fo.SkippedCandidates) != 1 || fo.SkippedCandidates[0] != want {
				t.Errorf("signed record of the rate-limited request: %+v, want fail_closed with %+v", fo, want)
			}
			if len(attempted) != 1 || attempted[0] != tc.entry {
				t.Errorf("failed attempts %v, want the one on %s", attempted, tc.entry)
			}
			if out := verdict(middle.correlation); !strings.Contains(out, "verdict=valid_fail_closed") {
				t.Errorf("audit verify --failover: %s", out)
			}
		})
	}

	t.Run("pinned requests", func(t *testing.T) {
		const previous = `{"model":"gpt-4o-mini","previous_response_id":"resp_synthetic_0001","input":"And the next step?"}`
		const uploaded = `{"model":"gpt-4o-mini","input":[{"role":"user","content":[{"type":"input_text","text":"Summarize the attached report."},{"type":"input_file","file_id":"file-synthetic-0001"}]}]}`
		for _, fault := range []int{http.StatusTooManyRequests, http.StatusServiceUnavailable, -1} {
			status := fault
			if fault < 0 {
				status = http.StatusBadGateway // no provider answer: the gateway's own envelope
			}
			pinned(t, "embeddings, model override", primary, backup, "openai", "ollama", "nomic-embed-text", "/v1/embeddings", embeddings, fault, status, operationPinned)
			pinned(t, "embeddings, no model override", plainPrimary, plainBackup, "azure-openai", "local-llama", "text-embedding-3-small", "/v1/embeddings", embeddings, fault, status, operationPinned)
			pinned(t, "responses with previous_response_id, no override", plainPrimary, plainBackup, "azure-openai", "local-llama", "gpt-4o-mini", "/v1/responses", previous, fault, status, previousPinned)
			pinned(t, "responses with an uploaded file, no override", plainPrimary, plainBackup, "azure-openai", "local-llama", "gpt-4o-mini", "/v1/responses", uploaded, fault, status, filePinned)
			pinned(t, "responses with previous_response_id, model override", primary, backup, "openai", "ollama", "nomic-embed-text", "/v1/responses", previous, fault, status, previousPinned)
		}
		// A backup that would answer 404 is never asked, so its answer cannot
		// take the place of the primary's 429.
		backup.fault.Store(http.StatusNotFound)
		pinned(t, "embeddings, backup would answer 404", primary, backup, "openai", "ollama", "nomic-embed-text", "/v1/embeddings", embeddings, http.StatusTooManyRequests, http.StatusTooManyRequests, operationPinned)
		backup.fault.Store(0)
	})

	t.Run("self-contained requests still recover", func(t *testing.T) {
		const selfContained = `{"model":"gpt-4o-mini","input":[{"role":"user","content":[{"type":"input_text","text":"The tool takes a file_id; previous_response_id is a field name."}]}]}`
		for _, fault := range []int{http.StatusTooManyRequests, http.StatusServiceUnavailable, -1} {
			moves(t, "chat, model override", primary, backup, "openai", "ollama", "nomic-embed-text", "/v1/chat/completions", chat, fault)
			moves(t, "chat, no model override", plainPrimary, plainBackup, "azure-openai", "local-llama", "gpt-4o-mini", "/v1/chat/completions", chat, fault)
			moves(t, "responses that names no stored object", plainPrimary, plainBackup, "azure-openai", "local-llama", "gpt-4o-mini", "/v1/responses", selfContained, fault)
		}
	})

	// Every record of the run verifies from a signed export, and every
	// failover chain holds under the verifier.
	export := filepath.Join(dir, "evidence.json")
	cmd("audit", "export", "--format", "signed-json", "--output", export)
	verify := cmd("audit", "verify", "--file", export)
	total := regexp.MustCompile(`Total records: (\d+)`).FindStringSubmatch(verify)
	valid := regexp.MustCompile(`Valid records: (\d+)`).FindStringSubmatch(verify)
	if total == nil || valid == nil || total[1] != valid[1] || total[1] == "0" {
		t.Errorf("signed export does not verify:\n%s", verify)
	}
	if out := cmd("audit", "verify", "--failover"); !regexp.MustCompile(`Failover chains checked: [1-9]\d*, failed: 0`).MatchString(out) {
		t.Errorf("audit verify --failover over the store:\n%s", out)
	}
}
