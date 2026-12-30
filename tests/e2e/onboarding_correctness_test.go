//go:build e2e

package e2e

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
)

// Two onboarding defects, each proven on the binary against local stand-ins
// that record what reached them (no provider key, no paid call):
//
//   - #763: `talon agents add` printed an address ending in /v1 for every
//     provider. The Anthropic SDK adds /v1/messages itself, so Talon asked the
//     provider for /v1/v1/messages.
//   - #764: `talon doctor` counted every use case against every provider key,
//     so a key limited to the use cases that may use the provider failed, and
//     the advice was to correct its ACL.

// standInProvider answers the two request shapes an SDK sends and records the
// path of every request it was asked for.
type standInProvider struct {
	name string
	srv  *httptest.Server
	mu   sync.Mutex
	// posts are the paths of the POST requests received, in order. Doctor's
	// reachability probe is a HEAD request and is not a model request.
	posts []string
}

func newStandInProvider(t *testing.T, name string) *standInProvider {
	t.Helper()
	p := &standInProvider{name: name}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusOK)
			return
		}
		_, _ = io.Copy(io.Discard, r.Body)
		p.mu.Lock()
		p.posts = append(p.posts, r.URL.Path)
		p.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/messages":
			_, _ = fmt.Fprintf(w, `{"id":"msg_1","type":"message","role":"assistant","model":"claude-sonnet-5-6","content":[{"type":"text","text":"%s answered"}],"stop_reason":"end_turn","usage":{"input_tokens":9,"output_tokens":3}}`, name)
		case "/v1/chat/completions":
			_, _ = fmt.Fprintf(w, `{"id":"chatcmpl-1","object":"chat.completion","model":"gpt-5.4-mini","choices":[{"index":0,"message":{"role":"assistant","content":"%s answered"},"finish_reason":"stop"}],"usage":{"prompt_tokens":9,"completion_tokens":3,"total_tokens":12}}`, name)
		default:
			// What a provider answers for a path it does not serve.
			w.WriteHeader(http.StatusNotFound)
			_, _ = fmt.Fprint(w, `{"type":"error","error":{"type":"not_found_error","message":"no such endpoint"}}`)
		}
	}))
	t.Cleanup(p.srv.Close)
	return p
}

func (p *standInProvider) received() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.posts...)
}

// correctnessPriceList writes a price list in which every named entry has a
// price under its own name: a copy of the shipped list under a revision of
// its own (#583), with each extra entry priced like the one it is a kind of.
func correctnessPriceList(t *testing.T, dir string, inherit map[string]string) {
	t.Helper()
	prices, err := os.ReadFile("../../pricing/models.yaml")
	if err != nil {
		t.Fatal(err)
	}
	list := regexp.MustCompile(`(?m)^revision: .*$`).ReplaceAllString(string(prices), `revision: "e2e-onboarding-correctness"`)
	for _, name := range sortedKeys(inherit) {
		list += fmt.Sprintf("  %s:\n    inherit: %s\n", name, inherit[name])
	}
	if err := os.MkdirAll(filepath.Join(dir, "pricing"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "pricing", "models.yaml"), []byte(list), 0o600); err != nil {
		t.Fatal(err)
	}
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	for i := range keys {
		for j := i + 1; j < len(keys); j++ {
			if keys[j] < keys[i] {
				keys[i], keys[j] = keys[j], keys[i]
			}
		}
	}
	return keys
}

// sdkRequest sends the request an SDK of the family sends when its base URL
// is base: the Anthropic SDK adds /v1/messages and sends the key as
// x-api-key; an OpenAI-compatible SDK adds /chat/completions and sends it as
// a bearer token.
func sdkRequest(t *testing.T, family, base, key string) int {
	t.Helper()
	var req *http.Request
	if family == "anthropic" {
		req, _ = http.NewRequest(http.MethodPost, base+"/v1/messages", strings.NewReader(`{"model":"claude-sonnet-5-6","max_tokens":16,"messages":[{"role":"user","content":"Say hello."}]}`))
		req.Header.Set("x-api-key", key)
		req.Header.Set("anthropic-version", "2023-06-01")
	} else {
		req, _ = http.NewRequest(http.MethodPost, base+"/chat/completions", strings.NewReader(`{"model":"gpt-5.4-mini","messages":[{"role":"user","content":"Say hello."}]}`))
		req.Header.Set("Authorization", "Bearer "+key)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s request to %s: %v", family, base, err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode
}

var baseURLLine = regexp.MustCompile(`(?m)^  Base URL  (<talon-url>\S+)   \(`)

// TestE2E_ConnectionRecipe_ReachesTheProviderEndpoint (#763): the addresses
// `talon agents add` prints are given to the SDK of each entry's family, and
// each stand-in is asked for the endpoint its API has.
func TestE2E_ConnectionRecipe_ReachesTheProviderEndpoint(t *testing.T) {
	// Four entries: one of each family under the conventional name, one of
	// each under a name of the operator's own.
	entries := []struct{ name, family, apiFamily, want string }{
		{"anthropic", "anthropic", "", "/v1/messages"},
		{"claude-eu", "anthropic", "anthropic", "/v1/messages"},
		{"my-llm", "openai", "", "/v1/chat/completions"},
		{"openai", "openai", "", "/v1/chat/completions"},
	}
	dir := t.TempDir()
	standIns := map[string]*standInProvider{}
	var providers strings.Builder
	for _, e := range entries {
		standIns[e.name] = newStandInProvider(t, e.name)
		fmt.Fprintf(&providers, "    %s:\n      enabled: true\n      secret_name: %q\n      base_url: %q\n", e.name, e.name+"-key", standIns[e.name].srv.URL)
		if e.apiFamily != "" {
			fmt.Fprintf(&providers, "      api_family: %s\n", e.apiFamily)
		}
	}
	cfg := "agents_dir: ./agents\ngateway:\n  enabled: true\n  providers:\n" + providers.String() +
		"  organization_policy:\n    defaults:\n      pii_action: warn\n      daily_cost: 50\n      monthly_cost: 500\n"
	if err := os.WriteFile(filepath.Join(dir, "talon.config.yaml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	correctnessPriceList(t, dir, map[string]string{"claude-eu": "anthropic", "my-llm": "openai"})
	cmd := talonCmd(t, dir)
	for _, e := range entries {
		cmd("secrets", "set", e.name+"-key", "provider-key-of-"+e.name)
	}

	out := cmd("agents", "add", "support-app", "--owner", "support-engineering", "--description", "Customer support assistant")
	key := useCaseKeyRe.FindString(out)
	if key == "" {
		t.Fatalf("agents add printed no key:\n%s", out)
	}
	printed := map[string]string{} // entry → the address printed for it
	for _, m := range baseURLLine.FindAllStringSubmatch(out, -1) {
		rest := strings.TrimPrefix(m[1], "<talon-url>/v1/proxy/")
		printed[strings.TrimSuffix(rest, "/v1")] = m[1]
	}
	want := map[string]string{
		"anthropic": "<talon-url>/v1/proxy/anthropic", "claude-eu": "<talon-url>/v1/proxy/claude-eu",
		"my-llm": "<talon-url>/v1/proxy/my-llm/v1", "openai": "<talon-url>/v1/proxy/openai/v1",
	}
	if fmt.Sprint(printed) != fmt.Sprint(want) {
		t.Fatalf("printed addresses:\n got %v\nwant %v\n%s", printed, want, out)
	}
	for _, line := range []string{
		"an OpenAI-compatible SDK for my-llm, openai (the address ends in /v1)",
		"the Anthropic SDK for anthropic, claude-eu (no /v1: it adds /v1/messages itself)",
	} {
		if !strings.Contains(out, line) {
			t.Fatalf("the block does not say which SDK takes which address (%q):\n%s", line, out)
		}
	}

	port := freePort(t)
	stop := startServe(t, dir, port)
	defer stop()
	talonURL := fmt.Sprintf("http://127.0.0.1:%d", port)

	for _, e := range entries {
		base := strings.Replace(printed[e.name], "<talon-url>", talonURL, 1)
		status := sdkRequest(t, e.family, base, key)
		got := standIns[e.name].received()
		t.Logf("%-10s %-9s SDK, base URL %-34s client=%d  stand-in asked for %v", e.name, e.family, printed[e.name], status, got)
		if status != http.StatusOK {
			t.Errorf("%s: HTTP %d with the printed address", e.name, status)
		}
		if len(got) != 1 || got[0] != e.want {
			t.Errorf("%s: the provider was asked for %v, want exactly one request for %s", e.name, got, e.want)
		}
	}
	// No request went to another entry's provider.
	for _, e := range entries {
		if n := len(standIns[e.name].received()); n != 1 {
			t.Errorf("%s received %d requests in all, want 1", e.name, n)
		}
	}

	// The address as it was printed before (#763), given to the Anthropic
	// SDK: the provider is asked for a path it does not serve.
	status := sdkRequest(t, "anthropic", talonURL+"/v1/proxy/claude-eu/v1", key)
	got := standIns["claude-eu"].received()
	t.Logf("claude-eu  anthropic SDK, base URL <talon-url>/v1/proxy/claude-eu/v1 (as printed before) client=%d  stand-in asked for %v", status, got[1:])
	if status == http.StatusOK {
		t.Errorf("the address ending in /v1 answered 200 to the Anthropic SDK")
	}
	if len(got) != 2 || got[1] != "/v1/v1/messages" {
		t.Errorf("with the address ending in /v1 the provider was asked for %v, want /v1/v1/messages", got[1:])
	}
}

// scopedFleetAgent writes one use case of the #764 fleet.
func scopedFleetAgent(t *testing.T, dir, tenant, allowed string) {
	t.Helper()
	name := "contract-review-" + tenant
	d := filepath.Join(dir, "agents", name)
	if err := os.MkdirAll(d, 0o700); err != nil {
		t.Fatal(err)
	}
	y := fmt.Sprintf("agent:\n  name: %s\n  version: 1.0.0\n  tenant_id: %s\n  key:\n    secret_name: %s-key\npolicies:\n  cost_limits:\n    daily: 10\n    monthly: 100\n  allowed_providers: %s\n", name, tenant, name, allowed)
	if err := os.WriteFile(filepath.Join(d, "agent.talon.yaml"), []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestE2E_Doctor_ProviderKeyLimitedToTheUseCasesThatMayUseIt (#764): three
// tenants, two entries of one provider. acme may use only anthropic-zdr,
// globex only anthropic-30d, initech both, and each provider key is limited
// to the tenants that may use its entry.
func TestE2E_Doctor_ProviderKeyLimitedToTheUseCasesThatMayUseIt(t *testing.T) {
	dir := t.TempDir()
	zdr, thirtyD := newStandInProvider(t, "zdr"), newStandInProvider(t, "30d")
	cfg := fmt.Sprintf(`agents_dir: ./agents
gateway:
  enabled: true
  providers:
    anthropic-zdr:
      enabled: true
      api_family: anthropic
      secret_name: "anthropic-zdr-key"
      base_url: %q
    anthropic-30d:
      enabled: true
      api_family: anthropic
      secret_name: "anthropic-30d-key"
      base_url: %q
  organization_policy:
    defaults:
      pii_action: warn
      daily_cost: 50
      monthly_cost: 500
`, zdr.srv.URL, thirtyD.srv.URL)
	if err := os.WriteFile(filepath.Join(dir, "talon.config.yaml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	correctnessPriceList(t, dir, map[string]string{"anthropic-zdr": "anthropic", "anthropic-30d": "anthropic"})
	scopedFleetAgent(t, dir, "acme", "[anthropic-zdr]")
	scopedFleetAgent(t, dir, "globex", "[anthropic-30d]")
	scopedFleetAgent(t, dir, "initech", "[anthropic-zdr, anthropic-30d]")
	cmd := talonCmd(t, dir)
	for _, tenant := range []string{"acme", "globex", "initech"} {
		cmd("secrets", "set", "contract-review-"+tenant+"-key", "talon-key-of-"+tenant, "--tenant", tenant, "--agent", "contract-review-"+tenant)
	}
	// Each provider key on stdin, limited to the tenants that need it.
	stdin := &onboarding{t: t, dir: dir, cfgPath: filepath.Join(dir, "talon.config.yaml")}
	limit := func(secret string, tenants ...string) {
		t.Helper()
		args := []string{"secrets", "set", secret}
		for _, tenant := range tenants {
			args = append(args, "--tenant", tenant)
		}
		if out, code := stdin.talonStdin("provider-key-of-"+secret, args...); code != 0 {
			t.Fatalf("secrets set %s: %s", secret, out)
		}
	}
	limit("anthropic-zdr-key", "acme", "initech")
	limit("anthropic-30d-key", "globex", "initech")

	secretsCheck := func(t *testing.T, provider string) (status, message, fix string) {
		t.Helper()
		r, raw := runDoctor(t, dir, nil)
		if strings.Contains(raw, "provider-key-of-") || strings.Contains(raw, "talon-key-of-") {
			t.Fatal("doctor printed a secret value")
		}
		status, message, fix, ok := r.check("gateway_secrets_" + provider)
		if !ok {
			t.Fatalf("doctor has no gateway_secrets_%s check", provider)
		}
		t.Logf("doctor gateway_secrets_%s: %s: %s", provider, status, message)
		return status, message, fix
	}
	// serve starts the gateway and returns how a tenant's use case asks an
	// entry, the way the Anthropic SDK does.
	serve := func(t *testing.T) (ask func(tenant, entry string) int, stop func()) {
		t.Helper()
		port := freePort(t)
		stop = startServe(t, dir, port)
		return func(tenant, entry string) int {
			return sdkRequest(t, "anthropic", fmt.Sprintf("http://127.0.0.1:%d/v1/proxy/%s", port, entry), "talon-key-of-"+tenant)
		}, stop
	}

	t.Run("keys limited to the use cases that may use each entry pass", func(t *testing.T) {
		for _, provider := range []string{"anthropic-zdr", "anthropic-30d"} {
			status, message, fix := secretsCheck(t, provider)
			if status != "pass" || fix != "" {
				t.Errorf("%s: %s %q → %q, want pass and no fix", provider, status, message, fix)
			}
			if !strings.Contains(message, "every use case that may use it (2)") {
				t.Errorf("%s: %q does not count the two use cases that may use it", provider, message)
			}
			if strings.Contains(message, "may not use this provider can read it") {
				t.Errorf("%s: %q: no use case outside the entry's list can read this key", provider, message)
			}
		}
		// The fleet works as configured: each use case reaches its entry.
		ask, stop := serve(t)
		defer stop()
		for _, c := range []struct{ tenant, entry string }{{"acme", "anthropic-zdr"}, {"globex", "anthropic-30d"}, {"initech", "anthropic-zdr"}, {"initech", "anthropic-30d"}} {
			if status := ask(c.tenant, c.entry); status != http.StatusOK {
				t.Errorf("%s via %s: HTTP %d, want 200", c.tenant, c.entry, status)
			}
		}
		if z, d := len(zdr.received()), len(thirtyD.received()); z != 2 || d != 2 {
			t.Errorf("workspaces received zdr=%d 30d=%d, want 2 and 2", z, d)
		}
	})

	// One wrong line in a use case file: acme may now use anthropic-30d.
	scopedFleetAgent(t, dir, "acme", "[anthropic-zdr, anthropic-30d]")

	t.Run("a use case that may use an entry and cannot read its key fails, and the limit holds", func(t *testing.T) {
		status, message, fix := secretsCheck(t, "anthropic-30d")
		if status != "fail" || !strings.Contains(message, "1 of 3 use case(s) that may use this provider: contract-review-acme") {
			t.Errorf("anthropic-30d: %s %q, want fail naming contract-review-acme as 1 of 3", status, message)
		}
		for _, name := range []string{"contract-review-globex", "contract-review-initech"} {
			if strings.Contains(message, name) {
				t.Errorf("anthropic-30d: %q names %s, which can read the key", message, name)
			}
		}
		if !strings.Contains(fix, "take the provider out of the use case's policies.allowed_providers") || !strings.Contains(fix, "add it to the stored secret's ACL") {
			t.Errorf("the fix names one of the two settings only: %q", fix)
		}
		if strings.Contains(fix, "talon secrets set") {
			t.Errorf("the fix advises setting a secret that exists: %q", fix)
		}
		if status, _, _ := secretsCheck(t, "anthropic-zdr"); status != "pass" {
			t.Errorf("anthropic-zdr is unaffected, got %s", status)
		}

		// The limited key is what stops the request the wrong line allows:
		// the 30-day workspace receives nothing.
		ask, stop := serve(t)
		defer stop()
		before := len(thirtyD.received())
		code := ask("acme", "anthropic-30d")
		after := len(thirtyD.received())
		t.Logf("key limited:  acme via anthropic-30d: HTTP %d, 30d workspace +%d", code, after-before)
		if code == http.StatusOK || after != before {
			t.Errorf("acme via anthropic-30d with the limited key: HTTP %d, 30d workspace +%d; want a refusal and no request", code, after-before)
		}
		if code := ask("globex", "anthropic-30d"); code != http.StatusOK {
			t.Errorf("globex via anthropic-30d: HTTP %d, want 200: its access is unchanged", code)
		}
	})

	t.Run("control: with the key open to every tenant the same request reaches the workspace", func(t *testing.T) {
		// What doctor's earlier advice led to: the key without its limit.
		limit("anthropic-30d-key")
		status, message, _ := secretsCheck(t, "anthropic-30d")
		if status != "pass" || !strings.Contains(message, "every use case that may use it (3)") {
			t.Errorf("anthropic-30d: %s %q, want pass for 3", status, message)
		}
		ask, stop := serve(t)
		defer stop()
		before := len(thirtyD.received())
		code := ask("acme", "anthropic-30d")
		after := len(thirtyD.received())
		t.Logf("key open:     acme via anthropic-30d: HTTP %d, 30d workspace +%d", code, after-before)
		if code != http.StatusOK || after != before+1 {
			t.Errorf("acme via anthropic-30d with the open key: HTTP %d, 30d workspace +%d; want 200 and one request", code, after-before)
		}
	})

	t.Run("a key open to every tenant passes and says who else can read it", func(t *testing.T) {
		// The wrong line is corrected; the key is still open.
		scopedFleetAgent(t, dir, "acme", "[anthropic-zdr]")
		status, message, fix := secretsCheck(t, "anthropic-30d")
		if status != "pass" || fix != "" {
			t.Errorf("anthropic-30d: %s %q → %q, want pass and no fix", status, message, fix)
		}
		if !strings.Contains(message, "1 use case that may not use this provider can read it too: contract-review-acme") {
			t.Errorf("anthropic-30d: %q does not say that contract-review-acme can read the key", message)
		}
	})
}
