//go:build e2e

package e2e

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestE2E_AdminAPIWithoutAdminKeyIsClosed: `talon serve --gateway` without
// TALON_ADMIN_KEY, with one AI use case that has a key. The administrative
// routes that read the policies and switch a tenant's lockdown refuse every
// request, also one that claims to come from this machine and one with the
// use case's key. No lockdown is recorded, and the use case's request through
// the gateway is answered as before.
func TestE2E_AdminAPIWithoutAdminKeyIsClosed(t *testing.T) {
	t.Setenv("TALON_ADMIN_KEY", "") // whatever the shell of the test run has
	const agent = "support"
	key := "talon_uc_" + strings.Repeat("7", 48)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl_e2e","object":"chat.completion","model":"gpt-4o-mini","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":100,"completion_tokens":50,"total_tokens":150}}`))
	}))
	defer upstream.Close()
	dir := t.TempDir()
	if _, stderr, code := RunTalon(t, dir, nil, "init", "--scaffold", "--name", agent); code != 0 {
		t.Fatalf("talon init: %d\n%s", code, stderr)
	}
	cfgPath := filepath.Join(dir, "talon.config.yaml")
	cfg, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	gatewayBlock := fmt.Sprintf("\ngateway:\n  enabled: true\n  listen_prefix: \"/v1/proxy\"\n  providers:\n    openai:\n      enabled: true\n      secret_name: \"openai-api-key\"\n      base_url: %q\n", upstream.URL)
	if err := os.WriteFile(cfgPath, append(cfg, []byte(gatewayBlock)...), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{"openai-api-key": "sk-fake-e2e-provider-key", agent + "-talon-key": key} {
		if _, stderr, code := RunTalon(t, dir, nil, "secrets", "set", name, value); code != 0 {
			t.Fatalf("secrets set %s: %d\n%s", name, code, stderr)
		}
	}
	port := freePort(t)
	base := fmt.Sprintf("http://127.0.0.1:%d", port)
	stop := startConsoleServe(t, dir, port, nil)
	defer stop()

	callers := []struct {
		name    string
		headers map[string]string
	}{
		{"no credential", nil},
		{"X-Real-IP: 127.0.0.1", map[string]string{"X-Real-IP": "127.0.0.1"}},
		{"X-Forwarded-For: 127.0.0.1", map[string]string{"X-Forwarded-For": "127.0.0.1"}},
		{"the use case's key", map[string]string{"Authorization": "Bearer " + key}},
		{"a guessed admin key", map[string]string{"X-Talon-Admin-Key": strings.Repeat("1", 64)}},
	}
	for _, route := range []struct{ method, path string }{
		{http.MethodGet, "/v1/policies"},
		{http.MethodGet, "/v1/overrides"},
		{http.MethodPost, "/v1/overrides/default/lockdown"},
		{http.MethodGet, "/v1/overrides/default"},
		{http.MethodDelete, "/v1/overrides/default/lockdown"},
	} {
		for _, caller := range callers {
			req, err := http.NewRequest(route.method, base+route.path, strings.NewReader("{}"))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			for name, value := range caller.headers {
				req.Header.Set(name, value)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("%s %s: %v", route.method, route.path, err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized {
				t.Errorf("%s %s (%s): HTTP %d, want 401", route.method, route.path, caller.name, resp.StatusCode)
				continue
			}
			if !strings.Contains(string(body), `"error":"unauthorized"`) || !strings.Contains(string(body), "TALON_ADMIN_KEY") {
				t.Errorf("%s %s (%s): the refusal must have the code unauthorized and name TALON_ADMIN_KEY, got %s", route.method, route.path, caller.name, body)
			}
		}
	}

	// The use case is served as before, so the tenant was not locked down.
	if st := chatThroughGateway(t, base, key, ""); st != http.StatusOK {
		t.Fatalf("the use case's request through the gateway: HTTP %d, want 200", st)
	}
	// A lockdown, and its end, are recorded as operator events. None is there.
	out, stderr, code := RunTalon(t, dir, nil, "audit", "list", "--json", "--limit", "50")
	if code != 0 {
		t.Fatalf("audit list: %d\n%s", code, stderr)
	}
	if strings.Contains(out, "control_plane") || strings.Contains(out, "tenant_lockdown") || strings.Contains(out, "tenant_unlock") {
		t.Errorf("an operator event was recorded although every request was refused:\n%s", out)
	}
	if !strings.Contains(out, agent) {
		t.Errorf("the record of the use case's request is missing, so the list above proves nothing:\n%s", out)
	}
}
