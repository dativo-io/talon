//go:build e2e

package e2e

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestE2E_GatewayListenPrefix_UnsupportedValueRefusedAtLoad (#732): the
// server mounts the gateway at /v1/proxy only. A listen_prefix of /llm used
// to load and then fail every request; talon validate and talon serve now
// refuse the file and name the accepted value.
func TestE2E_GatewayListenPrefix_UnsupportedValueRefusedAtLoad(t *testing.T) {
	dir := t.TempDir()
	agent := "agent:\n  name: support\n  version: \"1.0.0\"\npolicies:\n  cost_limits:\n    daily: 10\n"
	gw := "gateway:\n  enabled: true\n  listen_prefix: \"/llm\"\n  providers:\n    openai:\n      enabled: true\n      secret_name: openai-api-key\n      base_url: https://api.openai.com\n"
	if err := os.WriteFile(filepath.Join(dir, "agent.talon.yaml"), []byte(agent), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "talon.config.yaml"), []byte(gw), 0o600); err != nil {
		t.Fatal(err)
	}
	const want = `listen_prefix "/llm" is not supported: the gateway is served at "/v1/proxy" only`

	_, stderr, code := RunTalon(t, dir, nil, "validate", "--file", "agent.talon.yaml")
	if code == 0 || !strings.Contains(stderr, want) {
		t.Fatalf("validate exited %d; want non-zero and %q in stderr:\n%s", code, want, stderr)
	}

	code, out := runServeExpectExit(t, dir, nil, 30*time.Second,
		"serve", "--port", fmt.Sprint(freePort(t)), "--gateway", "--gateway-config", filepath.Join(dir, "talon.config.yaml"))
	if code == 0 || !strings.Contains(out, want) {
		t.Fatalf("serve --gateway exited %d; want non-zero and %q:\n%s", code, want, out)
	}
}
