package cmd

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/gateway"
	"github.com/dativo-io/talon/internal/testutil/acme"
)

// PR #526 review P2: the offline commands resolve the company action policy
// exactly as serve does — absent file: none; present but invalid: an error,
// never "validated without it".
func TestOfflineServeContext_CompanyPolicyResolution(t *testing.T) {
	t.Run("absent gateway config → no company policy, no error", func(t *testing.T) {
		t.Setenv("TALON_GATEWAY_CONFIG", filepath.Join(t.TempDir(), "missing.yaml"))
		osc, err := offlineServeContextFromGateway()
		require.NoError(t, err)
		require.Nil(t, osc.Company)
	})
	t.Run("valid company policy → compiled into the offline context", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "talon.config.yaml")
		require.NoError(t, os.WriteFile(p, []byte(acme.CompanyPolicyYAML(1)), 0o600))
		t.Setenv("TALON_GATEWAY_CONFIG", p)
		osc, err := offlineServeContextFromGateway()
		require.NoError(t, err)
		require.NotNil(t, osc.Company)
		require.Equal(t, []string{acme.DeleteAction}, osc.Company.ForbiddenActions)
		require.Contains(t, osc.Company.Rules, acme.CompanyRuleID)
	})
	t.Run("present but invalid → error naming the file (fail closed)", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "talon.config.yaml")
		require.NoError(t, os.WriteFile(p, []byte(acme.CompanyPolicyYAMLMalformed), 0o600))
		t.Setenv("TALON_GATEWAY_CONFIG", p)
		_, err := offlineServeContextFromGateway()
		require.Error(t, err)
		require.Contains(t, err.Error(), p)
		require.Contains(t, err.Error(), "present but invalid")
	})
	t.Run("talon validate exits non-zero on a present but invalid company policy", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "talon.config.yaml")
		require.NoError(t, os.WriteFile(p, []byte(acme.CompanyPolicyYAMLMalformed), 0o600))
		agentPath := filepath.Join(dir, "agent.talon.yaml")
		require.NoError(t, os.WriteFile(agentPath, []byte(acme.AgentYAML(acme.Support, "http://127.0.0.1:1")), 0o600))
		t.Setenv("TALON_GATEWAY_CONFIG", p)
		t.Setenv("TALON_DATA_DIR", dir)
		validateFile, validateDir = agentPath, ""
		rootCmd.SetArgs([]string{"validate", "-f", agentPath})
		err := rootCmd.Execute()
		require.Error(t, err)
		require.Contains(t, err.Error(), "present but invalid")
	})
}

// #715: talon serve warns once at start when the gateway config it reads
// sets response_scanning or network_interception, in gateway and native
// mode alike (both read the file once, here), and starts exactly as before:
// the same company policy, path and digest, no error. The offline context
// (talon validate) carries the same warning.
func TestServeOrganizationPolicy_WarnsUnenforcedGatewayKeys(t *testing.T) {
	const gw = "gateway:\n  enabled: true\n  providers:\n    openai:\n      enabled: true\n      secret_name: openai-api-key\n      base_url: https://api.openai.com\n"
	const keys = "  response_scanning:\n    enabled: false\n  network_interception:\n    enabled: false\n"
	warnings := func(t *testing.T) func() int {
		var buf bytes.Buffer
		prev := log.Logger
		log.Logger = zerolog.New(&buf)
		t.Cleanup(func() { log.Logger = prev })
		return func() int { return strings.Count(buf.String(), "accepted and has no effect") }
	}
	for _, withKeys := range []bool{false, true} {
		want := 0
		body := gw
		if withKeys {
			want, body = 1, gw+keys
		}
		p := filepath.Join(t.TempDir(), "talon.config.yaml")
		require.NoError(t, os.WriteFile(p, []byte(body), 0o600))
		preloaded, digest, err := gateway.LoadGatewayConfigWithDigest(p)
		require.NoError(t, err)

		t.Run(fmt.Sprintf("gateway mode, keys=%v", withKeys), func(t *testing.T) {
			count := warnings(t)
			org, err := serveOrganizationPolicy(true, false, p, preloaded, digest)
			require.NoError(t, err)
			require.NotNil(t, org.Policy)
			require.Equal(t, digest, org.Digest)
			require.Equal(t, want, count())
		})
		t.Run(fmt.Sprintf("native mode, keys=%v", withKeys), func(t *testing.T) {
			t.Setenv("TALON_GATEWAY_CONFIG", "")
			count := warnings(t)
			org, err := serveOrganizationPolicy(false, false, p, nil, "")
			require.NoError(t, err)
			require.NotNil(t, org.Policy)
			require.Equal(t, digest, org.Digest)
			require.Equal(t, want, count())
		})
		t.Run(fmt.Sprintf("offline context, keys=%v", withKeys), func(t *testing.T) {
			t.Setenv("TALON_GATEWAY_CONFIG", p)
			osc, err := offlineServeContextFromGateway()
			require.NoError(t, err)
			require.Equal(t, p, osc.Path)
			if withKeys {
				require.NotNil(t, osc.Unenforced)
				require.Equal(t, []string{"gateway.response_scanning", "gateway.network_interception"}, osc.Unenforced.Keys)
			} else {
				require.Nil(t, osc.Unenforced)
			}
		})
	}
}
