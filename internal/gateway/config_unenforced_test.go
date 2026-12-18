package gateway

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// #715: response_scanning and network_interception load as before and are
// reported by the key's presence, whatever its value: nothing reads either
// block, so `enabled: false` is as inert as `enabled: true`.
func TestLoadGatewayConfig_UnenforcedKeysByPresence(t *testing.T) {
	const base = `
gateway:
  enabled: true
  providers:
    openai:
      enabled: true
      secret_name: "openai-api-key"
      base_url: "https://api.openai.com"
`
	const interception = `  network_interception:
    enabled: true
    intercept_hosts:
      - original: "api.openai.com"
        provider: "openai"
    tls:
      cert_dir: "/does/not/exist"
`
	tests := []struct {
		name string
		yaml string
		want []string
	}{
		{"neither key", base, nil},
		{"response_scanning enabled", base + "  response_scanning:\n    enabled: true\n", []string{"gateway.response_scanning"}},
		{"response_scanning disabled still warns", base + "  response_scanning:\n    enabled: false\n", []string{"gateway.response_scanning"}},
		{"response_scanning empty", base + "  response_scanning: {}\n", []string{"gateway.response_scanning"}},
		{"network_interception", base + interception, []string{"gateway.network_interception"}},
		{"network_interception disabled still warns", base + "  network_interception:\n    enabled: false\n", []string{"gateway.network_interception"}},
		{"both keys", base + interception + "  response_scanning:\n    enabled: true\n", []string{"gateway.response_scanning", "gateway.network_interception"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := LoadGatewayConfig(writeConfig(t, tt.yaml))
			require.NoError(t, err, "the keys keep loading")
			u := cfg.Unenforced()
			if tt.want == nil {
				assert.Nil(t, u)
				return
			}
			require.NotNil(t, u)
			assert.Equal(t, tt.want, u.Keys)
			msg := u.String()
			assert.Contains(t, msg, "accepted and has no effect (deprecated)")
			assert.Contains(t, msg, "LIMITATIONS.md §6")
			for _, k := range tt.want {
				switch k {
				case "gateway.response_scanning":
					assert.Contains(t, msg, "gateway.organization_policy.defaults.response_pii_action")
				case "gateway.network_interception":
					assert.Contains(t, msg, "configured with Talon's URL")
				}
			}
		})
	}
}
