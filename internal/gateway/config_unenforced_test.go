package gateway

import (
	"strings"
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
		// #765: nothing reads these keys, whatever
		// these say. Starter packs wrote log_prompts: true, and the Console
		// then read "prompts" beside a store that held none.
		{"log_prompts true", base + "  organization_policy:\n    log_prompts: true\n", []string{"gateway.organization_policy.log_prompts"}},
		{"log_prompts false still warns", base + "  organization_policy:\n    log_prompts: false\n", []string{"gateway.organization_policy.log_prompts"}},
		{"log_responses false still warns", base + "  organization_policy:\n    log_responses: false\n", []string{"gateway.organization_policy.log_responses"}},
		{"log_response_preview_chars", base + "  organization_policy:\n    log_response_preview_chars: 0\n", []string{"gateway.organization_policy.log_response_preview_chars"}},
		{"an organization policy without them", base + "  organization_policy:\n    defaults:\n      pii_action: warn\n", nil},
		{
			"the logging keys and a block",
			base + "  response_scanning:\n    enabled: false\n  organization_policy:\n    log_prompts: true\n    log_responses: true\n    log_response_preview_chars: 200\n",
			[]string{"gateway.response_scanning", "gateway.organization_policy.log_prompts", "gateway.organization_policy.log_responses", "gateway.organization_policy.log_response_preview_chars"},
		},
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
			blocks, logging := false, false
			for _, k := range tt.want {
				switch k {
				case "gateway.response_scanning":
					blocks = true
					assert.Contains(t, msg, "gateway.organization_policy.defaults.response_pii_action")
				case "gateway.network_interception":
					blocks = true
					assert.Contains(t, msg, "configured with Talon's URL")
				default:
					logging = true
					assert.Contains(t, msg, "gateway evidence holds no prompt or response text, whatever these keys say")
					assert.Contains(t, msg, "the optional semantic cache (cache.enabled) can store response text")
					assert.Contains(t, msg, "a native run stores its prompt only with audit.include_prompts")
					assert.NotContains(t, msg, "stores no prompt or response text", "the warning claims nothing about the cache it cannot see")
					assert.Contains(t, msg, "audit.include_prompts")
				}
			}
			// Each kind of key names the section that states its gap.
			switch {
			case blocks && logging:
				assert.Contains(t, msg, "LIMITATIONS.md §6 and §2")
			case logging:
				assert.Contains(t, msg, "LIMITATIONS.md §2")
			default:
				assert.Contains(t, msg, "LIMITATIONS.md §6")
			}
			// The values are as written: the keys are warned about, not changed.
			assert.Equal(t, strings.Contains(tt.yaml, "log_prompts: true"), cfg.OrganizationPolicy.LogPrompts)
			assert.Equal(t, strings.Contains(tt.yaml, "log_responses: true"), cfg.OrganizationPolicy.LogResponses)
		})
	}
}
