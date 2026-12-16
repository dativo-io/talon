package policy

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// #714: tool_policies and tool_governance load as before and are reported
// as accepted-but-unenforced whenever the file sets them.
func TestUnenforcedAgentSettings(t *testing.T) {
	const base = "agent:\n  name: u\n  version: 1.0.0\npolicies:\n  cost_limits:\n    daily: 10\n"
	const toolPolicies = "tool_policies:\n  _default:\n    argument_default: redact\n    result: redact\n"
	const toolGovernance = "tool_governance:\n  send_email:\n    idempotency_key: request_id\n"
	tests := []struct {
		name string
		yaml string
		want []string
	}{
		{"neither key", base, nil},
		{"tool_policies", base + toolPolicies, []string{"tool_policies"}},
		{"tool_governance", base + toolGovernance, []string{"tool_governance"}},
		{"both keys", base + toolGovernance + toolPolicies, []string{"tool_policies", "tool_governance"}},
		{"an empty mapping is still set", base + "tool_policies: {}\n", []string{"tool_policies"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "agent.talon.yaml")
			require.NoError(t, os.WriteFile(path, []byte(tt.yaml), 0o600))
			pol, err := LoadPolicy(context.Background(), path, false, dir)
			require.NoError(t, err, "the keys keep loading")

			u := UnenforcedAgentSettings(pol)
			if tt.want == nil {
				assert.Nil(t, u)
				return
			}
			require.NotNil(t, u)
			assert.Equal(t, tt.want, u.Keys)
			msg := u.String()
			assert.Contains(t, msg, "accepted and has no effect (deprecated)")
			assert.Contains(t, msg, "LLM gateway, governed MCP or native runs")
			assert.Contains(t, msg, "graph tool_call events")
			assert.Contains(t, msg, "forbidden_tools / allowed_tools")
			assert.Contains(t, msg, "Action Gateway argument rules")
			assert.Contains(t, msg, "LIMITATIONS.md §3")
		})
	}
	assert.Nil(t, UnenforcedAgentSettings(nil))
}

func TestUnenforced_LogWritesOneWarning(t *testing.T) {
	var buf bytes.Buffer
	prev := log.Logger
	log.Logger = zerolog.New(&buf)
	t.Cleanup(func() { log.Logger = prev })

	var none *Unenforced
	none.Log("agent.talon.yaml", "support")
	assert.Empty(t, buf.String(), "nil logs nothing")

	(&Unenforced{Keys: []string{"tool_policies"}, Instead: "x", Limitation: "§3"}).Log("a/agent.talon.yaml", "support")
	out := buf.String()
	assert.Equal(t, 1, bytes.Count(buf.Bytes(), []byte("\n")))
	assert.Contains(t, out, `"level":"warn"`)
	assert.Contains(t, out, `"source":"a/agent.talon.yaml"`)
	assert.Contains(t, out, `"agent":"support"`)
	assert.Contains(t, out, `"keys":["tool_policies"]`)
}
