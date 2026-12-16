package agentcatalog

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/secrets"
)

// lockedBuffer is a log sink safe for a logger shared with other goroutines.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

// captureUnenforcedWarnings routes the global logger to a buffer and returns
// a reader of the accepted-but-unenforced warnings logged so far: the agent
// each one names, in order.
func captureUnenforcedWarnings(t *testing.T) func() []string {
	t.Helper()
	sink := &lockedBuffer{}
	prev := log.Logger
	log.Logger = zerolog.New(sink)
	t.Cleanup(func() { log.Logger = prev })
	return func() []string {
		sink.mu.Lock()
		defer sink.mu.Unlock()
		var agents []string
		for _, line := range strings.Split(sink.buf.String(), "\n") {
			var ev map[string]any
			if json.Unmarshal([]byte(line), &ev) != nil {
				continue
			}
			if msg, _ := ev["message"].(string); strings.Contains(msg, "accepted and has no effect") {
				require.Equal(t, "warn", ev["level"])
				agent, _ := ev["agent"].(string)
				agents = append(agents, agent)
			}
		}
		return agents
	}
}

func writeAgentYAML(t *testing.T, agentsDir, name, extra string) {
	t.Helper()
	d := filepath.Join(agentsDir, name)
	require.NoError(t, os.MkdirAll(d, 0o755))
	y := "agent:\n  name: " + name + "\n  version: \"1.0.0\"\n  key:\n    secret_name: " + name + "-key\npolicies:\n  cost_limits:\n    daily: 10\n" + extra
	require.NoError(t, os.WriteFile(filepath.Join(d, "agent.talon.yaml"), []byte(y), 0o600))
}

const unenforcedToolPolicies = "tool_policies:\n  _default:\n    argument_default: redact\n    result: redact\n"

// #714: agent load at serve startup warns once per use case that sets an
// accepted-but-unenforced key, and not for the others.
func TestLogUnenforced_StartupWarnsOncePerUseCase(t *testing.T) {
	warnings := captureUnenforcedWarnings(t)
	dir := t.TempDir()
	writeAgentYAML(t, dir, "support", unenforcedToolPolicies)
	writeAgentYAML(t, dir, "coding", "")
	writeAgentYAML(t, dir, "billing", "tool_governance:\n  charge_card:\n    on_duplicate: fail\n"+unenforcedToolPolicies)

	scan, err := DiscoverAgents(context.Background(), dir)
	require.NoError(t, err, "the keys keep loading")
	require.Len(t, scan.Agents, 3)

	LogUnenforced(scan, nil)
	assert.ElementsMatch(t, []string{"support", "billing"}, warnings(), "one warning per use case that sets a key")

	LogUnenforced(nil, nil)
	assert.Len(t, warnings(), 2, "no scan, no warning")
}

// #714: a hot reload warns for the use cases whose policy it (re)loads into
// the activated generation: new or changed files that set a key. A tick
// that changes nothing, a rejected candidate and an unchanged file in an
// activated generation do not warn again. Outcomes are unchanged.
func TestReloader_WarnsUnenforcedSettingsOfLoadedChangesOnly(t *testing.T) {
	ctx := context.Background()
	f := newReloadFixture(t, true)
	warnings := captureUnenforcedWarnings(t)

	// The fixture's support agent gains tool_policies: activated, warned.
	writeAgentYAML(t, f.agentsDir, "support", unenforcedToolPolicies)
	require.Equal(t, ReloadActivated, f.reloader.ReloadOnce(ctx))
	require.Equal(t, []string{"support"}, warnings())

	// Nothing changed: no reload, no warning.
	require.Equal(t, ReloadUnchanged, f.reloader.ReloadOnce(ctx))
	require.Len(t, warnings(), 1)

	// Another use case joins; support's file is unchanged: not warned again.
	writeAgentYAML(t, f.agentsDir, "coding", "")
	require.NoError(t, f.vault.Set(ctx, "coding-key", []byte("tk-coding"), secrets.ACL{}))
	require.Equal(t, ReloadActivated, f.reloader.ReloadOnce(ctx))
	require.Len(t, warnings(), 1)

	// A rejected candidate is never loaded: no warning.
	require.NoError(t, os.WriteFile(filepath.Join(f.agentsDir, "coding", "agent.talon.yaml"), []byte("agent:\n  version: \"1.0.0\"\n"+unenforcedToolPolicies), 0o600))
	require.Equal(t, ReloadRejected, f.reloader.ReloadOnce(ctx))
	require.Len(t, warnings(), 1)

	// coding is fixed and now sets the key itself: it is warned, support is not.
	writeAgentYAML(t, f.agentsDir, "coding", unenforcedToolPolicies)
	require.Equal(t, ReloadActivated, f.reloader.ReloadOnce(ctx))
	require.Equal(t, []string{"support", "coding"}, warnings())

	// The key removed: activated, nothing to warn about.
	writeAgentYAML(t, f.agentsDir, "support", "")
	require.Equal(t, ReloadActivated, f.reloader.ReloadOnce(ctx))
	require.Len(t, warnings(), 2)
}
