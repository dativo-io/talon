package cmd

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func writeValidateAgent(t *testing.T, agentsDir, sub, name string) string {
	t.Helper()
	d := filepath.Join(agentsDir, sub)
	require.NoError(t, os.MkdirAll(d, 0o755))
	y := "agent:\n  name: " + name + "\n  version: \"1.0.0\"\npolicies:\n  cost_limits:\n    daily: 10\n"
	p := filepath.Join(d, "agent.talon.yaml")
	require.NoError(t, os.WriteFile(p, []byte(y), 0o600))
	return p
}

// TestRunValidateDir (#267): `talon validate` covers directory mode — every
// agent.talon.yaml is validated through the same scan serve startup runs,
// plus the deep engine/scanner checks single-file validate applies.
func TestRunValidateDir(t *testing.T) {
	ctx := context.Background()

	t.Run("all valid", func(t *testing.T) {
		agentsDir := t.TempDir()
		writeValidateAgent(t, agentsDir, "support", "support")
		writeValidateAgent(t, agentsDir, "coding", "coding")
		require.NoError(t, runValidateDir(ctx, agentsDir, "", offlineServeContext{}, nil))
	})

	t.Run("one invalid file fails with a per-file cause", func(t *testing.T) {
		agentsDir := t.TempDir()
		writeValidateAgent(t, agentsDir, "support", "support")
		bad := filepath.Join(agentsDir, "bad")
		require.NoError(t, os.MkdirAll(bad, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(bad, "agent.talon.yaml"), []byte("agent:\n  version: \"1.0.0\"\npolicies:\n  cost_limits: {}\n"), 0o600))

		err := runValidateDir(ctx, agentsDir, "", offlineServeContext{}, nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "1 of 2")
	})

	t.Run("duplicate names fail", func(t *testing.T) {
		agentsDir := t.TempDir()
		writeValidateAgent(t, agentsDir, "a", "support")
		writeValidateAgent(t, agentsDir, "b", "support")

		err := runValidateDir(ctx, agentsDir, "", offlineServeContext{}, nil)
		require.Error(t, err)
	})

	t.Run("empty directory errors", func(t *testing.T) {
		err := runValidateDir(ctx, t.TempDir(), "", offlineServeContext{}, nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "no agent.talon.yaml found")
	})

	// #644: the configured principal mapping is validated with the use
	// cases it names, as serve does at startup and on reload.
	t.Run("principals file", func(t *testing.T) {
		agentsDir := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(agentsDir, "support"), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(agentsDir, "support", "agent.talon.yaml"),
			[]byte("agent:\n  name: support\n  version: \"1.0.0\"\n  key:\n    secret_name: support-key\npolicies:\n  cost_limits:\n    daily: 10\n"), 0o600))
		mapping := filepath.Join(t.TempDir(), "principals.yaml")
		write := func(body string) {
			require.NoError(t, os.WriteFile(mapping, []byte(body), 0o600))
		}
		write("principals:\n  - id: p-alice\n    type: human\n    credentials:\n      - use_case: support\n        secret_name: support-alice\n")
		require.NoError(t, runValidateDir(ctx, agentsDir, mapping, offlineServeContext{}, nil))

		write("principals:\n  - id: p-alice\n    type: human\n    credentials:\n      - use_case: no-such-use-case\n        secret_name: support-alice\n")
		err := runValidateDir(ctx, agentsDir, mapping, offlineServeContext{}, nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "1 of 2", "the mapping file is one of the validated files")

		require.NoError(t, os.Remove(mapping))
		require.Error(t, runValidateDir(ctx, agentsDir, mapping, offlineServeContext{}, nil), "a configured mapping that is missing is an error, never 'no principals'")
	})

	t.Run("missing directory errors", func(t *testing.T) {
		err := runValidateDir(ctx, filepath.Join(t.TempDir(), "missing"), "", offlineServeContext{}, nil)
		require.Error(t, err)
	})
}
