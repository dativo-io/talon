package pricing

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// captureLog collects the global logger's JSON lines while fn runs.
func captureLog(t *testing.T, fn func()) []map[string]any {
	t.Helper()
	var buf bytes.Buffer
	prev := log.Logger
	log.Logger = zerolog.New(&buf)
	defer func() { log.Logger = prev }()
	fn()
	var lines []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if l == "" {
			continue
		}
		var m map[string]any
		require.NoError(t, json.Unmarshal([]byte(l), &m))
		lines = append(lines, m)
	}
	return lines
}

// TestLoadOrDefault_SaysWhyEmbeddedPricingIsActive pins the operator-facing
// diagnostic when the configured price file cannot be used: a missing file is
// told apart from an unreadable or invalid one, and the log states that the
// embedded default pricing is now active. The fallback itself is unchanged.
func TestLoadOrDefault_SaysWhyEmbeddedPricingIsActive(t *testing.T) {
	dir := t.TempDir()
	malformed := filepath.Join(dir, "malformed.yaml")
	require.NoError(t, os.WriteFile(malformed, []byte("invalid: [[["), 0o644))
	negative := filepath.Join(dir, "negative.yaml")
	require.NoError(t, os.WriteFile(negative, []byte("version: \"1\"\nproviders:\n  openai:\n    models:\n      gpt-4o:\n        input_per_1m: -1\n        output_per_1m: 1\n"), 0o644))

	tests := []struct {
		name      string
		path      string
		wantLevel string
		wantMsg   string
	}{
		{name: "missing", path: filepath.Join(dir, "absent.yaml"), wantLevel: "info", wantMsg: "pricing file not found; embedded default pricing is active"},
		{name: "unreadable (a directory)", path: dir, wantLevel: "warn", wantMsg: "pricing file unreadable; embedded default pricing is active"},
		{name: "invalid YAML", path: malformed, wantLevel: "warn", wantMsg: "pricing file invalid; embedded default pricing is active"},
		{name: "invalid prices", path: negative, wantLevel: "warn", wantMsg: "pricing file invalid; embedded default pricing is active"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var table *PricingTable
			lines := captureLog(t, func() { table = LoadOrDefault(tt.path) })
			require.Len(t, lines, 1)
			assert.Equal(t, tt.wantLevel, lines[0]["level"])
			assert.True(t, strings.HasPrefix(lines[0]["message"].(string), tt.wantMsg), "message: %v", lines[0]["message"])
			assert.Equal(t, "embedded_default", lines[0]["pricing_source"])
			_, known := table.Estimate("openai", "gpt-4o", 1000, 1000)
			assert.True(t, known, "the embedded default prices remain in effect")
		})
	}

	t.Run("valid file: no fallback, nothing logged", func(t *testing.T) {
		var table *PricingTable
		lines := captureLog(t, func() { table = LoadOrDefault("../../pricing/models.yaml") })
		assert.Empty(t, lines)
		_, known := table.Estimate("openai", "gpt-4o", 1000, 1000)
		assert.True(t, known)
	})

	t.Run("embedded default unusable: empty table and a warning", func(t *testing.T) {
		prev := defaultModelsYAML
		defaultModelsYAML = []byte("invalid: [[[")
		defer func() { defaultModelsYAML = prev }()
		var table *PricingTable
		lines := captureLog(t, func() { table = LoadOrDefault(filepath.Join(dir, "absent.yaml")) })
		require.Len(t, lines, 1)
		assert.Equal(t, "warn", lines[0]["level"])
		assert.Empty(t, table.Providers)
	})
}
