package modelgov

import (
	"go/parser"
	"go/token"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The decision is transport-independent (ADR-004 D1–D3): this package may
// not name the HTTP gateway, the native runner, the server, the commands that
// compose them or the action boundary, and it does not speak HTTP. An adapter
// brings its facts to the decision; the decision knows no adapter.
func TestPackage_KnowsNoAdapter(t *testing.T) {
	const module = "github.com/dativo-io/talon/internal/"
	forbidden := []string{
		"net/http",
		module + "gateway", module + "agent", module + "agentcatalog", module + "agentbridge",
		module + "server", module + "cmd", module + "llm", module + "action",
	}
	entries, err := os.ReadDir(".")
	require.NoError(t, err)
	checked := 0
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
		require.NoError(t, err, name)
		checked++
		for _, spec := range file.Imports {
			path, err := strconv.Unquote(spec.Path.Value)
			require.NoError(t, err)
			for _, f := range forbidden {
				assert.False(t, path == f || strings.HasPrefix(path, f+"/"), "%s imports %s", name, path)
			}
		}
	}
	require.Positive(t, checked, "no source file was checked")
}
