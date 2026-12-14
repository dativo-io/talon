package cmd

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/dativo-io/talon/internal/evidence"
)

// The token line names the extended-retention part of cache writes when
// there is one, as a part of the write count and not beside it (#584).
func TestPrintTokens_ExtendedRetentionCacheWrites(t *testing.T) {
	var out bytes.Buffer
	printTokens(&out, &evidence.TokenTotals{Input: 1000, CacheRead: 4000, CacheWrite: 7000, CacheWriteExtended: 2000, Output: 20, RecordsWithUsage: 1})
	assert.Contains(t, out.String(), "cache read 4000 · cache write 7000 (2000 extended retention) · output 20")

	out.Reset()
	printTokens(&out, &evidence.TokenTotals{Input: 1000, CacheWrite: 7000, Output: 20, RecordsWithUsage: 1})
	assert.Contains(t, out.String(), "cache write 7000 · output 20")
	assert.NotContains(t, out.String(), "extended")
}
