package agent

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/llm"
)

// An answer that was cut off is returned as such and is not repeated from the
// cache: the next run of the same prompt asks the provider again.
func TestRun_IncompleteAnswerIsNotCached(t *testing.T) {
	const prompt = "Summarize the open tickets"
	dir := t.TempDir()
	writeMountPolicy(t, dir, mountPolicy{})
	h := newMountHarness(t, dir, "The first half", nil)
	for _, step := range []struct {
		reason, want  string
		calls, cached int
	}{
		{reason: "max_tokens", want: llm.FinishLength, calls: 1},
		{reason: "refusal", want: llm.FinishWithheld, calls: 2},
		{reason: "end_turn", want: llm.FinishStop, calls: 3, cached: 1},
		{reason: "max_tokens", want: llm.FinishStop, calls: 3, cached: 1}, // from the cache
	} {
		h.provider.FinishReason = step.reason
		resp, err := h.run(t, prompt)
		require.NoError(t, err)
		require.True(t, resp.PolicyAllow, resp.DenyReason)
		assert.Equal(t, "The first half", resp.Response)
		assert.Equal(t, step.want, resp.FinishReason)
		assert.Len(t, h.provider.requests(), step.calls)
		entries, err := h.cache.ListByTenant(context.Background(), "default")
		require.NoError(t, err)
		assert.Len(t, entries, step.cached)
	}
}
