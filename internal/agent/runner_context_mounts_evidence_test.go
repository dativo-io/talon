package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// R10: the refusal is a signed record whose reason names the mount that
// could not be loaded. The record format is unchanged (spec 1.12): the mount
// is named in policy_decision.reasons, and the record verifies.
func TestRun_ContextMount_RefusalRecordNamesMount(t *testing.T) {
	dir := t.TempDir()
	writeMountPolicy(t, dir, mountPolicy{mounts: "    - name: handbook\n      path: ./ctx/absent.md\n      classification: tier_0\n"})
	h := newMountHarness(t, dir, "Welcome!", nil)

	resp, err := h.run(t, cleanPrompt)
	require.NoError(t, err)
	assert.False(t, resp.PolicyAllow)
	recs := h.records(t)
	require.Len(t, recs, 1)
	assert.False(t, recs[0].PolicyDecision.Allowed)
	require.Len(t, recs[0].PolicyDecision.Reasons, 1)
	reason := recs[0].PolicyDecision.Reasons[0]
	assert.True(t, strings.HasPrefix(reason, "context_mount_unavailable: "), reason)
	assert.Contains(t, reason, `"handbook"`)
	ok, err := h.evidence.Verify(context.Background(), recs[0].ID)
	require.NoError(t, err)
	assert.True(t, ok, "the refusal record verifies")
}
