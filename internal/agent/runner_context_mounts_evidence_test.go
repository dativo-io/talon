package agent

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/evidence"
)

// R9: the signed record names the run's mounts, with the tier each was
// classified at, its PII types and its number of <private> sections; never
// mount text. The record verifies.
func TestRun_ContextMount_RecordNamesMounts(t *testing.T) {
	dir := t.TempDir()
	mounts := writeMountFile(t, dir, "office", "tier_0",
		"Escalations go to "+mountEmail+".\n<private>"+mountPrivate+"</private>") +
		writeMountFile(t, dir, "board", "tier_2", "Board minutes.")
	writeMountPolicy(t, dir, mountPolicy{mounts: mounts})
	h := newMountHarness(t, dir, "Welcome!", nil)

	resp, err := h.run(t, cleanPrompt)
	require.NoError(t, err)
	require.True(t, resp.PolicyAllow)
	recs := h.records(t)
	require.Len(t, recs, 1)
	assert.Equal(t, []evidence.ContextMount{
		{Name: "office", Tier: 1, PIITypes: []string{"email"}, PrivateSections: 1},
		{Name: "board", Tier: 2},
	}, recs[0].ContextMounts)
	ok, err := h.evidence.Verify(context.Background(), recs[0].ID)
	require.NoError(t, err)
	assert.True(t, ok, "a record carrying context_mounts verifies")
}

// R10: the refusal record names the mount that could not be loaded.
func TestRun_ContextMount_RefusalRecordNamesMount(t *testing.T) {
	dir := t.TempDir()
	writeMountPolicy(t, dir, mountPolicy{mounts: "    - name: handbook\n      path: ./ctx/absent.md\n      classification: tier_0\n"})
	h := newMountHarness(t, dir, "Welcome!", nil)

	resp, err := h.run(t, cleanPrompt)
	require.NoError(t, err)
	assert.False(t, resp.PolicyAllow)
	recs := h.records(t)
	require.Len(t, recs, 1)
	assert.Equal(t, []evidence.ContextMount{{Name: "handbook", Unavailable: true}}, recs[0].ContextMounts)
}
