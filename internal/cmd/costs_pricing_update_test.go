package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/pricing"
)

// updateList runs the command's work on a price file with this content ("-" =
// no file) and returns the output and the file afterwards ("-" = still none).
func updateList(t *testing.T, content string, dryRun bool) (out, after string, err error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "pricing", "models.yaml")
	if content != "-" {
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, []byte(content), 0o640))
	}
	var buf bytes.Buffer
	err = runPriceListUpdate(&buf, path, dryRun)
	raw, readErr := os.ReadFile(path)
	if os.IsNotExist(readErr) {
		return strings.ReplaceAll(buf.String(), path, "FILE"), "-", err
	}
	require.NoError(t, readErr)
	return strings.ReplaceAll(buf.String(), path, "FILE"), string(raw), err
}

func parsePrices(t *testing.T, content string) *pricing.PricingTable {
	t.Helper()
	table, err := pricing.Parse([]byte(content))
	require.NoError(t, err)
	return table
}

// TestPriceListUpdate_AddsAndNeverChanges (#760): after an upgrade the file of
// an earlier release gets the prices it lacks. The operator's own prices, their
// comments and the file's permissions stay.
func TestPriceListUpdate_AddsAndNeverChanges(t *testing.T) {
	const mine = `version: "1"
revision: "acme-7"
providers:
  openai:
    models:
      # Our contract price.
      gpt-4o:
        input_per_1m: 2.00
        output_per_1m: 8.00
      our-fine-tune:
        input_per_1m: 9.00
        output_per_1m: 9.00
  my-proxy:
    inherit: openai
`
	dryOut, dryFile, err := updateList(t, mine, true)
	require.NoError(t, err)
	assert.Equal(t, mine, dryFile, "a dry run writes nothing")
	assert.Contains(t, dryOut, "Would add to FILE, with the prices of this Talon's list (revision "+pricing.EmbeddedProvenance().Revision+"):\n  openai       gpt-6.3-astra, ")
	assert.True(t, strings.HasSuffix(dryOut, "Nothing was written (--dry-run).\n"), dryOut)

	out, file, err := updateList(t, mine, false)
	require.NoError(t, err)
	assert.Contains(t, out, "Added to FILE")
	assert.Contains(t, out, "Not changed, although the built-in list has another price:\n  openai: gpt-4o input_per_1m 2 (built in: 2.5), output_per_1m 8 (built in: 10)")
	assert.Contains(t, file, "# Our contract price.")

	before, after, shipped := parsePrices(t, mine), parsePrices(t, file), pricing.Embedded()
	for id, pp := range before.Providers {
		for model, was := range pp.Models {
			assert.Equal(t, was, after.Providers[id].Models[model], "%s/%s", id, model)
		}
	}
	for id, pp := range shipped.Providers {
		for model := range pp.Models {
			_, known, _ := after.Rates(id, model)
			assert.True(t, known, "%s/%s has a price now", id, model)
		}
	}
	_, known, _ := after.Rates("my-proxy", "gpt-6.2-sol")
	assert.True(t, known, "an endpoint priced like openai gets what openai gets")
	assert.Equal(t, pricing.DerivedRevision("acme-7", after.Provenance().Digest), after.Revision, "changed prices have a new name")
	assert.Contains(t, out, "New revision: "+after.Revision+". Restart talon serve to use it.")

	again, same, err := updateList(t, file, false)
	require.NoError(t, err)
	assert.Equal(t, file, same, "a second run changes nothing")
	assert.True(t, strings.HasPrefix(again, "FILE already has a price for every model this Talon prices. Nothing to add.\n"), again)
	assert.NotContains(t, again, "Restart")
}

// TestPriceListUpdate_WhatItLeavesAlone: what an entry says about free,
// inherited or unstated prices is the operator's to change.
func TestPriceListUpdate_WhatItLeavesAlone(t *testing.T) {
	t.Run("a provider declared free, and an alias of it", func(t *testing.T) {
		out, file, err := updateList(t, "providers:\n  openai:\n    models: {}\n", false)
		require.NoError(t, err)
		after := parsePrices(t, file)
		_, _, free := after.Rates("openai", "gpt-6.2-sol")
		assert.True(t, free)
		assert.Contains(t, out, "openai: every model is free (built in: ")
		_, known, _ := after.Rates("openai-batch", "gpt-4o")
		assert.False(t, known, "free openai says nothing about the endpoint the built-in list prices like it")
		assert.Empty(t, after.Revision, "a list without a revision stays without one")
		assert.Contains(t, out, "Restart talon serve to use it.")
	})
	t.Run("openai as an alias of another endpoint", func(t *testing.T) {
		const mine = "providers:\n  openai:\n    inherit: gateway-eu\n  gateway-eu:\n    models:\n      gpt-4o: {input_per_1m: 2, output_per_1m: 8}\n"
		_, file, err := updateList(t, mine, false)
		require.NoError(t, err)
		after := parsePrices(t, file)
		assert.Empty(t, after.Problems(), "azure-openai would inherit from an alias, which gives it no prices")
		rates, _, _ := after.Rates("openai", "gpt-4o")
		assert.InDelta(t, 2.0, rates.InputPer1M, 0)
	})
	t.Run("a price left empty on one line", func(t *testing.T) {
		const mine = "providers:\n  openai:\n    models:\n      gpt-4o: {input_per_1m: , output_per_1m: }\n"
		out, file, err := updateList(t, mine, false)
		require.NoError(t, err)
		assert.Contains(t, out, "Correct by hand:\n  providers.openai.models.gpt-4o states no price")
		after := parsePrices(t, file)
		_, known, _ := after.Rates("openai", "gpt-4o")
		assert.False(t, known, "the entry is still the operator's to correct")
		_, known, _ = after.Rates("openai", "gpt-6.2-sol")
		assert.True(t, known)
	})
	t.Run("a dated model priced by the entry of its model", func(t *testing.T) {
		const mine = "providers:\n  cohere:\n    models:\n      command-r:\n        input_per_1m: 7\n        output_per_1m: 7\n"
		require.Contains(t, pricing.Embedded().Providers["cohere"].Models, "command-r-08-2024")
		_, file, err := updateList(t, mine, false)
		require.NoError(t, err)
		rates, _, _ := parsePrices(t, file).Rates("cohere", "command-r")
		assert.InDelta(t, 7.0, rates.InputPer1M, 0)

		const contract = "providers:\n  anthropic:\n    models:\n      claude-haiku-4-5:\n        input_per_1m: 0.5\n        output_per_1m: 2\n"
		_, file, err = updateList(t, contract, false)
		require.NoError(t, err)
		rates, _, _ = parsePrices(t, file).Rates("anthropic", "claude-haiku-4-5-20251001")
		assert.InDelta(t, 0.5, rates.InputPer1M, 0, "the contract price holds for the dated ID too")
	})
	t.Run("a list on one line", func(t *testing.T) {
		_, file, err := updateList(t, "{providers: {openai: {models: {gpt-4o: {input_per_1m: 2, output_per_1m: 8}}}, mine: {models: {}}}}\n", false)
		require.NoError(t, err)
		after := parsePrices(t, file)
		rates, _, _ := after.Rates("openai", "gpt-4o")
		assert.InDelta(t, 2.0, rates.InputPer1M, 0)
		_, known, _ := after.Rates("anthropic", "claude-opus-5-6")
		assert.True(t, known)
	})
	t.Run("entries that state no price", func(t *testing.T) {
		out, file, err := updateList(t, "providers:\n  mistral:\n    mistral-large-4: {input_per_1m: 1, output_per_1m: 2}\n  openai:\n    models:\n      gpt-4o: {input: 2.5}\n      gpt-4o-mini: {input_per_1m: 0.15, output_per_1m: 0.6}\n", false)
		require.NoError(t, err)
		assert.Contains(t, out, "Correct by hand:\n  providers.mistral has no `models:` key")
		assert.Contains(t, out, "\n  providers.openai.models.gpt-4o ")
		after := parsePrices(t, file)
		_, known, _ := after.Rates("openai", "gpt-4o")
		assert.False(t, known, "an entry of the operator is never replaced")
		_, known, _ = after.Rates("openai", "gpt-6.2-sol")
		assert.True(t, known)
	})
}

// TestPriceListUpdate_SameListSameName: a file that only lacked entries of the
// built-in list is that list afterwards, under its name.
func TestPriceListUpdate_SameListSameName(t *testing.T) {
	shipped := string(pricing.DefaultModelsYAML())
	rev := pricing.EmbeddedProvenance().Revision
	older := strings.Replace(shipped, `revision: "`+rev+`"`, `revision: "2026-01-01.1"`, 1)
	cut := strings.Index(older, "      gpt-4o-mini:\n")
	require.Positive(t, cut)
	older = older[:cut] + strings.SplitN(older[cut:], "\n", 5)[4]
	require.NotContains(t, parsePrices(t, older).Providers["openai"].Models, "gpt-4o-mini")

	_, file, err := updateList(t, older, false)
	require.NoError(t, err)
	assert.Equal(t, pricing.EmbeddedProvenance().Digest, parsePrices(t, file).Provenance().Digest)
	assert.Equal(t, rev, parsePrices(t, file).Revision)
}

func TestPriceListUpdate_NoFile(t *testing.T) {
	out, file, err := updateList(t, "-", true)
	require.NoError(t, err)
	assert.Equal(t, "-", file)
	assert.Contains(t, out, "Would write the list built into this Talon")

	out, file, err = updateList(t, "-", false)
	require.NoError(t, err)
	assert.Equal(t, string(pricing.DefaultModelsYAML()), file)
	assert.Contains(t, out, "There was no price list at FILE. Wrote the list built into this Talon")
	assert.Contains(t, out, "Talon already used these prices")
}

// TestPriceListUpdate_Refuses: nothing is written to a list whose prices are in
// another currency, or that Talon cannot read.
func TestPriceListUpdate_Refuses(t *testing.T) {
	for name, tc := range map[string]struct{ list, want string }{
		"another currency": {"currency: EUR\nproviders:\n  openai:\n    models:\n      gpt-4o: {input_per_1m: 2, output_per_1m: 8}\n", "this list is in EUR and the built-in one in USD: Talon does not convert prices"},
		"not YAML":         {"providers: [[[\n", "move it away and run this command again"},
		"a negative price": {"providers:\n  openai:\n    models:\n      gpt-4o: {input_per_1m: -1, output_per_1m: 8}\n", "must be a finite, non-negative price"},
	} {
		t.Run(name, func(t *testing.T) {
			_, file, err := updateList(t, tc.list, false)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
			assert.Equal(t, tc.list, file)
		})
	}
}

// TestPriceListUpdate_KeepsTheFileItIs: the permissions, and a link to the file.
func TestPriceListUpdate_KeepsTheFileItIs(t *testing.T) {
	dir := t.TempDir()
	target, link := filepath.Join(dir, "shared.yaml"), filepath.Join(dir, "models.yaml")
	require.NoError(t, os.WriteFile(target, []byte("providers:\n  openai:\n    models:\n      gpt-4o: {input_per_1m: 2, output_per_1m: 8}\n"), 0o640))
	require.NoError(t, os.Symlink(target, link))
	require.NoError(t, runPriceListUpdate(&bytes.Buffer{}, link, false))

	st, err := os.Lstat(link)
	require.NoError(t, err)
	assert.NotZero(t, st.Mode()&os.ModeSymlink, "the link is still a link")
	st, err = os.Stat(target)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o640), st.Mode().Perm())
	table, err := pricing.Load(target)
	require.NoError(t, err)
	assert.Positive(t, table.ModelCount("anthropic"))
	left, err := filepath.Glob(filepath.Join(dir, ".*"))
	require.NoError(t, err)
	assert.Empty(t, left, "no temporary file is left behind")
}

// TestPriceListUpdate_IsTheCommandTheMessagesName: serve, validate, doctor, the
// console and the price list itself tell people to run it.
func TestPriceListUpdate_IsTheCommandTheMessagesName(t *testing.T) {
	assert.Equal(t, pricing.UpdateCommand, costsPricingUpdateCmd.CommandPath())
	assert.Contains(t, string(pricing.DefaultModelsYAML()), "`"+pricing.UpdateCommand+"`")
}
