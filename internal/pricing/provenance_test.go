package pricing

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func digestOf(t *testing.T, yaml string) Provenance {
	t.Helper()
	tbl, err := loadFromData([]byte(yaml))
	require.NoError(t, err)
	return tbl.Provenance()
}

const baseTable = `version: "1"
revision: "r1"
currency: USD
providers:
  openai:
    models:
      gpt-4o:
        input_per_1m: 2.50
        output_per_1m: 10.00
        cache_read_per_1m: 1.25
  ollama:
    models: {}
`

// TestDigest_FormattingAndCommentsDoNotChangeIdentity (#583, D23): the
// digest is computed from effective values, so comments, key order, number
// spelling and the revision itself leave it unchanged.
func TestDigest_FormattingAndCommentsDoNotChangeIdentity(t *testing.T) {
	base := digestOf(t, baseTable)
	assert.Regexp(t, `^sha256:[0-9a-f]{64}$`, base.Digest)
	same := digestOf(t, `# reformatted, reordered, commented
currency: "usd"   # lower case is normalized
providers:
  ollama: {models: {}}
  openai:
    models:
      gpt-4o: {output_per_1m: 10, cache_read_per_1m: 1.250, input_per_1m: 2.5}
version: "1"
revision: "a-new-name"
`)
	assert.Equal(t, base.Digest, same.Digest)
	assert.Equal(t, "a-new-name", same.Revision, "the revision names the values; it is not part of them")
}

// TestDigest_EveryEffectiveValueChangesIdentity: a rate, a cache rate, the
// currency, a zero-cost declaration or a new model is a different price.
func TestDigest_EveryEffectiveValueChangesIdentity(t *testing.T) {
	base := digestOf(t, baseTable).Digest
	for name, yaml := range map[string]string{
		"input rate":                           replace(baseTable, "input_per_1m: 2.50", "input_per_1m: 2.51"),
		"cache rate":                           replace(baseTable, "cache_read_per_1m: 1.25", "cache_read_per_1m: 1.00"),
		"no cache rate (falls back to input)":  replace(baseTable, "        cache_read_per_1m: 1.25\n", ""),
		"currency":                             replace(baseTable, "currency: USD", "currency: EUR"),
		"zero-cost provider priced":            replace(baseTable, "    models: {}", "    models:\n      llama3: {input_per_1m: 0.1, output_per_1m: 0.1}"),
		"model added":                          replace(baseTable, "  ollama:", "  mistral:\n    models:\n      m: {input_per_1m: 1, output_per_1m: 1}\n  ollama:"),
		"provider gone":                        replace(baseTable, "  ollama:\n    models: {}\n", ""),
		"rates declared a highest prompt tier": replace(baseTable, "        cache_read_per_1m: 1.25\n", "        cache_read_per_1m: 1.25\n        highest_prompt_tier: true\n"),
	} {
		assert.NotEqual(t, base, digestOf(t, yaml).Digest, name)
	}
	assert.Equal(t, base, digestOf(t, replace(baseTable, "        cache_read_per_1m: 1.25\n", "        cache_read_per_1m: 1.25\n        highest_prompt_tier: false\n")).Digest,
		"a table that does not make the statement keeps the digest it had before the field existed")
}

// TestDigest_AnAliasIsItsEffectivePrices: an inherited alias and a copied
// catalogue entry are the same effective pricing.
func TestDigest_AnAliasIsItsEffectivePrices(t *testing.T) {
	inherit := digestOf(t, baseTable+"  my-proxy:\n    inherit: openai\n")
	copied := digestOf(t, baseTable+"  my-proxy:\n    models:\n      gpt-4o: {input_per_1m: 2.5, output_per_1m: 10, cache_read_per_1m: 1.25}\n")
	assert.Equal(t, copied.Digest, inherit.Digest)
	assert.NotEqual(t, digestOf(t, baseTable).Digest, inherit.Digest, "an alias adds a priced endpoint")
}

// TestRevision_MalformedIsRefusedButNeverSwapsThePrices: a bad revision does
// not make the file invalid (which would activate the embedded prices and
// could weaken caps); the file's prices load, the revision is not accepted,
// and CheckProvenance refuses it so `talon serve` does not start on it.
func TestRevision_MalformedIsRefusedButNeverSwapsThePrices(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "models.yaml")
	for name, rev := range map[string]string{
		"space":    `"two words"`,
		"too long": `"r` + strings.Repeat("x", MaxRevisionLength) + `"`,
		"leading":  `"-r1"`,
	} {
		require.NoError(t, os.WriteFile(path, []byte(replace(baseTable, `revision: "r1"`, "revision: "+rev)), 0o600))
		tbl := LoadOrDefault(path)
		p := tbl.Provenance()
		assert.Equal(t, SourceFile, p.Source, name)
		assert.Empty(t, p.Revision, name)
		assert.NotEmpty(t, p.RevisionProblem, name)
		_, known := tbl.Estimate("openai", "gpt-4o", 1, 1)
		assert.True(t, known, "%s: the file's prices are active", name)
		assert.Error(t, CheckProvenance(p), name)
	}
}

// TestRevision_SameRevisionAsTheEmbeddedCatalogueWithOtherPrices: a file
// that copies the shipped revision but edits a price is refused; a verbatim
// copy (pricing/models.yaml) is the same pricing.
func TestRevision_SameRevisionAsTheEmbeddedCatalogueWithOtherPrices(t *testing.T) {
	emb := EmbeddedProvenance()
	require.NotEmpty(t, emb.Revision)
	dir := t.TempDir()
	path := filepath.Join(dir, "models.yaml")

	require.NoError(t, os.WriteFile(path, DefaultModelsYAML(), 0o600))
	same := LoadOrDefault(path).Provenance()
	assert.Equal(t, emb.Digest, same.Digest)
	assert.NoError(t, CheckProvenance(same))

	edited := strings.Replace(string(DefaultModelsYAML()), "input_per_1m: 2.50", "input_per_1m: 2.00", 1)
	require.NoError(t, os.WriteFile(path, []byte(edited), 0o600))
	p := LoadOrDefault(path).Provenance()
	err := CheckProvenance(p)
	var conflict *ErrRevisionConflict
	require.True(t, errors.As(err, &conflict), "%v", err)
	assert.Equal(t, emb.Revision, conflict.Revision)

	renamed := replace(edited, `revision: "`+emb.Revision+`"`, `revision: "acme-2026-12"`)
	require.NoError(t, os.WriteFile(path, []byte(renamed), 0o600))
	assert.NoError(t, CheckProvenance(LoadOrDefault(path).Provenance()), "changed prices under a new revision")
}

// TestEmbeddedCatalogue_RevisionPinsItsPrices: the shipped catalogue's
// revision names exactly these prices. Changing a price in
// default_models.yaml and pricing/models.yaml fails here until the revision
// is bumped and the new digest recorded.
func TestEmbeddedCatalogue_RevisionPinsItsPrices(t *testing.T) {
	pinned := map[string]string{
		"2026-12-12.2": "sha256:9af3d8878e0cfe7a194dee54b329460c87505a59536126ad278b1d6b24742761",
		"2026-12-22.1": "sha256:b630f57db08c1720e27eac733ba8f861876a7ff72d257565844db3c3e9775f79",
		"2026-12-22.2": "sha256:94aac0cc80cabb97fdbda6e8918942b2b80944416a1cc3ada64a0102635d1e8f",
		"2026-12-30.1": "sha256:c6016e0f8f3567e0337b11e13f318357e14549aeb3831d7b4c8f360fa2f13a8a",
		"2026-12-31.1": "sha256:2a832de09f8e59704a745e98f225b8f2500dce21f024304d10968058c4d3713e",
	}
	emb := EmbeddedProvenance()
	want, ok := pinned[emb.Revision]
	require.True(t, ok, "revision %q is not pinned: record its digest %s", emb.Revision, emb.Digest)
	assert.Equal(t, want, emb.Digest, "prices changed under revision %q: give them a new revision", emb.Revision)

	repo, err := Load(filepath.Join("..", "..", "pricing", "models.yaml"))
	require.NoError(t, err)
	assert.Equal(t, emb.Revision, repo.Provenance().Revision, "pricing/models.yaml mirrors the embedded catalogue")
	assert.Equal(t, emb.Digest, repo.Provenance().Digest, "pricing/models.yaml mirrors the embedded catalogue")
}

// TestShippedCopiesAreIdentical (#760): the repository's list is the file
// `talon init` writes, byte for byte, comments included.
func TestShippedCopiesAreIdentical(t *testing.T) {
	repo, err := os.ReadFile(filepath.Join("..", "..", "pricing", "models.yaml"))
	require.NoError(t, err)
	assert.Equal(t, string(DefaultModelsYAML()), string(repo), "edit pricing/models.yaml and internal/pricing/default_models.yaml together")
}

// TestProvenance_LoadedSourceIsReportedNotAssumed: a missing or invalid file
// activates the embedded catalogue, and the provenance says so and why.
func TestProvenance_LoadedSourceIsReportedNotAssumed(t *testing.T) {
	dir := t.TempDir()
	missing := LoadOrDefault(filepath.Join(dir, "nope.yaml")).Provenance()
	assert.Equal(t, SourceEmbedded, missing.Source)
	assert.Equal(t, "missing", missing.FallbackReason)
	assert.Equal(t, EmbeddedProvenance().Digest, missing.Digest)

	bad := filepath.Join(dir, "bad.yaml")
	require.NoError(t, os.WriteFile(bad, []byte("currency: NOPE\n"), 0o600))
	invalid := LoadOrDefault(bad).Provenance()
	assert.Equal(t, SourceEmbedded, invalid.Source)
	assert.Equal(t, "invalid", invalid.FallbackReason)

	good := filepath.Join(dir, "good.yaml")
	require.NoError(t, os.WriteFile(good, []byte(baseTable), 0o600))
	file := LoadOrDefault(good).Provenance()
	assert.Equal(t, SourceFile, file.Source)
	assert.Equal(t, good, file.Path)
	assert.Equal(t, "r1", file.Revision)
	assert.Empty(t, file.FallbackReason)
}

// TestRates_CostIsTheEstimateCalculation: re-pricing with recorded rates is
// the same calculation as pricing from the table.
func TestRates_CostIsTheEstimateCalculation(t *testing.T) {
	tbl, err := loadFromData([]byte(baseTable))
	require.NoError(t, err)
	rates, known, free := tbl.Rates("openai", "gpt-4o-2024-08-06")
	require.True(t, known)
	require.False(t, free)
	want, _, wantFallback := tbl.EstimateCached("openai", "gpt-4o", 1234, 500, 77, 321)
	got, fallback := rates.Cost(1234, 500, 77, 321)
	assert.Equal(t, want, got)
	assert.Equal(t, wantFallback, fallback)
	assert.True(t, fallback, "no cache-write rate: cache writes at the input rate")
	_, known, free = tbl.Rates("ollama", "anything")
	assert.True(t, known)
	assert.True(t, free)
}

func replace(s, old, repl string) string {
	if strings.Count(s, old) != 1 {
		panic("replace: " + old)
	}
	return strings.Replace(s, old, repl, 1)
}

// TestLoad_NonFiniteOrNegativeRatesAreRefusedBeforeTheDigest (#583 review):
// NaN, infinite or negative rates in any category are an invalid file with a
// diagnostic naming the rate, never a panic in the digest. The supported
// fallback for an invalid file (the embedded catalogue, logged) is kept.
func TestLoad_NonFiniteOrNegativeRatesAreRefusedBeforeTheDigest(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "models.yaml")
	for _, field := range []string{"input_per_1m", "output_per_1m", "cache_read_per_1m", "cache_write_per_1m"} {
		for name, v := range map[string]string{"nan": ".nan", "inf": ".inf", "-inf": "-.inf", "negative": "-0.5"} {
			rates := map[string]string{"input_per_1m": "1", "output_per_1m": "2", "cache_read_per_1m": "0.1", "cache_write_per_1m": "1.25"}
			rates[field] = v
			body := "version: \"1\"\nrevision: \"r1\"\nproviders:\n  openai:\n    models:\n      gpt-4o:\n"
			for _, k := range []string{"input_per_1m", "output_per_1m", "cache_read_per_1m", "cache_write_per_1m"} {
				body += "        " + k + ": " + rates[k] + "\n"
			}
			require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
			var err error
			assert.NotPanics(t, func() { _, err = Load(path) }, "%s=%s", field, name)
			require.Error(t, err, "%s=%s", field, name)
			assert.Contains(t, err.Error(), field, "the diagnostic names the rate")
			var prov Provenance
			assert.NotPanics(t, func() { prov = LoadOrDefault(path).Provenance() })
			assert.Equal(t, SourceEmbedded, prov.Source, "%s=%s: the supported invalid-file fallback", field, name)
			assert.Equal(t, "invalid", prov.FallbackReason)
		}
	}
	// An inherited alias of an invalid entry is refused the same way.
	require.NoError(t, os.WriteFile(path, []byte("version: \"1\"\nproviders:\n  openai:\n    models:\n      gpt-4o: {input_per_1m: 1, output_per_1m: 1}\n  proxy:\n    inherit: openai\n    models:\n      gpt-4o: {input_per_1m: .nan, output_per_1m: 1}\n"), 0o600))
	_, err := Load(path)
	require.Error(t, err)
}
