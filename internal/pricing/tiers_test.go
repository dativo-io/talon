package pricing

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// threeTiers is a model with two lengths at which its price changes. No rate is
// a multiple of another, so that an amount says which tier it came from.
const threeTiers = `
version: "1"
providers:
  p:
    verified: "2026-12-30"
    models:
      m:
        input_per_1m: 1
        output_per_1m: 7
        cache_read_per_1m: 0.13
        cache_write_per_1m: 1.7
        cache_write_extended_per_1m: 2.3
        prompt_tiers:
          - {above_input_tokens: 1000, input_per_1m: 3, output_per_1m: 11, cache_read_per_1m: 0.31, cache_write_per_1m: 3.7, cache_write_extended_per_1m: 5.3}
          - {above_input_tokens: 5000, input_per_1m: 13, output_per_1m: 17, cache_read_per_1m: 1.9, cache_write_per_1m: 14.3, cache_write_extended_per_1m: 23}
      flat: {input_per_1m: 1, output_per_1m: 7}
  alias: {inherit: p}
`

// TestPromptTiers_TheWholeRequestPaysTheTierOfItsPrompt (#760): the tier is
// chosen by every input token, cached ones included, a prompt of exactly the
// stated length is still in the tier below, and output never moves a request
// into another tier. Amounts are computed by hand, in millionths.
func TestPromptTiers_TheWholeRequestPaysTheTierOfItsPrompt(t *testing.T) {
	table, err := Parse([]byte(threeTiers))
	require.NoError(t, err)
	require.Empty(t, table.Problems())
	for name, tc := range map[string]struct {
		tokens Tokens
		micro  float64
		rate   float64 // input rate of the tier
	}{
		"far below":                        {Tokens{Input: 10, Output: 10}, 10*1 + 10*7, 1},
		"one below the first length":       {Tokens{Input: 999, Output: 10}, 999*1 + 10*7, 1},
		"exactly the first length":         {Tokens{Input: 1000, Output: 10}, 1000*1 + 10*7, 1},
		"one above the first length":       {Tokens{Input: 1001, Output: 10}, 1001*3 + 10*11, 3},
		"exactly the second length":        {Tokens{Input: 5000, Output: 10}, 5000*3 + 10*11, 3},
		"one above the second length":      {Tokens{Input: 5001, Output: 10}, 5001*13 + 10*17, 13},
		"far above":                        {Tokens{Input: 900000, Output: 10}, 900000*13 + 10*17, 13},
		"output does not count":            {Tokens{Input: 10, Output: 900000}, 10*1 + 900000*7, 1},
		"a cache read counts":              {Tokens{Input: 1, CacheRead: 1000}, 1*3 + 1000*0.31, 3},
		"a cache read up to the length":    {Tokens{Input: 1, CacheRead: 999}, 1*1 + 999*0.13, 1},
		"a cache write counts":             {Tokens{Input: 1, CacheWrite: 1000}, 1*3 + 1000*3.7, 3},
		"both retention classes, one tier": {Tokens{Input: 1, CacheRead: 2000, CacheWrite: 3000, CacheWriteExtended: 1000}, 1*13 + 2000*1.9 + 2000*14.3 + 1000*23, 13},
		"the extended part counts once":    {Tokens{Input: 1, CacheWrite: 999, CacheWriteExtended: 999}, 1*1 + 999*2.3, 1},
		"nothing":                          {Tokens{}, 0, 1},
	} {
		t.Run(name, func(t *testing.T) {
			for _, provider := range []string{"p", "alias"} {
				cost, known, fallback, estimate := table.EstimateTokens(provider, "m", tc.tokens)
				require.True(t, known)
				assert.InDelta(t, tc.micro/1e6, cost, 1e-12)
				assert.False(t, fallback || estimate, "every rate is stated: the amount is exact")
			}
			listed, _, _ := table.Rates("p", "m")
			applied := listed.For(tc.tokens)
			assert.Equal(t, tc.rate, applied.InputPer1M)
			assert.Empty(t, applied.PromptTiers, "what is recorded is one set of rates")
			again, _, _ := applied.Price(tc.tokens)
			whole, _, _ := listed.Price(tc.tokens)
			assert.Equal(t, whole, again, "the recorded rates give the recorded amount")
		})
	}
	// The other two entry points use the same calculation.
	cost, known := table.Estimate("p", "m", 1001, 10)
	require.True(t, known)
	assert.InDelta(t, (1001*3.0+10*11)/1e6, cost, 1e-15)
	cost, _, _ = table.EstimateCached("p", "m", 1, 1000, 0, 0)
	assert.InDelta(t, (1*3+1000*0.31)/1e6, cost, 1e-15)
}

// A cache rate a tier leaves out is priced at the input rate of that tier, as
// in an entry without tiers. The cache rate of shorter prompts is another price.
func TestPromptTiers_AMissingCacheRateIsNotTakenFromAnotherTier(t *testing.T) {
	m := ModelPricing{
		InputPer1M: 1, OutputPer1M: 1, CacheReadPer1M: 0.1, CacheWritePer1M: 1.25, CacheWriteExtendedPer1M: 2,
		PromptTiers: []PromptTier{{AboveInputTokens: 100, InputPer1M: 5, OutputPer1M: 5}},
	}
	cost, fallback, _ := m.Price(Tokens{CacheRead: 1_000_000})
	assert.Equal(t, 5.0, cost)
	assert.True(t, fallback, "and the amount says so")
}

// TestPromptTiers_AMistakeNeverGivesAPrice (#760): a tier that does not say
// where it starts or what it costs would leave long prompts at the rates of
// short ones, so the model has no price until it is corrected.
func TestPromptTiers_AMistakeNeverGivesAPrice(t *testing.T) {
	const entry = "version: \"1\"\nproviders:\n  p:\n    models:\n      m:\n        input_per_1m: 1\n        output_per_1m: 7\n"
	for name, tc := range map[string]struct {
		tiers, detail string
		priced        bool
	}{
		"no length":             {"prompt_tiers: [{input_per_1m: 3, output_per_1m: 11}]", "has no above_input_tokens in tier 1 of prompt_tiers", false},
		"misspelled length":     {"prompt_tiers: [{above_tokens: 5, input_per_1m: 3, output_per_1m: 11}]", "has no above_input_tokens in tier 1 of prompt_tiers (unknown: above_tokens)", false},
		"no input rate":         {"prompt_tiers: [{above_input_tokens: 5, output_per_1m: 11}]", "has no input_per_1m in tier 1", false},
		"no output rate":        {"prompt_tiers: [{above_input_tokens: 5, input_per_1m: 3}]", "has no output_per_1m in tier 1", false},
		"an empty rate":         {"prompt_tiers: [{above_input_tokens: 5, input_per_1m: 3, output_per_1m: }]", "has no output_per_1m in tier 1", false},
		"second tier wrong":     {"prompt_tiers: [{above_input_tokens: 5, input_per_1m: 3, output_per_1m: 11}, {above_input_tokens: 9}]", "has no input_per_1m in tier 2 of prompt_tiers", false},
		"length zero":           {"prompt_tiers: [{above_input_tokens: 0, input_per_1m: 3, output_per_1m: 11}]", "has prompt_tiers out of order", false},
		"negative length":       {"prompt_tiers: [{above_input_tokens: -5, input_per_1m: 3, output_per_1m: 11}]", "has prompt_tiers out of order", false},
		"descending":            {"prompt_tiers: [{above_input_tokens: 9, input_per_1m: 3, output_per_1m: 11}, {above_input_tokens: 5, input_per_1m: 4, output_per_1m: 12}]", "has prompt_tiers out of order", false},
		"the same length twice": {"prompt_tiers: [{above_input_tokens: 9, input_per_1m: 3, output_per_1m: 11}, {above_input_tokens: 9, input_per_1m: 4, output_per_1m: 12}]", "has prompt_tiers out of order", false},
		"no tiers":              {"prompt_tiers: []", "has an empty `prompt_tiers:`", false},
		"no value":              {"prompt_tiers:", "has an empty `prompt_tiers:`", false},
		"with the marker":       {"highest_prompt_tier: true\n        prompt_tiers: [{above_input_tokens: 5, input_per_1m: 3, output_per_1m: 11}]", "has both prompt_tiers and highest_prompt_tier", false},
		// The rates are there. The cache tokens it means are priced at the
		// input rate, never lower.
		"misspelled cache rate": {"prompt_tiers: [{above_input_tokens: 5, input_per_1m: 3, output_per_1m: 11, cached_per_1m: 1}]", "has keys Talon does not read in prompt_tiers (unknown: cached_per_1m)", true},
	} {
		t.Run(name, func(t *testing.T) {
			table, err := Parse([]byte(entry + "        " + tc.tiers + "\n"))
			require.NoError(t, err)
			require.Len(t, table.Problems(), 1)
			p := table.Problems()[0]
			assert.Contains(t, p.String(), "providers.p.models.m "+tc.detail)
			assert.Equal(t, !tc.priced, p.Unpriced)
			_, known := table.Estimate("p", "m", 1, 1)
			assert.Equal(t, tc.priced, known)
			if !tc.priced {
				assert.Equal(t, Remedy{Kind: RemedyCorrect, Provider: "p", Model: "m"}, table.Remedy("p", "m"))
			}
		})
	}
	for name, tiers := range map[string]string{
		"a negative rate":  "prompt_tiers: [{above_input_tokens: 5, input_per_1m: -3, output_per_1m: 11}]",
		"an infinite rate": "prompt_tiers: [{above_input_tokens: 5, input_per_1m: 3, output_per_1m: .inf}]",
		"not a list":       "prompt_tiers: 5",
	} {
		_, err := Parse([]byte(entry + "        " + tiers + "\n"))
		assert.Error(t, err, "%s: refused like the same mistake in the entry's own rates", name)
	}
}

// Every value of a tier is part of what a revision names, and a list without
// tiers keeps the digest it had before they existed.
func TestPromptTiers_ArePartOfTheDigest(t *testing.T) {
	base := digestOf(t, threeTiers).Digest
	for name, change := range map[string][2]string{
		"length":         {"above_input_tokens: 1000", "above_input_tokens: 1001"},
		"input":          {"input_per_1m: 13", "input_per_1m: 14"},
		"output":         {"output_per_1m: 17", "output_per_1m: 18"},
		"cache read":     {"cache_read_per_1m: 1.9", "cache_read_per_1m: 1.8"},
		"cache write":    {"cache_write_per_1m: 14.3", "cache_write_per_1m: 14.2"},
		"extended write": {"cache_write_extended_per_1m: 23", "cache_write_extended_per_1m: 24"},
	} {
		require.Equal(t, 1, strings.Count(threeTiers, change[0]), name)
		assert.NotEqual(t, base, digestOf(t, strings.Replace(threeTiers, change[0], change[1], 1)).Digest, name)
	}
	assert.Equal(t, base, digestOf(t, strings.Replace(threeTiers, "verified: \"2026-12-30\"", "verified: \"2027-01-30\"", 1)).Digest,
		"checking prices without changing one needs no new revision")
}

func TestVerified_TheDayAnEntryStates(t *testing.T) {
	table, err := Parse([]byte(`
version: "1"
providers:
  quoted: {verified: "2026-12-30", models: {m: {input_per_1m: 1, output_per_1m: 1}}}
  plain: {verified: 2026-12-30, models: {m: {input_per_1m: 1, output_per_1m: 1}}}
  alias: {inherit: quoted}
  own-day: {inherit: quoted, verified: "2026-11-01"}
  none: {models: {m: {input_per_1m: 1, output_per_1m: 1}}}
  wrong: {verified: "last week", models: {m: {input_per_1m: 1, output_per_1m: 1}}}
`))
	require.NoError(t, err)
	for provider, want := range map[string]string{"quoted": "2026-12-30", "plain": "2026-12-30", "alias": "2026-12-30", "own-day": "2026-11-01", "none": "", "wrong": "", "absent": ""} {
		day, ok := table.Verified(provider)
		assert.Equal(t, want != "", ok, provider)
		if ok {
			assert.Equal(t, want, day.Format("2006-01-02"), provider)
		}
	}
	require.Len(t, table.Problems(), 1)
	assert.Equal(t, "providers.wrong has a `verified` that is not a day (\"last week\"): write it as 2026-12-30", table.Problems()[0].String())
	assert.False(t, table.Problems()[0].Unpriced, "the prices are stated")
	_, known := table.Estimate("wrong", "m", 1, 1)
	assert.True(t, known)
}
