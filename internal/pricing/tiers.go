package pricing

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// Some providers price a model by prompt length (#760): once the input tokens
// of a request pass a length, the whole request costs the higher rates, its
// output too. An entry states the first tier in its own rates and each longer
// one in prompt_tiers.

// PromptTier is the rates of a request whose prompt is longer than
// AboveInputTokens. A cache rate it does not state has the meaning it has in
// ModelPricing: the input rate of this tier, never the cache rate of another.
type PromptTier struct {
	AboveInputTokens        int     `yaml:"above_input_tokens"`
	InputPer1M              float64 `yaml:"input_per_1m"`
	OutputPer1M             float64 `yaml:"output_per_1m"`
	CacheReadPer1M          float64 `yaml:"cache_read_per_1m,omitempty"`
	CacheWritePer1M         float64 `yaml:"cache_write_per_1m,omitempty"`
	CacheWriteExtendedPer1M float64 `yaml:"cache_write_extended_per_1m,omitempty"`
}

// Rates are the tier's rates on their own.
func (p PromptTier) Rates() ModelPricing {
	return ModelPricing{
		InputPer1M: p.InputPer1M, OutputPer1M: p.OutputPer1M, CacheReadPer1M: p.CacheReadPer1M,
		CacheWritePer1M: p.CacheWritePer1M, CacheWriteExtendedPer1M: p.CacheWriteExtendedPer1M,
	}
}

// Prompt is the length a provider prices a request by: every input token,
// those read from and written to its prompt cache included.
func (t Tokens) Prompt() int { return t.Input + t.CacheRead + t.CacheWrite }

// For returns the rates that price t: those of the longest tier its prompt
// passes, or the entry's own. A prompt of exactly a tier's length is still in
// the tier below. The result states no tiers, so pricing t with it, or with a
// record of it, gives the same amount.
func (m ModelPricing) For(t Tokens) ModelPricing {
	prompt, applied := t.Prompt(), m
	applied.PromptTiers = nil
	for _, tier := range m.PromptTiers { // ascending (tiersProblem, ValidTiers)
		if prompt <= tier.AboveInputTokens {
			break
		}
		applied = tier.Rates()
	}
	return applied
}

// Equal reports whether two entries state the same rates.
func (m ModelPricing) Equal(o ModelPricing) bool {
	return m.InputPer1M == o.InputPer1M && m.OutputPer1M == o.OutputPer1M &&
		m.CacheReadPer1M == o.CacheReadPer1M && m.CacheWritePer1M == o.CacheWritePer1M &&
		m.CacheWriteExtendedPer1M == o.CacheWriteExtendedPer1M &&
		m.HighestPromptTier == o.HighestPromptTier && slices.Equal(m.PromptTiers, o.PromptTiers)
}

// ValidTiers reports whether tiers can select rates: each starts above a
// positive length, and above the one before it.
func ValidTiers(tiers []PromptTier) bool {
	above := 0
	for _, tier := range tiers {
		if tier.AboveInputTokens <= above {
			return false
		}
		above = tier.AboveInputTokens
	}
	return true
}

const (
	keyPromptTiers = "prompt_tiers"
	keyAbove       = "above_input_tokens"
	keyHighestTier = "highest_prompt_tier"
	keyVerified    = "verified"
)

// tierKeys are the keys a tier can have (TestEntryKeys_MatchTheDecodedFields).
var tierKeys = map[string]bool{
	keyAbove: true, keyInput: true, keyOutput: true, "cache_read_per_1m": true,
	"cache_write_per_1m": true, "cache_write_extended_per_1m": true,
}

// tiersProblem says what is wrong with the prompt_tiers of a model's entry.
// Unpriced: without the missing fact a long prompt would be priced at the
// rates of a short one, so the model has no price at all until it is stated.
func tiersProblem(entry fields, decoded ModelPricing) (detail string, unpriced bool) {
	node, written := entry[keyPromptTiers]
	if !written {
		return "", false
	}
	if len(decoded.PromptTiers) == 0 {
		return "has an empty `prompt_tiers:`: list the tiers, or remove it if every prompt has the same rates", true
	}
	if entry.states(keyHighestTier) && decoded.HighestPromptTier {
		return "has both " + keyPromptTiers + " and " + keyHighestTier + ": remove " + keyHighestTier + ", and give the rates of the shortest prompts first", true
	}
	var rows []fields
	if err := node.Decode(&rows); err != nil {
		return "has `prompt_tiers:` that are not a list of tiers", true
	}
	var unknown []string
	for i, row := range rows {
		for _, key := range []string{keyAbove, keyInput, keyOutput} {
			if !row.states(key) {
				return fmt.Sprintf("has no %s in tier %d of %s", key, i+1, keyPromptTiers) + unknownNote(unknownKeys(row, tierKeys)), true
			}
		}
		unknown = append(unknown, unknownKeys(row, tierKeys)...)
	}
	if !ValidTiers(decoded.PromptTiers) {
		return "has " + keyPromptTiers + " out of order: each " + keyAbove + " must be above 0 and above the one before it", true
	}
	if len(unknown) > 0 {
		slices.Sort(unknown)
		return "has keys Talon does not read in " + keyPromptTiers + unknownNote(slices.Compact(unknown)), false
	}
	return "", false
}

func unknownNote(keys []string) string {
	if len(keys) == 0 {
		return ""
	}
	return " (unknown: " + strings.Join(keys, ", ") + ")"
}

// verifiedLayout is how a price file writes a day.
const verifiedLayout = time.DateOnly

// Verified returns the day on which someone last compared the prices of a
// provider with the provider's own, as the file states it (`verified`), and
// false when it states none. An alias has the prices, and the day, of its
// parent unless it states its own.
func (t *PricingTable) Verified(providerID string) (time.Time, bool) {
	if t == nil {
		return time.Time{}, false
	}
	entry := t.written.entries[providerID]
	if entry.verified == "" && entry.inherit != "" {
		entry = t.written.entries[entry.inherit]
	}
	day, err := time.Parse(verifiedLayout, entry.verified)
	return day, err == nil
}

// verifiedProblem says why a provider's `verified` is not a day.
func verifiedProblem(day string) string {
	if day == "" {
		return ""
	}
	if _, err := time.Parse(verifiedLayout, day); err != nil {
		return fmt.Sprintf("has a `verified` that is not a day (%q): write it as 2026-12-30", day)
	}
	return ""
}
