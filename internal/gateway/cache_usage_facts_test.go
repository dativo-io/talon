package gateway

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/pricing"
)

// What a valid usage block says about cache writes and whether its cache
// counts are reported facts (#584 G1–G3), per provider family and API.
//
// Anthropic reports the write total and its breakdown by retention class.
// OpenAI's write count is read only for the qualified provider: with its
// retention breakdown on the Responses API, as a standard-class write on
// Chat Completions. Any other OpenAI-format provider's write count is not
// interpreted.
func TestCacheUsageFacts(t *testing.T) {
	const (
		anthropic = "anthropic"
		openai    = "openai"
		other     = "openrouter"
	)
	for _, tc := range []struct {
		name     string
		provider string
		usage    string
		want     TokenUsage
	}{
		// Anthropic Messages.
		{
			"anthropic: standard and extended writes", anthropic,
			`{"input_tokens":50,"output_tokens":9,"cache_read_input_tokens":1000,"cache_creation_input_tokens":300,"cache_creation":{"ephemeral_5m_input_tokens":200,"ephemeral_1h_input_tokens":100}}`,
			TokenUsage{Input: 50, Output: 9, CacheRead: 1000, CacheWrite: 300, CacheWriteExtended: 100, CacheReported: true},
		},
		{
			"anthropic: every write extended", anthropic,
			`{"input_tokens":50,"output_tokens":9,"cache_read_input_tokens":0,"cache_creation_input_tokens":300,"cache_creation":{"ephemeral_5m_input_tokens":0,"ephemeral_1h_input_tokens":300}}`,
			TokenUsage{Input: 50, Output: 9, CacheWrite: 300, CacheWriteExtended: 300, CacheReported: true},
		},
		{
			"anthropic: reported zero", anthropic,
			`{"input_tokens":50,"output_tokens":9,"cache_read_input_tokens":0,"cache_creation_input_tokens":0}`,
			TokenUsage{Input: 50, Output: 9, CacheReported: true},
		},
		{
			"anthropic: one cache field of the pair", anthropic,
			`{"input_tokens":50,"output_tokens":9,"cache_read_input_tokens":0}`,
			TokenUsage{Input: 50, Output: 9},
		},
		{
			"anthropic: a read without the write field is a partial report", anthropic,
			`{"input_tokens":50,"output_tokens":9,"cache_read_input_tokens":1000}`,
			TokenUsage{Input: 50, Output: 9, CacheRead: 1000, CacheIncomplete: true},
		},
		{
			"anthropic: a null cache field", anthropic,
			`{"input_tokens":50,"output_tokens":9,"cache_read_input_tokens":0,"cache_creation_input_tokens":null}`,
			TokenUsage{Input: 50, Output: 9},
		},
		{
			"anthropic: write without a breakdown", anthropic,
			`{"input_tokens":50,"output_tokens":9,"cache_read_input_tokens":0,"cache_creation_input_tokens":300}`,
			TokenUsage{Input: 50, Output: 9, CacheWrite: 300, WriteClassUnknown: true, CacheIncomplete: true},
		},
		{
			"anthropic: write in a class Talon does not know", anthropic,
			`{"input_tokens":50,"output_tokens":9,"cache_read_input_tokens":0,"cache_creation_input_tokens":300,"cache_creation":{"ephemeral_5m_input_tokens":100,"ephemeral_24h_input_tokens":200}}`,
			TokenUsage{Input: 50, Output: 9, CacheWrite: 300, WriteClassUnknown: true, CacheIncomplete: true},
		},
		// OpenAI Responses, the provider's documented example: 12,000 input
		// tokens of which 4,000 read and 7,000 written leave 1,000 fresh.
		{
			"openai responses: write subset with retention classes", openai,
			`{"input_tokens":12000,"output_tokens":20,"input_tokens_details":{"cached_tokens":4000,"cache_write_tokens":7000,"cache_write_tokens_details":{"ttl_30m_tokens":5000,"ttl_12h_tokens":2000}}}`,
			TokenUsage{Input: 1000, Output: 20, CacheRead: 4000, CacheWrite: 7000, CacheWriteExtended: 2000, CacheReported: true},
		},
		{
			"openai responses: reported zero", openai,
			`{"input_tokens":900,"output_tokens":20,"input_tokens_details":{"cached_tokens":0,"cache_write_tokens":0,"cache_write_tokens_details":{"ttl_30m_tokens":0,"ttl_12h_tokens":0}}}`,
			TokenUsage{Input: 900, Output: 20, CacheReported: true},
		},
		{
			"openai responses: write without a breakdown", openai,
			`{"input_tokens":12000,"output_tokens":20,"input_tokens_details":{"cached_tokens":4000,"cache_write_tokens":7000}}`,
			TokenUsage{Input: 1000, Output: 20, CacheRead: 4000, CacheWrite: 7000, WriteClassUnknown: true, CacheIncomplete: true},
		},
		{
			"openai responses: breakdown does not add up", openai,
			`{"input_tokens":12000,"output_tokens":20,"input_tokens_details":{"cached_tokens":4000,"cache_write_tokens":7000,"cache_write_tokens_details":{"ttl_30m_tokens":5000,"ttl_12h_tokens":1000}}}`,
			TokenUsage{Invalid: true},
		},
		{
			"openai responses: read and write exceed the input", openai,
			`{"input_tokens":10000,"output_tokens":20,"input_tokens_details":{"cached_tokens":4000,"cache_write_tokens":7000,"cache_write_tokens_details":{"ttl_30m_tokens":7000,"ttl_12h_tokens":0}}}`,
			TokenUsage{Invalid: true},
		},
		{
			"openai responses: write count that is not a number", openai,
			`{"input_tokens":12000,"output_tokens":20,"input_tokens_details":{"cached_tokens":4000,"cache_write_tokens":"7000"}}`,
			TokenUsage{Invalid: true},
		},
		// OpenAI Chat Completions: the write count has no breakdown and the
		// API writes only the standard class.
		{
			"openai chat: write subset, standard class", openai,
			`{"prompt_tokens":12000,"completion_tokens":20,"prompt_tokens_details":{"cached_tokens":4000,"cache_write_tokens":7000}}`,
			TokenUsage{Input: 1000, Output: 20, CacheRead: 4000, CacheWrite: 7000, CacheReported: true},
		},
		{
			"openai chat: reported zero", openai,
			`{"prompt_tokens":900,"completion_tokens":20,"prompt_tokens_details":{"cached_tokens":0}}`,
			TokenUsage{Input: 900, Output: 20, CacheReported: true, CacheWriteUnreported: true},
		},
		{
			"openai chat: a null cached count", openai,
			`{"prompt_tokens":900,"completion_tokens":20,"prompt_tokens_details":{"cached_tokens":null}}`,
			TokenUsage{Input: 900, Output: 20, CacheWriteUnreported: true},
		},
		{
			"openai chat: no details", openai,
			`{"prompt_tokens":900,"completion_tokens":20}`,
			TokenUsage{Input: 900, Output: 20},
		},
		// Another OpenAI-format provider: the same blocks, not interpreted.
		{
			"other provider: a write count stays fresh input", other,
			`{"prompt_tokens":12000,"completion_tokens":20,"prompt_tokens_details":{"cached_tokens":4000,"cache_write_tokens":7000}}`,
			TokenUsage{Input: 8000, Output: 20, CacheRead: 4000, CacheIncomplete: true},
		},
		{
			"other provider: responses shape, a write count stays fresh input", other,
			`{"input_tokens":12000,"output_tokens":20,"input_tokens_details":{"cached_tokens":4000,"cache_write_tokens":7000,"cache_write_tokens_details":{"ttl_30m_tokens":1,"ttl_12h_tokens":1}}}`,
			TokenUsage{Input: 8000, Output: 20, CacheRead: 4000, CacheIncomplete: true},
		},
		{
			"other provider: a write count larger than the prompt is not a contradiction", other,
			`{"prompt_tokens":900,"completion_tokens":20,"prompt_tokens_details":{"cached_tokens":100,"cache_write_tokens":5000}}`,
			TokenUsage{Input: 800, Output: 20, CacheRead: 100, CacheIncomplete: true},
		},
		{
			"other provider: a write count without a read leaves the cache count unknown", other,
			`{"prompt_tokens":900,"completion_tokens":20,"prompt_tokens_details":{"cached_tokens":0,"cache_write_tokens":500}}`,
			TokenUsage{Input: 900, Output: 20},
		},
		{
			"other provider: reported zero", other,
			`{"prompt_tokens":900,"completion_tokens":20,"prompt_tokens_details":{"cached_tokens":0,"cache_write_tokens":0}}`,
			TokenUsage{Input: 900, Output: 20, CacheReported: true},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			qualified := interpretsOpenAICacheWrites(tc.provider)
			want := tc.want
			want.OpenAICacheWrites = qualified

			got := TokenUsage{OpenAICacheWrites: qualified}
			parseUsageFromJSON([]byte(`{"usage":`+tc.usage+`}`), "", &got)
			assert.Equal(t, want, got, "non-streaming body")

			event := `data: {"choices":[],"usage":` + tc.usage + `}`
			if tc.provider == anthropic {
				event = `data: {"type":"message_start","message":{"usage":` + tc.usage + `}}`
			}
			streamed := TokenUsage{OpenAICacheWrites: qualified}
			extractUsageFromSSELine([]byte(event), &streamed)
			assert.Equal(t, want, streamed, "stream event")
		})
	}

	// The Responses API reports usage nested in its terminal event.
	terminal := TokenUsage{OpenAICacheWrites: true}
	extractUsageFromSSELine([]byte(`data: {"type":"response.completed","response":{"usage":{"input_tokens":12000,"output_tokens":20,"input_tokens_details":{"cached_tokens":4000,"cache_write_tokens":7000,"cache_write_tokens_details":{"ttl_30m_tokens":5000,"ttl_12h_tokens":2000}}}}}`), &terminal)
	assert.Equal(t, TokenUsage{Input: 1000, Output: 20, CacheRead: 4000, CacheWrite: 7000, CacheWriteExtended: 2000, CacheReported: true, OpenAICacheWrites: true}, terminal)
}

// A block that reports cache reads without a cache-write count is complete
// only for a model whose price has no write rate of either retention class
// (a read-only cache). A write-charged model, or a model whose rates are
// unknown, may have written
// tokens that the block counts as fresh input: unknown, not zero.
func TestCacheUsage_WriteCountRequiredByTheRates(t *testing.T) {
	readOnly := &pricing.ModelPricing{InputPer1M: 0.75, OutputPer1M: 4.5, CacheReadPer1M: 0.075}
	writes := &pricing.ModelPricing{InputPer1M: 2, OutputPer1M: 10, CacheReadPer1M: 0.2, CacheWritePer1M: 2.5}
	// The loader accepts a write rate for the extended retention class alone.
	extendedOnly := &pricing.ModelPricing{InputPer1M: 2, OutputPer1M: 10, CacheReadPer1M: 0.2, CacheWriteExtendedPer1M: 4}
	block := func(details string) TokenUsage {
		u := TokenUsage{OpenAICacheWrites: true}
		parseUsageFromJSON([]byte(`{"usage":{"prompt_tokens":5000,"completion_tokens":20,"prompt_tokens_details":`+details+`}}`), "", &u)
		return u
	}
	for _, tc := range []struct {
		name              string
		details           string
		rates             *pricing.ModelPricing
		reported, partial bool
	}{
		{"read-only cache, reads without a write count", `{"cached_tokens":4000}`, readOnly, true, false},
		{"read-only cache, a reported zero", `{"cached_tokens":0}`, readOnly, true, false},
		{"write-charged, reads without a write count", `{"cached_tokens":4000}`, writes, false, true},
		{"write-charged, a zero read without a write count", `{"cached_tokens":0}`, writes, false, false},
		{"write-charged, with its write count", `{"cached_tokens":4000,"cache_write_tokens":0}`, writes, true, false},
		{"extended writes charged, reads without a write count", `{"cached_tokens":4000}`, extendedOnly, false, true},
		{"extended writes charged, a zero read without a write count", `{"cached_tokens":0}`, extendedOnly, false, false},
		{"extended writes charged, with its write count", `{"cached_tokens":4000,"cache_write_tokens":0}`, extendedOnly, true, false},
		{"rates unknown, reads without a write count", `{"cached_tokens":4000}`, nil, false, true},
		{"rates unknown, with a write count", `{"cached_tokens":4000,"cache_write_tokens":0}`, nil, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u := block(tc.details)
			require.False(t, u.Invalid)
			u.requireWriteCount(tc.rates)
			assert.Equal(t, tc.reported, u.CacheReported, "complete report")
			assert.Equal(t, tc.partial, u.CacheIncomplete, "a count above zero in a partial report")
			read := 0
			if strings.Contains(tc.details, "4000") {
				read = 4000
			}
			assert.Equal(t, read, u.CacheRead, "the counts themselves are unchanged")
		})
	}
	// Anthropic's report carries both counts or is not complete; another
	// OpenAI-format provider's write count is never interpreted. Neither
	// depends on the rates.
	anth := TokenUsage{}
	parseUsageFromJSON([]byte(`{"usage":{"input_tokens":10,"output_tokens":5,"cache_read_input_tokens":40,"cache_creation_input_tokens":0}}`), "", &anth)
	anth.requireWriteCount(writes)
	assert.True(t, anth.CacheReported)
}
