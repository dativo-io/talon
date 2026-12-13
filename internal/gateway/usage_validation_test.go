package gateway

import (
	"context"
	"math"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/pricing"
)

// The rule for one provider-reported token count (#584 G4): a JSON number,
// whole, not negative, at most pricing.MaxTokenCount. Anything else makes
// the usage block invalid as a whole. The literal is judged exactly: a
// fraction that a float would round away is still a fraction.
func TestUsageCount_Validity(t *testing.T) {
	valid := map[string]int{
		`0`: 0, `7`: 7, `1000.0`: 1000, `1e3`: 1000, `1000000000`: pricing.MaxTokenCount,
		// Other spellings of a whole number in range.
		`-0`: 0, `0.000`: 0, `0e5`: 0, `0e99999999999999999999`: 0, `1E3`: 1000, `1e+3`: 1000, `10e2`: 1000,
		`1000.000`: 1000, `0.001e6`: 1000, `100000e4`: pricing.MaxTokenCount, `1000000000.0`: pricing.MaxTokenCount,
		`10000000000e-1`: pricing.MaxTokenCount, `0.000000001e18`: pricing.MaxTokenCount,
	}
	for literal, want := range valid {
		var u TokenUsage
		parseUsageFromJSON([]byte(`{"usage":{"prompt_tokens":`+literal+`,"completion_tokens":1}}`), "", &u)
		assert.Equal(t, TokenUsage{Input: want, Output: 1}, u, "prompt_tokens %s", literal)
	}
	for _, literal := range []string{
		`1000000001`, `1e300`, `1e999`, `9223372036854775808`, `-1`, `-0.5`, `0.5`, `1000.7`,
		`"10"`, `true`, `[10]`, `{"n":10}`,
		// Fractions that round to a whole float64.
		`1000.00000000000000001`, `999.99999999999999999`, `1000000000.00000000001`, `0.99999999999999999999`,
		// Nonzero values that round to zero.
		`1e-400`, `5e-324`, `0.0000000000000000000000000000001`, `-1e-400`, `1e-99999999999999999999`,
		// Exponent notation out of range or with a remaining fraction.
		`1e10`, `2e9`, `1.5e0`, `15e-1`, `1000000001e0`, `1e99999999999999999999`, `10000000001e-1`,
		`-1e3`, `-1000.0`,
	} {
		var u TokenUsage
		parseUsageFromJSON([]byte(`{"usage":{"prompt_tokens":`+literal+`,"completion_tokens":1}}`), "", &u)
		assert.Equal(t, TokenUsage{Invalid: true}, u, "prompt_tokens %s", literal)
	}
	// Absent and null are "not reported", not invalid.
	var u TokenUsage
	parseUsageFromJSON([]byte(`{"usage":{"prompt_tokens":10,"completion_tokens":2,"prompt_tokens_details":null}}`), "", &u)
	assert.Equal(t, TokenUsage{Input: 10, Output: 2}, u)
	u = TokenUsage{}
	parseUsageFromJSON([]byte(`{"usage":{"prompt_tokens":10,"completion_tokens":2,"prompt_tokens_details":{"cached_tokens":null}}}`), "", &u)
	assert.Equal(t, TokenUsage{Input: 10, Output: 2}, u)
}

// A usage payload is exactly one JSON object, as json.Unmarshal reads it
// before #584: whitespace may follow it, nothing else may. The decoder that
// keeps number literals stops after the first value, so trailing content
// (a second object, a stray token, a truncated value) once let the first
// object's counts through. Such a payload reports no usage, in a whole body
// and in a stream event alike.
func TestUsagePayload_OneObject(t *testing.T) {
	const object = `{"usage":{"prompt_tokens":10,"completion_tokens":2}}`
	for _, tail := range []string{"", "\n", " \t\r\n ", "\r"} {
		var u TokenUsage
		parseUsageFromJSON([]byte(" \n"+object+tail), "", &u)
		assert.Equal(t, TokenUsage{Input: 10, Output: 2}, u, "body with trailing %q", tail)
		u = TokenUsage{}
		extractUsageFromJSONPayload([]byte(object+tail), &u)
		assert.Equal(t, TokenUsage{Input: 10, Output: 2}, u, "stream event with trailing %q", tail)
	}
	for _, tail := range []string{
		"x", " garbage", "}", "]", ",", "0", `"x"`, "null", "{}", "{",
		`{"usage":{"prompt_tokens":99999,"completion_tokens":1}}`,
		"\n" + object,
	} {
		var u TokenUsage
		parseUsageFromJSON([]byte(object+tail), "", &u)
		assert.Equal(t, TokenUsage{}, u, "body with trailing %q", tail)
		u = TokenUsage{}
		extractUsageFromJSONPayload([]byte(object+tail), &u)
		assert.Equal(t, TokenUsage{}, u, "stream event with trailing %q", tail)
	}
	for _, payload := range []string{"", " ", "null", "[]", `"usage"`, "{"} {
		var u TokenUsage
		parseUsageFromJSON([]byte(payload), "", &u)
		assert.Equal(t, TokenUsage{}, u, "body %q", payload)
	}
}

// Exponents at the limits of a machine integer are refused without a panic
// and without an allocation that grows with the exponent: the parser bounds
// the exponent by the literal's length before any arithmetic. A whole value
// written with a large but consistent exponent is still accepted.
func TestExactCount_ExtremeExponents(t *testing.T) {
	maxInt, minInt := strconv.Itoa(math.MaxInt), strconv.Itoa(math.MinInt)
	refused := []string{
		"1e" + maxInt, "1e+" + maxInt, "1e" + strconv.Itoa(math.MaxInt-1),
		"10e" + maxInt, "1.5e" + maxInt, "1.0e" + maxInt, "100e" + strconv.Itoa(math.MaxInt-2),
		"1e" + minInt, "1.5e" + minInt, "15e" + minInt, "1e" + strconv.Itoa(math.MinInt+1),
		"0.1e" + minInt, "1" + strings.Repeat("0", 30) + "e" + minInt,
		"1e" + maxInt + "0", "1e" + minInt + "0", // beyond a machine integer
		"1e21", "1e-21", "1.5e10", "15e-1",
	}
	for _, literal := range refused {
		var n int
		var ok bool
		require.NotPanics(t, func() { n, ok = exactCount(literal) }, literal)
		assert.False(t, ok, literal)
		assert.Zero(t, n, literal)
		allocs := testing.AllocsPerRun(10, func() { exactCount(literal) })
		assert.LessOrEqual(t, allocs, 4.0, "allocation does not grow with the exponent: %s", literal)
	}
	accepted := map[string]int{
		"1e9": pricing.MaxTokenCount, "0.000000001e18": pricing.MaxTokenCount,
		"1" + strings.Repeat("0", 20) + "e-20": 1, "1000" + strings.Repeat("0", 30) + "e-30": 1000,
		"0." + strings.Repeat("0", 30) + "7e31": 7, "0e" + maxInt: 0, "0e" + minInt: 0,
	}
	for literal, want := range accepted {
		n, ok := exactCount(literal)
		assert.True(t, ok, literal)
		assert.Equal(t, want, n, literal)
	}
}

// Every field the gateway reads is validated, in every parsing path: the
// non-streaming body of both families, the count-token answer, and the
// stream events of Chat Completions, Responses and Messages. One bad field
// discards the whole block.
func TestUsage_InvalidFieldInEveryPath(t *testing.T) {
	for _, bad := range []string{`1e300`, `1000.00000000000000001`, `1e-400`, `-1`, `"10"`} {
		invalidFieldInEveryPath(t, bad)
	}
}

func invalidFieldInEveryPath(t *testing.T, bad string) {
	t.Helper()
	json := map[string]string{
		"chat prompt":          `{"usage":{"prompt_tokens":` + bad + `,"completion_tokens":5}}`,
		"chat completion":      `{"usage":{"prompt_tokens":10,"completion_tokens":` + bad + `}}`,
		"chat cached":          `{"usage":{"prompt_tokens":10,"completion_tokens":5,"prompt_tokens_details":{"cached_tokens":` + bad + `}}}`,
		"responses input":      `{"usage":{"input_tokens":` + bad + `,"output_tokens":5}}`,
		"responses output":     `{"usage":{"input_tokens":10,"output_tokens":` + bad + `}}`,
		"responses cached":     `{"usage":{"input_tokens":10,"output_tokens":5,"input_tokens_details":{"cached_tokens":` + bad + `}}}`,
		"messages input":       `{"usage":{"input_tokens":` + bad + `,"output_tokens":5,"cache_read_input_tokens":0}}`,
		"messages output":      `{"usage":{"input_tokens":10,"output_tokens":` + bad + `,"cache_read_input_tokens":0}}`,
		"messages cache read":  `{"usage":{"input_tokens":10,"output_tokens":5,"cache_read_input_tokens":` + bad + `}}`,
		"messages cache write": `{"usage":{"input_tokens":10,"output_tokens":5,"cache_creation_input_tokens":` + bad + `}}`,
		"messages retention":   `{"usage":{"input_tokens":10,"output_tokens":5,"cache_creation_input_tokens":100,"cache_creation":{"ephemeral_5m_input_tokens":` + bad + `}}}`,
		"count tokens":         `{"input_tokens":` + bad + `}`,
	}
	for name, body := range json {
		var u TokenUsage
		parseUsageFromJSON([]byte(body), "", &u)
		assert.Equal(t, TokenUsage{Invalid: true}, u, "%s %s", name, bad)
	}
	stream := map[string]string{
		"chat final chunk":   `data: {"choices":[],"usage":{"prompt_tokens":` + bad + `,"completion_tokens":5}}`,
		"responses terminal": `data: {"type":"response.completed","response":{"usage":{"input_tokens":10,"output_tokens":` + bad + `}}}`,
		"responses partial":  `data: {"type":"response.incomplete","response":{"usage":{"input_tokens":` + bad + `,"output_tokens":5}}}`,
		"messages start":     `data: {"type":"message_start","message":{"usage":{"input_tokens":10,"cache_read_input_tokens":` + bad + `}}}`,
		"messages delta":     `data: {"type":"message_delta","usage":{"output_tokens":` + bad + `}}`,
	}
	for name, event := range stream {
		var u TokenUsage
		extractUsageFromSSELine([]byte(event), &u)
		assert.Equal(t, TokenUsage{Invalid: true}, u, "%s %s", name, bad)
	}
}

// Counts that contradict one another are not floored into a usage that
// looks valid.
func TestUsage_Relationships(t *testing.T) {
	for name, tc := range map[string]struct {
		body string
		want TokenUsage
	}{
		"cached within the prompt":         {`{"usage":{"prompt_tokens":2000,"completion_tokens":5,"prompt_tokens_details":{"cached_tokens":1500}}}`, TokenUsage{Input: 500, Output: 5, CacheRead: 1500, CacheReported: true}},
		"the whole prompt cached":          {`{"usage":{"prompt_tokens":2000,"completion_tokens":5,"prompt_tokens_details":{"cached_tokens":2000}}}`, TokenUsage{Output: 5, CacheRead: 2000, CacheReported: true}},
		"cached above the prompt":          {`{"usage":{"prompt_tokens":2000,"completion_tokens":5,"prompt_tokens_details":{"cached_tokens":2001}}}`, TokenUsage{Invalid: true}},
		"cached without a prompt":          {`{"usage":{"completion_tokens":5,"prompt_tokens_details":{"cached_tokens":10}}}`, TokenUsage{Invalid: true}},
		"responses cached above the input": {`{"usage":{"input_tokens":100,"output_tokens":5,"input_tokens_details":{"cached_tokens":101}}}`, TokenUsage{Invalid: true}},
		"retention classes add up": {
			`{"usage":{"input_tokens":100,"output_tokens":5,"cache_creation_input_tokens":248,"cache_read_input_tokens":0,"cache_creation":{"ephemeral_5m_input_tokens":148,"ephemeral_1h_input_tokens":100}}}`,
			TokenUsage{Input: 100, Output: 5, CacheWrite: 248, CacheWriteExtended: 100, CacheReported: true},
		},
		"retention classes fall short": {
			`{"usage":{"input_tokens":100,"output_tokens":5,"cache_creation_input_tokens":248,"cache_read_input_tokens":0,"cache_creation":{"ephemeral_5m_input_tokens":148,"ephemeral_1h_input_tokens":50}}}`,
			TokenUsage{Invalid: true},
		},
		"retention classes exceed the write": {
			`{"usage":{"input_tokens":100,"output_tokens":5,"cache_creation_input_tokens":248,"cache_read_input_tokens":0,"cache_creation":{"ephemeral_5m_input_tokens":148,"ephemeral_1h_input_tokens":101}}}`,
			TokenUsage{Invalid: true},
		},
		"retention classes without a write": {
			`{"usage":{"input_tokens":100,"output_tokens":5,"cache_read_input_tokens":0,"cache_creation":{"ephemeral_1h_input_tokens":100}}}`,
			TokenUsage{Invalid: true},
		},
		"empty retention breakdown, no write": {
			`{"usage":{"input_tokens":100,"output_tokens":5,"cache_creation_input_tokens":0,"cache_read_input_tokens":40,"cache_creation":{"ephemeral_5m_input_tokens":0,"ephemeral_1h_input_tokens":0}}}`,
			TokenUsage{Input: 100, Output: 5, CacheRead: 40, CacheReported: true},
		},
	} {
		var u TokenUsage
		parseUsageFromJSON([]byte(tc.body), "", &u)
		assert.Equal(t, tc.want, u, name)
	}
}

// An invalid block discards the counts of earlier events of the same
// response, and no later event restores any: a stream is priced from all of
// its usage or from none of it.
func TestUsage_InvalidIsFinalForTheResponse(t *testing.T) {
	var u TokenUsage
	extractUsageFromSSELine([]byte(`data: {"type":"message_start","message":{"usage":{"input_tokens":100,"output_tokens":1,"cache_read_input_tokens":4000,"cache_creation_input_tokens":0}}}`), &u)
	require.Equal(t, TokenUsage{Input: 100, Output: 1, CacheRead: 4000, CacheReported: true}, u)
	extractUsageFromSSELine([]byte(`data: {"type":"message_delta","usage":{"output_tokens":-3}}`), &u)
	require.Equal(t, TokenUsage{Invalid: true}, u)
	extractUsageFromSSELine([]byte(`data: {"type":"message_delta","usage":{"output_tokens":50}}`), &u)
	assert.Equal(t, TokenUsage{Invalid: true}, u)
	parseUsageFromJSON([]byte(`{"usage":{"prompt_tokens":10,"completion_tokens":5}}`), "", &u)
	assert.Equal(t, TokenUsage{Invalid: true}, u)
}

// Each dispatch reports its own usage: an invalid block (or any count) of an
// attempt that failed is not accounted to the retry or fallback that
// answered.
func TestForward_UsageIsPerDispatch(t *testing.T) {
	answers := []struct {
		status int
		body   string
	}{
		{http.StatusInternalServerError, `{"error":{"message":"overloaded"},"usage":{"prompt_tokens":1e300,"completion_tokens":5}}`},
		{http.StatusOK, `{"id":"c","choices":[{"message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":10,"completion_tokens":2}}`},
	}
	call := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		a := answers[call]
		call++
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(a.status)
		_, _ = w.Write([]byte(a.body))
	}))
	defer upstream.Close()

	var usage TokenUsage
	params := ForwardParams{
		Context: context.Background(), UpstreamURL: upstream.URL, Method: http.MethodPost,
		Body: []byte(`{"model":"gpt-4o-mini","messages":[]}`), Headers: map[string]string{"Content-Type": "application/json"},
		Timeouts:   ParsedTimeouts{ConnectTimeout: 5 * time.Second, RequestTimeout: 30 * time.Second, StreamIdleTimeout: 60 * time.Second},
		TokenUsage: &usage,
	}
	require.NoError(t, Forward(httptest.NewRecorder(), params))
	require.Equal(t, TokenUsage{Invalid: true}, usage, "the failed attempt's usage block was invalid")
	require.NoError(t, Forward(httptest.NewRecorder(), params))
	assert.Equal(t, TokenUsage{Input: 10, Output: 2}, usage, "the attempt that answered is accounted from its own usage")
}
