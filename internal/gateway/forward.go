package gateway

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptrace"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/dativo-io/talon/internal/pricing"
)

// TokenUsage holds token counts from the upstream response. Input excludes
// cache tokens (normalized per provider family); CacheRead/CacheWrite are the
// prompt-cache read/write token counts when the provider reports them.
//
// A provider's usage block is untrusted input (#584). Invalid says a block
// carried a count that is not a whole number in range, or counts that
// contradict one another: every count is then zero and stays zero for the
// rest of the response, so the response is accounted as one without reported
// usage (the request books its admission estimate) and no part of the block
// becomes a token or cost fact.
type TokenUsage struct {
	Input      int
	Output     int
	CacheRead  int
	CacheWrite int
	// CacheWriteExtended is the part of CacheWrite the provider reported in
	// its extended retention class (Anthropic 1-hour, OpenAI 12-hour).
	// WriteClassUnknown says CacheWrite came without retention classes Talon
	// can read, so its price is an estimate.
	CacheWriteExtended int
	WriteClassUnknown  bool
	// CacheReported says the usage block carried the provider's documented
	// cache fields as valid numbers: a cache count of zero is then a
	// reported zero. Absent, null or partial cache fields never set it.
	CacheReported bool
	// CacheIncomplete says the block carried a cache count above zero that
	// is not a complete report: a read without the provider's write field,
	// a write in an unknown retention class, a write count Talon is not
	// qualified to interpret beside a read. The counts are priced as
	// reported; the cache figures of the response are not known in full.
	CacheIncomplete bool
	Invalid         bool
	// OpenAICacheWrites is set by the caller before parsing: the answering
	// provider is one whose OpenAI-format cache-write counts Talon is
	// qualified to interpret (interpretsOpenAICacheWrites).
	OpenAICacheWrites bool
	// CacheWriteUnreported: the qualified provider's block reported its
	// cache reads without a cache-write count. That is a complete report
	// for a model whose price has no write rate (a read-only cache), and
	// not for a model that charges writes (requireWriteCount).
	CacheWriteUnreported bool
	// answer is what the response says beside these counts: who answered, and
	// the attempts they leave out.
	answer answerFacts
}

// reported says that the provider reported usage it can bill.
func (u *TokenUsage) reported() bool {
	return u.Input > 0 || u.Output > 0 || u.CacheRead > 0 || u.CacheWrite > 0 || len(u.answer.extra) > 0
}

// requireWriteCount qualifies a cache report by the rates it was priced
// with: a model that charges cache writes must report its write count.
// Without it any write is inside the fresh input count, priced at the
// input rate, and the block's cache figures are not a complete report.
// Without rates it is unknown whether the model charges writes, so the
// report is not complete either; only a known price with no write rate of
// either retention class (a read-only cache) makes the missing count a
// complete report.
func (u *TokenUsage) requireWriteCount(rates *pricing.ModelPricing) {
	if !u.CacheWriteUnreported || (rates != nil && rates.CacheWritePer1M <= 0 && rates.CacheWriteExtendedPer1M <= 0) {
		return
	}
	u.CacheReported = false
	u.CacheIncomplete = u.CacheRead > 0 || u.CacheWrite > 0
}

// interpretsOpenAICacheWrites names the gateway provider whose OpenAI-format
// cache-write counts are read as a priced subset of the input (#584). Other
// OpenAI-compatible providers do not document the same accounting, so their
// write counts stay fresh input, as before.
func interpretsOpenAICacheWrites(provider string) bool { return provider == "openai" }

// invalidate discards every count of the response, not who gave it.
func (u *TokenUsage) invalidate() {
	u.answer.extra = nil
	*u = TokenUsage{Invalid: true, OpenAICacheWrites: u.OpenAICacheWrites, answer: u.answer}
}

// usageCounts reads the token counts of one provider usage object and
// remembers whether any of them was invalid.
type usageCounts struct{ invalid bool }

// count returns the count under key; present is false when the key is absent
// or null. A present value is valid only as a JSON number that is whole,
// not negative and at most pricing.MaxTokenCount (the bound every execution
// path shares): never truncated, floored, rounded or clamped into a count
// the provider did not report.
func (c *usageCounts) count(obj map[string]interface{}, key string) (n int, present bool) {
	v, ok := obj[key]
	if !ok || v == nil {
		return 0, false
	}
	valid := false
	switch num := v.(type) {
	case json.Number:
		// Every parsing path decodes with decodeUsageJSON, so the literal is
		// judged as the provider wrote it.
		n, valid = exactCount(num.String())
	case float64:
		// Only a caller that decoded the number itself gets here; the
		// comparisons are false for NaN, which is therefore refused too.
		valid = num >= 0 && num <= pricing.MaxTokenCount && num == math.Trunc(num)
		n = int(num)
	}
	if !valid {
		c.invalid = true
		return 0, true
	}
	return n, true
}

// exactCount is the value of a JSON number literal when that value is a whole
// number from 0 to pricing.MaxTokenCount. It works on the digits, not on a
// float: 1000.00000000000000001 and 1e-400 round to whole floats and are not
// whole. 1000.0 and 1e3 are. The work is linear in the literal's length,
// whatever its exponent says.
func exactCount(literal string) (int, bool) {
	mantissa, exponent, hasExponent := strings.Cut(strings.ToLower(literal), "e")
	whole, fraction, _ := strings.Cut(mantissa, ".")
	negative := strings.HasPrefix(whole, "-")
	digits := strings.TrimLeft(strings.TrimPrefix(whole, "-")+fraction, "0")
	if whole == "" || whole == "-" || strings.Trim(digits, "0123456789") != "" {
		return 0, false // not a JSON number
	}
	if digits == "" {
		return 0, true // zero, however it is written
	}
	if negative {
		return 0, false
	}
	// The value is digits × 10^shift.
	const maxDigits = 10 // pricing.MaxTokenCount has ten
	shift := -len(fraction)
	if hasExponent {
		e, err := strconv.Atoi(exponent)
		// The fraction and the trailing zeros move the shift by at most the
		// literal's length, so an exponent outside these bounds leaves a
		// fraction or a value above any count. Refusing it here keeps every
		// sum below within the literal's length: none can overflow.
		if err != nil || e < -len(literal) || e > len(literal)+maxDigits {
			return 0, false
		}
		shift += e
	}
	significant := strings.TrimRight(digits, "0")
	shift += len(digits) - len(significant)
	if shift < 0 || len(significant)+shift > maxDigits {
		return 0, false // a fraction remains, or the value is out of range
	}
	n, err := strconv.Atoi(significant + strings.Repeat("0", shift))
	if err != nil || n > pricing.MaxTokenCount {
		return 0, false
	}
	return n, true
}

// decodeUsageJSON decodes a provider payload keeping numbers as written, so
// that a count too large for a float is seen and refused instead of failing
// the whole payload and leaving earlier counts of the stream standing.
// The payload must be exactly one JSON object, as json.Unmarshal requires:
// a Decoder stops after the first value, so anything after it other than
// whitespace is refused here.
func decodeUsageJSON(payload []byte) (map[string]interface{}, bool) {
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.UseNumber()
	var m map[string]interface{}
	if err := dec.Decode(&m); err != nil || m == nil {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	return m, true
}

// StreamingMetrics holds timing and counts for streaming responses (filled by streamCopy).
type StreamingMetrics struct {
	TTFT       time.Duration // time from request sent to first content-bearing chunk
	ChunkCount int           // number of SSE events that contained content (for TPOT)
}

// Stream flavors select the terminal SSE event emitted when an in-flight
// stream dies mid-way (#195). Chat Completions has no standard mid-stream
// error event, so its flavor emits nothing (documented truncation).
const (
	streamFlavorAnthropic = "anthropic" // Anthropic Messages: event: error
	streamFlavorResponses = "responses" // OpenAI Responses: event: response.failed
	streamFlavorChat      = "chat"      // OpenAI Chat Completions: no standard event
)

// ForwardParams groups parameters for forwarding a request to the upstream provider.
type ForwardParams struct {
	Context          context.Context
	Client           *http.Client
	UpstreamURL      string
	Method           string
	Body             []byte
	Headers          map[string]string // auth and other headers to send upstream
	Timeouts         ParsedTimeouts
	TokenUsage       *TokenUsage       // filled in from response (streaming or non-streaming)
	StreamingMetrics *StreamingMetrics // filled in for streaming responses (TTFT, chunk count)
	// StreamFlavor selects the family-correct terminal event on mid-stream
	// failure (#195): streamFlavorAnthropic | streamFlavorResponses |
	// streamFlavorChat. Empty behaves like chat (emit nothing).
	StreamFlavor string
	// OpenAICacheWrites: the provider this dispatch goes to is one whose
	// OpenAI-format cache-write counts are interpreted (#584).
	OpenAICacheWrites bool
	// StoreOverridden: Body carries "store": true in place of another value
	// the client wrote (responses_store_mode: force_true). Forward does not
	// read it. It travels with the body it describes, so that the record of
	// each attempt says what that attempt was sent (#766).
	StoreOverridden bool
	// Estimate is what admission reckoned for this dispatch: the entry that
	// was asked and each fallback candidate has its own. Forward does not read
	// it. It is what the request books when this attempt answers without
	// usage it can bill (#760).
	Estimate float64
}

// Forward sends the request to the upstream provider and writes the response to w.
// For streaming responses it passes through bytes and flushes incrementally; token usage is captured when present.
//
// Timeout semantics (#217): request_timeout bounds the whole exchange for
// non-streaming responses, enforced via a cancelable child context rather than
// http.Client.Timeout (which cannot distinguish streams). Once the response is
// identified as a live SSE stream, the total bound is released and
// stream_idle_timeout takes over: a healthy stream may run past
// request_timeout as long as the provider keeps sending; silence longer than
// the idle timeout aborts with a family-correct terminal event.
func Forward(w http.ResponseWriter, p ForwardParams) error {
	// The usage is this dispatch's: a retry or a fallback candidate starts
	// from nothing, so neither the counts nor an invalid usage block of an
	// earlier attempt are accounted to the attempt that answered.
	if p.TokenUsage != nil {
		*p.TokenUsage = TokenUsage{OpenAICacheWrites: p.OpenAICacheWrites}
	}
	if p.Client == nil {
		p.Client = &http.Client{} // timeouts are enforced via reqCtx below
	}

	reqCtx, cancel := context.WithCancel(p.Context)
	defer cancel()
	wd := newGatewayWatchdog(cancel, p.Timeouts.RequestTimeout, p.Timeouts.StreamIdleTimeout)
	defer wd.stop()

	var connected atomic.Bool
	traced := httptrace.WithClientTrace(reqCtx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { connected.Store(true) }})
	bodyReader := io.NopCloser(bytes.NewReader(p.Body))
	req, err := http.NewRequestWithContext(traced, p.Method, p.UpstreamURL, bodyReader)
	if err != nil {
		return err
	}
	req.ContentLength = int64(len(p.Body))
	for k, v := range p.Headers {
		if strings.EqualFold(k, "Accept-Encoding") {
			continue // let Go's transport manage compression transparently
		}
		req.Header.Set(k, v)
	}
	// Content-Type from body if not set
	if req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}

	// #nosec G704 -- upstream URL is from gateway config (provider base URL), not user-controlled
	streamStart := time.Now()
	resp, err := p.Client.Do(req)
	if err != nil {
		if !connected.Load() {
			return notDispatchedError{wd.mapErr(err)}
		}
		return wd.mapErr(err)
	}
	defer resp.Body.Close()

	// Copy response headers to client (including rate-limit headers)
	copyResponseHeaders(w, resp.Header, p.Headers)
	w.WriteHeader(resp.StatusCode)

	// Only treat as streaming when response is actually SSE. Many upstreams use
	// Transfer-Encoding: chunked for normal JSON responses; using that would
	// misroute to streamCopy and break token usage parsing (and cost/evidence).
	// Never stream 4xx/5xx: read the full body so the client gets a decompressed,
	// readable error (avoids 404 + raw gzip/binary being shown as garbage).
	contentType := resp.Header.Get("Content-Type")
	isStream := resp.StatusCode < 400 && strings.Contains(contentType, "text/event-stream")

	if isStream {
		return wd.mapErr(streamCopy(reqCtx, w, wd.streamBody(resp.Body), streamStart, p.TokenUsage, p.StreamingMetrics, resp.Header.Get("X-Request-Id"), p.StreamFlavor, wd))
	}

	// Non-streaming: read full body, parse usage if present, then write
	all, err := io.ReadAll(resp.Body)
	if err != nil {
		return wd.mapErr(err)
	}
	if p.TokenUsage != nil {
		parseUsageFromJSON(all, resp.Header.Get("X-Request-Id"), p.TokenUsage)
	}
	_, err = w.Write(all)
	return err
}

func copyResponseHeaders(w http.ResponseWriter, from http.Header, upstreamHeaders map[string]string) {
	// Forward rate-limit and other provider headers. Retry-After and the
	// Anthropic request-id/token-remaining/reset headers matter for client
	// backoff during 429s; dropping them breaks coding-agent retry behavior.
	for _, h := range []string{
		"Content-Type", "X-Request-Id", "Request-Id", "Anthropic-Request-Id", "Retry-After",
		"x-ratelimit-limit-requests", "x-ratelimit-remaining-requests", "x-ratelimit-reset-requests",
		"anthropic-ratelimit-requests-limit", "anthropic-ratelimit-requests-remaining", "anthropic-ratelimit-requests-reset",
		"anthropic-ratelimit-tokens-limit", "anthropic-ratelimit-tokens-remaining", "anthropic-ratelimit-tokens-reset",
	} {
		if v := from.Get(h); v != "" {
			w.Header().Set(h, v)
		}
	}
}

// notDispatchedError marks a Forward that failed before the transport had a
// connection to write the request on (dial, DNS, TLS handshake, egress
// guard): no byte of it reached a provider (#575 R7). Anything later may
// have been written and stays an unknown outcome.
type notDispatchedError struct{ error }

func (e notDispatchedError) Unwrap() error { return e.error }

// gatewayTimeoutError marks a timeout the gateway itself enforced: the total
// request_timeout or the stream_idle_timeout (#217). It unwraps to
// context.DeadlineExceeded and reports Timeout() true so failover
// classification (ClassTimeout, transient) matches the pre-#217
// http.Client.Timeout behavior — never context.Canceled, which classifies as
// a non-transient client disconnect.
type gatewayTimeoutError struct{ msg string }

func (e *gatewayTimeoutError) Error() string { return e.msg }
func (e *gatewayTimeoutError) Unwrap() error { return context.DeadlineExceeded }
func (e *gatewayTimeoutError) Timeout() bool { return true }

// gatewayWatchdog enforces request_timeout and stream_idle_timeout for one
// Forward call by canceling the upstream request's child context (#217).
// Canceling the child unblocks a read parked inside bufio.Scanner and aborts
// the in-flight request without touching the caller's context, so evidence,
// session accounting, and metrics still run after an abort.
type gatewayWatchdog struct {
	cancel     context.CancelFunc
	total      time.Duration
	idle       time.Duration
	totalTimer *time.Timer
	idleTimer  *time.Timer
	totalFired atomic.Bool
	idleFired  atomic.Bool
}

func newGatewayWatchdog(cancel context.CancelFunc, total, idle time.Duration) *gatewayWatchdog {
	wd := &gatewayWatchdog{cancel: cancel, total: total, idle: idle}
	if total > 0 {
		wd.totalTimer = time.AfterFunc(total, func() {
			wd.totalFired.Store(true)
			cancel()
		})
	}
	return wd
}

func (wd *gatewayWatchdog) stop() {
	if wd.totalTimer != nil {
		wd.totalTimer.Stop()
	}
	if wd.idleTimer != nil {
		wd.idleTimer.Stop()
	}
}

// streamBody switches enforcement from total duration to idle silence: the
// response is a live SSE stream, so request_timeout no longer applies. The
// returned reader arms the idle timer only while a Read is blocked on the
// upstream — a slow client (write backpressure) never trips it — and re-arms
// on every read, not per SSE event, since one large event spans many reads.
// stream_idle_timeout <= 0 disables idle enforcement (the outer server
// write timeout remains the only ceiling).
func (wd *gatewayWatchdog) streamBody(r io.Reader) io.Reader {
	if wd.totalTimer != nil {
		wd.totalTimer.Stop()
	}
	if wd.idle <= 0 {
		return r
	}
	wd.idleTimer = time.AfterFunc(wd.idle, func() {
		wd.idleFired.Store(true)
		wd.cancel()
	})
	wd.idleTimer.Stop()
	return &idleResetReader{r: r, wd: wd}
}

// mapErr rewrites errors caused by a watchdog cancellation into a
// gatewayTimeoutError so evidence and logs say what actually happened
// ("stream idle timeout", not "context canceled") and failover still
// classifies the attempt as a transient timeout.
func (wd *gatewayWatchdog) mapErr(err error) error {
	if err == nil {
		return nil
	}
	if wd.idleFired.Load() {
		return &gatewayTimeoutError{msg: fmt.Sprintf("stream idle timeout: no data from provider for %s", wd.idle)}
	}
	if wd.totalFired.Load() {
		return &gatewayTimeoutError{msg: fmt.Sprintf("gateway request timeout after %s", wd.total)}
	}
	return err
}

// terminalMessage picks the terminal-event message for a dying stream.
// Nil-safe: a nil watchdog always returns the fallback.
func (wd *gatewayWatchdog) terminalMessage(fallback string) string {
	if wd == nil {
		return fallback
	}
	if wd.idleFired.Load() {
		return "stream idle timeout: no data from provider"
	}
	if wd.totalFired.Load() {
		return "gateway request timeout"
	}
	return fallback
}

// idleResetReader arms the watchdog's idle timer for the duration of each
// blocking Read and disarms it as soon as data arrives.
type idleResetReader struct {
	r  io.Reader
	wd *gatewayWatchdog
}

func (ir *idleResetReader) Read(p []byte) (int, error) {
	ir.wd.idleTimer.Reset(ir.wd.idle)
	n, err := ir.r.Read(p)
	ir.wd.idleTimer.Stop()
	return n, err
}

// streamCopy copies the SSE stream to w, flushing after each event, and extracts token usage when seen.
// streamStart is when the HTTP request was sent (for TTFT). If streamingMetrics is non-nil, TTFT is set
// on the first content-bearing SSE event. On mid-stream failure a family-correct
// terminal event is emitted per flavor (#195) so clients see an explicit error
// instead of a silently truncated stream. wd (nil-safe) refines the terminal
// message when the gateway's own idle/total watchdog caused the abort (#217).
func streamCopy(ctx context.Context, w http.ResponseWriter, r io.Reader, streamStart time.Time, usage *TokenUsage, streamingMetrics *StreamingMetrics, requestID string, flavor string, wd *gatewayWatchdog) error {
	flusher, ok := w.(http.Flusher)
	if !ok {
		// Fallback: copy without flush
		_, err := io.Copy(w, r)
		if err != nil {
			writeStreamTerminalError(w, nil, flavor, wd.terminalMessage("upstream stream interrupted"))
		}
		return err
	}

	scanner := bufio.NewScanner(r)
	scanner.Buffer(nil, 512*1024) // allow large tokens in one line
	var buf []byte
	for scanner.Scan() {
		select {
		case <-ctx.Done():
			writeStreamTerminalError(w, flusher, flavor, wd.terminalMessage("stream interrupted by gateway"))
			return ctx.Err()
		default:
		}
		line := scanner.Bytes()
		buf = append(buf, line...)
		buf = append(buf, '\n')
		// Flush on empty line (end of SSE event)
		if len(line) == 0 {
			// Record time to first content-bearing chunk (TTFT) on first event that has data
			if streamingMetrics != nil && streamingMetrics.TTFT == 0 && hasContentData(buf) {
				streamingMetrics.TTFT = time.Since(streamStart)
			}
			if streamingMetrics != nil && hasContentData(buf) {
				streamingMetrics.ChunkCount++
			}
			// #nosec G705 -- proxy forwards upstream LLM response; Content-Type controlled by upstream
			if _, err := w.Write(buf); err != nil {
				return err
			}
			flusher.Flush()
			// Try to extract usage from data line (OpenAI final chunk or Anthropic message_delta)
			if usage != nil {
				extractUsageFromSSELine(buf, usage)
			}
			buf = buf[:0]
		}
	}
	if len(buf) > 0 {
		// #nosec G705 -- proxy forwards upstream LLM response; Content-Type controlled by upstream
		_, _ = w.Write(buf)
		flusher.Flush()
	}
	if err := scanner.Err(); err != nil {
		// Upstream died mid-stream. Without a terminal event the client sees a
		// truncated-but-"successful" stream: Codex retry-loops waiting for
		// response.completed; Anthropic SDKs hang until their own timeout.
		writeStreamTerminalError(w, flusher, flavor, wd.terminalMessage("upstream connection lost mid-stream"))
		return err
	}
	return nil
}

// writeStreamTerminalError emits the family-correct terminal SSE event after a
// mid-stream failure (#195). Anthropic streams get the documented `event:
// error`; Responses streams get `response.failed` (the terminal event Codex
// waits for). Chat Completions has no standard mid-stream error event, so
// nothing is emitted for that flavor — the truncation is documented in
// LIMITATIONS.md. Messages are gateway-authored constants plus a fixed reason;
// no upstream error text (which could contain anything) is ever forwarded.
func writeStreamTerminalError(w http.ResponseWriter, flusher http.Flusher, flavor, message string) {
	var event string
	switch flavor {
	case streamFlavorAnthropic:
		payload, _ := json.Marshal(map[string]interface{}{
			"type":  "error",
			"error": map[string]string{"type": "api_error", "message": message},
		})
		event = "event: error\ndata: " + string(payload) + "\n\n"
	case streamFlavorResponses:
		payload, _ := json.Marshal(map[string]interface{}{
			"type": "response.failed",
			"response": map[string]interface{}{
				"status": "failed",
				"error":  map[string]string{"code": "upstream_error", "message": message},
			},
		})
		event = "event: response.failed\ndata: " + string(payload) + "\n\n"
	default:
		return
	}
	// The stream may have died mid-event, leaving an unterminated partial
	// event on the wire; without a separator, SSE parsers would fold the
	// terminal event's lines into that partial and never dispatch the error.
	// A leading blank line closes any pending event (and dispatches nothing
	// when none is pending), so the terminal event always parses as its own
	// event (#393).
	event = "\n\n" + event
	// A terminal event written through an uncommitted failover writer would
	// count as the first body byte of a 200, committing the response and
	// permanently disabling failover for a stream that delivered nothing
	// (#217). It is dropped: a fallback takes over, or the give-up path
	// answers with an explicit HTTP error while the status is still unsent.
	if s, ok := w.(interface{ suppressTerminalEvent() bool }); ok && s.suppressTerminalEvent() {
		return
	}
	//nolint:gosec // G705: gateway-authored constant SSE error event, not upstream content
	_, _ = w.Write([]byte(event))
	if flusher != nil {
		flusher.Flush()
	}
}

// hasContentData returns true if the SSE buffer contains a data: line with JSON that has content
// (e.g. choices[].delta.content for OpenAI or content_block.delta.text for Anthropic).
func hasContentData(buf []byte) bool {
	lines := bytes.Split(buf, []byte("\n"))
	for _, line := range lines {
		line = bytes.TrimSpace(line)
		if !bytes.HasPrefix(line, []byte("data: ")) {
			continue
		}
		payload := bytes.TrimPrefix(line, []byte("data: "))
		payload = bytes.TrimSpace(payload)
		if bytes.Equal(payload, []byte("[DONE]")) {
			continue
		}
		var m map[string]interface{}
		if err := json.Unmarshal(payload, &m); err != nil {
			continue
		}
		// OpenAI: choices[0].delta.content
		if choices, _ := m["choices"].([]interface{}); len(choices) > 0 {
			if choice, _ := choices[0].(map[string]interface{}); choice != nil {
				if delta, _ := choice["delta"].(map[string]interface{}); delta != nil {
					if _, has := delta["content"]; has {
						return true
					}
				}
			}
		}
		// Anthropic: type content_block_delta and delta.text
		if typ, _ := m["type"].(string); typ == "content_block_delta" {
			if delta, _ := m["delta"].(map[string]interface{}); delta != nil {
				if _, has := delta["text"]; has {
					return true
				}
			}
		}
	}
	return false
}

func extractUsageFromSSELine(block []byte, usage *TokenUsage) {
	// Block may contain multiple lines (event: ...\ndata: {...}). Find data: lines.
	lines := bytes.Split(block, []byte("\n"))
	for _, line := range lines {
		line = bytes.TrimSpace(line)
		if !bytes.HasPrefix(line, []byte("data: ")) {
			continue
		}
		payload := bytes.TrimPrefix(line, []byte("data: "))
		payload = bytes.TrimSpace(payload)
		if bytes.Equal(payload, []byte("[DONE]")) {
			continue
		}
		extractUsageFromJSONPayload(payload, usage)
	}
}

func extractUsageFromJSONPayload(payload []byte, usage *TokenUsage) {
	m, ok := decodeUsageJSON(payload)
	if !ok {
		return
	}
	applyStreamUsage(m, usage)
	usage.readAnswer(m)
}

// applyStreamUsage reads the counts of one stream event.
func applyStreamUsage(m map[string]interface{}, usage *TokenUsage) {
	if usage.Invalid {
		return
	}
	// Anthropic events are typed and must be handled before the generic
	// top-level "usage" branch: a real message_delta event carries usage as a
	// top-level sibling of "delta", so the OpenAI branch would match it, find
	// no prompt/completion tokens, and return — losing output tokens entirely.
	switch typ, _ := m["type"].(string); typ {
	case "message_start":
		// message_start carries message.usage with input and cache tokens.
		if msg, ok := m["message"].(map[string]interface{}); ok {
			if u, ok := msg["usage"].(map[string]interface{}); ok {
				applyAnthropicUsage(u, usage)
			}
		}
		return
	case "message_delta":
		if u, ok := m["usage"].(map[string]interface{}); ok {
			applyAnthropicDelta(u, usage)
		}
		return
	case "response.completed", "response.incomplete":
		// OpenAI Responses API streaming: usage arrives nested under "response"
		// only in the terminal event (Codex always streams; without this its
		// cost is estimate-only).
		if resp, ok := m["response"].(map[string]interface{}); ok {
			if u, ok := resp["usage"].(map[string]interface{}); ok {
				applyOpenAIUsage(u, usage)
			}
		}
		return
	}
	// OpenAI chat-completions usage at top level (final chunk with include_usage).
	if u, ok := m["usage"].(map[string]interface{}); ok {
		applyOpenAIUsage(u, usage)
	}
}

// applyAnthropicUsage reads an Anthropic usage object. input_tokens EXCLUDES
// cache tokens; cache_creation_input_tokens / cache_read_input_tokens are the
// write/read counts. Values map to TokenUsage directly (no subtraction).
//
// When the object carries the cache_creation breakdown by retention class,
// its counts must add up to cache_creation_input_tokens, as the provider
// documents: a breakdown that contradicts the total leaves no way to tell
// which of the two was charged. The 1-hour class is the extended part; a
// write with no breakdown, or in a class Talon does not know, has an unknown
// class.
func applyAnthropicUsage(u map[string]interface{}, usage *TokenUsage) {
	var c usageCounts
	in, _ := c.count(u, "input_tokens")
	out, _ := c.count(u, "output_tokens")
	cacheWrite, hasWrite := c.count(u, "cache_creation_input_tokens")
	cacheRead, hasRead := c.count(u, "cache_read_input_tokens")
	extended, classed := 0, 0
	if classes, ok := u["cache_creation"].(map[string]interface{}); ok {
		sum := 0
		for key, v := range classes {
			switch v.(type) {
			case json.Number, float64:
			default:
				continue
			}
			n, _ := c.count(classes, key)
			sum += n
			switch key {
			case "ephemeral_5m_input_tokens":
				classed += n
			case "ephemeral_1h_input_tokens":
				classed += n
				extended = n
			}
		}
		if sum != cacheWrite {
			c.invalid = true
		}
	}
	if c.invalid {
		usage.invalidate()
		return
	}
	if in > 0 {
		usage.Input = in
	}
	if out > 0 {
		usage.Output = out
	}
	if cacheWrite > 0 {
		usage.CacheWrite = cacheWrite
	}
	if cacheRead > 0 {
		usage.CacheRead = cacheRead
	}
	usage.setCacheFacts(extended, classed != cacheWrite, hasWrite && hasRead)
}

// applyAnthropicDelta reads the usage of a message_delta event. Its counts are
// those of the whole answer so far: a server tool sends the grown conversation
// to the model again, and message_start has counted the first prompt only. A
// count the event leaves out, as it does for most answers, or repeats as zero
// stays that of message_start, and so do the retention classes of a write.
func applyAnthropicDelta(u map[string]interface{}, usage *TokenUsage) {
	start := *usage
	applyAnthropicUsage(u, usage)
	if usage.Invalid {
		return
	}
	// A breakdown is that of the answer when the event counts a write. Beside
	// a write of zero it is zero as well: it says nothing about the classes of
	// what message_start counted, least of all that they were the cheaper one.
	written, _ := (&usageCounts{}).count(u, "cache_creation_input_tokens")
	if _, classed := u["cache_creation"].(map[string]interface{}); classed && written > 0 {
		return
	}
	// Without a breakdown, the classes of message_start hold while nothing
	// more was written.
	extended, unknown := start.CacheWriteExtended, start.WriteClassUnknown
	if usage.CacheWrite != start.CacheWrite {
		extended, unknown = 0, true
	}
	reported := u["cache_creation_input_tokens"] != nil && u["cache_read_input_tokens"] != nil
	usage.setCacheFacts(extended, unknown, reported || start.CacheReported)
}

// setCacheFacts records what a valid usage block said about its cache
// writes and whether its cache counts are reported facts. A write whose
// class is unknown is not a reported breakdown.
func (u *TokenUsage) setCacheFacts(extended int, classUnknown, fieldsReported bool) {
	u.CacheWriteExtended, u.WriteClassUnknown = 0, false
	if u.CacheWrite > 0 {
		u.CacheWriteExtended, u.WriteClassUnknown = extended, classUnknown
		if classUnknown {
			u.CacheWriteExtended = 0
		}
	}
	u.CacheReported = fieldsReported && !u.WriteClassUnknown
	u.CacheIncomplete = !u.CacheReported && (u.CacheRead > 0 || u.CacheWrite > 0)
}

// applyOpenAIUsage reads an OpenAI usage object (Chat Completions or Responses
// API). cached_tokens is a SUBSET of prompt/input tokens, so Input is
// normalized to prompt_tokens − cached_tokens and the cached count becomes
// CacheRead. A cached count above the prompt it is a part of is a
// contradiction, not a prompt of zero fresh tokens.
//
// Cache writes (#584) are read only for a qualified provider
// (OpenAICacheWrites), which documents cache_write_tokens as part of the
// prompt/input breakdown: Input is then also less the write count. The
// Responses API adds the retention breakdown; Chat Completions writes only
// the standard class. For any other provider a write count is not
// interpreted and its tokens stay fresh input.
func applyOpenAIUsage(u map[string]interface{}, usage *TokenUsage) {
	var c usageCounts
	prompt, _ := c.count(u, "prompt_tokens")
	if prompt == 0 {
		prompt, _ = c.count(u, "input_tokens") // Responses API naming
	}
	details, _ := u["prompt_tokens_details"].(map[string]interface{})
	responses := false
	if details == nil {
		details, responses = u["input_tokens_details"].(map[string]interface{})
	}
	cached, hasCached := 0, false
	write, extended, classUnknown, reported := 0, 0, false, false
	usage.CacheWriteUnreported = false
	if details != nil {
		cached, hasCached = c.count(details, "cached_tokens")
		reported = hasCached
		if usage.OpenAICacheWrites && responses {
			write, extended, classUnknown = openAICacheWrites(&c, details)
		} else {
			write, classUnknown, reported = openAIChatCacheWrites(&c, details, usage.OpenAICacheWrites, reported)
		}
		if usage.OpenAICacheWrites {
			_, hasWrite := c.count(details, "cache_write_tokens")
			usage.CacheWriteUnreported = !hasWrite
		}
	}
	out, _ := c.count(u, "completion_tokens")
	if out == 0 {
		out, _ = c.count(u, "output_tokens")
	}
	if c.invalid || cached+write > prompt {
		usage.invalidate()
		return
	}
	if prompt > 0 {
		usage.Input = prompt - cached - write
	}
	if cached > 0 {
		usage.CacheRead = cached
	}
	if write > 0 {
		usage.CacheWrite = write
	}
	if out > 0 {
		usage.Output = out
	}
	usage.setCacheFacts(extended, classUnknown, reported)
}

// openAIChatCacheWrites handles a write count outside the Responses shape.
// For the qualified provider it is the Chat Completions field, documented as
// part of the prompt-token breakdown and written only with the standard
// 30-minute retention. For any other provider a write count above zero is
// not interpreted: its tokens stay fresh input, and nothing about the
// block's cache accounting is a reported fact.
func openAIChatCacheWrites(c *usageCounts, details map[string]interface{}, qualified, reported bool) (write int, classUnknown, stillReported bool) {
	if qualified {
		write, _ = c.count(details, "cache_write_tokens")
		return write, false, reported
	}
	var peek usageCounts
	if n, _ := peek.count(details, "cache_write_tokens"); n > 0 || peek.invalid {
		return 0, false, false
	}
	return 0, false, reported
}

// openAICacheWrites reads the Responses API write count and its retention
// breakdown (30-minute standard, 12-hour extended). The breakdown must add
// up to the write count; a write without one has an unknown class.
func openAICacheWrites(c *usageCounts, details map[string]interface{}) (write, extended int, classUnknown bool) {
	write, _ = c.count(details, "cache_write_tokens")
	classes, ok := details["cache_write_tokens_details"].(map[string]interface{})
	if !ok {
		return write, 0, write > 0
	}
	standard, _ := c.count(classes, "ttl_30m_tokens")
	extended, _ = c.count(classes, "ttl_12h_tokens")
	if standard+extended != write {
		c.invalid = true
	}
	return write, extended, false
}

func parseUsageFromJSON(body []byte, _ string, usage *TokenUsage) {
	if usage.Invalid {
		return
	}
	m, ok := decodeUsageJSON(body)
	if !ok {
		return
	}
	applyBodyUsage(m, usage)
	usage.readAnswer(m)
}

// applyBodyUsage reads the counts of a whole response.
func applyBodyUsage(m map[string]interface{}, usage *TokenUsage) {
	if u, ok := m["usage"].(map[string]interface{}); ok {
		// Anthropic reports cache tokens as separate (non-subset) counts, so it
		// must not go through the OpenAI subset normalization. Route by the
		// presence of Anthropic cache-token keys; both families' non-cache
		// shape ({input,output}_tokens) is handled correctly by applyOpenAIUsage.
		_, hasCacheWrite := u["cache_creation_input_tokens"]
		_, hasCacheRead := u["cache_read_input_tokens"]
		if hasCacheWrite || hasCacheRead {
			applyAnthropicUsage(u, usage)
		} else {
			applyOpenAIUsage(u, usage)
		}
		return
	}
	// Anthropic /v1/messages/count_tokens responds {"input_tokens": N} with no
	// usage wrapper; record the count so evidence carries a meaningful token
	// figure (the request itself is free — cost is zeroed by the agent).
	var c usageCounts
	n, _ := c.count(m, "input_tokens")
	if c.invalid {
		usage.invalidate()
		return
	}
	if n > 0 {
		usage.Input = n
	}
}

// HTTPClientForGateway returns an http.Client with gateway timeouts.
// When transport is non-nil it wraps the timeout-aware base transport
// (e.g. air-gap egress guard layered on top of the ResponseHeaderTimeout transport).
func HTTPClientForGateway(timeouts ParsedTimeouts, transport http.RoundTripper) *http.Client {
	base := &http.Transport{
		// connect_timeout bounds connection establishment: TCP dial plus TLS
		// handshake. It must not bound the header wait — non-streaming LLM
		// calls routinely take >10s to first byte (#230).
		DialContext: (&net.Dialer{
			Timeout:   timeouts.ConnectTimeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout:   timeouts.ConnectTimeout,
		ResponseHeaderTimeout: timeouts.ResponseHeaderTimeout,
		// A custom DialContext disables the automatic HTTP/2 upgrade; keep h2
		// for upstreams that negotiate it (OpenAI, Anthropic).
		ForceAttemptHTTP2: true,
	}
	var rt http.RoundTripper = base
	if transport != nil {
		if guard, ok := transport.(interface{ SetBase(http.RoundTripper) }); ok {
			guard.SetBase(base)
		}
		rt = transport
	}
	return &http.Client{
		// No http.Client.Timeout: request_timeout and stream_idle_timeout are
		// enforced per-request in Forward via context cancellation, so a
		// healthy SSE stream is bounded by idle silence instead of being
		// hard-cut at request_timeout (#217).
		Transport: rt,
	}
}
