package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/rs/zerolog/log"

	"github.com/dativo-io/talon/internal/classifier"
	"github.com/dativo-io/talon/internal/classifier/adapter"
	"github.com/dativo-io/talon/internal/evidence"
)

// ResponsePIIScanResult captures what the response PII scanner found.
// Entities and Tier stay in memory only (used to build data-flow evidence
// digests); they are never serialized or persisted with raw values.
type ResponsePIIScanResult struct {
	PIIDetected bool
	PIITypes    []string
	Redacted    bool
	Blocked     bool
	// Entities are the merged (non-overlapping) entity spans from the
	// response content scan. In-memory only.
	Entities []classifier.PIIEntity
	// Tier is the response content classification tier (0-2).
	Tier int
	// ScannerFailure is set when the scan engine itself failed and the
	// response was blocked fail-closed (no raw error details, evidence-safe).
	ScannerFailure string
	// BlockReason is the machine reason recorded in evidence when Blocked:
	// output_pii_blocked | output_residual_pii_after_redaction |
	// output_scanner_unavailable.
	BlockReason string
	// Action is the configured response_pii_action the scan ran under
	// (warn | redact | block); empty when no response scan ran.
	Action string
	// Enforcement, Streamed, Status, IncompleteReason, BytesObserved and
	// CaptureLimit are the response_scan evidence facts (#476): whether the
	// scan could still change what the client received, and whether it
	// covered the whole model output. See evidence.ResponseScan.
	Enforcement      string
	Streamed         bool
	Status           string
	IncompleteReason string
	BytesObserved    int64
	CaptureLimit     int64
	// RawText: no field extractor reads the 2xx body, so a preventive scan
	// read it whole (#575); recorded as the response_text_body_scanned
	// annotation.
	RawText bool
}

// newResponseScanResult seeds a result for a response scan that is about to
// run under action: warn observes (never alters bytes), redact and block are
// preventive (the response is held until the verdict).
func newResponseScanResult(action string, streamed bool) *ResponsePIIScanResult {
	enforcement := evidence.ResponseScanEnforcementPreventive
	if action == "warn" {
		enforcement = evidence.ResponseScanEnforcementObservation
	}
	return &ResponsePIIScanResult{Action: action, Enforcement: enforcement, Streamed: streamed, Status: evidence.ResponseScanStatusComplete}
}

// responseCapture wraps an http.ResponseWriter to capture the response body
// for non-streaming responses, allowing post-write PII scanning.
type responseCapture struct {
	http.ResponseWriter
	body       bytes.Buffer
	statusCode int
	written    bool
}

func (rc *responseCapture) WriteHeader(code int) {
	rc.statusCode = code
}

func (rc *responseCapture) Write(b []byte) (int, error) {
	rc.written = true
	// net/http defaults an unset status to 200 on first Write; mirror that so
	// downstream checks (e.g. cache-on-200) see the effective status.
	if rc.statusCode == 0 {
		rc.statusCode = http.StatusOK
	}
	return rc.body.Write(b)
}

func (rc *responseCapture) Flush() {}

// flushTo writes the (possibly modified) body to the real writer.
func (rc *responseCapture) flushTo(w http.ResponseWriter) {
	if rc.statusCode != 0 {
		w.WriteHeader(rc.statusCode)
	}
	//nolint:gosec // G705: API response body (JSON), not HTML; gateway passthrough
	_, _ = w.Write(rc.body.Bytes())
}

// scanResponseForPII scans only the LLM-generated content fields in a non-streaming
// response body for PII and applies the action. API envelope fields (id, created,
// usage, model, etc.) are never scanned, preventing false positives on timestamps
// and token counts. apiFamily selects the provider-native error envelope for
// any block body it returns (#195) — "anthropic" or "openai". Under block or
// redact, a 2xx body no field extractor reads is scanned whole (#575);
// status is the upstream HTTP status.
//
//nolint:gocyclo // action dispatch + fail-closed scanner-error branches are kept together
func scanResponseForPII(ctx context.Context, apiFamily string, status int, body []byte, action string, scanner classifier.Facade) ([]byte, *ResponsePIIScanResult) {
	if scanner == nil || action == "allow" || action == "" {
		return body, &ResponsePIIScanResult{}
	}
	result := newResponseScanResult(action, false)

	contentText := extractResponseContentText(body)
	if contentText == "" && preventive(action) && status/100 == 2 && !readableModelResponse(body) {
		contentText = unreadBodyText(body)
		result.RawText = contentText != ""
	}
	if contentText == "" {
		result.markIncomplete(evidence.ResponseScanIncompleteNoTextContent)
		return body, result
	}

	cls, scanErr := scanner.Analyze(ctx, contentText)
	if scanErr != nil {
		// The scan gates egress for block/redact: fail closed. warn never
		// gates, so the response passes and the observation is recorded as
		// incomplete rather than clean.
		result.markIncomplete(evidence.ResponseScanIncompleteScannerUnavailable)
		result.ScannerFailure = scannerFailureKind(scanErr)
		if action == "block" || action == "redact" {
			result.Blocked = true
			result.BlockReason = "output_scanner_unavailable"
			log.Warn().Err(scanErr).Msg("response_pii_scanner_unavailable_blocked")
			return scannerUnavailableBody(apiFamily), result
		}
		log.Warn().Err(scanErr).Msg("response_pii_scanner_unavailable_warn")
		return body, result
	}
	if cls == nil || !cls.HasPII {
		return body, result
	}

	result.PIIDetected = true
	result.Entities = classifier.MergeEntitySpans(contentText, cls.Entities)
	result.Entities = applyDefaultFieldPath(result.Entities, "response.content")
	result.Tier = cls.Tier
	result.PIITypes = uniqueSortedEntityTypes(cls.Entities)

	switch action {
	case "redact":
		var modified []byte
		var redactErr error
		if result.RawText {
			modified, redactErr = redactUnreadBody(ctx, body, scanner)
		} else {
			modified, redactErr = redactResponseContentFields(ctx, body, scanner)
		}
		if errors.Is(redactErr, errUnsafeRedaction) {
			result.Redacted = true
			result.Blocked = true
			result.BlockReason = "output_residual_pii_after_redaction"
			log.Warn().Strs("pii_types", result.PIITypes).Msg("response_pii_unredactable_blocked")
			return providerErrorBody(apiFamily, http.StatusUnavailableForLegalReasons,
				"Response blocked: recognized PII cannot be redacted without corrupting the response", "pii_policy_violation"), result
		}
		if redactErr != nil {
			result.Redacted = true
			result.Blocked = true
			result.ScannerFailure = scannerFailureKind(redactErr)
			result.BlockReason = "output_scanner_unavailable"
			log.Warn().Err(redactErr).Msg("response_pii_redaction_failed_blocked")
			return scannerUnavailableBody(apiFamily), result
		}
		redactedText := extractResponseContentText(modified)
		if result.RawText {
			redactedText = unreadBodyText(modified)
		}
		if err := scanner.VerifyEgress(ctx, redactedText); err != nil {
			blocked := providerErrorBody(apiFamily, http.StatusUnavailableForLegalReasons,
				residualPIIBlockMessage("Response blocked: recognized PII remains after redaction", classifier.ResidualTypes(err)),
				"pii_policy_violation")
			result.Redacted = true
			result.Blocked = true
			result.BlockReason = "output_residual_pii_after_redaction"
			log.Warn().
				Strs("pii_types", classifier.ResidualTypes(err)).
				Msg("response_pii_residual_blocked")
			return blocked, result
		}
		result.Redacted = true
		log.Info().
			Strs("pii_types", result.PIITypes).
			Msg("response_pii_redacted")
		return modified, result

	case "block":
		blocked := providerErrorBody(apiFamily, http.StatusUnavailableForLegalReasons,
			"Response blocked: contains PII that violates policy", "pii_policy_violation")
		result.Redacted = true
		result.Blocked = true
		result.BlockReason = "output_pii_blocked"
		log.Warn().
			Strs("pii_types", result.PIITypes).
			Msg("response_pii_blocked")
		return blocked, result

	case "warn":
		log.Warn().
			Strs("pii_types", result.PIITypes).
			Msg("response_pii_detected_warn")
		return body, result
	}

	return body, result
}

// scannerUnavailableBody is the provider-native JSON error returned when the
// PII scan engine failed and the response was blocked fail-closed (#195).
func scannerUnavailableBody(apiFamily string) []byte {
	return providerErrorBody(apiFamily, http.StatusBadGateway,
		"Response blocked: PII scanner unavailable (fail-closed)", "scanner_unavailable")
}

// scannerFailureKind returns the typed adapter failure kind (timeout,
// transport, status, decode, validation) for evidence, falling back to the
// generic scanner_unavailable for non-adapter engines.
func scannerFailureKind(err error) string {
	if kind := adapter.FailureKind(err); kind != "" {
		return kind
	}
	return "scanner_unavailable"
}

func residualPIIBlockMessage(prefix string, types []string) string {
	remediation := " Remediation required: use approval workflow to adjust policy or content, re-run redaction, then re-scan."
	if len(types) == 0 {
		return prefix + "." + remediation
	}
	return prefix + " (types: " + strings.Join(types, ", ") + ")." + remediation
}

func applyDefaultFieldPath(entities []classifier.PIIEntity, fieldPath string) []classifier.PIIEntity {
	if len(entities) == 0 {
		return entities
	}
	out := make([]classifier.PIIEntity, 0, len(entities))
	for _, e := range entities {
		cpy := e
		if cpy.FieldPath == "" {
			cpy.FieldPath = fieldPath
		}
		out = append(out, cpy)
	}
	return out
}

// extractResponseContentText extracts only the LLM-generated text from a
// non-streaming response, covering OpenAI and Anthropic response shapes:
// message text and the arguments of the tool calls the model makes.
func extractResponseContentText(body []byte) string {
	var m map[string]interface{}
	if err := json.Unmarshal(body, &m); err != nil {
		return ""
	}

	var sb strings.Builder

	// OpenAI Chat Completions: choices[].message.content
	if choices, ok := m["choices"].([]interface{}); ok {
		for _, c := range choices {
			choice, ok := c.(map[string]interface{})
			if !ok {
				continue
			}
			if msg, ok := choice["message"].(map[string]interface{}); ok {
				sb.WriteString(contentFieldToText(msg["content"]))
				calls, _ := msg["tool_calls"].([]interface{})
				for _, c := range calls {
					if fn, ok := asMap(c)["function"].(map[string]interface{}); ok {
						args, _ := fn["arguments"].(string)
						appendText(&sb, argumentsText(args))
					}
				}
			}
		}
	}

	// Anthropic: content[].text
	extractAnthropicContentText(m, &sb)

	// OpenAI Responses API: output[].content[].text (type "output_text")
	extractResponsesOutputText(m, &sb)

	return sb.String()
}

// extractAnthropicContentText appends Anthropic content[].text blocks.
func extractAnthropicContentText(m map[string]interface{}, sb *strings.Builder) {
	content, ok := m["content"].([]interface{})
	if !ok {
		return
	}
	for _, block := range content {
		if b, ok := block.(map[string]interface{}); ok {
			if text, ok := b["text"].(string); ok {
				sb.WriteString(text)
			}
			if b["type"] == "tool_use" {
				var tb scanTextBuilder
				collectStrings(b["input"], "", false, &tb)
				appendText(sb, tb.sb.String())
			}
		}
	}
}

// extractResponsesOutputText appends text from OpenAI Responses API
// output[].content[] blocks of type "output_text".
func extractResponsesOutputText(m map[string]interface{}, sb *strings.Builder) {
	output, ok := m["output"].([]interface{})
	if !ok {
		return
	}
	for _, item := range output {
		obj, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		if obj["type"] == "function_call" {
			args, _ := obj["arguments"].(string)
			appendText(sb, argumentsText(args))
		}
		content, ok := obj["content"].([]interface{})
		if !ok {
			continue
		}
		for _, block := range content {
			b, ok := block.(map[string]interface{})
			if !ok {
				continue
			}
			if typ, _ := b["type"].(string); typ == "output_text" {
				if text, ok := b["text"].(string); ok {
					sb.WriteString(text)
				}
			}
		}
	}
}

// appendText appends s to sb on a line of its own.
func appendText(sb *strings.Builder, s string) {
	if s == "" {
		return
	}
	if sb.Len() > 0 {
		sb.WriteByte('\n')
	}
	sb.WriteString(s)
}

func asMap(v interface{}) map[string]interface{} {
	m, _ := v.(map[string]interface{})
	return m
}

// jsonText is the scanner input for JSON that has no text field Talon knows
// (tool-call arguments, a body of an unknown shape): the string values of one
// or more concatenated documents, collected as the delegated stream guard
// collects them. Numbers and keys are not text, so a timestamp is never taken
// for an identifier. ok is false when the input is not JSON.
func jsonText(docs []byte, envelope bool) (string, bool) {
	dec := json.NewDecoder(bytes.NewReader(docs))
	var b scanTextBuilder
	for {
		var v interface{}
		err := dec.Decode(&v)
		if errors.Is(err, io.EOF) {
			return b.sb.String(), true
		}
		if err != nil {
			return "", false
		}
		collectStrings(v, "", envelope, &b)
	}
}

// argumentsText is the scanner input for tool-call arguments: their string
// values, or the raw text of arguments that are not JSON.
func argumentsText(args string) string {
	if text, ok := jsonText([]byte(args), false); ok {
		return text
	}
	return args
}

// readableModelResponse reports whether body is a JSON response of a shape
// the field extractors read: Chat Completions (choices), Anthropic Messages
// (content) or Responses (output).
func readableModelResponse(body []byte) bool {
	var m map[string]interface{}
	if json.Unmarshal(body, &m) != nil {
		return false
	}
	for _, k := range []string{"choices", "content", "output"} {
		if _, ok := m[k].([]interface{}); ok {
			return true
		}
	}
	return false
}

// readableModelStream reports whether a buffered stream carries an event the
// stream extractors read: a Chat Completions chunk (choices) or a typed
// Responses or Anthropic event.
func readableModelStream(raw []byte) bool {
	for _, line := range bytes.Split(raw, []byte("\n")) {
		payload, ok := bytes.CutPrefix(bytes.TrimSpace(line), []byte("data:"))
		if !ok {
			continue
		}
		var m map[string]interface{}
		if json.Unmarshal(bytes.TrimSpace(payload), &m) != nil {
			continue
		}
		_, chunk := m["choices"].([]interface{})
		_, typed := m["type"].(string)
		if chunk || typed {
			return true
		}
	}
	return false
}

// errStreamNotCompleted: a held model stream ended without the provider's
// completion event. Talon cannot rebuild a completed answer from it, so it
// is an upstream failure like a stream that broke off (#575).
var errStreamNotCompleted = errors.New("upstream stream ended without its completion event")

// sseStreamCompleted reports whether a model stream carries the provider's
// own end: Chat Completions `[DONE]` or a finish_reason; a terminal
// Responses event (completed, incomplete, failed); Anthropic message_stop;
// or a provider error event.
func sseStreamCompleted(raw []byte) bool {
	for _, line := range bytes.Split(raw, []byte("\n")) {
		payload, ok := bytes.CutPrefix(bytes.TrimSpace(line), []byte("data:"))
		if !ok {
			continue
		}
		payload = bytes.TrimSpace(payload)
		if bytes.Equal(payload, []byte("[DONE]")) {
			return true
		}
		var m struct {
			Type    string `json:"type"`
			Choices []struct {
				FinishReason *string `json:"finish_reason"`
			} `json:"choices"`
		}
		if json.Unmarshal(payload, &m) != nil {
			continue
		}
		switch m.Type {
		case "response.completed", "response.incomplete", "response.failed", "message_stop", "error":
			return true
		}
		for _, c := range m.Choices {
			if c.FinishReason != nil && *c.FinishReason != "" {
				return true
			}
		}
	}
	return false
}

// sseHasDone reports whether the stream carried a `data: [DONE]` line.
func sseHasDone(raw []byte) bool {
	for _, line := range bytes.Split(raw, []byte("\n")) {
		if payload, ok := bytes.CutPrefix(bytes.TrimSpace(line), []byte("data:")); ok && bytes.Equal(bytes.TrimSpace(payload), []byte("[DONE]")) {
			return true
		}
	}
	return false
}

// unreadBodyText is the scanner input for a body no field extractor reads:
// the string values of a JSON document, otherwise the body as raw text.
func unreadBodyText(body []byte) string {
	if text, ok := jsonText(body, true); ok {
		return text
	}
	return string(body)
}

// contentFieldToText converts an OpenAI message content field (string or
// array of content blocks) to plain text for scanning.
func contentFieldToText(c interface{}) string {
	if c == nil {
		return ""
	}
	switch v := c.(type) {
	case string:
		return v
	case []interface{}:
		var sb strings.Builder
		for _, part := range v {
			if m, ok := part.(map[string]interface{}); ok {
				if typ, _ := m["type"].(string); typ == "text" {
					if text, _ := m["text"].(string); text != "" {
						sb.WriteString(text)
					}
				}
			}
		}
		return sb.String()
	}
	return ""
}

// redactResponseContentFields redacts PII only within the LLM content fields
// of the JSON response (message text and tool-call arguments), leaving the
// API envelope (id, created, usage, etc.) untouched. Falls back to returning
// the original body on parse errors; a scan-engine failure is returned as an
// error (fail-closed at the agent), and errUnsafeRedaction when personal data
// sits in tool-call arguments that are not JSON.
func redactResponseContentFields(ctx context.Context, body []byte, scanner classifier.Facade) ([]byte, error) {
	v, err := decodeJSON(body)
	m, _ := v.(map[string]interface{})
	if err != nil || m == nil {
		return body, nil
	}

	// OpenAI Chat Completions: choices[].message.content
	if choices, ok := m["choices"].([]interface{}); ok {
		for _, c := range choices {
			choice, ok := c.(map[string]interface{})
			if !ok {
				continue
			}
			if msg, ok := choice["message"].(map[string]interface{}); ok {
				redacted, err := redactContentField(ctx, msg["content"], scanner)
				if err != nil {
					return nil, err
				}
				msg["content"] = redacted
				calls, _ := msg["tool_calls"].([]interface{})
				for _, c := range calls {
					if fn, ok := asMap(c)["function"].(map[string]interface{}); ok {
						if err := redactArgumentsField(ctx, fn, scanner); err != nil {
							return nil, err
						}
					}
				}
			}
		}
	}

	// Anthropic: content[].text
	if err := redactAnthropicResponseContent(ctx, m, scanner); err != nil {
		return nil, err
	}

	// OpenAI Responses API: output[].content[].text (type "output_text")
	if err := redactResponsesOutputContent(ctx, m, scanner); err != nil {
		return nil, err
	}

	out, err := json.Marshal(m)
	if err != nil {
		return body, nil
	}
	return out, nil
}

// redactAnthropicResponseContent redacts PII in Anthropic response content[].text blocks.
func redactAnthropicResponseContent(ctx context.Context, m map[string]interface{}, scanner classifier.Facade) error {
	content, ok := m["content"].([]interface{})
	if !ok {
		return nil
	}
	for _, block := range content {
		if b, ok := block.(map[string]interface{}); ok {
			if text, ok := b["text"].(string); ok {
				redacted, err := scanner.RedactText(ctx, text)
				if err != nil {
					return err
				}
				b["text"] = redacted
			}
			if b["type"] == "tool_use" {
				input, _, err := redactStrings(ctx, b["input"], false, scanner)
				if err != nil {
					return err
				}
				b["input"] = input
			}
		}
	}
	return nil
}

// redactResponsesOutputContent redacts PII in OpenAI Responses API
// output[].content[] blocks of type "output_text".
func redactResponsesOutputContent(ctx context.Context, m map[string]interface{}, scanner classifier.Facade) error {
	output, ok := m["output"].([]interface{})
	if !ok {
		return nil
	}
	for _, item := range output {
		obj, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		if obj["type"] == "function_call" {
			if err := redactArgumentsField(ctx, obj, scanner); err != nil {
				return err
			}
		}
		content, ok := obj["content"].([]interface{})
		if !ok {
			continue
		}
		for _, block := range content {
			b, ok := block.(map[string]interface{})
			if !ok {
				continue
			}
			if typ, _ := b["type"].(string); typ == "output_text" {
				if text, ok := b["text"].(string); ok {
					redacted, err := scanner.RedactText(ctx, text)
					if err != nil {
						return err
					}
					b["text"] = redacted
				}
			}
		}
	}
	return nil
}

// errUnsafeRedaction: recognized personal data sits where redacting it would
// corrupt the response (tool-call arguments that are not JSON, a stream
// Talon cannot rebuild); the response is refused instead of forwarded.
var errUnsafeRedaction = errors.New("response cannot be redacted without corrupting it")

// decodeJSON decodes exactly one JSON document, keeping numbers as written.
func decodeJSON(b []byte) (interface{}, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v interface{}
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing data after the JSON document")
	}
	return v, nil
}

// redactStrings redacts, in place, the string values collectStrings reads,
// and reports whether any changed.
func redactStrings(ctx context.Context, v interface{}, envelope bool, scanner classifier.Facade) (redacted interface{}, changed bool, err error) {
	switch x := v.(type) {
	case string:
		redacted, err := scanner.RedactText(ctx, x)
		return redacted, err == nil && redacted != x, err
	case []interface{}:
		changed := false
		for i, e := range x {
			r, c, err := redactStrings(ctx, e, envelope, scanner)
			if err != nil {
				return nil, false, err
			}
			x[i], changed = r, changed || c
		}
		return x, changed, nil
	case map[string]interface{}:
		changed := false
		for k, e := range x {
			if _, structural := sseStructuralKeys[k]; structural && envelope {
				continue
			}
			_, container := sseEnvelopeContainers[k]
			r, c, err := redactStrings(ctx, e, envelope && container, scanner)
			if err != nil {
				return nil, false, err
			}
			x[k], changed = r, changed || c
		}
		return x, changed, nil
	}
	return v, false, nil
}

// redactArgumentsField redacts holder["arguments"], tool-call arguments held
// as JSON text, so that they stay JSON: string values are redacted in place.
// Arguments that are not JSON cannot be redacted safely, so personal data in
// them is errUnsafeRedaction.
func redactArgumentsField(ctx context.Context, holder map[string]interface{}, scanner classifier.Facade) error {
	args, _ := holder["arguments"].(string)
	v, err := decodeJSON([]byte(args))
	if err != nil {
		redacted, err := scanner.RedactText(ctx, args)
		if err == nil && redacted != args {
			return errUnsafeRedaction
		}
		return err
	}
	v, changed, err := redactStrings(ctx, v, false, scanner)
	if err != nil || !changed {
		return err
	}
	out, err := json.Marshal(v)
	if err != nil {
		return err
	}
	holder["arguments"] = string(out)
	return nil
}

// redactUnreadBody redacts a body no field extractor reads: the string
// values of a JSON document in place (it stays JSON), other text as text.
func redactUnreadBody(ctx context.Context, body []byte, scanner classifier.Facade) ([]byte, error) {
	v, err := decodeJSON(body)
	if err != nil {
		redacted, err := scanner.RedactText(ctx, string(body))
		return []byte(redacted), err
	}
	v, changed, err := redactStrings(ctx, v, true, scanner)
	if err != nil || !changed {
		return body, err
	}
	return json.Marshal(v)
}

// redactContentField redacts PII in an OpenAI content field (string or array).
func redactContentField(ctx context.Context, c interface{}, scanner classifier.Facade) (interface{}, error) {
	if c == nil {
		return nil, nil
	}
	switch v := c.(type) {
	case string:
		return scanner.RedactText(ctx, v)
	case []interface{}:
		for _, part := range v {
			if m, ok := part.(map[string]interface{}); ok {
				if typ, _ := m["type"].(string); typ == "text" {
					if text, ok := m["text"].(string); ok {
						redacted, err := scanner.RedactText(ctx, text)
						if err != nil {
							return nil, err
						}
						m["text"] = redacted
					}
				}
			}
		}
		return v, nil
	}
	return c, nil
}

func extractContentFromSSE(m map[string]interface{}) string {
	// OpenAI: choices[0].delta.content
	if choices, ok := m["choices"].([]interface{}); ok && len(choices) > 0 {
		if choice, ok := choices[0].(map[string]interface{}); ok {
			if delta, ok := choice["delta"].(map[string]interface{}); ok {
				if c, ok := delta["content"].(string); ok {
					return c
				}
			}
		}
	}
	// OpenAI Responses API: {"type":"response.output_text.delta","delta":"..."}
	// — delta is a top-level string, not a map. Without this branch a
	// truncated Responses stream accumulates no content and bypasses the
	// response-PII scan on the error path (#392).
	if typ, _ := m["type"].(string); typ == "response.output_text.delta" {
		if d, ok := m["delta"].(string); ok {
			return d
		}
	}
	// Anthropic: content_block.text or delta.text
	if delta, ok := m["delta"].(map[string]interface{}); ok {
		if text, ok := delta["text"].(string); ok {
			return text
		}
	}
	return ""
}

// isStreamingRequest checks if the request body asks for streaming.
func isStreamingRequest(body []byte) bool {
	var m map[string]interface{}
	if err := json.Unmarshal(body, &m); err != nil {
		return false
	}
	v, ok := m["stream"].(bool)
	return ok && v
}

// handleStreamingPIIScan implements the PREVENTIVE streaming response
// controls (redact, block). The entire SSE stream was held in capture — the
// client has received nothing yet — so the verdict is known before release:
//
//   - No PII found: forward original (zero latency penalty for clean responses).
//   - redact + PII + completedJSON: redact content, re-wrap in SSE, forward redacted.
//   - redact + PII + delta-only: build synthetic response from accumulated deltas, redact, forward.
//   - block + PII: return JSON error, discard original stream.
//   - scanner failure: fail closed (502), nothing of the buffered stream is released.
//
// Holding the stream is what makes these actions preventive, and it is why
// they cost time-to-first-token. The observational `warn` action never
// comes here: it streams immediately and scans after delivery (#476, see
// observeStreamedResponse).
//
//nolint:gocyclo // streaming policy branches are explicit to preserve fail-closed semantics
func handleStreamingPIIScan(
	ctx context.Context,
	w http.ResponseWriter,
	capture *responseCapture,
	apiFamily string,
	action string,
	scanner classifier.Facade,
) *ResponsePIIScanResult {
	raw := capture.body.Bytes()

	if scanner == nil || action == "allow" || action == "" {
		forwardBufferedSSE(w, capture)
		return nil
	}
	result := newResponseScanResult(action, upstreamStreamed(capture.Header(), capture.statusCode))

	completedJSON := extractCompletedResponseFromSSE(raw)
	contentText := ""
	if completedJSON != nil {
		contentText = extractResponseContentText(completedJSON)
	}
	toolArguments := false
	if contentText == "" {
		contentText, toolArguments = accumulateSSEContent(raw)
	}
	if contentText == "" && preventive(action) && capture.statusCode/100 == 2 && !readableModelStream(raw) {
		contentText = unreadBodyText(raw)
		result.RawText = contentText != ""
	}
	if contentText == "" {
		result.markIncomplete(evidence.ResponseScanIncompleteNoTextContent)
		forwardBufferedSSE(w, capture)
		return result
	}
	// Redaction rewrites a completed frame or plain text deltas. A stream
	// with no event Talon reads, or tool-call arguments without a completed
	// frame, cannot be rebuilt safely: personal data in it refuses it.
	unredactable := result.RawText || (completedJSON == nil && toolArguments)

	cls, scanErr := scanner.Analyze(ctx, contentText)
	if scanErr != nil {
		// Preventive actions fail closed: the held stream is discarded and
		// the client gets the provider-native 502, never the unscanned bytes.
		result.markIncomplete(evidence.ResponseScanIncompleteScannerUnavailable)
		result.ScannerFailure = scannerFailureKind(scanErr)
		result.Blocked = true
		result.BlockReason = "output_scanner_unavailable"
		forwardScannerUnavailableResponse(w, apiFamily)
		log.Warn().Err(scanErr).Msg("response_pii_scanner_unavailable_blocked_stream")
		return result
	}
	if cls == nil || !cls.HasPII {
		forwardBufferedSSE(w, capture)
		return result
	}

	piiTypes := uniqueSortedEntityTypes(cls.Entities)
	result.PIIDetected = true
	result.PIITypes = piiTypes
	result.Entities = classifier.MergeEntitySpans(contentText, cls.Entities)
	result.Tier = cls.Tier

	switch action {
	case "redact":
		var redacted []byte
		var redactErr error
		if completedJSON != nil && !unredactable {
			redacted, redactErr = redactResponseContentFields(ctx, completedJSON, scanner)
		}
		if unredactable || errors.Is(redactErr, errUnsafeRedaction) {
			forwardBlockedResponse(w, apiFamily)
			result.Redacted = true
			result.Blocked = true
			result.BlockReason = "output_residual_pii_after_redaction"
			log.Warn().Strs("pii_types", piiTypes).Msg("response_pii_unredactable_blocked_stream")
			break
		}
		if completedJSON != nil {
			if redactErr != nil {
				forwardScannerUnavailableResponse(w, apiFamily)
				result.Redacted = true
				result.Blocked = true
				result.ScannerFailure = scannerFailureKind(redactErr)
				result.BlockReason = "output_scanner_unavailable"
				log.Warn().Err(redactErr).Msg("response_pii_redaction_failed_blocked_stream")
				break
			}
			if err := scanner.VerifyEgress(ctx, extractResponseContentText(redacted)); err != nil {
				forwardBlockedResponse(w, apiFamily)
				result.Redacted = true
				result.Blocked = true
				result.BlockReason = "output_residual_pii_after_redaction"
				log.Warn().
					Strs("pii_types", classifier.ResidualTypes(err)).
					Msg("response_pii_residual_blocked_stream")
				break
			}
			forwardRedactedAsSSE(w, capture, completedJSON, redacted)
		} else {
			redactedContent, redactErr := scanner.RedactText(ctx, contentText)
			if redactErr != nil {
				forwardScannerUnavailableResponse(w, apiFamily)
				result.Redacted = true
				result.Blocked = true
				result.ScannerFailure = scannerFailureKind(redactErr)
				result.BlockReason = "output_scanner_unavailable"
				log.Warn().Err(redactErr).Msg("response_pii_redaction_failed_blocked_stream")
				break
			}
			if err := scanner.VerifyEgress(ctx, redactedContent); err != nil {
				forwardBlockedResponse(w, apiFamily)
				result.Redacted = true
				result.Blocked = true
				result.BlockReason = "output_residual_pii_after_redaction"
				log.Warn().
					Strs("pii_types", classifier.ResidualTypes(err)).
					Msg("response_pii_residual_blocked_stream")
				break
			}
			synthetic := buildSyntheticChatResponse(redactedContent)
			forwardRedactedAsSSE(w, capture, synthetic, synthetic)
		}
		result.Redacted = true
		log.Info().
			Strs("pii_types", piiTypes).
			Msg("response_pii_redacted_stream")

	case "block":
		forwardBlockedResponse(w, apiFamily)
		result.Redacted = true
		result.Blocked = true
		result.BlockReason = "output_pii_blocked"
		log.Warn().
			Strs("pii_types", piiTypes).
			Msg("response_pii_blocked_stream")

	default:
		forwardBufferedSSE(w, capture)
	}

	return result
}

// forwardBufferedSSE writes the original buffered SSE events to the client.
func forwardBufferedSSE(w http.ResponseWriter, capture *responseCapture) {
	if capture.statusCode != 0 {
		w.WriteHeader(capture.statusCode)
	}
	//nolint:gosec // G705: forwarding buffered upstream SSE response
	_, _ = w.Write(capture.body.Bytes())
}

// buildSyntheticChatResponse creates a minimal Chat Completions JSON response
// from accumulated (and redacted) delta content. Used when the original stream
// had no completed response event — we reconstruct one so the client receives
// valid, redacted JSON instead of raw delta chunks containing PII.
func buildSyntheticChatResponse(content string) []byte {
	resp := map[string]interface{}{
		"choices": []interface{}{
			map[string]interface{}{
				"index": 0,
				"message": map[string]interface{}{
					"role":    "assistant",
					"content": content,
				},
				"finish_reason": "stop",
			},
		},
	}
	b, _ := json.Marshal(resp)
	return b
}

// forwardRedactedAsSSE wraps redacted response JSON in SSE format and writes
// it to the client. For Responses API payloads (detected by the presence of an
// "output" key), wraps in an event: response.completed envelope. For other
// formats, sends as a plain data: event.
func forwardRedactedAsSSE(w http.ResponseWriter, capture *responseCapture, originalJSON, redactedJSON []byte) {
	w.Header().Set("Content-Type", "text/event-stream")
	if capture.statusCode != 0 {
		w.WriteHeader(capture.statusCode)
	}

	var buf bytes.Buffer
	var m map[string]interface{}
	isResponsesAPI := false
	if json.Unmarshal(originalJSON, &m) == nil {
		_, isResponsesAPI = m["output"]
	}

	if isResponsesAPI {
		wrapper, _ := json.Marshal(map[string]interface{}{
			"type":     "response.completed",
			"response": json.RawMessage(redactedJSON),
		})
		buf.WriteString("event: response.completed\ndata: ")
		buf.Write(wrapper)
		buf.WriteString("\n\n")
	} else {
		buf.WriteString("data: ")
		buf.Write(redactedJSON)
		buf.WriteString("\n\n")
	}
	// The rebuilt stream ends as the provider's did: `[DONE]` only when the
	// provider sent one (#575).
	if sseHasDone(capture.body.Bytes()) {
		buf.WriteString("data: [DONE]\n\n")
	}
	//nolint:gosec // G705: forwarding redacted SSE response
	_, _ = w.Write(buf.Bytes())
}

// forwardBlockedResponse writes a provider-native JSON error for blocked
// streaming requests (#195). Since the SSE stream was buffered (never written
// to w), we can override Content-Type and set an appropriate status code.
func forwardBlockedResponse(w http.ResponseWriter, apiFamily string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnavailableForLegalReasons)
	//nolint:gosec // G705: error response body (JSON), not HTML
	_, _ = w.Write(providerErrorBody(apiFamily, http.StatusUnavailableForLegalReasons,
		"Response blocked: contains PII that violates policy", "pii_policy_violation"))
}

// forwardScannerUnavailableResponse writes a provider-native JSON error when
// the PII scan engine failed and the buffered stream was discarded fail-closed.
func forwardScannerUnavailableResponse(w http.ResponseWriter, apiFamily string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadGateway)
	//nolint:gosec // G705: error response body (JSON), not HTML
	_, _ = w.Write(scannerUnavailableBody(apiFamily))
}

// extractCompletedResponseFromSSE finds the response.completed event or the
// last data payload in an SSE stream and returns it as JSON bytes.
func extractCompletedResponseFromSSE(raw []byte) []byte {
	lines := bytes.Split(raw, []byte("\n"))
	var lastDataPayload []byte
	nextIsCompleted := false

	for _, line := range lines {
		trimmed := bytes.TrimSpace(line)

		// Responses API: "event: response.completed" followed by "data: {...}"
		if bytes.Equal(trimmed, []byte("event: response.completed")) {
			nextIsCompleted = true
			continue
		}

		if !bytes.HasPrefix(trimmed, []byte("data: ")) {
			if len(trimmed) == 0 {
				nextIsCompleted = false
			}
			continue
		}

		payload := bytes.TrimPrefix(trimmed, []byte("data: "))
		payload = bytes.TrimSpace(payload)
		if bytes.Equal(payload, []byte("[DONE]")) {
			continue
		}

		if nextIsCompleted {
			// Responses API: the response.completed event data contains the
			// full response. But it's wrapped as {"type":"response.completed","response":{...}}.
			// Extract the inner "response" object.
			var wrapper map[string]json.RawMessage
			if err := json.Unmarshal(payload, &wrapper); err == nil {
				if resp, ok := wrapper["response"]; ok {
					return resp
				}
			}
			return payload
		}

		lastDataPayload = payload
	}

	if lastDataPayload != nil && isCompleteResponsePayload(lastDataPayload) {
		return lastDataPayload
	}
	return nil
}

// isCompleteResponsePayload checks whether a JSON payload is a complete
// (non-streaming) response rather than a streaming delta chunk. Chat Completions
// deltas have choices[].delta; only complete responses have choices[].message.
func isCompleteResponsePayload(payload []byte) bool {
	var m map[string]interface{}
	if err := json.Unmarshal(payload, &m); err != nil {
		return false
	}
	if choices, ok := m["choices"].([]interface{}); ok && len(choices) > 0 {
		if choice, ok := choices[0].(map[string]interface{}); ok {
			_, hasMsg := choice["message"]
			return hasMsg
		}
	}
	_, hasOutput := m["output"]
	return hasOutput
}

// accumulateSSEContent extracts all content text from accumulated SSE events
// (delta-based streaming), followed by the text of the tool-call arguments
// streamed in fragments; toolArguments reports whether any were. Used as
// fallback when no completed response is available.
func accumulateSSEContent(events []byte) (text string, toolArguments bool) {
	var sb, args strings.Builder
	lines := bytes.Split(events, []byte("\n"))
	for _, line := range lines {
		trimmed := bytes.TrimSpace(line)
		if !bytes.HasPrefix(trimmed, []byte("data: ")) {
			continue
		}
		payload := bytes.TrimPrefix(trimmed, []byte("data: "))
		payload = bytes.TrimSpace(payload)
		if bytes.Equal(payload, []byte("[DONE]")) {
			continue
		}
		var m map[string]interface{}
		if err := json.Unmarshal(payload, &m); err != nil {
			continue
		}
		c := extractContentFromSSE(m)
		sb.WriteString(c)
		args.WriteString(toolArgumentFragmentFromSSE(m))
	}
	appendText(&sb, argumentsText(args.String()))
	return sb.String(), args.Len() > 0
}

// toolArgumentFragmentFromSSE returns the tool-call argument fragment a
// stream event carries: Chat Completions delta.tool_calls[].function.arguments,
// Responses response.function_call_arguments.delta, Anthropic
// input_json_delta partial_json. The fragments of consecutive calls
// concatenate to consecutive JSON documents.
func toolArgumentFragmentFromSSE(m map[string]interface{}) string {
	if choices, ok := m["choices"].([]interface{}); ok && len(choices) > 0 {
		delta, _ := asMap(choices[0])["delta"].(map[string]interface{})
		calls, _ := delta["tool_calls"].([]interface{})
		var sb strings.Builder
		for _, c := range calls {
			fn, _ := asMap(c)["function"].(map[string]interface{})
			args, _ := fn["arguments"].(string)
			sb.WriteString(args)
		}
		return sb.String()
	}
	if m["type"] == "response.function_call_arguments.delta" {
		d, _ := m["delta"].(string)
		return d
	}
	delta, _ := m["delta"].(map[string]interface{})
	partial, _ := delta["partial_json"].(string)
	return partial
}
