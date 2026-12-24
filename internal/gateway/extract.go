package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/dativo-io/talon/internal/classifier"
)

// ExtractedRequest holds text and model extracted from a provider request body for governance.
type ExtractedRequest struct {
	Text      string // Concatenated message text for PII scanning
	Model     string
	ToolNames []string // What the tools of the request go by (for tool governance); see toolWalk
	// OtherModels are the models the request names beside Model; Unlisted
	// says why that list is not complete ("" = it is). See readOtherModels.
	OtherModels []NamedModel
	Unlisted    string
	// ToolText is tool-related content (tool_use inputs, tool_result outputs,
	// function-call arguments) and text that a provider wrote and signed,
	// collected for the observation-only PII scan (#212). It is deliberately
	// NOT part of Text: enforcement (block/redact) does not act on tool
	// content in v1 — including it in Text would 400 every redact-mode
	// deployment on agentic traffic, because tool blocks cannot be redacted
	// yet.
	ToolText string
	// Tokens names the field that holds text as token numbers, which cannot be
	// scanned; see tokenField.
	Tokens string
	// scan is what to scan for Text, and glued the parts of Text that it holds
	// twice; see classifyRequest.
	scan  string
	glued []gluedPart
}

// ExtractOpenAI reads a request on the OpenAI format: Chat Completions
// (messages), the Responses API (input), and the endpoints beside them.
func ExtractOpenAI(body []byte) (ExtractedRequest, error) {
	return extractRequest("openai", body)
}

// ExtractAnthropic reads a request on the Anthropic messages format.
func ExtractAnthropic(body []byte) (ExtractedRequest, error) {
	return extractRequest("anthropic", body)
}

func extractRequest(family string, body []byte) (ExtractedRequest, error) {
	req, err := decodeRequest(body)
	if err != nil {
		return ExtractedRequest{}, fmt.Errorf("%s request body: %w", family, err)
	}
	model, _ := req["model"].(string)
	model = strings.TrimSpace(model)
	var reader requestReader
	if err := walkRequest(req, promptFields[family], reader.visitor()); err != nil {
		return ExtractedRequest{Model: model}, err
	}
	text, scan, glued := reader.promptText()
	if !ofFormat(req, promptFields[family]) {
		text = wholeText(body)
		scan = text
	}
	others := readOtherModels(jsonFields(body), model)
	toolNames := readTools(req, family, others)

	return ExtractedRequest{
		Text:        text,
		Model:       model,
		ToolNames:   toolNames,
		OtherModels: others.named,
		Unlisted:    others.unlisted,
		ToolText:    strings.TrimSpace(reader.aside.String()),
		Tokens:      tokenField(req),
		scan:        scan,
		glued:       glued,
	}, nil
}

// decodeRequest decodes a request body, which is a JSON object. Numbers keep
// the digits they were sent with.
func decodeRequest(body []byte) (map[string]interface{}, error) {
	v, err := decodeJSON(body)
	if err != nil {
		return nil, err
	}
	req, ok := v.(map[string]interface{})
	if !ok {
		return nil, errors.New("not a JSON object")
	}
	return req, nil
}

// wholeText is the text of a request of another shape than its format, such as a
// rerank request: every string counts, those of repeated fields too. Redaction
// changes no value of it, because nothing says which ones may change, so personal
// data in it is still there afterwards and the request is refused.
func wholeText(body []byte) string {
	var sb strings.Builder
	dec := json.NewDecoder(bytes.NewReader(body))
	for {
		tok, err := dec.Token()
		if err != nil { // the end: the body was decoded before
			return strings.TrimSpace(sb.String())
		}
		if s, ok := tok.(string); ok {
			writeLine(&sb, s)
		}
	}
}

// ExtractModel extracts only the model field from a JSON body (provider-agnostic).
func ExtractModel(body []byte) (string, error) {
	var m struct {
		Model string `json:"model"`
	}
	if err := json.Unmarshal(body, &m); err != nil {
		return "", fmt.Errorf("extract model: %w", err)
	}
	return strings.TrimSpace(m.Model), nil
}

// ExtractForProvider returns extracted text and model for the given provider.
func ExtractForProvider(provider string, body []byte) (ExtractedRequest, error) {
	return extractRequest(requestFamily(provider), body)
}

// requestFamily is the format a provider's requests are read in: OpenAI's,
// which most providers take, unless it is Anthropic's.
func requestFamily(provider string) string {
	if provider == "anthropic" {
		return provider
	}
	return "openai"
}

// RedactRequestBody redacts PII in the request body using the classifier.
// Returns the modified JSON body for the given provider format. An error
// means some content could not be scanned; callers must not forward the
// original body (fail-closed).
func RedactRequestBody(ctx context.Context, provider string, body []byte, scanner classifier.Facade) ([]byte, error) {
	if scanner == nil {
		return body, nil
	}
	req, err := decodeRequest(body)
	if err != nil {
		return nil, err
	}
	err = walkRequest(req, promptFields[requestFamily(provider)], textVisitor{
		text:  func(s string, _ textKind) (string, error) { return scanner.RedactText(ctx, s) },
		aside: func(interface{}) {},
		next:  func() {},
	})
	if err != nil {
		return nil, err
	}
	return json.Marshal(req)
}
