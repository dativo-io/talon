package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/dativo-io/talon/internal/classifier"
)

// ExtractedRequest holds text and model extracted from a provider request body for governance.
type ExtractedRequest struct {
	Text      string // Concatenated message text for PII scanning
	Model     string
	ToolNames []string // Tool function names declared in the request (for tool governance)
	// OtherModels are the models the request names beside Model; Unlisted
	// says why that list is not complete ("" = it is). See readOtherModels.
	OtherModels []NamedModel
	Unlisted    string
	// ToolText is tool-related content (tool_use inputs, tool_result outputs,
	// function-call arguments) collected for the observation-only PII scan
	// (#212). It is deliberately NOT part of Text: enforcement (block/redact)
	// does not act on tool content in v1 — including it in Text would 400
	// every redact-mode deployment on agentic traffic, because tool blocks
	// cannot be redacted yet.
	ToolText string
}

// ExtractOpenAI extracts message text and model from an OpenAI request body.
// Handles both Chat Completions (messages[]) and Responses API (input as string or array).
func ExtractOpenAI(body []byte) (ExtractedRequest, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return ExtractedRequest{}, fmt.Errorf("openai request body: %w", err)
	}
	var model string
	if m, ok := raw["model"]; ok {
		_ = json.Unmarshal(m, &model)
	}

	var sb strings.Builder
	var toolSB strings.Builder

	// Responses API: instructions is the system-prompt equivalent — ordinary
	// prompt text that must be scanned (and is redactable) like any other.
	if rawInstr, ok := raw["instructions"]; ok {
		var instr string
		if err := json.Unmarshal(rawInstr, &instr); err == nil && instr != "" {
			sb.WriteString(instr)
			sb.WriteString("\n")
		}
	}

	// Chat Completions: messages[]
	if rawMsgs, ok := raw["messages"]; ok {
		var msgs []openAIMsg
		if err := json.Unmarshal(rawMsgs, &msgs); err == nil {
			for _, m := range msgs {
				sb.WriteString(openAIContentToText(m.Content))
				sb.WriteString("\n")
				for _, tc := range m.ToolCalls {
					if tc.Function.Arguments != "" {
						toolSB.WriteString(tc.Function.Arguments)
						toolSB.WriteString("\n")
					}
				}
			}
		}
	}

	// Responses API: input (string or array of message objects)
	if rawInput, ok := raw["input"]; ok {
		sb.WriteString(extractResponsesInput(rawInput))
		toolSB.WriteString(extractResponsesToolOutputs(rawInput))
	}

	toolNames := extractOpenAIToolNames(raw)
	model = strings.TrimSpace(model)
	others, unlisted := readOtherModels(jsonFields(body), model)

	return ExtractedRequest{
		Text:        strings.TrimSpace(sb.String()),
		Model:       model,
		ToolNames:   toolNames,
		OtherModels: others,
		Unlisted:    unlisted,
		ToolText:    strings.TrimSpace(toolSB.String()),
	}, nil
}

// extractResponsesToolOutputs collects function_call_output payloads (a
// string, or the text parts of an array of content parts) and function_call
// arguments from a Responses API input array for the observation-only
// tool-content scan.
func extractResponsesToolOutputs(raw json.RawMessage) string {
	var items []map[string]interface{}
	if err := json.Unmarshal(raw, &items); err != nil {
		return ""
	}
	var sb strings.Builder
	for _, item := range items {
		typ, _ := item["type"].(string)
		switch typ {
		case "function_call_output":
			switch out := item["output"].(type) {
			case string:
				writeLine(&sb, out)
			case []interface{}:
				for _, part := range out {
					if p, ok := part.(map[string]interface{}); ok {
						text, _ := p["text"].(string)
						writeLine(&sb, text)
					}
				}
			}
		case "function_call":
			if args, ok := item["arguments"].(string); ok && args != "" {
				sb.WriteString(args)
				sb.WriteString("\n")
			}
		}
	}
	return sb.String()
}

// writeLine appends a non-empty s as one line.
func writeLine(sb *strings.Builder, s string) {
	if s != "" {
		sb.WriteString(s)
		sb.WriteString("\n")
	}
}

// extractOpenAIToolNames extracts tool function names from an OpenAI request body.
// Handles both Chat Completions (tools[].function.name) and Responses API (tools[].name).
func extractOpenAIToolNames(raw map[string]json.RawMessage) []string {
	rawTools, ok := raw["tools"]
	if !ok {
		return nil
	}

	// Chat Completions format: [{"type":"function","function":{"name":"..."}}]
	var chatTools []struct {
		Function struct {
			Name string `json:"name"`
		} `json:"function"`
		Name string `json:"name"` // Responses API format: {"type":"function","name":"..."}
	}
	if err := json.Unmarshal(rawTools, &chatTools); err != nil {
		return nil
	}
	var names []string
	for _, t := range chatTools {
		n := t.Function.Name
		if n == "" {
			n = t.Name
		}
		if n != "" {
			names = append(names, n)
		}
	}
	return names
}

// extractResponsesInput extracts text from the Responses API input field,
// which can be a plain string or an array of message objects with content.
func extractResponsesInput(raw json.RawMessage) string {
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s
	}
	var items []map[string]interface{}
	if err := json.Unmarshal(raw, &items); err != nil {
		return ""
	}
	var sb strings.Builder
	for _, item := range items {
		if content, ok := item["content"].(string); ok {
			sb.WriteString(content)
			sb.WriteString("\n")
		}
		if content, ok := item["content"].([]interface{}); ok {
			for _, block := range content {
				if b, ok := block.(map[string]interface{}); ok {
					if text, ok := b["text"].(string); ok {
						sb.WriteString(text)
						sb.WriteString("\n")
					}
				}
			}
		}
	}
	return sb.String()
}

type openAIMsg struct {
	Role    string      `json:"role"`
	Content interface{} `json:"content"` // string or []ContentPart
	// ToolCalls carries assistant-side function-call arguments (scanned as
	// tool content, observation-only).
	ToolCalls []struct {
		Function struct {
			Arguments string `json:"arguments"`
		} `json:"function"`
	} `json:"tool_calls"`
}

func openAIContentToText(c interface{}) string {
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
				typ, _ := m["type"].(string)
				if typ == "text" || typ == "input_text" || typ == "output_text" {
					if text, _ := m["text"].(string); text != "" {
						sb.WriteString(text)
					}
				}
			}
		}
		return sb.String()
	default:
		return ""
	}
}

// ExtractAnthropic extracts message text and model from an Anthropic messages request body.
// Includes system (string or array of blocks) and messages[].content text.
func ExtractAnthropic(body []byte) (ExtractedRequest, error) {
	var req struct {
		Model    string         `json:"model"`
		System   interface{}    `json:"system"` // string or []ContentBlock
		Messages []anthropicMsg `json:"messages"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		return ExtractedRequest{}, fmt.Errorf("anthropic request body: %w", err)
	}
	var sb strings.Builder
	var toolSB strings.Builder
	sb.WriteString(anthropicContentToText(req.System))
	sb.WriteString("\n")
	for _, m := range req.Messages {
		sb.WriteString(anthropicContentToText(m.Content))
		sb.WriteString("\n")
		toolSB.WriteString(anthropicToolContentToText(m.Content))
	}
	toolNames := extractAnthropicToolNames(body)
	fields := jsonFields(body)
	for _, f := range fields {
		// The struct above also takes a key in another case, and the last one
		// wins: with both present, the request's model is the documented key's.
		if f.key == "model" {
			req.Model = ""
			_ = json.Unmarshal(f.value, &req.Model) // decoded once above
		}
	}
	model := strings.TrimSpace(req.Model)
	others, unlisted := readOtherModels(fields, model)

	return ExtractedRequest{
		Text:        strings.TrimSpace(sb.String()),
		Model:       model,
		ToolNames:   toolNames,
		OtherModels: others,
		Unlisted:    unlisted,
		ToolText:    strings.TrimSpace(toolSB.String()),
	}, nil
}

// anthropicToolContentToText collects tool_use inputs and tool_result outputs
// from a content-block array for the observation-only tool-content scan.
// tool_result content is a string or a nested block array; tool_use input is
// an arbitrary JSON object (serialized so string values are scannable).
func anthropicToolContentToText(c interface{}) string {
	arr, ok := c.([]interface{})
	if !ok {
		return ""
	}
	var sb strings.Builder
	for _, part := range arr {
		m, ok := part.(map[string]interface{})
		if !ok {
			continue
		}
		switch typ, _ := m["type"].(string); typ {
		case "tool_use":
			if input, ok := m["input"]; ok && input != nil {
				if raw, err := json.Marshal(input); err == nil {
					sb.Write(raw)
					sb.WriteString("\n")
				}
			}
		case "tool_result":
			switch content := m["content"].(type) {
			case string:
				sb.WriteString(content)
				sb.WriteString("\n")
			case []interface{}:
				if text := anthropicContentToText(content); text != "" {
					sb.WriteString(text)
					sb.WriteString("\n")
				}
			}
		}
	}
	return sb.String()
}

// extractAnthropicToolNames extracts tool names from an Anthropic request body.
// Format: tools[].name
func extractAnthropicToolNames(body []byte) []string {
	var req struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		return nil
	}
	var names []string
	for _, t := range req.Tools {
		if t.Name != "" {
			names = append(names, t.Name)
		}
	}
	return names
}

type anthropicMsg struct {
	Role    string      `json:"role"`
	Content interface{} `json:"content"` // array of {type: "text", text: "..."}
}

func anthropicContentToText(c interface{}) string {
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
	default:
		return ""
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
	switch provider {
	case "openai", "ollama":
		return ExtractOpenAI(body)
	case "anthropic":
		return ExtractAnthropic(body)
	default:
		return ExtractOpenAI(body)
	}
}

// RedactRequestBody redacts PII in the request body using the classifier.
// Returns the modified JSON body for the given provider format. An error
// means some content could not be scanned; callers must not forward the
// original body (fail-closed).
func RedactRequestBody(ctx context.Context, provider string, body []byte, scanner classifier.Facade) ([]byte, error) {
	if scanner == nil {
		return body, nil
	}
	switch provider {
	case "openai", "ollama":
		return redactOpenAIBody(ctx, body, scanner)
	case "anthropic":
		return redactAnthropicBody(ctx, body, scanner)
	default:
		return redactOpenAIBody(ctx, body, scanner)
	}
}

func redactOpenAIBody(ctx context.Context, body []byte, scanner classifier.Facade) ([]byte, error) {
	var m map[string]interface{}
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, err
	}

	// Chat Completions: messages[].content
	if msgs, ok := m["messages"].([]interface{}); ok {
		for _, raw := range msgs {
			if msg, ok := raw.(map[string]interface{}); ok {
				redacted, err := redactOpenAIContent(ctx, msg["content"], scanner)
				if err != nil {
					return nil, err
				}
				msg["content"] = redacted
			}
		}
	}

	if err := redactResponsesFields(ctx, m, scanner); err != nil {
		return nil, err
	}

	return json.Marshal(m)
}

// redactResponsesFields redacts the Responses API prompt surfaces in place:
// instructions (the system-prompt equivalent, plain string) and input
// (string or array of message/reference items).
func redactResponsesFields(ctx context.Context, m map[string]interface{}, scanner classifier.Facade) error {
	if instr, ok := m["instructions"].(string); ok && instr != "" {
		redacted, err := scanner.RedactText(ctx, instr)
		if err != nil {
			return err
		}
		m["instructions"] = redacted
	}

	if input, ok := m["input"].(string); ok {
		redacted, err := scanner.RedactText(ctx, input)
		if err != nil {
			return err
		}
		m["input"] = redacted
	} else if input, ok := m["input"].([]interface{}); ok {
		for _, raw := range input {
			if item, ok := raw.(map[string]interface{}); ok {
				if c, exists := item["content"]; exists {
					redacted, err := redactOpenAIContent(ctx, c, scanner)
					if err != nil {
						return err
					}
					item["content"] = redacted
				}
			}
		}
	}
	return nil
}

func redactOpenAIContent(ctx context.Context, c interface{}, scanner classifier.Facade) (interface{}, error) {
	if c == nil {
		return nil, nil
	}
	switch v := c.(type) {
	case string:
		return scanner.RedactText(ctx, v)
	case []interface{}:
		out := make([]interface{}, len(v))
		for i, part := range v {
			if m, ok := part.(map[string]interface{}); ok {
				typ, _ := m["type"].(string)
				if typ == "text" || typ == "input_text" || typ == "output_text" {
					if text, _ := m["text"].(string); text != "" {
						redacted, err := scanner.RedactText(ctx, text)
						if err != nil {
							return nil, err
						}
						m["text"] = redacted
					}
				}
				out[i] = m
			} else {
				out[i] = part
			}
		}
		return out, nil
	default:
		return c, nil
	}
}

func redactAnthropicBody(ctx context.Context, body []byte, scanner classifier.Facade) ([]byte, error) {
	var req map[string]interface{}
	if err := json.Unmarshal(body, &req); err != nil {
		return nil, err
	}
	// system is a string or an array of content blocks. Claude Code sends the
	// block-array form (with cache_control) on every request; redacting only
	// the string form would leave detected PII in place and fail closed.
	if s, ok := req["system"].(string); ok && s != "" {
		redacted, err := scanner.RedactText(ctx, s)
		if err != nil {
			return nil, err
		}
		req["system"] = redacted
	} else if arr, ok := req["system"].([]interface{}); ok {
		redacted, err := redactAnthropicContent(ctx, arr, scanner)
		if err != nil {
			return nil, err
		}
		req["system"] = redacted
	}
	if raw, ok := req["messages"].([]interface{}); ok {
		for _, m := range raw {
			if msg, ok := m.(map[string]interface{}); ok {
				redacted, err := redactAnthropicContent(ctx, msg["content"], scanner)
				if err != nil {
					return nil, err
				}
				msg["content"] = redacted
			}
		}
	}
	return json.Marshal(req)
}

func redactAnthropicContent(ctx context.Context, c interface{}, scanner classifier.Facade) (interface{}, error) {
	if c == nil {
		return nil, nil
	}
	// The Anthropic Messages API accepts plain-string content as well as
	// content-block arrays; both forms must be redacted.
	if s, ok := c.(string); ok {
		return scanner.RedactText(ctx, s)
	}
	if arr, ok := c.([]interface{}); ok {
		out := make([]interface{}, len(arr))
		for i, part := range arr {
			if m, ok := part.(map[string]interface{}); ok {
				if typ, _ := m["type"].(string); typ == "text" {
					if text, _ := m["text"].(string); text != "" {
						redacted, err := scanner.RedactText(ctx, text)
						if err != nil {
							return nil, err
						}
						m["text"] = redacted
					}
				}
				out[i] = m
			} else {
				out[i] = part
			}
		}
		return out, nil
	}
	return c, nil
}
