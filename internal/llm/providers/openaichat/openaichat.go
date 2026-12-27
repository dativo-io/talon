// Package openaichat calls the chat completions API of the providers that speak
// OpenAI's format under their own address.
package openaichat

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	openaisdk "github.com/sashabaranov/go-openai"
	"go.opentelemetry.io/otel/trace"

	"github.com/dativo-io/talon/internal/llm"
	talonotel "github.com/dativo-io/talon/internal/otel"
)

var tracer = talonotel.Tracer("github.com/dativo-io/talon/internal/llm/providers/openaichat")

// Endpoint is the chat completions API of one provider.
type Endpoint struct {
	Provider string
	// BaseURL is the address up to and including /v1.
	BaseURL string
	// APIKey is sent as a bearer token, or in KeyHeader when that is set. An
	// empty key is not sent.
	APIKey    string
	KeyHeader string
	// Model is the name the provider knows the model under; empty means the
	// name in the request.
	Model string
	// Client is the HTTP client; nil means the default one.
	Client *http.Client
}

// OpenAI's reasoning models, from GPT-5 on, refuse max_tokens and temperature.
// Azure's name for GPT-3.5 is gpt-35-turbo.
var reasoningModel = regexp.MustCompile(`^(o\d|gpt-([5-9]|[12]\d)(\D|$))`)

// Under returns address followed by path. The operator may have copied the
// address with the path or the first part of it, which is not repeated.
func Under(address, path string) string {
	address = strings.TrimRight(address, "/")
	for p := path; p != ""; p = p[:strings.LastIndex(p, "/")] {
		if rest, ok := strings.CutSuffix(address, p); ok {
			return rest + path
		}
	}
	return address + path
}

// Generate sends req and returns the whole answer.
func (e Endpoint) Generate(ctx context.Context, req *llm.Request) (*llm.Response, error) {
	ctx, span := tracer.Start(ctx, "gen_ai.generate", trace.WithAttributes(
		talonotel.GenAISystem.String(e.Provider),
		talonotel.GenAIRequestModel.String(req.Model),
	))
	defer span.End()
	_, timeout := req.Limits(Thinks(req.Model))
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	chat := openaisdk.ChatCompletionRequest{Model: cmp.Or(e.Model, req.Model), Messages: make([]openaisdk.ChatCompletionMessage, len(req.Messages))}
	for i, m := range req.Messages {
		chat.Messages[i] = openaisdk.ChatCompletionMessage{Role: m.Role, Content: m.Content}
	}
	SetLimits(&chat, req)

	resp, err := e.sdk().CreateChatCompletion(ctx, chat)
	if err != nil {
		err = Typed(e.Provider, err)
		span.RecordError(err)
		return nil, err
	}
	if len(resp.Choices) == 0 {
		return nil, fmt.Errorf("%s: no choices", e.Provider)
	}
	// Mistral's models that think answer with a list: the thinking, then the text.
	answer := resp.Choices[0]
	content := answer.Message.Content
	for _, part := range answer.Message.MultiContent {
		if part.Type == openaisdk.ChatMessagePartTypeText {
			content += part.Text
		}
	}
	if content == "" && answer.FinishReason == "error" {
		return nil, &llm.ProviderError{Code: "server_error", Message: "the answer ended with an error", Provider: e.Provider}
	}
	span.SetAttributes(
		talonotel.GenAIUsageInputTokens.Int(resp.Usage.PromptTokens),
		talonotel.GenAIUsageOutputTokens.Int(resp.Usage.CompletionTokens),
	)
	return &llm.Response{
		Content:      content,
		FinishReason: string(answer.FinishReason),
		InputTokens:  resp.Usage.PromptTokens,
		OutputTokens: resp.Usage.CompletionTokens,
		Model:        resp.Model,
	}, nil
}

func (e Endpoint) sdk() *openaisdk.Client {
	client := e.Client
	if client == nil {
		client = &http.Client{}
	}
	config := openaisdk.DefaultConfig(e.APIKey)
	config.BaseURL = e.BaseURL
	config.HTTPClient = client
	if e.KeyHeader != "" {
		config = openaisdk.DefaultConfig("")
		config.BaseURL = e.BaseURL
		config.HTTPClient = keyHeader{client: client, name: e.KeyHeader, key: e.APIKey}
	}
	return openaisdk.NewClientWithConfig(config)
}

// thinkingModel matches the models of Mistral and Qwen that think unless the
// request turns it off. They take max_tokens and temperature.
var thinkingModel = regexp.MustCompile(`^(magistral-|mistral-large-(latest$|[4-9])|qwen([4-9]|3\.[5-9]))`)

// Thinks reports whether a model thinks before it answers.
func Thinks(model string) bool {
	return reasoningModel.MatchString(model) || thinkingModel.MatchString(model)
}

// SetLimits writes the output limit and the temperature of req into chat, as
// far as its model takes them.
func SetLimits(chat *openaisdk.ChatCompletionRequest, req *llm.Request) {
	maxTokens, _ := req.Limits(Thinks(req.Model))
	if reasoningModel.MatchString(req.Model) {
		chat.MaxCompletionTokens = maxTokens
		return
	}
	chat.MaxTokens, chat.Temperature = maxTokens, float32(req.Temperature)
}

// Typed gives an answer with an error status the type the failover reads.
func Typed(provider string, err error) error {
	var api *openaisdk.APIError
	if errors.As(err, &api) {
		return llm.StatusError(provider, api.HTTPStatusCode, api.Message)
	}
	var request *openaisdk.RequestError
	if errors.As(err, &request) {
		return llm.StatusError(provider, request.HTTPStatusCode, llm.ErrorMessage(request.Body))
	}
	return fmt.Errorf("%s: %w", provider, err)
}

type keyHeader struct {
	client    *http.Client
	name, key string
}

func (h keyHeader) Do(r *http.Request) (*http.Response, error) {
	r.Header.Set(h.name, h.key)
	return h.client.Do(r) // #nosec G704 -- address from the operator's configuration
}
