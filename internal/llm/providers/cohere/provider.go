package cohere

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"strings"

	"go.opentelemetry.io/otel/trace"
	"gopkg.in/yaml.v3"

	"github.com/dativo-io/talon/internal/llm"
	talonotel "github.com/dativo-io/talon/internal/otel"
	"github.com/dativo-io/talon/internal/pricing"
)

var tracer = talonotel.Tracer("github.com/dativo-io/talon/internal/llm/providers/cohere")

// CohereProvider implements llm.Provider for Cohere API v2.
//
//nolint:revive // type name matches package for clarity at call sites
type CohereProvider struct {
	apiKey     string
	baseURL    string
	httpClient *http.Client
	pricing    *pricing.PricingTable
}

type cohereConfig struct {
	APIKey  string `yaml:"api_key"` // #nosec G117 -- config unmarshaling from operator/vault, not a hardcoded secret
	BaseURL string `yaml:"base_url"`
}

func init() {
	llm.Register("cohere", func(configYAML []byte) (llm.Provider, error) {
		cfg := cohereConfig{BaseURL: "https://api.cohere.com"}
		if err := yaml.Unmarshal(configYAML, &cfg); err != nil {
			return nil, fmt.Errorf("cohere config: %w", err)
		}
		return &CohereProvider{apiKey: cfg.APIKey, baseURL: strings.TrimRight(cfg.BaseURL, "/"), httpClient: &http.Client{}}, nil
	})
}

type chatRequest struct {
	Model       string        `json:"model"`
	Messages    []chatMessage `json:"messages"`
	MaxTokens   int           `json:"max_tokens,omitempty"`
	Temperature float64       `json:"temperature"`
	Stream      bool          `json:"stream"`
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatResponse struct {
	Message struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	} `json:"message"`
	FinishReason string `json:"finish_reason"`
	Usage        struct {
		BilledUnits *tokenCounts `json:"billed_units"`
		Tokens      tokenCounts  `json:"tokens"`
	} `json:"usage"`
}

// tokenCounts are JSON numbers that Cohere's schema does not promise to be
// whole.
type tokenCounts struct {
	Input  float64 `json:"input_tokens"`
	Output float64 `json:"output_tokens"`
}

func (p *CohereProvider) Name() string { return "cohere" }

// Endpoint returns the address requests go to: the configured base_url, or
// Cohere's own, with /v2.
func (p *CohereProvider) Endpoint() string { return p.baseURL + "/v2" }

func (p *CohereProvider) Metadata() llm.ProviderMetadata {
	meta := cohereMetadata()
	if p.pricing != nil {
		meta.PricingAvailable = p.pricing.ModelCount(p.Name()) > 0
	}
	return meta
}

func (p *CohereProvider) Generate(ctx context.Context, req *llm.Request) (*llm.Response, error) {
	if err := p.ValidateConfig(); err != nil {
		return nil, err
	}
	ctx, span := tracer.Start(ctx, "gen_ai.generate", trace.WithAttributes(
		talonotel.GenAISystem.String("cohere"),
		talonotel.GenAIRequestModel.String(req.Model),
	))
	defer span.End()
	maxTokens, timeout := req.Limits(strings.Contains(req.Model, "reasoning"))
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	chat := chatRequest{Model: req.Model, MaxTokens: maxTokens, Temperature: req.Temperature}
	for _, m := range req.Messages {
		chat.Messages = append(chat.Messages, chatMessage{Role: m.Role, Content: m.Content})
	}
	var answer chatResponse
	header := http.Header{"Authorization": {"Bearer " + p.apiKey}}
	if err := llm.PostJSON(ctx, p.httpClient, p.Name(), p.Endpoint()+"/chat", header, chat, &answer); err != nil {
		span.RecordError(err)
		return nil, err
	}

	var text strings.Builder
	for _, part := range answer.Message.Content {
		if part.Type == "text" {
			text.WriteString(part.Text)
		}
	}
	if text.Len() == 0 && (answer.FinishReason == "ERROR" || answer.FinishReason == "TIMEOUT") {
		return nil, &llm.ProviderError{Code: "server_error", Message: "the answer ended with " + answer.FinishReason, Provider: p.Name()}
	}
	used := answer.Usage.Tokens
	if answer.Usage.BilledUnits != nil {
		used = *answer.Usage.BilledUnits
	}
	resp := &llm.Response{
		Content: text.String(), FinishReason: answer.FinishReason,
		InputTokens: tokens(used.Input), OutputTokens: tokens(used.Output), Model: req.Model,
	}
	span.SetAttributes(
		talonotel.GenAIUsageInputTokens.Int(resp.InputTokens),
		talonotel.GenAIUsageOutputTokens.Int(resp.OutputTokens),
	)
	return resp, nil
}

// tokens converts a count, and makes one no answer can have invalid instead of
// letting the conversion overflow.
func tokens(n float64) int {
	if n < 0 || n > math.MaxInt32 {
		return -1
	}
	return int(math.Ceil(n))
}

func (p *CohereProvider) Stream(ctx context.Context, req *llm.Request, ch chan<- llm.StreamChunk) error {
	close(ch)
	return llm.ErrNotImplemented
}

// SetPricing injects the config-driven pricing table for cost estimation.
func (p *CohereProvider) SetPricing(pt *pricing.PricingTable) { p.pricing = pt }

func (p *CohereProvider) EstimateCost(model string, in, out int) float64 {
	if p.pricing == nil {
		return 0
	}
	cost, known := p.pricing.Estimate(p.Metadata().ID, model, in, out)
	if !known {
		pricing.WarnUnknownModelOnce(p.Metadata().ID, model)
	}
	return cost
}

func (p *CohereProvider) ValidateConfig() error {
	if strings.TrimSpace(p.apiKey) == "" {
		return llm.NoAPIKeyError(p.Name())
	}
	return nil
}

// HasAPIKey reports whether the provider was configured with a key.
func (p *CohereProvider) HasAPIKey() bool { return p.apiKey != "" }

// WithAPIKey returns a copy of the provider that uses key.
func (p *CohereProvider) WithAPIKey(key string) llm.Provider {
	c := *p
	c.apiKey = key
	return &c
}

func (p *CohereProvider) HealthCheck(ctx context.Context) error { return nil }
func (p *CohereProvider) WithHTTPClient(client *http.Client) llm.Provider {
	return &CohereProvider{apiKey: p.apiKey, baseURL: p.baseURL, httpClient: client, pricing: p.pricing}
}
