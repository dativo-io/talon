package generic_openai

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/dativo-io/talon/internal/llm"
	"github.com/dativo-io/talon/internal/llm/providers/openaichat"
	"github.com/dativo-io/talon/internal/pricing"
)

// GenericOpenAIProvider wraps an OpenAI-compatible endpoint with user-declared jurisdiction.
type GenericOpenAIProvider struct {
	apiKey       string
	baseURL      string
	jurisdiction string
	httpClient   *http.Client
	pricing      *pricing.PricingTable
}

type genericOpenAIConfig struct {
	APIKey       string `yaml:"api_key"` // #nosec G117 -- config unmarshaling from operator/vault, not a hardcoded secret
	BaseURL      string `yaml:"base_url"`
	Jurisdiction string `yaml:"jurisdiction"`
}

func init() {
	llm.Register("generic-openai", func(configYAML []byte) (llm.Provider, error) {
		var cfg genericOpenAIConfig
		if err := yaml.Unmarshal(configYAML, &cfg); err != nil {
			return nil, fmt.Errorf("generic-openai config: %w", err)
		}
		return &GenericOpenAIProvider{
			apiKey: cfg.APIKey, baseURL: strings.TrimSpace(cfg.BaseURL),
			jurisdiction: strings.ToUpper(strings.TrimSpace(cfg.Jurisdiction)),
		}, nil
	})
}

func (p *GenericOpenAIProvider) Name() string { return "generic-openai" }
func (p *GenericOpenAIProvider) Metadata() llm.ProviderMetadata {
	meta := genericOpenAIMetadata(p.jurisdiction)
	if p.pricing != nil {
		meta.PricingAvailable = p.pricing.ModelCount(p.Name()) > 0
	}
	return meta
}

// Endpoint returns the address requests go to: the configured base_url with /v1. "" when the settings name none.
func (p *GenericOpenAIProvider) Endpoint() string {
	if p.baseURL == "" {
		return ""
	}
	return openaichat.Under(p.baseURL, "/v1")
}

func (p *GenericOpenAIProvider) Generate(ctx context.Context, req *llm.Request) (*llm.Response, error) {
	if err := p.ValidateConfig(); err != nil {
		return nil, err
	}
	return openaichat.Endpoint{
		Provider: p.Name(), BaseURL: p.Endpoint(), APIKey: p.apiKey, Client: p.httpClient,
	}.Generate(ctx, req)
}

func (p *GenericOpenAIProvider) Stream(ctx context.Context, req *llm.Request, ch chan<- llm.StreamChunk) error {
	close(ch)
	return llm.ErrNotImplemented
}

// SetPricing injects the config-driven pricing table for cost estimation.
func (p *GenericOpenAIProvider) SetPricing(pt *pricing.PricingTable) { p.pricing = pt }

func (p *GenericOpenAIProvider) EstimateCost(model string, in, out int) float64 {
	if p.pricing == nil {
		return 0
	}
	cost, known := p.pricing.Estimate(p.Metadata().ID, model, in, out)
	if !known {
		pricing.WarnUnknownModelOnce(p.Metadata().ID, model)
	}
	return cost
}

// ValidateConfig needs no key: a self-hosted endpoint may take none.
func (p *GenericOpenAIProvider) ValidateConfig() error {
	if p.baseURL == "" {
		return &llm.MissingSettingError{Provider: p.Name(), Setting: "base_url", Hint: "the address of your OpenAI-compatible endpoint"}
	}
	return nil
}

func (p *GenericOpenAIProvider) HealthCheck(ctx context.Context) error { return nil }

// HasAPIKey reports whether the provider was configured with a key.
func (p *GenericOpenAIProvider) HasAPIKey() bool { return p.apiKey != "" }

// WithAPIKey returns a copy of the provider that uses key.
func (p *GenericOpenAIProvider) WithAPIKey(key string) llm.Provider {
	c := *p
	c.apiKey = key
	return &c
}

// WithHTTPClient returns a copy of the provider using the given HTTP client (for tests and transport injection).
func (p *GenericOpenAIProvider) WithHTTPClient(client *http.Client) llm.Provider {
	c := *p
	c.httpClient = client
	return &c
}
