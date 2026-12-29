package vertex

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"go.opentelemetry.io/otel/trace"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
	"gopkg.in/yaml.v3"

	"github.com/dativo-io/talon/internal/llm"
	talonotel "github.com/dativo-io/talon/internal/otel"
	"github.com/dativo-io/talon/internal/pricing"
)

var tracer = talonotel.Tracer("github.com/dativo-io/talon/internal/llm/providers/vertex")

// VertexProvider implements llm.Provider for Google Vertex AI.
//
//nolint:revive // type name matches package for clarity at call sites
type VertexProvider struct {
	project    string
	region     string
	baseURL    string // the API's address, when it is not the region's public one
	tokens     *googleTokens
	httpClient *http.Client // optional; used when set (e.g. tests)
	pricing    *pricing.PricingTable
}

type vertexConfig struct {
	Project string `yaml:"project"`
	Region  string `yaml:"region"`
	BaseURL string `yaml:"base_url"`
}

func init() {
	llm.Register("vertex", func(configYAML []byte) (llm.Provider, error) {
		p := &VertexProvider{region: "europe-west1", tokens: &googleTokens{}, httpClient: &http.Client{}}
		if len(configYAML) > 0 {
			var cfg vertexConfig
			if err := yaml.Unmarshal(configYAML, &cfg); err != nil {
				return nil, fmt.Errorf("vertex config: %w", err)
			}
			p.project = strings.TrimSpace(cfg.Project)
			p.baseURL = strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
			if r := strings.ToLower(strings.TrimSpace(cfg.Region)); r != "" {
				p.region = r
			}
		}
		return p, nil
	})
}

// googleTokens signs in with Application Default Credentials: the file
// GOOGLE_APPLICATION_CREDENTIALS names, the login of the gcloud tool, or the
// service account attached to the machine.
type googleTokens struct {
	mu     sync.Mutex
	source oauth2.TokenSource
}

func (g *googleTokens) token() (string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.source == nil {
		// The source keeps this context to renew the token, so it cannot be
		// the one of a request.
		ctx := context.WithValue(context.Background(), oauth2.HTTPClient, &http.Client{Timeout: 10 * time.Second})
		creds, err := google.FindDefaultCredentials(ctx, "https://www.googleapis.com/auth/cloud-platform")
		if err != nil {
			return "", fmt.Errorf("vertex: signing in to Google Cloud: %w", err)
		}
		g.source = creds.TokenSource
	}
	t, err := g.source.Token()
	if err != nil {
		return "", signInError(err)
	}
	return t.AccessToken, nil
}

// signInError keeps the difference between a sign-in that Google refuses, which
// the operator has to correct, and one that gets no answer, which the failover
// may get around. Google's library does not keep the type of the latter.
func signInError(err error) error {
	var refused *oauth2.RetrieveError
	if !errors.As(err, &refused) || refused.Response == nil {
		return &llm.ProviderError{Code: "timeout", Message: "signing in to Google Cloud: " + err.Error(), Provider: "vertex"}
	}
	var body struct {
		Description string `json:"error_description"`
	}
	_ = json.Unmarshal(refused.Body, &body)
	return llm.StatusError("vertex", refused.Response.StatusCode, "signing in to Google Cloud: "+cmp.Or(body.Description, "no error message"))
}

type content struct {
	Role  string `json:"role,omitempty"`
	Parts []part `json:"parts"`
}

type part struct {
	Text    string `json:"text"`
	Thought bool   `json:"thought,omitempty"`
}

type generateRequest struct {
	Contents          []content `json:"contents"`
	SystemInstruction *content  `json:"systemInstruction,omitempty"`
	// Without a temperature: Google advises against setting one from Gemini 3 on.
	GenerationConfig struct {
		MaxOutputTokens int `json:"maxOutputTokens,omitempty"`
	} `json:"generationConfig"`
}

type generateResponse struct {
	Candidates []struct {
		Content      content `json:"content"`
		FinishReason string  `json:"finishReason"`
	} `json:"candidates"`
	PromptFeedback struct {
		BlockReason string `json:"blockReason"`
	} `json:"promptFeedback"`
	UsageMetadata struct {
		Prompt     int `json:"promptTokenCount"`
		Candidates int `json:"candidatesTokenCount"`
		Thoughts   int `json:"thoughtsTokenCount"`
	} `json:"usageMetadata"`
}

func (p *VertexProvider) Name() string { return "vertex" }

// Region returns the location requests go to.
func (p *VertexProvider) Region(string) string { return p.region }

func (p *VertexProvider) Metadata() llm.ProviderMetadata {
	meta := vertexMetadata()
	if p.pricing != nil {
		meta.PricingAvailable = p.pricing.ModelCount(p.Name()) > 0
	}
	return meta
}

// Generate calls generateContent of a Google model.
func (p *VertexProvider) Generate(ctx context.Context, req *llm.Request) (*llm.Response, error) {
	if err := p.ValidateConfig(); err != nil {
		return nil, err
	}
	ctx, span := tracer.Start(ctx, "gen_ai.generate", trace.WithAttributes(
		talonotel.GenAISystem.String("vertex"),
		talonotel.GenAIRequestModel.String(req.Model),
	))
	defer span.End()
	maxTokens, timeout := req.Limits(true) // every Gemini model from 2.5 on thinks
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	token, err := p.tokens.token()
	if err != nil {
		span.RecordError(err)
		return nil, err
	}
	var in generateRequest
	in.GenerationConfig.MaxOutputTokens = maxTokens
	for _, m := range req.Messages {
		switch m.Role {
		case "system":
			if in.SystemInstruction == nil {
				in.SystemInstruction = &content{}
			}
			in.SystemInstruction.Parts = append(in.SystemInstruction.Parts, part{Text: m.Content})
		case "assistant":
			in.Contents = append(in.Contents, content{Role: "model", Parts: []part{{Text: m.Content}}})
		default:
			in.Contents = append(in.Contents, content{Role: "user", Parts: []part{{Text: m.Content}}})
		}
	}
	address := p.location() + "/publishers/google/models/" + url.PathEscape(req.Model) + ":generateContent"
	var out generateResponse
	if err := llm.PostJSON(ctx, p.httpClient, p.Name(), address, http.Header{"Authorization": {"Bearer " + token}}, in, &out); err != nil {
		span.RecordError(err)
		return nil, err
	}
	if len(out.Candidates) == 0 {
		reason := out.PromptFeedback.BlockReason
		if reason == "" {
			reason = "no candidates"
		}
		return nil, &llm.ProviderError{Code: "invalid_request", Message: "no answer: " + reason, Provider: p.Name()}
	}

	var text strings.Builder
	for _, part := range out.Candidates[0].Content.Parts {
		if !part.Thought {
			text.WriteString(part.Text)
		}
	}
	resp := &llm.Response{
		Content: text.String(), FinishReason: out.Candidates[0].FinishReason, Model: req.Model,
		// Google bills the thinking as output and counts it apart.
		InputTokens: out.UsageMetadata.Prompt, OutputTokens: out.UsageMetadata.Candidates + out.UsageMetadata.Thoughts,
	}
	span.SetAttributes(
		talonotel.GenAIUsageInputTokens.Int(resp.InputTokens),
		talonotel.GenAIUsageOutputTokens.Int(resp.OutputTokens),
	)
	return resp, nil
}

// location is the address of the project's models in the region.
func (p *VertexProvider) location() string {
	return fmt.Sprintf("%s/v1/projects/%s/locations/%s", p.address(), url.PathEscape(p.project), p.region)
}

// Endpoint returns the address requests go to: the project's models in the
// region. "" when the settings name no project.
func (p *VertexProvider) Endpoint() string {
	if p.project == "" {
		return ""
	}
	return p.location()
}

// address is the API's address for the region: global and the multi-regions
// have their own form.
func (p *VertexProvider) address() string {
	switch {
	case p.baseURL != "":
		return p.baseURL
	case p.region == "global":
		return "https://aiplatform.googleapis.com"
	case p.region == "eu" || p.region == "us":
		return "https://aiplatform." + p.region + ".rep.googleapis.com"
	default:
		return "https://" + p.region + "-aiplatform.googleapis.com"
	}
}

func (p *VertexProvider) Stream(ctx context.Context, req *llm.Request, ch chan<- llm.StreamChunk) error {
	close(ch)
	return llm.ErrNotImplemented
}

// SetPricing injects the config-driven pricing table for cost estimation.
func (p *VertexProvider) SetPricing(pt *pricing.PricingTable) { p.pricing = pt }

func (p *VertexProvider) EstimateCost(model string, in, out int) float64 {
	if p.pricing == nil {
		return 0
	}
	cost, known := p.pricing.Estimate(p.Metadata().ID, model, in, out)
	if !known {
		pricing.WarnUnknownModelOnce(p.Metadata().ID, model)
	}
	return cost
}

func (p *VertexProvider) ValidateConfig() error {
	if p.project == "" {
		return &llm.MissingSettingError{Provider: p.Name(), Setting: "project", Hint: "the ID of your Google Cloud project, or set GOOGLE_CLOUD_PROJECT"}
	}
	if !region.MatchString(p.region) {
		return fmt.Errorf("vertex: %q is not a region: use one such as europe-west1", p.region)
	}
	return nil
}

var region = regexp.MustCompile(`^[a-z]+(-[a-z0-9]+)*$`)

func (p *VertexProvider) HealthCheck(ctx context.Context) error { return nil }

// WithHTTPClient returns a copy of the provider using the given HTTP client (for tests).
func (p *VertexProvider) WithHTTPClient(client *http.Client) llm.Provider {
	c := *p
	c.httpClient = client
	return &c
}
