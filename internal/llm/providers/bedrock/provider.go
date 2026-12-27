package bedrock

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/bedrockruntime"
	"github.com/aws/aws-sdk-go-v2/service/bedrockruntime/types"
	"go.opentelemetry.io/otel/trace"
	"gopkg.in/yaml.v3"

	"github.com/dativo-io/talon/internal/llm"
	talonotel "github.com/dativo-io/talon/internal/otel"
	"github.com/dativo-io/talon/internal/policy"
	"github.com/dativo-io/talon/internal/pricing"
)

var tracer = talonotel.Tracer("github.com/dativo-io/talon/internal/llm/providers/bedrock")

// BedrockProvider implements llm.Provider for AWS Bedrock (Converse API).
//
//nolint:revive // type name matches package for clarity at call sites
type BedrockProvider struct {
	client  *bedrockruntime.Client
	region  string
	pricing *pricing.PricingTable
}

type bedrockConfig struct {
	Region string `yaml:"region"`
}

func init() {
	llm.Register("bedrock", func(configYAML []byte) (llm.Provider, error) {
		region := "eu-central-1"
		if len(configYAML) > 0 {
			var cfg bedrockConfig
			if err := yaml.Unmarshal(configYAML, &cfg); err != nil {
				return nil, fmt.Errorf("bedrock config: %w", err)
			}
			if strings.TrimSpace(cfg.Region) != "" {
				region = cfg.Region
			}
		}
		ctx := context.Background()
		cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(region))
		if err != nil {
			return nil, fmt.Errorf("bedrock aws config: %w", err)
		}
		client := bedrockruntime.NewFromConfig(cfg)
		return &BedrockProvider{client: client, region: region}, nil
	})
}

// NewBedrockProvider creates a Bedrock provider for the specified region.
func NewBedrockProvider(region string) *BedrockProvider {
	if region == "" {
		region = "eu-central-1"
	}
	ctx := context.Background()
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(region))
	if err != nil {
		return &BedrockProvider{region: region}
	}
	return &BedrockProvider{client: bedrockruntime.NewFromConfig(cfg), region: region}
}

// Name returns the provider identifier.
func (p *BedrockProvider) Name() string {
	return "bedrock"
}

// Region returns where a request for model is processed. The inference profile
// of another geography than the EU's ("global.…", "us.…") can be processed
// outside the configured region; the EU's profile, called from an EU region,
// stays in the EU.
func (p *BedrockProvider) Region(model string) string {
	if geography, _ := policy.BedrockModel(model); geography != "" && geography != "eu" {
		return geography
	}
	return p.region
}

// Metadata returns static compliance and identity information.
func (p *BedrockProvider) Metadata() llm.ProviderMetadata {
	meta := bedrockMetadata()
	if p.pricing != nil {
		meta.PricingAvailable = p.pricing.ModelCount(p.Name()) > 0
	}
	return meta
}

// Generate sends a completion request to Bedrock using the Converse API.
//
//nolint:gocyclo // model/role mapping branches
func (p *BedrockProvider) Generate(ctx context.Context, req *llm.Request) (*llm.Response, error) {
	if p.client == nil {
		return nil, fmt.Errorf("bedrock: client not initialized (check AWS credentials)")
	}
	ctx, span := tracer.Start(ctx, "gen_ai.generate",
		trace.WithAttributes(
			talonotel.GenAISystem.String("bedrock"),
			talonotel.GenAIRequestModel.String(req.Model),
		))
	defer span.End()

	thinks := llm.ClaudeThinks(req.Model)
	maxTokens, timeout := req.Limits(thinks)
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	messages := make([]types.Message, 0, len(req.Messages))
	var system []types.SystemContentBlock
	for _, msg := range req.Messages {
		role := types.ConversationRoleUser
		if msg.Role == "assistant" {
			role = types.ConversationRoleAssistant
		}
		if msg.Role == "system" {
			system = append(system, &types.SystemContentBlockMemberText{Value: msg.Content})
			continue
		}
		messages = append(messages, types.Message{
			Role: role,
			Content: []types.ContentBlock{
				&types.ContentBlockMemberText{Value: msg.Content},
			},
		})
	}
	if len(messages) == 0 {
		messages = append(messages, types.Message{
			Role:    types.ConversationRoleUser,
			Content: []types.ContentBlock{&types.ContentBlockMemberText{Value: ""}},
		})
	}

	if maxTokens <= 0 || maxTokens > math.MaxInt32 {
		maxTokens = 4096
	}
	maxTokens32 := int32(maxTokens) // #nosec G115 -- clamped to math.MaxInt32 above
	inferenceConfig := &types.InferenceConfiguration{MaxTokens: aws.Int32(maxTokens32)}
	if !thinks {
		inferenceConfig.Temperature = aws.Float32(float32(req.Temperature))
	}

	input := &bedrockruntime.ConverseInput{
		ModelId:         aws.String(req.Model),
		System:          system,
		Messages:        messages,
		InferenceConfig: inferenceConfig,
	}

	out, err := p.client.Converse(ctx, input)
	if err != nil {
		err = typed(err)
		span.RecordError(err)
		return nil, err
	}

	var content string
	var inputTokens, outputTokens int
	if out.Output != nil {
		if msg, ok := out.Output.(*types.ConverseOutputMemberMessage); ok {
			for _, block := range msg.Value.Content {
				if t, ok := block.(*types.ContentBlockMemberText); ok {
					content += t.Value
				}
			}
		}
	}
	if out.Usage != nil {
		if out.Usage.InputTokens != nil {
			inputTokens = int(*out.Usage.InputTokens)
		}
		if out.Usage.OutputTokens != nil {
			outputTokens = int(*out.Usage.OutputTokens)
		}
	}

	span.SetAttributes(
		talonotel.GenAIUsageInputTokens.Int(inputTokens),
		talonotel.GenAIUsageOutputTokens.Int(outputTokens),
		talonotel.GenAIResponseFinishReason.String(string(out.StopReason)),
	)

	finishReason := "stop"
	if out.StopReason != "" {
		finishReason = string(out.StopReason)
	}

	return &llm.Response{
		Content:      content,
		FinishReason: finishReason,
		InputTokens:  inputTokens,
		OutputTokens: outputTokens,
		Model:        req.Model,
	}, nil
}

// typed gives an answer with an error status the type the failover reads.
func typed(err error) error {
	var answer interface{ HTTPStatusCode() int }
	if !errors.As(err, &answer) {
		return fmt.Errorf("bedrock converse: %w", err)
	}
	message := "no error message"
	var api interface{ ErrorMessage() string }
	if errors.As(err, &api) {
		message = cmp.Or(api.ErrorMessage(), message)
	}
	return llm.StatusError("bedrock", answer.HTTPStatusCode(), message)
}

// Stream is not implemented for Bedrock in this version.
func (p *BedrockProvider) Stream(ctx context.Context, req *llm.Request, ch chan<- llm.StreamChunk) error {
	close(ch)
	return llm.ErrNotImplemented
}

// SetPricing injects the config-driven pricing table for cost estimation.
func (p *BedrockProvider) SetPricing(pt *pricing.PricingTable) { p.pricing = pt }

// EstimateCost returns estimated cost in USD from the pricing table; 0 if not configured or unknown model.
func (p *BedrockProvider) EstimateCost(model string, inputTokens, outputTokens int) float64 {
	if p.pricing == nil {
		return 0
	}
	cost, known := p.pricing.Estimate(p.Metadata().ID, model, inputTokens, outputTokens)
	if !known {
		pricing.WarnUnknownModelOnce(p.Metadata().ID, model)
	}
	return cost
}

// ValidateConfig checks that region is set.
func (p *BedrockProvider) ValidateConfig() error {
	if strings.TrimSpace(p.region) == "" {
		return fmt.Errorf("bedrock: region is required")
	}
	if p.client == nil {
		return fmt.Errorf("bedrock: AWS credentials not available")
	}
	return nil
}

// HealthCheck performs a lightweight liveness check without calling the Converse API.
// The Bedrock Runtime API has no free liveness endpoint; ListFoundationModels lives on
// the control-plane client (service/bedrock), which we do not use. Do NOT use Converse
// (e.g. a minimal prompt to anthropic.claude-3-haiku) for health checks—it is billable
// and would incur ongoing inference costs when called periodically (e.g. every 30s).
// We only verify the client is initialized; callers get nil (healthy) or ErrProviderUnhealthy.
func (p *BedrockProvider) HealthCheck(ctx context.Context) error {
	if p.client == nil {
		return llm.ErrProviderUnhealthy
	}
	return nil
}

// WithHTTPClient returns a copy of the provider with a custom HTTP client (for tests).
func (p *BedrockProvider) WithHTTPClient(client *http.Client) llm.Provider {
	if p.client == nil {
		return &BedrockProvider{region: p.region, pricing: p.pricing}
	}
	ctx := context.Background()
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(p.region), config.WithHTTPClient(client))
	if err != nil {
		return &BedrockProvider{region: p.region, pricing: p.pricing}
	}
	return &BedrockProvider{client: bedrockruntime.NewFromConfig(cfg), region: p.region, pricing: p.pricing}
}
