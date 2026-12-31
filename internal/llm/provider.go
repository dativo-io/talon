package llm

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// Timeouts for LLM operations (Rule 6: timeouts are non-negotiable).
const (
	TimeoutLLMCall = 60 * time.Second
	// TimeoutThinkingCall is for a model that thinks before it answers: at 50
	// tokens a second, the 8,000 tokens of a native run take 160 seconds.
	TimeoutThinkingCall = 3 * time.Minute
)

// ThinkingTokens is added to the output limit of a model that thinks before it
// answers. Its provider counts the thinking in that limit.
const ThinkingTokens = 6000

// Domain errors for the LLM package.
var (
	ErrProviderNotAvailable = errors.New("provider not available")
	ErrNoRoutingConfig      = errors.New("no routing config for tier")
	ErrNoPrimaryModel       = errors.New("tier has no primary model configured")
	// ErrRouteRefused: the routing policy refused every candidate of the
	// tier. A refusal, where the errors above are a configuration that
	// cannot be resolved.
	ErrRouteRefused      = errors.New("no provider allowed by routing policy")
	ErrInvalidTier       = errors.New("invalid tier")
	ErrNotImplemented    = errors.New("provider not yet implemented")
	ErrUnknownModel      = errors.New("unknown model: cannot infer provider")
	ErrRateLimit         = errors.New("provider rate limited")
	ErrAuthFailed        = errors.New("provider authentication failed")
	ErrProviderUnhealthy = errors.New("provider health check failed")
	ErrNoAPIKey          = errors.New("no API key")
)

// Provider is the interface all LLM providers must implement.
//
// To add a new provider, implement this interface and register it
// in the provider registry via Register(). See docs/contributor/adding-a-provider.md.
type Provider interface {
	// Name returns the provider identifier (e.g. "openai", "anthropic").
	Name() string
	// Metadata returns static compliance and identity information.
	// Called once at startup; must not make network calls.
	Metadata() ProviderMetadata
	// Generate sends a completion request and returns the full response.
	// Must respect ctx cancellation. Must return typed ProviderError on known failures.
	Generate(ctx context.Context, req *Request) (*Response, error)
	// Stream sends a completion request and streams response tokens to ch.
	// Must close ch when done (success or error). Must respect ctx cancellation.
	// Providers that do not support streaming should return ErrNotImplemented.
	Stream(ctx context.Context, req *Request, ch chan<- StreamChunk) error
	// EstimateCost estimates the cost for the given model and token counts, in
	// the pricing table's currency (USD by default); it never converts.
	EstimateCost(model string, inputTokens, outputTokens int) float64
	// ValidateConfig checks configuration at startup. No network calls.
	// Returns a descriptive error for any missing or invalid field.
	ValidateConfig() error
	// HealthCheck performs a lightweight liveness check.
	// Called periodically (default: every 30s). Must complete in < 5s.
	HealthCheck(ctx context.Context) error
	// WithHTTPClient returns a copy of the provider using the given HTTP client.
	// Used by the testing harness to inject httptest servers and cassette recorders.
	// Must not modify the receiver.
	WithHTTPClient(client *http.Client) Provider
}

// KeyedProvider is a provider that authenticates with an API key. A run reads
// its key from the vault and asks for a copy that uses it: the endpoint, the
// region and the prices stay those of the configured provider.
type KeyedProvider interface {
	Provider
	// HasAPIKey reports whether the provider was configured with a key, which
	// then comes from the operator's environment.
	HasAPIKey() bool
	// WithAPIKey returns a copy that uses key. Must not modify the receiver.
	WithAPIKey(key string) Provider
}

// RegionalProvider is a provider whose configured region decides where the data
// goes, whatever other regions it offers.
type RegionalProvider interface {
	Provider
	// Region returns where a request for model is processed: the configured
	// region, "" when none is, or the wider area the model's name stands for.
	Region(model string) string
}

// AddressedProvider is a provider that can say which address its requests go
// to, with the defaults and derivations it applies when it sends one. The
// destination decision reads it to tell whether a native entry and a gateway
// entry of one name are one destination (#432).
type AddressedProvider interface {
	Provider
	// Endpoint returns the address every request starts with: scheme, host
	// and the first part of the path. "" when the settings do not give one.
	Endpoint() string
}

// MissingSettingError names a setting the operator has to add to a provider's
// config before Talon can call it. ValidateConfig returns it ahead of a missing
// key, and Generate returns it before anything is sent.
type MissingSettingError struct {
	Provider, Setting string
	// Hint is the value to set, to follow "set it to".
	Hint string
}

func (e *MissingSettingError) Error() string {
	return fmt.Sprintf("%s has no %s: set it to %s", e.Provider, e.Setting, e.Hint)
}

// NoAPIKeyError says where the operator puts the key of a provider that has none.
func NoAPIKeyError(providerType string) error {
	secret, env := KeyNames(providerType)
	return fmt.Errorf("%s has %w: store it with talon secrets set %s, or set %s", providerType, ErrNoAPIKey, secret, env)
}

// ProviderMetadata carries static compliance and identity information.
type ProviderMetadata struct {
	ID               string   // canonical identifier, e.g. "azure-openai", "openai", "ollama"
	DisplayName      string   // human-readable, shown in CLI and API output
	Jurisdiction     string   // "EU", "US", "CN", "CA", "LOCAL"
	DPAAvailable     bool     // Data Processing Agreement available
	EURegions        []string // EU region identifiers; empty if no EU regions
	GDPRCompliant    bool     // self-declared + verified; use false if uncertain
	AIActScope       string   // "in_scope", "third_country", "exempt"
	DataRetention    string   // human-readable summary; cite source URL in code comment
	SOC2             bool     // SOC 2 Type II
	ISO27001         bool     // ISO 27001
	Wizard           WizardHint
	PricingAvailable bool // true when pricing table has at least one model for this provider (set dynamically in Metadata())
}

// WizardHint is the display information consumed by the talon init wizard.
type WizardHint struct {
	Suffix           string // short annotation after provider name in wizard list
	SuggestEUStrict  bool   // when true, wizard pre-selects eu_strict as default
	Order            int    // sort position in wizard list; lower = earlier
	Hidden           bool   // when true, excluded from wizard
	RequiresRegion   bool   // when true, the region decides data residency
	AvailableRegions []WizardRegion
}

// WizardRegion is a single selectable region in the region follow-up prompt.
type WizardRegion struct {
	ID          string // region string in talon.config.yaml (e.g. "westeurope")
	DisplayName string // human-readable (e.g. "West Europe (Netherlands)")
	IsEU        bool   // used to filter when sovereignty mode is eu_strict
}

// StreamChunk represents a single streamed token or event.
type StreamChunk struct {
	Content      string
	FinishReason string
	Error        error
}

// ProviderError is a typed error from a provider, enabling retry logic.
type ProviderError struct {
	Code       string // "rate_limit", "auth_failed", "model_not_found", "server_error"
	Message    string
	RetryAfter time.Duration // Non-zero for rate limit errors
	Provider   string
}

func (e *ProviderError) Error() string {
	return fmt.Sprintf("%s: %s: %s", e.Provider, e.Code, e.Message)
}

// StatusError is the typed error for an HTTP status that is not 200.
func StatusError(providerType string, status int, message string) error {
	code := "invalid_request"
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		code = "auth_failed"
	case status == http.StatusNotFound:
		code = "model_not_found"
	case status == http.StatusTooManyRequests:
		code = "rate_limit"
	case status == http.StatusRequestTimeout:
		code = "timeout"
	case status >= http.StatusInternalServerError, status == http.StatusFailedDependency: // Bedrock's status for a failed model
		code = "server_error"
	}
	return &ProviderError{Code: code, Message: fmt.Sprintf("HTTP %d: %s", status, message), Provider: providerType}
}

// Request represents an LLM generation request.
type Request struct {
	Model       string
	Messages    []Message
	Temperature float64 // not sent to a model that refuses it
	MaxTokens   int     // the longest answer, without the thinking before it
	Tools       []Tool
}

// Limits returns the output limit to ask for and the time the call may take.
func (r *Request) Limits(thinks bool) (maxTokens int, timeout time.Duration) {
	if !thinks {
		return r.MaxTokens, TimeoutLLMCall
	}
	return r.MaxTokens + ThinkingTokens, TimeoutThinkingCall
}

// earlierClaude matches the Claude models up to 4.6 by the names they have at
// Anthropic and at Amazon Bedrock.
var earlierClaude = regexp.MustCompile(`claude-(\d|instant|(opus|sonnet|haiku)-4-([0-6]|\d{8})(\D|$))`)

// ClaudeThinks reports whether model is a Claude model of the kind that refuses
// a temperature (4.7 and later) and thinks before it answers (5 and later).
func ClaudeThinks(model string) bool {
	return strings.Contains(model, "claude") && !earlierClaude.MatchString(model)
}

// Message represents a chat message.
// For assistant messages that requested tool calls, set ToolCalls.
// For tool result messages, set Role "tool", Content (result), and ToolCallID.
type Message struct {
	Role       string     // "system", "user", "assistant", "tool"
	Content    string     // for "tool" role this is the tool result
	ToolCallID string     // for role "tool": ID of the tool call this result answers
	ToolCalls  []ToolCall // for role "assistant": tool calls made by the model
}

// Tool represents an MCP tool definition passed to the LLM.
type Tool struct {
	Name        string
	Description string
	Parameters  map[string]interface{}
}

// Response represents an LLM generation response.
type Response struct {
	Content      string
	FinishReason string
	InputTokens  int
	OutputTokens int
	Model        string
	ToolCalls    []ToolCall
}

// How an answer ended, in the words of the OpenAI API.
const (
	FinishStop     = "stop"
	FinishLength   = "length"         // cut off, usually at the output limit
	FinishWithheld = "content_filter" // the provider or the model declined it
)

// Finish returns how the answer ended, whatever word the provider has for it.
func (r *Response) Finish() string {
	switch strings.ToLower(r.FinishReason) {
	case "length", "model_length", "max_tokens", "model_context_window_exceeded", "timeout", "error", "other", "malformed_response":
		return FinishLength
	case "content_filter", "refusal", "content_filtered", "guardrail_intervened",
		"safety", "recitation", "blocklist", "prohibited_content", "spii", "model_armor":
		return FinishWithheld
	default:
		return FinishStop
	}
}

// ToolCall represents a request from the LLM to call a tool.
type ToolCall struct {
	ID        string
	Name      string
	Arguments map[string]interface{}
}
