package llm

import (
	"context"
	"fmt"
	"strings"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	"github.com/dativo-io/talon/internal/otel"
	"github.com/dativo-io/talon/internal/policy"
)

var tracer = otel.Tracer("github.com/dativo-io/talon/internal/llm")

// CostContext holds cost totals and scope for graceful degradation decisions.
type CostContext struct {
	DailyTotal   float64
	MonthlyTotal float64
	AgentName    string
	TenantID     string
}

// RouteDecision records the selected provider/model and any candidates rejected by EU routing policy.
// Used to populate evidence.RoutingDecision for audit.
type RouteDecision struct {
	SelectedProvider string
	SelectedModel    string
	Rejected         []RejectedRouteCandidate
}

// RejectedRouteCandidate is a provider that was considered but denied by routing policy.
type RejectedRouteCandidate struct {
	ProviderID string
	Reason     string
}

// RouteOptions optionally enables compliance-aware routing (OPA EvaluateRouting).
// When nil, Route and GracefulRoute use legacy behavior without recording rejected candidates.
type RouteOptions struct {
	PolicyEngine    RoutingPolicyEvaluator
	SovereigntyMode string // eu_strict | eu_preferred | global
	DataTier        int
}

// RoutingPolicyEvaluator is the interface for evaluating EU sovereignty routing policy.
// Implemented by *policy.Engine.
type RoutingPolicyEvaluator interface {
	EvaluateRouting(ctx context.Context, input *policy.RoutingInput) (*policy.Decision, error)
}

// allows asks the routing policy whether a request of this tier may go to prov,
// and why not. Without compliance-aware routing every provider is allowed.
func (opts *RouteOptions) allows(ctx context.Context, tier int, prov Provider) (allowed bool, reasons []string) {
	if opts == nil || opts.PolicyEngine == nil || opts.SovereigntyMode == "" {
		return true, nil
	}
	dataTier := opts.DataTier
	if dataTier < 0 || dataTier > 2 {
		dataTier = tier
	}
	meta := prov.Metadata()
	region := ""
	if len(meta.EURegions) > 0 {
		region = meta.EURegions[0]
	}
	dec, err := opts.PolicyEngine.EvaluateRouting(ctx, &policy.RoutingInput{
		SovereigntyMode:      opts.SovereigntyMode,
		ProviderID:           meta.ID,
		ProviderJurisdiction: meta.Jurisdiction,
		ProviderRegion:       region,
		DataTier:             dataTier,
		RequireEURouting:     dataTier == 2,
	})
	if err != nil {
		return false, []string{err.Error()}
	}
	return dec.Allowed, dec.Reasons
}

// Router selects the appropriate LLM provider and model based on
// data classification tier and policy configuration.
type Router struct {
	providers  map[string]Provider
	routing    *policy.ModelRoutingConfig
	costLimits *policy.CostLimitsConfig
}

// NewRouter creates an LLM router with the given providers and routing config.
// costLimits may be nil; when set, GracefulRoute can downgrade to fallback_model when budget threshold is reached.
func NewRouter(routing *policy.ModelRoutingConfig, providers map[string]Provider, costLimits *policy.CostLimitsConfig) *Router {
	return &Router{
		providers:  providers,
		routing:    routing,
		costLimits: costLimits,
	}
}

// Route selects a provider and model based on the data classification tier.
// Tier 0 = public data (any provider), Tier 1 = internal (EU preferred),
// Tier 2 = confidential (EU-only / Bedrock).
// When opts is non-nil and has PolicyEngine and SovereigntyMode set, compliance-aware
// routing is used: candidates are evaluated with OPA routing.rego and rejected candidates
// are returned in the RouteDecision for evidence.
//
//nolint:gocyclo // tier routing with optional compliance-aware candidate evaluation
func (r *Router) Route(ctx context.Context, tier int, opts *RouteOptions) (Provider, string, *RouteDecision, error) {
	_, span := tracer.Start(ctx, "llm.route",
		trace.WithAttributes(
			otel.TalonDataTier.Int(tier),
		))
	defer span.End()

	if opts != nil && opts.SovereigntyMode != "" {
		span.SetAttributes(otel.TalonRoutingSovereigntyMode.String(opts.SovereigntyMode))
	}

	tierConfig, err := r.getTierConfig(tier)
	if err != nil {
		span.RecordError(err)
		return nil, "", nil, err
	}

	if strings.TrimSpace(tierConfig.Primary) == "" {
		err := fmt.Errorf("tier %d: %w", tier, ErrNoPrimaryModel)
		span.RecordError(err)
		return nil, "", nil, err
	}

	useCompliance := opts != nil && opts.PolicyEngine != nil && opts.SovereigntyMode != ""

	if useCompliance {
		return r.routeWithCompliance(ctx, span, tier, opts)
	}

	model := tierConfig.Primary
	providerName, err := inferProvider(model)
	if err != nil {
		span.RecordError(err)
		return nil, "", nil, err
	}

	if tierConfig.BedrockOnly {
		providerName = "bedrock"
	}

	provider, ok := r.providers[providerName]
	if !ok {
		if tierConfig.Fallback != "" {
			fallbackProvider, fbErr := inferProvider(tierConfig.Fallback)
			if fbErr != nil {
				span.RecordError(fbErr)
				return nil, "", nil, fbErr
			}
			if tierConfig.BedrockOnly {
				fallbackProvider = "bedrock"
			}
			provider, ok = r.providers[fallbackProvider]
			if ok {
				model = tierConfig.Fallback
				providerName = fallbackProvider
			}
		}
		if !ok {
			err := fmt.Errorf("provider %s: %w", providerName, ErrProviderNotAvailable)
			span.RecordError(err)
			return nil, "", nil, err
		}
	}

	span.SetAttributes(
		attribute.String("gen_ai.request.model", model),
		attribute.String("llm.provider", providerName),
	)
	return provider, model, nil, nil
}

// routeWithCompliance resolves the tier's candidate list (primary +
// fallback_chain), evaluates each with OPA routing policy, and returns the
// first allowed provider plus a RouteDecision with rejected candidates.
func (r *Router) routeWithCompliance(ctx context.Context, span trace.Span, tier int, opts *RouteOptions) (Provider, string, *RouteDecision, error) {
	resolved, rejected, err := r.ResolveCandidates(ctx, tier, opts)
	if err != nil {
		span.RecordError(err)
		return nil, "", nil, err
	}
	if len(resolved) > 0 {
		c := resolved[0]
		meta := c.Provider.Metadata()
		region := ""
		if len(meta.EURegions) > 0 {
			region = meta.EURegions[0]
		}
		span.SetAttributes(
			attribute.String("gen_ai.request.model", c.Model),
			attribute.String("llm.provider", c.ProviderName),
			otel.TalonProviderJurisdiction.String(meta.Jurisdiction),
			otel.TalonProviderRegion.String(region),
			otel.TalonRoutingRejectedCount.Int(len(rejected)),
			otel.TalonRoutingSelectionReason.String("first candidate allowed by routing policy"),
		)
		return c.Provider, c.Model, &RouteDecision{
			SelectedProvider: c.ProviderName,
			SelectedModel:    c.Model,
			Rejected:         rejected,
		}, nil
	}
	err = fmt.Errorf("no provider allowed by routing policy for tier %d (sovereignty %s): %d candidate(s) rejected", tier, opts.SovereigntyMode, len(rejected))
	span.SetAttributes(otel.TalonRoutingRejectedCount.Int(len(rejected)))
	span.RecordError(err)
	return nil, "", nil, err
}

type routeCandidate struct {
	providerName  string
	model         string
	chainPosition int
	ruleID        string
}

// buildCandidates returns the ordered candidate list for a tier: the primary,
// then the error-driven fallback_chain entries, then the legacy single
// fallback when no chain is configured. Chain entries whose model cannot be
// resolved to a provider are returned as rejected (fail-closed and visible in
// evidence rather than silently dropped).
func (r *Router) buildCandidates(tier int, tierConfig *policy.TierConfig) (candidates []routeCandidate, rejected []RejectedRouteCandidate) {
	primary := strings.TrimSpace(tierConfig.Primary)
	if primary == "" {
		return nil, nil
	}
	providerName, err := inferProvider(primary)
	if err != nil {
		return nil, nil
	}
	if tierConfig.BedrockOnly {
		providerName = "bedrock"
	}
	candidates = append(candidates, routeCandidate{
		providerName: providerName, model: primary,
		chainPosition: 0, ruleID: fmt.Sprintf("policies.model_routing.tier_%d.primary", tier),
	})
	seen := map[string]bool{providerName + "/" + primary: true}

	appendCandidate := func(model, ruleID string) {
		m := strings.TrimSpace(model)
		if m == "" {
			return
		}
		p, inferErr := inferProvider(m)
		if inferErr != nil {
			rejected = append(rejected, RejectedRouteCandidate{ProviderID: m, Reason: fmt.Sprintf("%s: %v", ruleID, inferErr)})
			return
		}
		if tierConfig.BedrockOnly {
			p = "bedrock"
		}
		if seen[p+"/"+m] {
			return
		}
		seen[p+"/"+m] = true
		candidates = append(candidates, routeCandidate{
			providerName: p, model: m,
			chainPosition: len(candidates), ruleID: ruleID,
		})
	}

	for i, m := range tierConfig.FallbackChain {
		appendCandidate(m, fmt.Sprintf("policies.model_routing.tier_%d.fallback_chain[%d]", tier, i))
	}
	if len(tierConfig.FallbackChain) == 0 && tierConfig.Fallback != "" {
		appendCandidate(tierConfig.Fallback, fmt.Sprintf("policies.model_routing.tier_%d.fallback", tier))
	}
	return candidates, rejected
}

// ResolvedCandidate is a dispatchable (provider, model) pair from a tier's
// candidate list, in dispatch order. ChainPosition 0 is the primary.
type ResolvedCandidate struct {
	Provider      Provider
	ProviderName  string
	Model         string
	ChainPosition int
	RuleID        string
	Jurisdiction  string
}

// ResolveCandidates returns the ordered, policy-valid candidate list for a
// tier. When opts enables compliance-aware routing, each candidate is
// evaluated with the OPA routing policy (sovereignty-aware) and refused
// candidates are returned in rejected — they are never dispatched, so
// error-driven failover cannot become a sovereignty bypass.
func (r *Router) ResolveCandidates(ctx context.Context, tier int, opts *RouteOptions) (resolved []ResolvedCandidate, rejected []RejectedRouteCandidate, err error) {
	tierConfig, err := r.getTierConfig(tier)
	if err != nil {
		return nil, nil, err
	}
	if strings.TrimSpace(tierConfig.Primary) == "" {
		return nil, nil, fmt.Errorf("tier %d: %w", tier, ErrNoPrimaryModel)
	}
	candidates, rejected := r.buildCandidates(tier, tierConfig)
	for _, c := range candidates {
		prov, ok := r.providers[c.providerName]
		if !ok {
			rejected = append(rejected, RejectedRouteCandidate{ProviderID: c.providerName, Reason: fmt.Sprintf("%s: provider not available", c.ruleID)})
			continue
		}
		if allowed, reasons := opts.allows(ctx, tier, prov); !allowed {
			for _, reason := range reasons {
				rejected = append(rejected, RejectedRouteCandidate{ProviderID: c.providerName, Reason: reason})
			}
			continue
		}
		resolved = append(resolved, ResolvedCandidate{
			Provider:      prov,
			ProviderName:  c.providerName,
			Model:         c.model,
			ChainPosition: c.chainPosition,
			RuleID:        c.ruleID,
			Jurisdiction:  prov.Metadata().Jurisdiction,
		})
	}
	return resolved, rejected, nil
}

// budgetFallback returns the model that the day's spend moves requests to ("" =
// none) and the share of the daily limit already used.
func (r *Router) budgetFallback(costCtx *CostContext) (model string, usedPct float64) {
	if costCtx == nil || r.costLimits == nil || r.costLimits.Daily <= 0 {
		return "", 0
	}
	usedPct = (costCtx.DailyTotal / r.costLimits.Daily) * 100
	d := r.costLimits.Degradation
	if d == nil || !d.Enabled || usedPct < d.ThresholdPercent {
		return "", usedPct
	}
	return strings.TrimSpace(d.FallbackModel), usedPct
}

// GracefulRoute selects provider and model like Route, but may downgrade to a fallback model
// when cost degradation is enabled and the daily budget usage meets the threshold.
// A fallback the routing policy refuses is not used: the request keeps its primary model.
// Returns (provider, model, degraded, originalModel, routeDecision, error). When degraded is true,
// originalModel is the primary model that would have been used; model is the fallback actually used.
// routeDecision is non-nil when opts enabled compliance-aware routing.
func (r *Router) GracefulRoute(ctx context.Context, tier int, costCtx *CostContext, opts *RouteOptions) (provider Provider, model string, degraded bool, originalModel string, routeDecision *RouteDecision, err error) {
	ctx, span := tracer.Start(ctx, "llm.graceful_route",
		trace.WithAttributes(otel.TalonDataTier.Int(tier)))
	defer span.End()

	provider, model, routeDecision, err = r.Route(ctx, tier, opts)
	if err != nil {
		span.RecordError(err)
		return nil, "", false, "", nil, err
	}

	fallbackModel, budgetUsedPct := r.budgetFallback(costCtx)
	if fallbackModel == "" {
		return provider, model, false, "", routeDecision, nil
	}

	fallbackProviderName, err := InferProvider(fallbackModel)
	if err != nil {
		span.RecordError(err)
		return provider, model, false, "", routeDecision, nil
	}

	tierConfig, tierErr := r.getTierConfig(tier)
	if tierErr == nil && tierConfig.BedrockOnly && fallbackProviderName != "bedrock" {
		span.SetAttributes(
			attribute.Bool("cost.degradation_skipped_bedrock_only", true),
			attribute.String("cost.fallback_model_rejected", fallbackModel),
		)
		return provider, model, false, "", routeDecision, nil
	}

	fallbackProvider, ok := r.providers[fallbackProviderName]
	if !ok {
		return provider, model, false, "", routeDecision, nil
	}

	// The fallback is held to the routing policy like any other candidate:
	// a budget is no reason to send data where the policy forbids it.
	if allowed, reasons := opts.allows(ctx, tier, fallbackProvider); !allowed {
		span.SetAttributes(attribute.String("cost.fallback_model_rejected", fallbackModel))
		for _, reason := range reasons { // routeDecision is set whenever opts can refuse
			routeDecision.Rejected = append(routeDecision.Rejected, RejectedRouteCandidate{
				ProviderID: fallbackProviderName, Reason: "policies.cost_limits.degradation.fallback_model: " + reason,
			})
		}
		return provider, model, false, "", routeDecision, nil
	}

	span.SetAttributes(
		attribute.Bool("cost.degraded", true),
		attribute.String("cost.original_model", model),
		attribute.String("cost.fallback_model", fallbackModel),
		attribute.Float64("cost.budget_used_pct", budgetUsedPct),
	)
	RecordFailover(ctx, model, fallbackModel, "cost_degradation")
	if routeDecision != nil {
		routeDecision = &RouteDecision{
			SelectedProvider: fallbackProviderName,
			SelectedModel:    fallbackModel,
			Rejected:         routeDecision.Rejected,
		}
	}
	return fallbackProvider, fallbackModel, true, model, routeDecision, nil
}

// PreRunEstimate returns an estimated cost, in the pricing table's currency, for a small request (300 input + 300 output tokens)
// for the primary model of the given tier. Used for pre-run policy budget checks when the actual
// token counts are not yet known. Returns a conservative estimate; on error falls back to 0.01.
const (
	preRunEstimateInputTokens  = 300
	preRunEstimateOutputTokens = 300
)

func (r *Router) PreRunEstimate(tier int) (float64, error) {
	tierConfig, err := r.getTierConfig(tier)
	if err != nil {
		return 0.01, err
	}
	model := strings.TrimSpace(tierConfig.Primary)
	if model == "" {
		return 0.01, ErrNoPrimaryModel
	}
	providerName, err := inferProvider(model)
	if err != nil {
		return 0.01, err
	}
	if tierConfig.BedrockOnly {
		providerName = "bedrock"
	}
	provider, ok := r.providers[providerName]
	if !ok {
		return 0.01, ErrProviderNotAvailable
	}
	return provider.EstimateCost(model, preRunEstimateInputTokens, preRunEstimateOutputTokens), nil
}

// InferProvider is the public name for inferProvider for use by callers that need to resolve a model to a provider.
func InferProvider(model string) (string, error) {
	return inferProvider(model)
}

// getTierConfig returns the routing configuration for the given tier.
func (r *Router) getTierConfig(tier int) (*policy.TierConfig, error) {
	if r.routing == nil {
		return nil, fmt.Errorf("tier %d: %w", tier, ErrNoRoutingConfig)
	}

	switch tier {
	case 0:
		if r.routing.Tier0 == nil {
			return nil, fmt.Errorf("tier 0: %w", ErrNoRoutingConfig)
		}
		return r.routing.Tier0, nil
	case 1:
		if r.routing.Tier1 == nil {
			return nil, fmt.Errorf("tier 1: %w", ErrNoRoutingConfig)
		}
		return r.routing.Tier1, nil
	case 2:
		if r.routing.Tier2 == nil {
			return nil, fmt.Errorf("tier 2: %w", ErrNoRoutingConfig)
		}
		return r.routing.Tier2, nil
	default:
		return nil, fmt.Errorf("tier %d: %w", tier, ErrInvalidTier)
	}
}

// inferProvider determines the provider name from the model identifier.
// Returns ErrUnknownModel for unrecognized model prefixes (fail-closed).
// Bedrock vendor-prefixed models (e.g. "meta.llama3-1-70b-instruct-v1:0")
// are checked before bare-name Ollama models to avoid misrouting.
func inferProvider(model string) (string, error) {
	// Check Bedrock vendor-prefixed models first (e.g. "mistral.mistral-large")
	// before bare-name checks (e.g. "mistral:7b" for Ollama).
	for _, prefix := range policy.BedrockModelPrefixes() {
		if strings.HasPrefix(model, prefix) {
			return "bedrock", nil
		}
	}

	switch {
	case strings.HasPrefix(model, "gpt-"):
		return "openai", nil
	case strings.HasPrefix(model, "claude-"):
		return "anthropic", nil
	case strings.HasPrefix(model, "llama"),
		strings.HasPrefix(model, "mistral"),
		strings.HasPrefix(model, "gemma"),
		strings.HasPrefix(model, "phi"):
		return "ollama", nil
	default:
		return "", fmt.Errorf("%w: %s", ErrUnknownModel, model)
	}
}
