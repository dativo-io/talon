package llm

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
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

// RejectedRouteCandidate is a candidate of a tier that gets no request: the
// routing policy or the sovereignty mode refused it, or it could not be
// resolved.
type RejectedRouteCandidate struct {
	ProviderID string
	Reason     string
	// Unresolved: no policy refused the candidate. The configuration has no
	// provider for its model, or knows none for a model of that name.
	Unresolved bool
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

// allows asks the routing policy whether a request of this tier for model may
// go to prov, and why not. The model counts because its name can stand for a
// wider area than the provider's region. Without compliance-aware routing every
// provider is allowed.
func (opts *RouteOptions) allows(ctx context.Context, tier int, prov Provider, model string) (allowed bool, reasons []string) {
	if opts == nil || opts.PolicyEngine == nil || opts.SovereigntyMode == "" {
		return true, nil
	}
	dataTier := opts.DataTier
	if dataTier < 0 || dataTier > 2 {
		dataTier = tier
	}
	meta := prov.Metadata()
	dec, err := opts.PolicyEngine.EvaluateRouting(ctx, &policy.RoutingInput{
		SovereigntyMode:      opts.SovereigntyMode,
		ProviderID:           meta.ID,
		ProviderJurisdiction: meta.Jurisdiction,
		ProviderRegion:       providerRegion(prov, model),
		DataTier:             dataTier,
		RequireEURouting:     dataTier == 2,
	})
	if err != nil {
		return false, []string{err.Error()}
	}
	return dec.Allowed, dec.Reasons
}

// Excluded stands for a provider that the configuration names and that the
// sovereignty mode rules out. A router sends it nothing: it only names it, with
// the reason, when no other provider serves the model.
type Excluded struct {
	Provider // a client without settings
	Reason   string
}

func (x Excluded) Generate(context.Context, *Request) (*Response, error) {
	return nil, errors.New(x.Reason)
}

func (x Excluded) WithHTTPClient(*http.Client) Provider { return x }

// Router selects the appropriate LLM provider and model based on
// data classification tier and policy configuration.
type Router struct {
	providers  map[string]Provider
	excluded   map[string]string // reason by provider type
	routing    *policy.ModelRoutingConfig
	costLimits *policy.CostLimitsConfig
}

// NewRouter creates an LLM router with the given providers and routing config.
// costLimits may be nil; when set, GracefulRoute can downgrade to fallback_model when budget threshold is reached.
func NewRouter(routing *policy.ModelRoutingConfig, providers map[string]Provider, costLimits *policy.CostLimitsConfig) *Router {
	r := &Router{
		providers:  make(map[string]Provider, len(providers)),
		excluded:   make(map[string]string),
		routing:    routing,
		costLimits: costLimits,
	}
	for name, p := range providers {
		if x, ok := p.(Excluded); ok {
			r.excluded[name] = x.Reason
		} else {
			r.providers[name] = p
		}
	}
	return r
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
	providerName, err := r.providerFor(model, tierConfig.BedrockOnly)
	if err != nil {
		span.RecordError(err)
		return nil, "", nil, err
	}

	provider, ok := r.providers[providerName]
	if !ok {
		if tierConfig.Fallback != "" {
			fallbackProvider, fbErr := r.providerFor(tierConfig.Fallback, tierConfig.BedrockOnly)
			if fbErr != nil {
				span.RecordError(fbErr)
				return nil, "", nil, fbErr
			}
			provider, ok = r.providers[fallbackProvider]
			if ok {
				model = tierConfig.Fallback
				providerName = fallbackProvider
			}
		}
		if !ok {
			err := fmt.Errorf("provider %s: %w", providerName, ErrProviderNotAvailable)
			if reason := r.excluded[providerName]; reason != "" {
				// Ruled out by the sovereignty mode: a refusal, as with the
				// routing policy of the mode, and not a provider that is missing.
				err = fmt.Errorf("%w: %w", err, sovereigntyExclusion(reason))
			}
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
		span.SetAttributes(
			attribute.String("gen_ai.request.model", c.Model),
			attribute.String("llm.provider", c.ProviderName),
			otel.TalonProviderJurisdiction.String(c.Jurisdiction),
			otel.TalonProviderRegion.String(providerRegion(c.Provider, c.Model)),
			otel.TalonRoutingRejectedCount.Int(len(rejected)),
			otel.TalonRoutingSelectionReason.String("first candidate allowed by routing policy"),
		)
		return c.Provider, c.Model, &RouteDecision{
			SelectedProvider: c.ProviderName,
			SelectedModel:    c.Model,
			Rejected:         rejected,
		}, nil
	}
	err = fmt.Errorf("%w for tier %d (sovereignty %s): %d candidate(s) rejected%s", ErrRouteRefused, tier, opts.SovereigntyMode, len(rejected), rejectionReasons(rejected))
	if noneRefused(rejected) {
		// No rule refused anything: the tier names models no configured
		// provider serves. The same answer as without a sovereignty mode.
		err = fmt.Errorf("%w for tier %d: %d candidate(s) could not be resolved%s", ErrProviderNotAvailable, tier, len(rejected), rejectionReasons(rejected))
	}
	span.SetAttributes(otel.TalonRoutingRejectedCount.Int(len(rejected)))
	span.RecordError(err)
	return nil, "", nil, err
}

// sovereigntyExclusion is the refusal of a provider the sovereignty mode
// rules out. Its text is the reason alone.
type sovereigntyExclusion string

func (e sovereigntyExclusion) Error() string        { return string(e) }
func (e sovereigntyExclusion) Is(target error) bool { return target == ErrRouteRefused }

// noneRefused reports whether no candidate was refused by a rule: each one
// could not be resolved.
func noneRefused(rejected []RejectedRouteCandidate) bool {
	for i := range rejected {
		if !rejected[i].Unresolved {
			return false
		}
	}
	return len(rejected) > 0
}

// rejectionReasons lists why each candidate was refused, for the error a
// caller reads: the decision that carries them is returned only on success.
func rejectionReasons(rejected []RejectedRouteCandidate) string {
	if len(rejected) == 0 {
		return ""
	}
	reasons := make([]string, len(rejected))
	for i, r := range rejected {
		reasons[i] = r.ProviderID + " (" + r.Reason + ")"
	}
	return ": " + strings.Join(reasons, "; ")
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
	providerName, err := r.providerFor(primary, tierConfig.BedrockOnly)
	if err != nil {
		return nil, []RejectedRouteCandidate{{ProviderID: primary, Reason: fmt.Sprintf("policies.model_routing.tier_%d.primary: %v", tier, err), Unresolved: true}}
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
		p, inferErr := r.providerFor(m, tierConfig.BedrockOnly)
		if inferErr != nil {
			rejected = append(rejected, RejectedRouteCandidate{ProviderID: m, Reason: fmt.Sprintf("%s: %v", ruleID, inferErr), Unresolved: true})
			return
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
			excluded := r.excluded[c.providerName]
			reason := cmp.Or(excluded, "provider not available for "+c.model)
			rejected = append(rejected, RejectedRouteCandidate{ProviderID: c.providerName, Reason: c.ruleID + ": " + reason, Unresolved: excluded == ""})
			continue
		}
		if allowed, reasons := opts.allows(ctx, tier, prov, c.model); !allowed {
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

	fallbackProviderName, err := r.providerFor(fallbackModel, false)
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
	if allowed, reasons := opts.allows(ctx, tier, fallbackProvider, fallbackModel); !allowed {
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
	// What is returned is a proposal: its caller still judges the
	// destination, may serve the answer from a cache, or only reports what a
	// run would do. The caller that sends the request counts the switch
	// (RecordCostDegradation).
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
	providerName, err := r.providerFor(model, tierConfig.BedrockOnly)
	if err != nil {
		return 0.01, err
	}
	provider, ok := r.providers[providerName]
	if !ok {
		return 0.01, ErrProviderNotAvailable
	}
	return provider.EstimateCost(model, preRunEstimateInputTokens, preRunEstimateOutputTokens), nil
}

// providerFor is ProviderFor with the providers of this router. A model that
// none of them serves belongs to the excluded one that would.
func (r *Router) providerFor(model string, bedrockOnly bool) (string, error) {
	enabled := func(providerType string) bool { _, ok := r.providers[providerType]; return ok }
	name, err := ProviderFor(model, bedrockOnly, enabled)
	if err == nil && enabled(name) {
		return name, nil
	}
	excluded := func(providerType string) bool { _, ok := r.excluded[providerType]; return ok }
	if x, xErr := ProviderFor(model, bedrockOnly, excluded); xErr == nil && excluded(x) {
		return x, nil
	}
	return name, err
}

// providerRegion is the region a request for model goes to at p. For a provider
// that does not name it, the first EU region it offers stands in.
func providerRegion(p Provider, model string) string {
	if rp, ok := p.(RegionalProvider); ok {
		return rp.Region(model)
	}
	if regions := p.Metadata().EURegions; len(regions) > 0 {
		return regions[0]
	}
	return ""
}

// ProviderFor names the provider a native run sends model to: the first enabled
// one that serves a model of this name. generic-openai comes last, because its
// endpoint may serve any name. A tier with bedrock_only always uses Bedrock.
//
// When no enabled provider serves the model, the result is the one its name
// belongs to, so that a refusal can say which provider is missing.
func ProviderFor(model string, bedrockOnly bool, enabled func(providerType string) bool) (string, error) {
	if bedrockOnly {
		if _, err := inferProvider(model); err != nil {
			return "", err
		}
		return "bedrock", nil
	}
	serving, err := servingProviders(model)
	// An installation that enables OpenAI and Azure gets Azure, where it chose
	// the region.
	if slices.Contains(serving, "azure-openai") && enabled("azure-openai") {
		return "azure-openai", nil
	}
	for _, p := range serving {
		if enabled(p) {
			return p, nil
		}
	}
	if enabled("generic-openai") {
		return "generic-openai", nil
	}
	if err != nil {
		return "", err
	}
	return serving[0], nil
}

var (
	mistralModel = regexp.MustCompile(`^(open-)?(mistral|ministral|codestral|magistral|devstral|pixtral|mixtral)(-[^:]*)?$`)
	// Only Mistral's own API names a release; Ollama has "mistral-small" too.
	mistralRelease = regexp.MustCompile(`-(latest|\d{4})$`)
)

// servingProviders lists the providers that serve a model of this name, the one
// the name belongs to first.
func servingProviders(model string) ([]string, error) {
	byName, err := inferProvider(model)
	switch {
	case strings.HasPrefix(model, "gpt-"):
		return []string{byName, "azure-openai"}, nil
	case strings.HasPrefix(model, "gemini-"):
		return []string{"vertex"}, nil
	case strings.HasPrefix(model, "command-"):
		return []string{"cohere"}, nil
	case strings.HasPrefix(model, "qwen") && !strings.Contains(model, ":"):
		return []string{"qwen"}, nil
	case mistralModel.MatchString(model) && byName == "":
		return []string{"mistral"}, nil
	case mistralModel.MatchString(model) && mistralRelease.MatchString(model):
		return []string{"mistral", byName}, nil
	case mistralModel.MatchString(model):
		return []string{byName, "mistral"}, nil
	case err != nil:
		return nil, err
	default:
		return []string{byName}, nil
	}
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

// inferProvider determines the provider name from the model identifier, for the
// providers a native run can use without llm.providers.
// Returns ErrUnknownModel for unrecognized model prefixes (fail-closed).
// Bedrock vendor-prefixed models (e.g. "meta.llama3-1-70b-instruct-v1:0")
// are checked before bare-name Ollama models to avoid misrouting.
func inferProvider(model string) (string, error) {
	// Check Bedrock vendor-prefixed models first (e.g. "mistral.mistral-large")
	// before bare-name checks (e.g. "mistral:7b" for Ollama).
	if _, ok := policy.BedrockModel(model); ok {
		return "bedrock", nil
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
