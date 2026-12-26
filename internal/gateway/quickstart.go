package gateway

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/dativo-io/talon/internal/policy"
)

const (
	quickstartAgentName = "quickstart-local"
	quickstartTenantID  = "quickstart"
)

// QuickstartOptions configures the in-memory proxy quickstart profile.
type QuickstartOptions struct {
	OpenAIBaseURL string
	// UnsafeListen signals that serve was invoked with --unsafe-listen and is
	// binding a non-loopback address. It is surfaced on evidence records via
	// gateway_annotations so operators can see the degradation without needing
	// process-wide environment flags.
	UnsafeListen bool
}

// QuickstartConfig builds a minimal in-memory gateway config for local
// OpenAI-compatible proxy quickstart mode. It is intentionally narrow and
// should not become a general configuration system.
func QuickstartConfig(opts QuickstartOptions) (*GatewayConfig, error) {
	// TALON_QUICKSTART_MODE used to select the removed shadow posture. A
	// non-empty value is a downgrade attempt and fails closed BEFORE any
	// listener or provider config exists (#442): an old observe-only setup
	// must not silently start as an enforcing gateway, and no env var may
	// select a posture.
	if legacyMode := strings.TrimSpace(os.Getenv("TALON_QUICKSTART_MODE")); legacyMode != "" {
		return nil, fmt.Errorf("TALON_QUICKSTART_MODE=%q is a removed posture selector — unset it; %s", legacyMode, policy.LegacyPostureRemovedHint)
	}
	baseURL := strings.TrimSpace(opts.OpenAIBaseURL)
	if baseURL == "" {
		baseURL = strings.TrimSpace(os.Getenv("TALON_QUICKSTART_OPENAI_BASE_URL"))
	}
	if baseURL == "" {
		baseURL = "https://api.openai.com"
	}

	provider := ProviderConfig{
		Enabled:          true,
		BaseURL:          baseURL,
		UpstreamAuthMode: "client_bearer",
		// The last two until OpenAI shuts them down on 2027-01-14.
		AllowedModels: []string{"gpt-6-luna", "gpt-6.2-sol", "gpt-5.4-mini", "gpt-4o-mini", "gpt-4o"},
		// Quickstart serves OpenClaw-style clients that reference
		// previous_response_id across turns: stored items are required or
		// follow-up turns 404. force_if_absent keeps that working while still
		// honoring an explicit client store:false (#213).
		ResponsesStoreMode: ResponsesStoreForceIfAbsent,
	}

	annotations := []string{"quickstart_mode"}
	if parseQuickstartBoolEnv("TALON_QUICKSTART_ALLOW_ALL_MODELS") {
		provider.AllowedModels = nil
		annotations = append(annotations, "quickstart_model_allowlist_disabled")
	}

	// Identity in quickstart mode is the synthetic NewQuickstartIdentity(),
	// injected per-request by the in-process facade — never a configured key.
	// Its budget caps are this baseline; its only override is the openai-only
	// provider restriction carried on the identity itself (see identity.go).
	cfg := &GatewayConfig{
		Enabled:      true,
		ListenPrefix: DefaultListenPrefix,
		Providers: map[string]ProviderConfig{
			"openai": provider,
		},
		OrganizationPolicy: OrganizationPolicy{
			Defaults: OrgDefaults{
				PIIAction: "redact",
				// Responses stream normally and are observed after delivery
				// (#476); inheriting redact would buffer every SSE stream.
				ResponsePIIAction: "warn",
				DailyCost:         50,
				MonthlyCost:       500,
			},
			LogPrompts:   false,
			LogResponses: false,
		},
		RateLimits: RateLimitsConfig{
			GlobalRequestsPerMin:   600,
			PerAgentRequestsPerMin: 300,
		},
		Timeouts: TimeoutsConfig{
			ConnectTimeout:    DefaultConnectTimeout,
			RequestTimeout:    DefaultRequestTimeout,
			StreamIdleTimeout: DefaultStreamIdleTimeout,
		},
		QuickstartUnsafeListen: opts.UnsafeListen,
	}
	_ = annotations // annotations are recorded per-request by gateway evidence path.

	// client_bearer is valid ONLY under this in-process profile (#266): the
	// quickstart facade's clients present their own OpenAI key, not a Talon
	// agent key, so forwarding the bearer upstream is the intended behavior.
	cfg.EnableQuickstartProfile()

	if err := cfg.ApplyDefaults(); err != nil {
		return nil, fmt.Errorf("applying quickstart defaults: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("validating quickstart config: %w", err)
	}
	return cfg, nil
}

func parseQuickstartBoolEnv(name string) bool {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return false
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false
	}
	return b
}
