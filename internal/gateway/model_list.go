package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

// OpenAI-compatible model discovery (#575).
//
// GET <listen_prefix>/<provider>/v1/models answers with the models this use
// case may call on that provider: the provider's own list, read with the
// provider credential Talon already holds, filtered by the use case's
// effective policy. Two sources, intersected, and nothing else:
//
//   - availability comes from the provider: a model the provider did not
//     report is never listed, and Talon keeps no model registry of its own;
//   - permission comes from the gates a model request meets whatever its
//     content: the provider allowlists and eu_strict refuse the whole list;
//     the model allow/block lists (modelPermitted) and, under a binding cap,
//     the pricing table (an unpriced model is denied pricing_unavailable)
//     remove single models.
//
// Gates that depend on the request itself (PII, data tier, egress, tools,
// spend so far) cannot be decided for a list; the request meets them. The
// list is advice: enforcement stays where it is, on every model request.
//
// Discovery is not a model call. It writes no evidence record, records no
// gateway request metric or metrics event, and takes no budget or session
// state; it consumes one rate-limit token like any request to the gateway.
// Without a record, a refusal or failure is observable where a model
// request's is: the model path's log line (gateway_agent_disabled_denied,
// gateway_rate_limited, gateway_secret_get_failed) or discovery's own, the
// gateway error metric by error_type, and for eu_strict the sovereignty
// denial counter. Every log line carries path=/v1/models. The provider key
// is read through the vault, whose access log attributes each read to the
// tenant and use case (talon secrets audit).

// modelListPath is the route path of the model list under the documented
// base URL <talon-url>/v1/proxy/<provider>/v1.
const modelListPath = "/v1/models"

// maxModelListBytes bounds the provider answer Talon reads. Real lists are a
// few kilobytes to a few hundred; a larger answer is refused, not truncated.
const maxModelListBytes = 4 << 20

// maxModelIDBytes bounds one model id taken from the provider's list.
const maxModelIDBytes = 256

// rateLimitedMessage is the client-facing rate_limited refusal.
const rateLimitedMessage = "rate_limited: Rate limit exceeded"

// agentDisabledMessage is the client-facing refusal for a disabled use case
// on the HTTP gateway (#268); the config path stays in logs and evidence.
func agentDisabledMessage(name string) string {
	return CodeAgentDisabled + ": agent \"" + name + "\" is disabled by its Talon agent config (enabled: false) — new work is denied; ask your Talon operator to re-enable it"
}

// isModelListRequest matches the OpenAI-family model list. The Anthropic
// family, other methods and other paths keep their existing handling.
func isModelListRequest(method, wire, path string) bool {
	return method == http.MethodGet && wire == "openai" && path == modelListPath
}

// modelListResponse is the OpenAI list shape {"object":"list","data":[...]}.
type modelListResponse struct {
	Object string           `json:"object"`
	Data   []modelListEntry `json:"data"`
}

// modelListEntry keeps the provider's id and created time only. owned_by is
// the Talon provider name, never the provider's value: a provider can put an
// organization or user id there (fine-tuned models).
type modelListEntry struct {
	ID      string `json:"id"`
	Object  string `json:"object"`
	Created int64  `json:"created"`
	OwnedBy string `json:"owned_by"`
}

// upstreamModel is one well-formed entry of the provider's list.
type upstreamModel struct {
	ID      string
	Created int64
}

// serveModelList answers one authenticated discovery request. The caller has
// resolved the agent from the request's key; every other check happens here.
func (g *Gateway) serveModelList(ctx context.Context, w http.ResponseWriter, r *http.Request, route RouteResult, agent *ResolvedIdentity, start time.Time) {
	event := func(e *zerolog.Event) *zerolog.Event {
		return e.Str("agent", agent.Name).Str("tenant_id", agent.TenantID).Str("provider", route.Provider).Str("path", route.Path)
	}
	if !agent.Enabled {
		RecordGatewayError(ctx, CodeAgentDisabled)
		event(log.Warn()).Str("config_path", agent.ConfigPath).Msg("gateway_agent_disabled_denied")
		WriteProviderError(w, "openai", http.StatusForbidden, agentDisabledMessage(agent.Name))
		return
	}
	if g.rateLimiter != nil && !g.rateLimiter.Allow(agent.Name) {
		RecordGatewayError(ctx, "rate_limited")
		event(log.Warn()).Msg("gateway_rate_limited")
		WriteProviderError(w, "openai", http.StatusTooManyRequests, rateLimitedMessage)
		return
	}
	prov, _ := g.config.Provider(route.Provider)
	eff := ResolveEffectivePolicy(g.config.OrganizationPolicy, prov, agent.Override)
	if denySrc := eff.ProviderDenySource(route.Provider); denySrc != "" {
		RecordGatewayError(ctx, "provider_not_allowed")
		event(log.Warn()).Str("reason", denySrc).Msg("gateway_model_list_refused")
		WriteProviderError(w, "openai", http.StatusForbidden, providerNotAllowedMessage(denySrc))
		return
	}
	if g.sovereigntyExcluded(route.Provider) {
		RecordSovereigntyProviderDenied(ctx, route.Provider)
		event(log.Warn()).Str("reason", sovereigntyDenyReason).Msg("gateway_model_list_refused")
		WriteProviderError(w, "openai", http.StatusForbidden, sovereigntyDenyMessage)
		return
	}

	listed := make([]modelListEntry, 0)
	upstreamCount := 0
	// A policy that admits no model at all needs no provider call.
	if eff.CanServeAnyModel() {
		headers, err := g.fallbackAuthHeaders(ctx, agent, route.Provider, prov, r.Header.Get("Authorization"), nil)
		if err != nil {
			RecordGatewayError(ctx, "model_list_unavailable")
			event(log.Warn()).Err(err).Str("secret", prov.SecretName).Msg("gateway_secret_get_failed")
			WriteProviderError(w, "openai", http.StatusInternalServerError, "Service configuration error")
			return
		}
		models, status, err := g.fetchModelList(ctx, route.UpstreamURL, headers)
		if err != nil {
			RecordGatewayError(ctx, "model_list_unavailable")
			event(log.Warn()).Err(err).Int("upstream_status", status).Msg("gateway_model_list_upstream_failed")
			// The provider's own error body is not relayed: it can carry a
			// masked provider key or account details.
			msg := "The provider's model list could not be read"
			if status != 0 && status != http.StatusOK {
				msg += fmt.Sprintf(" (upstream status %d)", status)
			}
			WriteProviderError(w, "openai", http.StatusBadGateway, msg)
			return
		}
		upstreamCount = len(models)
		capBinds := eff.anyCapBinds()
		for _, m := range models {
			if !eff.modelPermitted(m.ID) {
				continue
			}
			if capBinds && !g.costEstimate(route.Provider, m.ID, Usage{}).PricingKnown {
				continue
			}
			listed = append(listed, modelListEntry{ID: m.ID, Object: "model", Created: m.Created, OwnedBy: route.Provider})
		}
	}

	event(log.Info()).Int("upstream_models", upstreamCount).Int("listed", len(listed)).
		Int64("duration_ms", time.Since(start).Milliseconds()).Msg("gateway_model_list")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(modelListResponse{Object: "list", Data: listed})
}

// fetchModelList reads the provider's model list with the given credential
// headers. status is the provider's HTTP status (0 when none arrived). The
// provider's headers are dropped here and its body is reduced by
// parseModelList.
func (g *Gateway) fetchModelList(ctx context.Context, url string, headers map[string]string) (models []upstreamModel, status int, err error) {
	if g.timeouts.RequestTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, g.timeouts.RequestTimeout)
		defer cancel()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
	if err != nil {
		return nil, 0, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	req.Header.Set("Accept", "application/json")
	// #nosec G704 -- url is the configured provider base_url plus the fixed model-list path
	resp, err := g.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxModelListBytes+1))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, fmt.Errorf("provider answered HTTP %d", resp.StatusCode)
	}
	if len(body) > maxModelListBytes {
		return nil, resp.StatusCode, fmt.Errorf("model list exceeds %d bytes", maxModelListBytes)
	}
	models, err = parseModelList(body)
	return models, resp.StatusCode, err
}

// parseModelList keeps the well-formed ids of an OpenAI list, deduplicated
// and sorted, each with its created time; every other field is dropped.
func parseModelList(body []byte) ([]upstreamModel, error) {
	var payload struct {
		Data []json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, fmt.Errorf("model list is not an OpenAI list: %w", err)
	}
	if payload.Data == nil {
		return nil, fmt.Errorf("model list has no data array")
	}
	models := make([]upstreamModel, 0, len(payload.Data))
	seen := make(map[string]bool, len(payload.Data))
	for _, raw := range payload.Data {
		var item struct {
			ID      json.RawMessage `json:"id"`
			Created json.RawMessage `json:"created"`
		}
		var id string
		if json.Unmarshal(raw, &item) != nil || json.Unmarshal(item.ID, &id) != nil || !validModelID(id) || seen[id] {
			continue
		}
		seen[id] = true
		var created int64
		if json.Unmarshal(item.Created, &created) != nil || created < 0 {
			created = 0
		}
		models = append(models, upstreamModel{ID: id, Created: created})
	}
	sort.Slice(models, func(i, j int) bool { return models[i].ID < models[j].ID })
	return models, nil
}

// validModelID keeps ids a client can display and send back: non-empty,
// bounded, valid UTF-8, no control characters.
func validModelID(id string) bool {
	if id == "" || len(id) > maxModelIDBytes || !utf8.ValidString(id) {
		return false
	}
	for _, r := range id {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
