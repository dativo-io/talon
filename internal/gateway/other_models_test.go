package gateway

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/cache"
	"github.com/dativo-io/talon/internal/classifier"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/pricing"
	"github.com/dativo-io/talon/internal/secrets"
	"github.com/dativo-io/talon/internal/testutil"
)

// A request can name more models than its `model`: the ones the provider may
// answer with instead (Anthropic's `fallbacks`, a router's `models`) and the
// one a tool calls (Anthropic's advisor). Every test here counts what reached
// the provider: a refusal that arrives after the request was sent is none.

const (
	omKey       = "talon-gw-other-models-1"
	omRequested = "claude-fable-5-2"
	omPermitted = "claude-opus-5-5"
	omForbidden = "claude-opus-4-8"
	omUnpriced  = "claude-opus-9"
)

// omRates are the prices the tests calculate with, per 1M tokens.
var omRates = map[string]pricing.ModelPricing{
	omRequested: {InputPer1M: 8, OutputPer1M: 40, CacheReadPer1M: 0.2, CacheWritePer1M: 10, CacheWriteExtendedPer1M: 16},
	omPermitted: {InputPer1M: 4, OutputPer1M: 20, CacheReadPer1M: 0.2, CacheWritePer1M: 5, CacheWriteExtendedPer1M: 8},
	omForbidden: {InputPer1M: 5, OutputPer1M: 25, CacheReadPer1M: 0.5, CacheWritePer1M: 6.25, CacheWriteExtendedPer1M: 10},
}

func omEstimator() CostEstimator {
	openai := map[string]pricing.ModelPricing{"gpt-a": {InputPer1M: 1, OutputPer1M: 2}, "gpt-b": {InputPer1M: 3, OutputPer1M: 6}}
	return PricingTableEstimator(&pricing.PricingTable{Version: "1", Providers: map[string]pricing.ProviderPricing{
		"anthropic": {Models: omRates}, "backup": {Models: omRates}, "openai": {Models: openai},
	}})
}

// omUpstream is a provider stand-in that counts requests and keeps the last
// body.
type omUpstream struct {
	*httptest.Server
	calls  atomic.Int64
	body   atomic.Value
	answer atomic.Pointer[http.HandlerFunc]
}

func newOMUpstream(t *testing.T) *omUpstream {
	t.Helper()
	u := &omUpstream{}
	u.answerWith(omPlainAnswer)
	u.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		u.calls.Add(1)
		u.body.Store(string(raw))
		(*u.answer.Load())(w, r)
	}))
	t.Cleanup(u.Close)
	return u
}

func (u *omUpstream) answerWith(h http.HandlerFunc) { u.answer.Store(&h) }

// omEnv is an enforcing gateway with an Anthropic provider, a second one
// behind it in the failover chain, and an OpenAI-format one.
type omEnv struct {
	gw              *Gateway
	h               http.Handler
	store           *evidence.Store
	primary, backup *omUpstream
}

func newOMEnv(t *testing.T, override *PolicyOverride, mutate func(*GatewayConfig)) *omEnv {
	t.Helper()
	dir := t.TempDir()
	e := &omEnv{primary: newOMUpstream(t), backup: newOMUpstream(t)}
	cfg := &GatewayConfig{
		Enabled: true, ListenPrefix: "/v1/proxy",
		Providers: map[string]ProviderConfig{
			"anthropic": {Enabled: true, BaseURL: e.primary.URL, SecretName: "k"},
			"backup":    {Enabled: true, BaseURL: e.backup.URL, SecretName: "k", APIFamily: "anthropic"},
			"openai":    {Enabled: true, BaseURL: e.primary.URL, SecretName: "k"},
		},
		// The gateway always runs under the organization's budget baseline.
		OrganizationPolicy: OrganizationPolicy{Defaults: OrgDefaults{PIIAction: "warn", ResponsePIIAction: "allow", DailyCost: 100, MonthlyCost: 2000}},
		RateLimits:         RateLimitsConfig{GlobalRequestsPerMin: 100000, PerAgentRequestsPerMin: 100000},
		Timeouts:           TimeoutsConfig{ConnectTimeout: "5s", RequestTimeout: "30s", StreamIdleTimeout: "60s"},
	}
	if mutate != nil {
		mutate(cfg)
	}
	require.NoError(t, cfg.Validate())
	if override == nil {
		override = &PolicyOverride{}
	}
	var err error
	e.store, err = evidence.NewStore(filepath.Join(dir, "e.db"), testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = e.store.Close() })
	sec, err := secrets.NewSecretStore(filepath.Join(dir, "s.db"), testutil.TestEncryptionKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = sec.Close() })
	require.NoError(t, sec.Set(context.Background(), "k", []byte("sk-test-000-other"), secrets.ACL{Tenants: []string{"tenant-a"}, Agents: []string{"*"}}))
	e.gw, err = NewGateway(cfg, NewRegistryHolder(testRegistry(testIdentity("coder-a", "tenant-a", omKey, override))),
		classifier.MustNewScanner(), e.store, sec, testGatewayPolicy(t), omEstimator())
	require.NoError(t, err)
	e.gw.SetPricingCurrency("USD")
	r := chi.NewRouter()
	r.Route("/v1/proxy", func(r chi.Router) { r.Handle("/*", e.gw) })
	e.h = r
	return e
}

func (e *omEnv) post(t *testing.T, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+omKey)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec
}

func (e *omEnv) messages(t *testing.T, body string) *httptest.ResponseRecorder {
	t.Helper()
	return e.post(t, "/v1/proxy/anthropic/v1/messages", body)
}

// record is the newest record of the request type.
func (e *omEnv) record(t *testing.T) *evidence.Evidence {
	t.Helper()
	list, err := e.store.List(context.Background(), "tenant-a", "", time.Time{}, time.Time{}, 50)
	require.NoError(t, err)
	var newest *evidence.Evidence
	for i := range list {
		if list[i].InvocationType == "gateway" && (newest == nil || list[i].Timestamp.After(newest.Timestamp)) {
			newest = &list[i]
		}
	}
	require.NotNil(t, newest)
	require.True(t, e.store.VerifyRecord(newest))
	return newest
}

func omBody(model string, stream bool, more string) string {
	return fmt.Sprintf(`{"model":%q,"max_tokens":64,"stream":%t,"messages":[{"role":"user","content":"hi"}]%s}`, model, stream, more)
}

func omFallbacks(models ...string) string {
	entries := make([]string, len(models))
	for i, m := range models {
		entries[i] = fmt.Sprintf(`{"model":%q}`, m)
	}
	return `,"fallbacks":[` + strings.Join(entries, ",") + `]`
}

func omSSE(events ...string) string {
	var sb strings.Builder
	for _, ev := range events {
		typ := strings.SplitN(strings.TrimPrefix(ev, `{"type":"`), `"`, 2)[0]
		sb.WriteString("event: " + typ + "\ndata: " + ev + "\n\n")
	}
	return sb.String()
}

func omWrite(w http.ResponseWriter, stream bool, body string) {
	ct := "application/json"
	if stream {
		ct = "text/event-stream"
	}
	w.Header().Set("Content-Type", ct)
	_, _ = w.Write([]byte(body))
}

// omPlainAnswer is the requested model's own answer.
func omPlainAnswer(w http.ResponseWriter, _ *http.Request) {
	omWrite(w, false, `{"id":"msg_1","type":"message","role":"assistant","model":"`+omRequested+`","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":100,"output_tokens":10,"cache_creation_input_tokens":0,"cache_read_input_tokens":0}}`)
}

const omFallbackBlock = `{"type":"fallback","from":{"model":"` + omRequested + `"},"to":{"model":"%s"},"trigger":{"type":"refusal","category":"cyber"}}`

// omIterations is the usage.iterations of a request the requested model
// declined after out tokens and by answered.
func omIterations(answered string, out int) string {
	return fmt.Sprintf(`"iterations":[{"type":"message","model":%q,"input_tokens":535,"output_tokens":%d,"cache_read_input_tokens":0,"cache_creation_input_tokens":0},{"type":"fallback_message","model":%q,"input_tokens":412,"output_tokens":264,"cache_read_input_tokens":0,"cache_creation_input_tokens":0}]`, omRequested, out, answered)
}

// omFallbackAnswer answers as answered after the requested model declined, in
// the documented shape of one body.
func omFallbackAnswer(answered string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		omWrite(w, false, `{"id":"msg_1","type":"message","role":"assistant","model":"`+answered+`","content":[`+fmt.Sprintf(omFallbackBlock, answered)+`,{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":412,"output_tokens":264,`+omIterations(answered, 0)+`}}`)
	}
}

// omFallbackStream is the same as a stream. A refusal before any output opens
// the stream with the fallback model; one partway through opens it with the
// requested model and its input count.
func omFallbackStream(answered string, partway bool) http.HandlerFunc {
	block := fmt.Sprintf(omFallbackBlock, answered)
	events := []string{
		`{"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","model":"` + answered + `","content":[],"usage":{"input_tokens":412,"output_tokens":1,"cache_creation_input_tokens":0,"cache_read_input_tokens":0}}}`,
		`{"type":"content_block_start","index":0,"content_block":` + block + `}`,
		`{"type":"content_block_stop","index":0}`,
	}
	out := 0
	if partway {
		out = 30
		events = []string{
			`{"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","model":"` + omRequested + `","content":[],"usage":{"input_tokens":535,"output_tokens":1,"cache_creation_input_tokens":0,"cache_read_input_tokens":0}}}`,
			`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
			`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Well"}}`,
			`{"type":"content_block_stop","index":0}`,
			`{"type":"content_block_start","index":1,"content_block":` + block + `}`,
			`{"type":"content_block_stop","index":1}`,
		}
	}
	events = append(events,
		`{"type":"content_block_start","index":2,"content_block":{"type":"text","text":""}}`,
		`{"type":"content_block_delta","index":2,"delta":{"type":"text_delta","text":"ok"}}`,
		`{"type":"content_block_stop","index":2}`,
		`{"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"output_tokens":264,`+omIterations(answered, out)+`}}`,
		`{"type":"message_stop"}`)
	return func(w http.ResponseWriter, _ *http.Request) { omWrite(w, true, omSSE(events...)) }
}

// omLists are the places a model list can stand: company, use case and
// provider, each allowing or blocking. Every one permits omRequested and
// omPermitted and rules out omForbidden.
var omLists = map[string]func(*PolicyOverride, *GatewayConfig){
	"company allow list":  func(_ *PolicyOverride, c *GatewayConfig) { c.OrganizationPolicy.Constraints.AllowedModels = omAllowed },
	"company block list":  func(_ *PolicyOverride, c *GatewayConfig) { c.OrganizationPolicy.Constraints.BlockedModels = omBlocked },
	"use case allow list": func(o *PolicyOverride, _ *GatewayConfig) { o.AllowedModels = omAllowed },
	"use case block list": func(o *PolicyOverride, _ *GatewayConfig) { o.BlockedModels = omBlocked },
	"provider allow list": func(_ *PolicyOverride, c *GatewayConfig) {
		p := c.Providers["anthropic"]
		p.AllowedModels = omAllowed
		c.Providers["anthropic"] = p
	},
	"provider block list": func(_ *PolicyOverride, c *GatewayConfig) {
		p := c.Providers["anthropic"]
		p.BlockedModels = omBlocked
		c.Providers["anthropic"] = p
	},
}

var omAllowed, omBlocked = []string{omRequested, omPermitted}, []string{omForbidden}

// TestOtherModels_HeldToTheModelRule: a model list binds every model a request
// names, wherever the list stands, for a stream and for one body.
func TestOtherModels_HeldToTheModelRule(t *testing.T) {
	requests := []struct {
		name, model, more string
		refused           string // "" = sent on unchanged
	}{
		{"the forbidden model itself", omForbidden, "", omForbidden},
		{"as the only fallback", omRequested, omFallbacks(omForbidden), omForbidden},
		{"behind a permitted fallback", omRequested, omFallbacks(omPermitted, omForbidden), omForbidden},
		{"the provider chooses", omRequested, `,"fallbacks":"default"`, `fallbacks "default"`},
		{"as the model of a tool", omRequested, `,"tools":[{"type":"advisor_20260301","name":"advisor","model":"` + omForbidden + `"}]`, omForbidden},
		{"a permitted fallback", omRequested, omFallbacks(omPermitted), ""},
		{"no fallback", omRequested, `,"fallbacks":null`, ""},
	}
	for list, install := range omLists {
		override := &PolicyOverride{}
		e := newOMEnv(t, override, func(c *GatewayConfig) { install(override, c) })
		for _, stream := range []bool{false, true} {
			for _, rq := range requests {
				t.Run(fmt.Sprintf("%s/stream=%t/%s", list, stream, rq.name), func(t *testing.T) {
					sentBefore := e.primary.calls.Load()
					body := omBody(rq.model, stream, rq.more)
					rec := e.messages(t, body)
					sent := e.primary.calls.Load() - sentBefore
					ev := e.record(t)
					if rq.refused == "" {
						require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
						assert.Equal(t, int64(1), sent)
						assert.Equal(t, body, e.primary.body.Load(), "a permitted request is sent on unchanged")
						assert.True(t, ev.PolicyDecision.Allowed)
						return
					}
					require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
					assert.Zero(t, sent, "nothing may reach the provider")
					assert.Contains(t, rec.Body.String(), "model_not_allowed")
					assert.Contains(t, strings.ReplaceAll(rec.Body.String(), `\"`, `"`), rq.refused, "the message names what was refused")
					assertEnforcedDenial(t, ev)
					assert.Equal(t, rq.model, ev.Execution.ModelUsed)
					assert.Contains(t, strings.Join(ev.PolicyDecision.Reasons, " "), rq.refused)
				})
			}
		}
	}
}

// TestOtherModels_RecordNamesTheModelThatAnswered: when the provider answers
// with a fallback, the record names that model and the requested one, and
// the cost is what every attempt costs at its own model's price.
func TestOtherModels_RecordNamesTheModelThatAnswered(t *testing.T) {
	const m = 1e6
	answer := (412*5 + 264*25.0) / m // omForbidden's prices: no list here forbids it
	cases := []struct {
		name   string
		stream bool
		answer http.HandlerFunc
		cost   float64
	}{
		{"one body", false, omFallbackAnswer(omForbidden), answer + 535*8/m},
		{"stream, declined before any output", true, omFallbackStream(omForbidden, false), answer + 535*8/m},
		{"stream, declined partway", true, omFallbackStream(omForbidden, true), answer + (535*8+30*40)/m},
	}
	for _, more := range []string{omFallbacks(omForbidden), `,"fallbacks":"default"`} {
		for _, tc := range cases {
			t.Run(tc.name+more, func(t *testing.T) {
				e := newOMEnv(t, nil, nil)
				e.primary.answerWith(tc.answer)
				rec := e.messages(t, omBody(omRequested, tc.stream, more))
				require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
				ev := e.record(t)
				assert.Equal(t, omForbidden, ev.Execution.ModelUsed)
				assert.Equal(t, omRequested, ev.Execution.OriginalModel)
				assert.Equal(t, 412, ev.Execution.Tokens.Input, "the tokens are the ones of the answer")
				assert.Equal(t, 264, ev.Execution.Tokens.Output)
				assert.InDelta(t, tc.cost, ev.Execution.Cost, 1e-9)
				assert.True(t, ev.Execution.PricingKnown)
				assert.Nil(t, ev.Execution.PricingRates, "no one set of rates gives an amount two models add up to")
			})
		}
	}
}

// TestOtherModels_FailoverCandidate: Talon's own failover keeps the request's
// fallbacks, so the target provider's list binds them too.
func TestOtherModels_FailoverCandidate(t *testing.T) {
	chain := func(blocked ...string) func(*GatewayConfig) {
		return func(c *GatewayConfig) {
			p := c.Providers["anthropic"]
			p.Fallback = []FallbackTarget{{Provider: "backup", Model: omPermitted}}
			c.Providers["anthropic"] = p
			b := c.Providers["backup"]
			b.BlockedModels = blocked
			c.Providers["backup"] = b
		}
	}
	down := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
	for _, more := range []string{omFallbacks(omForbidden), `,"fallbacks":"default"`} {
		t.Run("refused by the target"+more, func(t *testing.T) {
			e := newOMEnv(t, nil, chain(omForbidden))
			e.primary.answerWith(down)
			rec := e.messages(t, omBody(omRequested, false, more))
			assert.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
			assert.Zero(t, e.backup.calls.Load(), "nothing may reach the second provider")
			ev := e.record(t)
			require.NotNil(t, ev.Failover)
			require.Len(t, ev.Failover.SkippedCandidates, 1)
			assert.Contains(t, ev.Failover.SkippedCandidates[0].Reason, "model_not_allowed")
		})
	}
	t.Run("permitted by the target", func(t *testing.T) {
		e := newOMEnv(t, nil, chain())
		e.primary.answerWith(down)
		rec := e.messages(t, omBody(omRequested, false, omFallbacks(omForbidden)))
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Equal(t, int64(1), e.backup.calls.Load())
	})
}

// TestOtherModels_NeedAPrice: the spending cap that refuses a request for a
// model without a price refuses one that may be answered by such a model.
func TestOtherModels_NeedAPrice(t *testing.T) {
	e := newOMEnv(t, nil, nil)
	rec := e.messages(t, omBody(omRequested, false, omFallbacks(omPermitted, omUnpriced)))
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Zero(t, e.primary.calls.Load())
	assert.Contains(t, rec.Body.String(), CodePricingUnavailable)
	assert.Contains(t, rec.Body.String(), omUnpriced)
	// The refusal names the model that lacks the price, not the one requested,
	// and tells the operator where that one goes.
	assert.Equal(t, []string{fmt.Sprintf("%s: model %q on provider %q has no price", CodePricingUnavailable, omUnpriced, "anthropic")}, e.record(t).PolicyDecision.Reasons)
	assert.Contains(t, rec.Body.String(), "adds the model there under providers.anthropic")
}

// omLaxPolicy is an engine that lets every model pass, whatever the lists say.
type omLaxPolicy struct{ GatewayPolicyEvaluator }

func (omLaxPolicy) EvaluateGateway(context.Context, map[string]interface{}) (allowed bool, reasons []string, err error) {
	return true, nil, nil
}

// TestOtherModels_NeedAPriceWhateverTheEngine: a model without a price is left to
// the policy when a list rules it out, because the policy says why. Should the
// engine let it pass all the same, the cap still holds.
func TestOtherModels_NeedAPriceWhateverTheEngine(t *testing.T) {
	body := omBody(omRequested, false, omFallbacks(omUnpriced))
	t.Run("the request", func(t *testing.T) {
		e := newOMEnv(t, &PolicyOverride{BlockedModels: []string{omUnpriced}}, nil)
		rec := e.messages(t, body)
		require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
		assert.Contains(t, rec.Body.String(), "model_not_allowed", "the engine's own refusal comes first")

		e.gw.setPolicy(omLaxPolicy{e.gw.currentPolicy()})
		rec = e.messages(t, body)
		require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
		assert.Contains(t, rec.Body.String(), CodePricingUnavailable)
		assert.Contains(t, rec.Body.String(), omUnpriced)
		assert.Zero(t, e.primary.calls.Load(), "nothing may reach the provider")
	})
	t.Run("failover", func(t *testing.T) {
		e := newOMEnv(t, nil, func(c *GatewayConfig) {
			p := c.Providers["anthropic"]
			p.Fallback = []FallbackTarget{{Provider: "backup", Model: omPermitted}}
			c.Providers["anthropic"] = p
			b := c.Providers["backup"]
			b.BlockedModels = []string{omForbidden}
			c.Providers["backup"] = b
		})
		e.gw.setPolicy(omLaxPolicy{e.gw.currentPolicy()})
		e.gw.costEstimate = PricingTableEstimator(&pricing.PricingTable{Version: "1", Providers: map[string]pricing.ProviderPricing{
			"anthropic": {Models: omRates}, "backup": {Models: map[string]pricing.ModelPricing{omPermitted: omRates[omPermitted]}},
		}})
		e.primary.answerWith(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
		rec := e.messages(t, omBody(omRequested, false, omFallbacks(omForbidden)))
		assert.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
		assert.Equal(t, int64(1), e.primary.calls.Load())
		assert.Zero(t, e.backup.calls.Load(), "nothing may reach the second provider")
		skipped := e.record(t).Failover.SkippedCandidates
		require.Len(t, skipped, 1)
		assert.Equal(t, fmt.Sprintf("%s: model %q on provider %q has no price", CodePricingUnavailable, omForbidden, "backup"), skipped[0].Reason)
	})
}

// TestOtherModels_Delegated: the decision for a request an external runtime
// sends is the same one, and its settlement records the model that answered.
func TestOtherModels_Delegated(t *testing.T) {
	anthropicHost := func(c *GatewayConfig) {
		responseGoverned(c)
		c.Providers["anthropic"] = ProviderConfig{Enabled: true, BaseURL: "https://api.anthropic.com", SecretName: "k"}
	}
	req := func(more string) DelegatedRequest {
		r := delegatedReq(delegatedPrincipal(delegatedSubject), omBody(omRequested, false, more))
		r.Host, r.Path = "api.anthropic.com", "/v1/messages"
		return r
	}
	for _, more := range []string{omFallbacks(omForbidden), `,"fallbacks":"default"`} {
		t.Run("refused"+more, func(t *testing.T) {
			gw, store := setupDelegatedGatewayWith(t, "warn", &PolicyOverride{AllowedModels: omAllowed}, anthropicHost)
			dec := gw.EvaluateDelegated(context.Background(), req(more))
			assert.False(t, dec.Allowed)
			assert.Equal(t, "model_not_allowed", dec.Code)
			assert.Zero(t, pendingSettlements(t, gw), "no answer is expected for a refused request")
			require.Len(t, listDelegated(t, store, "sandboxed-agent"), 1)
		})
	}
	settle := func(t *testing.T, digestAtSettlement string) evidence.Evidence {
		t.Helper()
		gw, store := setupDelegatedGatewayWith(t, "warn", nil, anthropicHost)
		gw.costEstimate = omEstimator()
		gw.SetPricingCurrency("USD")
		gw.SetPricingProvenance(pricing.Provenance{Revision: "r1", Digest: "sha256:one"})
		require.True(t, gw.EvaluateDelegated(context.Background(), req(omFallbacks(omForbidden))).Allowed)
		gw.SetPricingProvenance(pricing.Provenance{Revision: "r2", Digest: digestAtSettlement})
		w := httptest.NewRecorder()
		omFallbackAnswer(omForbidden)(w, nil)
		pf := preflightFor(200, "application/json")
		pf.Host = "api.anthropic.com"
		st := gw.SettleDelegatedResponse(context.Background(), DelegatedResponseBody{Preflight: pf, Mode: ResponseModeWholeBody, Body: w.Body.Bytes()})
		require.NotEmpty(t, st.EvidenceID)
		assert.Equal(t, TokenUsage{Input: 412, Output: 264}, st.Tokens)
		settled := recordsOfType(t, store, InvocationTypeGatewayResponse)
		require.Len(t, settled, 1)
		assert.Equal(t, omForbidden, settled[0].Execution.ModelUsed)
		assert.Equal(t, omRequested, settled[0].Execution.OriginalModel)
		return settled[0]
	}
	t.Run("the settlement names and prices the model that answered", func(t *testing.T) {
		ev := settle(t, "sha256:one")
		assert.InDelta(t, (412*5+264*25.0+535*8)/1e6, ev.Execution.Cost, 1e-9)
		assert.True(t, ev.Execution.PricingKnown)
	})
	t.Run("a price list changed in between has no recorded price for it", func(t *testing.T) {
		ev := settle(t, "sha256:two")
		assert.Equal(t, PricingBasisPricingUnrecovered, ev.Execution.PricingBasis)
		assert.InDelta(t, ev.Execution.EstimatedCost, ev.Execution.Cost, 1e-12, "the estimate is booked once, not once per attempt")
	})
}

// TestOtherModels_Reading pins what counts as another model of a request, and
// what leaves the choice open.
func TestOtherModels_Reading(t *testing.T) {
	many := make([]string, maxOtherModels+5)
	for i := range many {
		many[i] = fmt.Sprintf("m-%d", i)
	}
	cases := []struct {
		name, more string
		others     []string // "model@field"
		unlisted   bool
	}{
		{"nothing", ``, nil, false},
		{"null", `,"fallbacks":null`, nil, false},
		{"an empty list", `,"fallbacks":[]`, nil, false},
		{"objects", omFallbacks("b", "c"), []string{"b@fallbacks", "c@fallbacks"}, false},
		{"names", `,"fallbacks":["b"]`, []string{"b@fallbacks"}, false},
		{"a router's list", `,"models":["a","b"]`, []string{"b@models"}, false},
		{"the request's own model", omFallbacks("a"), nil, false},
		{"listed twice", omFallbacks("b", "b"), []string{"b@fallbacks"}, false},
		{"padded", omFallbacks(" b "), []string{"b@fallbacks"}, false},
		{"another case of the key", `,"Fallbacks":[{"Model":"b"}]`, []string{"b@Fallbacks"}, false},
		{"a second model under another case", `,"MODEL":"b"`, []string{"b@MODEL"}, false},
		{"a second model under the same key", `,"model":"b","model":"a"`, []string{"b@model"}, false},
		{"a second model that is none", `,"MODEL":""`, nil, true},
		{"a second list under the same key", omFallbacks("b") + omFallbacks("c"), []string{"b@fallbacks", "c@fallbacks"}, false},
		{"an entry with two models", `,"fallbacks":[{"model":"b","model":"c"}]`, []string{"b@fallbacks", "c@fallbacks"}, false},
		{"a tool with two models", `,"tools":[{"name":"advisor","Model":"b","model":"c"}]`, []string{"b@tool advisor", "c@tool advisor"}, false},
		{"a tool's model", `,"tools":[{"type":"advisor_20260301","name":"advisor","model":"b"},{"name":"plain","input_schema":{"model":"x"}}]`, []string{"b@tool advisor"}, false},
		{"an unnamed tool's model", `,"tools":[{"type":"image_generation","model":"b"}]`, []string{"b@tool image_generation"}, false},
		{"the provider's choice", `,"fallbacks":"default"`, nil, true},
		{"a mode nobody documents", `,"fallbacks":"auto"`, nil, true},
		{"a number", `,"fallbacks":3`, nil, true},
		{"an entry without a model", `,"fallbacks":[{"model":"b"},{"speed":"fast"}]`, []string{"b@fallbacks"}, true},
		{"an empty name", omFallbacks(""), nil, true},
		{"a name that is none", `,"fallbacks":[{"model":["b"]}]`, nil, true},
		{"a tool's model that is none", `,"tools":[{"name":"advisor","model":7}]`, nil, true},
		{"a name beyond the bound", omFallbacks(strings.Repeat("b", maxModelName+1)), nil, true},
	}
	for _, wire := range []string{"anthropic", "openai"} {
		for _, tc := range cases {
			t.Run(wire+"/"+tc.name, func(t *testing.T) {
				got, err := ExtractForProvider(wire, []byte(`{"model":"a","messages":[]`+tc.more+`}`))
				require.NoError(t, err)
				var others []string
				for _, o := range got.OtherModels {
					others = append(others, o.Model+"@"+o.Field)
				}
				assert.Equal(t, tc.others, others)
				assert.Equal(t, tc.unlisted, got.Unlisted != "", got.Unlisted)
			})
		}
		got, err := ExtractForProvider(wire, []byte(`{"model":"a","messages":[]`+omFallbacks(many...)+`}`))
		require.NoError(t, err)
		assert.Len(t, got.OtherModels, maxOtherModels+1, "one more than allowed is enough to refuse the request")
	}
}

// TestOtherModels_Requests covers the ways to name a model beside those of
// TestOtherModels_HeldToTheModelRule: sent is what reached the provider.
func TestOtherModels_Requests(t *testing.T) {
	advisor := `,"tools":[{"type":"advisor_20260301","name":"advisor","model":"` + omForbidden + `"},{"name":"lookup","input_schema":{"type":"object"}}]`
	lists := func(o *PolicyOverride) { o.AllowedModels = append([]string{"gpt-a"}, omAllowed...) }
	const anthropicPath, chatPath = "/v1/proxy/anthropic/v1/messages", "/v1/proxy/openai/v1/chat/completions"
	openAI := func(more string) string {
		return `{"model":"gpt-a","messages":[{"role":"user","content":"hi"}]` + more + `}`
	}
	cases := []struct {
		name, path, body string
		policy           func(*PolicyOverride)
		code             string // "" = sent on
		message          string
	}{
		{"the tool with the model is taken out of the request", anthropicPath, omBody(omRequested, false, advisor), func(o *PolicyOverride) { lists(o); o.ForbiddenTools = []string{"advisor"} }, "", ""},
		{"another tool is taken out", anthropicPath, omBody(omRequested, false, advisor), func(o *PolicyOverride) { lists(o); o.ForbiddenTools = []string{"lookup"} }, "model_not_allowed", "tool advisor"},
		{"the provider chooses and no list applies", anthropicPath, omBody(omRequested, false, `,"fallbacks":"default"`), nil, "", ""},
		{"an unreadable field and no list applies", anthropicPath, omBody(omRequested, false, `,"fallbacks":3`), nil, "", ""},
		{"an unreadable field under a list", anthropicPath, omBody(omRequested, false, `,"fallbacks":3`), lists, "model_not_allowed", "fallbacks cannot be read"},
		{"a second model under another case of the key", anthropicPath, omBody(omForbidden, false, `,"Model":"`+omRequested+`"`), lists, "model_not_allowed", omForbidden},
		{"a first model that the same key replaces", anthropicPath, omBody(omForbidden, false, `,"model":"`+omRequested+`"`), lists, "model_not_allowed", omForbidden + " not in agent allowlist (named in model)"},
		{"a router's first model that the same key replaces", chatPath, `{"model":"gpt-b",` + openAI("")[1:], lists, "model_not_allowed", "gpt-b not in agent allowlist (named in model)"},
		{"a tool's model without a price", anthropicPath, omBody(omRequested, false, strings.Replace(advisor, omForbidden, omUnpriced, 1)), nil, CodePricingUnavailable, omUnpriced},
		{"counting tokens needs no price", anthropicPath + "/count_tokens", omBody(omRequested, false, omFallbacks(omUnpriced)), nil, "", ""},
		{"counting tokens is under the list", anthropicPath + "/count_tokens", omBody(omRequested, false, omFallbacks(omForbidden)), lists, "model_not_allowed", omForbidden},
		{"a router's list", chatPath, openAI(`,"models":["gpt-a","gpt-b"]`), lists, "model_not_allowed", "gpt-b"},
		{"a router's fallbacks", chatPath, openAI(`,"fallbacks":["gpt-b"]`), lists, "model_not_allowed", "gpt-b"},
		{"a router's list without a list here", chatPath, openAI(`,"models":["gpt-a","gpt-b"]`), nil, "", ""},
		{"an image tool is billed per call, not by a model price", chatPath, openAI(`,"tools":[{"type":"image_generation","model":"gpt-image-1"}]`), nil, "", ""},
		{"an image tool is under the list", chatPath, openAI(`,"tools":[{"type":"image_generation","model":"gpt-image-1"}]`), lists, "model_not_allowed", "gpt-image-1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			override := &PolicyOverride{}
			if tc.policy != nil {
				tc.policy(override)
			}
			e := newOMEnv(t, override, func(c *GatewayConfig) { c.OrganizationPolicy.Defaults.ToolPolicyAction = "filter" })
			rec := e.post(t, tc.path, tc.body)
			if tc.code == "" {
				require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
				assert.Equal(t, int64(1), e.primary.calls.Load())
				return
			}
			assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
			assert.Zero(t, e.primary.calls.Load(), "nothing may reach the provider")
			assert.Contains(t, rec.Body.String(), tc.code)
			assert.Contains(t, rec.Body.String(), tc.message)
		})
	}
}

// TestOtherModels_Bounded: each model takes one policy evaluation, so a
// request may name only so many.
func TestOtherModels_Bounded(t *testing.T) {
	names := make([]string, maxOtherModels+1)
	for i := range names {
		names[i] = fmt.Sprintf("m-%d", i)
	}
	e := newOMEnv(t, nil, nil)
	e.gw.costEstimate = testTableEstimator
	rec := e.messages(t, omBody(omRequested, false, omFallbacks(names[:maxOtherModels]...)))
	assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	rec = e.messages(t, omBody(omRequested, false, omFallbacks(names...)))
	assert.Equal(t, http.StatusForbidden, rec.Code)
	assert.Contains(t, rec.Body.String(), "names more than 16 models")
	assert.Equal(t, int64(1), e.primary.calls.Load(), "only the first request reached the provider")
}

// TestOtherModels_Estimate: admission, and a failed attempt that may have been
// billed, count the dearest model the request may run on.
func TestOtherModels_Estimate(t *testing.T) {
	estimate := func(m pricing.ModelPricing) float64 { return (500*m.CacheWriteExtendedPer1M + 500*m.OutputPer1M) / 1e6 }
	require.Greater(t, estimate(omRates[omRequested]), estimate(omRates[omPermitted]))
	for _, tc := range []struct {
		name, model, more string
		dearest           string
	}{
		{"the request's model", omRequested, omFallbacks(omPermitted), omRequested},
		{"a fallback", omPermitted, omFallbacks(omForbidden, omRequested), omRequested},
		{"no other model", omPermitted, "", omPermitted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newOMEnv(t, nil, func(c *GatewayConfig) {
				p := c.Providers["anthropic"]
				p.Fallback = []FallbackTarget{{Provider: "backup"}}
				c.Providers["anthropic"] = p
			})
			// The connection breaks after the request was sent: the provider
			// may have billed it.
			e.primary.answerWith(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) })
			rec := e.messages(t, omBody(tc.model, false, tc.more))
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			list, err := e.store.List(context.Background(), "tenant-a", "", time.Time{}, time.Time{}, 50)
			require.NoError(t, err)
			require.Len(t, list, 2)
			for i := range list {
				assert.InDelta(t, estimate(omRates[tc.dearest]), list[i].Execution.EstimatedCost, 1e-9, list[i].InvocationType)
				if list[i].Failover.Role == evidence.FailoverRoleFailedAttempt {
					assert.InDelta(t, estimate(omRates[tc.dearest]), list[i].Execution.Cost, 1e-9)
				}
			}
		})
	}
}

// TestOtherModels_Answers pins what the record says for the other shapes of
// an answer: model_used, original_model, the tokens of the answer and the
// cost of everything the provider reported.
func TestOtherModels_Answers(t *testing.T) {
	const m = 1e6
	body := func(model, usage string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			omWrite(w, false, `{"id":"msg_1","type":"message","role":"assistant","model":"`+model+`","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{`+usage+`}}`)
		}
	}
	plain := `"input_tokens":412,"output_tokens":264`
	req := (412*8 + 264*40.0) / m
	forbidden := (412*5 + 264*25.0) / m
	permitted := (412*4 + 264*20.0) / m
	entry := func(typ, model string, in, out int) string {
		name := ""
		if model != "" {
			name = `"model":"` + model + `",`
		}
		return fmt.Sprintf(`{"type":%q,%s"input_tokens":%d,"output_tokens":%d}`, typ, name, in, out)
	}
	iterations := func(entries ...string) string { return plain + `,"iterations":[` + strings.Join(entries, ",") + `]` }
	cases := []struct {
		name, more     string
		stream         bool
		answer         http.HandlerFunc
		used, original string
		cost           float64
		known          bool
	}{
		{"only the model field says so", omFallbacks(omForbidden), false, body(omForbidden, plain), omForbidden, omRequested, forbidden, true},
		{"and the provider chose it", `,"fallbacks":"default"`, false, body(omForbidden, plain), omForbidden, omRequested, forbidden, true},
		{"the requested model answered", omFallbacks(omForbidden), false, body(omRequested, plain), omRequested, "", req, true},
		{"a dated name of the requested model", omFallbacks(omForbidden), false, body(omRequested+"-20260901", plain), omRequested, "", req, true},
		{"a dated name of the fallback", omFallbacks(omForbidden), false, body(omForbidden+"-20260901", plain), omForbidden, omRequested, forbidden, true},
		{"another name when nothing else was allowed", "", false, body("some-deployment", plain), omRequested, "", req, true},
		{"a name that is none", omFallbacks(omForbidden), false, body(`not a model\u0007`, plain), omRequested, "", req, true},
		{"a model without a price, priced as the requested one", `,"fallbacks":"default"`, false, body(omUnpriced, plain), omUnpriced, omRequested, req, false},
		{
			"an earlier fallback also declined", omFallbacks(omPermitted, omForbidden), false,
			body(omForbidden, iterations(entry("message", omRequested, 535, 0), entry("message", omPermitted, 430, 20), entry("fallback_message", omForbidden, 412, 264))),
			omForbidden, omRequested, forbidden + (535*8+430*4+20*20)/m, true,
		},
		{
			"every model declined", omFallbacks(omPermitted), false,
			body(omPermitted, `"input_tokens":412,"output_tokens":0,"iterations":[`+entry("message", omRequested, 535, 0)+`,`+entry("fallback_message", omPermitted, 412, 0)+`]`),
			omPermitted, omRequested, (412*4 + 535*8) / m, true,
		},
		{
			"an advisor beside the requested model", `,"tools":[{"type":"advisor_20260301","name":"advisor","model":"` + omPermitted + `"}]`, false,
			body(omRequested, iterations(entry("message", omRequested, 200, 100), entry("advisor_message", omPermitted, 412, 264), entry("message", omRequested, 212, 164))),
			omRequested, "", req + permitted, true,
		},
		{
			"a compaction before the answer", "", false,
			body(omRequested, iterations(entry("compaction", "", 1000, 100), entry("message", "", 412, 264))),
			omRequested, "", req + (1000*8+100*40)/m, true,
		},
		{"straight to the fallback of an earlier turn", omFallbacks(omForbidden), true, func(w http.ResponseWriter, _ *http.Request) {
			omWrite(w, true, omSSE(
				`{"type":"message_start","message":{"type":"message","model":"`+omForbidden+`","usage":{"input_tokens":412,"output_tokens":1}}}`,
				`{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":264,"iterations":[`+entry("fallback_message", omForbidden, 412, 264)+`]}}`,
				`{"type":"message_stop"}`))
		}, omForbidden, omRequested, forbidden, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newOMEnv(t, nil, nil)
			e.primary.answerWith(tc.answer)
			rec := e.messages(t, omBody(omRequested, tc.stream, tc.more))
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			ev := e.record(t)
			assert.Equal(t, tc.used, ev.Execution.ModelUsed)
			assert.Equal(t, tc.original, ev.Execution.OriginalModel)
			assert.Equal(t, omRequested, ev.RoutingDecision.SelectedModel, "what Talon sent the request to")
			assert.Equal(t, 412, ev.Execution.Tokens.Input)
			assert.InDelta(t, tc.cost, ev.Execution.Cost, 1e-9)
			assert.Equal(t, tc.known, ev.Execution.PricingKnown)
		})
	}
	t.Run("an entry with an impossible count books the estimate", func(t *testing.T) {
		e := newOMEnv(t, nil, nil)
		e.primary.answerWith(body(omForbidden, iterations(`{"type":"message","model":"`+omRequested+`","input_tokens":-1,"output_tokens":0}`, entry("fallback_message", omForbidden, 412, 264))))
		require.Equal(t, http.StatusOK, e.messages(t, omBody(omRequested, false, omFallbacks(omForbidden))).Code)
		ev := e.record(t)
		assert.Equal(t, omForbidden, ev.Execution.ModelUsed, "who answered is known all the same")
		assert.Zero(t, ev.Execution.Tokens.Input)
		assert.InDelta(t, ev.Execution.EstimatedCost, ev.Execution.Cost, 1e-12)
		assert.Nil(t, ev.Execution.PricingRates)
	})
}

// TestOtherModels_CachedUnderTheModelThatAnswered: a cached answer is served
// again only to requests for the model that gave it.
func TestOtherModels_CachedUnderTheModelThatAnswered(t *testing.T) {
	e := newOMEnv(t, nil, func(c *GatewayConfig) { c.OrganizationPolicy.Defaults.ResponsePIIAction = "warn" })
	store, err := cache.NewStore(filepath.Join(t.TempDir(), "c.db"), testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	policyEval, err := cache.NewEvaluator(context.Background())
	require.NoError(t, err)
	e.gw.SetCache(store, cache.NewBM25(), nil, policyEval, true, 3600, nil, 0.9, 100)
	e.primary.answerWith(func(w http.ResponseWriter, _ *http.Request) {
		omWrite(w, false, `{"object":"chat.completion","model":"gpt-b-2026-01-01","choices":[{"message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`)
	})
	rec := e.post(t, "/v1/proxy/openai/v1/chat/completions", `{"model":"gpt-a","models":["gpt-a","gpt-b"],"messages":[{"role":"user","content":"Summarize our public roadmap"}]}`)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	entries, err := store.ListByTenant(context.Background(), "tenant-a")
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, "gpt-b", entries[0].Model)
	ev := e.record(t)
	assert.Equal(t, "gpt-b", ev.Execution.ModelUsed)
	assert.Equal(t, "gpt-a", ev.Execution.OriginalModel)
}
