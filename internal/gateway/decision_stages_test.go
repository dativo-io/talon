package gateway

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// countingPolicy counts what the compiled policy is asked, by the provider
// entry and the model of the input.
type countingPolicy struct {
	GatewayPolicyEvaluator
	mu    sync.Mutex
	asked map[string]int
}

func (c *countingPolicy) EvaluateGateway(ctx context.Context, input map[string]interface{}) (allowed bool, reasons []string, err error) {
	c.mu.Lock()
	c.asked[fmt.Sprintf("%v/%v", input["provider"], input["model"])]++
	c.mu.Unlock()
	return c.GatewayPolicyEvaluator.EvaluateGateway(ctx, input)
}

func (e *omEnv) counted() *countingPolicy {
	c := &countingPolicy{GatewayPolicyEvaluator: e.gw.currentPolicy(), asked: map[string]int{}}
	e.gw.setPolicy(c)
	return c
}

// The gateway judges every destination through the stages of the destination
// decision (#432 review): the entry first, with no policy evaluation, then the
// compiled policy once for each candidate that may be sent to: the request's
// model, each other model it names and each fallback candidate. No candidate
// is evaluated twice, and a provider the lists leave out is not evaluated at
// all.
func TestGateway_EachCandidateIsJudgedOnce(t *testing.T) {
	t.Run("the request and the model it also names", func(t *testing.T) {
		e := newOMEnv(t, nil, nil)
		policy := e.counted()
		rec := e.messages(t, omBody(omRequested, false, omFallbacks(omPermitted)))
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Equal(t, map[string]int{"anthropic/" + omRequested: 1, "anthropic/" + omPermitted: 1}, policy.asked)
		assert.Equal(t, int64(1), e.primary.calls.Load())
	})

	t.Run("a fallback candidate", func(t *testing.T) {
		e := newOMEnv(t, nil, func(c *GatewayConfig) {
			p := c.Providers["anthropic"]
			p.Fallback = []FallbackTarget{{Provider: "backup", Model: omPermitted}}
			c.Providers["anthropic"] = p
		})
		policy := e.counted()
		e.primary.answerWith(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
		rec := e.messages(t, omBody(omRequested, false, omFallbacks(omForbidden)))
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Equal(t, map[string]int{
			"anthropic/" + omRequested: 1, "anthropic/" + omForbidden: 1,
			"backup/" + omPermitted: 1, "backup/" + omForbidden: 1,
		}, policy.asked, "the candidate and the other model, at the entry they would be sent to")
		assert.Equal(t, int64(1), e.backup.calls.Load())
	})

	t.Run("a provider the use case's list leaves out", func(t *testing.T) {
		e := newOMEnv(t, &PolicyOverride{AllowedProviders: []string{"backup"}}, nil)
		policy := e.counted()
		rec := e.messages(t, omBody(omRequested, false, ""))
		require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
		assert.Contains(t, rec.Body.String(), "provider_not_allowed")
		assert.Empty(t, policy.asked, "the entry is refused before the policy is evaluated")
		assert.Zero(t, e.primary.calls.Load())

		list := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/proxy/openai/v1/models", nil)
		list.Header.Set("Authorization", "Bearer "+omKey)
		listed := httptest.NewRecorder()
		e.h.ServeHTTP(listed, list)
		require.Equal(t, http.StatusForbidden, listed.Code, listed.Body.String())
		assert.Contains(t, listed.Body.String(), "provider_not_allowed")
		assert.Empty(t, policy.asked)
		assert.Zero(t, e.primary.calls.Load(), "the model list is not fetched for a provider the use case may not reach")
	})

	t.Run("a fallback candidate the list leaves out", func(t *testing.T) {
		e := newOMEnv(t, &PolicyOverride{AllowedProviders: []string{"anthropic"}}, func(c *GatewayConfig) {
			p := c.Providers["anthropic"]
			p.Fallback = []FallbackTarget{{Provider: "backup", Model: omPermitted}}
			c.Providers["anthropic"] = p
		})
		policy := e.counted()
		e.primary.answerWith(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
		rec := e.messages(t, omBody(omRequested, false, ""))
		assert.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
		assert.Equal(t, map[string]int{"anthropic/" + omRequested: 1}, policy.asked, "the candidate's entry is refused without an evaluation")
		assert.Zero(t, e.backup.calls.Load())
		skipped := e.record(t).Failover.SkippedCandidates
		require.Len(t, skipped, 1)
		assert.Equal(t, DenySourceAgentProviderAllowlist, skipped[0].Filter)
	})
}
