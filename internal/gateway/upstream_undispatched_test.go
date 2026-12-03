package gateway

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/session"
)

// A request every attempt of which failed before the transport obtained a
// connection (the dial, DNS or the TLS handshake failed) reached no
// provider: its record says not dispatched, it carries no provider spend,
// and its reservations are released. Any attempt that may have written the
// request keeps the whole request unknown and charged the estimate (#575 R7).

// refusedURL returns an http base URL on which nothing listens.
func refusedURL(t *testing.T) string {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	require.NoError(t, ln.Close())
	return "http://" + ln.Addr().String()
}

func setBaseURL(gw *Gateway, url string, providers ...string) {
	for _, name := range providers {
		p := gw.config.Providers[name]
		p.BaseURL = url
		gw.config.Providers[name] = p
	}
}

// assertNotDispatchedNoSpend: the record says not dispatched and carries no
// provider spend; the admission estimate stays an estimate.
func assertNotDispatchedNoSpend(t *testing.T, ev *evidence.Evidence) {
	t.Helper()
	assert.True(t, ev.PolicyDecision.Allowed)
	assert.NotEmpty(t, ev.Execution.Error, "the transport failure is the recorded execution error")
	assert.Contains(t, ev.GatewayAnnotations, "not_dispatched")
	o := evidence.OutcomeOf(ev)
	assert.Equal(t, evidence.DispatchNotDispatched, o.Dispatch, "basis: %s", o.Basis)
	assert.Equal(t, evidence.DownstreamNone, o.Downstream)
	assert.Zero(t, ev.Execution.Cost, "no provider spend")
	assert.Positive(t, ev.Execution.EstimatedCost, "the admission estimate is kept, as an estimate")
}

func sessionRequest(gw *Gateway, sessionID string) *httptest.ResponseRecorder {
	r := chi.NewRouter()
	r.Route("/v1/proxy", func(r chi.Router) { r.Handle("/*", gw) })
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, chatPath,
		bytes.NewBufferString(`{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hello"}]}`))
	req.Header.Set("Authorization", "Bearer talon-gw-openclaw-001")
	req.Header.Set("Content-Type", "application/json")
	if sessionID != "" {
		req.Header.Set("X-Talon-Session-ID", sessionID)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

// A refused dial charges nothing: not the cost report, not the agent's
// daily spend, not the session. A second request is still admitted under a
// cap that one charged estimate would have exhausted.
func TestGateway_RefusedDial_NoSpend_StillAdmittedUnderCap(t *testing.T) {
	for _, capKind := range []string{"daily", "session"} {
		t.Run(capKind, func(t *testing.T) {
			gw, evStore := setupStreamGateway(t, "allow", func(http.ResponseWriter, *http.Request) {}, nil)
			gw.rateLimiter = NewRateLimiter(DefaultGlobalRPM, DefaultPerAgentRPM)
			setBaseURL(gw, refusedURL(t), "openai")
			sessStore, err := session.NewStore(filepath.Join(t.TempDir(), "sess.db"))
			require.NoError(t, err)
			t.Cleanup(func() { _ = sessStore.Close() })
			gw.SetSessionStore(sessStore)

			first := sessionRequest(gw, "sess-r7")
			require.Equal(t, http.StatusBadGateway, first.Code, first.Body.String())
			ev := latestEvidence(t, evStore)
			assertNotDispatchedNoSpend(t, ev)
			spend, err := evStore.CostByAgent(context.Background(), "test-tenant", time.Time{}, time.Time{})
			require.NoError(t, err)
			assert.Zero(t, spend["openclaw-main"], "the cost report shows no spend")
			sess, err := sessStore.GetByExternal(context.Background(), "test-tenant", "openclaw-main", "sess-r7")
			require.NoError(t, err)
			assert.Zero(t, sess.TotalCost, "no session spend")
			assert.Zero(t, sess.ReservedCost, "the reservation was released")

			// One charged estimate would exhaust this cap; nothing was charged.
			override := gw.registry.Current().identities[0].Override
			if capKind == "daily" {
				override.MaxDailyCost = 1.5 * ev.Execution.EstimatedCost
			} else {
				override.MaxSessionCost = 1.5 * ev.Execution.EstimatedCost
			}
			second := sessionRequest(gw, "sess-r7")
			assert.Equal(t, http.StatusBadGateway, second.Code, "admitted, then refused by the provider again; body: %s", second.Body.String())
		})
	}
}

// DNS and the TLS handshake fail before the transport has a connection, so
// the request was never written: not dispatched, no spend.
func TestGateway_DialPhaseFailures_NotDispatched(t *testing.T) {
	t.Run("DNS failure", func(t *testing.T) {
		gw, evStore := setupStreamGateway(t, "allow", func(http.ResponseWriter, *http.Request) {}, nil)
		gw.client = &http.Client{Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
			return nil, &net.DNSError{Err: "no such host", Name: "provider.invalid", IsNotFound: true}
		}}}
		w := makeGatewayRequestToPath(gw, chatPath, chatStreamBody)
		require.Equal(t, http.StatusBadGateway, w.Code, w.Body.String())
		assertNotDispatchedNoSpend(t, latestEvidence(t, evStore))
	})
	t.Run("TLS handshake failure", func(t *testing.T) {
		var calls atomic.Int64
		untrusted := httptest.NewTLSServer(countingHandler(&calls, func(http.ResponseWriter, *http.Request) {}))
		t.Cleanup(untrusted.Close)
		gw, evStore := setupStreamGateway(t, "allow", func(http.ResponseWriter, *http.Request) {}, nil)
		setBaseURL(gw, untrusted.URL, "openai")
		w := makeGatewayRequestToPath(gw, chatPath, `{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hello"}]}`)
		require.Equal(t, http.StatusBadGateway, w.Code, w.Body.String())
		assert.Zero(t, calls.Load(), "the certificate is not trusted: no request was written")
		assertNotDispatchedNoSpend(t, latestEvidence(t, evStore))
	})
}

// Refused primary, answering fallback: unchanged, the fallback's observed
// usage is the spend and the request was dispatched.
func TestGatewayFailover_RefusedPrimary_FallbackUsageIsTheSpend(t *testing.T) {
	primary := newFailoverUpstream(t, http.StatusOK)
	primary.server.Close()
	backup := newFailoverUpstream(t, http.StatusOK)
	gw, store := setupFailoverGateway(t, "", "EU", "EU", primary, backup, "")

	w := makeFailoverRequest(gw, failoverTestBody)

	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	_, final := failoverRecords(t, store, correlationIDFromResponse(t, w))
	require.NotNil(t, final)
	assert.NotContains(t, final.GatewayAnnotations, "not_dispatched")
	assert.Equal(t, evidence.DispatchDispatched, evidence.OutcomeOf(final).Dispatch)
	assert.Equal(t, 7, final.Execution.Tokens.Input+final.Execution.Tokens.Output, "the fallback's reported usage")
	assert.Positive(t, final.Execution.Cost)
}

// Every attempt refused, across same-provider retries and the fallback
// chain: not dispatched, no spend.
func TestGatewayFailover_EveryAttemptRefused_NotDispatched(t *testing.T) {
	primary := newFailoverUpstream(t, http.StatusOK)
	backup := newFailoverUpstream(t, http.StatusOK)
	gw, store := setupFailoverGateway(t, "", "EU", "EU", primary, backup, "")
	enableRetries(gw, 2)
	setBaseURL(gw, refusedURL(t), "openai", "backup")

	w := makeFailoverRequest(gw, failoverTestBody)

	require.Equal(t, http.StatusBadGateway, w.Code, w.Body.String())
	attempts, final := failoverRecords(t, store, correlationIDFromResponse(t, w))
	assert.Len(t, attempts, 4, "first attempt, two retries, the fallback")
	require.NotNil(t, final)
	assertNotDispatchedNoSpend(t, final)
}

// One attempt that may have written the request keeps the whole request
// unknown and charged the estimate: a refused primary then a fallback that
// times out, and on the retry path a timeout then refused retries. Since
// #580 the charge is carried by that attempt's own record (an estimate,
// kept as one), and the request record adds nothing.
func TestGatewayFailover_AmbiguousAttempt_StaysUnknownCharged(t *testing.T) {
	stalling := func(t *testing.T, closeAfterFirst bool) string {
		var once sync.Once
		srv := httptest.NewUnstartedServer(nil)
		srv.Config.Handler = http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			if closeAfterFirst {
				once.Do(func() { _ = srv.Listener.Close() }) // later dials are refused
			}
			_, _ = io.Copy(io.Discard, r.Body)
			stallUntilGatewayGivesUp(r)
		})
		srv.Start()
		t.Cleanup(srv.Close)
		return srv.URL
	}
	cases := []struct {
		name    string
		arrange func(t *testing.T, gw *Gateway)
	}{
		{"refused primary, fallback times out", func(t *testing.T, gw *Gateway) {
			setBaseURL(gw, refusedURL(t), "openai")
			setBaseURL(gw, stalling(t, false), "backup")
		}},
		{"timeout, then refused retries and fallback", func(t *testing.T, gw *Gateway) {
			enableRetries(gw, 2)
			setBaseURL(gw, stalling(t, true), "openai")
			setBaseURL(gw, refusedURL(t), "backup")
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			primary := newFailoverUpstream(t, http.StatusOK)
			backup := newFailoverUpstream(t, http.StatusOK)
			gw, store := setupFailoverGateway(t, "", "EU", "EU", primary, backup, "")
			gw.timeouts.RequestTimeout = 300 * time.Millisecond
			c.arrange(t, gw)

			w := makeFailoverRequest(gw, failoverTestBody)

			require.Equal(t, http.StatusBadGateway, w.Code, w.Body.String())
			attempts, final := failoverRecords(t, store, correlationIDFromResponse(t, w))
			require.NotNil(t, final)
			assert.NotContains(t, final.GatewayAnnotations, "not_dispatched")
			assert.Equal(t, evidence.DispatchUnknown, evidence.OutcomeOf(final).Dispatch)
			assert.Positive(t, final.Execution.EstimatedCost)
			charged, chargedAttempts := 0.0, 0
			for _, a := range attempts {
				if a.Execution.Cost > 0 {
					chargedAttempts++
					charged += a.Execution.Cost
					assert.Equal(t, a.Execution.EstimatedCost, a.Execution.Cost, "the charge is an estimate, kept as one")
				}
			}
			assert.Equal(t, 1, chargedAttempts, "exactly the attempt that may have reached a provider is charged")
			assert.Positive(t, charged, "the provider may have processed it: the estimate is charged")
			assert.Zero(t, final.Execution.Cost, "the request record adds nothing: its last attempt carries its own spend")
		})
	}
}

// A reused keep-alive connection that dies after the provider read the
// request: the transport had a connection (GotConn fired, Reused), so the
// request may have been delivered and billed. The provider's own count
// proves it arrived; the record must stay unknown and charged the estimate,
// never not_dispatched.
func TestGateway_ReusedConnectionDiesAfterRequest_StaysUnknownCharged(t *testing.T) {
	var calls atomic.Int64
	var reused atomic.Bool
	gw, evStore := setupStreamGateway(t, "allow", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		if calls.Add(1) == 1 {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"1","object":"chat.completion","model":"gpt-4o-mini","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":5,"completion_tokens":2,"total_tokens":7}}`))
			return
		}
		hj, ok := w.(http.Hijacker)
		require.True(t, ok)
		conn, _, _ := hj.Hijack()
		_ = conn.Close() // the request was read; no answer comes back
	}, nil)
	gw.rateLimiter = NewRateLimiter(DefaultGlobalRPM, DefaultPerAgentRPM)
	base := gw.client.Transport
	gw.client.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		// Observe the same trace the gateway relies on: the second request
		// must travel on the first one's connection.
		ctx := httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) {
			if i.Reused {
				reused.Store(true)
			}
		}})
		return base.RoundTrip(req.WithContext(ctx))
	})

	w := makeGatewayRequestToPath(gw, chatPath, `{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hello"}]}`)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	w = makeGatewayRequestToPath(gw, chatPath, `{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hello again"}]}`)

	require.Equal(t, int64(2), calls.Load(), "the provider received the second request")
	require.True(t, reused.Load(), "the second request went out on the reused connection")
	assert.GreaterOrEqual(t, w.Code, http.StatusBadGateway, w.Body.String())
	ev := latestEvidence(t, evStore)
	assert.NotContains(t, ev.GatewayAnnotations, "not_dispatched")
	assertUnknownOutcomeCharged(t, ev)
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }
