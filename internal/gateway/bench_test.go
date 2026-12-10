package gateway

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dativo-io/talon/internal/classifier"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/policy"
	"github.com/dativo-io/talon/internal/secrets"
	talonsession "github.com/dativo-io/talon/internal/session"
	"github.com/dativo-io/talon/internal/testutil"
	"github.com/go-chi/chi/v5"
)

// BenchmarkGatewayPipelineOverhead measures end-to-end gateway wall time for one
// non-streaming chat completion through ServeHTTP, with a local mock upstream (no
// WAN RTT). This approximates Talon pipeline overhead for a typical payload:
// route, agent auth, PII scan, policy evaluation, forward, response PII scan,
// evidence write, and metrics.
func BenchmarkGatewayPipelineOverhead(b *testing.B) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`))
	}))
	defer upstream.Close()

	dir := b.TempDir()
	cfg := &GatewayConfig{
		Enabled:      true,
		ListenPrefix: "/v1/proxy",
		Providers: map[string]ProviderConfig{
			"ollama": {Enabled: true, BaseURL: upstream.URL},
		},
		OrganizationPolicy: OrganizationPolicy{Defaults: OrgDefaults{PIIAction: "warn"}},
		RateLimits: RateLimitsConfig{
			GlobalRequestsPerMin:   1_000_000,
			PerAgentRequestsPerMin: 1_000_000,
		},
		Timeouts: TimeoutsConfig{
			ConnectTimeout:    "5s",
			RequestTimeout:    "30s",
			StreamIdleTimeout: "60s",
		},
	}

	evStore, err := evidence.NewStore(filepath.Join(dir, "e.db"), testutil.TestSigningKey)
	if err != nil {
		b.Fatal(err)
	}
	defer evStore.Close()

	secStore, err := secrets.NewSecretStore(filepath.Join(dir, "s.db"), testutil.TestEncryptionKey)
	if err != nil {
		b.Fatal(err)
	}
	defer secStore.Close()

	cls := classifier.MustNewScanner()
	policyEngine, err := policy.NewGatewayEngine(context.Background())
	if err != nil {
		b.Fatal(err)
	}

	registry := testRegistry(testIdentity("bench-agent", "default", "talon-gw-bench", &PolicyOverride{
		AllowedModels: []string{"llama2"},
		MaxDailyCost:  1000,
	}))
	gw, err := NewGateway(cfg, NewRegistryHolder(registry), cls, evStore, secStore, policyEngine, testTableEstimator)
	if err != nil {
		b.Fatal(err)
	}

	router := chi.NewRouter()
	router.Route("/v1/proxy", func(r chi.Router) {
		r.Handle("/*", gw)
	})

	// Representative user text with EU PII patterns (email + IBAN).
	body := []byte(`{"model":"llama2","messages":[{"role":"user","content":"Contact hans.mueller@acme.de about IBAN DE89370400440532013000"}]}`)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost,
			"http://test/v1/proxy/ollama/v1/chat/completions", bytes.NewReader(body))
		if err != nil {
			b.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer talon-gw-bench")
		req.Header.Set("Content-Type", "application/json")

		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			b.Fatalf("status %d: %s", w.Code, w.Body.String())
		}
	}
}

// BenchmarkGatewayPipelineOverheadLargePrompt measures the same end-to-end
// gateway wall time as BenchmarkGatewayPipelineOverhead, but through the
// Anthropic wire format (/v1/messages) with a deterministic ~50KB system
// prompt. The prompt repeats a fixed sentence containing a corpus email
// (jane.doe@example.com) so the PII scanner does real work at large-prompt
// scale: route, agent auth, request extract, PII scan, policy evaluation,
// forward, response PII scan, evidence write, and metrics.
//
// Informational only: this benchmark does not participate in the benchmark
// regression gate yet. See docs/reference/benchmarks.md.
func BenchmarkGatewayPipelineOverheadLargePrompt(b *testing.B) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"id":"msg_bench","type":"message","role":"assistant","content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":100,"output_tokens":5}}`))
	}))
	defer upstream.Close()

	dir := b.TempDir()
	cfg := &GatewayConfig{
		Enabled:      true,
		ListenPrefix: "/v1/proxy",
		Providers: map[string]ProviderConfig{
			"anthropic": {Enabled: true, BaseURL: upstream.URL},
		},
		OrganizationPolicy: OrganizationPolicy{Defaults: OrgDefaults{PIIAction: "warn"}},
		RateLimits: RateLimitsConfig{
			GlobalRequestsPerMin:   1_000_000,
			PerAgentRequestsPerMin: 1_000_000,
		},
		Timeouts: TimeoutsConfig{
			ConnectTimeout:    "5s",
			RequestTimeout:    "30s",
			StreamIdleTimeout: "60s",
		},
	}

	evStore, err := evidence.NewStore(filepath.Join(dir, "e.db"), testutil.TestSigningKey)
	if err != nil {
		b.Fatal(err)
	}
	defer evStore.Close()

	secStore, err := secrets.NewSecretStore(filepath.Join(dir, "s.db"), testutil.TestEncryptionKey)
	if err != nil {
		b.Fatal(err)
	}
	defer secStore.Close()

	cls := classifier.MustNewScanner()
	policyEngine, err := policy.NewGatewayEngine(context.Background())
	if err != nil {
		b.Fatal(err)
	}

	registry := testRegistry(testIdentity("bench-agent-large", "default", "talon-gw-bench-large", &PolicyOverride{
		AllowedModels: []string{"claude-sonnet-4-20250514"},
		MaxDailyCost:  1000,
	}))
	gw, err := NewGateway(cfg, NewRegistryHolder(registry), cls, evStore, secStore, policyEngine, testTableEstimator)
	if err != nil {
		b.Fatal(err)
	}

	router := chi.NewRouter()
	router.Route("/v1/proxy", func(r chi.Router) {
		r.Handle("/*", gw)
	})

	// Deterministic ~50KB system prompt: a fixed 89-byte sentence repeated
	// 575 times (~51,175 bytes). No randomness, no clock — byte-identical on
	// every run. The sentence is plain ASCII with no JSON metacharacters, so
	// it is safe to splice into the JSON body directly.
	const sentence = "Please contact jane.doe@example.com about GDPR data processing requests and escalations. "
	system := strings.Repeat(sentence, 575)
	body := []byte(`{"model":"claude-sonnet-4-20250514","max_tokens":128,"system":"` + system +
		`","messages":[{"role":"user","content":"Summarize the escalation contacts."}]}`)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost,
			"http://test/v1/proxy/anthropic/v1/messages", bytes.NewReader(body))
		if err != nil {
			b.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer talon-gw-bench-large")
		req.Header.Set("Content-Type", "application/json")

		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			b.Fatalf("status %d: %s", w.Code, w.Body.String())
		}
	}
}

// BenchmarkSessionBudgetLookup isolates the per-request cost the session
// budget check (#198) adds to the hot path: one agent-scoped tuple read plus
// the stage-count read on a populated session store. Budget: well under 1 ms
// per op (see docs/reference/benchmarks.md).
func BenchmarkSessionBudgetLookup(b *testing.B) {
	dir := b.TempDir()
	ss, err := talonsession.NewStore(filepath.Join(dir, "sessions.db"))
	if err != nil {
		b.Fatal(err)
	}
	defer ss.Close()
	ctx := context.Background()
	// Populate a realistic store: 200 sessions across agents.
	for i := 0; i < 200; i++ {
		agent := "coder-" + strconv.Itoa(i%4)
		if _, err := ss.GetOrCreateExternal(ctx, "default", agent, "sess-"+strconv.Itoa(i), talonsession.SourceClientAsserted); err != nil {
			b.Fatal(err)
		}
	}
	target, err := ss.GetOrCreateExternal(ctx, "default", "coder-1", "sess-101", talonsession.SourceClientAsserted)
	if err != nil {
		b.Fatal(err)
	}
	if err := ss.IncrementStageCount(ctx, target.ID, "generation"); err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		sess, err := ss.GetByExternal(ctx, "default", "coder-1", "sess-101")
		if err != nil {
			b.Fatal(err)
		}
		if _, err := ss.GetStageCounts(ctx, sess.ID); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkAdmissionSpendRead measures the spend read every request is
// admitted on against the size of the tenant's evidence (#575). "scoped" is
// that read (agentCostTotals: one sum over the requesting use case's
// records of this month, answered from idx_evidence_tenant_agent_ts_cost);
// "tenant_wide" runs the two CostByAgent sums the gateway used to run, on
// the same (indexed) store, so it is not the v1.17.0 cost: the v1.17.0
// figures in docs/reference/benchmarks.md come from this benchmark run on
// the v1.17.0 code. Each store holds copies of one real gateway record
// of tenant-a, spread over the month so far, in ten use cases or all in the
// requesting one (the worst case).
func BenchmarkAdmissionSpendRead(b *testing.B) {
	ctx := context.Background()
	agent := testIdentity("coder-a", "tenant-a", "", nil)
	for _, records := range []int{10_000, 100_000} {
		for _, useCases := range []int{10, 1} {
			gw, evStore, _, h, _ := newBudgetGateway(b, &PolicyOverride{PIIAction: "warn", MaxDailyCost: 1e12}, sbEstimator)
			if rec := sbDo(b, h, "openai", sbTenantKeyA, ""); rec.Code != http.StatusOK {
				b.Fatalf("template request: %d %s", rec.Code, rec.Body.String())
			}
			now := time.Now().UTC()
			todayStart := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
			monthStart := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
			tx, err := evStore.DB().BeginTx(ctx, nil)
			if err != nil {
				b.Fatal(err)
			}
			for i := 1; i < records; i++ {
				at := monthStart.Add(now.Sub(monthStart) / time.Duration(records) * time.Duration(i))
				if _, err := tx.ExecContext(ctx, `INSERT INTO evidence (id, correlation_id, timestamp, tenant_id, agent_id, invocation_type, evidence_json, signature)
					SELECT ?, correlation_id, ?, tenant_id, ?, invocation_type, evidence_json, signature FROM evidence WHERE agent_id = 'coder-a' LIMIT 1`,
					"ev_copy_"+strconv.Itoa(i), at, "coder-"+string(rune('a'+i%useCases))); err != nil {
					b.Fatal(err)
				}
			}
			if err := tx.Commit(); err != nil {
				b.Fatal(err)
			}
			// Move the seed out of the write-ahead log, as a running store's
			// checkpoints do, so reads do not measure a write-ahead log holding the whole seed.
			if _, err := evStore.DB().ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
				b.Fatal(err)
			}
			layout := "records=" + strconv.Itoa(records) + "/use_cases=" + strconv.Itoa(useCases)
			b.Run("tenant_wide/"+layout, func(b *testing.B) {
				for b.Loop() {
					if _, err := evStore.CostByAgent(ctx, "tenant-a", todayStart, now); err != nil {
						b.Fatal(err)
					}
					if _, err := evStore.CostByAgent(ctx, "tenant-a", monthStart, now); err != nil {
						b.Fatal(err)
					}
				}
			})
			b.Run("scoped/"+layout, func(b *testing.B) {
				for b.Loop() {
					if _, _, unavailable := gw.agentCostTotals(ctx, agent); unavailable {
						b.Fatal("spend read failed")
					}
				}
			})
		}
	}
}

// BenchmarkConsumerCredentialResolve qualifies authentication against a
// large principal mapping (#644): 5,000 principal-bound credentials (1,000
// principals with five each) beside the use case's shared key. Every key is
// compared in constant time, so the cost is linear in the credential count;
// "last" and "unknown" are the same full scan.
func BenchmarkConsumerCredentialResolve(b *testing.B) {
	base := testIdentity("fin", "tenant-a", okShared, nil)
	reg := testRegistry(base)
	const principals, perPrincipal = 1000, 5
	key := func(i int) string { return "talon-gw-bench-credential-" + strconv.Itoa(i) }
	for i := 0; i < principals*perPrincipal; i++ {
		reg.credentials = append(reg.credentials, consumerView(base, key(i), "cred-"+strconv.Itoa(i), "p-"+strconv.Itoa(i/perPrincipal), "human", "", ""))
	}
	for name, presented := range map[string]string{"last": key(principals*perPrincipal - 1), "unknown": "talon-gw-bench-not-a-credential"} {
		b.Run(name, func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				if _, ok := reg.ResolveKey(presented); ok != (name == "last") {
					b.Fatal("unexpected resolution")
				}
			}
		})
	}
}

// BenchmarkSessionAdmission qualifies the per-request cost of session
// ownership (#644) on a populated store: "existing" is every request after
// the first (one indexed session read); "first" adds the read of the id's
// signed history and the insert, against 100,000 evidence records of the
// use case.
func BenchmarkSessionAdmission(b *testing.B) {
	f := newOwnershipFixture(b, true)
	ctx := context.Background()
	alice, ok := f.holder.Current().ResolveKey(okAlice)
	if !ok {
		b.Fatal("fixture credential")
	}
	tx, err := f.ev.DB().BeginTx(ctx, nil)
	if err != nil {
		b.Fatal(err)
	}
	now := time.Now().UTC()
	for i := 0; i < 100000; i++ {
		id := strconv.Itoa(i)
		if _, err := tx.ExecContext(ctx, `INSERT INTO evidence (id, correlation_id, timestamp, tenant_id, agent_id, invocation_type, evidence_json, signature, session_id)
			VALUES (?, ?, ?, 'tenant-a', 'fin', 'gateway', ?, 'sig', ?)`,
			"b"+id, "c"+id, now, `{"consumer":{"principal_id":"p-`+strconv.Itoa(i%1000)+`","principal_type":"human"}}`, "hist-"+strconv.Itoa(i%20000)); err != nil {
			b.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		b.Fatal(err)
	}
	if deny := f.gw.admitSession(ctx, alice, "sess-bench", orchSourceClientAsserted, true); deny != nil {
		b.Fatal(deny.Message)
	}
	b.Run("existing", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			if deny := f.gw.admitSession(ctx, alice, "sess-bench", orchSourceClientAsserted, true); deny != nil {
				b.Fatal(deny.Message)
			}
		}
	})
	b.Run("first", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			if deny := f.gw.admitSession(ctx, alice, "sess-new-"+strconv.Itoa(i), orchSourceClientAsserted, true); deny != nil {
				b.Fatal(deny.Message)
			}
		}
	})
	b.Run("history_conflict", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			// hist-1 belongs to p-1 in signed history and has no row.
			if deny := f.gw.admitSession(ctx, alice, "hist-1", orchSourceClientAsserted, true); deny == nil || deny.ErrorCode != CodeSessionOwnerConflict {
				b.Fatal("expected a conflict from signed history")
			}
		}
	})
}
