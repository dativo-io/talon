package agent

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/attachment"
	"github.com/dativo-io/talon/internal/cache"
	"github.com/dativo-io/talon/internal/classifier"
	"github.com/dativo-io/talon/internal/economics"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/llm"
	"github.com/dativo-io/talon/internal/policy"
	"github.com/dativo-io/talon/internal/pricing"
	"github.com/dativo-io/talon/internal/secrets"
	talonsession "github.com/dativo-io/talon/internal/session"
	"github.com/dativo-io/talon/internal/testutil"
)

const withheldAnswer = "Reach out to hans.mueller@example.de for details"

// answerScanner is the built-in scanner whose work on an answer, and only on
// an answer, can fail at each of its three steps.
type answerScanner struct {
	*classifier.Scanner
	analyze, redact, verify error
	residual                bool   // the redaction leaves the text as it was
	found                   bool   // any text has personal data
	scanning                func() // called when the scan of an answer begins
}

func isAnswer(ctx context.Context) bool {
	return classifier.PIIDirectionFromContext(ctx) == classifier.PIIDirectionResponse
}

func (s *answerScanner) Analyze(ctx context.Context, text string) (*classifier.Classification, error) {
	if isAnswer(ctx) && s.scanning != nil {
		s.scanning()
	}
	if isAnswer(ctx) && s.analyze != nil {
		return nil, s.analyze
	}
	if isAnswer(ctx) && s.found {
		return &classifier.Classification{HasPII: true, Entities: []classifier.PIIEntity{{Type: "email", Confidence: 1, Sensitivity: 1}}, Tier: 1}, nil
	}
	return s.Scanner.Analyze(ctx, text)
}

func (s *answerScanner) RedactText(ctx context.Context, text string) (string, error) {
	if isAnswer(ctx) && (s.redact != nil || s.residual) {
		return text, s.redact
	}
	return s.Scanner.RedactText(ctx, text)
}

func (s *answerScanner) VerifyEgress(ctx context.Context, text string) error {
	if isAnswer(ctx) && s.verify != nil {
		return s.verify
	}
	return s.Scanner.VerifyEgress(ctx, text)
}

// withheldRun is a native runner over real evidence and session stores, with
// a provider that counts its calls and always answers with personal data.
type withheldRun struct {
	runner   *Runner
	evidence *evidence.Store
	sessions *talonsession.Store
	calls    int
	answer   string // of the provider: withheldAnswer unless a test sets another
	policy   string
	cancel   context.CancelFunc // of the run in progress: its caller is gone
}

const withheldRunPolicy = `
agent:
  name: withheld
  version: "1.0.0"
policies:
  cost_limits: {per_request: %s, daily: %s, monthly: 10}
  data_classification: {input_scan: true, output_scan: true, %s}
  model_routing:
    tier_0: {primary: gpt-4o}
    tier_1: {primary: gpt-4o}
    tier_2: {primary: gpt-4o}
`

func newWithheldRun(t *testing.T, usage string, scanner classifier.Facade, configure func(*RunnerConfig)) *withheldRun {
	t.Helper()
	return newWithheldRunOf(t, "gpt-4o", usage, scanner, configure)
}

// withheldRunPrices is the price list of these runs: in EUR, and of gpt-4o
// only.
const withheldRunPrices = "version: \"1\"\nrevision: test-1\ncurrency: EUR\nproviders:\n  openai:\n    models:\n      gpt-4o: {input_per_1m: 1, output_per_1m: 9}\n"

// newWithheldRunOf is newWithheldRun with another model; the price list has
// only gpt-4o.
func newWithheldRunOf(t *testing.T, model, usage string, scanner classifier.Facade, configure func(*RunnerConfig)) *withheldRun {
	t.Helper()
	return newWithheldRunAt(t, withheldRunPrices, model, usage, scanner, configure)
}

// newWithheldRunAt is newWithheldRunOf with another price list.
func newWithheldRunAt(t *testing.T, priceList, model, usage string, scanner classifier.Facade, configure func(*RunnerConfig)) *withheldRun {
	t.Helper()
	w := &withheldRun{answer: withheldAnswer}
	upstream := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		w.calls++
		_, _ = fmt.Fprintf(rw, `{"model":"gpt-4o","choices":[{"message":{"role":"assistant","content":%q},"finish_reason":"stop"}],"usage":%s}`, w.answer, usage)
	}))
	t.Cleanup(upstream.Close)

	dir := t.TempDir()
	prices := filepath.Join(dir, "models.yaml")
	require.NoError(t, os.WriteFile(prices, []byte(priceList), 0o600))
	table, err := pricing.Load(prices)
	require.NoError(t, err)
	provider, err := llm.NewProvider("openai", []byte("api_key: test-key\nbase_url: "+upstream.URL+"\n"))
	require.NoError(t, err)
	provider.(interface{ SetPricing(*pricing.PricingTable) }).SetPricing(table)

	secretsStore, err := secrets.NewSecretStore(filepath.Join(dir, "secrets.db"), testutil.TestEncryptionKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = secretsStore.Close() })
	w.evidence, err = evidence.NewStore(filepath.Join(dir, "evidence.db"), testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = w.evidence.Close() })
	w.sessions, err = talonsession.NewStore(filepath.Join(dir, "evidence.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = w.sessions.Close() })

	tier := &policy.TierConfig{Primary: model}
	w.policy = filepath.Join(dir, "withheld.talon.yaml")
	rc := RunnerConfig{
		PolicyDir: dir, DefaultPolicyPath: w.policy, Classifier: scanner, AttScanner: attachment.MustNewScanner(), Extractor: attachment.NewExtractor(10),
		Router:  llm.NewRouter(&policy.ModelRoutingConfig{Tier0: tier, Tier1: tier, Tier2: tier}, map[string]llm.Provider{"openai": provider}, nil),
		Secrets: secretsStore, Evidence: w.evidence, SessionStore: w.sessions, Pricing: table,
	}
	if configure != nil {
		configure(&rc)
	}
	w.runner = NewRunner(rc)
	return w
}

func (w *withheldRun) limits(t *testing.T, perRequest, daily, pii string) {
	t.Helper()
	require.NoError(t, os.WriteFile(w.policy, []byte(fmt.Sprintf(withheldRunPolicy, perRequest, daily, pii)), 0o600))
}

func (w *withheldRun) ask(t *testing.T, prompt, sessionID string, changes ...func(*RunRequest)) *RunResponse {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	w.cancel = cancel
	req := &RunRequest{TenantID: "default", AgentName: "withheld", Prompt: prompt, InvocationType: "manual", PolicyPath: w.policy, SessionID: sessionID, SovereigntyMode: "global"}
	for _, change := range changes {
		change(req)
	}
	resp, err := w.runner.Run(ctx, req)
	require.NoError(t, err)
	return resp
}

// records are the use case's records, newest first, each with a valid
// signature and without the text that was withheld.
func (w *withheldRun) records(t *testing.T) []evidence.Evidence {
	t.Helper()
	list, err := w.evidence.List(context.Background(), "default", "withheld", time.Time{}, time.Time{}, 20)
	require.NoError(t, err)
	for i := range list {
		assert.True(t, w.evidence.VerifyRecord(&list[i]))
		assert.NotContains(t, fmt.Sprintf("%+v", list[i]), "hans.mueller")
	}
	return list
}

// The provider charges for an answer that Talon then withholds. Its cost is
// booked once, in the signed record, the use case's spend and the session,
// and counts against the caps of the next run.
func TestRun_WithheldAnswerIsCharged(t *testing.T) {
	builtin := func() *answerScanner { return &answerScanner{Scanner: classifier.MustNewScanner()} }
	broken := errors.New("engine is down")
	const block, redact = "block_on_pii: true", "redact_pii: true"
	for name, tt := range map[string]struct {
		scanner    func() *answerScanner
		pii        string
		perRequest string
		deny       string
		action     string
	}{
		"personal data in the answer": {scanner: builtin, pii: block, deny: "Output contains PII", action: "block_on_output_pii"},
		"the answer cannot be scanned": {
			scanner: func() *answerScanner { s := builtin(); s.analyze = broken; return s }, pii: redact,
			deny: "PII scanner unavailable (fail-closed)", action: "early_termination",
		},
		"the redaction fails": {
			scanner: func() *answerScanner { s := builtin(); s.redact = broken; return s }, pii: redact,
			deny: "Output redaction failed", action: "early_termination",
		},
		"personal data is left after the redaction": {
			scanner: func() *answerScanner { s := builtin(); s.residual = true; return s }, pii: redact,
			deny: "remains after redaction", action: "early_termination",
		},
		"the redaction cannot be verified": {
			scanner: func() *answerScanner { s := builtin(); s.verify = broken; return s }, pii: redact,
			deny: "could not be verified", action: "early_termination",
		},
		"the answer costs more than one request may": {scanner: builtin, pii: redact, perRequest: "0.004", deny: "per-request cost exceeded", action: "allow"},
	} {
		for usage, charge := range map[string]struct {
			cost   float64
			tokens evidence.TokenUsage
			basis  string
			known  bool
		}{
			`{"prompt_tokens":1000,"completion_tokens":500}`: {0.0055, evidence.TokenUsage{Input: 1000, Output: 500}, economics.BasisTable, true},
			// Without usage: the estimate of 300 input and 300 output tokens.
			`{}`: {0.003, evidence.TokenUsage{}, economics.BasisEstimateNoUsage, false},
			`{"prompt_tokens":-5,"completion_tokens":500}`: {0.003, evidence.TokenUsage{}, economics.BasisEstimateNoUsage, false},
		} {
			t.Run(name+"/"+usage, func(t *testing.T) {
				perRequest := tt.perRequest
				if perRequest == "" {
					perRequest = "1"
				} else if !charge.known {
					perRequest = "0.0029" // the estimate is above it too, and is admitted: see below
				}
				w := newWithheldRun(t, usage, tt.scanner(), nil)
				w.limits(t, perRequest, "1", tt.pii)
				ctx := context.Background()
				sess, err := w.sessions.Create(ctx, "default", "withheld", "", 0)
				require.NoError(t, err)

				resp := w.ask(t, "hello", sess.ID)
				if tt.perRequest != "" && !charge.known {
					// The same estimate decides before the call: nothing is sent.
					require.False(t, resp.PolicyAllow)
					require.Zero(t, w.calls)
					require.Zero(t, w.records(t)[0].Execution.Cost)
					return
				}
				require.Equal(t, 1, w.calls, "the provider answered, and charges for it")
				require.False(t, resp.PolicyAllow)
				assert.Contains(t, resp.DenyReason, tt.deny)
				assert.Empty(t, resp.Response, "nothing of the answer reaches the caller")
				assert.NotContains(t, fmt.Sprintf("%+v", *resp), "hans.mueller")
				assert.InDelta(t, charge.cost, resp.Cost, 1e-12)
				assert.Equal(t, "gpt-4o", resp.ModelUsed)
				// The result says of its cost what the record does.
				assert.Equal(t, "EUR", resp.Currency)
				assert.Equal(t, charge.basis, resp.PricingBasis)
				assert.Equal(t, charge.known, resp.PricingKnown)

				records := w.records(t)
				require.Len(t, records, 1)
				rec := records[0]
				assert.Equal(t, tt.action, rec.PolicyDecision.Action)
				assert.InDelta(t, charge.cost, rec.Execution.Cost, 1e-12)
				assert.Equal(t, charge.tokens, rec.Execution.Tokens)
				assert.Equal(t, "gpt-4o", rec.Execution.ModelUsed)
				require.NotNil(t, rec.RoutingDecision)
				assert.Equal(t, "openai", rec.RoutingDecision.SelectedProvider)
				assert.Equal(t, "EUR", rec.Execution.Currency)
				assert.Equal(t, charge.basis, rec.Execution.PricingBasis)
				assert.Equal(t, charge.known, rec.Execution.PricingKnown)
				assert.Equal(t, charge.known, rec.Execution.PricingRates != nil)
				assert.Equal(t, "test-1", rec.Execution.PricingRevision)
				assert.NotEmpty(t, rec.Execution.PricingDigest)

				// The caller can read the steps of its run.
				steps, err := w.evidence.ListStepsByCorrelationID(ctx, rec.CorrelationID)
				require.NoError(t, err)
				assert.NotContains(t, fmt.Sprintf("%+v", steps), "Reach out", "nothing of the answer is in the steps")

				day := time.Now().UTC().Truncate(24 * time.Hour)
				spend, err := w.evidence.BudgetSpend(ctx, "default", "withheld", day, day.Add(24*time.Hour))
				require.NoError(t, err)
				assert.InDelta(t, charge.cost, spend, 1e-12, "booked once")
				sess, err = w.sessions.Get(ctx, sess.ID, "default")
				require.NoError(t, err)
				assert.InDelta(t, charge.cost, sess.TotalCost, 1e-12, "booked once")
				assert.Equal(t, charge.tokens.Input+charge.tokens.Output, sess.TotalTokens)

				// A daily cap above the estimate of one run, and below that and
				// the charge together, admits no second run and sends nothing.
				w.limits(t, "1", fmt.Sprintf("%g", charge.cost+0.002), tt.pii)
				next := w.ask(t, "and again", sess.ID)
				assert.False(t, next.PolicyAllow)
				assert.Contains(t, next.DenyReason, "daily")
				assert.Equal(t, 1, w.calls, "refused before the call")
				records = w.records(t)
				require.Len(t, records, 2)
				assert.Zero(t, records[0].Execution.Cost, "a run refused before its call costs nothing")
				assert.Equal(t, evidence.TokenUsage{}, records[0].Execution.Tokens)
				sess, err = w.sessions.Get(ctx, sess.ID, "default")
				require.NoError(t, err)
				assert.InDelta(t, charge.cost, sess.TotalCost, 1e-12)
			})
		}
	}
}

// The charge of a withheld answer counts against the cap of its session. An id
// that the client asserts only correlates: the session of Talon's that has
// this id, whoever it belongs to, is not charged for the run.
func TestRun_WithheldAnswerInASession(t *testing.T) {
	for name, tt := range map[string]struct {
		pii       string
		delivered bool
	}{"withheld": {"block_on_pii: true", false}, "delivered": {"redact_pii: true", true}} {
		t.Run(name, func(t *testing.T) {
			w := newWithheldRun(t, `{"prompt_tokens":1000,"completion_tokens":500}`, classifier.MustNewScanner(), nil)
			w.limits(t, "1", "1", tt.pii)
			raw, err := os.ReadFile(w.policy)
			require.NoError(t, err)
			// One charge (0.0055) and the estimate of the next run (0.003) exceed it.
			require.NoError(t, os.WriteFile(w.policy, append(raw, "  session_limits: {max_cost: 0.008}\n"...), 0o600))
			ctx := context.Background()
			spent := func(id, tenant string) *talonsession.Session {
				sess, err := w.sessions.Get(ctx, id, tenant)
				require.NoError(t, err)
				return sess
			}
			asserted := func(r *RunRequest) { r.SessionSource = talonsession.SourceClientAsserted }

			own, err := w.sessions.Create(ctx, "default", "withheld", "", 0)
			require.NoError(t, err)
			foreign, err := w.sessions.Create(ctx, "acme", "other", "", 0)
			require.NoError(t, err)
			for i, sess := range []*talonsession.Session{own, foreign} {
				resp := w.ask(t, "hello", sess.ID, asserted)
				assert.Equal(t, tt.delivered, resp.PolicyAllow)
				assert.InDelta(t, 0.0055, resp.Cost, 1e-12)
				require.Equal(t, i+1, w.calls)
				rec := w.records(t)[0]
				assert.Equal(t, sess.ID, rec.SessionID, "the record keeps the id for correlation")
				assert.InDelta(t, 0.0055, rec.Execution.Cost, 1e-12, "the use case is charged")
				got := spent(sess.ID, sess.TenantID)
				assert.Zero(t, got.TotalCost, "an asserted id charges no session")
				assert.Zero(t, got.TotalTokens)
			}

			w.ask(t, "hello", own.ID)
			require.Equal(t, 3, w.calls)
			assert.InDelta(t, 0.0055, spent(own.ID, "default").TotalCost, 1e-12)
			next := w.ask(t, "and again", own.ID)
			assert.False(t, next.PolicyAllow)
			assert.Contains(t, next.DenyReason, "session budget")
			assert.Equal(t, 3, w.calls, "refused before the call")
			assert.InDelta(t, 0.0055, spent(own.ID, "default").TotalCost, 1e-12)
		})
	}
}

// The caller hangs up, or the run is killed, after the provider answered. What
// it charges is still recorded and counted, as on the gateway.
func TestRun_ChargeOfACancelledRunIsRecorded(t *testing.T) {
	for name, tt := range map[string]struct {
		pii       string
		scan      error
		delivered bool
	}{
		"during a scan that then fails": {"redact_pii: true", context.Canceled, false},
		"before the answer is withheld": {"block_on_pii: true", nil, false},
		"before the answer is recorded": {"redact_pii: true", nil, true},
	} {
		t.Run(name, func(t *testing.T) {
			scanner := &answerScanner{Scanner: classifier.MustNewScanner(), analyze: tt.scan}
			w := newWithheldRun(t, `{"prompt_tokens":1000,"completion_tokens":500}`, scanner, nil)
			scanner.scanning = func() { w.cancel() }
			w.limits(t, "1", "1", tt.pii)
			sess, err := w.sessions.Create(context.Background(), "default", "withheld", "", 0)
			require.NoError(t, err)

			assert.Equal(t, tt.delivered, w.ask(t, "hello", sess.ID).PolicyAllow)
			require.Equal(t, 1, w.calls)
			records := w.records(t)
			require.Len(t, records, 1)
			assert.InDelta(t, 0.0055, records[0].Execution.Cost, 1e-12)
			steps, err := w.evidence.ListStepsByCorrelationID(context.Background(), records[0].CorrelationID)
			require.NoError(t, err)
			assert.Len(t, steps, 1)
			sess, err = w.sessions.Get(context.Background(), sess.ID, "default")
			require.NoError(t, err)
			assert.InDelta(t, 0.0055, sess.TotalCost, 1e-12)
		})
	}
}

// A model without a price has no charge to state: the record of a withheld
// answer has the tokens, and says that the price is not known, not that the
// answer was free.
func TestRun_WithheldAnswerOfAnUnpricedModel(t *testing.T) {
	for usage, tokens := range map[string]evidence.TokenUsage{
		`{"prompt_tokens":1000,"completion_tokens":500}`: {Input: 1000, Output: 500},
		`{}`: {},
	} {
		w := newWithheldRunOf(t, "gpt-4o-mini", usage, classifier.MustNewScanner(), nil)
		require.NoError(t, os.WriteFile(w.policy, []byte(`
agent: {name: withheld, version: "1.0.0"}
policies:
  cost_limits: {} # with a cap, a model without a price is refused before the call
  data_classification: {input_scan: true, output_scan: true, block_on_pii: true}
  model_routing:
    tier_0: {primary: gpt-4o-mini}
    tier_1: {primary: gpt-4o-mini}
    tier_2: {primary: gpt-4o-mini}
`), 0o600))
		sess, err := w.sessions.Create(context.Background(), "default", "withheld", "", 0)
		require.NoError(t, err)
		resp := w.ask(t, "hello", sess.ID)
		require.False(t, resp.PolicyAllow)
		require.Contains(t, resp.DenyReason, "Output contains PII")
		require.Equal(t, 1, w.calls)
		assert.Zero(t, resp.Cost)
		assert.Equal(t, "EUR", resp.Currency)
		assert.Empty(t, resp.PricingBasis, "no price: not the estimate of an answer without usage")
		assert.False(t, resp.PricingKnown)
		rec := w.records(t)[0]
		x := rec.Execution
		assert.Equal(t, "gpt-4o-mini", x.ModelUsed)
		assert.Zero(t, x.Cost)
		assert.Equal(t, tokens, x.Tokens)
		assert.False(t, x.PricingKnown)
		assert.Empty(t, x.PricingBasis, "neither a price nor an estimate")
		assert.Nil(t, x.PricingRates)
		assert.Equal(t, "EUR", x.Currency)
		if tokens != (evidence.TokenUsage{}) {
			assert.Equal(t, economics.SourceUnpriced, economics.Classify(evidence.EconomicFactsOf(&rec)).Source, "usage without a price, not a free answer")
		}
		sess, err = w.sessions.Get(context.Background(), sess.ID, "default")
		require.NoError(t, err)
		assert.Zero(t, sess.TotalCost)
		assert.Equal(t, tokens.Input+tokens.Output, sess.TotalTokens)
	}
}

// An answer that is delivered is charged as before, once.
func TestRun_DeliveredAnswerIsChargedOnce(t *testing.T) {
	w := newWithheldRun(t, `{"prompt_tokens":1000,"completion_tokens":500}`, classifier.MustNewScanner(), nil)
	w.limits(t, "1", "1", "redact_pii: true")
	sess, err := w.sessions.Create(context.Background(), "default", "withheld", "", 0)
	require.NoError(t, err)
	resp := w.ask(t, "hello", sess.ID)
	require.True(t, resp.PolicyAllow)
	assert.NotContains(t, resp.Response, "hans.mueller")
	assert.InDelta(t, 0.0055, resp.Cost, 1e-12)
	assert.Equal(t, "EUR", resp.Currency)
	assert.Equal(t, economics.BasisTable, resp.PricingBasis)
	assert.True(t, resp.PricingKnown)
	records := w.records(t)
	require.Len(t, records, 1)
	steps, err := w.evidence.ListStepsByCorrelationID(context.Background(), records[0].CorrelationID)
	require.NoError(t, err)
	require.Len(t, steps, 1)
	assert.Equal(t, resp.Response, steps[0].OutputSummary, "the step has the answer as it was delivered")
	assert.InDelta(t, 0.0055, records[0].Execution.Cost, 1e-12)
	require.NotNil(t, records[0].RoutingDecision.PostRequestCost)
	assert.InDelta(t, 0.0055, records[0].RoutingDecision.PostRequestCost.EstimatedUSD, 1e-12)
	sess, err = w.sessions.Get(context.Background(), sess.ID, "default")
	require.NoError(t, err)
	assert.InDelta(t, 0.0055, sess.TotalCost, 1e-12)
	assert.Equal(t, 1500, sess.TotalTokens)
}

// withCache gives a run Talon's cache of answers.
func withCache(t *testing.T) func(*RunnerConfig) {
	t.Helper()
	store, err := cache.NewStore(filepath.Join(t.TempDir(), "cache.db"), testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	evaluator, err := cache.NewEvaluator(context.Background())
	require.NoError(t, err)
	return func(rc *RunnerConfig) {
		rc.CacheStore, rc.CacheEmbedder, rc.CachePolicy = store, cache.NewBM25(), evaluator
		rc.CacheConfig = &RunnerCacheConfig{Enabled: true, DefaultTTL: 3600}
	}
}

const cachedQuestion = "What are the opening hours of the support desk"

// An answer from Talon's cache is free, delivered or withheld.
func TestRun_CachedAnswerIsFree(t *testing.T) {
	scanner := &answerScanner{Scanner: classifier.MustNewScanner()}
	w := newWithheldRun(t, `{"prompt_tokens":1000,"completion_tokens":500}`, scanner, withCache(t))
	w.answer = "The support desk is open from nine to five"
	w.limits(t, "1", "1", "block_on_pii: true")
	sess, err := w.sessions.Create(context.Background(), "default", "withheld", "", 0)
	require.NoError(t, err)

	// The answer is delivered, and so kept in the cache.
	first := w.ask(t, cachedQuestion, sess.ID)
	require.True(t, first.PolicyAllow)
	require.False(t, first.CacheHit)
	delivered := w.ask(t, cachedQuestion, sess.ID)
	require.True(t, delivered.PolicyAllow)
	assert.Equal(t, first.Response, delivered.Response)
	scanner.found = true
	withheld := w.ask(t, cachedQuestion, sess.ID)
	require.False(t, withheld.PolicyAllow)
	assert.Empty(t, withheld.Response)
	for _, hit := range []*RunResponse{delivered, withheld} {
		assert.Zero(t, hit.Cost, "the result of an answer from the cache states no charge")
		assert.False(t, hit.PricingKnown)
	}
	assert.True(t, delivered.CacheHit)

	assert.Equal(t, 1, w.calls)
	records := w.records(t)
	require.Len(t, records, 3)
	for i, hit := range []bool{true, true, false} {
		assert.Equal(t, hit, records[i].CacheHit)
		if hit {
			assert.Zero(t, records[i].Execution.Cost)
			assert.Equal(t, evidence.TokenUsage{}, records[i].Execution.Tokens)
		}
	}
	assert.InDelta(t, 0.0055, records[2].Execution.Cost, 1e-12)
	sess, err = w.sessions.Get(context.Background(), sess.ID, "default")
	require.NoError(t, err)
	assert.InDelta(t, 0.0055, sess.TotalCost, 1e-12, "the one call")
}

// An answer that is delivered without its personal data is kept in the cache
// without it too, and is free from there.
func TestRun_RedactedAnswerIsCachedWithoutItsPersonalData(t *testing.T) {
	w := newWithheldRun(t, `{"prompt_tokens":1000,"completion_tokens":500}`, classifier.MustNewScanner(), withCache(t))
	w.limits(t, "1", "1", "redact_pii: true")
	first := w.ask(t, cachedQuestion, "")
	require.True(t, first.PolicyAllow)
	hit := w.ask(t, cachedQuestion, "")
	require.True(t, hit.PolicyAllow)
	require.True(t, hit.CacheHit)
	assert.Equal(t, 1, w.calls)
	assert.Zero(t, hit.Cost)
	for _, resp := range []*RunResponse{first, hit} {
		assert.Contains(t, resp.Response, "Reach out to")
		assert.NotContains(t, resp.Response, "hans.mueller")
	}
}

// An answer that Talon withholds is not kept in the cache. Kept there, the
// next run with the same prompt got it from the cache, without the personal
// data and at no charge: a use case that blocks such answers delivered them
// the second time. The prompt is sent again, and its answer is charged and
// withheld again.
func TestRun_WithheldAnswerIsNotCached(t *testing.T) {
	builtin := func() *answerScanner { return &answerScanner{Scanner: classifier.MustNewScanner()} }
	broken := errors.New("engine is down")
	for name, tt := range map[string]struct {
		scanner         func() *answerScanner
		perRequest, pii string
		deny            string
	}{
		"personal data in the answer":                {builtin, "1", "block_on_pii: true", "Output contains PII"},
		"the answer cannot be scanned":               {func() *answerScanner { s := builtin(); s.analyze = broken; return s }, "1", "redact_pii: true", "PII scanner unavailable"},
		"personal data is left after the redaction":  {func() *answerScanner { s := builtin(); s.residual = true; return s }, "1", "redact_pii: true", "remains after redaction"},
		"the redaction cannot be verified":           {func() *answerScanner { s := builtin(); s.verify = broken; return s }, "1", "redact_pii: true", "could not be verified"},
		"the answer costs more than one request may": {builtin, "0.004", "redact_pii: true", "per-request cost exceeded"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWithheldRun(t, `{"prompt_tokens":1000,"completion_tokens":500}`, tt.scanner(), withCache(t))
			w.limits(t, tt.perRequest, "1", tt.pii)
			sess, err := w.sessions.Create(context.Background(), "default", "withheld", "", 0)
			require.NoError(t, err)
			for i := 1; i <= 2; i++ {
				resp := w.ask(t, cachedQuestion, sess.ID)
				require.False(t, resp.PolicyAllow, "run %d", i)
				assert.Contains(t, resp.DenyReason, tt.deny)
				assert.False(t, resp.CacheHit)
				assert.Empty(t, resp.Response)
				assert.NotContains(t, fmt.Sprintf("%+v", *resp), "Reach out", "nothing of the answer, also not without its personal data")
				assert.InDelta(t, 0.0055, resp.Cost, 1e-12)
				require.Equal(t, i, w.calls, "the prompt is sent again")
			}
			records := w.records(t)
			require.Len(t, records, 2)
			for _, rec := range records {
				assert.False(t, rec.CacheHit)
				assert.InDelta(t, 0.0055, rec.Execution.Cost, 1e-12)
			}
			sess, err = w.sessions.Get(context.Background(), sess.ID, "default")
			require.NoError(t, err)
			assert.InDelta(t, 0.011, sess.TotalCost, 1e-12, "both calls")
		})
	}
}
