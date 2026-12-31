package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/classifier"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/secrets"
	"github.com/dativo-io/talon/internal/testutil"
)

// The Responses API "store" field across a fallback (#766 review). Each
// provider entry declares how long its account keeps data and sets its own
// responses_store_mode, so what one entry was sent in "store" says nothing
// about what the next may be sent. Every stand-in keeps each body it was
// sent: a field that was left out is told from one that says false, and an
// entry that was not asked is proven by an empty list.

const (
	storeAgentKey = "talon-gw-store-001"
	storeAgent    = "store-bot"
	storeTenant   = "test-tenant"
	storePrimary  = "responses-primary"
	storeBackup   = "responses-backup"
	storeBackup2  = "responses-backup-2"

	storeAnnotation = "responses_store_overridden"
)

// storeUpstream stands in for one account of the provider.
type storeUpstream struct {
	server *httptest.Server
	mu     sync.Mutex
	bodies []string
}

// newStoreUpstream answers status; with recoverAfter > 0 it answers 200 from
// the request after that many.
func newStoreUpstream(t *testing.T, status, recoverAfter int) *storeUpstream {
	t.Helper()
	u := &storeUpstream{}
	u.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		u.mu.Lock()
		u.bodies = append(u.bodies, string(raw))
		n := len(u.bodies)
		u.mu.Unlock()
		st := status
		if recoverAfter > 0 && n > recoverAfter {
			st = http.StatusOK
		}
		const answer = `{"id":"resp_ok","object":"response","status":"completed","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"Processed"}]}],"usage":{"input_tokens":10,"output_tokens":5}}`
		if st == http.StatusOK && isStreamingRequest(raw) {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(st)
			_, _ = w.Write([]byte(sseResponse(answer)))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(st)
		if st != http.StatusOK {
			_, _ = w.Write([]byte(`{"error":{"message":"upstream unavailable","type":"server_error"}}`))
			return
		}
		_, _ = w.Write([]byte(answer))
	}))
	t.Cleanup(u.server.Close)
	return u
}

// received is every body the account was sent, in order.
func (u *storeUpstream) received() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]string(nil), u.bodies...)
}

// storeSeen is the "store" field of a body as the account received it:
// "absent" when the body has none, else its value as written.
func storeSeen(t *testing.T, body string) string {
	t.Helper()
	var fields map[string]json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(body), &fields), body)
	raw, present := fields["store"]
	if !present {
		return "absent"
	}
	return string(bytes.TrimSpace(raw))
}

// storeSeenBy is storeSeen of each body an account received.
func storeSeenBy(t *testing.T, u *storeUpstream) []string {
	t.Helper()
	out := []string{}
	for _, body := range u.received() {
		out = append(out, storeSeen(t, body))
	}
	return out
}

// storeEntry is one provider entry of the installation. The first entry of a
// setup is the one asked; the others are its fallback chain, in order.
type storeEntry struct {
	name string
	// mode is responses_store_mode, days is provider_retention_days.
	mode string
	days int
	// status is what the account answers; recoverAfter as in newStoreUpstream.
	status, recoverAfter int
	// model is the model of the chain entry, which replaces the request's.
	model string
	// forbidden are the entry's forbidden_tools, removed from what it is sent.
	forbidden []string
}

type storeGateway struct {
	store   *evidence.Store
	up      map[string]*storeUpstream
	handler http.Handler
}

// setupStoreGateway is a gateway of OpenAI-family entries under a company
// retention limit of limit days, with retries same-entry retries.
func setupStoreGateway(t *testing.T, limit, retries int, override *PolicyOverride, entries ...storeEntry) *storeGateway {
	t.Helper()
	dir := t.TempDir()
	out := &storeGateway{up: map[string]*storeUpstream{}}
	providers := map[string]ProviderConfig{}
	var chain []FallbackTarget
	for i, e := range entries {
		out.up[e.name] = newStoreUpstream(t, e.status, e.recoverAfter)
		p := ProviderConfig{
			Enabled: true, BaseURL: out.up[e.name].server.URL, SecretName: e.name + "-key", Region: "US",
			ResponsesStoreMode: e.mode, ProviderRetentionDays: days(e.days), ForbiddenTools: e.forbidden,
		}
		if len(e.forbidden) > 0 {
			p.ToolPolicyAction = "filter"
		}
		providers[e.name] = p
		if i > 0 {
			chain = append(chain, FallbackTarget{Provider: e.name, Model: e.model})
		}
	}
	asked := providers[entries[0].name]
	asked.Fallback = chain
	providers[entries[0].name] = asked

	cfg := &GatewayConfig{
		Enabled:      true,
		ListenPrefix: "/v1/proxy",
		Providers:    providers,
		OrganizationPolicy: OrganizationPolicy{
			Defaults:    OrgDefaults{PIIAction: "warn", ResponsePIIAction: "allow", DailyCost: 100, MonthlyCost: 2000},
			Constraints: OrgConstraints{Egress: &EgressPolicyConfig{MaxProviderRetentionDays: days(limit)}},
		},
		Timeouts:   TimeoutsConfig{ConnectTimeout: "5s", RequestTimeout: "30s", StreamIdleTimeout: "60s"},
		RateLimits: RateLimitsConfig{GlobalRequestsPerMin: DefaultGlobalRPM, PerAgentRequestsPerMin: DefaultPerAgentRPM},
	}
	if retries > 0 {
		cfg.OrganizationPolicy.Defaults.Retry = &RetryConfig{MaxAttempts: retries, InitialBackoff: "1ms", MaxBackoff: "2ms"}
	}
	require.NoError(t, cfg.Validate())

	var err error
	out.store, err = evidence.NewStore(filepath.Join(dir, "e.db"), testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = out.store.Close() })
	secStore, err := secrets.NewSecretStore(filepath.Join(dir, "s.db"), testutil.TestEncryptionKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = secStore.Close() })
	acl := secrets.ACL{Tenants: []string{storeTenant}, Agents: []string{"*"}}
	for name := range providers {
		require.NoError(t, secStore.Set(context.Background(), name+"-key", []byte("sk-test-"+name), acl))
	}
	if override == nil {
		override = &PolicyOverride{PIIAction: "warn", MaxDailyCost: 100, MaxMonthlyCost: 2000}
	}
	registry := NewRegistryHolder(testRegistry(testIdentity(storeAgent, storeTenant, storeAgentKey, override)))
	gw, err := NewGateway(cfg, registry, classifier.MustNewScanner(), out.store, secStore, testGatewayPolicy(t), testTableEstimator)
	require.NoError(t, err)
	r := chi.NewRouter()
	r.Route("/v1/proxy", func(r chi.Router) { r.Handle("/*", gw) })
	out.handler = r
	return out
}

// ask sends a Responses request to the first entry and returns the answer
// with the request's records: the failed attempts in the order they were
// made, and the request's own.
func (g *storeGateway) ask(t *testing.T, entry, body string) (rec *httptest.ResponseRecorder, attempts []*evidence.Evidence, final *evidence.Evidence) {
	t.Helper()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/proxy/"+entry+"/v1/responses", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+storeAgentKey)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	g.handler.ServeHTTP(rec, req)
	sid := rec.Header().Get("X-Talon-Session-ID")
	require.True(t, strings.HasPrefix(sid, "sess_"), "session header %q", sid)
	records, err := g.store.ListByCorrelationID(context.Background(), strings.TrimPrefix(sid, "sess_"))
	require.NoError(t, err)
	for _, ev := range records {
		assert.True(t, g.store.VerifyRecord(ev), "record %s (%s) verifies", ev.ID, ev.InvocationType)
		switch ev.InvocationType {
		case "gateway_failover_attempt":
			attempts = append(attempts, ev)
		case "gateway":
			final = ev
		}
	}
	require.NotNil(t, final, "the request has its own record")
	return rec, attempts, final
}

// storeBody is a portable Responses request with the client's "store" as
// written: "absent" leaves the field out.
func storeBody(clientStore string) string {
	if clientStore == "absent" {
		return `{"model":"gpt-4o-mini","input":"Summarize our public roadmap"}`
	}
	return `{"model":"gpt-4o-mini","input":"Summarize our public roadmap","store":` + clientStore + `}`
}

// overriddenByEntry is, for each record of failed attempts, the entry it
// names and whether it says the client's "store" was reversed.
func overriddenByEntry(attempts []*evidence.Evidence) []string {
	out := []string{}
	for _, ev := range attempts {
		entry := recordEntry(ev)
		if hasAnnotation(ev, storeAnnotation) {
			entry += " overridden"
		}
		out = append(out, entry)
	}
	return out
}

// recordEntry is the provider entry a record names.
func recordEntry(ev *evidence.Evidence) string {
	if ev.RoutingDecision == nil {
		return ""
	}
	return ev.RoutingDecision.SelectedProvider
}

func hasAnnotation(ev *evidence.Evidence, annotation string) bool {
	for _, a := range ev.GatewayAnnotations {
		if a == annotation {
			return true
		}
	}
	return false
}

// The rows of the review: a 30-day limit, a 30-day primary that answers 503
// and a backup that answers. What each account is sent in "store" follows
// from its own responses_store_mode and from what the client wrote, never
// from what the entry before it was sent.
func TestResponsesStore_EachDestinationAppliesItsOwnMode(t *testing.T) {
	rows := []struct {
		name                    string
		client                  string
		primaryMode             string
		primarySees             string
		backupMode              string
		backupDays              int
		backupSees              string
		primaryOver, backupOver bool
	}{
		{"client false; primary force_true; zero-day backup preserve", "false", ResponsesStoreForceTrue, "true", ResponsesStorePreserve, 0, "false", true, false},
		{"client absent; primary force_if_absent; zero-day backup preserve", "absent", ResponsesStoreForceIfAbsent, "true", ResponsesStorePreserve, 0, "absent", false, false},
		{"client absent; primary preserve; 30-day backup force_if_absent", "absent", ResponsesStorePreserve, "absent", ResponsesStoreForceIfAbsent, 30, "true", false, false},
		{"client false; primary preserve; 30-day backup force_true", "false", ResponsesStorePreserve, "false", ResponsesStoreForceTrue, 30, "true", false, true},
		{"client true; primary preserve; zero-day backup preserve", "true", ResponsesStorePreserve, "true", ResponsesStorePreserve, 0, "true", false, false},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			g := setupStoreGateway(t, 30, 0, nil,
				storeEntry{name: storePrimary, mode: row.primaryMode, days: 30, status: http.StatusServiceUnavailable},
				storeEntry{name: storeBackup, mode: row.backupMode, days: row.backupDays, status: http.StatusOK},
			)

			rec, attempts, final := g.ask(t, storePrimary, storeBody(row.client))

			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			assert.Equal(t, []string{row.primarySees}, storeSeenBy(t, g.up[storePrimary]), "what the primary was sent in store")
			assert.Equal(t, []string{row.backupSees}, storeSeenBy(t, g.up[storeBackup]), "what the backup was sent in store")

			wantAttempt := storePrimary
			if row.primaryOver {
				wantAttempt += " overridden"
			}
			assert.Equal(t, []string{wantAttempt}, overriddenByEntry(attempts), "the record of the failed attempt says what that attempt was sent")
			assert.Equal(t, storeBackup, recordEntry(final), "the request's record names the entry that answered")
			assert.Equal(t, row.backupOver, hasAnnotation(final, storeAnnotation), "the request's record says what the entry that answered was sent")
			finding, err := g.store.VerifyFailoverChain(context.Background(), final.CorrelationID)
			require.NoError(t, err)
			require.NotNil(t, finding)
			assert.Equal(t, evidence.FailoverVerdictValidFallback, finding.Verdict, "details: %v", finding.Details)
		})
	}
}

// Three accounts in a row, each with its own mode: none is sent what the one
// before it was sent, and each record says what its own attempt was sent.
func TestResponsesStore_SeveralBackups(t *testing.T) {
	g := setupStoreGateway(t, 30, 0, nil,
		storeEntry{name: storePrimary, mode: ResponsesStoreForceTrue, days: 30, status: http.StatusServiceUnavailable},
		storeEntry{name: storeBackup, mode: ResponsesStorePreserve, days: 0, status: http.StatusServiceUnavailable},
		storeEntry{name: storeBackup2, mode: ResponsesStoreForceTrue, days: 30, status: http.StatusOK},
	)

	rec, attempts, final := g.ask(t, storePrimary, storeBody("false"))

	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, []string{"true"}, storeSeenBy(t, g.up[storePrimary]))
	assert.Equal(t, []string{"false"}, storeSeenBy(t, g.up[storeBackup]), "the entry between two that force true is sent what the client wrote")
	assert.Equal(t, []string{"true"}, storeSeenBy(t, g.up[storeBackup2]))
	assert.Equal(t, []string{storePrimary + " overridden", storeBackup}, overriddenByEntry(attempts))
	assert.Equal(t, storeBackup2, recordEntry(final))
	assert.True(t, hasAnnotation(final, storeAnnotation), "the entry that answered reversed the client's false")

	t.Run("every account fails", func(t *testing.T) {
		g := setupStoreGateway(t, 30, 0, nil,
			storeEntry{name: storePrimary, mode: ResponsesStorePreserve, days: 30, status: http.StatusServiceUnavailable},
			storeEntry{name: storeBackup, mode: ResponsesStoreForceTrue, days: 30, status: http.StatusServiceUnavailable},
			storeEntry{name: storeBackup2, mode: ResponsesStoreForceIfAbsent, days: 30, status: http.StatusServiceUnavailable},
		)

		rec, attempts, final := g.ask(t, storePrimary, storeBody("false"))

		require.GreaterOrEqual(t, rec.Code, http.StatusInternalServerError, rec.Body.String())
		assert.Equal(t, []string{"false"}, storeSeenBy(t, g.up[storePrimary]))
		assert.Equal(t, []string{"true"}, storeSeenBy(t, g.up[storeBackup]))
		assert.Equal(t, []string{"false"}, storeSeenBy(t, g.up[storeBackup2]), "force_if_absent leaves a false the client wrote, also after an entry that forced true")
		assert.Equal(t, []string{storePrimary, storeBackup + " overridden", storeBackup2}, overriddenByEntry(attempts))
		assert.Equal(t, storePrimary, recordEntry(final), "no entry answered: the request's record names the one that was asked")
		assert.False(t, hasAnnotation(final, storeAnnotation), "and says what that entry was sent")
	})
}

// A retry is the same entry again, so it is sent the same body.
func TestResponsesStore_SameEntryRetry(t *testing.T) {
	t.Run("the entry answers the retry", func(t *testing.T) {
		g := setupStoreGateway(t, 30, 1, nil,
			storeEntry{name: storePrimary, mode: ResponsesStoreForceTrue, days: 30, status: http.StatusServiceUnavailable, recoverAfter: 1},
			storeEntry{name: storeBackup, mode: ResponsesStorePreserve, days: 0, status: http.StatusOK},
		)

		rec, attempts, final := g.ask(t, storePrimary, storeBody("false"))

		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Equal(t, []string{"true", "true"}, storeSeenBy(t, g.up[storePrimary]))
		assert.Empty(t, g.up[storeBackup].received(), "the backup is not asked")
		assert.Equal(t, []string{storePrimary + " overridden"}, overriddenByEntry(attempts))
		assert.Equal(t, storePrimary, recordEntry(final))
		assert.True(t, hasAnnotation(final, storeAnnotation))
	})

	t.Run("the retries run out and the backup answers", func(t *testing.T) {
		g := setupStoreGateway(t, 30, 1, nil,
			storeEntry{name: storePrimary, mode: ResponsesStoreForceIfAbsent, days: 30, status: http.StatusServiceUnavailable},
			storeEntry{name: storeBackup, mode: ResponsesStorePreserve, days: 0, status: http.StatusOK},
		)

		rec, attempts, final := g.ask(t, storePrimary, storeBody("absent"))

		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Equal(t, []string{"true", "true"}, storeSeenBy(t, g.up[storePrimary]))
		assert.Equal(t, []string{"absent"}, storeSeenBy(t, g.up[storeBackup]), "the field the primary's mode added is not in what the backup is sent")
		assert.Equal(t, []string{storePrimary, storePrimary}, overriddenByEntry(attempts), "a field that was added reverses nothing the client wrote")
		assert.Equal(t, storeBackup, recordEntry(final))
		assert.False(t, hasAnnotation(final, storeAnnotation))
	})
}

// The body a backup is sent is the governed one: detected personal data
// redacted, the use case's forbidden tool removed, then the backup's own
// forbidden tool removed, the model of the chain entry, and the backup's own
// store mode. Nothing the client wrote comes back, and nothing the primary's
// mode wrote stays.
func TestResponsesStore_FilteredToolsAndModelRewrite(t *testing.T) {
	const email = "jane.doe@example.com"
	body := `{"model":"gpt-4o-mini","input":"Follow up with ` + email + ` about the roadmap","store":false,"tools":[` +
		`{"type":"function","name":"read_file","parameters":{}},` +
		`{"type":"function","name":"exec_cmd","parameters":{}},` +
		`{"type":"function","name":"delete_file","parameters":{}}]}`
	override := func() *PolicyOverride {
		return &PolicyOverride{
			PIIAction: "redact", MaxDailyCost: 100, MaxMonthlyCost: 2000,
			ForbiddenTools: []string{"exec_cmd"}, ToolPolicyAction: "filter",
		}
	}
	type sent struct {
		Model string          `json:"model"`
		Store json.RawMessage `json:"store"`
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	read := func(t *testing.T, u *storeUpstream) (sent, string) {
		t.Helper()
		bodies := u.received()
		require.Len(t, bodies, 1)
		var s sent
		require.NoError(t, json.Unmarshal([]byte(bodies[0]), &s), bodies[0])
		return s, bodies[0]
	}
	tools := func(s sent) []string {
		names := []string{}
		for _, tool := range s.Tools {
			names = append(names, tool.Name)
		}
		return names
	}
	cases := []struct {
		name       string
		backupMode string
		backupDays int
		backupSees string
		backupOver bool
	}{
		{"zero-day backup preserve", ResponsesStorePreserve, 0, "false", false},
		{"30-day backup force_true", ResponsesStoreForceTrue, 30, "true", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			g := setupStoreGateway(t, 30, 0, override(),
				storeEntry{name: storePrimary, mode: ResponsesStoreForceTrue, days: 30, status: http.StatusServiceUnavailable},
				storeEntry{name: storeBackup, mode: c.backupMode, days: c.backupDays, status: http.StatusOK, model: "gpt-4o-mini-eu", forbidden: []string{"delete_file"}},
			)

			rec, attempts, final := g.ask(t, storePrimary, body)

			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			primary, primaryRaw := read(t, g.up[storePrimary])
			assert.Equal(t, "gpt-4o-mini", primary.Model)
			assert.Equal(t, "true", string(primary.Store))
			assert.Equal(t, []string{"read_file", "delete_file"}, tools(primary), "the use case's forbidden tool is removed for every entry")
			assert.NotContains(t, primaryRaw, email)

			backup, backupRaw := read(t, g.up[storeBackup])
			assert.Equal(t, "gpt-4o-mini-eu", backup.Model, "the model of the chain entry")
			assert.Equal(t, c.backupSees, string(backup.Store), "the backup's own mode on what the client wrote")
			assert.Equal(t, []string{"read_file"}, tools(backup), "the backup's own forbidden tool is removed as well")
			assert.NotContains(t, backupRaw, email, "the redacted body is what moves, never the client's")

			assert.Equal(t, []string{storePrimary + " overridden"}, overriddenByEntry(attempts))
			assert.Equal(t, storeBackup, recordEntry(final))
			assert.Equal(t, c.backupOver, hasAnnotation(final, storeAnnotation))
		})
	}
}

// A stream that fails before its first event moves like any other request,
// and the entry it moves to gets its own mode: the client's stream flag is
// kept, the field the primary's mode added is not.
func TestResponsesStore_StreamThatMovesBeforeItsFirstEvent(t *testing.T) {
	g := setupStoreGateway(t, 30, 0, nil,
		storeEntry{name: storePrimary, mode: ResponsesStoreForceIfAbsent, days: 30, status: http.StatusServiceUnavailable},
		storeEntry{name: storeBackup, mode: ResponsesStorePreserve, days: 0, status: http.StatusOK},
	)

	rec, attempts, final := g.ask(t, storePrimary, `{"model":"gpt-4o-mini","input":"Summarize our public roadmap","stream":true}`)

	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "response.completed", "the backup's stream reaches the client")
	assert.Equal(t, []string{"true"}, storeSeenBy(t, g.up[storePrimary]))
	assert.Equal(t, []string{"absent"}, storeSeenBy(t, g.up[storeBackup]))
	for _, body := range append(g.up[storePrimary].received(), g.up[storeBackup].received()...) {
		assert.True(t, isStreamingRequest([]byte(body)), "the stream flag is in every body: %s", body)
	}
	assert.Equal(t, []string{storePrimary}, overriddenByEntry(attempts))
	assert.Equal(t, storeBackup, recordEntry(final))
	assert.False(t, hasAnnotation(final, storeAnnotation))
}

// A request that continues a stored response stays on the entry that holds
// it: no backup is asked, whatever the modes are.
func TestResponsesStore_StateBoundRequestStays(t *testing.T) {
	g := setupStoreGateway(t, 30, 0, nil,
		storeEntry{name: storePrimary, mode: ResponsesStoreForceTrue, days: 30, status: http.StatusServiceUnavailable},
		storeEntry{name: storeBackup, mode: ResponsesStoreForceTrue, days: 30, status: http.StatusOK},
	)

	rec, attempts, final := g.ask(t, storePrimary, `{"model":"gpt-4o-mini","input":"And the next quarter?","previous_response_id":"resp_synthetic_0001","store":false}`)

	require.GreaterOrEqual(t, rec.Code, http.StatusInternalServerError, rec.Body.String())
	assert.Equal(t, []string{"true"}, storeSeenBy(t, g.up[storePrimary]))
	assert.Empty(t, g.up[storeBackup].received(), "a request bound to stored state is sent to no backup")
	assert.Equal(t, []string{storePrimary + " overridden"}, overriddenByEntry(attempts))
	assert.Equal(t, storePrimary, recordEntry(final))
	assert.True(t, hasAnnotation(final, storeAnnotation), "the entry that was asked was sent true for the client's false")
	require.NotNil(t, final.Failover)
	require.Len(t, final.Failover.SkippedCandidates, 1)
	assert.Equal(t, portabilityFilter, final.Failover.SkippedCandidates[0].Filter)
}

// The limit comes first: an entry it refuses is sent nothing, so no mode is
// applied for it. And a declaration is the operator's statement about the
// account, not an instruction to Talon: under "preserve" an entry declared
// at 0 days is sent the true the client wrote.
func TestResponsesStore_TheLimitComesBeforeAnyMode(t *testing.T) {
	g := setupStoreGateway(t, 0, 0, nil,
		storeEntry{name: storePrimary, mode: ResponsesStoreForceTrue, days: 30, status: http.StatusOK},
		storeEntry{name: storeBackup, mode: ResponsesStorePreserve, days: 0, status: http.StatusOK},
	)

	rec, attempts, final := g.ask(t, storePrimary, storeBody("false"))

	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Equal(t, EgressReasonRetention, retentionErrorType(t, rec))
	assert.Empty(t, g.up[storePrimary].received(), "a 30-day entry under a 0-day limit is sent nothing")
	assert.Empty(t, g.up[storeBackup].received(), "and a refused request is not sent to its backup")
	assert.Empty(t, attempts)
	assert.False(t, hasAnnotation(final, storeAnnotation), "nothing was sent, so nothing was reversed")

	rec, _, final = g.ask(t, storeBackup, storeBody("true"))

	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, []string{"true"}, storeSeenBy(t, g.up[storeBackup]), "preserve forwards the client's true to an entry declared at 0 days")
	assert.False(t, hasAnnotation(final, storeAnnotation))
}
