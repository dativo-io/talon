package server

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/action"
	"github.com/dativo-io/talon/internal/testutil/acme"
)

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// TestActionGateway_StoreFailureIsLogged (#575): when the evidence store
// refuses writes the Action Gateway fails closed as before (503
// store_unavailable, nothing persisted, nothing dispatched, the storage
// error not passed to the client) and now also puts the store failure in
// the operator log. It used to answer 503 with nothing logged.
func TestActionGateway_StoreFailureIsLogged(t *testing.T) {
	h := newACMEHTTPHarness(t)
	logs := &syncBuffer{}
	prev := log.Logger
	log.Logger = zerolog.New(logs)
	t.Cleanup(func() { log.Logger = prev })

	_, err := h.store.DB().ExecContext(context.Background(),
		`CREATE TRIGGER test_evidence_unwritable BEFORE INSERT ON evidence BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END`)
	require.NoError(t, err)
	ops0, apr0, att0, life0 := h.counts()

	st, res, raw := h.do("POST", "/v1/action-operations", acme.SupportKey, establishBodyJSON("op-store-down", acme.NotifyAction, `{"ticket_id":"T-1"}`))
	require.Equal(t, http.StatusServiceUnavailable, st, raw)
	require.Equal(t, action.CodeStoreUnavailable, acmeErrCode(res))
	require.NotContains(t, raw, "disk is full", "the storage error text is not passed to the client")
	ops1, apr1, att1, life1 := h.counts()
	require.Equal(t, [4]int{ops0, apr0, att0, life0}, [4]int{ops1, apr1, att1, life1}, "nothing is persisted")
	require.Zero(t, h.down.Calls.Load(), "nothing is dispatched")

	var line string
	for _, l := range strings.Split(logs.String(), "\n") {
		if strings.Contains(l, `"message":"action_gateway_store_failed"`) {
			line = l
		}
	}
	require.NotEmpty(t, line, "the store failure is in the operator log:\n%s", logs.String())
	require.Contains(t, line, "database or disk is full")
	require.Contains(t, line, `"code":"store_unavailable"`)
}
