package action

import (
	"encoding/json"
	"net/http"

	"github.com/dativo-io/talon/internal/evidence"
)

// Attribution is client-asserted metadata an adapter links to an operation
// when it establishes it (#431, #577): the client's session id (an MCP
// client's session, an orchestrator's execution such as an n8n execution),
// its own correlation id (for example the workflow), and the orchestration
// identity it asserted. Talon validated the values' shape
// (evidence.ValidateOrchValue), not their truth: attribution is never
// authentication, never an input to a verdict, the digest or the operation's
// idempotency identity (operation_id), and never creates a Talon session. It
// joins the operation's lifecycle records to the client's session in the
// existing session and evidence projections.
type Attribution struct {
	SessionID     string                         `json:"session_id,omitempty"`
	CorrelationID string                         `json:"correlation_id,omitempty"`
	Orchestration *evidence.OrchestrationContext `json:"orchestration,omitempty"`
}

// attributionHeaders are the client-asserted attribution headers the
// governed MCP route and the HTTP Action Gateway validate and link to an
// operation: the neutral X-Talon-* set of the LLM gateway and the client's
// correlation id, with the gateway's hygiene (128-byte cap, token charset,
// reject rather than truncate).
var attributionHeaders = []string{"X-Talon-Session-ID", "X-Correlation-ID", "X-Talon-Agent-ID", "X-Talon-Parent-Agent-ID", "X-Talon-Client"}

// AttributionFromHeaders validates the attribution headers of one request:
// nil when the client asserted none, an error naming the first malformed
// header otherwise (the adapter refuses the request before any domain
// call, so a malformed value never reaches evidence). A client-asserted
// session id is recorded as such (session source client_asserted, client
// "generic" unless the client names itself), the rule the LLM gateway
// applies to the same headers.
func AttributionFromHeaders(h http.Header) (*Attribution, error) {
	vals := make(map[string]string, len(attributionHeaders))
	asserted := false
	for _, name := range attributionHeaders {
		v, err := evidence.ValidateOrchValue(name, h.Get(name))
		if err != nil {
			return nil, err
		}
		vals[name] = v
		asserted = asserted || v != ""
	}
	if !asserted {
		return nil, nil
	}
	a := &Attribution{SessionID: vals["X-Talon-Session-ID"], CorrelationID: vals["X-Correlation-ID"]}
	sub, parent, client := vals["X-Talon-Agent-ID"], vals["X-Talon-Parent-Agent-ID"], vals["X-Talon-Client"]
	if a.SessionID != "" || sub != "" || parent != "" || client != "" {
		if client == "" {
			client = "generic"
		}
		source := ""
		if a.SessionID != "" {
			source = "client_asserted"
		}
		a.Orchestration = &evidence.OrchestrationContext{SessionID: a.SessionID, AgentID: sub, ParentAgentID: parent, Client: client, SessionSource: source, Provenance: "client_asserted"}
	}
	return a, nil
}

// EchoAttribution returns the asserted session and correlation ids on a
// response, so a client can join its own log to Talon's records.
func EchoAttribution(h http.Header, a *Attribution) {
	if a == nil {
		return
	}
	if a.SessionID != "" {
		h.Set("X-Talon-Session-ID", a.SessionID)
	}
	if a.CorrelationID != "" {
		h.Set("X-Correlation-ID", a.CorrelationID)
	}
}

func (a *Attribution) encode() []byte {
	if a == nil || (a.SessionID == "" && a.CorrelationID == "" && a.Orchestration == nil) {
		return nil
	}
	b, err := json.Marshal(a)
	if err != nil {
		return nil
	}
	return b
}

func decodeAttribution(raw []byte) *Attribution {
	if len(raw) == 0 {
		return nil
	}
	var a Attribution
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil
	}
	return &a
}

// attachAttribution stamps the operation's client-asserted attribution on
// one of its lifecycle records: the session id (joining the record to the
// client's session wherever sessions are projected), the orchestration
// identity, and the client's correlation id as lifecycle metadata. The
// record's own correlation id stays the operation reference, which the
// lifecycle verifier relies on. A verified workload session (the hop)
// takes precedence over a client-asserted one.
func attachAttribution(op *Operation, rec *evidence.Evidence) {
	a := decodeAttribution(op.AttributionJSON)
	if a == nil {
		return
	}
	if rec.SessionID == "" {
		rec.SessionID = a.SessionID
	}
	if a.Orchestration != nil && rec.Orchestration == nil {
		o := *a.Orchestration
		rec.Orchestration = &o
	}
	if rec.ActionLifecycle != nil {
		rec.ActionLifecycle.ClientCorrelationID = a.CorrelationID
	}
}
