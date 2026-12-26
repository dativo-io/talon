# Integrating Talon with LangChain and LangGraph

Talon governs AI agent execution with policy enforcement, PII detection, cost
control, and signed evidence records. This guide covers two integration tracks and
shows how to use each from notebooks and standalone applications.

**Status** (mirrors the [integration inventory](../guides/choosing-integration-path.md#integration-inventory)):

| Track | Evidence class | Proof |
|---|---|---|
| LangChain through the gateway (Track 1) | Documented, not tested | No CI job runs LangChain against Talon; the route is the OpenAI-compatible gateway the [existing application guide](../guides/add-talon-to-existing-app.md) tests with the OpenAI Node SDK |
| Graph events API (Track 2, server side) | Tested (source build) | `internal/agent/graphadapter` tests (`go test ./internal/...` in the CI `Test` job); no LangGraph runtime is run |

**Boundary and bypass:** Talon governs the LLM calls sent to `/v1/proxy` with a use-case key, and decides graph events the runtime chooses to send. Talon does not run your tools or your graph: a tool or LLM call your code makes without going through Talon, or an event it does not report, is not governed, and the runtime must itself honour a deny decision. Graph events are evaluated under the default policy file only ([LIMITATIONS §8](../../LIMITATIONS.md#8-fleet-boundaries-267--multi-agent-runtime-shipped-these-edges-remain)).

---

## Architecture Overview

```
┌──────────────────┐     ┌───────────────────────────────────────┐
│  Your Agent Code │     │           Talon Server                │
│                  │     │                                       │
│  LangChain ──────┼──→──┤  /v1/proxy/openai   (Gateway Proxy)  │
│  (stateless)     │     │     ↓ PII scan → Policy → Route →    │
│                  │     │       Evidence → Forward to LLM       │
│  LangGraph ──────┼──→──┤                                       │
│  (stateful)      │     │  /v1/graph/events   (Graph Events)   │
│                  │     │     ↓ Policy → Evidence → Decision    │
│  OpenAI SDK ─────┼──→──┤                                       │
│  MCP clients ────┼──→──┤  /mcp               (MCP tools/call) │
└──────────────────┘     └───────────────────────────────────────┘
```

---

## Track 1: LangChain Stateless — Gateway Proxy

The simplest integration. Point LangChain's `base_url` at Talon's
OpenAI-compatible proxy. No SDK, no code changes beyond the URL.

### What Talon handles automatically

- PII detection and optional redaction on input and output
- Policy evaluation (cost limits, rate limits, time restrictions)
- Model routing with EU sovereignty enforcement
- Cost tracking per tenant/agent
- An HMAC-signed evidence record for each authenticated request, verifiable on its own (records are not chained); see [Expected evidence output](#expected-evidence-output) for the exceptions

### Notebook usage (Jupyter / Colab)

```python
# Cell 1: Install
# !pip install langchain-openai

# Cell 2: Configure and call
import os
from langchain_openai import ChatOpenAI

llm = ChatOpenAI(
    model="gpt-4o-mini",
    temperature=0,
    base_url="http://localhost:8080/v1/proxy/openai/v1",  # trailing /v1 required
    api_key=os.environ.get("TALON_AGENT_KEY", "your-use-case-key"),
    default_headers={
        "X-Talon-Session-ID": "notebook-session-1",
    },
)

response = llm.invoke("Summarize EU AI Act requirements for SMBs.")
print(response.content)
```

### Standalone application usage

```python
import os
from langchain_openai import ChatOpenAI

llm = ChatOpenAI(
    model="gpt-4o-mini",
    temperature=0,
    base_url=os.environ["TALON_URL"] + "/v1/proxy/openai/v1",  # trailing /v1 required
    api_key=os.environ["TALON_AGENT_KEY"],
    default_headers={
        "X-Talon-Session-ID": "worker-session-1",
        "X-Talon-Reasoning": "batch-summarization",
    },
)

response = llm.invoke("What are the key DORA requirements?")
print(response.content)
```

The trailing `/v1` is required: the client appends `chat/completions`, and Talon
routes `/v1/proxy/openai/v1/chat/completions` (and `/v1/responses`) to the
provider. Without it every request fails.

Talon reads the `X-Talon-*` headers and does not forward them to the provider.
`X-Talon-Reasoning` becomes `agent_reasoning` in the evidence record with the
personal data the PII scanner detects redacted, cut to 1 KiB; it never blocks
the request. See [what Talon does to your request](../explanation/what-talon-does-to-your-request.md#step-10-forward-to-upstream).

### Expected evidence output

A request that passes authentication normally produces one evidence record, like this one. The exceptions:

- a request with a missing or unknown key is refused with `401` before any evidence is written;
- with a [provider fallback chain](../reference/configuration.md#provider-fallback-chains-error-driven-failover), each failed provider attempt is its own signed record, and the request's final record carries the fallback decision with links to them;
- a retry by your code is a new request with its own record; `X-Talon-Retry-Attempt` is recorded on it.

A typical record:

```json
{
  "id": "req_abc123",
  "correlation_id": "gw_xyz789",
  "session_id": "notebook-session-1",
  "tenant_id": "default",
  "invocation_type": "gateway",
  "policy_decision": {"allowed": true, "action": "allow"},
  "execution": {
    "model_used": "gpt-4o-mini",
    "cost": 0.0003,
    "duration_ms": 1200
  },
  "classification": {"input_tier": 0, "pii_detected": []}
}
```

### Failure behavior

Errors come in the OpenAI error envelope with a stable machine code in
`error.type` and `error.code` ([error contract](../reference/error-contract.md)):

- **Budget cap reached**: HTTP 403 `budget_exceeded` (decided on an estimate before dispatch; the provider is not called)
- **Model not allowed**: HTTP 403 `model_not_allowed`
- **PII blocked in the request**: HTTP 400 `pii_policy_violation`
- **Response withheld for PII** (`response_pii_action: block`): HTTP 451 `pii_policy_violation`
- **Rate limited**: HTTP 429 `rate_limited` (retriable; back off)

---

## Track 2: LangGraph Stateful — Graph Events API

For multi-step agents that need per-step governance, retry control,
and graph-level evidence lineage.

### Authentication

Who may call `/v1/graph/events` depends on how Talon is served
([key scopes](../reference/authentication-and-key-scopes.md)):

- **Native-only `talon serve`** (no `--gateway`): the use-case key, as
  `Authorization: Bearer <use-case-key>`. With no keys configured at all,
  every call is refused with 401; in v1.18.5 and earlier the endpoint is
  open then.
- **`talon serve --gateway`**: the **admin key** only, strictly. A use-case
  key is refused, and without a configured `TALON_ADMIN_KEY` every call is
  refused with 401. Graph events run the agent's own policy without the
  organization policy, which is why they need operator authority there.

**Least privilege.** The admin key is the operator's credential: do not put it
in an application or a notebook. When Talon runs with `--gateway`, govern the
application's model calls through Track 1 with its use-case key, and do not
send graph events from the workload. Use graph events from an application only
against a native-only `talon serve`, with the use-case key. Every example below
assumes that native-only setup.

Do not send `tenant_id` in the event body when auth is enabled; Talon binds
tenant identity from the bearer key and rejects mismatches.

The Python SDK handles this automatically when you pass `agent_key`:

```python
# Native-only `talon serve` (no --gateway): the use-case key works here.
# Under `talon serve --gateway` this endpoint needs the admin key: see Authentication.
talon = TalonClient("http://localhost:8080", agent_key="your-use-case-key")
# All requests include: Authorization: Bearer your-use-case-key
```

For raw HTTP calls (curl, requests):

```bash
# Native-only `talon serve` (no --gateway): the use-case key.
# Under --gateway this returns 401 for a use-case key (admin key only).
curl -X POST http://localhost:8080/v1/graph/events \
  -H "Authorization: Bearer your-use-case-key" \
  -H "Content-Type: application/json" \
  -d '{"type": "run_start", "graph_run_id": "gr_001", ...}'
```

### Setup

```python
# !pip install langgraph langchain-openai requests

# Copy talon_sdk.py from examples/langchain-integration/
from talon_sdk import TalonClient

# Native-only `talon serve` (no --gateway): the use-case key works here.
# Under `talon serve --gateway` this endpoint needs the admin key: see Authentication.
talon = TalonClient(
    base_url="http://localhost:8080",
    agent_key="your-use-case-key",
)
```

### Event lifecycle

```
run_start ──→ step_start ──→ [tool_call] ──→ step_end ──→ ... ──→ run_end
                                   │
                                   └──→ [retry] (on failure)
```

Use one `session_id` per graph workflow and send it on every event. This is
strongly recommended for evidence continuity (`session_id` joins, exports, and
`/api/v1/events` timeline correlation).

Each event returns a Decision:

```json
{
  "action": "allow",
  "allowed": true,
  "reasons": [],
  "evidence_id": "ev_abc123"
}
```

Currently emitted actions: `allow`, `deny`. The following actions are
reserved for Phase 2 and not yet emitted by the adapter: `abort`,
`override_model`, `mutate_args`, `require_review`, `retry`.

The `evidence_id` field is populated when the evidence store is configured,
linking the decision to its audit record.

### Notebook usage (Jupyter / Colab)

```python
import time
from talon_sdk import TalonClient
from langchain_openai import ChatOpenAI
from langgraph.graph import StateGraph, END
from typing import TypedDict

# Native-only `talon serve` (no --gateway): the use-case key works here.
# Under `talon serve --gateway` this endpoint needs the admin key: see Authentication.
talon = TalonClient("http://localhost:8080", agent_key="your-use-case-key")
session_id = "sess_notebook_graph_001"
run_id = talon.new_run_id()

class State(TypedDict):
    query: str
    result: str

def search(state: State) -> State:
    step_index = 0
    talon.step_start(run_id, "agent", step_index, "search", node_type="tool", session_id=session_id)
    dec = talon.tool_call(run_id, "agent", step_index, "web_search", {"query": state["query"]}, session_id=session_id)
    if not dec["allowed"]:
        raise RuntimeError(f"Denied: {dec['reasons']}")
    talon.step_end(run_id, "agent", step_index, status="completed", session_id=session_id)
    return {**state, "result": f"Found: {state['query']}"}

def answer(state: State) -> State:
    step_index = 1
    talon.step_start(run_id, "agent", step_index, "answer", node_type="llm", model="gpt-4o-mini", session_id=session_id)
    llm = ChatOpenAI(model="gpt-4o-mini")
    resp = llm.invoke(f"Answer from: {state['result']}")
    talon.step_end(run_id, "agent", step_index, cost=0.001, session_id=session_id)
    return {**state, "result": resp.content}

graph = StateGraph(State)
graph.add_node("search", search)
graph.add_node("answer", answer)
graph.set_entry_point("search")
graph.add_edge("search", "answer")
graph.add_edge("answer", END)
app = graph.compile()

# Governed execution
talon.run_start(run_id, "agent", framework="langgraph", node_count=2, session_id=session_id)
result = app.invoke({"query": "EU compliance 2026"})
talon.run_end(run_id, "agent", total_cost=0.001, session_id=session_id)
print(result["result"])
```

### Standalone application usage

```python
import os
import time
from talon_sdk import TalonClient

# Native-only `talon serve` (no --gateway): the use-case key works here.
# Under `talon serve --gateway` this endpoint needs the admin key: see Authentication.
talon = TalonClient(
    base_url=os.environ["TALON_URL"],
    agent_key=os.environ["TALON_AGENT_KEY"],  # the use-case key, never the admin key
)

def governed_pipeline(query: str):
    run_id = talon.new_run_id()
    session_id = f"sess_pipeline_{int(time.time())}"

    dec = talon.run_start(run_id, "pipeline-agent", framework="langgraph",
                          node_count=3, planned_steps=["fetch", "process", "store"],
                          session_id=session_id)
    if not dec["allowed"]:
        return {"error": dec["reasons"]}

    total_cost = 0.0
    start = time.time()

    for i, step_name in enumerate(["fetch", "process", "store"]):
        dec = talon.step_start(run_id, "pipeline-agent", i, step_name, session_id=session_id)
        if not dec["allowed"]:
            talon.run_end(run_id, "pipeline-agent", status="aborted", session_id=session_id)
            return {"error": f"Step {step_name} denied"}

        # ... execute step logic ...
        step_cost = 0.001
        total_cost += step_cost
        talon.step_end(run_id, "pipeline-agent", i, cost=step_cost, session_id=session_id)

    duration_ms = int((time.time() - start) * 1000)
    talon.run_end(run_id, "pipeline-agent", total_cost=total_cost, duration_ms=duration_ms,
                  session_id=session_id)
    return {"status": "completed", "run_id": run_id}

if __name__ == "__main__":
    result = governed_pipeline("Process Q1 compliance data")
    print(result)
```

### Expected evidence output

Graph events produce both step-level and run-level evidence:

```json
{
  "id": "req_run123",
  "correlation_id": "gr_abc12345678",
  "graph_run_id": "gr_abc12345678",
  "invocation_type": "graph_run",
  "execution": {
    "cost": 0.003,
    "duration_ms": 4500,
    "tools_called": ["web_search"]
  }
}
```

Step evidence is linked by `correlation_id` = `graph_run_id`:

```json
{
  "id": "step_xyz456",
  "correlation_id": "gr_abc12345678",
  "step_index": 0,
  "type": "tool_call",
  "tool_name": "web_search",
  "status": "completed"
}
```

### Failure and deny behavior

- **Step denied**: Decision has `{"allowed": false, "action": "deny", "reasons": [...]}`
- **Retry limit exceeded**: Decision has `{"allowed": false, "reasons": ["retry_count 4 exceeds max_retries_per_node 3"]}`
- **Budget exceeded mid-run**: Decision has `{"allowed": false, "reasons": ["cost_so_far 5.0001 exceeds max_cost_per_run 5.0000"]}`
- **Tool-call limit exceeded**: Decision has `{"allowed": false, "reasons": ["tool_calls_so_far 11 exceeds max_tool_calls_per_run 10"]}`
- **Tool blocked**: Tool-specific deny from OPA tool_access policy

The external runtime **must** respect deny/abort decisions and stop execution.

---

## Other Supported Patterns

### OpenAI SDK (Python)

```python
from openai import OpenAI

client = OpenAI(
    base_url="http://localhost:8080/v1/proxy/openai/v1",  # trailing /v1 required
    api_key="your-use-case-key",
)
resp = client.chat.completions.create(
    model="gpt-4o-mini",
    messages=[{"role": "user", "content": "Hello"}],
)
```

### MCP Tool Invocation

```bash
curl -X POST http://localhost:8080/mcp \
  -H "Authorization: Bearer your-use-case-key" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -H "MCP-Protocol-Version: 2026-07-28" \
  -H "Mcp-Method: tools/call" \
  -H "Mcp-Name: web_search" \
  -d '{
    "jsonrpc": "2.0",
    "method": "tools/call",
    "params": {
      "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": {}},
      "name": "web_search", "arguments": {"query": "test"}},
    "id": 1
  }'
```

Talon speaks MCP `2026-07-28` only: no `initialize` handshake, no MCP
session; every request carries the protocol headers and `params._meta`.

### When to use which pattern

| Scenario | Pattern | Why |
|----------|---------|-----|
| Single LLM call | Gateway proxy | Zero friction, automatic governance |
| LangChain chain | Gateway proxy | Each LLM call governed individually |
| LangGraph graph | Graph events | Step-level control, lineage, retry governance |
| Custom multi-step agent | Graph events | Talon returns an allow or deny decision for each reported event; your runtime must honour it, and unreported steps are not governed |
| MCP tool execution | Governed MCP endpoint (`POST /mcp`) | Each `tools/call` is an Action Gateway operation: a consequential tool is prepared and executed at most once with `talon_execute_operation`; a trusted read-only tool runs in one call ([governed MCP tools](../guides/mcp-governed-tools.md)) |
| Quick PoC / demo | Gateway proxy | Fastest to set up |
| Step-level records for an EU AI Act review | Graph events | Per-step decisions as supporting evidence (not a compliance determination) |

---

## Configuration

### `agent.talon.yaml` policy for graph-governed agents

```yaml
agent:
  name: my-graph-agent
  model_tier: 1
  key:
    secret_name: my-graph-agent-talon-key

policies:
  cost_limits:
    per_request: 2.0
    daily: 50.0
    monthly: 500.0
  resource_limits:
    max_iterations: 20       # max graph steps
    max_tool_calls_per_run: 10
    max_cost_per_run: 5.0    # abort if cost exceeds
    max_retries_per_node: 3  # retry governance
  rate_limits:
    requests_per_minute: 60

capabilities:
  allowed_tools:
    - web_search
    - calculator
    - sql_database_query

compliance:
  frameworks: [gdpr, eu-ai-act]
  human_oversight: on-demand
```

### Authentication settings

The workload authenticates with the use-case key bound in `agent.talon.yaml`
(`agent.key.secret_name`). Create it in the vault from your own shell:

```bash
export TALON_AGENT_KEY="$(openssl rand -hex 24)"
printf '%s' "$TALON_AGENT_KEY" | talon secrets set my-graph-agent-talon-key
```

The admin key (`TALON_ADMIN_KEY`) is the operator's: it belongs in the Talon
server's environment, not in the application. Graph events accept the
use-case key only on a native-only `talon serve`; under `--gateway` they need
the admin key (see [Authentication](#authentication)).
