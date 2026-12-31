# What Talon Does to Your Request

A technically precise, no-marketing explanation of every step Talon's gateway
performs on an HTTP request. Written for engineers who want to know exactly what
happens to their traffic.

## Request Lifecycle

When you send an HTTP request to `POST /v1/proxy/{provider}/v1/chat/completions`,
Talon runs a 10-step pipeline before returning the response. The request body
is forwarded to the upstream provider unchanged unless a declared rule action
(`redact`, tool stripping) modifies it — and never forwarded at all when a rule
denies it. There is no observe-and-forward posture (#442).

```
Client                         Talon Gateway                    LLM Provider
  │                                  │                               │
  │  POST /v1/proxy/openai/v1/...   │                               │
  │─────────────────────────────────▶│                               │
  │                                  │  1. Route request             │
  │                                  │  2. Resolve agent (<1ms)      │
  │                                  │  3. Rate limit check (<1ms)   │
  │                                  │  4. Extract model + text      │
  │                                  │  5. PII scan input (2-5ms)    │
  │                                  │  6. Classify data tier        │
  │                                  │  7. Policy eval / OPA (1-3ms) │
  │                                  │  8. Tool governance           │
  │                                  │  9. Redact (if enforcing)     │
  │                                  │                               │
  │                                  │  POST /v1/chat/completions    │
  │                                  │──────────────────────────────▶│
  │                                  │                               │
  │                                  │◀──────────────────────────────│
  │                                  │  Response                     │
  │                                  │                               │
  │                                  │  10. Response PII scan        │
  │                                  │  11. Evidence generation      │
  │                                  │  12. Cost tracking            │
  │◀─────────────────────────────────│                               │
  │  Response (byte-identical*)      │                               │
```

*With `response_pii_action: allow` or `warn`, the response body is
byte-identical to what the upstream provider returned (under `warn` a stream
is delivered as it arrives and scanned after delivery). With `redact`, PII in
the response may be replaced; with `block`, the response is withheld — both
hold a stream until the verdict.

## Step-by-Step Breakdown

### Step 1: Route Request

Talon examines the URL path to determine which upstream provider to use.
`/v1/proxy/openai/v1/chat/completions` routes to the OpenAI provider
configured in `talon.config.yaml`. The provider config specifies the upstream
base URL (e.g., `https://api.openai.com`).

- **Bytes read:** URL path only
- **Bytes modified:** None
- **Latency:** <1ms (string match)
- **On failure:** 404 if provider not configured

### Step 2: Resolve Agent

Talon reads the presented agent key (`Authorization: Bearer <key>` or
`x-api-key: <key>`) and matches it against the identity registry — one entry
per `agent.talon.yaml`, each key resolved from the vault at startup. A match
yields the agent identity: its name, derived tenant (`key → agent →
tenant_id`), team, tags, and its one policy override.

There is no source-IP identification and no anonymous fallback. The only
non-key path is the explicit synthetic identity injected in-process by
`--proxy-quickstart`.

- **Bytes read:** `Authorization` / `x-api-key` header
- **Bytes modified:** None
- **Latency:** <1ms (constant-time comparison per registered agent)
- **On failure:** 401 `Invalid or missing agent key` — an unknown or missing
  key is never forwarded.

### Step 3: Rate Limit Check

A token-bucket rate limiter checks both global and per-agent request rates.
Configured via `rate_limits.global_requests_per_min` and
`rate_limits.per_agent_requests_per_min`.

- **Bytes read:** None (uses the agent identity from step 2)
- **Bytes modified:** None
- **Latency:** <1ms
- **On failure:** 429 Too Many Requests (with `Retry-After` header)

### Step 4: Extract Model and Text

The JSON request body is parsed to extract the model name, message content,
and tool call names. This is provider-aware. On the Anthropic format the text is
that of `system` and `messages`; on the OpenAI format it is that of `messages`,
`instructions` and `input`.

Since v1.18.6, on the OpenAI format Talon
also reads lists of texts in `input` (embeddings, moderations), `prompt` and
`suffix` (completions, prompt templates), `system`, `prediction` and `documents`.
On both formats:

- every text in these fields counts, whatever kind of block holds it: a document
  sent as text, its title, a search result, a summary, a refusal. A kind of block
  that Talon does not know is scanned as well;
- the text parts of a message are read as one text, so a value split between two
  of them is found;
- a request with none of the fields, such as a rerank request, is scanned whole.
  Under `redact`, personal data in it refuses the request, because Talon cannot
  know which values may change.

v1.18.5 and earlier read only blocks of the type `text` (`input_text` and
`output_text` on the OpenAI format) and send everything else without a scan.

Not scanned as text:

- file contents, which the attachment scan reads; ids and web addresses;
- other fields of the request, such as the descriptions and schemas of tools,
  `metadata` or `user`.

Text sent as token numbers cannot be scanned. Embeddings accept it in `input`,
completions in `prompt` and Ollama's `/api/generate` in `context`. Under
`pii_action: block` or `redact` such a request gets HTTP 400
`pii_policy_violation` and is not sent; under `warn` and `allow` it is sent
unscanned. LangChain for Python sends OpenAI embeddings this way unless you set
`check_embedding_ctx_length=False`.

What tools were called with and returned, and reasoning that the provider signed
or encrypted, is scanned for the record only
([limitation](../../LIMITATIONS.md#tool-content-in-requests-is-recorded-not-enforced)).

A document sent as text comes under the PII rules, not under the attachment
rules: it is not checked for prompt injection, and `allowed_types` does not apply.

- **Bytes read:** Full request body (JSON parse)
- **Bytes modified:** None (the parsed body is used for scanning, the
  original bytes are forwarded)
- **Latency:** 1-2ms (JSON unmarshal)

Since v1.18.6, a field that rules read
must appear once and be spelled as the provider documents it. JSON leaves open
which of two equal keys counts, and some servers ignore the case of a key, so
`"messages": …, "Messages": …` could show the scan one text and the provider
another. Such a request is refused with HTTP 400 and recorded; nothing is sent.
This covers the text, the attached files and the tools of a request. What a tool
was called with and a tool's parameter schema are not checked: their keys are
the tool's own.

### Step 5: PII Scan (Input)

The extracted text content is scanned for PII using regex-based recognizers
(email, phone, IBAN, credit card, VAT IDs, national IDs across 27 EU member
states). Each match returns a type, sensitivity level (1-3), and byte offset.

- **Bytes read:** Extracted message content
- **Bytes modified:** None at this stage
- **Latency:** 2-5ms (regex matching over message text)
- **Evidence recorded:** PII types found, count, sensitivity tiers

Validation: IBAN (MOD-97 + country-specific length), credit cards (Luhn
algorithm), Dutch BSN (11-test), Polish PESEL (check digit).

The built-in engine's support contract is what is tested. Every recognizer in
`patterns/pii_eu.yaml` has positive and negative tests. IBANs of the countries
in its length table are detected compact or grouped by four (spaces or dashes,
either case); payment cards of the Visa, Mastercard (51–55) and Discover ranges,
16 digits, compact or grouped by four. Redaction replaces the identifier as
written, separators included. Not detected: other card networks and lengths
(American Express, Mastercard 2-series, 19-digit cards), IBANs of countries
outside the length table, identifiers split or obfuscated in other ways, and
person names without a title or a nearby context word. A capitalized two-word
phrase near a context word such as "person" or "name" can be detected as a
name. For anything else configure an external engine
([external scanners](../reference/external-scanners.md)).

### Step 6: Classify Data Tier

Based on PII findings, the request is classified into a data tier (0 = public,
1 = internal, 2 = confidential). The highest-sensitivity PII finding determines
the tier.

- **Bytes read:** PII scan results
- **Bytes modified:** None
- **Latency:** <1ms (max over sensitivity scores)

### Step 7: Policy Evaluation (OPA)

The policy engine (embedded OPA/Rego, no sidecar) evaluates the request against
the agent's **effective policy** — organization baseline → the agent's one
override → provider destination constraints, resolved by a single shared
function (`ResolveEffectivePolicy`). Inputs include: model name, data tier,
estimated cost, daily cost accumulator, allowed models list, destination
provider and region, and the resolved egress rules (Rego inputs use `agent_*`
names).

Checks performed:
- Is the requested model in the agent's effective allowlist? Since v1.18.6: and
  every other model the request names
  ([fallbacks, a tool's model](../reference/configuration-gateway.md#every-model-a-request-names))
- Does the estimated cost exceed the effective per-request/daily/monthly limits?
- Does the data tier exceed the model's allowed tier?
- Is the agent authorized for this provider (`policies.allowed_providers`)?
- May this data tier egress to this destination (provider/region), per the
  configured egress rules? Denials carry the
  `egress_tier_destination_disallowed` or `egress_destination_disallowed`
  machine code, and the outcome is recorded in the `egress_decision` evidence
  section. Because this runs before Step 10, no request bytes leave Talon on
  an egress denial. On `main`, not in v1.18.6 or earlier, a
  [retention limit](../reference/configuration.md#provider-retention-limit)
  is part of the same decision: a provider entry that is declared to keep
  data longer than the limit, or that declares nothing, is refused
  `egress_provider_retention_disallowed` at every tier. The period is what
  the operator declares; Talon does not verify it.

- **Bytes read:** Extracted metadata (model, tier, cost estimate)
- **Bytes modified:** None
- **Latency:** 1-3ms (compiled Rego evaluation, no I/O)
- **On denial:** Returns a provider-native error response (e.g., OpenAI-format
  JSON with appropriate HTTP status) and records the denial in signed evidence.
  The request is never forwarded — there is no observe-and-forward posture
  (#442).

### Step 8: Tool Governance

If the request offers tools to the model, Talon checks them against the
effective allowed/forbidden tool lists (baseline ∪ provider ∪ agent for
forbidden; most-specific list for allowed). Tools matching `forbidden_tools` patterns
(including glob patterns like `admin_*`) are filtered out.

Since v1.18.6, the lists hold for every
tool a request offers, not only for named ones in `tools`:

- a built-in tool that has no name goes by its type (`web_search`,
  `code_interpreter`, `mcp`, `mcp_toolset`); on the OpenAI format the type counts
  beside a name, too;
- `functions`, `web_search_options` (as `web_search`), `mcp_servers`, tools that a
  conversation adds on the way, and the tools of each request in a batch count;
- Qwen's `enable_search` (as `web_search`) and `enable_code_interpreter` (as
  `code_interpreter`) count with any value but `false`. A field by which another
  compatible endpoint switches on its own tool is not judged: switch it off at
  that provider;
- of an MCP server, the tools that the request names count as well. Which others
  the server has, only the provider knows;
- a tool with several names needs all of them permitted, and one with neither name
  nor type is taken out as soon as a tool rule applies.

What refers to a removed tool, such as `tool_choice`, goes with it.

- **Bytes read:** Tool names and types from the parsed request
- **Bytes modified:** Forbidden tools are stripped from the request body
  before forwarding
- **Latency:** <1ms

### Step 9: Redact (when the rule action is `redact`)

If the effective PII action is `redact`, PII found in step 5 is replaced in the
request body before forwarding. Replacement preserves JSON structure. With
`warn` this step is skipped (findings are recorded, the body is untouched);
with `block` the request was already denied in step 7.

- **Bytes read:** Original request body + PII locations
- **Bytes modified:** PII tokens replaced with `[REDACTED:<type>]`
- **Latency:** <1ms

### Step 10: Forward to Upstream

The request is forwarded to the upstream provider URL. Talon creates a new HTTP
connection to the provider (it does not pass through the client's TLS session).

**Non-streaming:** The full response body is read, token usage is extracted
from the JSON `usage` field, and the response is written to the client.

**Streaming (SSE):** Talon detects `text/event-stream`. Delivery depends on the effective response rule: `allow` and `warn` stream as received; `warn` observes after delivery. Preventive `redact` and `block` hold the response until a verdict. See Step 11 for the exact response contract. Token usage is extracted from provider usage events where available. Measure time to first token in your environment.

Headers forwarded to upstream: the client's request headers, except:

- `Authorization` and `X-Api-Key`: replaced with the provider credential from
  the secrets vault (`upstream_auth_mode: client_bearer` forwards the client's
  bearer token instead);
- `X-Request-Id`, `Accept-Encoding` and `Content-Length`: dropped
  (`Content-Length` is recomputed for the possibly redacted body);
- every `X-Talon-*` header (reasoning, session, attribution, orchestration):
  addressed to Talon and never forwarded, so their text never reaches the
  provider.

Provider-specific headers (for example `anthropic-version`, `OpenAI-Beta`,
`OpenAI-Organization`) are forwarded unchanged; `anthropic-version` defaults
to `2023-06-01` for Anthropic-family providers when the client sends none.
A same-provider retry sends the same headers; a fallback provider receives
them with its own credential.

n8n's Custom Endpoint Chat Model sends `x-n8n-workflow-id`,
`x-n8n-workflow-name` (the workflow's name) and `x-n8n-execution-id` by
default. Talon drops these three, in any letter case, and does not record
them; v1.18.3 and earlier forward them. Header values are not scanned for
PII, and context headers other clients add for their own attribution still
reach the provider: turn them off if they can carry personal or confidential
data.

Headers forwarded to client: `Content-Type`, `X-Request-Id`, rate-limit
headers.

`X-Talon-Reasoning` is recorded, never forwarded and never a reason to refuse
the request: personal data the PII scanner detects in it is redacted, the text
is cut to 1 KiB, and only that goes into `agent_reasoning` of the signed
record. If the scanner fails, the record holds
`[content withheld: PII scanner unavailable]` instead of the text. A
reasoning text longer than 8 KiB is not scanned and the record holds
`[content withheld: reasoning longer than 8192 bytes]`. Personal
data the scanner does not detect stays in the recorded text.

- **Latency:** Upstream latency plus policy-dependent processing; preventive response rules buffer streams.

### Step 11: Response PII Scan

For non-streaming responses, the LLM-generated content is extracted from the
response JSON (e.g., `choices[].message.content` for OpenAI) and scanned for
PII using the same recognizers as step 5.

Tool-call arguments the model returns (Chat Completions
`tool_calls[].function.arguments`, Responses `function_call` arguments, Anthropic
`tool_use` input) are scanned like the answer text, non-streaming and in a
buffered stream: `block` withholds the response (HTTP 451), `warn` records,
`redact` redacts their string values and keeps them JSON. Under `redact`, a
response is refused (HTTP 451) rather than redacted when personal data sits in
arguments that are not JSON, or anywhere in a stream that carries tool calls but
no completed frame Talon can rewrite: every Chat Completions or Anthropic stream
with tool calls, and a Responses stream cut before `response.completed`. The
deprecated `message.function_call` and Responses items other than
`function_call` (`custom_tool_call`, `mcp_call`, …) are not read: a response
carrying only those is delivered and recorded `incomplete` / `no_text_content`.

For streaming responses the action decides *when* the scan can run (#476):

| Action | Streaming delivery | Scan | May alter client bytes | Preventive |
|---|---|---|---|---|
| `allow` | immediate | none | no | no |
| `warn` | immediate — every SSE event is flushed to the client as it arrives | after the stream terminates, over a bounded capture (4 MiB of raw SSE) | no | no — **post-delivery observation** |
| `redact` | buffered until the verdict | before release | yes | yes |
| `block` | buffered until the verdict | before release | yes (withheld, HTTP 451) | yes |

Under `warn` the scan is observation: it cannot recall PII the client already
received. The signed record states this (`classification.response_scan` with
`enforcement: post_delivery_observation`), and any gap — capture bound
exceeded, upstream failure, idle abort, client cancel, scanner failure — is
recorded as `status: incomplete` with a reason rather than as a clean scan. A
scanner failure after delivery never turns the already delivered stream into
an error; for `redact`/`block` it stays fail-closed (HTTP 502, nothing of the
buffered stream is released).

- **Bytes read:** Response body content
- **Bytes modified:** Only if `response_pii_action: redact` or `block`
- **Latency:** 2-5ms (non-streaming); `warn` adds nothing to time-to-first-token
  (the scan runs after the last chunk); `redact`/`block` delay the first byte
  until generation completes

### Step 12: Evidence Generation and Cost Tracking

An evidence record is created and signed with HMAC-SHA256. The record includes:

| Field | Source |
|-------|--------|
| `id` | Generated (`req_` + UUID prefix) |
| `correlation_id` | From `X-Request-Id` or generated |
| `timestamp` | `time.Now()` |
| `tenant_id` | Derived from the agent (`key → agent → tenant_id`) |
| `agent_id` | The resolved agent's name |
| `request_source_id` | The resolved agent's name |
| `policy_decision` | Allow/deny + reasons from step 7 |
| `classification.input_tier` | Data tier from step 6 |
| `classification.pii_detected` | PII types from step 5 |
| `classification.output_pii_detected` | PII types from step 11 |
| `execution.model_used` | The model sent to the provider; since v1.18.6, the one that answered when a fallback took over (`execution.original_model` is then the requested one) |
| `execution.cost` | Calculated from token usage |
| `execution.tokens` | Input + output token counts |
| `execution.duration_ms` | End-to-end latency |
| `audit_trail.input_hash` | SHA-256 of request content |
| `audit_trail.output_hash` | SHA-256 of response content |
| `signature` | HMAC-SHA256 over all other fields |

The record is written to SQLite asynchronously (<1-2ms). Cost is added to the
agent's daily/monthly accumulator (in-memory counter, periodically flushed).

## Latency Budget

| Step | Operation | Typical Latency | Notes |
|------|-----------|----------------|-------|
| 1 | Route request | <1ms | String match on URL path |
| 2 | Resolve agent | <1ms | Constant-time registry match |
| 3 | Rate limit check | <1ms | Token bucket |
| 4 | Extract model + text | 1-2ms | JSON unmarshal |
| 5 | PII scan (input) | 2-5ms | Regex over message content |
| 6 | Classify data tier | <1ms | Max over sensitivity scores |
| 7 | Policy evaluation | 1-3ms | Compiled Rego, no I/O |
| 8 | Tool governance | <1ms | List matching |
| 9 | Redact (enforce only) | <1ms | String replacement |
| 10 | Forward | Upstream-dependent | Preventive response rules buffer streams |
| 11 | Response PII scan | Payload/engine-dependent | Non-streaming and applicable streaming rules |
| 12 | Evidence + cost | 1-2ms | Async SQLite write + HMAC |
| **Small non-streaming mock benchmark target** | | **<15ms** | **Not a streaming, concurrency or production SLA** |

## Throughput And Benchmarking

**Micro-benchmarks (reproducible from a clean checkout):** run `make benchmarks` or see
[Reproducible benchmarks](../reference/benchmarks.md) for gateway pipeline overhead,
PII scan latency, and evidence write throughput on your hardware.

**End-to-end load (optional):** use this harness when you need concurrent requests
through a running gateway. Throughput depends on message size, PII pattern density,
and upstream provider latency.

```bash
# 1) Start local proof environment
cd examples/docker-compose
docker compose up -d

# 2) Warm-up
bash ../../scripts/demo-recorder.sh

# 3) Measure request latency/throughput (example with hey)
hey -n 200 -c 20 -m POST \
  -H "Content-Type: application/json" \
  -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hello jan@example.com"}]}' \
  http://localhost:8080/v1/proxy/openai/v1/chat/completions
```

Overhead contributors, in order:

1. PII scanning complexity and input length
2. Policy evaluation breadth (number of active checks)
3. Response-path handling (especially redact/block modes)
4. Evidence write path and storage backend
5. Upstream provider/network latency (usually dominant)

## What Talon Does NOT Do

- **Does not modify request bodies beyond what the declared rules require.**
  With `pii_action: warn` the upstream provider receives exactly what your
  client sent; PII is scanned and logged but not altered. Only `redact` and
  tool stripping change the body, and only `block`/deny withholds it.
- **Does not buffer streaming responses under `allow` or `warn`.** Preventive `redact` and `block` buffer until the verdict, so the first token then arrives only when generation has finished; `warn` cannot recall already delivered bytes. `response_pii_action` inherits `pii_action` when unset ([LIMITATIONS §7](../../LIMITATIONS.md#7-coding-agent-and-orchestration-boundary)).
- **Does not decrypt TLS to the upstream.** Talon terminates the client's
  HTTP connection and creates a new HTTPS connection to the provider. It does
  not act as a TLS-intercepting proxy.
- **Does not put prompt or response content from gateway traffic into evidence.** Evidence
  records contain metadata (model, cost, token counts, PII types, salted value
  digests) but not the text. `log_prompts`, `log_responses` and
  `log_response_preview_chars` in `gateway.organization_policy` are accepted
  and have no effect, with any value. Text is kept in two other places, each
  only when turned on: the semantic cache (`cache.enabled`) keeps response
  text in `cache.db`, and native runs keep prompt text with
  `audit.include_prompts`. The one
  exception in evidence is the optional `X-Talon-Reasoning` request header, stored in the
  evidence record with detected personal data redacted and cut to 1 KiB
  (verbatim up to v1.17.0).
- **Does not phone home.** Talon sends no telemetry, analytics, or usage data
  to Dativo or anywhere else. OpenTelemetry output (`--otel`) goes to stdout
  only.
- **Does not require an internet connection for policy evaluation.** OPA is
  embedded in the binary. Policies are evaluated locally.

## Threat Boundaries

Talon is a control-plane enforcement layer, not a full security perimeter.

- **In scope:** pre-execution policy checks, request/response governance, per-record signed evidence (records are independent; there is no chain).
- **Out of scope:** endpoint compromise, stolen deployment credentials, provider-side data handling controls.
- **Operator controls required:** secure key management, host hardening, least-privilege API keys, retention/access policy for evidence storage.

## Streaming Behavior

SSE (Server-Sent Events) streaming works as follows:

1. Client sends request with `"stream": true`
2. Talon runs steps 1-9 (same as non-streaming)
3. Talon forwards the request to the upstream provider
4. Provider responds with `Content-Type: text/event-stream`
5. Each SSE chunk (`data: {...}\n\n`) is forwarded to the client immediately
   after Talon receives it, with an `http.Flusher.Flush()` call
6. Token usage is extracted from `data:` lines as they arrive (OpenAI includes
   usage in the final chunk; Anthropic uses `message_start`/`message_delta`)
7. After the stream completes (`data: [DONE]`), response PII scanning runs on
   the accumulated content
8. Evidence is generated with the full token counts

The client sees the first token at the same latency as a direct connection to
the provider, minus the ~15ms pipeline overhead on the initial request. This
describes `response_pii_action: warn` (under `allow` step 7 is skipped); under `redact` and `block`
steps 5–7 are replaced by holding the whole stream, scanning it, and releasing
it (redacted) or refusing it only after the scan.

## Source Code

The gateway pipeline implementation lives in these files:

| File | Responsibility |
|------|---------------|
| `internal/gateway/gateway.go` | Main `ServeHTTP` handler — 10-step pipeline |
| `internal/gateway/router.go` | Provider routing from URL path |
| `internal/gateway/identity.go` | Agent identity registry (key → agent) |
| `internal/gateway/resolve.go` | Agent key resolution per request |
| `internal/gateway/effective.go` | Effective policy (baseline → override → provider constraints) |
| `internal/gateway/forward.go` | HTTP forwarding + SSE streaming |
| `internal/gateway/response_pii.go` | Response PII scanning |
| `internal/gateway/request_text.go` | The text of a request, for the PII scan and redaction |
| `internal/gateway/request_fields.go` | Requests that could be read two ways |
| `internal/gateway/request_tools.go` | The tools a request offers, and removing them |
| `internal/gateway/tool_filter.go` | Tool lists: what is allowed or forbidden |
| `internal/gateway/ratelimit.go` | Token-bucket rate limiting |
| `internal/gateway/attachment.go` | Attachment extraction + injection scanning |
| `internal/classifier/patterns.go` | PII regex recognizers (EU pattern set) |
| `internal/classifier/pii.go` | PII analysis + redaction engine |
| `internal/evidence/store.go` | Evidence storage + HMAC signing |
| `internal/evidence/generator.go` | Evidence record creation |
