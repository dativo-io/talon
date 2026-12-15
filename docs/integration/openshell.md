# NVIDIA OpenShell — composing Talon with external agent containment

**Status:** reference integration (#482/#457). The model request side, the opt-in response side (`response_governance`) and the sandbox → Action Gateway hop are fixture-tested in every CI run and driven against the released OpenShell runtime by the `OpenShell Live` workflow, whose latest run is the source of truth (a red run means the composition is broken, not that it was skipped). WebSocket governance is not supported. Architecture context: the DELEGATE example of [ADR-004](../contributor/adr/ADR-004-modular-control-plane-and-runtime-boundaries.md) and [Control-plane boundaries](../reference/control-plane-boundaries.md). Lanes, cases and test history: [OpenShell validation record](openshell-validation.md).

## Why use it

OpenShell contains the agent runtime: filesystem, process, syscall and network sandboxing, and endpoint-bound provider credentials. Talon applies company policy to the model traffic OpenShell admits, decides what may reach a provider and in what form, and writes signed, verifiable evidence. With the optional hop, a sandboxed agent can also request consequential actions through Talon's Action Gateway without holding any Talon secret.

Neither product replaces the other, and neither requires the other: Talon keeps governing ordinary apps, MCP clients, external workflows and coding agents that never run in a sandbox.

## Supported versions and execution paths

The [integration inventory](../guides/choosing-integration-path.md#integration-inventory) is the compatibility table of record; this mirrors its OpenShell rows.

| Path | Versions | Evidence class |
|---|---|---|
| Model requests at `HTTP_REQUEST / PRE_CREDENTIALS`, response governance at `HTTP_RESPONSE / PRE_RETURN`, sandbox → Action Gateway hop | OpenShell v0.1.3 (validated baseline); v0.1.4 pinned, experimental until a live run passes | Real client execution (published artifact: the v0.1.3 showcase; source build: the live cases) |
| Claude Code inside OpenShell (delegated Anthropic path) | Claude Code 2.1.319, OpenShell v0.1.3 | Real client execution (source build) |
| Fixture contract smoke (`make test-openshell-smoke`) | pinned v0.1.3 contract replayed | Wire-protocol fixture; not evidence for a runtime version |

Talon pins the middleware proto under `internal/openshell/proto/v0.1.3/` (upstream paths and sha256 in `PROVENANCE.md`). v0.1.4's proto differs by one comment. Newer releases are never assumed compatible: the harness refuses unpinned versions, and a new release needs a pin, a live run and a documentation update.

<a id="topology"></a><a id="who-owns-what"></a><a id="protocol-negotiation-and-manifest-extension-protocol-10"></a>

## What Talon enforces

Talon is registered with OpenShell as a **supervisor middleware**, OpenShell's extension point for inspecting and transforming admitted HTTP traffic:

```text
agent process in sandbox
  → OpenShell network policy          (OpenShell: default deny, binary + host + port + L7 rules)
  → Talon  EvaluateHttpRequest        (Talon: identity, policy, PII, budget, tool governance → ALLOW/transform/DENY)
  → OpenShell credential injection    (OpenShell: placeholder → real provider key, endpoint-bound)
  → provider
```

This is **DELEGATE** (#424): Talon decides, OpenShell's pre-execution hook enforces. Under OpenShell's documented v0.1.3 contract a middleware DENY always blocks, an unavailable middleware blocks by default (`on_error: fail_closed`), and the request-phase middleware runs **before** credential injection and never sees the credential. Talon does **not** dispatch, retry or fall back on this path.

| Concern | Owner | How |
|---|---|---|
| Company/use-case policy for model traffic (models, providers, PII, budgets, tools, egress tiers) | **Talon** | the same pre-dispatch decision `/v1/proxy` uses |
| Network admission, binary pinning, filesystem/process/syscall containment | **OpenShell** | its own policy; Talon does not mirror or compile it |
| Provider credential | **OpenShell** | injected after Talon answers; Talon evidence records `upstream_auth_mode: external_runtime` |
| Sandbox identity | **OpenShell issues, Talon verifies** | gateway-signed extension JWT, subject bound to one use case |
| Provider attempt lifecycle (timeout, retry, fallback) | **OpenShell + the agent's SDK** | each SDK retry is a fresh Talon decision; Talon's `retry`/`fallback` settings are inert here |
| Signed evidence | **Talon** | one record per decision with `workload_identity` and `enforcement` |
| Containment facts OpenShell enforced alone | **OpenShell enforces, Talon imports** | `talon audit import-external`, labelled `external_asserted` |

No rule is mirrored between OpenShell policy and Talon YAML. At startup Talon negotiates extension protocol 1.0 at `Describe` and fails closed on an incompatible peer, so the gateway refuses to start; its manifest advertises `HTTP_RESPONSE / PRE_RETURN` only when `response_governance` is on, and never `WEBSOCKET_MESSAGE`.

### Identity and binding (#457)

OpenShell's supervisor presents a short-lived gateway-signed JWT (`typ: openshell-ext+jwt`, EdDSA, `iss: openshell-gateway:<gateway_id>`, `sub: spiffe://openshell/sandbox/<sandbox_id>`). Talon verifies signature, type, issuer, audience, lifetime, `caller_kind` and the sandbox id against the request, then resolves the subject to **one** use case through the agent file:

```yaml
# agent.talon.yaml
agent:
  name: sandboxed-support
  key: { secret_name: sandboxed-support-talon-key }   # still required for gateway-loaded agents
  workload_identity:
    bindings:
      - runtime: openshell
        subject: "spiffe://openshell/sandbox/<sandbox_id>"
```

An invalid token is `workload_identity_required` and an unbound subject `workload_identity_unbound`, both with zero dispatch. Display names, middleware `config` and request headers never select a use case, and the raw token is never persisted. Each new sandbox needs a binding line; bindings ride the agent reload without a restart.

### Action Gateway through the hop (#457/#482 — the sandbox holds no Talon secret)

A sandboxed agent that must request a **consequential action** (`POST /v1/action-operations`, see [Action Gateway](../reference/action-gateway.md)) reaches Talon's HTTP API through the same OpenShell egress and the same `talon` middleware. The sandbox never holds an agent key or any Talon credential:

1. Sandboxes dial Talon under a host listed in `gateway.openshell.self_destination.hosts`, with the `talon` middleware attached to it.
2. Talon verifies the gateway-signed token, binds the use case, and passes only `POST /v1/action-operations`, `GET /v1/action-operations/{id}`, `POST /v1/action-operations/{id}/attempts` and `GET /v1/approvals/{id}`. Everything else, above all the reviewer route and the model proxy, is `self_destination_path_not_governed`.
3. Talon **overwrites** `X-Talon-Workload-Assertion` with a Talon-signed (key derived from `TALON_SECRETS_KEY`), short-lived (`assertion_ttl`, default 60 s) statement **bound to the exact method, path and body digest**.
4. Talon's ingress verifies the assertion, re-resolves the binding and establishes the operation with `identity_source: workload_asserted`. A forged, tampered or expired assertion is `401 workload_identity_invalid` with no state created.
5. The Action Gateway contract is unchanged: one dispatch on ALLOW, none on DENY, a **human reviewer** outside the sandbox for REQUIRE_APPROVAL, and replay returns the existing operation.

Lifecycle records are `talon_enforced` with the sandbox as `enforcement.runtime` and carry the sandbox's `X-Talon-Session-ID`, so `talon audit export` joins model decisions and actions of one session.

### Response governance (opt-in)

Without `response_governance`, Talon never sees the provider response: cost is the pre-request estimate and response PII controls apply only to `/v1/proxy`. With it (recommended), Talon implements `HTTP_RESPONSE / PRE_RETURN`:

- **Cost settlement.** The decision books no cost (`awaiting_settlement`); the response adds a `gateway_response` record under the same `correlation_id` with observed usage. A response missing after `settlement_timeout` settles at the estimate as `status: unknown`. Pending obligations survive a restart in a ledger in the evidence database; when it is full, new requests are refused (`settlement_capacity_exhausted`).
- **Response PII.** `block` and `redact` are **preventive**: a JSON body is held whole. OpenShell v0.1.3 offers no whole body for SSE, so Talon inspects a stream **unit by unit** and withholds everything from the first unit carrying PII (`preventive_per_unit`; `redact` means withhold). A value split across two events is caught only after its first part was released. `warn` observes after delivery.
- **Fail closed.** A preventive policy blocks compressed, oversized (`max_capture_bytes`) and uninspectable bodies and scanner failures. Provider error bodies are scanned too. Blocking cannot undo the provider call.

Full settlement and stream-inspection semantics: [validation record](openshell-validation.md#response-governance-settlement-and-stream-inspection-detail).

### Evidence and provenance (#146)

Every delegated decision writes one signed record (`invocation_type: gateway`):

```json
"upstream_auth_mode": "external_runtime",
"gateway_annotations": ["delegated_dispatch"],
"workload_identity": {"status":"verified","runtime":"openshell","auth_method":"jwt_eddsa","issuer":"openshell-gateway:gw-1","subject":"spiffe://openshell/sandbox/sb-42","principal_id":"…","audience":"…","binding":"agent_config","verified_at":"…"},
"enforcement": {"mechanism":"delegate","boundary":"external_runtime","decision_authority":"talon","provenance":"delegated_expected","decision_returned_via":"openshell_middleware",
                "runtime":{"type":"openshell","id":"openshell-gateway:gw-1","policy_ref":"<openshell network_middlewares entry>","reference":"<sandbox_id>","request_id":"<openshell request id>"}}
```

`decision_authority: talon` with `provenance: delegated_expected` proves that Talon decided and returned the verdict through the middleware; enforcement by OpenShell's hook is **expected**, **not observed**. Action records of the hop are `talon_enforced`: Talon dispatches the action itself.

`talon audit import-external --runtime openshell --file <ocsf.jsonl>` imports OpenShell-only containment denials as `external_asserted` records with `receipt.verified: false`: unsigned statements, never Talon observations.

<a id="bypass-model--stated-honestly"></a>

## What stays outside the enforcement boundary

- **Agent → provider directly, skipping Talon.** Prevented by **OpenShell**, not Talon: the provider host is admitted only with the Talon middleware bound to it, and every other destination is default-denied. If the OpenShell policy admits the provider host without binding Talon, traffic flows ungoverned and Talon has no record — an OpenShell policy error Talon cannot detect.
- **Agent → Talon's gRPC endpoint directly.** Needs a gateway-signed supervisor token, which a workload never holds.
- **Agent → Talon's Action Gateway, skipping the hop.** Needs a valid workload assertion, which only the hop mints; inside a real sandbox every egress passes the supervisor.
- **Agent → reviewer route.** Unreachable through the hop whatever credential the sandbox holds.
- **Host compromise.** The assertion key derives from Talon's root secret; whoever holds it can forge any Talon state. Talon does not claim kernel isolation, filesystem containment, or resistance to a compromised OpenShell gateway, which could mint tokens for any sandbox.
- **Local effects.** Files, processes and connections inside the sandbox are OpenShell's to contain; Talon sees them only as imported assertions.
- **WebSocket traffic.** The upstream binding exists; Talon does not implement it.

<a id="configuration"></a>

## Credentials and configuration

| Credential | Held by | Authorizes | Lives in |
|---|---|---|---|
| Provider API key | OpenShell | the provider call, after Talon's decision | OpenShell's provider store; never Talon's vault |
| Gateway-signed extension JWT | OpenShell supervisor | one sandbox's requests to Talon's middleware | minted per sandbox by the gateway; verified against its JWKS |
| Workload hop assertion | minted by Talon at the hop | one exact Action Gateway request | the forwarded request header, for at most `assertion_ttl` |
| Reviewer credential | a human approver | approval decisions | outside the sandbox (`talon approver add`) |
| `TALON_SECRETS_KEY` | Talon host | vault and assertion key derivation (≥ 32 bytes; identical on every Talon instance that verifies assertions) | Talon's environment |

```yaml
# talon.config.yaml
gateway:
  enabled: true
  providers:
    openai:
      enabled: true
      secret_name: "openai-api-key"        # used by /v1/proxy only; never read on the delegated path
      base_url: "https://api.openai.com"   # the HOST is how a delegated request maps to this provider
  openshell:
    enabled: true
    listen: "0.0.0.0:50051"                # must be reachable from the OpenShell gateway AND every sandbox supervisor
    tls:
      cert_file: /etc/talon/openshell-middleware.pem
      key_file:  /etc/talon/openshell-middleware-key.pem
    identity:
      issuer:   "openshell-gateway:<gateway_id>"           # exact iss claim
      audience: "urn:openshell:extension:middleware:talon"  # exact registration audience
      jwks_url: "https://<openshell-gateway>/.well-known/jwks.json"   # or jwks_file: for a static copy
    middleware_name: talon        # must equal the gateway.toml registration name
    max_payload_bytes: 4194304    # ≤ OpenShell's 4 MiB ceiling
    request_timeout: 10s          # advertised in the manifest; OpenShell accepts 10ms–30s
    self_destination:             # optional: sandboxes reach Talon's OWN Action Gateway here
      hosts: ["talon.corp.example"]            # or "host:port" when a provider shares the hostname
      assertion_ttl: 60s                       # workload assertion lifetime, 5s–5m
    response_governance:          # recommended: HTTP_RESPONSE / PRE_RETURN (actual usage, cost settlement, response PII)
      enabled: true
      settlement_timeout: 5m                   # unobserved responses settle with the estimate after this (30s–1h)
      max_capture_bytes: 1048576               # response body bound Talon holds/observes (≤ max_payload_bytes)
      max_pending: 10000                       # settlement ledger bound; new requests are refused beyond it (100–1000000)
      ledger_retention: 720h                   # settled ledger rows are pruned after this (24h–8760h); pending ones never
```

Field reference: [`gateway.openshell`](../reference/configuration.md#openshell-delegated-boundary-gatewayopenshell). A destination host with no matching enabled provider `base_url` and no `self_destination` entry is denied with `destination_not_governed`. A `self_destination` entry on a provider's hostname must carry Talon's own port. `response_governance` changes the manifest, so restart the OpenShell gateway after enabling it; a Talon outage then blocks responses as well as requests. `allow_insecure_transport: true` serves plaintext h2c for local fixtures only.

The OpenShell side, as the live lane uses it (operator values in angle brackets):

```toml
# gateway.toml (OpenShell)
[openshell]
version = 2
[openshell.gateway.gateway_jwt]           # the gateway mints extension tokens with this key
signing_key_path = "<dir>/signing.pem"
public_key_path  = "<dir>/public.pem"
kid_path         = "<dir>/kid"
gateway_id       = "<gateway_id>"          # Talon's identity.issuer is "openshell-gateway:<gateway_id>"
[[openshell.supervisor.middleware]]
name = "talon"                             # policies attach by this name; restart the gateway after changing it
grpc_endpoint = "https://<host>:50051"      # reachable from the gateway AND every sandbox supervisor
tls_ca_cert_path = "<dir>/ca.pem"                # the CA that signed Talon's tls.cert_file; a self-signed leaf is NOT accepted as a trust anchor
audience = "urn:openshell:extension:middleware:talon"
max_payload_bytes = 1048576                # ≤ Talon's gateway.openshell.max_payload_bytes
timeout = "10s"                            # ≥ Talon's request_timeout; 10ms–30s
```

```yaml
# sandbox policy (OpenShell)
version: 1
network_middlewares:
  talon-governance:
    middleware: talon
    order: 10
    on_error: fail_closed
    endpoints: { include: ["<provider host>"] }
network_policies:
  provider:
    endpoints:
      - { host: "<provider host>", port: 443, protocol: rest, access: read-write, enforcement: enforce }
    binaries: [{ path: /usr/bin/curl }]
  talon-action-gateway:                  # Talon's own API, selected by the same middleware entry (by host)
    endpoints:
      - { host: "<talon host>", port: <talon http port>, protocol: rest, access: read-write, enforcement: enforce }
    binaries: [{ path: /usr/bin/curl }]
```

<a id="operator-runbook"></a><a id="customer-showcase-canonical-runner"></a><a id="reference-agents"></a>

## How to connect

`TALON_OPENSHELL_KEEP=1 make test-openshell-live` on a Linux host with Docker ≥ 28 generates a complete worked example of every step below and keeps it in its work dir; none of its keys or certificates is for production.

1. **Talon TLS identity.** Issue a server certificate for the middleware listener from an operator CA (serverAuth EKU, SANs for every address the gateway and supervisors dial). Give OpenShell the **CA** as `tls_ca_cert_path`; a self-signed leaf is refused.
2. **Trust anchors.** Set `identity.issuer` to `openshell-gateway:<gateway_id>`, `identity.audience` to the registration audience, and `identity.jwks_url` to the gateway's `/.well-known/jwks.json` (or a static `jwks_file`).
3. **Use cases.** Bind each sandbox id in its agent file (`agent.workload_identity.bindings`). For actions, declare the trusted catalog (`actions.definitions`), approval rules (`policies.approvals`) and `capabilities.forbidden_tools`.
4. **Action Gateway hop.** Set `self_destination.hosts` to the host (or `host:port`) under which sandboxes dial Talon's HTTP API.
5. **Response governance.** Set `response_governance.enabled: true`.
6. **Reviewers.** `talon approver add --name <who> --tenant <t> --groups <group>`; keep the credential outside the sandbox. Decisions are `POST /v1/approvals/{id}/decisions` from the operator network.
7. **Provider.** Register the provider and its credential in OpenShell. Its hostname must match the `base_url` host of the Talon provider.
8. **Register.** Add the `[[openshell.supervisor.middleware]]` entry and restart the gateway; it refuses to start when `Describe` fails (unreachable, wrong CA, protocol or audience mismatch).
9. **Sandbox policy.** Admit the provider host and Talon's host:port, attach the `talon` middleware to both with `on_error: fail_closed`, and do **not** admit the protected action targets: the sandbox reaches them only through Talon.

`examples/openshell/showcase/demo.sh` runs the full customer scenario, and `talon openshell prepare` writes its configuration overlay, including a price entry for the sandbox-facing provider ([showcase README](../../examples/openshell/showcase/README.md)). Reference agents that hold no credential: `examples/openshell/sandbox-agent.sh` and the SDK agent in `examples/openshell/agent/` ([README](../../examples/openshell/agent/README.md)).

<a id="real-claude-code-lane-528--delegated-anthropic-path-c01c03-producer-conformance"></a>

### Claude Code inside OpenShell

When Claude Code runs in a sandbox, the sandbox holds no Talon key and no provider key: `ANTHROPIC_API_KEY` is OpenShell's placeholder, and `ANTHROPIC_BASE_URL` names the provider endpoint the sandbox policy admits with the `talon` middleware bound, never Talon's `/v1/proxy`. Talon maps the delegated request to its `anthropic` provider by destination hostname. The [direct Claude Code recipe](../guides/claude-code-integration.md) does not apply here. Tool governance still applies: a use case that declares no tools has the tools Claude Code offers removed (`tool_governance.tools_filtered`).

The pinned client (2.1.319) is driven by the `claude-code` lane (`make test-openshell-live-claude-code`): streamed Anthropic requests, request PII redaction, a blocked model with zero provider calls, an unbound sandbox, Talon unavailable, bypass attempts and credential isolation. The real-provider mode (`make test-openshell-live-claude-code-anthropic`) spends money, never runs in CI and is unverified until a run is recorded. Cases and observed client behaviour: [validation record](openshell-validation.md#real-claude-code-lane-528--delegated-anthropic-path-c01c03-producer-conformance).

<a id="verify-locally"></a><a id="live-lane-real-openshell--v013-validated-baseline-v014-pinned"></a>

## How to verify

```bash
talon doctor --gateway-config talon.config.yaml       # category openshell: transport, identity keys, bindings, self destination, response governance
talon audit list --runtime-ref <sandbox id> --report  # one sandbox's history: identity, model exchanges, settlements, operations, imported events
talon audit list --session <session id>
talon audit verify <evidence-id>
talon audit verify --operation <operation_id>          # the whole action lifecycle
```

From inside a bound sandbox:

- **Allowed:** a request for an allowed model returns 200; its record is `delegated_expected` with `workload_identity.status: verified` and, with response governance, one `gateway_response` settlement under the same `correlation_id`.
- **Refused:** a request for a blocked model returns OpenShell's `403 {"error":"middleware_denied", "reason_code":"model_not_allowed"}`; an unbound sandbox gets `workload_identity_unbound`. Prove zero dispatch at the provider (a counting upstream, or the provider's own usage view), not from the 403 alone.
- **Talon down:** OpenShell answers `middleware_failed` and nothing is dispatched; Talon records nothing for that window.

`--runtime-ref` scans the most recent records (50×`--limit`, between 500 and 20,000 per tenant/agent); for older history use the indexed `--session` or `--operation`. Automated proof: `make test-openshell-smoke` (fixture, no Docker) and `make test-openshell-live` (real OpenShell; `OPENSHELL_VERSION=v0.1.4` for the pinned experimental release).

## Operations

**Rotation and recovery.**

- *Gateway signing key:* with `jwks_url`, nothing to do (an unknown `kid` triggers a refetch). With `jwks_file`, replace the file and restart Talon.
- *Talon TLS certificate:* replace the files and restart Talon; if the CA changed, update `tls_ca_cert_path` and restart the gateway.
- *`TALON_SECRETS_KEY`:* cannot be rotated: a new value means a new vault ([LIMITATIONS §6](../../LIMITATIONS.md#6-deployment-and-key-management-assumptions)). It also invalidates in-flight assertions and the sealed payloads of in-flight operations (`payload_unavailable` at claim).
- *Sandbox replaced:* add a binding for the new id and remove the old one.
- *Talon restart:* no gateway restart. Pending settlements survive in the ledger; hop assertions stay valid until their TTL.
- *Talon outage:* OpenShell fails closed for requests and, with response governance, for responses.

**Upgrade and rollback.** Talon upgrades are independent of the gateway while the pinned proto is unchanged. Downgrading Talon to a version without the response binding requires a gateway restart so it stops asking for it. To move OpenShell forward, run `OPENSHELL_VERSION=<tag> make test-openshell-live` first.

**Troubleshooting.**

| Symptom | Check |
|---|---|
| gateway refuses to start (TLS) | `talon doctor` `openshell_transport`; `tls_ca_cert_path` is the CA, SANs cover every dialled address |
| every request `workload_identity_required` | `openshell_identity_keys`; `identity.issuer == openshell-gateway:<gateway_id>`; not an insecure registration |
| every request `workload_identity_unbound` | `openshell_bindings`; `openshell sandbox list --ids` |
| action requests `destination_not_governed` | the sandbox dials exactly a `self_destination.hosts` host:port |
| `401 workload_identity_invalid` | every Talon instance shares one `TALON_SECRETS_KEY` |
| `output_scan_unavailable` | a proxy in between re-compresses the response |
| `output_scan_incomplete` | raise `max_capture_bytes` (≤ `max_payload_bytes`) |
| `settlement_capacity_exhausted` (503) | responses are not reaching Talon; raise `max_pending` or shorten `settlement_timeout` |
| `pricing_unavailable` as `middleware_denied` | price the sandbox-facing provider, or run `talon openshell prepare` |

<a id="non-goals-of-this-integration"></a>

## Key limitations

- Delegated decisions are `delegated_expected`: Talon does not observe that OpenShell enforced them ([LIMITATIONS §9](../../LIMITATIONS.md)).
- Session budget updates on this path are at least once; the signed records are the spend of record and are exactly once ([validation record](openshell-validation.md#response-governance-settlement-and-stream-inspection-detail)).
- Streamed responses are guarded per unit, not whole; compressed, partial and `no-transform` bodies cannot be inspected.
- Imported OCSF events are unverified assertions; OpenShell v0.1.3 offers no signed receipt.
- Evidence records are signed one by one; a deleted record is not detected ([LIMITATIONS §2](../../LIMITATIONS.md#2-evidence-boundary)).

**Non-goals.** No Landlock/seccomp/eBPF/BlueField work in Talon, no OpenShell lifecycle management, no mirroring of OpenShell policy into Talon YAML, no Talon PKI, no #149 exact-request attestation, and no claim about local actions that bypass both enforcement boundaries.
