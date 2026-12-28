# Authentication and key scopes

This reference describes Talon's auth model across gateway traffic, tenant-scoped APIs, and admin/control-plane endpoints. There are **three credential families**: agent keys (use-case traffic identity), approver credentials (human reviewer authority on the exact-action spine) and the admin key (operator authority). A fourth identity class, the verified workload principal, is not a Talon key at all: on the OpenShell delegated path Talon verifies the runtime gateway's signed token and binds it through `agent.workload_identity.bindings` ([OpenShell composition](../integration/openshell.md)). Authority classes never substitute for one another; see [Control-plane boundaries](control-plane-boundaries.md#12-identity-classes).

---

## Key types

| Key type | Source | Primary use | Header |
|---|---|---|---|
| **Agent key** | Talon vault, bound via `agent.key.secret_name` in `agent.talon.yaml` — issued by `talon agents add <name>` (generated, shown once), or stored with `talon secrets set <name>` (value on stdin) | Workload identity: authenticates `/v1/proxy` traffic **and** tenant-scoped API access, scoped to the agent's derived tenant | `Authorization: Bearer <agent_key>` (the gateway also accepts `x-api-key: <agent_key>`) |
| **Approver credential** | `talon approver add --tenant <t> --groups <g>` (256-bit, revocable, versioned; prefix `talon_appr_`) | Human reviewer authority: decisions on Action Gateway approvals, tenant-scoped and policy-authorized by group | `Authorization: Bearer talon_appr_…` on `POST /v1/approvals/{id}/decisions` only |
| **Console browser session** | Minted by the console process (`talon ui serve`) when a browser redeems the one-time pairing code printed to the process log; see [console access](console-access.md) | Read-only access to the console's own `/console/v1/*` read API, nothing else: the console process has no data-plane route and the data plane ignores the cookie | `talon_console_session` cookie (HttpOnly, SameSite=Strict), set and validated only by the console process |
| **Admin key** | `TALON_ADMIN_KEY` env var | Operator authority: cross-tenant reads and metrics, secrets, policy admin, and the **legacy** Plan Review and tool-approval decisions (current behavior; converging on approver credentials under #430/#433) | `X-Talon-Admin-Key: <key>` (preferred), `Authorization: Bearer <key>` (fallback) |

Notes:

- One `agent.talon.yaml` = one AI use case = one traffic identity = one active vault-bound key. A presented agent key resolves to exactly one agent (constant-time registry match), and the tenant is always derived `key → agent → tenant_id` — the only tenant derivation.
- **Unreleased:** on `main`, not in v1.18.5 or earlier. Optional (#644): a [principal mapping](#consumer-principals) gives a use case further credentials, each bound to one person or service. Such a credential authenticates the same use case with the same tenant, policy and budgets as the shared key, and additionally records who consumed. It is an agent key in every row of the matrix below: it grants nothing the shared key does not.
- Breaking change (#266): the per-application `gateway.callers[].tenant_key` list was removed; agent keys replace it and legacy config keys fail validation.
- `TALON_ADMIN_KEY` is server-wide and never tenant-scoped.

---

## Endpoint-to-key matrix

| Endpoint family | Accepted auth | Scope |
|---|---|---|
| `/v1/proxy/...` | Agent key (bearer or `x-api-key`) | Gateway data plane — the key selects the agent and its effective policy; unknown or missing key gets `401 Invalid or missing agent key` |
| Native execution paths (`/v1/agents/run`, `/v1/chat/completions`, `/v1/graph/events`) | Native-only serve: agent key (bearer). Gateway serve: **admin key required — strictly** | Native execution runs the agent's own policy WITHOUT `gateway.organization_policy` / provider constraints, so when a gateway is served these routes need operator authority. Fail-closed: with a gateway and **no** `TALON_ADMIN_KEY` configured they return 401 for everyone — agent traffic goes through `/v1/proxy` |
| Tenant-or-admin read paths (`/v1/evidence*`, `/v1/status`, `/v1/costs*`, `/v1/memory*`, `GET /v1/triggers`, `GET /v1/triggers/{name}/history`, `/v1/plans/pending`, `/v1/plans/{id}`) | Agent key (bearer) **or** admin key | Agent keys see only their OWN agent's records (evidence, costs, memory); cross-tenant admin visibility for the admin key. `/v1/status` also reports coarse installation-level operational counters (event-stream totals, metrics summary, active-run count) — operator telemetry, not record contents, and not agent-private state |
| Webhook triggers (`POST /v1/triggers/{name}`) | **Webhook secret only** — `Authorization: Bearer <value of triggers.webhooks[].secret_name>` (#479) | The sender is a ticketing system or automation platform, not a Talon workload: agent keys and the admin key are refused (`401 unauthorized`), the secret must be at least 32 bytes, and the body (512 KiB, exactly one JSON value) is read only after authentication. A denied request starts no run and writes no evidence. Webhooks are **native-only execution**: `talon serve --gateway` (and quickstart) refuse to start while any discovered agent declares a trigger, because trigger runs execute outside `gateway.organization_policy` |
| Admin-only paths (`/v1/plans/{id}/approve`, `/v1/plans/{id}/reject`, `/v1/plans/{id}/modify`, `/v1/memory/{agent_id}/approve`, `/v1/secrets*`, `/v1/policies*`, `/v1/compliance/*`, `/v1/copaw/*`) | Admin key | Control-plane actions |
| Operational control plane (`/v1/runs*`, `/v1/overrides*`, `/v1/tool-approvals*`) | Admin key | Run management, tenant overrides, legacy tool approval gates |
| Action Gateway runtime routes (`POST /v1/action-operations`, `GET /v1/action-operations/{id}`, `POST /v1/action-operations/{id}/attempts`, `GET /v1/approvals/{id}`) | Agent key only | Exact-action spine; admin keys get `401 agent_identity_required` |
| Governed MCP endpoint (`POST /mcp`, #431) | The AI use case's agent key (bearer), or a verified workload hop — in every serve mode (native and `--gateway`) | One governed MCP endpoint: every `tools/call` is an Action Gateway operation of the use case the key selects ([Governed MCP tools](../guides/mcp-governed-tools.md)). The admin key is refused, as on the Action Gateway runtime routes |
| Action Gateway decisions (`POST /v1/approvals/{id}/decisions`) | Approver credential only | Admin keys, agent keys, workload identities and legacy role approvers are refused |
| Console read API (`/console/v1/*`, served by the **console process** only) | Console browser session (cookie) after local pairing | Read-only DTOs of the installation; no write verb exists; the console process serves no `/v1/*`, `/api/v1/*` or `/mcp*` route, and the cookie is not an admin carrier anywhere |
| Gateway metrics (`/api/v1/metrics`, `/api/v1/metrics/stream`) | Admin key | Operational telemetry snapshot and stream; header or bearer only — no query-string or cookie credentials |

---

## Practical rules

- Use the workload's **agent key** for normal tenant traffic: the same key authenticates `/v1/proxy` and the tenant-scoped read APIs, always scoped to the derived tenant. It is the only identity `POST /mcp` accepts (besides a verified workload hop), in every serve mode. In a **native-only** serve it also authenticates `POST /v1/agents/run`.
- Use an **approver credential** for Action Gateway decisions; the admin key is refused there. Use **`TALON_ADMIN_KEY`** for admin/operator actions, the legacy Plan Review and tool-approval decisions, and the metrics endpoints — and for the native execution routes whenever a gateway is served. Agent keys never grant admin authority, and the admin key never impersonates an agent.
- Prefer `X-Talon-Admin-Key` for admin calls; bearer fallback is accepted.
- **Set `TALON_ADMIN_KEY` and bind the listener for anything but an experiment on your own machine.** Without the admin key the admin-only and operational routes refuse every request; without `--host`, `talon serve` listens on every interface. `talon serve` does not terminate TLS: keep it on `127.0.0.1` (or a private interface) behind a TLS-terminating proxy that forwards only the application routes. The documented startup is in [connect an existing application](../guides/add-talon-to-existing-app.md#1-prepare-talon-once) and is executed as written by `TestE2E_Onboarding_DocumentedSecureStartup`, which also proves that an agent key and a request with no credential get `401` on admin routes.
- **Unreleased:** on `main`, not in v1.18.5 or earlier. No route opens because a key was never set. A server that was started without `TALON_ADMIN_KEY` answers `401 unauthorized` on the admin-only and operational routes, and so the commands that ask them get it (`talon agents`, `talon costs`, `talon metrics`, `talon events` with `--url`); the answer names the variable. Without an agent key either, the tenant routes answer the same. `/health` and `/v1/health` need no key; webhooks, the gateway and the Action Gateway check a credential of their own; `talon serve` still starts, so a server that only carries gateway traffic keeps running. v1.18.5 and earlier answer those routes without a credential then ("development mode"), the admin routes also when agent keys exist.
- Webhook triggers use neither key family: each webhook names its own vault secret (`triggers.webhooks[].secret_name`, minted with `talon secrets set`), and the sender presents the value as a bearer token. Signature-based senders (GitHub `X-Hub-Signature-256`, Slack signing secrets) are not supported; put an intermediary that can set an `Authorization` header in front of Talon, or wait for a provider-signature verifier (follow-up to #479).

### Quickstart exception and BYOK (dev-only)

`talon serve --proxy-quickstart` is the **only non-key identity path**: requests to the host-root facade run as an explicit synthetic quickstart identity injected in-process. It cannot be reached through normal key resolution, so it is impossible to confuse with production authentication. Upstream authentication in this mode:

- Host-root requests (`/v1/chat/completions`, `/v1/responses`) forward the presented bearer token to the upstream provider.
- If no bearer token is presented, Talon falls back to `OPENAI_API_KEY`.
- This does not replace agent-key/admin-key authentication for Talon control-plane and tenant APIs.

Evidence distinction:

- `upstream_key_fingerprint` identifies forwarded upstream key material safely.
- `secrets_accessed` remains reserved for Talon vault reads.

---

## Key rotation

- **Agent key (replacement, also for a lost or exposed key):** write a new value to the same vault secret through stdin, with the use case's ACL, and restart `talon serve`:

  ```bash
  printf '%s' "$NEW_KEY" | talon secrets set <name>-talon-key --tenant <tenant> --agent <name>
  ```

  A secret-only change is not a configuration change: the periodic reload does not pick it up, and until the restart the running process accepts the old key and rejects the new one. After the restart the old key gets 401 and the new one works. Replacing a key does not show that it is used: `talon agents show <name> --effective` reports earlier records as traffic of an earlier credential until a request arrives that a process started after the replacement served. One active key per use case: there is never a window with two concurrently active keys. Never pass a key as a command argument. The restart affects every use case the process serves; a graceful stop (SIGTERM) refuses new connections and lets in-flight requests finish for up to 30 seconds before exiting, a killed process cuts them off.
- **`talon secrets rotate <name>` is not a key replacement:** it re-encrypts the same value with a fresh nonce. The same key keeps authenticating, and the vault does not count it as a new value version.
- **Value versions.** The vault records, for every secret name, how many values were written under it and when the stored one was written. The record is maintained by triggers on the secrets table, so it commits together with every write of a value and does not depend on the access log (whose entries are best effort). `talon agents show <name> --effective` reads it to decide whether a request can have used the key stored now. A vault created by an earlier version has no such record for the values it already held: they read as "not recorded" until they are written again.
- **Emergency disable:** `talon agents disable <name>` (`agent.enabled: false`) refuses new work once the running process has loaded the change (within `agents_reload_interval`; in-flight requests finish; a rejected reload leaves the previous generation serving). Verify with `talon agents show <name> --effective`.
- **Revocation:** remove the use case's directory from `agents_dir`; after the reload (or a restart) its key is an unknown key (401); then `talon secrets delete <name>-talon-key`.
- *(Backed by `TestE2E_Onboarding_CredentialLifecycle` against a real `talon serve --gateway` with a counting upstream. Full procedure: [replace a key](../guides/operate-ai-use-cases.md#how-do-i-replace-a-key), [remove an application](../guides/operate-ai-use-cases.md#how-do-i-remove-an-application).)*
- **Admin key:** rotate `TALON_ADMIN_KEY` through your secret manager/deploy workflow.
- **Signing and vault keys (`TALON_SIGNING_KEY`, `TALON_SECRETS_KEY`) have no rotation.** Records carry no key identifier, and `talon audit verify`, `talon backup verify` and the console verify with one key. After a signing-key change, earlier records verify only when the old key is supplied (`TALON_SIGNING_KEY=<old> talon audit verify <id>`), `talon backup verify` fails for every backup of that store, and `talon backup create --cold` refuses while runtime records written under the old key remain in `runtime/`. A process running with the new key prunes only its own installation's records there (seven days after they were last written), never those of the old key, so the refusal lasts until an operator removes those files with every Talon process of the installation stopped. Nothing re-keys the vault and stored values cannot be read out, so a new vault key means a new vault: every provider key set again and every use-case key replaced. When neither key is set, both are derived from the data-directory path alone, which anyone who knows the path can compute: development only. An installation whose configuration names a `credentials_file` never derives them.

---

## Consumer principals

> **Unreleased:** on `main`, not in v1.18.5 or earlier. v1.18.5 does not read `principals_file`: there, a principal's credential is an unknown key (401).

Optional (#644, off by default). A use case's shared key says which application sent a request, not which person or service was behind it. A principal mapping binds further credentials of a use case to consumer principals, so that signed evidence records who consumed, with the department and team that were configured at that moment. Talon does not manage identities: there is no sign-in, directory, SSO or SCIM, and no identity database. A principal exists as an entry in one file and as the facts on the records it caused.

### The mapping file

Name the file with `principals_file` in `talon.config.yaml` ([configuration](configuration.md)):

```yaml
# principals.yaml
principals:
  - id: p-7f3a9c             # stable and opaque: ^[a-z0-9][a-z0-9_-]{0,63}$
    type: human              # human | service
    department: Finance      # optional
    team: AP Automation      # optional
    credentials:
      - use_case: invoice-triage        # an existing use case with agent.key.secret_name
        secret_name: invoice-triage-p-7f3a9c
  - id: svc-nightly-batch
    type: service
    credentials:
      - use_case: invoice-triage
        secret_name: invoice-triage-nightly
  - id: p-2b81e0
    retired: true            # tombstone: the id stays reserved and authenticates nothing
```

- A principal belongs to one tenant (`tenant_id`, default `default`) and may hold several credentials, for one or several use cases of that tenant. Each credential is one vault secret bound to exactly one use case.
- The whole generation is rejected, and the last valid one keeps serving, when the file has an unknown key, a malformed or duplicate id, a missing or unknown `type`, a use case that is not loaded, a use case of another tenant, a use case without `agent.key.secret_name`, a secret name bound twice (to another principal, another use case or a use case's own shared key), credentials on a retired entry, or a credential whose secret is missing from the vault or equals another key (a shared key, another principal's credential or `TALON_ADMIN_KEY`). A principal's credential that does not resolve is never treated as absent.
- The file holds identifiers and secret names, never key material. Use an opaque `id`, not an e-mail address or a name: it is written into signed records that cannot be erased ([limitations](../../LIMITATIONS.md#2-evidence-boundary)). `department` and `team` are flat labels, not a hierarchy.

### Issue, rotate, revoke

Credentials are ordinary vault secrets, stored with the existing command and the use case's ACL. Never pass a key as an argument.

```bash
# issue: a random value through stdin, then the entry in principals.yaml
KEY="$(openssl rand -hex 32)"   # hand it to the consumer through your secret channel
printf '%s' "$KEY" | talon secrets set invoice-triage-p-7f3a9c --tenant default --agent invoice-triage
talon validate            # checks the agent files and the mapping, without the vault
talon doctor              # the same, plus that every credential resolves
```

- **Activation.** A change to the mapping takes effect when the running `talon serve` has activated it: at the next re-scan (`agents_reload_interval`, default 2s), as one generation together with the agent files. Until then the previous mapping applies. `GET /v1/agents/fleet` reports the active generation and, for a rejected change, the file and the cause.
- **Revocation.** Remove the credential from the mapping (and, to retire the consumer, replace the entry by `id` plus `retired: true`). The credential is an unknown key (`401`) from the activation of that mapping, not from the edit: a rejected mapping revokes nothing, and the rejection is visible in the log, in a signed `config_reload` record of the rejection and in `GET /v1/agents/fleet`. Then delete the secret (`talon secrets delete`). This is not an instantaneous revocation; to stop a use case at once use `talon agents disable <name>`, which applies to every credential of the use case.
- **Rotation without a gap.** Add a second credential with a new secret name to the same principal, move the client to it, then remove the first. The principal id, and with it the ownership of its sessions, is unchanged. Writing a new value under an existing secret name is, as for the shared key, not detected by the reload: it needs a restart.
- **An unchanged binding does not depend on the vault.** A credential whose secret name, principal and use case are unchanged is carried into the next generation without reading the vault, so an unrelated edit activates during a vault outage. A secret name that moves to another principal or use case is a new binding: it is always read from the vault again and never inherits the previous key.
- **Stable ids.** An id names one consumer for good. The running server refuses a mapping that brings back an id that is retired in the active configuration or changes an id's `type`. It cannot detect an entry that was deleted and later added again, or a mapping replaced across a restart: keep retired entries in the file. A transfer is a change of `department` or `team` on the same id; records written before it keep the earlier values.
- **Activation time grows with the number of credentials.** Every activation reads each bound credential from the vault again (an audited read). Measured on a 2-vCPU host, an edit of the mapping activates in about 3.6 s with 500 credentials and 33 s with 5,000, during which the previous mapping keeps serving, so a revocation takes that long to apply. A reload tick without a change costs about 2 ms, authentication about 0.2 ms with 5,000 credentials, admission to an existing session under 0.1 ms and the first request of a new session about 5 ms.

### Where the consumer is recorded

| Path | Consumer on the signed record |
|---|---|
| LLM gateway (`/v1/proxy/...`), including each provider attempt of a failover | the principal of the presented credential |
| Action Gateway (`POST /v1/action-operations` and its attempts) and the governed MCP endpoint (`POST /mcp`) | the principal whose credential established the operation, on every lifecycle record, including later decisions and executions |
| The same paths with the shared use-case key | none (unknown consumer) |
| Delegated evaluation and workload hop (OpenShell composition) | none: a verified workload is not a consumer principal |
| Native execution (`talon run`, `POST /v1/agents/run`, native `/v1/chat/completions`, triggers, webhooks), plan review, operator and reviewer records | none, also when a principal's credential authenticated the request |

A record without a `consumer` block means the consumer is unknown, never "nobody" and never a default person. Nothing else establishes a consumer: no request header, prompt, IP address, session id, workflow metadata, e-mail address, reviewer or use-case owner. The block is attribution for evidence; it is not a policy input and changes no decision, budget or permission of the use case.

### A session has one consumer

An identified session (an id sent in `X-Talon-Session-ID` or derived by a vendor adapter) belongs to whoever started it, for good: one principal, or unknown when the shared key started it.

| Request names an existing session | Result |
|---|---|
| Same principal, any of its credentials for the use case | continues the session |
| A different principal | `409 session_owner_conflict` |
| The shared key, on a principal's session | `409 session_owner_conflict` |
| A principal's credential, on a session the shared key started (including every session from before the mapping existed) | `409 session_owner_conflict` |

The refusal happens before policy, budget and the provider: nothing is forwarded or reserved. It never says who the owner is. The client starts a new session id. Ownership is set by the first request under a unique index, so of concurrent first requests exactly one sets it. A session row removed by retention (`audit.retention_days`) does not free its id: the owner is then read from the session's signed records. Ownership does not depend on the mapping that is active now: a session keeps its owner after the mapping is removed and across a restart. When the signed records cannot be read the request is refused `503 store_unavailable` (retriable); when the session row cannot be read it is refused whenever a principal could own the session, that is, for a principal's request and for every request that names a session while the active mapping binds a credential. Requests without a session id need no lookup and are unaffected.

Whether a request names a session is decided by where the id came from (`X-Talon-Session-ID` or a runtime's session header), never by its value. A request without one is request-only, also when the client chose its `X-Correlation-ID`: no session is used and none is joined, and its record is not read as part of an identified session whose id it happens to equal. A request that asserts exactly its own request-only id (`sess_<correlation ID>`) as its session is refused `400`: use a session id of your own, or none.

Two edges are not covered. The list of session ids observed in evidence counts records by the id value alone, so a request-only record whose id equals a session's adds one to that session's record count there. A session row removed by other means than retention (a manual delete, a restored database) while a request is in flight lets another consumer establish the id: a request of the first consumer that was not yet dispatched is then refused `409 session_owner_conflict` and recorded under its own request-only id; one the provider already answered is delivered and recorded with its actual cost under its request-only id. Records of its earlier failed attempts stay under the session id, and the session's ownerless spend is lost with the removed row (signed evidence keeps it).

On the Action Gateway and `/mcp`, a session id is **verified, never created**: when it names a session of the same consumer, the operation's records are members of that session (`action_lifecycle.session_association: validated`); when it names another consumer's session the operation is refused `session_owner_conflict` before anything is bound; when Talon knows no such session the id is kept as the client's own correlation, as before, and stays that even if a session with that id is created later. An operation can be continued only with a credential of the consumer that established it: any other credential of the use case gets `409 operation_conflict` and nothing is dispatched ([Action Gateway](action-gateway.md#binding-and-identity)).

### Who can read it

Who consumed what is management information. A usage credential, shared or principal-bound, never reads it, about a colleague or about itself:

- `GET /v1/evidence/{id}` and `/trace` return a record that carries a `consumer` block **without that block and without its `signature`**: the returned document is then not the signed record and does not claim to be. `GET /v1/evidence/{id}/verify` still verifies the stored record. Records without the block are returned unchanged and signed.
- Lists, timelines, exports, events, sessions, costs and action-operation reads return no consumer fact to a usage credential.
- The admin key reads the complete signed record. The CLI on the host (`talon audit show`, `talon audit verify`) is operator access.

### Upgrade and compatibility

- Without `principals_file` nothing changes: the generation digest, every record and every response are as before.
- Evidence spec 1.14 adds the optional `consumer` block and `action_lifecycle.session_association` ([evidence integrity spec](evidence-integrity-spec.md)). Records written before verify unchanged; a verifier written for an earlier spec version must preserve unknown fields, as that spec requires.
- Sessions and operations that exist when the mapping is introduced have an unknown owner and keep it: they continue with the shared key and are refused to a principal's credential. Ownership is never assigned afterwards.
- Introduce it per use case: store the credentials, add the entries, move clients to their own credential (each with new session ids), and keep the shared key for clients that have not moved.

*(Backed by `TestSourceScan_PrincipalsFile`, `TestSourceScan_PrincipalsFileRejected`, `TestReloader_PrincipalRevocationAndRejectedReload`, `TestReloader_PrincipalCredentialRotation`, `TestReloader_PrincipalContinuity`, `TestSessionOwnership_Matrix`, `TestSessionOwnership_ConcurrentFirstRequests`, `TestSessionOwnership_StoreUnavailable`, `TestSessionAssociation_VerifyOnly`, `TestConsumerReplay_AnotherConsumerCannotUseTheOperation`, `TestConsumerFacts_ManagementOnly`, and `TestE2E_Onboarding_ConsumerPrincipals` against a real `talon serve --gateway` with a counting upstream.)*

---

## Common confusion

### "My agent key returns 401 on `/v1/evidence` or other tenant-or-admin paths"

When `talon serve` is run **without** `--gateway` (and without a `gateway:` block in config), no agent identity registry is built, so no agent keys are loaded. Tenant-or-admin read paths (`/v1/evidence`, `/v1/status`, etc.) then accept only the **admin key** (`X-Talon-Admin-Key` or Bearer). Use the admin key for evidence and status when running a minimal server without the gateway.

### "My agent key works on `/v1/proxy` but fails on admin endpoints"

Expected behavior. Agent keys are workload identities, not admin keys.

Quick checks:

```bash
# Agent-key path
curl -i -H "Authorization: Bearer <agent_key>" http://localhost:8080/v1/status

# Admin-only path
curl -i -H "X-Talon-Admin-Key: <admin_key>" http://localhost:8080/v1/secrets
```

---

## Production guidance

- One agent per AI use case, each with its own vault-bound key — never share one key between use cases (the registry rejects two agents resolving to the same key).
- Multi-tenant/MSP: one agent per customer tenant gives each customer a distinct key and a hard tenant isolation boundary.
- Keep agent keys and the admin key separate; never hand the admin key to a workload.

---

## Related docs

- [Configuration and environment](configuration.md)
- [Gateway metrics API](gateway-metrics-api.md)
- [Operational control plane](operational-control-plane.md)
- [How to offer Talon to multiple customers (multi-tenant/MSP)](../guides/multi-tenant-msp.md)
- [Plan review example](../../examples/plan-review/README.md)
