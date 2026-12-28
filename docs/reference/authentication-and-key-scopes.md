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
- No route opens because a key was never set. A server that was started without `TALON_ADMIN_KEY` answers `401 unauthorized` on the admin-only and operational routes, and so the commands that ask them get it (`talon agents`, `talon costs`, `talon metrics`, `talon events` with `--url`); the answer names the variable. Without an agent key either, the tenant routes answer the same. `/health` and `/v1/health` need no key; webhooks, the gateway and the Action Gateway check a credential of their own; `talon serve` still starts, so a server that only carries gateway traffic keeps running. v1.18.5 and earlier answer those routes without a credential then ("development mode"), the admin routes also when agent keys exist.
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
