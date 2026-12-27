# Reference: proxy quickstart

`talon serve --proxy-quickstart` enables a dev/local OpenAI-compatible host-root proxy.

## Scope

Supported host-root endpoints:

- `POST /v1/chat/completions`
- `POST /v1/responses`

Unsupported in quickstart host-root mode:

- `POST /v1/embeddings`
- `GET /v1/models` (model discovery is served only by `talon serve --gateway`)
- `GET /v1/responses/{id}`
- `DELETE /v1/responses/{id}`

Unsupported paths return `404` with a partial-compatibility message.

## Flags

| Flag | Meaning |
|---|---|
| `--proxy-quickstart` | Enable quickstart mode. |
| `--unsafe-listen` | Allow non-loopback bind with quickstart mode. |
| `--host` | Host/IP for bind. Loopback only unless `--unsafe-listen`. |
| `--port` | Listen port. |

## Environment variables

| Variable | Meaning |
|---|---|
| `OPENAI_API_KEY` | Upstream fallback when the client bearer is absent. |
| `TALON_QUICKSTART_OPENAI_BASE_URL` | Upstream OpenAI-compatible base URL. |
| `TALON_QUICKSTART_ALLOW_ALL_MODELS` | `1/true` clears quickstart model allowlist. |

## Auth model

Quickstart uses upstream BYOK as a scoped exception:

- The client `Authorization: Bearer <key>` is forwarded to upstream.
- If missing, Talon tries `OPENAI_API_KEY`.
- If neither exists, request fails with `401`.

## Governance defaults

- Policy is always enforced. The former `TALON_QUICKSTART_MODE` selector was removed in #442: a non-empty value makes `talon serve --proxy-quickstart` fail at startup with migration guidance rather than silently starting an enforcing gateway; unset it.
- PII default action: `redact` on the request path; `warn` on the response path (streams are delivered as they arrive and scanned after delivery; the observation is recorded in signed evidence, see [configuration → response PII actions](configuration.md#response-pii-actions-and-streaming)).
- Default model allowlist: `gpt-6-luna`, `gpt-6.2-sol`, `gpt-5.4-mini` (**Unreleased:** on `main`, not in v1.18.5 or earlier), `gpt-4o-mini`, `gpt-4o` (use `TALON_QUICKSTART_ALLOW_ALL_MODELS=1` to disable for local-only experiments).
- Evidence includes `upstream_auth_mode`, `upstream_key_source`, `upstream_key_fingerprint`, and optional `gateway_annotations` (e.g. `quickstart_mode`, `quickstart_model_allowlist_disabled`, `quickstart_unsafe_listen`). The `quickstart_shadow_mode` annotation is legacy: it is no longer written since #442 and appears only on historical records, which remain verifiable.

## Live operational feed

Quickstart traffic is projected into the same operational feed used by the metrics API and CLI:

- `GET /api/v1/events/recent?limit=50`
- `GET /api/v1/events/stream` (SSE, supports `Last-Event-ID`)

Each event includes an `evidence_id` pointer to the signed evidence record.

## Common errors

- `401` with `no upstream credential: set OPENAI_API_KEY or send Authorization: Bearer ...` means Talon received neither a client bearer key nor a usable `OPENAI_API_KEY`.
- `404` with `partial OpenAI compatibility in quickstart mode; see docs` means the requested `/v1/*` path is outside quickstart scope.

## Tenant auth boundary

Quickstart is strictly a host-root OpenAI-compatibility facade backed by a synthetic in-process identity. It does **not** register a synthetic agent key and does **not** unlock Talon's tenant-auth surface.

Tenant agent chat is **not mounted in quickstart at all** — `POST /v1/agents/chat/completions` returns `404 Not Found` regardless of any agent keys in your config. Quickstart never builds the agent identity registry (#266), so no agent key can authenticate anything in this mode; the facade is the only surface. To govern real agents with vault-bound keys, run `talon serve --gateway` instead.

## Bind safety

- `--host` omitted: binds to `127.0.0.1:<port>`.
- Loopback hosts (`127.0.0.1`, `::1`, `localhost`): allowed.
- Non-loopback host without `--unsafe-listen`: startup error.

## Mutual exclusivity

`--proxy-quickstart` cannot be used with:

- `--gateway`
- `--gateway-config`

Use `--gateway` for production-style agent identity and vaulted provider auth.
