# Gateway metrics API reference

The gateway metrics API exposes a real-time snapshot of governed LLM gateway traffic: request volumes, cost, PII detections, policy enforcement, tool governance, budget utilization and orchestration sessions. It is a machine-readable surface (JSON and Server-Sent Events) consumed by `talon metrics` and by operator tooling. Talon ships no browser dashboard on top of it; the read-only operations console is tracked in [#533](https://github.com/dativo-io/talon/issues/533).

---

## Enabling the metrics API

The metrics routes are mounted when Talon runs in gateway mode:

```bash
talon serve --host 127.0.0.1 --gateway --gateway-config talon.config.yaml
```

They are served on the same port as the API (default `:8080`).

Without `--gateway` (or `--proxy-quickstart`), the gateway routes are **not mounted**: `GET /api/v1/metrics` and `GET /api/v1/metrics/stream` return `404 page not found` as plain text (a common symptom is `jq` failing with `Cannot index number` on the "404" body). `--gateway` works even when `talon.config.yaml` has no `gateway:` block — defaults apply.

### Configuration

Set the server admin key so the metrics endpoints are protected:

```bash
export TALON_ADMIN_KEY="your-secret-admin-key"
talon serve --host 127.0.0.1 --gateway --gateway-config talon.config.yaml
```

If `TALON_ADMIN_KEY` is unset, these endpoints answer `401`; in v1.18.5 and earlier they are unrestricted then.

---

## Endpoints

Both endpoints are served on the main server port (same as `/health`, `/v1/evidence`, etc.).

**Authentication:** admin auth, either of:

- **Header (recommended):** `X-Talon-Admin-Key: <key>`
- **Bearer:** `Authorization: Bearer <key>`

Query-string and cookie credentials are not accepted; the key never belongs in a URL.

### `GET /api/v1/metrics`

Returns the current metrics snapshot as JSON.

```bash
curl -s -H "X-Talon-Admin-Key: $TALON_ADMIN_KEY" http://localhost:8080/api/v1/metrics | jq .
```

**Response:**

```json
{
  "generated_at": "2026-03-09T14:32:00Z",
  "currency": "USD",
  "uptime": "2h15m",
  "summary": {
    "total_requests": 1247,
    "blocked_requests": 23,
    "pii_detections": 89,
    "pii_redactions": 67,
    "tools_filtered": 12,
    "total_cost_eur": 4.82,
    "avg_latency_ms": 340,
    "p99_latency_ms": 1200,
    "error_rate": 0.018,
    "active_runs": 2,
    "pending_plans": 4,
    "approved_plans": 11,
    "rejected_plans": 2,
    "modified_plans": 1,
    "dispatched_plans": 8,
    "plan_dispatch_errors": 1
  },
  "requests_timeline": [
    {"time": "14:25", "count": 42},
    {"time": "14:30", "count": 38}
  ],
  "pii_timeline": [
    {"time": "14:25", "count": 3},
    {"time": "14:30", "count": 1}
  ],
  "cost_timeline": [
    {"time": "14:25", "cost_eur": 0.15},
    {"time": "14:30", "cost_eur": 0.12}
  ],
  "agent_stats": [
    {
      "agent": "openclaw-main",
      "requests": 820,
      "pii_detected": 45,
      "blocked": 8,
      "cost_eur": 3.10,
      "avg_latency_ms": 320
    }
  ],
  "pii_breakdown": [
    {"type": "email", "count": 42},
    {"type": "iban", "count": 18}
  ],
  "model_breakdown": [
    {"model": "gpt-4o-mini", "requests": 900, "cost_eur": 2.1}
  ],
  "provider_breakdown": [
    {"provider": "openai", "requests": 900, "cost_eur": 2.1}
  ],
  "tool_governance": {
    "total_requested": 150,
    "total_filtered": 12,
    "top_filtered": [
      {"tool": "file_write", "count": 8}
    ],
    "by_risk_level": [
      {"level": "high", "count": 5}
    ],
    "bulk_operations": 2,
    "irreversible_blocked": 3,
    "anomalous_agents": []
  },
  "budget_status": {
    "daily_used": 4.82,
    "daily_limit": 50.0,
    "daily_percent": 9.64,
    "monthly_used": 142.50,
    "monthly_limit": 500.0,
    "monthly_percent": 28.5
  },
  "cache_stats": {
    "hits": 312,
    "hit_rate": 0.25,
    "cost_saved": 1.20
  },
  "plan_stats": {
    "pending": 4,
    "approved": 11,
    "rejected": 2,
    "modified": 1,
    "dispatched": 8,
    "dispatch_failures": 1
  },
  "sessions": [
    {
      "session_id": "sess-a41f",
      "tenant_id": "default",
      "session_source": "client_asserted",
      "client": "claude-code",
      "agents": ["claude-code"],
      "providers": ["anthropic", "openai"],
      "models": ["claude-opus-4-8", "gpt-5.3-codex"],
      "record_count": 14,
      "allowed": 13,
      "denied": 1,
      "errors": 0,
      "total_cost": 0.8412,
      "input_tokens": 48210,
      "output_tokens": 9120,
      "cache_read_tokens": 31000,
      "first_seen": "2026-07-05T13:01:11Z",
      "last_seen": "2026-07-05T13:24:53Z",
      "subagents": [
        {"agent_id": "generator", "record_count": 9, "total_cost": 0.71, "input_tokens": 40100, "output_tokens": 8000},
        {"agent_id": "judge", "parent_agent_id": "generator", "record_count": 5, "total_cost": 0.13, "input_tokens": 8110, "output_tokens": 1120}
      ]
    }
  ],
  "denials_by_reason": [
    {"reason": "session_budget_exceeded", "count": 3},
    {"reason": "policy_deny", "count": 1}
  ]
}
```

### `GET /api/v1/metrics/stream`

Server-Sent Events stream. Pushes one JSON snapshot every 5 seconds.

```bash
curl -N -H "X-Talon-Admin-Key: $TALON_ADMIN_KEY" http://localhost:8080/api/v1/metrics/stream
```

Each event has the format:

```
data: {"generated_at":"2026-03-09T14:32:05Z","uptime":"2h15m",...}

data: {"generated_at":"2026-03-09T14:32:10Z","uptime":"2h15m",...}
```

Consumers that cannot hold an SSE connection (for example behind a buffering proxy) poll `/api/v1/metrics` instead.

---

## Snapshot fields reference

`currency` (top level, string) is the ISO-4217 code of every cost figure in the snapshot, from the active pricing table. Fields named `*_eur` keep that historical name and are in `currency`, not euros.

### Quickstart evidence attributes (optional)

When traffic comes from `--proxy-quickstart`, evidence records may include:

- `upstream_auth_mode`
- `upstream_key_source`
- `upstream_key_fingerprint`
- `gateway_annotations`

These are additive attributes and do not change existing snapshot keys.

### `summary` (top-level KPIs)

| Field | Type | Description |
|-------|------|-------------|
| `total_requests` | int | Gateway evidence records in the collector's window (rebuilt from the last 24 hours of evidence every 30 seconds, at most 10,000 records). A failed provider attempt has its own record and is counted; request counts per use case come from `talon agents` and the Console. |
| `blocked_requests` | int | Requests denied by policy. |
| `pii_detections` | int | PII entities detected (email, IBAN, phone, SSN, etc.). |
| `pii_redactions` | int | PII entities redacted before forwarding to provider. |
| `tools_filtered` | int | Tool calls blocked or filtered by governance. |
| `total_cost_eur` | float | Recorded cost of those records, in the snapshot's `currency`. Operational telemetry: a failed attempt's own charge (its pre-request estimate when the provider may have processed it) is added at the next reconciliation, not when the attempt fails. Spend is read from `talon costs` and `budget_status`, which read the evidence store. |
| `avg_latency_ms` | int | Average end-to-end request latency (milliseconds). |
| `p99_latency_ms` | int | 99th percentile request latency (milliseconds). |
| `error_rate` | float | Fraction of requests that resulted in an error (0.0–1.0). |
| `active_runs` | int | Currently executing agent runs. |
| `pending_plans` | int | Plans currently awaiting human review. |
| `approved_plans` | int | Plans approved by a reviewer. |
| `rejected_plans` | int | Plans rejected by a reviewer. |
| `modified_plans` | int | Plans approved with modifications. |
| `dispatched_plans` | int | Approved plans already dispatched/executed. |
| `plan_dispatch_errors` | int | Dispatched plans that recorded a dispatch error. |

### `requests_timeline`, `pii_timeline`, `cost_timeline`

Time-series arrays with 5-minute buckets, suitable for sparklines or time-bucket charts.

- `requests_timeline[].time` — bucket label (e.g. `"14:25"`).
- `requests_timeline[].count` — request count in the bucket.
- `pii_timeline[].count` — PII detections in the bucket.
- `cost_timeline[].cost_eur` — cost accrued in the bucket, in the snapshot's `currency`.

### `agent_stats`

Per-agent aggregates. One entry per resolved agent identity (`agent.name` from its `agent.talon.yaml`).

| Field | Type | Description |
|-------|------|-------------|
| `agent` | string | Agent name (the identity the presented key resolved to). |
| `requests` | int | Total requests from this agent. |
| `pii_detected` | int | PII entities detected in this agent's traffic. |
| `blocked` | int | Requests from this agent that were blocked. |
| `cost_eur` | float | Cost attributed to this agent, in the snapshot's `currency`. |
| `avg_latency_ms` | int | Average latency for this agent. |

### `pii_breakdown`

Detection counts per PII type (e.g. `email`, `iban`, `phone`, `ssn`, `passport`).

### `model_breakdown`

Per-model request counts and cost. One entry per distinct model seen.

### `provider_breakdown`

Per-provider request counts and cost. One entry per selected provider in evidence routing decisions.

### `tool_governance`

| Field | Type | Description |
|-------|------|-------------|
| `total_requested` | int | Total tool calls attempted. |
| `total_filtered` | int | Tool calls filtered (blocked or modified). |
| `top_filtered` | array | Most-filtered tools with counts. |
| `by_risk_level` | array | Tool calls grouped by risk level (low/medium/high). |
| `bulk_operations` | int | Bulk operations detected. |
| `irreversible_blocked` | int | Irreversible operations blocked. |
| `anomalous_agents` | array | Agent IDs with unusual tool usage patterns. |

> **Removed in #442:** the top-level `enforcement_mode` field and the `shadow_summary` object are no longer returned by `/api/v1/metrics`, `/v1/status`, or the SSE stream. Active policy is always enforced; `blocked_requests` counts real denials.

### `budget_status`

| Field | Type | Description |
|-------|------|-------------|
| `daily_used` | float | Spent today, in the snapshot's `currency`. |
| `daily_limit` | float | Daily cost cap (see note below). |
| `daily_percent` | float | Daily utilization percentage. |
| `monthly_used` | float | Spent this month, in the snapshot's `currency`. |
| `monthly_limit` | float | Monthly cost cap (see note below). |
| `monthly_percent` | float | Monthly utilization percentage. |

`budget_status` denominates against what enforcement actually gates on (#288): in gateway mode, the **sum of per-agent binding effective caps** over the identity registry — registry + `ResolveEffectivePolicy`, the same path enforcement uses, where the binding cap is the tightest of the agent's resolved cap and the organization ceiling (`constraints.max_daily_cost`/`max_monthly_cost`, #287). In single-file mode this is exactly that one agent's cap; with `agents_dir` (#267) it sums the whole discovered fleet; per-agent drill-down is `talon agents` (#270, shipped); the read-only browser console is #533. Native mode (no gateway) uses the agent policy's own `cost_limits` — what the runner enforces.

#### `GET /v1/costs/budget` (per-agent budget endpoint)

Query params: `tenant_id` (or derived from the presenting agent key), `agent_id`. Returns `daily_used` / `monthly_used`, the applicable `daily_limit` / `monthly_limit`, and `budget_source`:

- `"agent_effective_cap"` — the limits are the agent's **binding effective** caps, resolved for `agent_id` by the same shared computation enforcement uses (organization defaults → the agent's one override, bounded by the organization ceilings, #287/#288). With no `agent_id`, the tenant's **single** registered agent resolves this way when exactly one exists.
- `"unknown_agent"` — a running gateway did not find `agent_id` in the identity registry: no limits are reported (never another agent file's caps), and `note` says so explicitly (#290). The registry holds the single `default_policy` agent, or the full discovered fleet when `agents_dir` is set (#267).
- `"unresolved_multi_agent"` — no `agent_id` was given and the tenant has several registered agents; query a specific `agent_id`.
- `"policy_cost_limits"` — native mode (no gateway): the limits come from the loaded agent policy file's `policies.cost_limits`, which is what the native runner enforces.

`talon costs` consumes this endpoint when the server is reachable (`--url`, default `http://localhost:8080`; `TALON_ADMIN_KEY` authenticates) and labels the source `server_*` in both the JSON payload and the human-readable budget lines. A server ANSWER is final — including `unknown_agent` / `unresolved_multi_agent` (the CLI then reports no denominator; it never "falls back" past an authoritative no). Only an **unreachable** server permits offline local resolution, which reports **no** denominator for an agent other than the loaded default (#288/#290). A server that is up but rejects the query (auth, wrong deployment) is a hard error when `--url` was set explicitly, and a loud warning + local fallback for the default probe (something unrelated on `:8080` must not break offline use).

> **Unreleased:** on `main`, not in v1.18.6 or earlier.

A server on another address than the default is reached only with `--url`: there is no configuration key for it. The fleet quickstart's gateway listens on `127.0.0.1:18080`, so `talon costs --agent <use case> --url http://127.0.0.1:18080`; the quickstart prints that command for its port while the gateway runs. When the default probe finds no server, `talon costs` says so on stderr: the caps were resolved locally (with their source) or are unavailable. `--url ""` skips the server without that note; stdout and `--json` are unchanged.

### `cache_stats`

| Field | Type | Description |
|-------|------|-------------|
| `hits` | int | Cache hits (served from semantic cache). |
| `hit_rate` | float | Cache hit ratio (0.0–1.0). |
| `cost_saved` | float | Estimated cost saved by cache hits: the plain sum of their records, which is an amount in the snapshot's `currency` only when they all carry it. `talon report` states it per currency. |

### `plan_stats`

Plan lifecycle counters (same values surfaced in `summary.*_plans` fields).

| Field | Type | Description |
|-------|------|-------------|
| `pending` | int | Plans in pending review state. |
| `approved` | int | Plans approved by reviewer. |
| `rejected` | int | Plans rejected by reviewer. |
| `modified` | int | Plans approved with modifications. |
| `dispatched` | int | Approved plans marked as dispatched. |
| `dispatch_failures` | int | Dispatched plans with non-empty `dispatch_error`. |

### `sessions`

Orchestration session drill-down (#199): the most recently active client- or
vendor-asserted coding sessions (bounded to the 20 most recent), re-derived
from signed evidence on every snapshot by the **same pure function** behind
`talon audit list --session <id>` (`evidence.BuildSessionSummary`) — the
API and the CLI cannot disagree, and a metrics-collector rebuild
(`ReconcileFromStore`) cannot change these numbers. Omitted when no
orchestration data exists (synthetic per-request session ids never appear).
Each entry is a session summary:

| Field | Type | Description |
|-------|------|-------------|
| `session_id` | string | Client-asserted session id (hostile input — escape before rendering). |
| `tenant_id` | string | Owning tenant. |
| `session_source` | string | `client_asserted` \| `vendor_asserted`. |
| `client` | string | Adapter that asserted it (`claude-code`, `codex`, `generic`). |
| `agents` | array | Every gateway agent identity (traffic identity) observed on this session id — a cross-agent collision is visible, never merged. |
| `providers` / `models` | array | Distinct providers/models used — a mixed-provider session is ONE session. |
| `record_count` / `allowed` / `denied` / `errors` | int | Request outcome counts. |
| `total_cost` | float | Accumulated signed spend, in the session's `currency`. When the session's `cost_comparable` is `false`, its charges are in several currencies or only some carry one: the number is then no amount in one currency, and `currency` is absent. |
| `input_tokens` / `output_tokens` / `cache_read_tokens` / `cache_write_tokens` | int | Token totals. |
| `first_seen` / `last_seen` | timestamp | Session activity window. |
| `subagents` | array | Per-subagent rollup (client-asserted `agent_id`, optional `parent_agent_id`), sorted by descending cost. |

### `denials_by_reason`

Denied requests bucketed by the machine-code prefix of their first policy
reason (`session_budget_exceeded`, `budget_exceeded`, `egress_*`, …) so
session denials do not lump under a generic `policy_deny` (#199). Sorted by
descending count; omitted when there are no denials.

---

## CLI ↔ API parity

`talon metrics` reads this snapshot from a running server (`--url`, default `http://localhost:8080`; `TALON_ADMIN_KEY` authenticates) and prints the same numbers. The outcome of that read is never silent (#535): a server that rejects the request (`401`/`403`) or fails it is an error naming the cause, an explicit `--url` that cannot be reached is an error, and only the default URL with no server behind it falls back, with a warning on stderr, to the **offline projection** built from the local evidence store (last 24 hours, no budget, session, cache or model breakdown, no live counters). `--url ""` selects that offline projection explicitly. The snapshot and the CLI commands that read the evidence store directly (`talon costs`, `talon audit list`, `talon report`) share the same underlying `MetricsQuerier` interface, which ensures:

> **Unreleased:** on `main`, not in v1.18.6 or earlier. In v1.18.6, `talon costs --tenant default` shows the day and month totals that `budget_status` counts, and `talon costs --by-provider` aligns with `provider_breakdown`.

- `talon costs --period today --tenant default` reports the day's recorded amount that `budget_status.daily_used` counts, `--period month` the month's.
- `talon costs --period today --by-provider` ranks the providers of `provider_breakdown` in `/api/v1/metrics`; it also lists a provider whose only record carries no cost.
- `talon report` counts match `summary.total_requests` and `summary.pii_detections`.
- Evidence records shown by `talon audit list` are the same records that feed the timelines.

Cost export surfaces:

- CLI: `talon costs export --format csv|json --tenant <id> [--agent <id>]`
- API: `POST /v1/costs/export` with `{tenant_id, agent_id, from, to, format}`. The `cost_eur` column of its CSV is in the record's currency, which the `json` format states ([fields with `_eur` in their name](financial-semantics.md#fields-with-_eur-in-their-name))

Both export surfaces include evidence ID, tenant/agent, timestamp, model/provider, cost, token counts, and policy decision/reason so rows can be joined to signed evidence exports by evidence ID.

The in-memory collector adds real-time aggregation (5-minute buckets, latency percentiles) on top of the querier, so the snapshot may reflect very recent events slightly sooner than CLI queries that read directly from SQLite.

## Evidence-first runtime

Invariants:

- Metrics emission requires a successful evidence write. No evidence → no event → no metric.
- Backpressure drops surface as `dropped_events` in `/api/v1/metrics` and `metrics_events_dropped` in `/v1/status`.

Scope (locked in v1.5.0):

- `/api/v1/metrics` is the runtime SSOT snapshot for all evidence-backed Talon activity visible to the collector, not gateway-only request counters.
- Event feeds (`/api/v1/events/recent`, `/api/v1/events/stream`) emit terminal outcomes plus evidence-backed lifecycle events. No lifecycle row is emitted without a persisted evidence record.

## Validation

| Check | Command | Pass condition |
|-------|---------|----------------|
| Gates | `make test && make lint && make check` | exit 0 |
| Status fields | `curl -s -H "X-Talon-Admin-Key: $TALON_ADMIN_KEY" http://localhost:8080/v1/status` | includes `metrics_events_dropped`, `events_stream_gaps`, `events_replay_misses`, `events_backlog_drops` |
| Recent events | `curl -s -H "X-Talon-Admin-Key: $TALON_ADMIN_KEY" "http://localhost:8080/api/v1/events/recent?limit=10"` | each row has `event_id`, `evidence_id`, `decision`, `reason_code`, optional `reasons[]`, `cost_eur` with its `currency`, `correlation_id` |
| SSE resume | `curl -N -H "X-Talon-Admin-Key: $TALON_ADMIN_KEY" -H "Last-Event-ID: <id>" http://localhost:8080/api/v1/events/stream` | stream resumes after `<id>`; emits `event: gap` on cursor miss |
| CLI parity | `talon metrics --json --url http://localhost:8080` | `agent_stats` rows match `/api/v1/metrics` on the same server |

---

## Security

| Concern | Approach |
|---------|----------|
| Authentication | `TALON_ADMIN_KEY` on the server. Clients send `X-Talon-Admin-Key` (preferred) or bearer fallback. Token comparison uses `crypto/subtle.ConstantTimeCompare`. |
| Network binding | The metrics routes are served on the main listen address. Bind to `127.0.0.1:8080` (default) to prevent external access. Use a reverse proxy with TLS for production. |
| No secrets in responses | The metrics snapshot never contains API keys, secrets, or raw prompt/response content. |
| Credentials in URLs | Not accepted. Query-string (`?talon_admin_key=`, `?token=`) and cookie admin credentials were removed with the legacy dashboards; only the header and bearer forms authenticate. |

---

## Relationship to OTel metrics

The metrics API and OTel metrics are complementary:

| | Gateway metrics API | OTel metrics |
|---|---|---|
| **Purpose** | Real-time operational snapshot | Instruments for long-term analysis (stdout only in this version) |
| **Data source** | In-memory collector + evidence backfill | OTel SDK instruments |
| **Retention** | In-process (resets on restart) | None in Talon; whatever collects its stdout |
| **Access** | `talon metrics` / curl / SSE | stdout (`--otel`); there is no OTLP exporter |
| **Granularity** | 5-minute buckets, per-agent | Per-request via attributes |

Use the metrics API for at-a-glance monitoring. Talon's OpenTelemetry metrics go to stdout only in this version: nothing is exported to a collector, Prometheus or Grafana. See [Observability](../OBSERVABILITY.md) for the full OTel metrics catalogue and [`examples/observability/`](../../examples/observability/) for the local Grafana stack.
