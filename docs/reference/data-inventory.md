# Data inventory

What Talon reads, processes, sends and stores, for a security or data-protection review. It describes the published v1.17.0 and, where marked, v1.18. It was established on 2026-11-25 by running local installations of both behind a counting mock provider and reading the code.

**Basis of each statement:**
- **[run]**: observed on a running installation;
- **[code]**: read from the source;
- **[doc]**: taken from existing documentation and not re-verified.

The scope is gateway deployments (`talon serve --gateway`), the pilot shape. *Access boundary* means who can read the data through Talon. Anyone with the data directory and the keys can read everything.

| Data category | Stored? | Storage location | Encryption | Retention | Access boundary | Export / deletion behaviour |
|---|---|---|---|---|---|---|
| Model request metadata (model, provider, tokens, cost, durations, policy digests, tool **names**, PII entity types/counts, routing, retry/failover) | Yes, every governed request, allowed or denied [run]; not for a 401 (unknown key) [run] or model discovery (`GET …/v1/models`, v1.18) [run] | `evidence.db` table `evidence.evidence_json` (+ indexed columns) | None at rest (plain SQLite; files 0644 under umask 022 inside a 0700 dir [run]) | **Unbounded** — never deleted [code] | Admin key: all; use-case key: own agent's records via `/v1/evidence` [code, run]; host user: all | `talon audit export` (csv/json/ndjson/signed-json/html); no deletion command |
| Prompt / response **content** | Gateway: **not persisted** [run/code]; held in memory while scanning (streams under redact/block buffered, observation bound 4 MiB) [doc/code]. Native runner: prompt text with `audit.include_prompts` (table `prompt_versions`, 500-char `step_evidence.input_summary`) [code]. Semantic cache (experimental, off by default): response text [code] | `evidence.db` (`prompt_versions`, `step_evidence`), `cache.db` | None | `prompt_versions`, `step_evidence`: unbounded; cache: TTL | Admin/host | `talon prompt history`; cache: `talon cache erase`; no prompt deletion |
| Client free text in headers | **Yes**: `X-Talon-Reasoning` verbatim in `agent_reasoning`, unscanned, even under `block` [run]; up to the 1 MiB header limit [code] | `evidence.db` | None | Unbounded, not erasable without breaking the signature | as evidence | exported with evidence |
| PII findings | Entity types, counts, field paths, byte offsets, salted 64-bit value digests; never raw values from the scanner [run] | `evidence.db` (`classification`, `data_flow`) | None; digests are confirmable from the record itself [run] | Unbounded | as evidence | exported |
| Tool arguments (LLM traffic) | Not persisted; tool names and a PII observation summary only (`tool_governance`, `classification.tool_content`) [run] | `evidence.db` | — | Unbounded (summary) | as evidence | exported |
| Tool results (LLM traffic) | Not persisted [run]; governed MCP results forwarded after scan, not stored [code] | — | — | — | — | — |
| Action payloads (Action Gateway / governed MCP) | Yes until the operation is terminal [code] | `evidence.db` `action_payloads` | AES-256-GCM, key derived from the vault key, explicit `key_version` [code] | Purged (ciphertext dropped) at terminal state; open operations unbounded [code/doc] | Reviewer (`talon approvals show`), the requesting use case | Purge automatic; digests stay in evidence |
| Approval decisions | Reviewer principal/credential id, group, free-text **reason** (may quote arguments) [code] | `action_approvals`, evidence `action_lifecycle` | None | Unbounded | Reviewer, requesting application, host operator; console withholds the reason [doc] | exported with evidence |
| Session identifiers | Client `X-Talon-Session-ID` or `sess_<correlation>`; a `sessions` row only for client-supplied ids [run] | `evidence.db` `sessions`, `session_stage_counts`, `session_applications`; evidence `session_id` | None | `sessions`: `audit.retention_days` after last update (daily sweep, first run 24 h after start) [code]; `session_applications` never purged [code]; evidence copy unbounded | Admin, own agent | Deleted by the sweep; evidence copy stays |
| Workflow / correlation identifiers | Client `X-Correlation-ID` becomes `correlation_id` verbatim [run]; MCP `_meta` ids as attribution [doc] | `evidence.db`, info-level logs [run] | None | Unbounded | as evidence | exported |
| Provider credentials | Yes [run] | `secrets.db` `secrets` (+ `secret_value_versions`, `secret_access_log` per read) | AES-256-GCM under `TALON_SECRETS_KEY`, per-entry nonce [run] | Until `talon secrets delete`; access log unbounded [code] | Never returned by any API or CLI [code]; injected upstream only; ACL per tenant/agent (allow-all unless scoped — warned) [run] | `secrets list` = metadata only; delete supported |
| Use-case credentials | Yes, **reversibly encrypted** (not hashed) [run] | `secrets.db` | AES-256-GCM | Until deleted | Shown once at registration; in memory of every `serve` | Replace via `secrets set`; not exportable |
| Admin / approver credentials | Admin key: environment / `talon.env` only, never stored [code]; approver credentials: 256-bit, versioned, revocable [doc] | env; `evidence.db` approver tables | n/a / stored as verifier material [doc, not verified] | — | Host | — |
| Signed evidence | Yes | `evidence.db` | HMAC-SHA256 integrity only, no encryption | Unbounded | as above | export; `audit verify --file` |
| Cost and token records | Estimate (500 in/500 out at table price) and actual per record; session totals [run] | `evidence.db`, `sessions` | None | Evidence unbounded; session rows per retention | Admin, own agent (`/v1/costs`) | `talon costs`, `/v1/costs/export` |
| Operational logs | stderr (zerolog); at info: correlation ids (incl. client-supplied), agent/tenant, tool names removed/kept, PII **types**, model-list counts; no prompt text, no keys [run]. Debug: LLM-scanner reply head (≤300 chars) [code] | Operator's log pipeline | Operator | Operator | Operator | Operator |
| Runtime records | Per-process heartbeat: pid, host name, listen address, config digests, agent names/policy digests, key counts, HMAC fingerprint of the signing key [run] | `data/runtime/*.json` | None | 7 days after the process stops [doc] | Host, console | — |
| OpenTelemetry | Opt-in `--otel`: spans/metrics with model, token counts, ids; **stdout only** [code] | stdout | — | Operator | Operator | — |
| Backups | `evidence.db`, `secrets.db`, `memory.db`, `config/` (gateway config + agent files), `manifest.json`; **no keys, no `talon.env`** [run] | Operator-chosen directory | Vault entries stay encrypted; evidence plain | Operator | Operator | `backup verify` checks every signature and vault entry [run] |
| Transmitted off-host | Provider: the (possibly redacted) request and the provider credential [run]; external PII scanner (if configured): text to scan, no authentication [doc]; cost webhook (if configured) [doc]. Model discovery (v1.18) calls the provider's `/models` with the provider key, without evidence [run] | — | TLS if the base URL is https | — | — | — |

## What this means for a review

- **Prompt and response text is not stored by the gateway.** It is held in memory while it is scanned. The native runner and the experimental semantic cache are the exceptions noted above.
- **Evidence is kept without limit and cannot be erased** without breaking its signature. `audit.retention_days` removes session rows only. Plan archival and access control for `evidence.db` as you would for any audit log.
- **Some client-supplied text is stored verbatim.** The `X-Talon-Reasoning` header and `X-Correlation-ID` are examples. Do not put personal data in them.
- **Credentials:**
  - provider keys and use-case keys are encrypted at rest (AES-256-GCM) under `TALON_SECRETS_KEY`, and are never returned by any API;
  - the admin key lives only in the environment or the installation's key file;
  - there is no rotation for `TALON_SIGNING_KEY` or `TALON_SECRETS_KEY` ([LIMITATIONS.md](../../LIMITATIONS.md)).
- **What a signature proves, and what it does not:** [LIMITATIONS.md](../../LIMITATIONS.md) and [evidence integrity](evidence-integrity-spec.md).
- **Trust boundaries, and what bypasses Talon:** [threat model](threat-model.md). In short, Talon governs only the requests sent to it with a use-case key; a direct call to a provider with another credential is neither seen nor controlled.
