# Evidence Integrity Specification

**Status:** stable · **Version:** 1.17 · **Scope:** the signed evidence record produced by Talon.

> **Unreleased:** on `main`, not in v1.18.6 or earlier. Spec versions 1.13 to 1.17 are on `main` only. v1.18.6 and earlier write spec 1.12 records and cannot verify a record that carries a 1.13 or later field; the 1.12 specification is [the v1.18.6 copy of this page](https://github.com/dativo-io/talon/blob/v1.18.6/docs/reference/evidence-integrity-spec.md).

This is the normative specification for how a Talon evidence record is serialized,
signed, and verified. It is written so that anyone holding the installation's signing key
can verify a Talon record — or reproduce a signature — from this document alone, without reading the
Go source. Verification needs the key, and whoever holds it can also sign: see §9 for what a valid signature does and does not prove.

The normative source of the record shape is the `Evidence` struct in
[`internal/evidence/store.go`](../../internal/evidence/store.go); the signing and
verification primitives are in
[`internal/evidence/signature.go`](../../internal/evidence/signature.go). Where this
document and the source disagree, the source is authoritative — please file an issue so
the spec can be corrected.

> **Integrity, not correctness.** A valid signature proves that the record was signed
> with the deployment's configured key and has not been modified since signing. It does
> **not** prove that the policy decision, model response, tool result, or operator
> configuration was correct. See [LIMITATIONS.md](../../LIMITATIONS.md).

## 1. Overview

```
record (signature = "")  ──serialize──▶  canonical bytes  ──HMAC-SHA256(key)──▶  mac
                                                                                  │
                                              signature = "hmac-sha256:" + hex(mac)
```

Signing happens once, at record creation (`Store.Store` in
[`internal/evidence/store.go`](../../internal/evidence/store.go)). Verification recomputes
the signature from the stored record and compares it in constant time
(`Store.VerifyRecord`). The signing key never leaves the operator's deployment.

## 2. Record fields

A record is a single JSON object. Every field listed below is covered by the signature.
Fields marked **always** are always present; fields marked **optional** are omitted when
they hold their zero value (see [§3.3](#33-omitempty-rules)).

Top-level fields, **in serialization order** (this order is significant — see
[§3.2](#32-field-order)):

| # | JSON key | Type | Presence |
|---|----------|------|----------|
| 1 | `id` | string | always |
| 2 | `correlation_id` | string | always |
| 3 | `session_id` | string | optional |
| 4 | `stage` | string | optional |
| 5 | `candidate_index` | number | optional |
| 6 | `judge_score` | number | optional |
| 7 | `selected` | bool | optional |
| 8 | `timestamp` | string (RFC 3339) | always |
| 9 | `tenant_id` | string | always |
| 10 | `agent_id` | string | always |
| 11 | `team` | string | optional |
| 12 | `invocation_type` | string | always |
| 13 | `request_source_id` | string | optional |
| 14 | `policy_decision` | object | always |
| 15 | `classification` | object | always |
| 16 | `attachment_scan` | object | optional |
| 17 | `tool_governance` | object | optional |
| 18 | `execution` | object | always |
| 19 | `model_routing_rationale` | string | optional |
| 20 | `secrets_accessed` | array(string) | optional |
| 21 | `upstream_auth_mode` | string | optional |
| 22 | `upstream_key_source` | string | optional |
| 23 | `upstream_key_fingerprint` | string | optional |
| 24 | `gateway_annotations` | array(string) | optional |
| 25 | `memory_writes` | array(object) | optional |
| 26 | `memory_reads` | array(object) | optional |
| 27 | `audit_trail` | object | always |
| 28 | `compliance` | object | always |
| 29 | `agent_reasoning` | string | optional |
| 30 | `agent_verified` | bool | optional |
| 31 | `observation_mode_override` | bool | optional — LEGACY, no longer written since #442; retained at the same position for verification of historical records |
| 32 | `shadow_violations` | array(object) | optional — LEGACY, no longer written since #442; retained at the same position for verification of historical records |
| 33 | `status` | string | optional |
| 34 | `failure_reason` | string | optional |
| 35 | `signature` | string | always |
| 36 | `routing_decision` | object | optional |
| 37 | `cache_hit` | bool | optional |
| 38 | `cache_entry_id` | string | optional |
| 39 | `cache_source_correlation_id` | string | optional |
| 40 | `cache_similarity` | number | optional |
| 41 | `cost_saved` | number | optional |
| 42 | `plan_review` | object | optional |
| 43 | `retry_attempt` | string | optional |
| 44 | `explanations` | array(object) | optional |
| 45 | `plan_id` | string | optional |
| 46 | `graph_run_id` | string | optional |
| 47 | `data_flow` | object | optional |
| 48 | `egress_decision` | object | optional |
| 49 | `failover` | object | optional |
| 50 | `orchestration` | object | optional |
| 51 | `session_budget` | object | optional |
| 52 | `cost_budget` | object | optional |
| 53 | `workload_identity` | object | optional |
| 54 | `enforcement` | object | optional |
| 55 | `action_lifecycle` | object | optional |
| 56 | `pricing_activation` | object | optional |
| 57 | `consumer` | object | optional |
| 58 | `context_mounts` | array | optional |

Nested objects (`policy_decision`, `classification`, `execution`, `audit_trail`,
`compliance`, and the optional objects) follow the same encoding rules recursively; their
field order and `omitempty` behavior are defined by their Go structs in
[`internal/evidence/store.go`](../../internal/evidence/store.go). The audit-critical
nested fields are:

- `policy_decision`: `allowed` (bool), `action` (string), `reasons` (array, optional),
  `policy_version` (string), and `policy_digests` (object, optional; gateway
  decisions) — SHA-256 digests of the `organization`, `agent`, `provider`, and
  `effective` policy components, so an auditor can prove which exact policy
  state produced the decision (#266). Part of the signed payload.
- `classification`: `input_tier`, `output_tier` (numbers), `pii_detected` (array,
  optional), `pii_redacted` (bool), and optional output-scan fields. The optional
  `scanner` object identifies the scan engine behind the verdict: `engine`
  (detector identity, e.g. `talon-regex` or the configured external engine
  name), `type` (`regex` | `presidio` | `http` | `llm`), and optional
  `version`, `scan_duration_ms`, and `failure` (adapter failure kind —
  `timeout`/`transport`/`status`/`decode`/`validation` — when a scan failed:
  a fail-closed block for preventive actions, an incomplete observation for
  `warn`). Entity types only; never raw PII text or raw engine errors. The
  optional `tool_content` object (spec 1.5, #212) records the
  observation-only PII scan of tool-related request content (`scanned`,
  `has_pii`, `entity_types`, `entity_count`); detection is evidence-only and
  never influences allow/deny or redaction in this version. The optional
  `response_scan` object (spec 1.10, #476), appended after `tool_content`,
  states how the response-side PII control was applied: `action`
  (`warn` | `redact` | `block`), `enforcement`
  (`post_delivery_observation` — a streamed response delivered as it arrived
  and scanned afterwards; `observation` — a non-streaming response scanned
  before the write but never altered; `preventive` — held until the verdict
  and possibly redacted or withheld; `preventive_per_unit` — a streamed
  response inspected unit by unit while the external runtime held each unit,
  withheld from the first unit carrying PII on, never redacted; prevention is
  per unit, a value split across units is caught at the unit completing it),
  optional `streamed` (bool), `status`
  (`complete` | `incomplete`), optional `incomplete_reason`
  (`capture_limit_exceeded` | `upstream_error` | `client_cancelled` |
  `scanner_unavailable` | `no_text_content`), and optional `bytes_observed` /
  `capture_limit` (numbers, streamed observations only). It is omitted when
  no response scan ran (`allow`). `output_pii_detected` / `output_pii_types`
  keep describing what was found; with `status: incomplete` their absence
  means "not fully observed", never "clean".
- `execution`: `model_used` (string), `cost` (number), `tokens` (object),
  `duration_ms` (number), plus optional fields. `original_model` (string) is
  the requested model when another one produced the result: a native run
  under cost degradation, or, since v1.18.6, a provider that answered with a
  fallback model. `tokens` carries `input` and
  `output` always, plus optional `cache_read` / `cache_write` prompt-cache
  token counts (spec 1.7, #196), and optional `cache_write_extended`,
  `cache_reported` and `cache_incomplete` (spec 1.15, #584). `cache_write_extended` is the part of
  `cache_write` the provider reported in its extended retention class (an
  Anthropic 1-hour write, an OpenAI 12-hour write): a part of the write
  count, never an addition to it. `cache_reported: true` states that the
  provider's usage block carried its documented cache fields as valid
  numbers, so a `cache_read` or `cache_write` absent from that record is a
  reported zero. An OpenAI block with its read count and no write count is
  such a report only when the record's rates have no cache-write rate,
  standard or extended (a read-only cache); for a model that charges writes, or rates that are not
  known, the write count is missing and the report is not complete. Without
  `cache_reported` an absent count is unknown: the provider sent no
  cache telemetry, a write came without its retention class, or the record
  was written before the field existed. `cache_incomplete: true` states that
  the record carries a cache count above zero that is not a complete report
  (a read without the provider's write field, a write in an unknown retention
  class, a write count Talon does not interpret beside a read): the counts
  are what the provider said and are priced, and the record's cache figures
  are a lower bound. A record never carries both facts. A record with cache
  counts and neither fact was written before completeness was recorded and
  is read as it always was. Optional `pricing_basis` records how `cost`
  was derived (`table` | `cache_fallback_input_rate` |
  `cache_write_retention_estimate` |
  `cache_fallback_and_write_retention_estimate` | `default_estimate`, and
  for delegated requests `awaiting_settlement` | `estimate_no_usage` |
  `estimate_unsettled` | `late_reconciliation` | `estimate_pricing_unrecoverable`; a native run or a
  gateway request whose provider reported no valid usage records `estimate_no_usage`
  too, on `main`; v1.18.6 and earlier gateway records say `table` for it) and `pricing_known` is true
  only when the model was priced from the table. Optional
  `pricing_revision`, `pricing_digest` and `pricing_rates` (spec 1.13, #583)
  identify the pricing the amount was calculated with: the revision the
  pricing declared (absent when it declared none), the `sha256:` semantic
  digest of its effective values, and, when the amount was priced from
  usage, that model's rates (`input_per_1m`, `output_per_1m`,
  `cache_read_per_1m`, `cache_write_per_1m`; a zero cache rate means cache
  tokens were priced at the input rate; and, since spec 1.15, optional
  `cache_write_extended_per_1m`, present only when the pricing declares an
  extended write rate, and optional `highest_prompt_tier`, present and true
  only when the pricing declares those rates to be the highest prompt-length
  tier of a model the provider prices by prompt length: the amount is then
  an upper estimate, not the provider's charge). For a model whose pricing
  states its prompt tiers, these are the rates of the tier the reported usage
  selected, and nothing else marks the record. Appended after `pricing_known`. A
  record without them was written before pricing provenance: its pricing is
  unknown and it is never repriced. `pricing_rates` is also absent when
  `cost` adds up the rates of more than one model, or of more than one prompt
  tier of a model that ran several times for one answer. A delegated settlement carries its
  admission's revision, digest and `currency`, also after a restart with
  other pricing.
- `audit_trail`: SHA-256 `input_hash` / `output_hash` content digests.
- `compliance`: `frameworks` (array) and `data_location`.
- `status` (optional): the generic outcome of the recorded invocation, one
  of `queued` | `running` | `completed` | `failed` | `terminated` |
  `blocked` | `denied` | `unknown` | `cancelled`. An **empty or omitted
  `status` means `completed`**: historical records were written without
  the field and keep that meaning; verifiers and consumers must preserve
  it. Writers of any non-final or ambiguous outcome set the value
  explicitly. `unknown` (#458) means the governed effect may or may not
  have happened and no trustworthy outcome exists — it is never
  `completed`; `cancelled` means the operation closed before any effect
  (rejected, expired or invalidated approval). `action_lifecycle` records
  set `status` on every transition (`queued` while authorized or awaiting
  approval, `running` while an attempt executes, then the terminal value
  mirrored from `action_lifecycle.operation_status`).
- `cache_source_correlation_id` (optional, #266): on a cache hit, the
  `correlation_id` of the record whose answer was served. It was inserted
  after `cache_entry_id` rather than appended, so it is serialized at
  position 39; records without it are unaffected.
- `data_flow` (optional): `detector` (string, optional) and `items` (array of
  objects linking classified data sources to destinations). Each item carries
  `source`, `source_detail` (optional), `tier`, `entity_types` (sorted array,
  optional), `entity_count` (optional), `value_digests` (sorted array of
  per-request salted SHA-256 prefixes, optional — never raw values),
  `entity_attributions` (optional array of compact attribution objects:
  `type`, `field_path` (optional), `start` (optional), `end` (optional),
  `attributes` (optional)),
  `disposition`, and a `destination` object (`kind`, `name`, `model`,
  `endpoint`, `region`; the last three optional). For a native run on
  `main`, not in v1.18.6 or earlier, `name` and `region` of an
  `llm_provider` destination are the configured provider entry and the
  region the destination decision judged it by: the values of
  `egress_decision.provider` / `.region` and of the run's `failover`
  records: `unknown` for an entry at a `base_url` that is not its
  vendor's and whose region no gateway entry states. v1.18.6 records the
  provider type and its registry region there. `routing_decision.selected_provider` stays the provider type. No
  field is new and stored records verify unchanged.
- `egress_decision` (optional): outcome of the egress policy
  (data tier × destination) for a gateway request and, on `main` and not
  in v1.18.6 or earlier, for a native run (no new field). Fields: `tier` (number), `provider` (string),
  `region` (string, optional), `decision` (`"allow"` or `"deny"`),
  `matched_rule` (string, optional — e.g. `tier_2:allowed_regions` or
  `default_action`), and `reason` (string, optional — machine code such as
  `egress_tier_destination_disallowed`). Present only when an egress policy
  is configured for the agent; recorded for allowed and denied requests so
  the control's execution can be evidenced. `source` (string, optional) is
  the layer that decided: `organization` or `agent`.
  `retention` (object, optional, spec 1.17; on `main`, not in v1.18.6 or
  earlier) is present when a provider retention limit applies to the
  request, whatever the outcome: `declared_days` (number, optional: the
  days the operator declares for the provider entry, absent when the entry
  declares none, `0` when it declares `0`), `max_days` (number: the limit
  in force, the lower of the two layers'), `source` (`organization` or
  `agent`: the layer that set that limit, the organization when both set
  it) and `decision` (`allow`, or `deny` when the declared days exceed the
  limit or none are declared). When the limit alone refuses the
  destination, `decision` of `egress_decision` is `deny`, `matched_rule`
  is `max_provider_retention_days`, `reason` is
  `egress_provider_retention_disallowed` and `source` is the limit's
  layer; a tier rule that also refuses takes these fields and
  `retention` still records its own outcome. `declared_days` is a
  declaration, signed as declared: the record does not show how long a
  provider kept anything.
- `failover` (optional): provider fallback-chain context (#191). Present when
  error-driven failover produced a failed-attempt record, a fallback decision,
  or a fail-closed outcome. Fields are defined by the `FailoverContext` Go
  struct; see the failover verifier (`talon audit verify --failover`). Spec
  1.9 adds the optional `retry` field at the struct's end (#139): the
  same-provider retry ordinal of a failed attempt (0/absent = first attempt,
  1 = first retry) — additive per the nested append rule.
- `orchestration` (optional): client-asserted coding-orchestration identity
  (#194). Fields: `session_id`, `agent_id`, `parent_agent_id`, `client`
  (adapter-detected: `"claude-code"`, `"codex"`, or `"generic"`),
  `session_source` (`client_asserted` | `vendor_asserted` | `synthetic`), and
  `provenance` (always `"client_asserted"` in this version). Attribution
  metadata only — as trustworthy as the agent whose key was presented;
  never a policy input. All fields optional/omitempty.
- `session_budget` (optional, spec 1.8, #198): the numbers a
  `session_budget_exceeded` gateway deny was decided on. Fields: `limit` (the
  agent's `max_session_cost` at evaluation time), `spent` (accumulated
  session spend the deny rule saw), `estimate` (the pre-request estimate added
  to spend). Present only on session-budget deny records — every such deny is
  enforced with zero provider dispatch (#442); historical records from the
  removed shadow posture carry the reason in the legacy `shadow_violations` (#442)
  field instead. Appended after `orchestration` per the §2 append rule.
- `cost_budget` (optional, spec 1.9, #144): the agent/org budget-window
  context a cost-control event was decided on. Fields: `period` (`"daily"` |
  `"monthly"`), `limit` (the BINDING cap — the tightest of the per-agent
  resolved cap and the org ceiling, the same denominator enforcement uses),
  `spent` (window spend at evaluation time), `estimate` (number, optional —
  the pre-request estimate; deny records only), `threshold_pct` (number,
  optional — the crossed warning threshold; `budget_threshold` records only).
  Present on two record kinds: budget hard-stop denials
  (`budget_exceeded` reasons), and warning-threshold crossing records with
  `invocation_type: "budget_threshold"` — a signed fact written ONCE per
  crossing per budget window (record class `operator_event`, so it never
  counts as request traffic). Appended after `session_budget` per the §2
  append rule; pre-1.9 record signatures remain valid.
- `workload_identity` (optional, spec 1.11, #457/#482): the outcome of
  verified workload-identity federation at ingress. Fields: `status`
  (`verified` | `failed` | `absent` | `asserted` — `asserted` marks
  imported/asserted identity facts Talon never verified), `runtime`
  (configured verification source, e.g. `openshell`), `auth_method`
  (`jwt_eddsa`), `issuer`, `subject`, `principal_id`, `audience`, `binding`
  (`agent_config` — the principal → use-case binding came from the agent's
  own trusted configuration), `failure_code` (stable
  `workload_identity_*` code), `verified_at` (RFC 3339). Safe facts only:
  never the raw credential, signature or key material. Appended after
  `cost_budget` per the §2 append rule.
- `enforcement` (optional, spec 1.11, #146/#482): who owned the
  prevention/observation boundary for this record. Fields: `mechanism`
  (`intercept` | `delegate` | `verify`), `boundary` (`talon` |
  `external_runtime`), `decision_authority` (`talon` | `external_runtime`),
  `provenance` — literal enforcement provenance: `talon_enforced` (Talon
  owned the boundary and observed the outcome), `delegated_expected`
  (Talon decided and returned the verdict through a configured runtime
  hook; enforcement expected, not observed), `external_asserted`
  (unsigned/unverified external statement, e.g. an operator-imported log),
  `external_verified` (cryptographically or authoritatively verified
  receipt), `client_asserted` — optional `decision_returned_via` (the
  configured channel Talon returned a delegated decision through), optional
  `runtime` object (`type`, `id`, `policy_ref`, `reference`, `request_id`
  — safe references to the external runtime, never tokens), and optional
  `receipt` object (`kind`, `digest`, `verified`, `detail`) describing an
  externally produced fact Talon consumed; `verified` is true only when
  Talon cryptographically verified the receipt itself. **Absent means the
  legacy default:** Talon intercepted on its own gateway/MCP boundary
  (`talon_enforced`). A valid Talon signature proves Talon recorded the
  claim, not that an external runtime enforced it. Appended after
  `workload_identity`.
- `action_lifecycle` (optional, spec 1.12, #458): one transition of a
  governed action operation (invocation type `action_lifecycle`, record
  class `action_event`). Every record of one operation shares the
  operation's resource id as `correlation_id`. Fields: `event`
  (`operation_established` | `operation_conflict` | `approval_requested` |
  `approval_decided` | `attempt_claimed` | `attempt_armed` |
  `attempt_completed` | `authorization_refused`), `sequence` (operation-
  local, gap-free, 1 = establishing record), the exact identity
  (`operation_id`, `operation_ref`, `action`, `digest`, `schema_digest`,
  `policy_digest`, `binding_profile`, `execution_profile`,
  `destination_id`, `identity_source`), the separate state axes (`verdict`,
  `matched_rule_id`, `matched_rule_source` (`company` | `use_case`, the
  layer whose rule produced the verdict, derived from the persisted rule
  id — #425), `operation_status`, `approval_id`, `approval_status`,
  `approver_groups`, `approval_expires_at`), the authenticated reviewer
  (`reviewer_principal`, `reviewer_group`, `decision_reason` — never a
  display name from a request), and attempt facts (`attempt_id`,
  `attempt_ordinal`, `attempt_status`, `idempotency_key`,
  `dispatch_boundary`, `dispatch_armed` (durable pre-effect marker: intent,
  never observation), `request_written` and `response_observed` (the
  dispatcher's own observations, recorded only at completion and false
  after a crash), `http_status`, `result_provenance` = `observed` (response
  matched the trusted success contract) | `unknown` | `not_dispatched`,
  `outcome_code`, `outcome_ref`, `refusal_code`, `session_association`
  (spec 1.14, #644: `validated` when the record's `session_id` was verified
  at establishment against an existing session with the caller's owner;
  absent when the id is the client's own correlation and proves no session
  membership, as on every record written before the field); reviewer facts
  `reviewer_principal` (principal id), `reviewer_tenant`,
  `reviewer_subject`, `reviewer_group`, `reviewer_credential_id`,
  `reviewer_credential_version`; identity facts `definition_digest` and
  `projection_digest`). These answer distinct questions on purpose: who
  decided (verdict), whether a human decided (approval axis), whether
  Talon armed a dispatch (`dispatch_armed`), what Talon observed
  (`request_written`, `response_observed`), and how the result is known
  (`result_provenance`); none of them is an enforcement-provenance value. Raw arguments never appear; the digest and
  the reviewer projection are the permanent record. Beyond per-record
  signatures, `talon audit verify --operation <id>` checks lifecycle
  consistency (order, sequence, constant digests, approval before claim,
  claim before arm before completion, observed write and response for a
  succeeded attempt, no attempt after a closed operation, reviewer tenant
  equal to the operation tenant) so individually valid records cannot
  describe an impossible lifecycle. Appended after `enforcement`.
- `pricing_activation` (optional, spec 1.13, #583): set only on the
  installation event `pricing_activated` (tenant `system`, agent
  `talon-serve` for each `talon serve` start or `talon-run` for the first
  `talon run` / `talon plan execute` of a distinct pricing, record class
  `config_event`): `source` (`embedded` | `file`), `path`, `version`, `revision`,
  `digest`, `currency` and `fallback_reason` (`missing` | `unreadable` |
  `invalid` when the embedded catalogue is active instead of the configured
  file). It records the pricing the process loaded, not the file on disk.
  A history record is used to establish revision history only after its
  signature verifies. Appended after `action_lifecycle`.
- `consumer` (optional, spec 1.14, #644): the consumer principal that the
  credential presented with the request or action authenticates, from the
  operator's principal mapping: `principal_id` (stable, opaque,
  tenant-scoped; never an email address or a name), `principal_type`
  (`human` | `service`), `department` and `team` (optional; the values
  configured when the record was written, so a later transfer does not
  change earlier records), and `credential_ref` (the name of the vault
  secret the credential resolved from; never key material). On an
  `action_lifecycle` record it is the consumer that established the
  operation, on every transition, including those a reviewer or Talon
  itself caused. **Absent means unknown:** a shared use-case key, an
  execution path that establishes no consumer, or a record written before
  the field. It is attribution, never a policy input. Appended after
  `pricing_activation`.
- `context_mounts` (optional, spec 1.16): the shared context mounts
  (`context.shared_mounts`) a native run was given, in configuration order:
  `name`, `tier` (the highest of the configured classification, the
  `<classified:tier_N>` tags and the tier of the PII found in the mount),
  `pii_types` (sorted) and `private_sections` (the number of `<private>`
  sections). On a run refused `context_mount_unavailable` it holds only the
  mount that could not be read or scanned, with `unavailable: true`. Never
  mount text. Every record the run writes after loading its mounts carries
  it. **Absent** means the run had no mounts, the record is not a native
  run, or it was written before the field. Appended after `consumer`.

## 3. Canonical serialization

The canonical byte sequence is the JSON encoding of the record with the `signature` field
set to the empty string `""`. It is produced by Go's `encoding/json.Marshal`; a faithful
re-implementation in any language must reproduce the following rules byte-for-byte.

### 3.1 Object form

- A single JSON object, UTF-8 encoded.
- **No insignificant whitespace** between tokens (no spaces after `:` or `,`).
- **No trailing newline** (the encoder is `json.Marshal`, not a streaming `Encoder`).

### 3.2 Field order

Object members appear in the struct declaration order shown in [§2](#2-record-fields), not
alphabetical order. Go's `encoding/json` emits struct fields in declaration order; any
re-implementation must use the same fixed order. (There are no Go `map` fields at the top
level, so ordering is fully deterministic.)

### 3.3 `omitempty` rules

A field tagged `,omitempty` is omitted entirely when it holds its Go zero value:
`""` for strings, `0` for numbers, `false` for booleans, and `null`/length 0 for
pointers, slices, and maps. Note: Go's `omitempty` does **not** omit empty *structs*, so
the **always**-present object fields (e.g. `policy_decision`) are emitted even when their
sub-fields are zero.

The `signature` field is **not** tagged `omitempty`. In the canonical (pre-signing) form
it is therefore always present and serialized as `"signature":""`.

### 3.4 String, number, and time encoding

- **Strings** use standard JSON escaping, with Go's default **HTML escaping enabled**:
  `<` → `\u003c`, `>` → `\u003e`, `&` → `\u0026`, and U+2028 / U+2029 → `\u2028` /
  `\u2029`. A re-implementation must apply the same escaping or signatures will not match.
- **Timestamps** (`timestamp`) are RFC 3339 / ISO 8601 with up to nanosecond precision,
  the output of Go's `time.Time.MarshalJSON` (e.g. `2026-06-02T21:15:02.123456789Z`).
  Trailing-zero fractional digits are trimmed.
- **Numbers** use Go's default `encoding/json` formatting (integers without a decimal
  point; floats in the shortest round-trippable form).

## 4. Signing procedure

Given the canonical bytes `C` from [§3](#3-canonical-serialization) and the resolved key
`K` from [§6](#6-key-resolution):

1. Compute `mac = HMAC-SHA256(K, C)` (RFC 2104, SHA-256).
2. Encode `mac` as **lowercase** hexadecimal (64 hex characters).
3. The signature string is the literal prefix `hmac-sha256:` followed by that hex string,
   e.g. `hmac-sha256:9f86d081884c7d65...`.
4. Set the record's `signature` field to this string and persist the record.

See `Signer.Sign` in [`internal/evidence/signature.go`](../../internal/evidence/signature.go).

## 5. Verification procedure

Given a stored record `R` whose `signature` field holds `S`:

1. Save `S`, then set `R.signature = ""`.
2. Recompute the canonical bytes `C'` from `R` per [§3](#3-canonical-serialization).
3. Compute `expected = "hmac-sha256:" + hex(HMAC-SHA256(K, C'))`.
4. The record is **valid** iff `expected == S`, compared in **constant time**
   (`hmac.Equal` over the full prefixed strings). Restore `R.signature = S`.

5. For a record read from a Talon store row, the row's indexed columns `id`,
   `correlation_id`, `timestamp`, `tenant_id`, `agent_id`, `invocation_type` and
   `session_id` must equal the same fields of `R`; `timestamp` is compared as an
   instant. A NULL `session_id` is not compared: rows written before the column
   existed (v1.2.x) hold NULL, and every later write stores a value. These columns are outside the signature; a row
   whose columns differ is **invalid**, and the reason names the columns, never
   their values (`Evidence.ColumnMismatch`). A record from an export file has no
   columns and is verified by steps 1–4 alone.

Any post-signing modification to any field — timestamp, cost, PII findings, policy
decision, etc. — changes `C'` and causes verification to fail. See `Store.VerifyRecord` in
[`internal/evidence/store.go`](../../internal/evidence/store.go).

### CLI

```bash
talon audit verify <evidence-id>        # verify one record from the live store
talon audit verify --file export.json   # verify a signed export offline
```

The file verifier reports total / valid / invalid / missing-signature / unparseable
counts and exits non-zero if any record fails. See
[Evidence store](../explanation/evidence-store.md) and the
[compliance export runbook](../guides/compliance-export-runbook.md).

## 6. Key resolution

The signing key is supplied via `TALON_SIGNING_KEY` (or configuration). It is interpreted
by `resolveSigningKey` in
[`internal/evidence/signature.go`](../../internal/evidence/signature.go):

- If the value is **64 or more characters, even length, and all hexadecimal**, it is
  hex-decoded to raw bytes, which must be **at least 32 bytes**.
- Otherwise the value's **raw UTF-8 bytes** are used directly, and must be **at least 32
  bytes**.

The same `K` is used for signing and verification (symmetric HMAC). Custody, rotation, and
backup of the key are operator responsibilities; see [LIMITATIONS.md](../../LIMITATIONS.md).

## 7. Reproducibility test

The round-trip property — that following this spec independently produces a signature the
verifier accepts, and that tampering is detected — is asserted by
`TestEvidenceIntegritySpecRoundTrip` in
[`internal/evidence/integrity_spec_test.go`](../../internal/evidence/integrity_spec_test.go).
It serializes a record per [§3](#3-canonical-serialization), signs it per
[§4](#4-signing-procedure), verifies it with an independently constructed signer and with
`Store.VerifyRecord`, and confirms that mutating a field invalidates the signature.

## 8. Changelog

> **Unreleased:** on `main`, not in v1.18.6 or earlier. Entries 1.13 to 1.17 below.

- **1.17** — added optional nested field `egress_decision.retention`,
  appended after `egress_decision.source`: what a provider retention limit
  made of the destination, with members `declared_days` (optional),
  `max_days`, `source` and `decision` in that order. Additive and
  backward-compatible per the append rule: a record without it, which is
  every record of an installation that sets no limit, keeps identical
  canonical bytes and verifies unchanged; historical records are not
  rewritten. A verifier built for 1.16 or earlier cannot verify a record
  that carries it. A record refused by the limit alone carries
  `matched_rule: max_provider_retention_days` and the new `reason` value
  `egress_provider_retention_disallowed`.

- **1.16** — added optional top-level field `context_mounts`, appended after
  `consumer`: the context mounts of a native run, with each mount's tier,
  PII types and number of `<private>` sections, or the mount that refused
  the run. Additive and backward-compatible per the append rule: a record
  without it keeps identical canonical bytes and verifies unchanged;
  historical records are not rewritten. A verifier built for 1.15 or
  earlier cannot verify a record that carries it.

- **1.15** — added optional nested fields `execution.tokens.cache_write_extended`,
  `execution.tokens.cache_reported` and `execution.tokens.cache_incomplete`,
  appended in that order after `execution.tokens.cache_write`, and optional
  `execution.pricing_rates.cache_write_extended_per_1m` and
  `execution.pricing_rates.highest_prompt_tier`, appended in that order after
  `cache_write_per_1m` (#584). `execution.pricing_basis` gains the value
  `cache_write_retention_estimate`: priced from the table, with a cache-write
  amount that is an estimate (extended-retention writes at the standard write
  rate because the pricing declares no extended rate, or writes of an unknown
  retention class at the highest write rate declared), and the value
  `cache_fallback_and_write_retention_estimate` for a price that is both
  that and `cache_fallback_input_rate`. Additive and
  backward-compatible per the append rule: a record without the fields keeps
  identical canonical bytes and verifies unchanged. Historical records are
  not rewritten, and none is reinterpreted: a record without `cache_reported`
  keeps meaning "cache count unknown" when it carries no cache count, and a
  record with cache counts and no `cache_incomplete` keeps reading as a
  known count. A
  verifier built for 1.14 or earlier cannot verify a record that carries one
  of the new fields.

- **1.14** — added optional top-level field `consumer` (#644), appended
  after `pricing_activation`, and optional nested field
  `action_lifecycle.session_association`, appended after
  `action_lifecycle.refusal_code`. Additive and backward-compatible per the
  append rule: a record without them keeps identical canonical bytes and
  verifies unchanged, so every record of a shared use-case key is written
  exactly as before; historical records are not rewritten or backfilled. A
  verifier built for 1.13 or earlier cannot verify a record that carries
  either field.

- **1.13, editorial correction** — the §2 field table now lists
  `cache_source_correlation_id` at position 39, where it has been serialized
  since #266, and `pricing_activation` at position 56. The record format is
  unchanged; only the table caught up with the serialization order.

- **1.13** — added optional nested fields `execution.pricing_revision`,
  `execution.pricing_digest` and `execution.pricing_rates` (#583), appended
  after `execution.pricing_known`, and optional top-level field
  `pricing_activation`, appended after `action_lifecycle`, with installation
  event `pricing_activated`, and pricing basis value
  `estimate_pricing_unrecoverable`. Additive and backward-compatible per the append
  rule: records without them keep identical canonical bytes and verify
  unchanged; historical records are not rewritten or backfilled.

- **1.12** — added optional top-level field `action_lifecycle` (#458),
  appended after `enforcement`, plus invocation type `action_lifecycle`
  (record class `action_event`): the per-transition signed record of one
  governed action operation, with a lifecycle verifier over the chain.
  Additive and backward-compatible per the append rule. The top-level
  `status` vocabulary gained `unknown` and `cancelled` (values only — no
  canonical-form change; empty/omitted still means `completed`).
- **1.11** — added optional top-level fields `workload_identity` (#457) and
  `enforcement` (#146), appended after `cost_budget`, for the OpenShell
  reference composition (#482): verified external workload identity facts,
  and who owned the prevention boundary (`talon` vs `external_runtime`,
  `intercept`/`delegate`/`verify`, `observed`, safe runtime references,
  unverified receipts). Added invocation type `external_runtime_event`
  (record class `external_event`) for imported containment facts. Additive
  and backward-compatible: records that omit the fields keep identical
  canonical bytes and verify unchanged; a pre-1.11 verifier drops the
  unknown members on parse and therefore cannot verify records that carry
  them — use a 1.11 verifier for new records.
- **1.10** — added optional nested field `classification.response_scan` (#476):
  how the response-side PII control was applied (`action`, `enforcement`,
  `streamed`, `status`, `incomplete_reason`, `bytes_observed`,
  `capture_limit`), so a post-delivery observation of a streamed `warn`
  response is machine-distinguishable from a preventive redaction or block,
  and an incomplete observation from a clean scan. Appended after
  `tool_content` per the §2 append rule. Additive and backward-compatible:
  records that omit the field keep identical canonical bytes and verify
  unchanged (fixtures under `internal/evidence/testdata/pre_response_scan/`);
  use a 1.10 verifier for records that carry it.

- **1.9 (unchanged bytes, #442)** — fields 31 `observation_mode_override` and
  32 `shadow_violations` are now LEGACY: the live non-enforcing postures that (#442)
  produced them were removed, so new records never populate them and the
  `mode_change` / `proxy_shadow_violation` record kinds are no longer written.
  **Not a breaking change and no version bump:** both fields keep their
  positions and `omitempty` rules, canonical bytes are identical for every
  record with and without them, and historical records that carry them verify
  unchanged with the same verifier (fixtures under
  `internal/evidence/testdata/legacy_posture/`).

- **1.9** — added optional top-level field `cost_budget` (#144) and the
  optional nested field `failover.retry` (#139, same-provider retry ordinal,
  appended at the end of `FailoverContext`): the
  structured `{period, limit, spent, estimate?, threshold_pct?}` an agent/org
  budget decision was made on, carried by budget hard-stop denials and by the
  new `budget_threshold` warning-crossing records (invocation type
  `budget_threshold`, record class `operator_event` — one signed fact per
  crossing per budget window). Appended after `session_budget` per the §2
  append rule. Additive and backward-compatible: records that omit the field
  keep identical canonical bytes and verify unchanged; use a 1.9 verifier for
  records that carry it.

- **1.8** — added optional top-level field `session_budget` (#198): the
  structured `{limit, spent, estimate}` a `session_budget_exceeded` gateway
  deny was decided on. Appended after `orchestration` per the §2 append rule.
  Additive and backward-compatible: records that omit the field keep identical
  canonical bytes and verify unchanged; use a 1.8 verifier for records that
  carry it.

- **1.7** — added optional nested fields `execution.tokens.cache_read` /
  `execution.tokens.cache_write` (prompt-cache token counts) and
  `execution.pricing_basis` / `execution.pricing_known` (how the cost was
  derived), #196. Additive and backward-compatible: records that omit them keep
  identical canonical bytes and verify unchanged; use a 1.7 verifier for
  records that carry them.

- **1.6** — added optional nested field `orchestration` (#194): client-asserted
  coding-orchestration identity (`session_id`, `agent_id`, `parent_agent_id`,
  `client`, `session_source`, `provenance`) observed on gateway requests.
  Attribution metadata only, marked `provenance: "client_asserted"`; never a
  policy input in this version. Additive and backward-compatible: records that
  omit the field keep identical canonical bytes and verify unchanged; use a 1.6
  verifier for records that carry it.

- **1.5** — added optional nested field `classification.tool_content` (#212):
  the observation-only PII scan of tool-related request content (tool_use
  inputs, tool_result outputs, function-call arguments) — `scanned`, `has_pii`,
  `entity_types`, `entity_count`. Detection is evidence-only: it never
  influences allow/deny or redaction in this version. Additive and
  backward-compatible: records that omit the field keep identical canonical
  bytes and verify unchanged; use a 1.5 verifier for records that carry it.
- **1.4** — added optional nested field `classification.scanner` (external
  EntityScanner adapter support, #181): scan engine identity, type, declared
  version, scan duration, and failure kind on fail-closed blocks. Additive and
  backward-compatible: records that omit the field keep identical canonical
  bytes and verify unchanged.
- **1.3** — added optional nested field `data_flow.items[].entity_attributions`
  (compact field-path + span attribution, no raw values). This is additive and
  backward-compatible: records that omit the field keep identical canonical
  bytes and verify unchanged.
- **1.2** — added optional top-level field `egress_decision` (#47), appended
  after `data_flow`. Records signed under spec 1.0/1.1 verify unchanged (the
  field is omitted when absent, so their canonical bytes are identical). The
  established additive-field caveat applies: a verifier built against an
  earlier spec drops the unknown `egress_decision` member on parse and
  therefore cannot verify records that carry it — use a 1.2 verifier for new
  records.
- **1.1** — added optional top-level field `data_flow` (#46), appended after
  `graph_run_id`. Records signed under spec 1.0 verify unchanged (the field is
  omitted when absent, so their canonical bytes are identical). Note the
  established caveat for every additive field: a verifier built against spec
  1.0 drops the unknown `data_flow` member on parse and therefore cannot
  verify records that carry it — use a 1.1 verifier for new records.
- **1.0** — initial version.

## 9. Limitations

- HMAC is **symmetric**: anyone holding the signing key can produce valid signatures. The
  signature attests integrity under the operator's key custody, not third-party
  non-repudiation. Asymmetric signing is out of scope for this version.
- The signature does not bind the record to a specific host or instance beyond the shared
  key, and it does not attest the correctness of the decision it records.
- The indexed columns stored beside the body are checked only when a record is
  verified (§5 step 5). Reads that select, group or window by them (cost windows,
  budget admission, listings, session views) trust them, and a deleted row leaves no
  trace: per-record verification cannot prove completeness.
