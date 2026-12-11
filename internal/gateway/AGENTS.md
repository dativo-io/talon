# LLM gateway invariants

These rules apply when changing `internal/gateway/**` (the `/v1/proxy` data plane and the delegated OpenShell evaluation path).

## One decision, two surfaces

- `decidePreDispatch` (`decision.go`) is the single pre-dispatch decision for the HTTP proxy (`ServeHTTP`) and the delegated path (`EvaluateDelegated`). A new gate, precondition or annotation goes there once; never add it to one surface only.
- The deny closure releases every claim the decision took (agent in-flight reservation, session reservation). Any new reservation must be released on every exit: deny, policy error, candidate refusal, after the record committed, and on panic-free early returns in the caller.

## Budget governance is preventive and fails closed

- A configured cap is a declaration; the state it is checked against is a precondition, not an input with a default of zero. When a cap binds and that state cannot be read (evidence-store spend read, session-store read or reservation), deny `budget_unavailable` (503, retriable) with nothing dispatched and the store annotation (`agent_budget_unavailable` / `session_budget_unavailable`) on the signed deny. Exhaustion (`budget_exceeded`, `session_budget_exceeded`) and unavailability are different codes; never blur them.
- The organization baseline always binds a daily/monthly cap (100/2000 when unset), so "a cap binds" is effectively always true for gateway agents; reason about every request as capped.
- A request that cannot be priced (provider or model absent from the pricing table) is denied `pricing_unavailable` (403) under a binding cap, on the primary route and for every failover candidate. Never substitute a fallback price; `models: {}` and `inherit:` in the table are the only ways to make a provider priceable.
- Admission accounting: the session cap is enforced by atomic reservation in the session store (#144: reserve, settle, release); the agent daily/monthly caps by the process-local in-flight ledger (`agent_reserve.go`, reserve-then-read). A failover candidate is admitted at its own estimate: adjust the agent claim, re-read settled spend, reserve in the session store what the request does not hold yet (the charges its failed attempts carry plus the candidate's estimate) before the session rule runs, and hand both back if refused. A same-provider retry after an attempt that carries a charge goes through the same check (`checkCandidate`). Do not reintroduce "the primary's estimate stands for the fallback", and never dispatch a further attempt of a request without counting what its earlier attempts were charged.
- The settled spend an admission is checked against is read once per request, scoped to the requesting agent (`evidence.Store.CostDayAndMonth`, #575). Never put a tenant-wide aggregate (`CostByAgent` and the other report queries) on the request path: its cost grows with every use case of the tenant.
- Exactly one settlement per request across streaming, same-provider retries and failover, and exactly one attempt record per dispatch: the retry loop can end right after recording an attempt (a refused retry, a request context that ended during the backoff), and that attempt is not recorded again. An attempt record is written with the client's cancellation detached, like the request record: a disconnect must not drop a dispatch that happened. The request record stands for the last attempt only when that attempt has no record of its own, and adds no spend for one that never had a connection. When the evidence record fails to commit after dispatch, the session is still settled, the charge is remembered in-process (`noteUnrecorded`) and logged as `gateway_settled_cost_unrecorded`, and the record is kept (`evidenceOutage`) until the store accepts writes again; this is a documented, process-local limitation, not a promise that every charge is counted.
- No dispatch Talon knows it cannot record (#575): the HTTP proxy's request, deny and failover-attempt records go through `writeOrKeep` (via `recordEvidence`), and while a refused record is kept the gate at the top of `decidePreDispatch` refuses every model request `store_unavailable` (503, no record) on both surfaces. The first request after the store recovers writes the kept records, which is also the recovery check; there is no background worker. Budget-threshold records (re-derived on a later request) and the delegated path's records (it refuses the request whose record does not commit) are written directly.
- What a cap guarantees is stated in `LIMITATIONS.md` §7 (admission, not the provider's invoice; estimate-based; process-local ledger). Change the code and that paragraph together.

## Session ownership and consumer attribution (#644)

- An identified session has one ownership state, fixed when it is first seen: a consumer principal, or unknown (shared use-case key, delegated path, legacy). `admitSession` (`session_owner.go`) verifies or establishes it for both surfaces at the point the asserted session id is resolved. Until it admits the request, the request context carries the per-request synthetic id, so no record sits under a session the request was not admitted to. Never stamp an asserted session id on a record before admission, and never add a path that reaches the session store around it.
- Evidence outlives session rows. A session id without a row is checked against its signed member records (`evidence.Store.SessionOwner`) before a row is created; that is what stops an id from changing consumer after retention. Keep `sessionMemberSQL` (`internal/evidence/consumer.go`) the one definition of "member": correlation-only records (unvalidated action lifecycle records, MCP adapter records) are not members.
- `ownedSession` is the one place a request obtains its session row: admission, budget reservation and settlement all go through it, so nothing is reserved on or added to a session of another consumer. `GetOrCreateExternal` is for paths that establish no consumer.
- Admission is gated on the session source (`isAssertedSessionSource`), never on comparing ids: the request-only id is `sess_` + a correlation id the client may choose. `resolveOrchestration` refuses an asserted id equal to the request's own request-only id (400), which keeps `sessionMemberSQL` and the runtime in agreement. Evidence reads that claim a session's records go through `sessionRecordSQL` (internal/evidence), never a bare `session_id = ?`.
- A known ownership conflict is not budget-state unavailability: `reserveSessionBudget` reports it as `sessionView.conflict` and the request is refused 409 before dispatch whatever caps exist; after dispatch `sessionTaken` moves the record to the request's own id. Both record outside the session.
- The rule does not depend on the active configuration. A conflict is `session_owner_conflict` (409) before any reservation or dispatch and never names the owner. Unreadable signed history always fails closed with `store_unavailable`; an unreadable row fails closed when a principal could own the session (the request is principal-bound, or the generation binds any principal credential) and otherwise lets a shared-key request proceed without session state (#198). Do not add further configuration-dependent branches. A request that names no session performs no ownership read.
- `Consumer` comes from the resolved credential only (`ResolvedIdentity.Consumer`), is copied onto every record of the request, and is never a policy input. A shared-key record must serialize exactly as before the field existed.

## Registries that drop what they do not know

- Evidence annotations are allowlisted in `evidence.go`; an unlisted annotation is dropped with `dropping_unsupported_gateway_annotation`. Register before you emit.
- Machine codes come from `internal/govcode`; deny reasons carry `code: message` and `normalizeGatewayError` lifts the code into the OpenAI and Anthropic envelopes. Follow `.claude/rules/contract-surfaces.md` for the registration set.
- External runtimes wrap Talon denials in their own vocabulary (OpenShell: `middleware_denied`). The Talon code in evidence is the truth; debug from there.

## Pricing in tests

- Black-box fixtures (`internal/server`, `tests/integration`, `tests/e2e`) use the production estimator over the embedded catalog: `gateway.PricingTableEstimator(pricing.LoadOrDefault(""))`. In that catalog `ollama` is explicitly zero-cost; a test that asserts positive spend must route through a metered catalog provider.
- `testTableEstimator` (gateway unit helpers) is a known-price stand-in for synthetic providers only. A test that validates pricing behaviour uses the real table; never fake `PricingKnown`.
- `defaultCostEstimator` reports `PricingKnown=false`; a fixture that passes a nil estimator is denied `pricing_unavailable` by design.

## Proof standards

- Preventive claims count the upstream (`budgetUpstream` and similar counting handlers) and assert dispatch counts, not only status codes.
- Concurrency tests are deterministic: a fixed burst released behind a barrier, fixed estimates, separate or shared sessions as the claim requires, no sleeps. Before merging a race fix, show the test fails with the fix disabled.
- Failure-injection hooks (`budgetReadHook`, `evidenceWriteHook`) exist for the unit suite only; they must stay unexported and unset in production wiring.
