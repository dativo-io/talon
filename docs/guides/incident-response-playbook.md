# Incident Response Playbook

This playbook covers common operational scenarios when running AI agents governed by Talon. Each scenario includes immediate actions, investigation steps, and remediation. Work through the steps in order — earlier steps contain or limit blast radius, later steps prevent recurrence.

> **Scope first:** the run-control, pause, kill and in-memory override endpoints below describe native Talon run controls. Do not assume they cancel external workflows, prevent every model-gateway request, or stop an Action Gateway operation already dispatched. For external use cases, stop new work in the owning runtime, use `talon agents disable <name>` where supported, verify the active generation and denial with a synthetic request, and isolate bypass routes. Disabling is not instantaneous and does not recall in-flight effects. If a reload is rejected, the previous generation can remain active; see [operate AI use cases](operate-ai-use-cases.md). For a dispatched action with unknown outcome, reconcile with the downstream system; never blindly replay. See [Action Gateway](../reference/action-gateway.md) and [control-plane boundaries](../reference/control-plane-boundaries.md).

---

## Scenario 1: Runaway Agent

An agent is executing more tool calls than expected, looping, or consuming excessive resources.

**Immediate containment (native runs only):**

```bash
# Kill a specific run by correlation ID
curl -X POST http://localhost:8080/v1/runs/req_abc123/kill \
  -H "X-Talon-Admin-Key: $TALON_ADMIN_KEY"

# Or kill all runs for a tenant
curl -X POST "http://localhost:8080/v1/runs/kill-all?tenant_id=acme" \
  -H "X-Talon-Admin-Key: $TALON_ADMIN_KEY"

# Or lock down the entire tenant (kills active + blocks new)
curl -X POST http://localhost:8080/v1/overrides/acme/lockdown \
  -H "X-Talon-Admin-Key: $TALON_ADMIN_KEY"
```

**Investigate:**

```bash
# List active runs to see what's still running
curl http://localhost:8080/v1/runs?tenant_id=acme \
  -H "X-Talon-Admin-Key: $TALON_ADMIN_KEY"

# List recent evidence for the agent
talon audit list --agent <agent_name> --limit 20

# Show full detail for a specific evidence record
talon audit show <evidence_id>
```

**Remediate:**

1. Review the agent's `.talon.yaml` policy and tighten constraints:
   - Reduce `allowed_tools` to the minimum required set
   - Add patterns to `forbidden_patterns` that match the runaway behavior
   - Lower `rate_limits.requests_per_minute` and `rate_limits.concurrent_executions`
   - Reduce `timeout.agent_total` if the agent shouldn't run that long
2. Use runtime overrides for immediate policy tightening without redeploying:

```bash
# Disable specific tools at runtime
curl -X POST http://localhost:8080/v1/overrides/acme/tools/disable \
  -H "X-Talon-Admin-Key: $TALON_ADMIN_KEY" \
  -H "Content-Type: application/json" \
  -d '{"tools": ["dangerous_tool"], "reason": "INC-2026-042"}'

# Set stricter cost/tool limits at runtime
curl -X POST http://localhost:8080/v1/overrides/acme/policy \
  -H "X-Talon-Admin-Key: $TALON_ADMIN_KEY" \
  -H "Content-Type: application/json" \
  -d '{"max_cost_per_run": 0.05, "max_tool_calls": 5}'
```

3. If the circuit breaker tripped, reset it after applying the fix:

```go
// Go API: reset the circuit breaker for the agent
circuitBreaker.Reset(tenantID, agentID)
```

4. Lift lockdown once the fix is in place:

```bash
curl -X DELETE http://localhost:8080/v1/overrides/acme/lockdown \
  -H "X-Talon-Admin-Key: $TALON_ADMIN_KEY"
```

---

## Scenario 2: PII Leak Detected

A response or tool call contained PII that should have been caught. This may trigger GDPR notification obligations depending on severity.

**Identify scope:**

```bash
# Find all affected requests for the agent
talon audit list --agent <agent> --limit 50
# Look for evidence records with output_pii_detected in the classification field
```

**Export evidence for the DPO:**

```bash
talon audit export --from <start_time> --to <end_time> --format json
```

**Remediate:**

1. For gateway traffic, tighten the company `gateway.organization_policy.defaults.response_pii_action` (restart-required) or use the supported monotonic use-case data-classification override; inspect the effective response policy. See [configuration](../reference/configuration.md#response-pii-actions-and-streaming):
   - `"warn"` → `"redact"` (strips PII from responses before release; `warn` only observes after delivery. Preventive redaction buffers streaming responses until the verdict)
   - `"redact"` → `"block"` (rejects the entire response with HTTP 451)
2. For governed MCP tool calls (`POST /mcp`), the same company `pii_action` / `response_pii_action` applies to tool arguments and results ([governed MCP tools §5](mcp-governed-tools.md#5-pii)). Per-tool `tool_policies` PII settings in the agent file are accepted but not enforced ([LIMITATIONS §3](../../LIMITATIONS.md#3-tool-governance-boundary)); changing them changes nothing.

---

## Scenario 3: Cost Overrun

An agent or tenant has exceeded expected spend, or is on track to blow through the monthly budget.

**Assess current spend:**

```bash
talon costs --tenant <tenant_id>
```

**Immediate containment (native run overrides only; not an external gateway admission cap):**

```bash
# Set a stricter per-run cost cap at runtime
curl -X POST http://localhost:8080/v1/overrides/<tenant_id>/policy \
  -H "X-Talon-Admin-Key: $TALON_ADMIN_KEY" \
  -H "Content-Type: application/json" \
  -d '{"max_cost_per_run": 0.10}'
```

**Remediate:**

1. Lower cost limits in the agent's `.talon.yaml`:

```yaml
policies:
  cost_limits:
    per_request: 0.50
    daily: 25.00
    monthly: 500.00
```

2. Agent-file `cost_limits` edits are hot-reloaded by the periodic reload within `agents_reload_interval` (default 2s), so a restart is optional. For an external use case, stop or isolate traffic if immediate containment is required; verify the new generation before resuming. If a restart is needed, restart the existing service with its original configuration, keys and serving flags (do not switch modes).

3. For model gateway traffic, use the documented admission caps and policy-valid fallback configuration. Do not assume native cost-degradation settings automatically route gateway requests to cheaper models. [Cost governance](cost-governance-by-agent.md) explains estimate-based limits and the [configuration reference](../reference/configuration.md) explains provider fallback.

---

## Scenario 4: Redaction Breaking a Business Process

A tool is receiving `[REDACTED:EMAIL]` or similar placeholders instead of real values, causing downstream failures (e.g., a CRM tool can't look up a customer).

**Identify the affected tool:**

```bash
# List recent evidence for the agent and look for [REDACTED:*] in tool arguments
talon audit list --agent <agent> --limit 20
```

**Remediate:**

1. Find which policy redacted the value: `talon agents show <agent> --effective` shows the compiled policy with rule provenance. For governed MCP tool calls, tool arguments are redacted under the use case's effective company `pii_action` ([governed MCP tools §5](mcp-governed-tools.md#5-pii)); a use case can only tighten it, never lift a binding company policy. Per-tool `tool_policies` PII settings (`arguments`, `argument_default`, `result`) are accepted but not enforced ([LIMITATIONS §3](../../LIMITATIONS.md#3-tool-governance-boundary)), so setting a tool to audit-only does not restore the value. Do not weaken PII prevention merely to restore functionality: in an isolated test, establish the applicable boundary, the data the tool needs and the company constraints, and obtain approval for any policy change.

2. Verify the actual data sent to the synthetic downstream destination and the signed decision. Observation is not prevention. If the required data cannot be sent under company policy, leave the operation blocked.
3. No restart needed — agent-file policy edits are hot-reloaded within `agents_reload_interval` (default 2s). Restart only if reload is disabled (`0`).

---

## Scenario 5: Circuit Breaker Tripped (False Positive)

An agent has stopped executing because repeated policy denials tripped the circuit breaker, but the denials were caused by a misconfigured policy rather than actual violations. A native run that a [destination rule](../reference/configuration-agent.md#destination-rules-of-native-runs) refuses (on `main`, not in v1.18.6 or earlier) is not such a denial: it does not trip the breaker, and the next prompt the rules allow is sent.

**Diagnose (native runtime circuit breaker):**

```bash
# Check recent evidence for the agent — look for policy denial records
talon audit list --agent <agent> --limit 20
```

**Remediate:**

1. Fix the misconfigured policy in the agent's `.talon.yaml` (common causes: overly restrictive `allowed_tools`, incorrect `forbidden_patterns` regex, wrong time zone in `time_restrictions`).
2. Reset the circuit breaker:

```go
// Go API: reset the circuit breaker for the agent
circuitBreaker.Reset(tenantID, agentID)
```

3. Monitor the agent — it will resume normal execution with the corrected policy. Check new evidence with `talon audit list --agent <agent> --limit 10`.

---

## Quick Reference

| Symptom | Scenario | First Action |
|---|---|---|
| Agent looping or excessive tool calls | [Runaway Agent](#scenario-1-runaway-agent) | Native runs: kill/lockdown; external use cases: stop new work in the owning runtime and verify containment |
| `output_pii_detected` in evidence | [PII Leak Detected](#scenario-2-pii-leak-detected) | `talon audit list --agent <agent> --limit 50` |
| Budget alerts or unexpected spend | [Cost Overrun](#scenario-3-cost-overrun) | Inspect spend; native overrides apply to native runs only; isolate external traffic if immediate containment is needed |
| `[REDACTED:*]` in tool arguments | [Redaction Breaking Process](#scenario-4-redaction-breaking-a-business-process) | `talon audit list --agent <agent> --limit 20` |
| Agent stopped, circuit breaker open | [Circuit Breaker (False Positive)](#scenario-5-circuit-breaker-tripped-false-positive) | `talon audit list --agent <agent> --limit 20` |
| Need to pause a native run mid-execution | [Operational Control](../reference/operational-control-plane.md) | `POST /v1/runs/{id}/pause` |
| Tool causing problems across native runs | [Operational Control](../reference/operational-control-plane.md) | `POST /v1/overrides/{tenant}/tools/disable` |

---

## You're done

You now have a playbook for containing and investigating runaway agents, PII leaks, cost overruns, redaction issues, and circuit breaker trips. Use the quick reference table to jump to the right scenario.

**Next steps:**

| I want to… | Doc |
|------------|-----|
| Export evidence after an incident | [How to export evidence for auditors](compliance-export-runbook.md) |
| Tighten policy to prevent recurrence | [Policy cookbook](policy-cookbook.md) |
| Cap cost per team or app | [How to cap daily spend per team or application](cost-governance-by-agent.md) |
| Use runtime overrides and kill switches | [Operational control plane](../reference/operational-control-plane.md) |
| Understand the evidence record | [Evidence store](../explanation/evidence-store.md) |
