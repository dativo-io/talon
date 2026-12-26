# How to connect an n8n workflow to Talon

Connect an existing n8n AI workflow to Talon without replacing its orchestration or installing custom nodes. Each workflow (or business use case) gets its own identity, key and budget under a shared company policy. Talon keeps the provider key in its vault, filters the models n8n can choose, enforces policy before dispatch, and records signed decisions and estimated costs.

## Tested versions

| Path | Tested with | Evidence class |
|---|---|---|
| Self-hosted n8n, **OpenAI** credential with Talon's base URL (native model nodes and stock HTTP Request) | n8n 2.49.5 | real client execution (source build); manually verified on the published v1.18.3 archive |
| n8n Cloud, the same credential, Talon behind a TLS proxy | n8n Cloud 3.5.3, Talon v1.18.0 | manually verified, one run |
| **Custom Endpoint Chat Model** node (n8n 2.50.0 or later / 3.4.0 or later) | not tested | unverified |

Details, proof and dates: [integration inventory](choosing-integration-path.md#n8n-and-http-workflows).

## Before you start

- **Talon v1.18.0 or later**, set up and running as in [connect an existing application](add-talon-to-existing-app.md), steps 1 and 3: the operator key, the vault with the provider key and the loopback listener. On a working installation, skip them.
- The credentials stay apart as in [Three credentials, three owners](add-talon-to-existing-app.md#three-credentials-three-owners): n8n holds only the workflow's use-case key, never the admin key or the provider key.
- Talon governs the model requests n8n sends through it. A node with a direct provider credential, n8n's own tools, Gmail, forms and webhooks are outside it.

## Connect your first workflow

1. In the Talon installation directory, register the workflow:

   ```bash
   talon agents add n8n-support --owner support-engineering
   ```

   Save the application key shown once. A running server picks up new use cases on its next catalog scan (default 2 seconds); check `talon agents show n8n-support` if activation is not yet complete.

2. In n8n, create an **OpenAI** credential:

   | Field | Value |
   |---|---|
   | API Key | The Talon application key, not the OpenAI provider key |
   | Base URL | `<talon-url>/v1/proxy/openai/v1` |

   Save and test the credential. Talon returns the models permitted by company and use-case policy; with a spending cap, unpriced models are excluded. Credential testing alone is not model traffic and creates no request evidence.

3. Create a workflow with **Manual Trigger → Basic LLM Chain**, attach an **OpenAI Chat Model** to the chain's model input, and select the new credential. Pick a permitted model (for example `gpt-5.4-mini` if listed). Set the chain's prompt source to define below and enter a harmless prompt such as “Summarize: The delivery arrived on Tuesday.” Execute the workflow. For an existing AI Agent or Basic LLM Chain, keep its logic and switch each supported model node to the Talon credential instead.

4. In the Talon installation directory:

   ```bash
   talon agents show n8n-support
   talon costs --agent n8n-support
   talon agents show n8n-support --effective
   ```

   Look for authenticated request activity, its policy decision, estimated cost and the evidence ID. Verify that ID with `talon audit verify <evidence-id>`. The [Operations Console](operations-console.md) shows the same use-case information.

## Self-hosted n8n

On the same host, outside containers, use `http://127.0.0.1:8080/v1/proxy/openai/v1`. If n8n runs inside a container, localhost refers to that container, not the Talon host. For separate containers on a private Docker network, make Talon reachable only to that network and use its service DNS name, for example `http://talon:8080/v1/proxy/openai/v1`. Keep the admin key configured and do not publish Talon's native port. Use TLS for traffic across untrusted networks. If n8n SSRF protection is enabled (`N8N_SSRF_PROTECTION_ENABLED`), allow the Talon host with `N8N_SSRF_ALLOWED_HOSTNAMES`.

## n8n Cloud

Run Talon on infrastructure you control; n8n Cloud remains the orchestrator. Use a public DNS name and a valid TLS certificate for the gateway, not Talon's plain HTTP port. On the Talon host, keep `serve.host: 127.0.0.1` and use the [reverse-proxy setup](credentials-and-remote-access.md#when-the-application-runs-on-another-machine). Forward only `/v1/proxy/*` for this model integration. Do not expose the admin, reviewer, evidence, Console or native Talon port.

For example, set the credential Base URL to `https://talon.example.com/v1/proxy/openai/v1` (replace the hostname). From outside the host, confirm that `https://talon.example.com/v1/secrets` returns 404 and the native port is not reachable. The OpenAI credential test should succeed; execute a real workflow request and check signed evidence as above.

**Verified profile:** Talon v1.18.0, n8n Cloud 3.5.3, Caddy 2.11.9, synthetic OpenAI-compatible provider. The credential test, policy-filtered model list, Basic LLM Chain with Responses API, HTTP Request with Chat Completions, PII refusal with no upstream dispatch and signed evidence passed ([Cloud experiment receipt](https://github.com/dativo-io/talon/issues/575#issuecomment-7459664143)). This establishes the model gateway path; Cloud Action Gateway, queue mode and load were not tested. Public names attract automated scans; allow-list routes rather than relying on hostname secrecy.

## Native nodes and stock HTTP Request

The Basic LLM Chain and AI Agent model calls use the OpenAI Chat Model credential. The self-hosted profile covers tool calls, JSON output, streaming and the **Use Responses API** switch on or off. Keep every model node, including an AI Agent's fallback model, on a Talon credential. A direct provider credential bypasses Talon.

For a workflow without an AI node, add **HTTP Request**:

- Method: POST; URL: `<talon-url>/v1/proxy/openai/v1/chat/completions`.
- Authentication: Generic Credential Type → Header Auth. Name: `Authorization`; value: `Bearer <use-case key>`. Store the value in the credential, not in the workflow JSON.
- Send Body: JSON; for an allowed model, an example body is:

  ```json
  {"model":"gpt-5.4-mini","messages":[{"role":"user","content":"Summarize: The delivery arrived on Tuesday."}]}
  ```

Talon can remove a forbidden tool definition from a supported model request before the model sees it; that does not authorize or intercept a tool called directly by n8n. Route consequential actions explicitly through the [Action Gateway refund walkthrough](n8n-refund-approvals.md).

## Prove the value with two workflows

Register a second independent use case and create its own n8n credential:

```bash
talon agents add n8n-documents --owner back-office
```

Give the use cases distinct budgets. For example, edit the existing `policies.cost_limits` in each generated agent file (do not duplicate YAML keys):

```yaml
policies:
  cost_limits:
    daily: 5
    monthly: 50
```

Use different values for the other workflow. Within `gateway.organization_policy`, `defaults.pii_action: block` refuses input PII, and `constraints.max_daily_cost` and `constraints.max_monthly_cost` set mandatory ceilings rather than replaceable defaults. Restart Talon after changing company policy ([configuration and precedence](../reference/configuration.md)).

Execute one normal request from each workflow. Then send a synthetic email address such as `alex@example.com` in the input and observe the PII policy refusal: with a block policy the detected input is not dispatched. Check each use case independently with `talon agents show`, `talon costs --agent` and signed evidence verification. Change a company model restriction (for example add a currently allowed test model to `constraints.blocked_models`), restart Talon and run both workflows again without editing their JSON; restore the original rule after the test. Provider fallback uses only configured, policy-valid routes, never a direct provider bypass ([configuration reference](../reference/configuration.md)).

Ready-made workflows to try this with: the five [n8n workflow templates](n8n-templates.md), the [Document Processing](../../examples/n8n-document-processing/README.md) reference (model traffic) and the [Customer Support refunds](n8n-refund-approvals.md) reference (the separate Action Gateway with a synthetic downstream service). The last two ran together under one company policy in v1.18 acceptance.

## Troubleshoot

| Symptom | Check |
|---|---|
| Credential test returns 401 | Application key, correct installation, and whether the use case has been loaded. Never use the admin or provider key. |
| Model is absent from picker | Company and use-case model policy, provider restrictions and pricing catalogue. Talon v1.17 lacks model discovery; upgrade to v1.18. |
| Bad request / HTTP 400 | Read the node's error details and Talon's newest signed decision: PII and policy refusals are intentional. |
| Budget refused | Inspect `talon costs --agent <name>` and the effective policy; do not retry through a direct provider. |
| Timeout or TLS error | Check DNS, certificate, reverse-proxy route and n8n network access. Run `talon doctor` on the Talon host ([diagnose](credentials-and-remote-access.md#diagnose-with-talon-doctor)). |
| No activity in Console | Credential testing is not inference; execute a model request and confirm the correct use-case credential and endpoint. |

Further n8n messages and their causes, from the templates' live runs: [known friction](n8n-templates.md#known-friction).

## Limits

- The OpenAI node sends no n8n execution or workflow ID, so an execution is matched with Talon's records by use case and time, not exactly.
- Removing a tool definition from a model request is not authorization of a business action.
- Amounts are Talon's estimate, not the provider's invoice. More in [LIMITATIONS](../../LIMITATIONS.md).

Next: [operate the workflows as one fleet](n8n-templates.md#operate-them-as-one-fleet).
