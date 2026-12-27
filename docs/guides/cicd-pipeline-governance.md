# How to run governed LLM calls in CI/CD

**Credential handling:** Keep the real upstream provider credential in the Talon vault; the CI job receives only its Talon use-case key. Load real credentials from your secret manager; pass values to `talon secrets set` on stdin. Keep generated Talon use-case keys in the intended application's secret store. For authenticated remote deployments, follow the secure installation procedure in the [existing application guide](add-talon-to-existing-app.md).

Use Talon from GitHub Actions, GitLab CI, or any pipeline so every LLM call Talon evaluates (e.g. PR summary, code review, security scan) is recorded and cost-controlled. Two options: call the LLM API gateway from the job (no Talon binary in the runner), or call the native API or run `talon run` from the runner.

**Status:** Documented, not tested. No CI job runs a pipeline through Talon as described here; the gateway route is the same as for any [existing application](add-talon-to-existing-app.md). Inventory row: [integration inventory](choosing-integration-path.md#integration-inventory).

**Boundary and bypass:** Talon records and governs only the LLM calls the job sends to Talon. Everything else the pipeline does (checkouts, builds, deployments, commits, calls to other APIs, an LLM call made with a provider key) is not seen by Talon. A job that holds a provider key can bypass Talon; give CI jobs only their use-case key.

---

## Option A: LLM API gateway (recommended for CI)

The pipeline job has its own **agent key** — CI is one AI use case with one agent.talon.yaml (#266). It sends HTTP requests to your Talon server's gateway; Talon forwards to the real provider and records evidence. No Talon binary is required in the runner.

### 1. Configure an agent for CI

Create an agent file for the pipeline (e.g. `ci-openai`) with its own cost limits, and mint its key:

```yaml
# ci-openai/agent.talon.yaml
agent:
  name: ci-openai
  version: 1.0.0
  key:
    secret_name: "ci-openai-talon-key"
policies:
  cost_limits:
    daily: 5.00
  models:
    allowed: ["gpt-5.4-mini"]
```

```bash
CI_OPENAI_TALON_KEY="$(openssl rand -hex 24)"
# Save this value securely for the intended caller before leaving the shell.
printf '%s' "$CI_OPENAI_TALON_KEY" | talon secrets set ci-openai-talon-key
```

Store that key value as a secret in GitHub/GitLab (e.g. `TALON_GATEWAY_KEY`). Store the real OpenAI key in Talon’s vault on the server.

### 2. Point the job at the gateway

Set the base URL to Talon’s gateway. Example for OpenAI chat completions:

```bash
# In GitHub Actions or GitLab CI
export OPENAI_BASE_URL="https://talon.example.com/v1/proxy/openai/v1"
export OPENAI_API_KEY="$TALON_GATEWAY_KEY"   # agent key, not real OpenAI key
```

Then run your existing script or tool that uses the OpenAI SDK; it will call Talon instead of OpenAI. Talon will use the vault-stored real key to forward requests.

**Example step (curl):**

```yaml
# GitHub Actions
- name: Summarize PR with Talon
  env:
    TALON_URL: "https://talon.example.com"
    TALON_GATEWAY_KEY: ${{ secrets.TALON_GATEWAY_KEY }}
  run: |
    curl -s -X POST "$TALON_URL/v1/proxy/openai/v1/chat/completions" \
      -H "Authorization: Bearer $TALON_GATEWAY_KEY" \
      -H "Content-Type: application/json" \
      -d '{"model":"gpt-5.4-mini","messages":[{"role":"user","content":"Summarize the main changes in this PR."}]}'
```

### 3. Why this helps compliance

Every LLM call the job sends through Talon gets a signed evidence record with tenant, use case, cost and policy decision. Those records can serve as supporting evidence for DORA and NIS2 reviews that the pipeline's LLM calls were logged and attributed to the CI use case. They cover only those LLM calls: they do not show what the pipeline changed, who triggered it, or calls that bypassed Talon, and they are not a compliance determination ([LIMITATIONS §1](../../LIMITATIONS.md#1-compliance-boundary)).

---

## Option B: Native API or `talon run`

If the runner can call your Talon server or run the Talon binary:

- **REST:** `POST https://talon.example.com/v1/chat/completions` with `Authorization: Bearer <use-case key>` and body `{"model":"gpt-6-luna","messages":[...]}` on a native-only `talon serve` (without `--gateway`). With `--gateway`, this native route requires the admin key and runs without the organization policy ([key scopes](../reference/authentication-and-key-scopes.md)); use Option A instead. Same evidence and cost tracking as native agents.
- **CLI:** Install Talon on the runner and run `talon run "Summarize this PR"` with appropriate policy and secrets. Use `TALON_DATA_DIR` and vault/keys so the runner has access.

Use Option B when you need full agent features (tools, memory) or when the pipeline runner is already a controlled environment with Talon installed.

---

## You're done

You now have CI/CD jobs calling Talon (gateway or native), so every LLM call sent through Talon is logged and cost-controlled. Talon records evidence for each such request; the rest of the pipeline is outside Talon.

**Next steps:**

| I want to… | Doc |
|------------|-----|
| Export evidence from Talon for auditors | [How to export evidence for auditors](compliance-export-runbook.md) |
| Cap cost for the CI agent | [How to cap daily spend per team or application](cost-governance-by-agent.md) |
| Add Talon in front of another app | [Add Talon to your existing app](add-talon-to-existing-app.md) |
| Understand the request lifecycle | [What Talon does to your request](../explanation/what-talon-does-to-your-request.md) |
