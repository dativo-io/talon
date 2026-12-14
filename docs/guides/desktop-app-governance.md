# How to govern ChatGPT/Claude Desktop (enterprise)

**Boundary first: Talon does not govern ChatGPT Desktop or Claude Desktop today.**

- **Subscription and OAuth logins cannot be governed.** A desktop app signed in with a ChatGPT or Claude subscription talks to the vendor's own service with that account. It holds no Talon use-case key, and a subscription token presented to Talon is refused as an unknown key ([LIMITATIONS §7](../../LIMITATIONS.md#7-coding-agent-and-orchestration-boundary)).
- **Nothing shows that these apps accept a custom base URL and API key.** Talon governs a client only when the client sends its requests to Talon's URL with a use-case key. No test, CI job or recorded run has shown ChatGPT Desktop or Claude Desktop doing that, so pointing them at Talon is **unverified**.
- **There is no DNS/TLS interception.** The `gateway.network_interception` block is accepted by config validation and has no effect ([configuration reference](../reference/configuration.md#gateway-block), [LIMITATIONS §6](../../LIMITATIONS.md#6-deployment-and-key-management-assumptions)).

**Status:** Unsupported for the desktop apps themselves. The rest of this page is design notes (labelled as such) and the supported alternative: route an application you control through Talon. Inventory row: [integration inventory](choosing-integration-path.md#integration-inventory).

## What is supported instead

An internal tool, script, bot or self-hosted chat front end that calls the OpenAI or Anthropic API with a configurable base URL can be governed like any other application: one AI use case per team or fleet, a use-case key, and the gateway URL ([connect an existing application](add-talon-to-existing-app.md)). Traffic that does not go through Talon, including any desktop app talking to its vendor, is not seen or governed.

## How it works

*Design only: this describes how routed traffic would be handled; it is not a verified desktop-app path.*

1. A client sends OpenAI/Anthropic-bound traffic to the Talon gateway with a use-case key.
2. Talon resolves the presented **use-case key** to an AI use case — one `agent.talon.yaml` per fleet or team, bound to a vault key.
3. The gateway pipeline runs (PII scan, effective policy, evidence); Talon forwards to the real provider using vault-stored provider keys.

## Architecture

*Design only.*

```
[Client that supports a base URL + key] → [Talon gateway]
                     → use-case key → AI use case (per team/fleet)
                     → PII scan, effective policy, signed evidence
                     → Forward to real api.openai.com with vault key
```

Identity is the same as for every other workload: a **Talon use-case key**. There is no source-IP identity — `identify_by: source_ip` and `trusted_proxy_cidrs` were removed in the #266 cutover (network context is not use-case identity; a spoofable address must never select policy). Network-bound identity (mTLS) does not exist.

## Configuration

One agent file per fleet or team, for a client that can present a key:

```yaml
# chatgpt-desktop-engineering.talon.yaml
agent:
  name: chatgpt-desktop-engineering
  version: "1.0.0"
  tenant_id: default
  key:
    secret_name: chatgpt-desktop-engineering-talon-key

policies:
  cost_limits:
    daily: 15.00

metadata:
  team: engineering
```

Bind the traffic key and start the gateway:

```bash
printf '%s' "$DESKTOP_TALON_KEY" | talon secrets set chatgpt-desktop-engineering-talon-key   # $DESKTOP_TALON_KEY: the generated key
export TALON_ADMIN_KEY=$(openssl rand -hex 32)   # operator key; without one the administrative endpoints accept every request
talon serve --host 127.0.0.1 --gateway           # this machine only; devices reach it through a TLS proxy: add-talon-to-existing-app.md, "When the application runs on another machine"
```

A client that supports a custom base URL and key is pointed at `https://talon.example.com/v1/proxy/openai/v1` (the TLS proxy in front of Talon) with the use-case key. Check the specific app and version yourself: send an allowed request and a known denied one, and confirm both appear in `talon audit list` before relying on it.

The gateway config also accepts a `network_interception` block. **It has no effect**: nothing reads it, and setting `enabled: true` does not intercept anything.

```yaml
gateway:
  # ...
  network_interception:   # accepted, read nowhere: no interception happens
    enabled: false
    intercept_hosts:
      - original: "api.openai.com"
        provider: "openai"
      - original: "api.anthropic.com"
        provider: "anthropic"
    tls:
      cert_dir: "/etc/talon/certs/"
```

## Steps (when network interception is implemented)

*Design only: not implemented. Nothing below works today.*

1. Deploy Talon on an internal server.
2. Generate TLS certificates for `api.openai.com` and `api.anthropic.com` using your internal CA.
3. Deploy the internal CA to managed devices (e.g. via MDM/GPO).
4. Update internal DNS so `api.openai.com` and `api.anthropic.com` resolve to the Talon server.
5. Store real provider API keys in Talon's vault.
6. Configure the gateway with interception and one use case per fleet.
7. Verify that requests from a managed device appear in Talon's evidence.

Even then, interception would only move the *transport* into Talon; identity would remain the use-case key, and a desktop app signed in with a subscription would still send its own account token. Desktop apps that cannot present a key cannot be attributed per team.

## What you get for traffic routed through Talon

For a client that does send its requests to Talon with a use-case key:

- Each request Talon evaluates is recorded as a signed evidence record; traffic that does not go through Talon is not.
- PII in prompts is detected and handled per policy (warn, redact or block).
- Cost is tracked per use case, as an estimate-based admission cap, not an invoice ceiling.
- Requests can be refused by model, provider and cost policy.

## Current status

- **Now:** ChatGPT Desktop and Claude Desktop are not governed. Use Talon for applications you control that can be pointed at its URL with a use-case key.
- **Not implemented:** DNS/TLS interception (Talon as TLS endpoint for `api.openai.com` / `api.anthropic.com`); the `network_interception` config block is accepted but inert.

---

## You're done

You now know where the boundary is: Talon governs only clients that send their requests to Talon with a use-case key, and the desktop apps are not shown to do that.

**Next steps:**

| I want to… | Doc |
|------------|-----|
| Route an application I control through Talon | [Add Talon to your existing app](add-talon-to-existing-app.md) |
| Cap cost per team or application | [How to cap daily spend per team or application](cost-governance-by-agent.md) |
| Route a Slack bot or script through Talon | [Add Talon to your existing app](add-talon-to-existing-app.md), [Slack bot](slack-bot-integration.md) |
| Export evidence for auditors | [How to export evidence for auditors](compliance-export-runbook.md) |
| Understand the gateway pipeline | [What Talon does to your request](../explanation/what-talon-does-to-your-request.md) |
