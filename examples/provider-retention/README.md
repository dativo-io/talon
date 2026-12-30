# Provider retention limit: two workspaces of one provider

> **Unreleased:** on `main`, not in v1.18.6 or earlier.

A use case that may only use a provider account with a zero-data-retention agreement, next to one that may use any account. Both accounts are workspaces of the same provider and serve the same models, so neither the vendor nor the model tells them apart: the provider entry does, by what you declare for it.

Runs on this machine with **no provider key and no paid call**: two local stand-ins play the workspaces and count what reaches them.

## What is declared

| Where | Setting | Meaning |
|---|---|---|
| [`talon.config.yaml`](talon.config.yaml) | `gateway.providers.anthropic-zdr.provider_retention_days: 0` | you declare that this account keeps nothing |
| [`talon.config.yaml`](talon.config.yaml) | `gateway.providers.anthropic-standard.provider_retention_days: 30` | you declare that this account keeps request data for 30 days |
| [`talon.config.yaml`](talon.config.yaml) | `anthropic-zdr.fallback: [anthropic-standard]` | the standard account is the backup of the first |
| [`agents/contract-review/agent.talon.yaml`](agents/contract-review/agent.talon.yaml) | `policies.egress.max_provider_retention_days: 0` | this use case may only use an account declared to keep nothing |
| [`agents/marketing-drafts/agent.talon.yaml`](agents/marketing-drafts/agent.talon.yaml) | no limit | this use case may use either account |

[`pricing/models.yaml`](pricing/models.yaml) prices both entries: a provider entry is priced under its own name.

The declarations are yours. Talon holds requests to them and signs them into the record; it does not read a provider's settings and cannot verify how long a provider keeps anything. Contract: [provider retention limit](../../docs/reference/configuration.md#provider-retention-limit).

## Run it

Needs `go`, `curl` and `jq`. From the repository root:

```bash
bash examples/provider-retention/demo.sh
```

The script builds `talon` and the stand-in ([`workspace/main.go`](workspace/main.go)), starts both workspaces and `talon serve --gateway` on `127.0.0.1`, and stops them when it ends. `TALON_BINARY=<path>` uses an existing `talon`.

## Expected output

Verbatim, apart from the record id; `TestE2E_ProviderRetentionExample` runs the script and holds it to these lines.

<!-- provider-retention-example: output -->
```text
Provider retention limit: two workspaces of one provider, no provider key, no paid call

1. Approved model change
   contract-review  claude-sonnet-5-6 via anthropic-zdr      HTTP 200  answered by the zdr workspace
   contract-review  claude-opus-5-6   via anthropic-zdr      HTTP 200  answered by the zdr workspace
   contract-review  claude-opus-5-6   via anthropic-standard HTTP 403  refused: egress_provider_retention_disallowed
   workspace calls: zdr 2, standard 0

2. Prohibited fallback (the zdr workspace answers 503)
   contract-review  claude-opus-5-6   via anthropic-zdr      HTTP 503  zdr workspace answered 503
   signed record: anthropic-standard skipped (gateway_policy): egress_provider_retention_disallowed: provider anthropic-standard is declared to keep data for 30 days, and the agent egress policy allows at most 0 days
   marketing-drafts claude-opus-5-6   via anthropic-zdr      HTTP 200  answered by the standard workspace
   workspace calls: zdr 4, standard 1

3. Restoration (the zdr workspace answers again)
   contract-review  claude-opus-5-6   via anthropic-zdr      HTTP 200  answered by the zdr workspace
   workspace calls: zdr 5, standard 1

Signed evidence of the refused request (egress_decision of talon audit show <id> --json):
   {"tier":0,"provider":"anthropic-standard","region":"US","decision":"deny","matched_rule":"max_provider_retention_days","reason":"egress_provider_retention_disallowed","source":"agent","retention":{"declared_days":30,"max_days":0,"source":"agent","decision":"deny"}}
Signed records that verify: 9 of 9
```

## What it shows

1. **Approved model change.** `contract-review` moves from one model to another on the account it may use: the limit is about the account, so the change needs no new approval. The same model on the standard account is refused before any call: that workspace has received nothing.
2. **Prohibited fallback.** The first account fails. Its backup is declared to keep data for 30 days, so Talon skips it for `contract-review`, which gets the failure of the account it asked; the signed record names the skipped entry and why. `marketing-drafts`, under the same failure, is answered by the backup: the fallback works, and the limit is what kept the first use case off it.
3. **Restoration.** When the account answers again, so does `contract-review`. Talon moved nothing in the meantime and nothing needs to be undone.

## With a real provider

Give both entries the provider's endpoint and each its own `secret_name` (one API key per workspace), and price each entry under its own name in `pricing/models.yaml`, for example `anthropic-zdr: { inherit: anthropic }`. To let `contract-review` use the backup, the backup has to be an account you can declare `0` for. Talon cannot tell whether a declaration is true.

`talon validate` and `talon doctor` name a use case whose limit leaves it no provider entry. A limit refuses every native run (`talon run`, the run API, triggers): [limitations](../../LIMITATIONS.md).

The limit is one number for every kind of content, and Talon does not pick the account: the application names it. Sending only requests with detected personal data to the zero-retention account is a tier rule, not this limit: [policy cookbook](../../docs/guides/policy-cookbook.md#keep-a-use-case-on-zero-retention-provider-accounts).
