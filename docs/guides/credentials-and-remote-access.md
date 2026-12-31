# How to keep Talon's credentials apart and serve other machines

This page holds the credential and network detail behind [connecting an existing application](add-talon-to-existing-app.md): where the installation's keys live and how Talon loads them, how to check the credential boundaries, how to serve applications on other machines, how to replace a key, and what a failed `talon doctor` check means. It applies to Talon v1.18.0 or later on Linux or macOS, set up with `talon init --gateway`.

Who holds which credential is in [Three credentials, three owners](add-talon-to-existing-app.md#three-credentials-three-owners); which key each route accepts is in [authentication and key scopes](../reference/authentication-and-key-scopes.md). This page repeats neither.

## Where the installation keys live

| Credential | Where it lives |
|---|---|
| Admin key (`TALON_ADMIN_KEY`) | the operator's secret manager, and the environment of `talon serve` (from `talon.env` or the service manager) |
| Use-case key (`talon_uc_…`) | the application's secret manager; Talon's vault holds it encrypted |
| Provider key | Talon's encrypted vault only |
| `TALON_SECRETS_KEY`, `TALON_SIGNING_KEY` | `talon.env` (or the service manager) and your secret manager. They encrypt the vault and sign evidence |

**The key file.** `talon init --gateway` writes the three installation keys to `talon.env` (mode `0600`) and names it in `talon.config.yaml` (`credentials_file`). Every `talon` command run with that configuration loads the keys from the file: nothing is sourced into your shell, and no key reaches the programs you start from it. The file is read as data, never run as shell code, and only when it is the three keys and nothing else, a regular file of yours that no other user can read; otherwise the command stops and says why. A key variable that is already set in the environment must have the same value as the file: a different value stops the command instead of choosing one. Talon never falls back to generated keys when `talon.env` is missing.

**On a server.** Give the keys to the service manager: either it injects them as environment (for systemd, `EnvironmentFile=/etc/talon/talon.env`, mode `0600`, owned by root) and the configuration names no key file (remove `credentials_file`), or the service user owns `talon.env`. Run `talon` commands as that user with the same environment; the [single-node runbook's](single-node-production.md) `talonctl` wrapper does both.

**Losing or replacing an installation key.** Losing `TALON_SECRETS_KEY` loses the vault: no command writes or deletes a secret under a secrets key that decrypts none of the existing vault (another installation's data directory, for example). A replaced `TALON_SIGNING_KEY` is a rotation: new evidence is signed with it, and earlier records verify only with the earlier key, so keep it. `talon init --gateway` generates no key when the data directory already holds a vault or evidence, because new keys could not open them.

## Check the credential boundaries

`talon doctor` sends the running server one administrative request without a credential and fails unless it is refused (`401`). To check all three boundaries by hand, run the three requests in [step 3 of the guide](add-talon-to-existing-app.md#3-start-talon); each key reaches curl on stdin. The expected results are `401` without a credential, `401` with a use-case key and `200` with the admin key; a `200` without a credential comes from a server of v1.18.5 or earlier that runs without `TALON_ADMIN_KEY`.

On the gateway, a request with a wrong or unknown use-case key is refused with `401 invalid_agent_key` before any evidence is written, so it shows under no use case; the application's own log has it.

## When the application runs on another machine

`talon serve` speaks plain HTTP and does not terminate TLS. The supported way to serve applications on other machines is:

- keep `talon serve` on `127.0.0.1` (or on a private interface that only the proxy can reach);
- put a TLS-terminating reverse proxy or load balancer in front of it, and give applications its `https://` URL as `<talon-url>`;
- forward only what applications use: `/v1/proxy/` (and `/v1/action-operations` if you use the Action Gateway). Do **not** publish the administrative endpoints;
- never publish Talon's port to the Internet directly.

For example, with Caddy on the same host, which obtains the TLS certificate for the name (a **template**: replace `talon.example.com` with your name):

```text
talon.example.com {
    handle /v1/proxy/* {
        reverse_proxy 127.0.0.1:8080
    }
    handle {
        respond 404
    }
}
```

Through it, `curl -s -o /dev/null -w '%{http_code}\n' https://talon.example.com/v1/secrets` prints `404`: the administrative endpoints are not reachable.

Use-case keys and the admin key are bearer credentials: over plain HTTP on a network, anyone on the path can read them. The Operations Console has its own listener and its own rules ([console access](../reference/console-access.md)). For n8n Cloud, the same setup with its tested profile is in [connect n8n](connect-n8n.md#n8n-cloud).

## Replace a key

| Key | How |
|---|---|
| Use-case key (lost or exposed) | one active key per use case, no overlap: [replace a key](operate-ai-use-cases.md#how-do-i-replace-a-key). `talon secrets rotate` re-encrypts the same value and is not a replacement |
| Admin key | through your secret manager and deployment workflow ([key rotation](../reference/authentication-and-key-scopes.md#key-rotation)) |
| Provider key | store the new value as in [step 1](add-talon-to-existing-app.md#1-prepare-talon-once), from stdin; revoke the old one at the provider once a request succeeds |
| `TALON_SIGNING_KEY`, `TALON_SECRETS_KEY` | see [losing or replacing an installation key](#where-the-installation-keys-live) |

To take an application out entirely: [remove an application](operate-ai-use-cases.md#how-do-i-remove-an-application).

## Diagnose with talon doctor

Run `talon doctor` in the installation's directory. It loads the keys from `talon.env` as every command there does (an installation configured by hand needs the same environment as Talon). Since v1.18, doctor changes no stored data: it creates no directory or store, changes no stored record, secret or schema, and prints no key or secret value. Beside an existing evidence store in WAL mode, SQLite itself may leave an `evidence.db-shm` index file and an empty `evidence.db-wal`; they hold no stored data. In v1.17.0 and earlier, doctor lacks the per-use-case checks below and is not read-only: in a directory without an installation it creates `~/.talon/evidence.db`.

| What doctor reports | What it means | Fix |
|---|---|---|
| `config_load` fails: `permission denied` / `While parsing config: … line N` | `talon.config.yaml` exists but cannot be read or parsed. Every `talon` command refuses it with the same cause; nothing falls back to defaults | make it readable by the user that runs Talon (`chmod 600`, its owner) or fix the YAML line |
| `use_case_key:<name>` fails: `not in the vault` | that application has no stored key | For a **new** secret, store the intended use-case key: `printf '%s' "$KEY" \| talon secrets set <secret> --tenant <tenant> --agent <name>` |
| `use_case_key:<name>` fails: `ACL does not allow` | the secret **exists**, but its permissions or the use-case identity do not match | Review the secret ACL and intended tenant/use-case binding with an authorized operator. **Do not run `talon secrets set` to bypass this:** it overwrites the existing secret and its ACL, potentially affecting another application |
| `use_case_key:<name>` fails: `empty` | the stored key is empty | Have an authorized operator replace the empty key and update the consuming application consistently; treat this as a deliberate credential rotation |
| `secrets_key_decrypts_vault` fails, `use_case_key:*` / `gateway_secrets_*` say `cannot be decrypted` | `TALON_SECRETS_KEY` is not the key the vault was created with (a different `talon.env`) | restore the original `TALON_SECRETS_KEY`. Do **not** set the secrets again: that replaces them |
| `gateway_secrets_<provider>` fails: `not in the vault` | the provider key was never stored | `printf '%s' "$PROVIDER_KEY" \| talon secrets set <secret_name>` |
| `gateway_secrets_<provider>` fails: `ACL does not allow … use case(s) that may use this provider` (`main` only: v1.18.6 counts every use case, also one that may not use the provider) | a use case whose policy allows the provider cannot read its key. A use case that may **not** use the provider, or that a [retention limit](../reference/configuration.md#provider-retention-limit) refuses at this entry, is not counted: a key limited to the use cases that need it passes | per named use case: remove the provider from its `policies.allowed_providers` if it should not use it, or have an authorized operator add it to the secret's ACL. Do not open the key to every tenant to make the check pass |
| `gateway_upstream_<provider>` fails: `connection refused` / timeout | the provider `base_url` cannot be reached from this host | fix `base_url`, DNS or the egress path |
| `price_list` fails | the price list cannot be used, or `talon serve` would refuse to start on it: a `revision` that already names other prices, or a currency other than the one this installation counts in (`main` only) | the check names the correction: the file, a new `revision`, or the prices in the installation's currency |
| `model_prices` or `price_list_entry` warns | a configured model has no price, or an entry of the list states none: the gateway refuses its requests, `403 pricing_unavailable` (`main` only) | the check names the line to add; see [a model without a price](../reference/provider-registry.md#a-model-without-a-price) |
| `price_dates` or `price_region` warns | the prices of a provider you call were last compared with its page more than 90 days ago, or are those of another region (`main` only). Requests are served and counted at the listed prices | compare the entry with the provider's page: [keep the list current](../reference/provider-registry.md#keep-the-list-current) |
| `action_source:<name>/<source>` fails | a declared MCP action source is misconfigured (its URL, plaintext `http` off loopback, credentials in the URL, the auth header or the timeout) or its credential does not resolve; `talon serve` does not start. Doctor does not contact the source: `talon serve` discovers it at startup | correct `actions.sources.<source>` or store its credential |

`talon doctor --skip-upstream` skips the network checks (provider endpoints). The action-source checks make no network call and run either way. Use-case statuses (*Blocked*, *Needs attention* and the rest) are diagnosed in [operate AI use cases](operate-ai-use-cases.md#why-is-this-application-blocked-or-flagged).

## Limits

- Talon does not terminate TLS, manage certificates or protect a port you publish; the reverse proxy does.
- The admin key is a single server-wide operator credential; it is not scoped to a tenant.
- See [LIMITATIONS](../../LIMITATIONS.md) for what Talon does not control.

Next: [operate AI use cases](operate-ai-use-cases.md).
