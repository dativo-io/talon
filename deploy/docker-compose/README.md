# Installation keys in the Compose stacks

Talon holds two keys of its own. `TALON_SECRETS_KEY` encrypts the vault (provider keys, use-case keys). `TALON_SIGNING_KEY` signs every evidence record. When one is not set, Talon derives it from the path of its data directory and logs `Using generated default TALON_SIGNING_KEY` (or `…SECRETS_KEY`). Anyone who knows that path, `/home/talon/.talon` in the image, can compute the same key: the vault key is then known, and records that verify can be forged.

| Stack | `TALON_SECRETS_KEY`, `TALON_SIGNING_KEY` |
|---|---|
| `deploy/docker-compose/full.yml` | **Required**, like `TALON_ADMIN_KEY`: Compose refuses to start when one is unset or empty. |
| `docker-compose.yml` (repository root, development) | Read from `.env` and passed to Talon; the console service gets the same signing key. Unset, Talon derives them: for development only. |
| `examples/**/docker-compose.yml` (demos) | Fixed, public values written in the file, or derived. Never for real data. |

Create each key once and keep it with your other deployment secrets:

```bash
openssl rand -hex 32
```

Set them in the `.env` file Compose reads, or in the environment of the `docker compose` command. Keep them for the life of the installation: no command re-encrypts the vault or re-signs records under another key.

## A deployment that ran without them

Before v1.18, `full.yml` and the root `docker-compose.yml` never passed `TALON_SIGNING_KEY`, so a value in `.env` was ignored and evidence was signed with the derived key. `full.yml` also passed an empty `TALON_SECRETS_KEY` when it was not set. `docker compose exec talon talon config show` says which keys are `default (generated)`.

What a key change does to an existing data directory:

- **A different secrets key.** The vault can no longer be read. `talon serve --gateway` refuses to start while a registered use case's key is in it (`secret cannot be decrypted with the configured secrets key`). Store every secret again on stdin (`talon secrets set <name>`): each provider key and each use case's key.
- **A different signing key.** Talon starts and signs new records with it. `talon audit verify` reports every earlier record as `signature INVALID`; the console verifies with the same key.

Choose one:

1. **Keep the vault readable and the old records verifiable.** Set both variables to the values Talon derived:

   ```bash
   printf 'talon:%s:%s' /home/talon/.talon secrets-encryption | sha256sum | cut -d' ' -f1   # TALON_SECRETS_KEY
   printf 'talon:%s:%s' /home/talon/.talon evidence-signing-- | sha256sum | cut -d' ' -f1   # TALON_SIGNING_KEY
   ```

   Use the data directory `talon config show` prints if yours differs. These are the keys anyone can compute, so nothing is gained in security: treat the vault's contents as known to whoever can read the volume, and the records of that period as unsigned.
2. **Start a new installation.** Set new keys, start with an empty data directory, store the provider keys and register the use cases again. Export what you need from the old one first (`talon audit export`).

`full.yml` mounts no volume for Talon's data directory. Unless you added one, the vault and the evidence live in the container and are gone when Compose replaces it, which it does when the environment changes: that deployment starts as a new installation either way.

## Published ports

`full.yml` publishes Talon (8080) and the OpenTelemetry collector (4317, 4318) on the host's loopback only. Talon serves plain HTTP and the collector accepts unauthenticated OTLP, so neither belongs on a network interface. Applications on other machines reach Talon through a TLS-terminating reverse proxy on the host that forwards `/v1/proxy/`, as described in the onboarding guide ("When the application runs on another machine"). Before v1.18 both were published on every interface: a deployment that relied on that must put such a proxy in front, or publish the port again deliberately.
