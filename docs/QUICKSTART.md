# Talon Quick Start

Talon runs between your applications and their model providers and applies one company policy to every request. This page runs it on your machine with a **synthetic provider**: no provider key, no account, and the demonstration's requests never leave the machine (installing downloads the release from GitHub).

## Try Talon in five minutes

**You need:** Linux x86_64, or macOS (Apple silicon or Intel), with `bash`, `curl` and `perl`; ports 18080 (gateway), 18081 (synthetic provider) and 8787 (console) free on 127.0.0.1. No Docker, no provider key. Tested with the published v1.18.3 release on Linux x86_64; on macOS the release archives are published and the quickstart passes on source builds, but the published v1.18.3 archive is not yet verified there.

**1. Install Talon v1.18.3.** The installer verifies the release archive's checksum and installs `talon` into `~/.local/bin`. **If a `talon` is already on your `PATH`, it replaces that binary in place**; to keep it, put `INSTALL_DIR=<a directory of your choice>` before `TALON_VERSION` and call that `talon` by its path.

```bash
curl -fsSL https://github.com/dativo-io/talon/releases/download/v1.18.3/install.sh | TALON_VERSION=v1.18.3 sh
talon version
```

Expect `Talon 1.18.3` and `Commit: 274f8ee8`.

**2. Run the quickstart** in a new directory:

```bash
mkdir talon-fleet && cd talon-fleet
talon init --pack fleet-quickstart
bash ./quickstart.sh
```

**3. Check the result.** The script prints each command it runs and checks each outcome. Abridged output of the published v1.18.3 binary:

```text
  PASS a request within the company policy is allowed and forwarded
  PASS the provider received it
  PASS a request carrying an IBAN and an email address is blocked (company policy: pii_action block)
  PASS the provider did not receive it
  PASS a model outside the company list (o1) is denied
  PASS the provider did not receive it
  …
  PASS six evidence records verified
PASS talon quickstart in 2.4s: three use cases under one company policy, a stricter rule of one use case, refusals before any provider, three allowed requests answered by a synthetic provider, six evidence records verified.

Talon console pairing code: XXXXX-XXXXX-XXXXX-XXXXX
  single use, valid until … (10m0s). Open http://127.0.0.1:8787/ and enter it.
```

**What is real:** the policy decisions, the refusals before the provider (the script counts what the provider actually received) and the signed evidence records. **What is synthetic:** the model answers and token counts, from a script on 127.0.0.1; the costs shown are Talon's estimates for them, and nobody is charged.

**4. Look around.** Open http://127.0.0.1:8787/ and enter the pairing code: the read-only [Operations Console](guides/operations-console.md) shows the three use cases and their decisions. To send a request of your own while the script waits, see [below](#send-a-request-of-your-own).

**5. Stop and clean up.** Press Ctrl-C: the script stops the gateway, the console and the synthetic provider, and keeps the directory. To remove everything, delete the `talon-fleet` directory; `talon` itself is in `~/.local/bin`.

**If something goes wrong**

| You see | Do |
|---|---|
| `talon: command not found` | open a new shell, or run `hash -r`; the installer prints where it installed `talon` |
| `port … is in use … Nothing was started` | free the port, or move it: gateway `TALON_QUICKSTART_PORT=28080`, console `TALON_QUICKSTART_UI_PORT=28787` (before `bash ./quickstart.sh`); synthetic provider: change the port of `base_url` in `talon.config.yaml` |
| `perl: command not found` | install Perl (minimal Linux images omit it) |
| no browser on this machine | the code and the URL are printed; open them from a browser on the same machine |
| a `FAIL` line | the line names the check that failed; the files of the run are in this directory (`.quickstart/serve.log`) |

Step 6 of the script (the fleet and one use case's effective policy) only prints; it does not fail when its command fails, so it is not a check.

**Next:** [connect your own application](guides/add-talon-to-existing-app.md) with your provider key. Every step below this point is reference.

## One command, no clone, no provider key

The same checks without installing anything, with Docker:

```bash
curl -fsSL https://raw.githubusercontent.com/dativo-io/talon/v1.18.3/scripts/quickstart.sh | TALON_VERSION=1.18.3 bash
```

Needs Docker and `curl`. It pulls the published v1.18.3 image (linux/amd64 only; other platforms are not tested) and runs the quickstart in a throwaway container. The container starts no Operations Console and publishes no port, so you cannot send it requests of your own; use the native path above for that. The script comes from the release's tag, never from `main`. For another release, use that release's tag in both places (`vX.Y.Z` in the URL, `TALON_VERSION=X.Y.Z`); the `fleet-quickstart` checks need v1.18.0 or later, and the v1.17.0 script is that release's own, smaller one (one use case, three requests, two records).

It does not show a real model answer, a redaction, the console or a business action.

## Three use cases under one company policy, on your machine (no Docker)

What the commands of [Try Talon](#try-talon-in-five-minutes) do, in detail. The provider is the **synthetic** one, started by the script on `127.0.0.1`; the demonstration's requests never leave your machine.

`talon init --pack fleet-quickstart` creates what [`talon init --gateway`](guides/add-talon-to-existing-app.md) creates, the same way: `agents/`, `talon.env` (three random keys, mode `0600`, never printed) and a `talon.config.yaml` you can read and edit. It adds `quickstart.sh` and writes a different configuration: the data stays in the directory (`data_dir: .talon`), the one provider points at the synthetic one, and the company policy is spelled out. It never replaces a file, and it refuses a directory that already holds another Talon installation. A `TALON_DATA_DIR` in your shell belongs to another installation: init does not use it for this one, writes nothing there, and tells you that a `talon` command you type in that shell still follows the variable.

```yaml
gateway:
  enabled: true
  providers:
    openai:
      enabled: true
      secret_name: "openai-api-key"     # the provider key, in Talon's vault
      base_url: "http://127.0.0.1:18081"     # the SYNTHETIC provider started by ./quickstart.sh
      allowed_models: ["gpt-4o-mini", "gpt-4o"]     # the company's model policy
  organization_policy:
    defaults:            # each use case may replace these where the precedence allows
      pii_action: block
      daily_cost: 10
      monthly_cost: 100
    constraints:         # always bind; no use case can lift them
      forbidden_tools: ["delete_*"]
```

`quickstart.sh` is a script of the normal commands, and it prints each one before running it:

1. `talon agents add` three times: `customer-support`, `coding-assistant` and `document-processing`, each with its own key and its own file under `agents/`. The keys go to owner-only files under `.quickstart/keys/` (the stand-in for each application's secret store) and are not printed.
2. One use case gets a stricter rule in its own file, `agents/document-processing/agent.talon.yaml`, checked with `talon validate`:

   ```yaml
   policies:
     cost_limits: {}   # inherit organization_policy.defaults daily_cost / monthly_cost
     models:
       allowed: ["gpt-4o-mini"]   # stricter than the company list in talon.config.yaml
   ```

3. `talon serve --gateway --host 127.0.0.1`, and a check that an administrative request without a credential is refused.
4. Seven requests, each with its use case's key:

   | Use case | Request | Outcome | Reaches the provider |
   |---|---|---|---|
   | `customer-support` | within the policy | allowed | yes |
   | `customer-support` | carries an IBAN and an email address | `400 pii_policy_violation` | no |
   | `coding-assistant` | model `o1`, outside the company list | `403 model_not_allowed` | no |
   | `coding-assistant` | model `gpt-4o` | allowed | yes |
   | `document-processing` | model `gpt-4o`, outside its own list | `403 model_not_allowed` | no |
   | `document-processing` | model `gpt-4o-mini` | allowed | yes |
   | unknown key | any | `401` | no |

   After each request the script reads the synthetic provider's own request count: three in all.
5. `talon audit list --agent <name>` and `talon audit verify <id>` for the six decisions of the three use cases.
6. `talon agents` (the fleet) and two lines of `talon agents show document-processing --effective` (the allowed models and the PII action). The script does not stop when either command fails, so this step is not a check; run `talon agents show document-processing --effective` yourself to see each rule, the layer it comes from and why.
7. `talon ui`: the [Operations Console](guides/operations-console.md) on `127.0.0.1:8787`, paired with the one-time code `talon ui` prints, while the gateway and the synthetic provider keep running. A request you send now appears in it ([send a request of your own](#send-a-request-of-your-own)).

The answers are the synthetic provider's fixed text and its token counts are fixed numbers. The costs Talon shows for them are its estimates for those counts at list prices; nothing is charged.

Ctrl-C stops the three processes the script started and nothing else. The directory stays: run `bash ./quickstart.sh` again (nothing is registered twice), or read it later with the command the script prints (`talon audit list` and `talon agents` from inside the directory; when your shell carries `TALON_*` variables of another installation, the printed command unsets them for itself). To remove the installation, delete what Talon created there: `talon.config.yaml`, `talon.env`, `quickstart.sh`, `agents/`, `.talon/` and `.quickstart/`. The script prints no deletion command, because the directory may also hold files of yours.

| Environment variable | Effect |
|---|---|
| `TALON_QUICKSTART_PORT` | gateway port on `127.0.0.1` (default `18080`) |
| `TALON_QUICKSTART_UI_PORT` | console port on `127.0.0.1` (default `8787`) |
| `TALON_QUICKSTART_CONSOLE=0` | stop after the checks, without the console |
| `TALON_QUICKSTART_NO_BROWSER=1` | start the console without opening a browser |

The synthetic provider's port is `base_url` in `talon.config.yaml`. The script ignores every other `TALON_*` variable of your shell (the installation's keys come from `talon.env`) and its proxy settings (`http_proxy`, `all_proxy`, `~/.curlrc`: every request it sends goes directly to a port on `127.0.0.1`), refuses to start when a port is taken, and refuses a `base_url` that is not a port on `127.0.0.1`: it sends synthetic requests and is not a way to test a real provider. For your own applications, the next step is [connect an existing application](guides/add-talon-to-existing-app.md).

### Send a request of your own

While the script waits in step 7, the gateway accepts any OpenAI-compatible client on this machine, still without a provider key:

| Setting | Value |
|---|---|
| Base URL | `http://127.0.0.1:18080/v1/proxy/openai/v1` (the port is `TALON_QUICKSTART_PORT`) |
| API key | one use case's key, in `.quickstart/keys/<name>` (`customer-support`, `coding-assistant` or `document-processing`; owner-only files) |

For example, from a second terminal in the same directory (the key reaches curl on stdin, never as an argument):

```bash
printf 'Authorization: Bearer %s\n' "$(cat .quickstart/keys/customer-support)" |
  curl -s -H @- -H 'Content-Type: application/json' \
    -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"Hello"}]}' \
    http://127.0.0.1:18080/v1/proxy/openai/v1/chat/completions
```

The same company policy decides it; a request it allows is answered by the synthetic provider (`SYNTHETIC ANSWER, no model was called…`), and no model is called. The decision appears in the console and in `talon audit list --agent customer-support`.

This directory is a demonstration installation. A real one, made by `talon init --gateway` for [your own application](guides/add-talon-to-existing-app.md), starts fresh: its own keys, its data in `~/.talon` or `TALON_DATA_DIR` (not in this directory's `.talon/`), the gateway on port 8080 and your real provider. Nothing of this directory carries over to it.

---

## After trying it

**Connect your existing application.** One guide: prepare Talon once, register the application with one command, change two settings in it, and see that it works. Every further application is that one command again.

→ [Connect an existing application](guides/add-talon-to-existing-app.md), then [operate AI use cases](guides/operate-ai-use-cases.md) for day two.

Other things to look at, none of which you need first:

- [OpenAI proxy quickstart](tutorials/proxy-quickstart.md): the drop-in shape on your own machine, one local identity, no company policy.
- [Your first governed agent](tutorials/first-governed-agent.md): building a new agent on Talon's own runtime.
- [Docker Compose demo](../examples/docker-compose/README.md): from a clone, Talon and its console as Compose services with a mock provider (a published image or a source build), no API key. ([The v1.17.0 walkthrough of it](tutorials/quickstart-demo.md) is historical.)
- [Sample auditor pack](../examples/auditor-pack/README.md): what an auditor handoff looks like.

---

## Install (native binary)

**Running a production pilot?** Follow the [production pilot runbook](guides/production-pilot.md): published release, console, first AI use case, one governed business action with local approval, verified evidence, backup and restore, and a second use case, with a customer acceptance checklist. The supported topology is [one single-node installation](guides/single-node-production.md).

**Published binary (linux/amd64, the verified installer path).** The installer downloads the release archive, checks its sha256 against the release's published digest, checks that the executable reports exactly the requested version, prints both digests, and only then installs. It never builds from source and fails closed on anything it cannot verify. Pin a version with `TALON_VERSION`.

```bash
# the latest published release, with the installer published with it (moves with every release)
curl -fsSL https://github.com/dativo-io/talon/releases/latest/download/install.sh | sh
# a specific release, with its own installer
curl -fsSL https://github.com/dativo-io/talon/releases/download/vX.Y.Z/install.sh | TALON_VERSION=vX.Y.Z sh
# system-wide, as root (the installer never runs sudo itself)
curl -fsSL https://github.com/dativo-io/talon/releases/latest/download/install.sh | sudo INSTALL_DIR=/usr/local/bin sh
```

These install published releases only, never `main`'s code; `main`'s own `scripts/install.sh` may differ from a release's installer. A source build of `main` is `make install` from a clone (below).

Where it installs is decided before anything is downloaded: `INSTALL_DIR` when you set it; otherwise the `talon` already on your `PATH` is upgraded in place; otherwise `$HOME/.local/bin`, which needs no privileges. A destination it cannot write stops it with the choices spelled out, and nothing is downloaded or changed. Afterwards it says which `talon` your shell runs: how to add the directory to `PATH` when it is not there (it edits no profile), and a warning when another `talon` comes first on `PATH`. The default release is the latest stable one; a pre-release is installed only when `TALON_VERSION` names it.

Releases after v1.17.0 also publish this script as the release asset `install.sh` (with `install.sh.sha256`), byte-identical to `scripts/install.sh` at the release's tag, so from v1.18.0 on `https://github.com/dativo-io/talon/releases/latest/download/install.sh` is the installer of the latest stable release.

The installer reads the release's metadata from `api.github.com` without a token. GitHub limits such reads per network address, so from a shared address (a CI runner, some corporate networks) the read can be refused with HTTP 403 or 429; nothing is installed then. Retry later, or set `GH_TOKEN`: it is sent with that one request only, and the archive download stays anonymous.

| Platform | Recommended |
|----------|-------------|
| **linux/amd64 server** | The installer above, or the release tarball and `checksums.txt` by hand |
| **macOS** | The darwin archives on the release page (best effort, per-file `.sha256`; the same installer verifies them; each release's **Platform assets** section states whether it ships them), or `git clone … && make install` / `go install github.com/dativo-io/talon/cmd/talon@latest` |
| **arm64 Linux** | `git clone … && make install` or `go install …@latest` (no published archive; the installer refuses to build from source unless `TALON_INSTALL_ALLOW_SOURCE=1`) |
| **No install** | [Docker Compose demo](../examples/docker-compose/README.md): with `TALON_IMAGE=ghcr.io/dativo-io/talon:<version>` and the `docker-compose.published.yml` override it runs the published image, data plane and console, without building Talon. Or `docker pull ghcr.io/dativo-io/talon:<version>` |

macOS and arm64 Linux builds need **CGO** (SQLite) and the Go version `go.mod` names (1.26.12 today; with `GOTOOLCHAIN=auto`, an older Go fetches it):

```bash
git clone https://github.com/dativo-io/talon && cd talon && make install     # from source (macOS: sets system clang)
go install github.com/dativo-io/talon/cmd/talon@latest                        # or go install
docker pull ghcr.io/dativo-io/talon:latest                                    # or Docker (public image)
```

On macOS, if linking fails with `unsupported tapi file type`, use `make install` (sets system Clang) or `CC=/usr/bin/clang CGO_ENABLED=1 go install …`.

To check a published release before trusting it, from the public artifacts only: `scripts/verify-release.sh --tag vX.Y.Z` (`make verify-release TAG=vX.Y.Z`; needs curl, jq, tar, sha256sum; no Go, no token) verifies checksums, the executable's version and commit against the tag, the OpenShell showcase manifest and bundle, and that both images are pullable anonymously. It prints `PASS verify-release: vX.Y.Z` or names the asset and the reason. How a release is verified before and after publication: [CONTRIBUTING](../CONTRIBUTING.md#release-artifact-verification-maintainers).

**First run:** connect your first application with [the guide](guides/add-talon-to-existing-app.md). Building a new agent on Talon's own runtime instead? `talon init --scaffold` creates its files: [your first governed agent](tutorials/first-governed-agent.md).

---

## Minimal commands (if you already know Talon)

These are development commands for Talon's own runtime (`talon run`), with keys exported in the shell for brevity. Native runs enforce budgets more weakly than the gateway (tenant-wide spend, a failed spend read admits the run, no session cap: [limitations](../LIMITATIONS.md#7-coding-agent-and-orchestration-boundary)). To put Talon in front of an application, follow [the guide](guides/add-talon-to-existing-app.md) instead: it keeps every key out of the shell and its history, and the provider key in the vault.

```bash
# Install (from repo)
make install    # → $(go env GOPATH)/bin/talon

# Secrets key (required for vault)
export TALON_SECRETS_KEY="$(openssl rand -hex 32)"

# New project
mkdir my-agents && cd my-agents
talon init --scaffold --name my-agent

# Policy check without LLM spend
talon run --dry-run "Your query here"

# Live run (needs provider key)
export OPENAI_API_KEY=sk-proj-...
talon run "Your query here"

# Server (API + optional gateway/proxy). Without TALON_ADMIN_KEY the
# administrative endpoints accept every request (development mode), and
# without --host the server listens on every interface: set both. For a real
# installation generate the keys into a 0600 file instead of exporting them
# in the shell (docs/guides/add-talon-to-existing-app.md, "1. Prepare Talon").
export TALON_ADMIN_KEY="$(openssl rand -hex 32)"
talon serve --host 127.0.0.1 --port 8080

# Verify a RUNNING server: which agents is it actually serving?
# An explicit --url is authoritative — it errors rather than silently
# falling back to a local config view; --json for scripting.
talon agents --url http://localhost:8080
talon agents --url http://localhost:8080 --json

# Check config without live traffic: infrastructure config, agent policy,
# and a native policy decision with no provider call
talon doctor
talon validate
talon run --dry-run "Your query here"
```

Active policy is always enforced — the former `gateway.mode` / `--gateway-mode` posture switch was removed in v1.15.0 (#442); a config that still sets it fails at load with the key name.

From a repository checkout, `make verify-newcomer` checks only the native-runtime builder path above (`talon init --scaffold` and `talon run --dry-run` in an empty directory, no provider key). The journeys this page describes are checked by `make test-fleet-quickstart` (the fleet quickstart, including its console over HTTP) and `make test-onboarding` (the [connect an existing application](guides/add-talon-to-existing-app.md) guide's commands as written; needs Node 22 and npm); CI runs both against a source build.

---

## Trust artifacts (Proof Pack)

- [LIMITATIONS.md](../LIMITATIONS.md)
- [Threat model](reference/threat-model.md)
- [Evidence integrity spec](reference/evidence-integrity-spec.md)
- [Sample auditor pack](../examples/auditor-pack/README.md)

---

## More

- [Documentation index](README.md)
- [Roadmap & focus](../ROADMAP.md)
