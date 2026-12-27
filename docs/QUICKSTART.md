# Talon Quick Start

Talon runs between your applications and their model providers and applies one company policy to every request. This page runs it on your machine with a **synthetic provider**: no provider key, no account, and the demonstration's requests never leave the machine (installing downloads the release from GitHub).

## Try Talon in five minutes

**You need:** Linux x86_64, or macOS (Apple silicon or Intel), with `bash`, `curl` and `perl`; ports 18080 (gateway), 18081 (synthetic provider) and 8787 (console) free on 127.0.0.1. No Docker, no provider key. Tested with the published v1.18.4 release on Linux x86_64 and on macOS Apple silicon; the Intel macOS archive is published but not tested.

**1. Install Talon v1.18.5.** The installer verifies the release archive's checksum and installs `talon` into `~/.local/bin`. **If a `talon` is already on your `PATH`, it replaces that binary in place**; to keep it, put `INSTALL_DIR=<a directory of your choice>` before `TALON_VERSION` and call that `talon` by its path.

```bash
curl -fsSL https://github.com/dativo-io/talon/releases/download/v1.18.5/install.sh | TALON_VERSION=v1.18.5 sh
talon version
```

Expect `Talon 1.18.5` and `Commit: 558cff8c`.

**2. Run the quickstart** in a new directory:

```bash
mkdir talon-fleet && cd talon-fleet
talon init --pack fleet-quickstart
bash ./quickstart.sh
```

**3. Check the result.** The script prints each command it runs and checks each outcome. Abridged output of the published v1.18.5 binary:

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

**Next:** [connect your own application](guides/add-talon-to-existing-app.md) with your provider key. Every step below this point is reference.

## One command, no clone, no provider key

The same checks without installing anything, with Docker:

```bash
curl -fsSL https://raw.githubusercontent.com/dativo-io/talon/v1.18.5/scripts/quickstart.sh | TALON_VERSION=1.18.5 bash
```

Needs Docker and `curl`. It pulls the published v1.18.5 image (linux/amd64 only; other platforms are not tested) and runs the quickstart in a throwaway container. The container starts no Operations Console and publishes no port, so you cannot send it requests of your own; use the native path above for that. The script comes from the release's tag, never from `main`. For another release, use that release's tag in both places (`vX.Y.Z` in the URL, `TALON_VERSION=X.Y.Z`); the `fleet-quickstart` checks need v1.18.0 or later, and the v1.17.0 script is that release's own, smaller one (one use case, three requests, two records).

It does not show a real model answer, a redaction, the console or a business action.

## Three use cases under one company policy, on your machine (no Docker)

What the commands of [Try Talon](#try-talon-in-five-minutes) do, in detail.

`talon init --pack fleet-quickstart` creates what [`talon init --gateway`](guides/add-talon-to-existing-app.md) creates, the same way: `agents/`, `talon.env` (three random keys, mode `0600`, never printed), `pricing/models.yaml` (the model prices) and a `talon.config.yaml` you can read and edit. It adds `quickstart.sh` and writes a different configuration: the data stays in the directory (`data_dir: .talon`), the one provider points at the synthetic one, and the company policy is spelled out. It never replaces a file and refuses a directory that already holds another installation; a `TALON_DATA_DIR` in your shell is ignored for this one (init says so).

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
6. `talon agents` (the fleet) and two rules of `talon agents show document-processing --effective` (the PII action and the allowed models); run it yourself to see each rule, the layer it comes from and why.

   > **Unreleased:** on `main`, not in v1.18.5 or earlier.

   Both are checks: a failing command is a `FAIL` line with its error, and two `PASS` lines confirm from `--json` that `pii_action` is `block` from the company default and `allowed_models` is `gpt-4o-mini`. In v1.18.5 and earlier this step checks nothing.
7. `talon ui`: the [Operations Console](guides/operations-console.md) on `127.0.0.1:8787`, paired with the one-time code `talon ui` prints, while the gateway and the synthetic provider keep running. A request you send now appears in it ([send a request of your own](#send-a-request-of-your-own)).

Run `bash ./quickstart.sh` again at any time (nothing is registered twice); after Ctrl-C the script prints how to look at the directory later and what to delete to remove it.

| Environment variable | Effect |
|---|---|
| `TALON_QUICKSTART_PORT` | gateway port on `127.0.0.1` (default `18080`) |
| `TALON_QUICKSTART_UI_PORT` | console port on `127.0.0.1` (default `8787`) |
| `TALON_QUICKSTART_CONSOLE=0` | stop after the checks, without the console |
| `TALON_QUICKSTART_NO_BROWSER=1` | start the console without opening a browser |

The synthetic provider's port is `base_url` in `talon.config.yaml`. The script ignores your shell's other `TALON_*` variables and proxy settings (every request goes to a port on `127.0.0.1`) and refuses a `base_url` elsewhere: it is not a way to test a real provider.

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

The same company policy decides it; a request it allows is answered by the synthetic provider (`SYNTHETIC ANSWER, no model was called…`). The decision appears in the console and in `talon audit list --agent customer-support`.

**Optional:** [can an outage undo a model restriction?](guides/cost-governance-by-agent.md#fleet-walkthrough) Block a model for the company, fail the provider, check a second use case and restore, in this directory and without a provider key.

This directory is a demonstration installation. A real one, made by `talon init --gateway` for [your own application](guides/add-talon-to-existing-app.md), starts fresh: its own keys, its data in `~/.talon` or `TALON_DATA_DIR` (not in this directory's `.talon/`), the gateway on port 8080 and your real provider. Nothing of this directory carries over to it.

---

## After trying it

→ [Connect an existing application](guides/add-talon-to-existing-app.md): prepare Talon once, register the application, change two settings in it. Day two: [operate AI use cases](guides/operate-ai-use-cases.md).

Optional next reads:

- [OpenAI proxy quickstart](tutorials/proxy-quickstart.md): the drop-in shape on your own machine, one local identity, no company policy.
- [Your first governed agent](tutorials/first-governed-agent.md): building a new agent on Talon's own runtime.
- [Docker Compose demo](../examples/docker-compose/README.md): Talon and its console as Compose services with a mock provider, from a clone ([v1.17.0 walkthrough](tutorials/quickstart-demo.md), historical).
- [Sample auditor pack](../examples/auditor-pack/README.md): what an auditor handoff looks like.

---

## Install (native binary)

<a id="minimal-commands-if-you-already-know-talon"></a>

Other ways to install (a specific release, system-wide, macOS, Linux arm64, Docker, source builds) and the minimal commands for Talon's own runtime: [Install Talon](installation.md).

## Trust artifacts (Proof Pack)

- [LIMITATIONS.md](../LIMITATIONS.md)
- [Threat model](reference/threat-model.md)
- [Evidence integrity spec](reference/evidence-integrity-spec.md)
- [Sample auditor pack](../examples/auditor-pack/README.md)

---

## More

- [Documentation index](README.md)
- [Roadmap & focus](../ROADMAP.md)
