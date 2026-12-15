# Install Talon

The [Quick Start](QUICKSTART.md#try-talon-in-five-minutes) installs the pinned release with one command. This page has the other ways: a specific release, system-wide, macOS and Linux arm64, Docker, source builds, and the minimal commands for Talon's own runtime.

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

<a id="installer-network-requests"></a>

> **Unreleased:** on `main`, not in v1.18.3 or earlier.

**What the installer requests.** Every download is an anonymous request to `github.com`, which redirects it to GitHub's asset host. A pinned installation (`TALON_VERSION=vX.Y.Z`) needs nothing else: it builds the asset URLs from the tag and makes no `api.github.com` request, so GitHub's limit on anonymous API requests (60 an hour per network address, often used up behind a CI runner, NAT or a corporate proxy) cannot stop it. A tag without a published release answers 404 at those URLs, and so does a draft; nothing is installed then. `latest` makes one `api.github.com` request to learn which release is the newest stable one. When GitHub refuses it (HTTP 403 or 429), nothing is installed: retry later, pin a version, or set `GH_TOKEN`, which is sent with that one request only.

The installer published with v1.18.3 and earlier reads the release's metadata from `api.github.com` for a pinned version too, so the same refusal stops a pinned installation there: retry later or set `GH_TOKEN`.

| Platform | Recommended |
|----------|-------------|
| **linux/amd64 server** | The installer above, or the release tarball and `checksums.txt` by hand |
| **macOS** | The darwin archives on the release page (best effort, per-file `.sha256`; the same installer verifies them; each release's **Platform assets** section states whether it ships them), or `git clone … && make install` / `go install github.com/dativo-io/talon/cmd/talon@latest`. Without installing anything locally: [GitHub Codespaces](#github-codespaces-and-dev-containers) |
| **Windows** | [GitHub Codespaces](#github-codespaces-and-dev-containers), which runs the linux/amd64 installer path above. No Windows build is published |
| **arm64 Linux** | `git clone … && make install` or `go install …@latest` (no published archive; the installer refuses to build from source unless `TALON_INSTALL_ALLOW_SOURCE=1`) |
| **No install** | [Docker Compose demo](../examples/docker-compose/README.md): with `TALON_IMAGE=ghcr.io/dativo-io/talon:<version>` and the `docker-compose.published.yml` override it runs the published image, data plane and console, without building Talon. Or `docker pull ghcr.io/dativo-io/talon:<version>` |

macOS and arm64 Linux builds need **CGO** (SQLite) and the Go version `go.mod` names (1.26.12 today; with `GOTOOLCHAIN=auto`, an older Go fetches it):

```bash
git clone https://github.com/dativo-io/talon && cd talon && make install     # from source (macOS: sets system clang)
go install github.com/dativo-io/talon/cmd/talon@latest                        # or go install
docker pull ghcr.io/dativo-io/talon:latest                                    # or Docker (public image)
```

On macOS, if linking fails with `unsupported tapi file type`, use `make install` (sets system Clang) or `CC=/usr/bin/clang CGO_ENABLED=1 go install …`.

<a id="github-codespaces-and-dev-containers"></a>

### GitHub Codespaces (Windows, or no local installation)

Talon publishes no Windows build. On Windows, or on a Mac where you would rather not install anything, create a GitHub Codespace on this repository: **Code → Codespaces → Create codespace on main**, or `gh codespace create -R dativo-io/talon`. Its dev container (`.devcontainer/`) is Ubuntu on linux/amd64. When the codespace is created, it downloads the installer of the release the quickstart above names, checks it against the release's `install.sh.sha256`, and runs it: the verified linux/amd64 path, with the archive's checksum and the executable's version checked. Then, in the codespace's terminal:

```bash
mkdir ~/talon-fleet && cd ~/talon-fleet
talon init --pack fleet-quickstart
bash ./quickstart.sh
```

The Operations Console listens on `127.0.0.1:8787` inside the codespace and answers only loopback host names. Open it through a port forwarded to your own machine: VS Code connected to the codespace forwards port 8787 (open the local address it shows), or run `gh codespace ports forward 8787:8787` on your machine and open `http://127.0.0.1:8787`. The `…app.github.dev` address Codespaces shows for the port is not a supported way to open the console. Keep forwarded ports private, which is the Codespaces default.

What is tested: the Dev container workflow (`.github/workflows/devcontainer.yml`) builds this container with the Dev Container CLI on a linux/amd64 runner, checks that the installed `talon` is the pinned release, and runs that release's fleet quickstart acceptance inside it. A codespace itself, its port forwarding and local Docker Desktop are not exercised. On a Mac with Apple silicon, a local dev container is linux/arm64, for which no archive is published: its install step stops and says so.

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

