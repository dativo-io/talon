#!/bin/sh
# Dativo Talon installer (#359, #575): installs the PUBLISHED release binary,
# never a source build, and fails closed on anything it cannot verify.
#
#   curl -fsSL https://gettalon.dev/install | sh
#   curl -fsSL https://gettalon.dev/install | TALON_VERSION=v1.16.0 sh
#   curl -fsSL https://gettalon.dev/install | sudo INSTALL_DIR=/usr/local/bin sh
#
# This file is published as the release asset install.sh of every release,
# from the release's own source revision. https://gettalon.dev/install
# redirects to https://github.com/dativo-io/talon/releases/latest/download/install.sh,
# and GitHub's `latest` is never a draft or a pre-release.
#
# POSIX sh (dash, busybox, bash): the documented `| sh` must work on Debian
# and Ubuntu, whose /bin/sh is dash.
#
# What it does: resolves the release (TALON_VERSION, default `latest`, which
# never returns a draft or a pre-release), downloads the archive for this
# platform, verifies its sha256 against the release's `checksums.txt` entry or
# the archive's own `.sha256` asset, extracts `talon`, checks that it reports
# exactly `Talon <version>`, prints both digests (the archive's and the
# executable's — the latter is what the OpenShell showcase manifest lists as
# `artifacts.talon.sha256`) and only then moves it into place.
#
# Network: every download is an anonymous request to github.com (which
# redirects to GitHub's asset host). A pinned TALON_VERSION needs nothing
# else; `latest` also makes one api.github.com request to learn which release
# that is, and GitHub limits anonymous API requests per network address.
#
# Where it installs, decided before anything is downloaded:
#   - INSTALL_DIR, when set: exactly there.
#   - otherwise, when a talon is already on PATH: that one is upgraded in place
#     (the executable your shell runs stays the one that is current);
#   - otherwise: $HOME/.local/bin, which needs no privileges.
# It never runs sudo and never edits a shell profile. A destination it cannot
# write is an error that names the choices; nothing is downloaded or changed.
# After installing it reports which talon your shell runs: it says when the
# destination is not on PATH, and when another talon comes first on PATH.
#
# What it refuses: an archive without a published digest, a digest mismatch,
# a binary that does not report the requested version, and — unless
# TALON_INSTALL_ALLOW_SOURCE=1 — building from source when no prebuilt archive
# exists for the platform (a source build is not the published artifact and
# cannot be verified against the release). Prebuilt archives: linux/amd64
# (the gated installer path), darwin/arm64 and darwin/amd64 (best effort).
#
# Environment:
#   TALON_VERSION                 vX.Y.Z (no api.github.com request) or `latest` (default)
#   GH_TOKEN / GITHUB_TOKEN       sent with the `latest` metadata request only
#   INSTALL_DIR                   destination directory (see above)
#   TALON_INSTALL_ALLOW_SOURCE    1 permits `go install` when no archive exists
#   TALON_RELEASE_REPO, TALON_INSTALL_API_BASE, TALON_INSTALL_DOWNLOAD_BASE
#                                 overrides used by the repository's offline tests
set -eu

REPO="${TALON_RELEASE_REPO:-dativo-io/talon}"
API_BASE="${TALON_INSTALL_API_BASE:-https://api.github.com}"
DOWNLOAD_BASE="${TALON_INSTALL_DOWNLOAD_BASE:-https://github.com/${REPO}/releases/download}"
REQUESTED="${TALON_VERSION:-latest}"
SELF_URL="https://gettalon.dev/install"

die() { echo "Error: $*" >&2; exit 1; }
sha256_of() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }
command -v curl >/dev/null 2>&1 || die "curl is required"
command -v tar >/dev/null 2>&1 || die "tar is required"
command -v sha256sum >/dev/null 2>&1 || command -v shasum >/dev/null 2>&1 || die "sha256sum or shasum is required"

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *) die "Unsupported architecture: $ARCH" ;;
esac
case "$OS" in
  linux|darwin) ;;
  *) die "Unsupported OS: $OS (prebuilt archives exist for linux/amd64, darwin/arm64 and darwin/amd64)" ;;
esac
echo "Platform: ${OS}/${ARCH}"

# ---------------------------------------------------------------- destination
# shq <path>: the path as one shell word, for a command a person pastes
# (unchanged when it needs no quoting).
shq() {
  case "$1" in
    *[!A-Za-z0-9_./+:@%-]*|"") printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")" ;;
    *) printf '%s' "$1" ;;
  esac
}
# rerun <how> <dir as a shell word>: the command that repeats this
# installation into <dir>.
rerun() {
  pin=""
  if [ "$REQUESTED" != "latest" ]; then pin="TALON_VERSION=${REQUESTED} "; fi
  case "$1" in
    root) echo "curl -fsSL ${SELF_URL} | sudo ${pin}INSTALL_DIR=$2 sh" ;;
    *) echo "curl -fsSL ${SELF_URL} | ${pin}INSTALL_DIR=$2 sh" ;;
  esac
}
# writable_dest <dir>: the directory, or the nearest existing directory above
# one that does not exist yet, can be written by this user.
writable_dest() {
  d="$1"
  while [ ! -e "$d" ]; do d="$(dirname "$d")"; done
  [ -d "$d" ] && [ -w "$d" ]
}
# version_of <file>: its first line of `version`. The file is not given this
# script's stdin: under `curl ... | sh` that is the rest of the installer.
version_of() { "$1" version </dev/null 2>/dev/null | head -n1 || true; }
# is_talon <version line>: the executable identified itself as Talon. Another
# program may be called talon; it is never upgraded, replaced or removed.
is_talon() { case "$1" in "Talon "?*) return 0 ;; *) return 1 ;; esac; }
WHOAMI="$(id -un 2>/dev/null || echo "this user")"
USER_DIR="${HOME:-}/.local/bin"

EXISTING="$(command -v talon 2>/dev/null || true)"
case "$EXISTING" in /*) ;; *) EXISTING="" ;; esac   # an alias or a function is not a file to upgrade
EXISTING_VERSION="" FOREIGN=""
if [ -n "$EXISTING" ]; then
  EXISTING_VERSION="$(version_of "$EXISTING")"
  if ! is_talon "$EXISTING_VERSION"; then FOREIGN="$EXISTING"; EXISTING="" EXISTING_VERSION=""; fi
fi

if [ -n "${INSTALL_DIR:-}" ]; then
  MODE="chosen"
elif [ -n "$EXISTING" ]; then
  MODE="upgrade"
  INSTALL_DIR="$(dirname "$EXISTING")"
else
  MODE="new"
  [ -n "${HOME:-}" ] || die "HOME is not set; set INSTALL_DIR to the directory to install into"
  INSTALL_DIR="$USER_DIR"
fi
case "$INSTALL_DIR" in /*) ;; *) INSTALL_DIR="$(pwd)/${INSTALL_DIR}" ;; esac
INSTALL_DIR="${INSTALL_DIR%/}"
[ -n "$INSTALL_DIR" ] || die "INSTALL_DIR must not be the filesystem root"
if [ -d "${INSTALL_DIR}/talon" ] && [ ! -L "${INSTALL_DIR}/talon" ]; then die "${INSTALL_DIR}/talon is a directory; choose another INSTALL_DIR"; fi
# A talon that is a symbolic link belongs to whatever created the link (a
# package manager, a version switcher): it is not replaced, wherever the
# destination came from.
if [ -L "${INSTALL_DIR}/talon" ]; then
  if [ "$MODE" = "upgrade" ]; then
    echo "Error: the talon on your PATH, ${EXISTING}, is a symbolic link: something else manages that installation." >&2
  else
    echo "Error: ${INSTALL_DIR}/talon is a symbolic link: something else manages that installation." >&2
  fi
  echo "  Nothing was downloaded or changed. Choose one:" >&2
  echo "    1. Upgrade it with whatever installed it." >&2
  if [ "$INSTALL_DIR" = "${USER_DIR%/}" ] || [ -z "${HOME:-}" ]; then
    echo "    2. Install a copy into a directory of your choice: set INSTALL_DIR to it and run the installer again." >&2
  else
    echo "    2. Install a copy for your user:" >&2
    echo "         $(rerun user '"$HOME/.local/bin"')" >&2
  fi
  echo "       The installer then tells you which talon your shell runs." >&2
  exit 1
fi

if ! writable_dest "$INSTALL_DIR"; then
  if [ "$MODE" = "upgrade" ]; then
    echo "Error: talon is already installed at ${EXISTING} (${EXISTING_VERSION:-version unknown}), and ${WHOAMI} cannot write to ${INSTALL_DIR}." >&2
  else
    echo "Error: ${WHOAMI} cannot write to ${INSTALL_DIR}." >&2
  fi
  cat >&2 <<EOT
  Nothing was downloaded or changed. This installer never runs sudo itself. Choose one:
    1. Install there as a user who can write to it:
         $(rerun root "$(shq "$INSTALL_DIR")")
    2. Install into a directory of your own:
         $(rerun user '"$HOME/.local/bin"')
EOT
  if [ "$MODE" = "upgrade" ]; then
    echo "       Your shell keeps running ${EXISTING} until that file is removed or \$HOME/.local/bin comes before ${INSTALL_DIR} on PATH; the installer says which applies." >&2
  fi
  exit 1
fi
case "$MODE" in
  upgrade) echo "Destination: ${INSTALL_DIR}/talon (the talon on your PATH, ${EXISTING_VERSION:-version unknown}: upgraded in place)" ;;
  chosen) echo "Destination: ${INSTALL_DIR}/talon (INSTALL_DIR)" ;;
  *) echo "Destination: ${INSTALL_DIR}/talon (no talon on PATH: a new installation for ${WHOAMI}, no privileges needed)" ;;
esac
if [ -n "$FOREIGN" ]; then
  echo "Note: ${FOREIGN} is on your PATH and does not report a Talon version: it is another program, and it is not changed."
fi

# ---------------------------------------------------------------- release
# A pinned TALON_VERSION is installed from the release's download URLs alone,
# with no api.github.com request (#729): GitHub allows an address 60 anonymous
# API reads an hour, and behind a CI runner, NAT or a corporate proxy that
# budget is often spent by others. The download itself proves publication:
# github.com serves releases/download/<tag>/<asset> anonymously only for a
# published release, and a draft's assets answer 404 there. `latest` still
# asks the API which release that is.
case "$REQUESTED" in
  latest) ;;
  v*[!0-9A-Za-z.-]*|v) die "TALON_VERSION must be a tag like v1.16.0 (got '$REQUESTED')" ;;
  v*) ;;
  *) die "TALON_VERSION must be a tag like v1.16.0 (got '$REQUESTED')" ;;
esac
if [ "$REQUESTED" = "latest" ]; then
  RELEASE_URL="${API_BASE}/repos/${REPO}/releases/latest"
  echo "Fetching release metadata (latest)..."
  REFUSED="cannot fetch $RELEASE_URL (curl's error is above. HTTP 404: no such published release. HTTP 403 or 429: GitHub refused the request; without a token its limit is per network address, so retry later, set GH_TOKEN, which is sent with this one request only, or pin a release with TALON_VERSION=vX.Y.Z, which needs no API request. Otherwise: no network)"
  # GH_TOKEN / GITHUB_TOKEN, when present, authenticate this metadata read
  # only (CI runners share rate-limited IPs); the downloads stay anonymous.
  if [ -n "${GH_TOKEN:-${GITHUB_TOKEN:-}}" ]; then
    RELEASE_JSON="$(curl -fsSL -H 'Accept: application/vnd.github+json' -H "Authorization: Bearer ${GH_TOKEN:-${GITHUB_TOKEN:-}}" "$RELEASE_URL")" || die "$REFUSED"
  else
    RELEASE_JSON="$(curl -fsSL -H 'Accept: application/vnd.github+json' "$RELEASE_URL")" || die "$REFUSED"
  fi
  TAG="$(printf '%s' "$RELEASE_JSON" | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n1)"
  [ -n "$TAG" ] || die "release metadata has no tag_name"
  case "$TAG" in v*[!0-9A-Za-z.-]*|v) die "release metadata names an invalid tag '$TAG'" ;; v*) ;; *) die "release metadata names an invalid tag '$TAG'" ;; esac
  # Publication must be STATED: only an explicit boolean `"draft": false`
  # passes. A missing, malformed or non-boolean field is refused — a release
  # page that cannot say it is published is not one to install from.
  DRAFT="$(printf '%s' "$RELEASE_JSON" | tr -d '\n' | sed -n 's/.*"draft": *\([a-z]*\).*/\1/p' | head -n1)"
  case "$DRAFT" in
    false) ;;
    true) die "$TAG is a draft release; it is not published" ;;
    *) die "release metadata for $TAG does not state \"draft\": false (got '${DRAFT:-no draft field}'); refusing to install from metadata that cannot confirm publication" ;;
  esac
  # `latest` is the newest STABLE release. A pre-release is installed only
  # when its tag is named in TALON_VERSION; metadata that answers `latest`
  # with one is refused.
  PRERELEASE="$(printf '%s' "$RELEASE_JSON" | tr -d '\n' | sed -n 's/.*"prerelease": *\([a-z]*\).*/\1/p' | head -n1)"
  case "$TAG" in *-*) PRERELEASE="true" ;; esac
  if [ "$PRERELEASE" = "true" ]; then die "the latest release resolved to $TAG, a pre-release; refusing to install it by default. Name it to install it: TALON_VERSION=$TAG"; fi
else
  TAG="$REQUESTED"
fi
VERSION="${TAG#v}"
if [ "$REQUESTED" = "latest" ]; then echo "Version: ${TAG}"; else echo "Version: ${TAG} (pinned: read from ${DOWNLOAD_BASE}/${TAG}/, no api.github.com request)"; fi
ASSET_NAME="talon_${VERSION}_${OS}_${ARCH}.tar.gz"

# ---------------------------------------------------------------- download and verify
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/talon-install.XXXXXX")"
STAGED=""
# shellcheck disable=SC2317 # reached through the trap
remove_temporary() { rm -rf "${TMP_DIR:?}"; if [ -n "$STAGED" ]; then rm -f "$STAGED"; fi; }
trap remove_temporary EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
ARCHIVE="${TMP_DIR}/${ASSET_NAME}"
# fetch <url> <file>: one anonymous download. FETCHED is the final HTTP status
# after redirects, or 000 when no complete answer arrived; the file is kept
# only for a 200.
fetch() {
  rm -f "$2"
  if FETCHED="$(curl -sSL --retry 3 --retry-delay 2 -o "$2" -w '%{http_code}' "$1")"; then :; else FETCHED="000"; fi
  if [ "$FETCHED" = 200 ]; then return 0; fi
  rm -f "$2"
  return 1
}
# checksums.txt comes first: every release publishes it (goreleaser), so its
# 404 together with the archive's is a release that is not published, while
# the archive's 404 alone is a release without an archive for this platform.
fetch "${DOWNLOAD_BASE}/${TAG}/checksums.txt" "${TMP_DIR}/checksums.txt" || :
SUMS_STATUS="$FETCHED"
echo "Downloading ${ASSET_NAME}..."
if ! fetch "${DOWNLOAD_BASE}/${TAG}/${ASSET_NAME}" "$ARCHIVE"; then
  if [ "$FETCHED" = 404 ] && [ "$SUMS_STATUS" = 404 ]; then
    die "no published release ${TAG}: ${DOWNLOAD_BASE}/${TAG}/ serves neither checksums.txt nor ${ASSET_NAME} (HTTP 404: no such published release; a draft is not published)"
  fi
  [ "$FETCHED" = 404 ] || die "download failed: ${DOWNLOAD_BASE}/${TAG}/${ASSET_NAME} (HTTP ${FETCHED}; 000: no answer, or the transfer was interrupted)"
  echo "No prebuilt archive ${ASSET_NAME} in ${TAG}."
  if [ "${TALON_INSTALL_ALLOW_SOURCE:-0}" != "1" ]; then
    cat >&2 <<EOT
Error: no published binary for ${OS}/${ARCH}; this installer does not build from source by default
  (a source build is not the released artifact and cannot be verified against the release).
  Options:
    1. Supported path: a linux/amd64 host (release archive verified by checksum).
    2. Build from source knowingly (Go 1.26+ with CGO):
         go install github.com/dativo-io/talon/cmd/talon@${TAG}
       or re-run with TALON_INSTALL_ALLOW_SOURCE=1 to let this script do that.
EOT
    exit 1
  fi
  command -v go >/dev/null 2>&1 || die "TALON_INSTALL_ALLOW_SOURCE=1 but Go is not installed"
  echo "TALON_INSTALL_ALLOW_SOURCE=1: installing from source with go install (${TAG}); this is NOT the published artifact."
  if [ "$OS" = "darwin" ]; then
    env -u CC CC=/usr/bin/clang CGO_ENABLED=1 go install "github.com/dativo-io/talon/cmd/talon@${TAG}" || die "go install failed"
  else
    CGO_ENABLED=1 go install "github.com/dativo-io/talon/cmd/talon@${TAG}" || die "go install failed"
  fi
  GOPATH_BIN="$(go env GOPATH)/bin"
  echo "Installed from source to ${GOPATH_BIN}/talon (ensure ${GOPATH_BIN} is on your PATH)."
  exit 0
fi

# The digest comes from the release's checksums.txt (goreleaser; the linux
# archive) or from the archive's own .sha256 asset (the darwin archives).
EXPECTED=""
if [ "$SUMS_STATUS" = 200 ]; then
  EXPECTED="$(awk -v n="$ASSET_NAME" '$2 == n {print $1}' "${TMP_DIR}/checksums.txt" | head -n1)"
fi
if [ -z "$EXPECTED" ] && fetch "${DOWNLOAD_BASE}/${TAG}/${ASSET_NAME}.sha256" "${TMP_DIR}/${ASSET_NAME}.sha256"; then
  EXPECTED="$(awk '{print $1}' "${TMP_DIR}/${ASSET_NAME}.sha256" | head -n1)"
fi
[ -n "$EXPECTED" ] || die "no published sha256 for ${ASSET_NAME} (neither checksums.txt nor ${ASSET_NAME}.sha256 lists it); refusing to install an unverifiable archive"
case "$EXPECTED" in *[!0-9a-f]*) die "published digest for ${ASSET_NAME} is not a sha256: '$EXPECTED'" ;; esac
[ "${#EXPECTED}" -eq 64 ] || die "published digest for ${ASSET_NAME} is not a sha256: '$EXPECTED'"
ACTUAL="$(sha256_of "$ARCHIVE")"
if [ "$EXPECTED" != "$ACTUAL" ]; then
  echo "Error: checksum mismatch for ${ASSET_NAME}" >&2
  echo "  published: $EXPECTED" >&2
  echo "  downloaded: $ACTUAL" >&2
  exit 1
fi
echo "Checksum OK: ${ASSET_NAME} sha256 ${ACTUAL}"

tar -xzf "$ARCHIVE" -C "$TMP_DIR" talon || die "archive does not contain talon at its root"
BINARY="${TMP_DIR}/talon"
[ -f "$BINARY" ] || die "talon not found in archive"
chmod 0755 "$BINARY"
REPORTED="$("$BINARY" version 2>/dev/null | head -n1 || true)"
[ "$REPORTED" = "Talon ${VERSION}" ] || die "extracted binary reports '${REPORTED}', expected 'Talon ${VERSION}'"
BINARY_SHA="$(sha256_of "$BINARY")"
echo "Executable OK: talon reports '${REPORTED}', sha256 ${BINARY_SHA}"

# ---------------------------------------------------------------- install
# The verified executable is copied next to its final name and renamed onto
# it: a talon that is running, or one a shell is about to start, is never a
# half-written file.
echo "Installing to ${INSTALL_DIR}..."
mkdir -p "$INSTALL_DIR" 2>/dev/null || die "cannot create ${INSTALL_DIR}; nothing was installed"
STAGED="${INSTALL_DIR}/.talon.install.$$"
if ! cp "$BINARY" "$STAGED" 2>/dev/null || ! chmod 0755 "$STAGED" || ! mv -f "$STAGED" "${INSTALL_DIR}/talon"; then
  die "cannot write ${INSTALL_DIR}/talon; nothing was installed (the previous file, if any, is unchanged)"
fi
STAGED=""
[ -x "${INSTALL_DIR}/talon" ] || die "installation failed: ${INSTALL_DIR}/talon is not executable"
[ "$(sha256_of "${INSTALL_DIR}/talon")" = "$BINARY_SHA" ] || die "installation failed: ${INSTALL_DIR}/talon is not the verified executable"
echo ""
echo "Talon ${TAG} installed: ${INSTALL_DIR}/talon"
echo "  archive sha256    ${ACTUAL}  (${ASSET_NAME})"
echo "  executable sha256 ${BINARY_SHA}  (the OpenShell showcase manifest's artifacts.talon.sha256)"
"${INSTALL_DIR}/talon" version

# ---------------------------------------------------------------- which talon the shell runs
# Every talon on PATH, in PATH order: the first is the one a shell starts.
canonical() { (cd "$1" 2>/dev/null && pwd -P) || echo "$1"; }
OURS="$(canonical "$INSTALL_DIR")"
FIRST="" OTHERS="" ON_PATH=0
old_ifs="$IFS"; IFS=:
for dir in $PATH; do
  IFS="$old_ifs"
  [ -n "$dir" ] || continue
  if [ "$(canonical "$dir")" = "$OURS" ]; then
    ON_PATH=1
    [ -n "$FIRST" ] || FIRST="ours"
  elif [ -f "$dir/talon" ] && [ -x "$dir/talon" ]; then
    [ -n "$FIRST" ] || FIRST="$dir/talon"
    OTHERS="${OTHERS}  $dir/talon  ($(version_of "$dir/talon"))
"
  fi
done
IFS="$old_ifs"

# path_line: how to put the destination first on PATH, for the user's shell.
# Printed, never applied: this installer does not edit shell profiles.
path_line() {
  shown="$INSTALL_DIR"
  if [ -n "${HOME:-}" ]; then case "$INSTALL_DIR" in "$HOME"/*) shown="\$HOME${INSTALL_DIR#"$HOME"}" ;; esac; fi
  case "$(basename "${SHELL:-sh}")" in
    fish) echo "fish_add_path --prepend \"${shown}\"" ;;
    zsh) echo "echo 'export PATH=\"${shown}:\$PATH\"' >> ~/.zshrc    # then open a new terminal" ;;
    bash) if [ "$OS" = "darwin" ]; then echo "echo 'export PATH=\"${shown}:\$PATH\"' >> ~/.bash_profile    # then open a new terminal"; else echo "echo 'export PATH=\"${shown}:\$PATH\"' >> ~/.bashrc    # then open a new terminal"; fi ;;
    *) echo "echo 'export PATH=\"${shown}:\$PATH\"' >> ~/.profile    # then log in again" ;;
  esac
}
echo ""
if [ "$FIRST" = "ours" ]; then
  echo "Your shell runs this one: ${INSTALL_DIR}/talon is the first talon on PATH."
  if [ -n "$OTHERS" ]; then
    echo "Other talon executables later on PATH (not used, not changed):"
    printf '%s' "$OTHERS"
  fi
  echo "In a shell that was already open, run 'hash -r' (or open a new one) if it still starts another talon."
elif [ -z "$FIRST" ]; then
  echo "${INSTALL_DIR} is not on your PATH yet, so 'talon' is not found by name. Add it:"
  echo "  $(path_line)"
  echo "For this terminal only: export PATH=\"${INSTALL_DIR}:\$PATH\""
else
  # Not silent, and not repaired by guessing: the operator chooses.
  echo "WARNING: your shell still runs another talon: ${FIRST} ($(version_of "$FIRST"))." >&2
  if [ "$ON_PATH" = 1 ]; then
    echo "  $(dirname "$FIRST") comes before ${INSTALL_DIR} on PATH. The talon just installed (${TAG}) is not the one that runs. Choose one:" >&2
  else
    echo "  ${INSTALL_DIR} is not on PATH. The talon just installed (${TAG}) is not the one that runs. Choose one:" >&2
  fi
  if is_talon "$(version_of "$FIRST")" && [ ! -L "$FIRST" ]; then
    echo "    1. Upgrade the one that runs instead:  $(rerun root "$(shq "$(dirname "$FIRST")")")   (without sudo if you can write there)" >&2
    echo "    2. Remove it:                          rm $(shq "$FIRST")   (with sudo if you cannot write there)" >&2
    echo "    3. Put ${INSTALL_DIR} first on PATH:   $(path_line)" >&2
  else
    # Not a Talon this installer may touch (another program of that name, or a
    # link something else manages): the one choice that changes nothing of it.
    echo "    Put ${INSTALL_DIR} first on PATH:   $(path_line)" >&2
    echo "    (${FIRST} is a symbolic link or does not report a Talon version: this installer does not upgrade or remove it.)" >&2
  fi
fi
