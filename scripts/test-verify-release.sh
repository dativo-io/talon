#!/usr/bin/env bash
# Offline failure-injection test of the published-artifact path (#359): the
# release verifier (scripts/verify-release.sh) and the installer
# (scripts/install.sh) are run against a FAKE release served from 127.0.0.1
# — release metadata, tag ref, download URLs and an anonymous registry — built
# from this checkout exactly the way the release workflow builds a real one
# (archive, checksums.txt, showcase bundle + manifest in release mode). Then
# the assets are tampered with one at a time and every tamper must be caught:
#
#   P1  intact release: verifier PASS, installer (run under `sh`) installs the
#       byte-identical executable, version pin honoured with no request to the
#       release API (#729), `latest` resolved with exactly one
#   P2  the archive's digest published only as <archive>.sha256 (checksum
#       parity, the darwin shape): the installer still verifies it
#   N1  altered binary inside the archive, checksums.txt unchanged
#   N2  altered binary WITH regenerated checksums.txt: the installer alone
#       cannot tell (it trusts the release's own checksum file) — the showcase
#       manifest's artifacts.talon.sha256 is what catches it
#   N3  one hex digit of artifacts.talon.sha256 modified
#   N4  manifest without artifacts.talon (the v1.15.0–v1.15.3 shape)
#   N5  tag/version mismatch: the archive's talon reports another version
#   N6  tag points at another commit than the one talon reports
#   N7  the manifest's agent image is not pullable anonymously
#   N8  installer: no archive for the platform → exit 1, no source build,
#       no `go` invoked
#   N9  a draft release is refused by the installer (pinned: its assets are
#       not served at the tag's download URL; `latest`: metadata) and flagged
#       by the verifier
#   N10 installer: an unpublished version pin fails, with no API request, and
#       a pin that is not a tag name is refused before any request
#   N11 registry answers HTTP 200 without a Docker-Content-Digest header
#   N12 registry answers with a malformed digest
#   N13 the tag ref cannot be parsed → the commit check must fail, not skip
#   N14 empty checksums.txt
#   N15 release metadata that is not a release object (verifier; installer
#       for `latest`, while a pinned install, which never reads it, succeeds)
#   N16 a .sha256 asset that does not contain a sha256
#   N17 installer (`latest`): release metadata with a valid tag and asset list
#       but no `draft` field (or a non-boolean one) is refused — publication
#       must be stated as `"draft": false`, not merely not stated as true
#   P3  relative --assets-dir/--work-dir/--install/--summary-json resolve
#       against the caller's directory (regression: the verifier used to cd)
#   P4  the install.sh asset (#575): its digest is published, it is the
#       tag's scripts/install.sh byte for byte, and --install runs it
#   N18 an installer asset that differs from the release source: fails, and
#       --install never executes it (nor one that was not compared)
#   N19 an installer asset without a digest, or with a digest that differs
#   N20 a release whose source publishes the installer asset, without it
#   P5  a release whose source predates the asset: verified, absence stated
#   N21 a release source that cannot be read fails (never a skipped check)
#   P6  the n8n template packages (#679), as the release workflow uploads them:
#       every catalogued template is published and every digest matches
#   N22 a package altered after its checksum was written
#   N23 a catalogued template missing from the release (package and line removed)
#   N24 a source that lists templates and a release without the packages
#   N25 packages on a release whose source has no catalogue
#   N26 a checksum line naming a path outside the release (never downloaded)
#   P7  a source that predates the catalogue and a release without packages
#   I1  installer, no talon on PATH: $HOME/.local/bin, PATH line, no profile edit
#   I2  a talon on PATH in a writable directory is upgraded in place
#   I3  a talon on PATH in an unwritable directory: stop before any request
#       to the release server (counted from the server's own request log)
#   I4  an unwritable INSTALL_DIR: stop, with the version pin kept in the advice
#   I5  another talon first on PATH is named in a warning, never left silently
#   I6  a talon that is a symbolic link is not replaced, on PATH or in an
#       explicit INSTALL_DIR, and the advice never names the link's directory
#   I7  other copies later on PATH are listed
#   I8  `latest` never installs a pre-release (flag or tag shape)
#   I9  another program named talon on PATH is not upgraded, replaced or given
#       the installer's stdin; printed commands quote paths that need it
#   and the installer never runs sudo (a recording sudo is first on PATH in
#   I1-I9; as root I3/I4, where the old installer called it, are skipped)
#   (the installer's own checksum mismatch and version refusal are N1 and N5)
#
# No network beyond 127.0.0.1, no Docker. Needs Go (to build the test talon
# and the bundle helpers), python3 (the fake server), curl, jq, tar.
#
#   make test-release-verify      or      scripts/test-verify-release.sh
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# TALON_TEST_INSTALL_SH points the test at another installer (RED check: the
# pre-#359 installer fails P1 under sh, P2, N8 and N9; the pre-#729 one fails
# P1, because its pinned install reads the release API).
INSTALL_SH="${TALON_TEST_INSTALL_SH:-$ROOT/scripts/install.sh}"
VERIFY_SH="${TALON_TEST_VERIFY_SH:-$ROOT/scripts/verify-release.sh}"
for tool in go python3 curl jq tar sha256sum; do command -v "$tool" >/dev/null 2>&1 || { echo "test-verify-release: $tool is required" >&2; exit 2; }; done

WORK="$(mktemp -d "${TMPDIR:-/tmp}/talon-verify-release-test.XXXXXX")"
SERVER_PID=""
cleanup() { if [[ -n "$SERVER_PID" ]]; then kill "$SERVER_PID" 2>/dev/null || true; fi; rm -rf "${WORK:?}"; }
trap cleanup EXIT
fail() { echo "FAIL $*" >&2; exit 1; }
pass() { echo "PASS $*"; }
# expect_fail <output-file> <rc> <pattern> <what>: a non-zero rc AND the named reason
expect_fail() { if [[ "$2" == 0 ]] || ! grep -q -- "$3" "$1"; then echo "--- output:" >&2; cat "$1" >&2; fail "$4"; fi; }

VERSION="0.0.7"; TAG="v$VERSION"   # a stable-looking version: `latest` never installs a pre-release tag
COMMIT_FULL="0123456789abcdef0123456789abcdef01234567"; COMMIT_SHORT="0123456"
LINUX_ARCHIVE="talon_${VERSION}_linux_amd64.tar.gz"
BUNDLE_NAME="talon-openshell-showcase_${VERSION}_linux_amd64"

# ---------------------------------------------------------------- build the fake release like the workflow does
echo "building the test talon ($TAG, commit $COMMIT_SHORT)..."
(cd "$ROOT" && CGO_ENABLED=1 go build -trimpath -ldflags "-s -w \
  -X github.com/dativo-io/talon/internal/cmd.Version=${VERSION} \
  -X github.com/dativo-io/talon/internal/cmd.Commit=${COMMIT_SHORT} \
  -X github.com/dativo-io/talon/internal/cmd.BuildDate=2026-01-01T00:00:00Z" -o "$WORK/talon" ./cmd/talon)
[[ "$("$WORK/talon" version | head -n1)" == "Talon $VERSION" ]] || fail "test talon reports $("$WORK/talon" version | head -n1)"
TALON_SHA="$(sha256sum "$WORK/talon" | cut -d' ' -f1)"

build_release() { # out-dir talon-binary  -> archive, checksums.txt, bundle, .sha256, manifest (as goreleaser + the workflow produce them)
  local out="$1" bin="$2" stage
  mkdir -p "$out"; stage="$(mktemp -d "$WORK/stage.XXXXXX")"
  cp "$bin" "$stage/talon"; cp "$ROOT/LICENSE" "$ROOT/README.md" "$ROOT/CHANGELOG.md" "$stage/"
  tar -C "$stage" -czf "$out/$LINUX_ARCHIVE" talon LICENSE README.md CHANGELOG.md
  (cd "$out" && sha256sum "$LINUX_ARCHIVE" >checksums.txt)
  # The installer asset and its digest, as release.yml uploads them from the tag's checkout.
  cp "$INSTALL_SH" "$out/install.sh"; (cd "$out" && sha256sum install.sh >install.sh.sha256)
  # The n8n template packages, as release.yml builds them from the tag's checkout.
  python3 "$ROOT/scripts/n8n-template-packages.py" "$out" >/dev/null
  TALON_SHOWCASE_BUNDLE_RELEASE=1 bash "$ROOT/scripts/build-showcase-bundle.sh" "$VERSION" "$out" \
    "ghcr.io/dativo-io/talon-openshell-agent:${VERSION}" "$bin" "$LINUX_ARCHIVE" >"$out/build.log" 2>&1 || { cat "$out/build.log"; fail "bundle build"; }
}
echo "building the fake release assets (archive, checksums, showcase bundle + manifest)..."
build_release "$WORK/release" "$WORK/talon"
[[ "$(jq -r .artifacts.talon.sha256 "$WORK/release/$BUNDLE_NAME.manifest.json")" == "$TALON_SHA" ]] || fail "release-mode bundle must list the talon digest"

# ---------------------------------------------------------------- the fake GitHub + registry on 127.0.0.1
WWW="$WORK/www"
release_json() { # tag draft asset... -> JSON the installer/verifier read (only the fields they use)
  local tag="$1" draft="$2"; shift 2
  local assets="" a
  for a in "$@"; do assets="$assets{\"name\": \"$a\"},"; done
  printf '{"tag_name": "%s", "draft": %s, "prerelease": false, "immutable": false, "published_at": "2026-01-01T00:00:00Z", "assets": [%s]}' "$tag" "$draft" "${assets%,}"
}
publish() { # release-dir tag [draft] -> serve these assets as the release <tag>
  local dir="$1" tag="$2" draft="${3:-false}" names=()
  rm -rf "${WWW:?}"; mkdir -p "$WWW/repos/dativo-io/talon/releases/tags" "$WWW/repos/dativo-io/talon/git/ref/tags" "$WWW/dl/$tag" \
    "$WWW/v2/dativo-io/talon/manifests" "$WWW/v2/dativo-io/talon-openshell-agent/manifests"
  for f in "$dir"/*; do [[ "$(basename "$f")" == build.log ]] && continue; cp "$f" "$WWW/dl/$tag/"; names+=("$(basename "$f")"); done
  release_json "$tag" "$draft" "${names[@]}" >"$WWW/repos/dativo-io/talon/releases/tags/$tag"
  cp "$WWW/repos/dativo-io/talon/releases/tags/$tag" "$WWW/repos/dativo-io/talon/releases/latest"
  printf '{"ref": "refs/tags/%s", "object": {"type": "commit", "sha": "%s"}}' "$tag" "${TAG_COMMIT_OVERRIDE:-$COMMIT_FULL}" >"$WWW/repos/dativo-io/talon/git/ref/tags/$tag"
  # The release source, as raw.githubusercontent.com serves it at the tag's commit.
  mkdir -p "$WWW/raw/${TAG_COMMIT_OVERRIDE:-$COMMIT_FULL}/scripts"
  cp "${SOURCE_INSTALL_OVERRIDE:-$INSTALL_SH}" "$WWW/raw/${TAG_COMMIT_OVERRIDE:-$COMMIT_FULL}/scripts/install.sh"
  if [[ "${SOURCE_CATALOGUE_OVERRIDE:-}" != none ]]; then
    mkdir -p "$WWW/raw/${TAG_COMMIT_OVERRIDE:-$COMMIT_FULL}/examples/n8n"
    cp "$ROOT/examples/n8n/catalogue.json" "$WWW/raw/${TAG_COMMIT_OVERRIDE:-$COMMIT_FULL}/examples/n8n/catalogue.json"
  fi
  echo '{"token": "anonymous"}' >"$WWW/token"
  echo '{"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json", "manifests": []}' >"$WWW/v2/dativo-io/talon/manifests/${tag#v}"
  echo '{"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json", "manifests": [{"digest": "agent"}]}' >"$WWW/v2/dativo-io/talon-openshell-agent/manifests/${tag#v}"
}
publish "$WORK/release" "$TAG"
# The fake server: static files, plus the registry's Docker-Content-Digest
# header on /v2/<repo>/manifests/<tag> (the sha256 of the served body, as a
# real registry computes it) — unless a sibling marker says otherwise:
# <file>.nodigest omits the header (N11), <file>.baddigest sends garbage (N12).
cat >"$WORK/fakeserver.py" <<'PYEOF'
import hashlib, http.server, os, sys
class H(http.server.SimpleHTTPRequestHandler):
    def end_headers(self):
        path = self.translate_path(self.path.split('?', 1)[0])
        if '/v2/' in self.path and '/manifests/' in self.path and os.path.isfile(path):
            if os.path.exists(path + '.baddigest'):
                self.send_header('Docker-Content-Digest', 'sha256:notahash')
            elif not os.path.exists(path + '.nodigest'):
                with open(path, 'rb') as f:
                    self.send_header('Docker-Content-Digest', 'sha256:' + hashlib.sha256(f.read()).hexdigest())
        super().end_headers()
    def log_message(self, *a):
        # One line per request received: what "nothing was requested" is counted from.
        with open(sys.argv[2], 'a') as f:
            f.write('%s %s\n' % (self.command, self.path))
http.server.ThreadingHTTPServer.allow_reuse_address = True
srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), lambda *a, **k: H(*a, directory=sys.argv[1], **k))
print('Serving HTTP on 127.0.0.1 port %d' % srv.server_address[1], flush=True)
srv.serve_forever()
PYEOF
: >"$WORK/requests.log"
python3 -I -u "$WORK/fakeserver.py" "$WWW" "$WORK/requests.log" >"$WORK/server.log" 2>&1 &
SERVER_PID=$!
PORT=""
for _ in $(seq 1 50); do PORT="$(sed -n 's/.*port \([0-9]*\).*/\1/p' "$WORK/server.log" | head -n1)"; [[ -n "$PORT" ]] && break; sleep 0.1; done
[[ -n "$PORT" ]] || { cat "$WORK/server.log"; fail "fake server did not start"; }
BASE="http://127.0.0.1:$PORT"
export TALON_RELEASE_API_BASE="$BASE" TALON_RELEASE_DOWNLOAD_BASE="$BASE/dl" TALON_REGISTRY_BASE="$BASE" TALON_RELEASE_REPO="dativo-io/talon" TALON_RELEASE_SOURCE_BASE="$BASE/raw"
export TALON_INSTALL_API_BASE="$BASE" TALON_INSTALL_DOWNLOAD_BASE="$BASE/dl" TALON_INSTALL_SH="$INSTALL_SH"
verify() { # tag extra-args... -> rc, output in $OUT
  OUT="$WORK/verify.out"; set +e
  bash "$VERIFY_SH" --tag "$1" --work-dir "$WORK/vw-$RANDOM" "${@:2}" >"$OUT" 2>&1; RC=$?; set -e
}
install_sh() { # install-dir env... -> rc, output in $OUT
  OUT="$WORK/install.out"; set +e
  env "${@:2}" INSTALL_DIR="$1" TALON_INSTALL_ALLOW_SOURCE=0 PATH="/usr/bin:/bin" sh "$INSTALL_SH" >"$OUT" 2>&1; RC=$?; set -e
}

# ---------------------------------------------------------------- P1 intact release
sh -n "$INSTALL_SH" || fail "install.sh must parse under /bin/sh (the documented 'curl | sh')"
verify "$TAG" --install "$WORK/install-p1" --summary-json "$WORK/p1.json"
[[ "$RC" == 0 ]] || { cat "$OUT"; fail "P1 intact release must verify"; }
grep -q "^PASS verify-release: $TAG" "$OUT" || fail "P1 verdict line"
[[ "$(sha256sum "$WORK/install-p1/talon" | cut -d' ' -f1)" == "$TALON_SHA" ]] || fail "P1 installed executable differs from the built one"
[[ "$(jq -r .verdict "$WORK/p1.json")" == PASS && "$(jq -r .talon_executable_sha256 "$WORK/p1.json")" == "$TALON_SHA" && "$(jq -r .installed_sha256 "$WORK/p1.json")" == "$TALON_SHA" ]] || fail "P1 summary json: $(cat "$WORK/p1.json")"
grep -q "talon was built from the tag's commit ($COMMIT_SHORT)" "$OUT" || fail "P1 commit agreement not reported"
AGENT_DIGEST="sha256:$(sha256sum "$WWW/v2/dativo-io/talon-openshell-agent/manifests/$VERSION" | cut -d' ' -f1)"
[[ "$(jq -r .images.agent.digest "$WORK/p1.json")" == "$AGENT_DIGEST" && "$(jq -r .images.talon.digest "$WORK/p1.json")" =~ ^sha256:[0-9a-f]{64}$ ]] || fail "P1 image digests must be the registry's sha256 digests: $(jq -c .images "$WORK/p1.json")"
pass "P1 intact release verifies end to end; install.sh (sh) installs the byte-identical executable; summary json written with real image digests"
# no_api_request <what>: the fake server's log since it was last emptied has
# download requests and no request to the release API (/repos/...).
no_api_request() {
  grep -q " /dl/" "$WORK/requests.log" || fail "$1: the server logged no download (is the request log recorded?)"
  if grep -q " /repos/" "$WORK/requests.log"; then grep " /repos/" "$WORK/requests.log" >&2; fail "$1: requested the release API"; fi
}
: >"$WORK/requests.log"
install_sh "$WORK/install-pin" TALON_VERSION="$TAG"
[[ "$RC" == 0 && "$(sha256sum "$WORK/install-pin/talon" | cut -d' ' -f1)" == "$TALON_SHA" ]] || { cat "$OUT"; fail "P1 pinned install"; }
no_api_request "P1 a pinned install (#729)"
: >"$WORK/requests.log"
grep -q "Version: $TAG" "$OUT" || fail "P1 pinned version not reported"
install_sh "$WORK/install-latest"
[[ "$RC" == 0 ]] || { cat "$OUT"; fail "P1 latest install"; }
if [[ "$(grep -c " /repos/" "$WORK/requests.log")" != 1 ]] || ! grep -q " /repos/dativo-io/talon/releases/latest" "$WORK/requests.log"; then cat "$WORK/requests.log"; fail "P1 latest must be resolved with exactly one request to the release API"; fi
pass "P1 install.sh honours TALON_VERSION with no request to the release API, and resolves latest with one"

# ---------------------------------------------------------------- P2 digest published only as <archive>.sha256
rm -rf "$WORK/p2"; cp -r "$WORK/release" "$WORK/p2"; rm -f "$WORK/p2/build.log"
(cd "$WORK/p2" && mv checksums.txt "$LINUX_ARCHIVE.sha256" && : >checksums.txt)
publish "$WORK/p2" "$TAG"
install_sh "$WORK/install-p2" TALON_VERSION="$TAG"
[[ "$RC" == 0 && "$(sha256sum "$WORK/install-p2/talon" | cut -d' ' -f1)" == "$TALON_SHA" ]] || { cat "$OUT"; fail "P2 installer must verify against <archive>.sha256 when checksums.txt lacks the entry"; }
pass "P2 checksum parity: install.sh verifies against the per-archive .sha256 asset"
publish "$WORK/release" "$TAG"

# ---------------------------------------------------------------- N1 altered binary, checksums unchanged
tamper_dir() { rm -rf "${WORK:?}/${1:?}"; cp -r "$WORK/release" "$WORK/$1"; rm -f "$WORK/$1/build.log"; }
tamper_dir n1
cp "$WORK/talon" "$WORK/talon-altered"; printf '\n' >>"$WORK/talon-altered"; chmod +x "$WORK/talon-altered"
mkdir -p "$WORK/n1-stage"; cp "$WORK/talon-altered" "$WORK/n1-stage/talon"; cp "$ROOT/LICENSE" "$ROOT/README.md" "$ROOT/CHANGELOG.md" "$WORK/n1-stage/"
tar -C "$WORK/n1-stage" -czf "$WORK/n1/$LINUX_ARCHIVE" talon LICENSE README.md CHANGELOG.md
publish "$WORK/n1" "$TAG"
verify "$TAG" --skip-images
expect_fail "$OUT" "$RC" "differs from checksums.txt" "N1 altered archive must fail the checksum"
install_sh "$WORK/install-n1" TALON_VERSION="$TAG"
expect_fail "$OUT" "$RC" "checksum mismatch" "N1 installer must refuse the altered archive"
[[ ! -e "$WORK/install-n1/talon" ]] || fail "N1 installer left a binary behind"
pass "N1 altered binary with the original checksums.txt: verifier and installer fail closed, nothing installed"

# ---------------------------------------------------------------- N2 altered binary with regenerated checksums
tamper_dir n2
cp "$WORK/n1/$LINUX_ARCHIVE" "$WORK/n2/$LINUX_ARCHIVE"
(cd "$WORK/n2" && sha256sum "$LINUX_ARCHIVE" >checksums.txt)
publish "$WORK/n2" "$TAG"
install_sh "$WORK/install-n2" TALON_VERSION="$TAG"
[[ "$RC" == 0 ]] || { cat "$OUT"; fail "N2 precondition: the installer alone accepts a consistent archive+checksums pair"; }
verify "$TAG" --skip-images
expect_fail "$OUT" "$RC" "is not the digest of the released executable" "N2 altered binary with consistent checksums must be caught by the manifest"
pass "N2 altered binary with regenerated checksums.txt: the installer cannot tell, the manifest digest catches it"

# ---------------------------------------------------------------- N3 modified manifest digest
tamper_dir n3
m="$WORK/n3/$BUNDLE_NAME.manifest.json"
flipped="$(jq -r .artifacts.talon.sha256 "$m" | awk '{c=substr($0,1,1); r=(c=="0")?"1":"0"; print r substr($0,2)}')"
jq --arg s "$flipped" '.artifacts.talon.sha256 = $s' "$m" >"$m.tmp" && mv "$m.tmp" "$m"
publish "$WORK/n3" "$TAG"
verify "$TAG" --skip-images
expect_fail "$OUT" "$RC" "is not the digest of the released executable" "N3 modified manifest digest must fail"
grep -q "differs from $BUNDLE_NAME.manifest.json" "$OUT" || fail "N3 the bundled manifest must be reported as differing from the published one"
pass "N3 one modified hex digit in artifacts.talon.sha256 fails, and the bundle/manifest disagreement is reported"

# ---------------------------------------------------------------- N4 manifest without the talon entry (v1.15.0–v1.15.3)
tamper_dir n4
m="$WORK/n4/$BUNDLE_NAME.manifest.json"
jq 'del(.artifacts.talon)' "$m" >"$m.tmp" && mv "$m.tmp" "$m"
publish "$WORK/n4" "$TAG"
verify "$TAG" --skip-images
expect_fail "$OUT" "$RC" "has no artifacts.talon entry" "N4 manifest without talon entry must fail"
pass "N4 a manifest without artifacts.talon (the pre-v1.16.0 shape) fails"

# ---------------------------------------------------------------- N5 the archive's talon reports another version than the tag
tamper_dir n5
OTHER="v0.0.0-other"
for f in "$WORK/n5"/*; do b="$(basename "$f")"; case "$b" in *"$VERSION"*) mv "$f" "$WORK/n5/${b//$VERSION/0.0.0-other}" ;; esac; done
# Rename the file names only: as a bare pattern the version's dots match any
# character, so a digest such as ...0a0b7... was rewritten instead of the name.
(cd "$WORK/n5" && sed -i "s/_${VERSION//./\\.}_/_0.0.0-other_/g" checksums.txt "talon-openshell-showcase_0.0.0-other_linux_amd64.tar.gz.sha256")
publish "$WORK/n5" "$OTHER"
verify "$OTHER" --skip-images
expect_fail "$OUT" "$RC" "talon version reports 'Talon $VERSION', expected 'Talon 0.0.0-other'" "N5 version mismatch must fail"
install_sh "$WORK/install-n5" TALON_VERSION="$OTHER"
expect_fail "$OUT" "$RC" "expected 'Talon 0.0.0-other'" "N5 installer must refuse a binary of another version"
[[ ! -e "$WORK/install-n5/talon" ]] || fail "N5 installer left a binary behind"
pass "N5 an executable that does not report the tag's version is refused by verifier and installer"

# ---------------------------------------------------------------- N6 tag points at another commit
TAG_COMMIT_OVERRIDE="fedcba9876543210fedcba9876543210fedcba98" publish "$WORK/release" "$TAG"
verify "$TAG" --skip-images
expect_fail "$OUT" "$RC" "talon reports commit '$COMMIT_SHORT'; tag $TAG points at fedcba98" "N6 commit disagreement must fail"
pass "N6 an executable built from another commit than the tag's is refused"
publish "$WORK/release" "$TAG"

# ---------------------------------------------------------------- N7 agent image not pullable anonymously
rm -f "$WWW/v2/dativo-io/talon-openshell-agent/manifests/$VERSION"
verify "$TAG"
expect_fail "$OUT" "$RC" "talon-openshell-agent:$VERSION: anonymous manifest fetch returned HTTP 404 (tag missing, or package private)" "N7 private/missing agent image must fail"
grep -q "ghcr.io/dativo-io/talon:$VERSION pullable without credentials" "$OUT" || fail "N7 the talon image check must still pass"
pass "N7 an agent image that is not pullable anonymously fails the release"
publish "$WORK/release" "$TAG"

# ---------------------------------------------------------------- N8 installer: no archive for the platform → no source build
# The release is published (checksums.txt is served) without this platform's archive.
rm -f "$WWW/dl/$TAG/$LINUX_ARCHIVE"
jq 'del(.assets[] | select(.name | startswith("talon_")))' "$WWW/repos/dativo-io/talon/releases/latest" >"$WORK/noasset.json"
cp "$WORK/noasset.json" "$WWW/repos/dativo-io/talon/releases/latest"
mkdir -p "$WORK/fakego"; printf '#!/bin/sh\necho "go must not be invoked" >&2; exit 99\n' >"$WORK/fakego/go"; chmod +x "$WORK/fakego/go"
OUT="$WORK/install.out"; set +e
env INSTALL_DIR="$WORK/install-n8" TALON_VERSION="$TAG" PATH="$WORK/fakego:/usr/bin:/bin" sh "$INSTALL_SH" >"$OUT" 2>&1; RC=$?; set -e
expect_fail "$OUT" "$RC" "does not build from source by default" "N8 installer must refuse to build from source"
grep -q "go must not be invoked" "$OUT" && fail "N8 installer invoked go"
[[ ! -e "$WORK/install-n8/talon" ]] || fail "N8 installer left a binary behind"
OUT="$WORK/install.out"; set +e
env INSTALL_DIR="$WORK/install-n8b" PATH="$WORK/fakego:/usr/bin:/bin" sh "$INSTALL_SH" >"$OUT" 2>&1; RC=$?; set -e
expect_fail "$OUT" "$RC" "does not build from source by default" "N8 installer (latest) must refuse to build from source"
grep -q "go must not be invoked" "$OUT" && fail "N8 installer (latest) invoked go"
[[ ! -e "$WORK/install-n8b/talon" ]] || fail "N8 installer (latest) left a binary behind"
pass "N8 no archive for the platform: install.sh exits 1 without a source build (pinned and latest)"
publish "$WORK/release" "$TAG"

# ---------------------------------------------------------------- N9 installer: draft release
publish "$WORK/release" "$TAG" true
verify "$TAG" --skip-images
expect_fail "$OUT" "$RC" "is still a draft" "N9 verifier must flag a draft"
# GitHub serves no asset of a draft at releases/download/<tag>/<asset>: until
# publication they live under untagged-<id>/ (the draft v1.16.0-rc.2 answered
# 404 there, anonymously, on 2026-12-15). A pinned install therefore finds
# nothing to download; `latest` reads metadata that says draft.
mv "$WWW/dl/$TAG" "$WWW/dl/untagged-0123456789abcdef0123"
: >"$WORK/requests.log"
install_sh "$WORK/install-n9" TALON_VERSION="$TAG"
expect_fail "$OUT" "$RC" "no published release $TAG" "N9 a pinned install must refuse a draft"
[[ ! -e "$WORK/install-n9/talon" ]] || fail "N9 a pinned install left a binary behind"
no_api_request "N9 a pinned install of a draft"
install_sh "$WORK/install-n9b"
expect_fail "$OUT" "$RC" "is a draft release" "N9 latest must refuse metadata that says draft"
[[ ! -e "$WORK/install-n9b/talon" ]] || fail "N9 latest left a binary behind"
pass "N9 a draft release is refused by the installer (pinned: nothing served at the tag; latest: metadata) and flagged by the verifier"
publish "$WORK/release" "$TAG"

# ---------------------------------------------------------------- N10 unknown version
: >"$WORK/requests.log"
install_sh "$WORK/install-n10" TALON_VERSION=v9.9.9
expect_fail "$OUT" "$RC" "no such published release" "N10 unknown version must fail"
[[ ! -e "$WORK/install-n10/talon" ]] || fail "N10 installer left a binary behind"
no_api_request "N10 a pin of an unpublished version"
: >"$WORK/requests.log"
install_sh "$WORK/install-n10b" TALON_VERSION='v0.0.7/../../v9.9.9'
expect_fail "$OUT" "$RC" "TALON_VERSION must be a tag like" "N10 a pin that is not a tag name must be refused"
[[ ! -s "$WORK/requests.log" ]] || { cat "$WORK/requests.log"; fail "N10 a pin that is not a tag name reached the server"; }
pass "N10 an unpublished version pin fails with no API request; a pin that is not a tag name is refused before any request"

# ---------------------------------------------------------------- N11/N12 registry: 200 without a digest, malformed digest
touch "$WWW/v2/dativo-io/talon-openshell-agent/manifests/$VERSION.nodigest"
verify "$TAG"
expect_fail "$OUT" "$RC" "talon-openshell-agent:$VERSION: HTTP 200 but no valid Docker-Content-Digest header" "N11 a 200 without a digest header must not pass"
grep -q "talon-openshell-agent:$VERSION pullable" "$OUT" && fail "N11 reported the agent image as pullable"
pass "N11 a registry answer of HTTP 200 without a digest header fails the image check"
rm -f "$WWW/v2/dativo-io/talon-openshell-agent/manifests/$VERSION.nodigest"
touch "$WWW/v2/dativo-io/talon/manifests/$VERSION.baddigest"
verify "$TAG"
expect_fail "$OUT" "$RC" "talon:$VERSION: HTTP 200 but no valid Docker-Content-Digest header (got 'sha256:notahash')" "N12 a malformed digest must not pass"
pass "N12 a malformed Docker-Content-Digest fails the image check"
rm -f "$WWW/v2/dativo-io/talon/manifests/$VERSION.baddigest"

# ---------------------------------------------------------------- N13 tag ref unparseable → commit check fails, never skips
echo '<html>rate limited</html>' >"$WWW/repos/dativo-io/talon/git/ref/tags/$TAG"
verify "$TAG" --skip-images
expect_fail "$OUT" "$RC" "cannot resolve the commit of tag $TAG" "N13 an unparseable tag ref must fail the commit check"
pass "N13 a tag ref that cannot be parsed fails instead of skipping the commit check"
publish "$WORK/release" "$TAG"

# ---------------------------------------------------------------- N14 empty checksums.txt
tamper_dir n14; : >"$WORK/n14/checksums.txt"; publish "$WORK/n14" "$TAG"
verify "$TAG" --skip-images
expect_fail "$OUT" "$RC" "required asset missing or empty: checksums.txt" "N14 an empty checksums.txt must fail"
install_sh "$WORK/install-n14" TALON_VERSION="$TAG"
expect_fail "$OUT" "$RC" "no published sha256 for $LINUX_ARCHIVE" "N14 installer must refuse without a published digest"
[[ ! -e "$WORK/install-n14/talon" ]] || fail "N14 installer left a binary behind"
pass "N14 an empty checksums.txt (and no .sha256) fails the verifier and the installer"
publish "$WORK/release" "$TAG"

# ---------------------------------------------------------------- N15 release metadata that is not a release object
echo '<html>Bad Gateway</html>' >"$WWW/repos/dativo-io/talon/releases/tags/$TAG"
verify "$TAG" --skip-images
expect_fail "$OUT" "$RC" "release metadata for $TAG is not a release object" "N15 unparseable release metadata must fail the verifier"
cp "$WWW/repos/dativo-io/talon/releases/tags/$TAG" "$WWW/repos/dativo-io/talon/releases/latest"
install_sh "$WORK/install-n15"
expect_fail "$OUT" "$RC" "release metadata has no tag_name" "N15 installer (latest) must refuse unparseable metadata"
[[ ! -e "$WORK/install-n15/talon" ]] || fail "N15 installer (latest) left a binary behind"
# A pinned install never reads the metadata: it installs the verified archive.
install_sh "$WORK/install-n15p" TALON_VERSION="$TAG"
[[ "$RC" == 0 && "$(sha256sum "$WORK/install-n15p/talon" | cut -d' ' -f1)" == "$TALON_SHA" ]] || { cat "$OUT"; fail "N15 a pinned install must not depend on the release metadata"; }
printf '{"tag_name": "v9.9.9", "draft": false, "assets": []}' >"$WWW/repos/dativo-io/talon/releases/tags/$TAG"
verify "$TAG" --skip-images
expect_fail "$OUT" "$RC" "release metadata for $TAG is not a release object" "N15 metadata for another tag must fail the verifier"
# The tag `latest` resolves to becomes part of every download URL: one that is not a tag name is refused.
printf '{"tag_name": "v0.0.7/../../evil", "draft": false, "prerelease": false, "assets": []}' >"$WWW/repos/dativo-io/talon/releases/latest"
: >"$WORK/requests.log"
install_sh "$WORK/install-n15b"
expect_fail "$OUT" "$RC" "release metadata names an invalid tag" "N15 installer (latest) must refuse a tag name that is not one"
if grep -q " /dl/" "$WORK/requests.log"; then cat "$WORK/requests.log"; fail "N15 an invalid tag from the metadata reached a download URL"; fi
pass "N15 release metadata that is unparseable, for another tag or names an invalid tag is refused (verifier; installer for latest); a pinned install does not read it"
publish "$WORK/release" "$TAG"

# ---------------------------------------------------------------- N16 a .sha256 asset without a sha256
tamper_dir n16; echo "not-a-digest  $BUNDLE_NAME.tar.gz" >"$WORK/n16/$BUNDLE_NAME.tar.gz.sha256"; publish "$WORK/n16" "$TAG"
verify "$TAG" --skip-images
expect_fail "$OUT" "$RC" "$BUNDLE_NAME.tar.gz.sha256 does not contain a sha256" "N16 a garbage .sha256 must fail"
pass "N16 a .sha256 asset without a sha256 fails"
publish "$WORK/release" "$TAG"

# ---------------------------------------------------------------- N17 installer: metadata without an explicit draft: false
publish "$WORK/release" "$TAG"
jq 'del(.draft)' "$WWW/repos/dativo-io/talon/releases/latest" >"$WORK/n17.json" && cp "$WORK/n17.json" "$WWW/repos/dativo-io/talon/releases/latest"
install_sh "$WORK/install-n17"
expect_fail "$OUT" "$RC" 'does not state "draft": false' "N17 installer must refuse metadata without an explicit draft: false"
[[ ! -e "$WORK/install-n17/talon" ]] || fail "N17 installer left a binary behind"
jq '.draft = "false"' "$WORK/n17.json" >"$WWW/repos/dativo-io/talon/releases/latest"
install_sh "$WORK/install-n17b"
expect_fail "$OUT" "$RC" 'does not state "draft": false' "N17 installer must refuse a non-boolean draft field"
cp "$WWW/repos/dativo-io/talon/releases/latest" "$WWW/repos/dativo-io/talon/releases/tags/$TAG"
verify "$TAG" --skip-images
expect_fail "$OUT" "$RC" "release metadata for $TAG is not a release object" "N17 verifier must refuse a non-boolean draft field"
pass "N17 release metadata without an explicit boolean draft: false is refused by the installer (and by the verifier)"
publish "$WORK/release" "$TAG"

# ---------------------------------------------------------------- P3 relative paths resolve against the caller's directory
mkdir -p "$WORK/rel/assets"; cp "$WORK/release"/* "$WORK/rel/assets/"; rm -f "$WORK/rel/assets/build.log"
OUT="$WORK/verify.out"; set +e
(cd "$WORK/rel" && bash "$VERIFY_SH" --tag "$TAG" --assets-dir assets --work-dir wd --install inst --summary-json out/summary.json --skip-images) >"$OUT" 2>&1; RC=$?; set -e
[[ "$RC" == 0 ]] || { cat "$OUT"; fail "P3 relative paths must verify"; }
[[ -s "$WORK/rel/out/summary.json" && -x "$WORK/rel/inst/talon" && -x "$WORK/rel/wd/talon/talon" && -d "$WORK/rel/wd/bundle/$BUNDLE_NAME" ]] || { find "$WORK/rel" -maxdepth 3 | head -40; fail "P3 outputs must land relative to the caller's directory"; }
[[ ! -e "$WORK/rel/assets/wd" && ! -e "$WORK/rel/assets/out" && ! -e "$WORK/rel/assets/inst" ]] || fail "P3 outputs leaked into the assets directory (cwd dependence)"
[[ "$(jq -r .verdict "$WORK/rel/out/summary.json")" == PASS && "$(jq -r .installed_sha256 "$WORK/rel/out/summary.json")" == "$TALON_SHA" ]] || fail "P3 summary: $(cat "$WORK/rel/out/summary.json")"
pass "P3 relative --assets-dir/--work-dir/--install/--summary-json resolve against the caller's directory"

# ---------------------------------------------------------------- P4 the install.sh asset is the release source's installer
publish "$WORK/release" "$TAG"
INSTALLER_SHA="$(sha256sum "$INSTALL_SH" | cut -d' ' -f1)"
verify "$TAG" --skip-images --summary-json "$WORK/p4.json"
[[ "$RC" == 0 ]] || { cat "$OUT"; fail "P4 a release with the installer asset must verify"; }
grep -q "PASS install.sh asset is scripts/install.sh at $COMMIT_FULL (sha256 $INSTALLER_SHA)" "$OUT" || { cat "$OUT"; fail "P4 the asset must be compared with the source at the tag's commit"; }
grep -q "PASS install.sh.sha256 matches install.sh" "$OUT" || { cat "$OUT"; fail "P4 the asset's published digest must be checked"; }
[[ "$(jq -r .installer_asset_sha256 "$WORK/p4.json")" == "$INSTALLER_SHA" ]] || fail "P4 summary json must carry the installer asset digest"
OUT="$WORK/verify.out"; set +e
env -u TALON_INSTALL_SH bash "$VERIFY_SH" --tag "$TAG" --work-dir "$WORK/vw-p4" --skip-images --install "$WORK/install-p4" >"$OUT" 2>&1; RC=$?; set -e
[[ "$RC" == 0 && "$(sha256sum "$WORK/install-p4/talon" | cut -d' ' -f1)" == "$TALON_SHA" ]] || { cat "$OUT"; fail "P4 the published installer asset must install the verified executable"; }
grep -q "installing with the release's published install.sh asset" "$OUT" || { cat "$OUT"; fail "P4 the verifier must install with the published asset"; }
pass "P4 install.sh asset: digest published, byte-identical to the source at the tag's commit, and it installs the verified executable"

# ---------------------------------------------------------------- N18 the asset differs from the release source
tamper_dir n18; echo '# altered after the tag' >>"$WORK/n18/install.sh"; (cd "$WORK/n18" && sha256sum install.sh >install.sh.sha256); publish "$WORK/n18" "$TAG"
verify "$TAG" --skip-images
expect_fail "$OUT" "$RC" "differs from scripts/install.sh at $COMMIT_FULL" "N18 an installer asset that is not the tag's scripts/install.sh must fail"
pass "N18 an installer asset that differs from the release source fails (even with a consistent digest file)"
# --install must not execute it: the altered asset would leave a marker.
{ sed -n 1p "$INSTALL_SH"; echo ": >'$WORK/n18-asset-ran'"; sed 1d "$INSTALL_SH"; } >"$WORK/n18/install.sh"
(cd "$WORK/n18" && sha256sum install.sh >install.sh.sha256); publish "$WORK/n18" "$TAG"
OUT="$WORK/verify.out"; set +e
env -u TALON_INSTALL_SH bash "$VERIFY_SH" --tag "$TAG" --work-dir "$WORK/vw-n18" --skip-images --install "$WORK/install-n18" >"$OUT" 2>&1; RC=$?; set -e
expect_fail "$OUT" "$RC" "the published install.sh asset was not run: it is not the release source's installer" "N18 --install must refuse an installer asset that differs from the source"
[[ ! -e "$WORK/n18-asset-ran" && ! -e "$WORK/install-n18/talon" ]] || { cat "$OUT"; fail "N18 the verifier executed an installer asset that had failed its check"; }
# Not compared (--skip-commit) is not verified either: this checkout's installer runs instead.
set +e
env -u TALON_INSTALL_SH bash "$VERIFY_SH" --tag "$TAG" --work-dir "$WORK/vw-n18s" --skip-images --skip-commit --install "$WORK/install-n18s" >"$OUT" 2>&1; RC=$?; set -e
grep -q "so it is not run: installing with this checkout's scripts/install.sh" "$OUT" || { cat "$OUT"; fail "N18 an installer asset that was not compared with the source must not be run"; }
[[ ! -e "$WORK/n18-asset-ran" && "$(sha256sum "$WORK/install-n18s/talon" | cut -d' ' -f1)" == "$TALON_SHA" ]] || { cat "$OUT"; fail "N18 with --skip-commit the checkout's installer must install, and the asset must not run"; }
pass "N18 --install never executes an installer asset that differs from the source or was not compared with it"

# ---------------------------------------------------------------- N19 the asset's digest is missing or stale
tamper_dir n19; rm -f "$WORK/n19/install.sh.sha256"; publish "$WORK/n19" "$TAG"
verify "$TAG" --skip-images
expect_fail "$OUT" "$RC" "install.sh is published without install.sh.sha256" "N19 an installer asset without its digest must fail"
tamper_dir n19b; echo "$(printf '0%.0s' $(seq 1 64))  install.sh" >"$WORK/n19b/install.sh.sha256"; publish "$WORK/n19b" "$TAG"
verify "$TAG" --skip-images
expect_fail "$OUT" "$RC" "does not match install.sh" "N19 a digest that does not match the installer asset must fail"
pass "N19 an installer asset without a digest, or with one that does not match, fails"

# ---------------------------------------------------------------- N20 the source publishes the installer, the release lacks it
tamper_dir n20; rm -f "$WORK/n20/install.sh" "$WORK/n20/install.sh.sha256"; publish "$WORK/n20" "$TAG"
verify "$TAG" --skip-images
expect_fail "$OUT" "$RC" "the release has no install.sh asset, but its source publishes the installer as one" "N20 a release without the installer asset must fail when its source publishes one"
pass "N20 a release whose source publishes the installer asset fails without it"

# ---------------------------------------------------------------- P5 a release that predates the asset
grep -v 'releases/latest/download/install.sh' "$INSTALL_SH" >"$WORK/old-install.sh"
SOURCE_INSTALL_OVERRIDE="$WORK/old-install.sh" publish "$WORK/n20" "$TAG"
verify "$TAG" --skip-images
[[ "$RC" == 0 ]] || { cat "$OUT"; fail "P5 a release whose source predates the asset must still verify"; }
grep -q "INFO install.sh asset: not published by this release (its source predates the asset)" "$OUT" || { cat "$OUT"; fail "P5 the absent asset must be reported, not checked"; }
pass "P5 a release whose source predates the installer asset verifies, with the absence stated"

# ---------------------------------------------------------------- N21 the release source cannot be read
publish "$WORK/release" "$TAG"; rm -rf "${WWW:?}/raw"
verify "$TAG" --skip-images
expect_fail "$OUT" "$RC" "cannot read scripts/install.sh of the release source" "N21 an unreadable release source must fail, not skip the comparison"
pass "N21 an unreadable release source fails the installer-asset check"
publish "$WORK/release" "$TAG"

# ---------------------------------------------------------------- P6 the n8n template packages
N8N_SUMS="talon-n8n-templates.SHA256SUMS"
N8N_EXPECTED="$(jq '[.templates[]] | length * 2' "$ROOT/examples/n8n/catalogue.json")"
verify "$TAG" --skip-images --summary-json "$WORK/p6.json"
[[ "$RC" == 0 ]] || { cat "$OUT"; fail "P6 a release with the n8n template packages must verify"; }
grep -q "PASS n8n templates: every template in the release source's catalogue is published ($N8N_EXPECTED files match $N8N_SUMS)" "$OUT" || { cat "$OUT"; fail "P6 the packages must be checked against the catalogue"; }
[[ "$(jq -r .n8n_templates.files_verified "$WORK/p6.json")" == "$N8N_EXPECTED" && "$(jq -r .n8n_templates.checksums_sha256 "$WORK/p6.json")" == "$(sha256sum "$WORK/release/$N8N_SUMS" | cut -d' ' -f1)" ]] || fail "P6 summary json: $(jq -c .n8n_templates "$WORK/p6.json")"
pass "P6 every catalogued n8n template is published and matches its digest ($N8N_EXPECTED files)"

# ---------------------------------------------------------------- N22 a package altered after its checksum
tamper_dir n22; printf 'x' >>"$WORK/n22/talon-n8n-ai-chat-agent.zip"; publish "$WORK/n22" "$TAG"
verify "$TAG" --skip-images
expect_fail "$OUT" "$RC" "talon-n8n-ai-chat-agent.zip sha256 .* differs from $N8N_SUMS" "N22 an altered package must fail"
pass "N22 a package altered after its checksum was written fails"

# ---------------------------------------------------------------- N23 a catalogued template missing from the release
tamper_dir n23; rm -f "$WORK/n23/talon-n8n-pdf-analyzer.zip"; grep -v ' talon-n8n-pdf-analyzer.zip$' "$WORK/release/$N8N_SUMS" >"$WORK/n23/$N8N_SUMS"; publish "$WORK/n23" "$TAG"
verify "$TAG" --skip-images
expect_fail "$OUT" "$RC" "does not match the release source's catalogue (missing: talon-n8n-pdf-analyzer.zip" "N23 a catalogued template missing from the release must fail"
pass "N23 a catalogued template missing from the release fails"

# ---------------------------------------------------------------- N24 the source lists templates, the release has no packages
tamper_dir n24; rm -f "$WORK/n24"/talon-n8n-* "$WORK/n24"/*.workflow.json; publish "$WORK/n24" "$TAG"
verify "$TAG" --skip-images
expect_fail "$OUT" "$RC" "the release has no $N8N_SUMS, but its source lists n8n templates" "N24 a release without the packages must fail when its source lists templates"
pass "N24 a release without the packages fails when its source lists templates"

# ---------------------------------------------------------------- N25 packages without a catalogue in the source
SOURCE_CATALOGUE_OVERRIDE=none publish "$WORK/release" "$TAG"
verify "$TAG" --skip-images
expect_fail "$OUT" "$RC" "the release publishes $N8N_SUMS, but its source has no examples/n8n/catalogue.json" "N25 packages on a release whose source has no catalogue must fail"
pass "N25 packages on a release whose source has no catalogue fail"

# ---------------------------------------------------------------- N26 a checksum line naming a path outside the release
tamper_dir n26; echo "$(printf '0%.0s' $(seq 1 64))  ../../outside.zip" >>"$WORK/n26/$N8N_SUMS"; publish "$WORK/n26" "$TAG"
: >"$WORK/requests.log"
verify "$TAG" --skip-images
expect_fail "$OUT" "$RC" "$N8N_SUMS: malformed line" "N26 a checksum line with a path must fail"
! grep -q 'outside' "$WORK/requests.log" || fail "N26 the verifier requested a path named by the checksum file"
pass "N26 a checksum line naming a path fails and is never downloaded"

# ---------------------------------------------------------------- P7 a source that predates the catalogue
SOURCE_CATALOGUE_OVERRIDE=none publish "$WORK/n24" "$TAG"
verify "$TAG" --skip-images
[[ "$RC" == 0 ]] || { cat "$OUT"; fail "P7 a release whose source predates the catalogue must verify without packages"; }
grep -q "INFO n8n templates: not published by this release (its source predates the catalogue)" "$OUT" || { cat "$OUT"; fail "P7 the absence must be stated"; }
pass "P7 a release whose source predates the catalogue verifies, with the absence stated"
publish "$WORK/release" "$TAG"

# ---------------------------------------------------------------- installer: where it installs, and never sudo
# run_installer env...: the installer with no INSTALL_DIR unless one is given.
run_installer() { OUT="$WORK/install.out"; set +e; env -u INSTALL_DIR "$@" TALON_INSTALL_ALLOW_SOURCE=0 sh "$INSTALL_SH" >"$OUT" 2>&1; RC=$?; set -e; }
old_talon() { mkdir -p "$1"; printf '#!/bin/sh\necho "Talon 0.0.1-old"\n' >"$1/talon"; chmod 0755 "$1/talon"; }
mkdir -p "$WORK/fakesudo"; printf '#!/bin/sh\necho called >"%s"\nexit 1\n' "$WORK/sudo-was-called" >"$WORK/fakesudo/sudo"; chmod 0755 "$WORK/fakesudo/sudo"
BASE_PATH="$WORK/fakesudo:/usr/bin:/bin"
OLD_SHA=""
# requests: how many requests the fake release server has received so far.
requests() { wc -l <"$WORK/requests.log" | tr -d ' '; }
# says <text>...: the installer's output contains every one of them.
says() { local t; for t in "$@"; do grep -qF -- "$t" "$OUT" || return 1; done; }

# I1 no talon on PATH: $HOME/.local/bin, no privileges, the PATH line for the shell, no profile edited
run_installer HOME="$WORK/home-i1" SHELL=/bin/zsh PATH="$BASE_PATH"
[[ "$RC" == 0 && "$(sha256sum "$WORK/home-i1/.local/bin/talon" | cut -d' ' -f1)" == "$TALON_SHA" ]] || { cat "$OUT"; fail "I1 a new installation must go to \$HOME/.local/bin"; }
says "no talon on PATH: a new installation" "is not on your PATH yet" '>> ~/.zshrc' || { cat "$OUT"; fail "I1 must say where it installed and how to put it on PATH"; }
[[ -z "$(find "$WORK/home-i1" -mindepth 1 -maxdepth 1 ! -name .local)" ]] || fail "I1 the installer wrote into HOME outside .local (a shell profile?)"
run_installer HOME="$WORK/home-i1b" PATH="$WORK/home-i1b/.local/bin:$BASE_PATH"
if [[ "$RC" != 0 ]] || ! says "Your shell runs this one: $WORK/home-i1b/.local/bin/talon is the first talon on PATH"; then cat "$OUT"; fail "I1 with the directory on PATH the installer must say the shell runs this one"; fi
pass "I1 no talon on PATH: installed into \$HOME/.local/bin without privileges; PATH instructions printed, no profile edited"

# I2 a talon on PATH in a writable directory: upgraded in place, nothing else created
old_talon "$WORK/i2/bin"
run_installer HOME="$WORK/home-i2" PATH="$WORK/i2/bin:$BASE_PATH"
[[ "$RC" == 0 && "$(sha256sum "$WORK/i2/bin/talon" | cut -d' ' -f1)" == "$TALON_SHA" && ! -e "$WORK/home-i2" ]] || { cat "$OUT"; fail "I2 the talon on PATH must be upgraded in place"; }
says "the talon on your PATH, Talon 0.0.1-old: upgraded in place" "Your shell runs this one" || { cat "$OUT"; fail "I2 must say what it upgraded"; }
[[ -z "$(find "$WORK/i2/bin" -name '.talon.install.*')" ]] || fail "I2 a staged file was left behind"
pass "I2 a talon already on PATH is upgraded in place"

if [[ "$(id -u)" != 0 ]]; then
  # I3 the talon on PATH is in a directory this user cannot write: stop before any download, name the choices
  old_talon "$WORK/i3/bin"; OLD_SHA="$(sha256sum "$WORK/i3/bin/talon" | cut -d' ' -f1)"; chmod 0555 "$WORK/i3/bin"
  BEFORE="$(requests)"
  run_installer HOME="$WORK/home-i3" PATH="$WORK/i3/bin:$BASE_PATH"
  chmod 0755 "$WORK/i3/bin"
  expect_fail "$OUT" "$RC" "talon is already installed at $WORK/i3/bin/talon (Talon 0.0.1-old)" "I3 an unwritable existing installation must stop the installer"
  says "This installer never runs sudo itself" "| sudo INSTALL_DIR=$WORK/i3/bin sh" '| INSTALL_DIR="$HOME/.local/bin" sh' || { cat "$OUT"; fail "I3 must name both choices"; }
  if says "Downloading"; then fail "I3 the installer downloaded before deciding the destination"; fi
  [[ "$(requests)" == "$BEFORE" ]] || { tail -n 3 "$WORK/requests.log"; fail "I3 the installer contacted the release server before deciding the destination"; }
  [[ "$(sha256sum "$WORK/i3/bin/talon" | cut -d' ' -f1)" == "$OLD_SHA" && ! -e "$WORK/home-i3" ]] || fail "I3 something was changed"
  # I4 an explicit INSTALL_DIR this user cannot write
  mkdir -p "$WORK/i4/dest"; chmod 0555 "$WORK/i4/dest"
  BEFORE="$(requests)"
  run_installer HOME="$WORK/home-i4" PATH="$BASE_PATH" INSTALL_DIR="$WORK/i4/dest" TALON_VERSION="$TAG"
  chmod 0755 "$WORK/i4/dest"
  expect_fail "$OUT" "$RC" "cannot write to $WORK/i4/dest" "I4 an unwritable INSTALL_DIR must stop the installer"
  grep -qF "| sudo TALON_VERSION=$TAG INSTALL_DIR=$WORK/i4/dest sh" "$OUT" || { cat "$OUT"; fail "I4 the suggested command must keep the version pin"; }
  [[ -z "$(ls -A "$WORK/i4/dest")" && ! -e "$WORK/home-i4" ]] || fail "I4 something was written"
  [[ "$(requests)" == "$BEFORE" ]] || { tail -n 3 "$WORK/requests.log"; fail "I4 the installer contacted the release server before deciding the destination"; }
  # A destination whose path needs quoting: the command to run as root is one shell word per argument.
  mkdir -p "$WORK/i4/Program Files/x"; chmod 0555 "$WORK/i4/Program Files/x"
  run_installer HOME="$WORK/home-i4" PATH="$BASE_PATH" INSTALL_DIR="$WORK/i4/Program Files/x"
  chmod 0755 "$WORK/i4/Program Files/x"
  grep -qF "| sudo INSTALL_DIR='$WORK/i4/Program Files/x' sh" "$OUT" || { cat "$OUT"; fail "I4 a destination with a space must be quoted in the suggested command"; }
  pass "I3/I4 an unwritable destination stops the installer before any request to the release server, with the explicit choices (paths quoted); nothing changed"
else
  echo "SKIP I3/I4 (running as root: every directory is writable)"
fi

# I5 INSTALL_DIR chosen while another talon is first on PATH: installed, and the shadowing is stated
old_talon "$WORK/i5/old"; OLD_SHA="$(sha256sum "$WORK/i5/old/talon" | cut -d' ' -f1)"
run_installer HOME="$WORK/home-i5" PATH="$WORK/i5/old:$WORK/i5/new:$BASE_PATH" INSTALL_DIR="$WORK/i5/new"
[[ "$RC" == 0 && "$(sha256sum "$WORK/i5/new/talon" | cut -d' ' -f1)" == "$TALON_SHA" && "$(sha256sum "$WORK/i5/old/talon" | cut -d' ' -f1)" == "$OLD_SHA" ]] || { cat "$OUT"; fail "I5 the chosen directory must be installed into and the other talon left alone"; }
says "WARNING: your shell still runs another talon: $WORK/i5/old/talon (Talon 0.0.1-old)" "$WORK/i5/old comes before $WORK/i5/new on PATH" || { cat "$OUT"; fail "I5 the shadowing must be stated"; }
run_installer HOME="$WORK/home-i5" PATH="$WORK/i5/old:$BASE_PATH" INSTALL_DIR="$WORK/i5/off-path"
if [[ "$RC" != 0 ]] || ! says "WARNING: your shell still runs another talon" "$WORK/i5/off-path is not on PATH"; then cat "$OUT"; fail "I5 an old talon that stays active because the destination is not on PATH must be stated"; fi
pass "I5 another talon first on PATH is never left active silently"

# I6 the talon on PATH is a symbolic link: managed by something else, refused
old_talon "$WORK/i6/real"; mkdir -p "$WORK/i6/bin"; ln -s "$WORK/i6/real/talon" "$WORK/i6/bin/talon"
BEFORE="$(requests)"
run_installer HOME="$WORK/home-i6" PATH="$WORK/i6/bin:$BASE_PATH"
expect_fail "$OUT" "$RC" "the talon on your PATH, $WORK/i6/bin/talon, is a symbolic link: something else manages that installation" "I6 a symlinked talon must not be replaced"
says '| INSTALL_DIR="$HOME/.local/bin" sh' || { cat "$OUT"; fail "I6 must offer an installation for the user"; }
[[ -L "$WORK/i6/bin/talon" && "$("$WORK/i6/real/talon")" == "Talon 0.0.1-old" && ! -e "$WORK/home-i6" ]] || fail "I6 something was changed"
# The same link named by INSTALL_DIR (what the documented system-wide command does): not replaced either.
run_installer HOME="$WORK/home-i6" PATH="$BASE_PATH" INSTALL_DIR="$WORK/i6/bin"
expect_fail "$OUT" "$RC" "$WORK/i6/bin/talon is a symbolic link: something else manages that installation" "I6 a symlinked talon in an explicit INSTALL_DIR must not be replaced"
[[ -L "$WORK/i6/bin/talon" && "$("$WORK/i6/real/talon")" == "Talon 0.0.1-old" && ! -e "$WORK/home-i6" ]] || fail "I6 an explicit INSTALL_DIR replaced a symbolic link"
# The link is the user's own \$HOME/.local/bin/talon: the advice must not send them back to that directory.
mkdir -p "$WORK/home-i6b/.local/bin"; ln -s "$WORK/i6/real/talon" "$WORK/home-i6b/.local/bin/talon"
run_installer HOME="$WORK/home-i6b" PATH="$WORK/home-i6b/.local/bin:$BASE_PATH"
expect_fail "$OUT" "$RC" "is a symbolic link: something else manages that installation" "I6 a symlinked talon in \$HOME/.local/bin must not be replaced"
if says 'INSTALL_DIR="$HOME/.local/bin"'; then cat "$OUT"; fail "I6 the advice names the directory that holds the link"; fi
[[ -L "$WORK/home-i6b/.local/bin/talon" ]] || fail "I6 the link in \$HOME/.local/bin was replaced"
[[ "$(requests)" == "$BEFORE" ]] || { tail -n 3 "$WORK/requests.log"; fail "I6 the installer contacted the release server before refusing a symbolic link"; }
pass "I6 a talon that is a symbolic link is not replaced: on PATH, in an explicit INSTALL_DIR, or in \$HOME/.local/bin; nothing requested"

# I7 the destination is first on PATH and an older copy comes later: listed, not changed
old_talon "$WORK/i7/later"
run_installer HOME="$WORK/home-i7" PATH="$WORK/i7/first:$WORK/i7/later:$BASE_PATH" INSTALL_DIR="$WORK/i7/first"
if [[ "$RC" != 0 ]] || ! says "Other talon executables later on PATH" "$WORK/i7/later/talon  (Talon 0.0.1-old)"; then cat "$OUT"; fail "I7 later copies must be listed"; fi
pass "I7 other copies later on PATH are listed"

# I8 `latest` never installs a pre-release; a named pre-release tag does
jq '.prerelease = true' "$WWW/repos/dativo-io/talon/releases/latest" >"$WORK/i8.json" && cp "$WORK/i8.json" "$WWW/repos/dativo-io/talon/releases/latest"
run_installer HOME="$WORK/home-i8" PATH="$BASE_PATH"
expect_fail "$OUT" "$RC" "a pre-release; refusing to install it by default" "I8 latest must never install a pre-release"
[[ ! -e "$WORK/home-i8" ]] || fail "I8 something was installed"
cp "$WORK/i8.json" "$WWW/repos/dativo-io/talon/releases/tags/$TAG"
run_installer HOME="$WORK/home-i8" PATH="$BASE_PATH" TALON_VERSION="$TAG"
[[ "$RC" == 0 && -x "$WORK/home-i8/.local/bin/talon" ]] || { cat "$OUT"; fail "I8 a pre-release named in TALON_VERSION must install"; }
# A release candidate published without the pre-release flag would be GitHub's
# latest: the installer goes by the tag's shape as well.
publish "$WORK/release" "$TAG"
jq '.tag_name = "v0.0.8-rc.1"' "$WWW/repos/dativo-io/talon/releases/latest" >"$WORK/i8rc.json" && cp "$WORK/i8rc.json" "$WWW/repos/dativo-io/talon/releases/latest"
run_installer HOME="$WORK/home-i8rc" PATH="$BASE_PATH"
expect_fail "$OUT" "$RC" "resolved to v0.0.8-rc.1, a pre-release; refusing to install it by default" "I8 latest must never install a release-candidate tag"
[[ ! -e "$WORK/home-i8rc" ]] || fail "I8 something was installed"
pass "I8 the default never installs a pre-release (by the release's flag or by the tag's shape); TALON_VERSION names one explicitly"
publish "$WORK/release" "$TAG"

# I9 another program named talon is first on PATH, in a directory this user can write: it is not the
# installation to upgrade. It reads its stdin (under `curl | sh` that would be the rest of the installer).
mkdir -p "$WORK/i9/bin"
printf '#!/bin/sh\ncat >>"%s"\necho "voice control 3.1"\n' "$WORK/i9/stdin-seen" >"$WORK/i9/bin/talon"; chmod 0755 "$WORK/i9/bin/talon"
OLD_SHA="$(sha256sum "$WORK/i9/bin/talon" | cut -d' ' -f1)"
OUT="$WORK/install.out"; set +e
env -u INSTALL_DIR HOME="$WORK/home-i9" PATH="$WORK/i9/bin:$BASE_PATH" TALON_INSTALL_ALLOW_SOURCE=0 sh "$INSTALL_SH" >"$OUT" 2>&1 <<<"THE REST OF THE INSTALLER"; RC=$?; set -e
[[ "$RC" == 0 && "$(sha256sum "$WORK/i9/bin/talon" | cut -d' ' -f1)" == "$OLD_SHA" && "$(sha256sum "$WORK/home-i9/.local/bin/talon" | cut -d' ' -f1)" == "$TALON_SHA" ]] || { cat "$OUT"; fail "I9 another program named talon must be left alone and Talon installed for the user"; }
says "$WORK/i9/bin/talon is on your PATH and does not report a Talon version: it is another program, and it is not changed" "WARNING: your shell still runs another talon: $WORK/i9/bin/talon" "this installer does not upgrade or remove it" || { cat "$OUT"; fail "I9 must say that the other program is not touched and still runs first"; }
if says "rm $WORK/i9/bin/talon" || says "INSTALL_DIR=$WORK/i9/bin "; then cat "$OUT"; fail "I9 the installer advised removing or overwriting another program"; fi
[[ ! -s "$WORK/i9/stdin-seen" ]] || fail "I9 a probed executable was given the installer's stdin"
pass "I9 another program named talon on PATH is not upgraded, replaced, advised away or given the installer's stdin"

[[ ! -e "$WORK/sudo-was-called" ]] || fail "the installer ran sudo"
pass "the installer never ran sudo"

echo "ALL PASS test-verify-release: published-artifact verifier and installer fail closed on every injected defect"
