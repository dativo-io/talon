#!/usr/bin/env bash
# The first-run commands of README.md and docs/QUICKSTART.md, and the release
# the dev container installs (.devcontainer/install-talon.sh, the GitHub
# Codespaces path), are pinned to the LATEST PUBLISHED release of the
# branch's release line: the Docker
# quickstart script fetched from tag vX.Y.Z and its image
# ghcr.io/dativo-io/talon:X.Y.Z, and the release installer
# releases/download/vX.Y.Z/install.sh with TALON_VERSION=vX.Y.Z. Every concrete
# release these commands name must be the same one; vX.Y.Z templates are
# allowed.
#
#   - On a maintenance branch fix/vX.Y.x, vX.Y.Z is the newest published stable
#     release of that line (vX.Y.*, not a draft, not a pre-release), even when
#     a newer line exists: the branch's README must not send users to a release
#     cut from another branch.
#   - On any other branch (main, feature branches), vX.Y.Z is GitHub's latest
#     release of the repository.
#
# GitHub's latest is never a draft or a pre-release, and release.yml publishes
# a release (draft -> public) only after its verification passes, so a failed
# or unpublished tag can never be the recommended quickstart; a release
# published after the pin makes this check fail until the pin follows it. Run
# by the Docs workflow on pull requests and pushes to main that touch the docs,
# and weekly.
#
#   scripts/check-readme-quickstart.sh [files…]            # consistency + published release of the line
#   scripts/check-readme-quickstart.sh --offline [files…]  # consistency only
#   (default files: README.md docs/QUICKSTART.md .devcontainer/install-talon.sh)
#
# The branch is GITHUB_BASE_REF (pull request: the branch it merges into),
# else GITHUB_REF_NAME (push, schedule), else the checked-out branch.
# TALON_RELEASE_LINE=X.Y names the line explicitly (for example on a local
# branch that targets fix/vX.Y.x).
#
# Publication reads api.github.com and ghcr.io anonymously; GH_TOKEN, when set,
# is sent to api.github.com only (higher rate limit in CI).
#
# Sourcing the script (`source scripts/check-readme-quickstart.sh`) defines
# release_line_for_branch and newest_release_in_line and runs nothing, so the
# selection rules are tested offline (tests/readme_quickstart_pin_test.go).

# release_line_for_branch prints X.Y for a maintenance branch fix/vX.Y.x and
# nothing for any other branch.
release_line_for_branch() {
  if [[ "$1" =~ ^fix/v([0-9]+)\.([0-9]+)\.x$ ]]; then
    printf '%s.%s\n' "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}"
  fi
}

# newest_release_in_line reads a GitHub releases list (JSON array) on stdin and
# prints the highest vX.Y.Z tag of line $1 (X.Y) that is published (not a draft)
# and stable (not a pre-release, and a plain X.Y.Z version); nothing if none.
newest_release_in_line() {
  jq -r --arg line "$1" '
    [ .[]
      | select((.draft | not) and (.prerelease | not))
      | .tag_name
      | select(test("^v[0-9]+\\.[0-9]+\\.[0-9]+$"))
      | select(ltrimstr("v") | split(".") | .[0:2] | join(".") == $line) ]
    | sort_by(ltrimstr("v") | split(".") | map(tonumber))
    | last // empty'
}

if [ "${BASH_SOURCE[0]}" != "$0" ]; then return 0; fi

set -euo pipefail

offline=0
if [ "${1:-}" = "--offline" ]; then offline=1; shift; fi
# The first-run pages (README and the quickstart page) and the dev container
# name the same release.
files=("$@")
[ "${#files[@]}" -gt 0 ] || files=(README.md docs/QUICKSTART.md .devcontainer/install-talon.sh)
readme="${files[*]}"
repo="dativo-io/talon"

fail() { echo "FAIL check-readme-quickstart: $*" >&2; exit 1; }

# Every concrete release named by a quickstart script URL, a release-installer
# URL or TALON_VERSION in these files must be one stable release. Templates
# that spell the version as vX.Y.Z / X.Y.Z are allowed and ignored.
tags=$( { grep -ohE "raw\.githubusercontent\.com/$repo/[^/]+/scripts/quickstart\.sh" "${files[@]}" || true; } | sed -E "s#.*/$repo/([^/]+)/scripts/.*#\1#"
       { grep -ohE "github\.com/$repo/releases/download/[^/]+/install\.sh" "${files[@]}" || true; } | sed -E "s#.*/download/([^/]+)/install\.sh#\1#")
tags=$(printf '%s\n' "$tags" | { grep -v -e 'X\.Y\.Z' -e '^$' || true; } | sort -u)
versions=$( { grep -ohE 'TALON_VERSION=[^ ]+' "${files[@]}" || true; } | cut -d= -f2 | { grep -v 'X\.Y\.Z' || true; } | sed 's/^v//' | sort -u)
[ -n "$tags" ] || fail "no quickstart command found in $readme"
[ "$(printf '%s\n' "$tags" | wc -l)" -eq 1 ] || fail "$readme pin more than one release: $(tr '\n' ' ' <<<"$tags")"
[ "$(printf '%s\n' "$versions" | wc -l)" -eq 1 ] || fail "$readme name more than one TALON_VERSION: $(tr '\n' ' ' <<<"$versions")"
[ "$tags" = "v$versions" ] || fail "the URL tag ($tags) and TALON_VERSION ($versions) differ: the script, the installer and the image must come from one release"
[[ "$versions" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "TALON_VERSION=$versions is not a stable release version (X.Y.Z): never main, latest or a pre-release"

if [ "$offline" -eq 1 ]; then
  echo "PASS check-readme-quickstart: $readme pins $tags (consistency only)"
  exit 0
fi

line="${TALON_RELEASE_LINE:-}"
branch=""
if [ -n "$line" ]; then
  [[ "$line" =~ ^[0-9]+\.[0-9]+$ ]] || fail "TALON_RELEASE_LINE=$line is not a release line (X.Y, for example 1.18)"
else
  branch="${GITHUB_BASE_REF:-${GITHUB_REF_NAME:-$(git rev-parse --abbrev-ref HEAD 2>/dev/null || true)}}"
  line=$(release_line_for_branch "$branch")
fi

auth=()
if [ -n "${GH_TOKEN:-}" ]; then auth=(-H "Authorization: Bearer $GH_TOKEN"); fi
if [ -n "$line" ]; then
  # The list is newest first; one page of 100 holds the newest release of any
  # line still maintained (a line whose newest release is older than the 100
  # newest releases is not), and finding none fails rather than passes.
  latest=$(curl -fsS "${auth[@]}" -H "Accept: application/vnd.github+json" "https://api.github.com/repos/$repo/releases?per_page=100" | newest_release_in_line "$line") \
    || fail "api.github.com did not answer with the releases of $repo"
  scope="the newest published stable release of the v$line line${branch:+ (branch $branch)}"
  [ -n "$latest" ] || fail "$repo has no published stable v$line.Z release among its 100 newest releases${branch:+ (branch $branch selects line $line)}; set TALON_RELEASE_LINE=X.Y if the line is wrong"
else
  latest=$(curl -fsS "${auth[@]}" -H "Accept: application/vnd.github+json" "https://api.github.com/repos/$repo/releases/latest" | jq -r .tag_name) \
    || fail "api.github.com did not answer with the latest release of $repo"
  scope="the latest published release"
  [ -n "$latest" ] && [ "$latest" != "null" ] || fail "$repo has no published release"
fi
[ "$tags" = "$latest" ] || fail "$readme pins $tags, but $scope is $latest: pin $latest (the script URL tag and TALON_VERSION=${latest#v})"

token=$(curl -fsS "https://ghcr.io/token?scope=repository:$repo:pull" | jq -r .token) || fail "ghcr.io did not issue an anonymous pull token"
code=$(curl -sS -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $token" \
  -H "Accept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.manifest.v1+json" \
  "https://ghcr.io/v2/$repo/manifests/$versions")
[ "$code" = "200" ] || fail "image ghcr.io/$repo:$versions is not pullable anonymously (HTTP $code)"

echo "PASS check-readme-quickstart: $readme pins $tags, $scope, and its image ghcr.io/$repo:$versions is pullable"
