#!/usr/bin/env bash
# The README's quickstart must run one published, verified release: the script
# fetched from tag vX.Y.Z and the image ghcr.io/dativo-io/talon:X.Y.Z, both
# named in the one command. release.yml publishes a release (draft -> public)
# only after its verification passes, so "published, not a pre-release" is the
# proof that the pinned version was verified; a failed or unpublished tag can
# never become the recommended quickstart. Run by the Docs workflow on every
# pull request that touches Markdown.
#
#   scripts/check-readme-quickstart.sh [README.md]            # consistency + publication
#   scripts/check-readme-quickstart.sh --offline [README.md]  # consistency only
#
# Publication reads api.github.com and ghcr.io anonymously; GH_TOKEN, when set,
# is sent to api.github.com only (higher rate limit in CI).
set -euo pipefail

offline=0
if [ "${1:-}" = "--offline" ]; then offline=1; shift; fi
readme="${1:-README.md}"
repo="dativo-io/talon"

fail() { echo "FAIL check-readme-quickstart: $*" >&2; exit 1; }

tags=$(grep -oE "raw\.githubusercontent\.com/$repo/[^/]+/scripts/quickstart\.sh" "$readme" | sed -E "s#.*/$repo/([^/]+)/scripts/.*#\1#" | sort -u)
versions=$(grep -oE 'TALON_VERSION=[^ ]+' "$readme" | cut -d= -f2 | sort -u)
[ -n "$tags" ] || fail "no quickstart command found in $readme"
[ "$(printf '%s\n' "$tags" | wc -l)" -eq 1 ] || fail "$readme pins more than one quickstart script tag: $(tr '\n' ' ' <<<"$tags")"
[ "$(printf '%s\n' "$versions" | wc -l)" -eq 1 ] || fail "$readme names more than one TALON_VERSION: $(tr '\n' ' ' <<<"$versions")"
[ "$tags" = "v$versions" ] || fail "the script tag ($tags) and TALON_VERSION ($versions) differ: the script and the image must come from one release"
[[ "$versions" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "TALON_VERSION=$versions is not a stable release version (X.Y.Z): never main, latest or a pre-release"

if [ "$offline" -eq 1 ]; then
  echo "PASS check-readme-quickstart: $readme pins $tags (consistency only)"
  exit 0
fi

auth=()
if [ -n "${GH_TOKEN:-}" ]; then auth=(-H "Authorization: Bearer $GH_TOKEN"); fi
release=$(curl -fsS "${auth[@]}" -H "Accept: application/vnd.github+json" "https://api.github.com/repos/$repo/releases/tags/$tags") \
  || fail "$tags is not a release of $repo (or api.github.com did not answer)"
state=$(jq -r '"draft=\(.draft) prerelease=\(.prerelease)"' <<<"$release")
[ "$state" = "draft=false prerelease=false" ] || fail "$tags is not a published stable release ($state)"

token=$(curl -fsS "https://ghcr.io/token?scope=repository:$repo:pull" | jq -r .token) || fail "ghcr.io did not issue an anonymous pull token"
code=$(curl -sS -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $token" \
  -H "Accept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.manifest.v1+json" \
  "https://ghcr.io/v2/$repo/manifests/$versions")
[ "$code" = "200" ] || fail "image ghcr.io/$repo:$versions is not pullable anonymously (HTTP $code)"

echo "PASS check-readme-quickstart: $readme pins $tags, a published release whose image ghcr.io/$repo:$versions is pullable"
