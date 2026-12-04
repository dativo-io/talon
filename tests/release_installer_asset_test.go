package tests

import (
	"strings"
	"testing"
)

// The installer is a release asset (#575): https://gettalon.dev/install
// redirects to releases/latest/download/install.sh. Three files must agree
// for that to hold, and none of them is exercised by a pull request's CI
// against a real release: the installer names its own asset URL (the marker
// by which scripts/verify-release.sh decides that a release must carry the
// asset), the release workflow uploads the tag's script under that name with
// its digest, and it never publishes a pre-release as the latest release.
// The behaviour of the installer and of the verifier is proven offline by
// scripts/test-verify-release.sh.
func TestRelease_PublishesTheInstallerFromTheTagAndNeverAPreReleaseAsLatest(t *testing.T) {
	const marker = "releases/latest/download/install.sh"
	installer := readRepoFile(t, "scripts/install.sh")
	verifier := readRepoFile(t, "scripts/verify-release.sh")
	release := readRepoFile(t, ".github/workflows/release.yml")

	if !strings.Contains(installer, marker) {
		t.Errorf("scripts/install.sh must name its asset URL (%s): the verifier requires the asset of a release whose installer does", marker)
	}
	if !strings.Contains(verifier, "grep -q '"+marker+"' \"$SOURCE_INSTALL\"") {
		t.Errorf("scripts/verify-release.sh must decide by %q in the tag's installer whether the asset is required", marker)
	}
	for _, need := range []string{
		// uploaded from the tag's checkout, with its digest
		`[ "$(git rev-parse HEAD)" = "$(git rev-list -n 1 "$RELEASE_TAG")" ]`,
		`cp scripts/install.sh "$RUNNER_TEMP/installer/install.sh"`,
		`sha256sum install.sh > install.sh.sha256`,
		`gh release upload "$RELEASE_TAG" "$RUNNER_TEMP/installer/install.sh" "$RUNNER_TEMP/installer/install.sh.sha256" --clobber`,
		// a pre-release is published flagged and not-latest
		`gh release edit "$RELEASE_TAG" --draft=false --prerelease --latest=false`,
		// after publication: the default installation URL serves the verified bytes
		`"https://github.com/${{ github.repository }}/releases/latest/download/install.sh"`,
		`cmp "$RUNNER_TEMP/public/latest-install.sh" "$RUNNER_TEMP/assets/install.sh"`,
	} {
		if !strings.Contains(release, need) {
			t.Errorf("release.yml: missing %q", need)
		}
	}
	// The installer never elevates: no command line of it starts sudo. The
	// word appears only in the commands it prints for the operator.
	for i, line := range strings.Split(installer, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "sudo ") || strings.Contains(trimmed, "&& sudo ") || strings.Contains(trimmed, "|| sudo ") || strings.Contains(trimmed, "; sudo ") {
			t.Errorf("scripts/install.sh:%d runs sudo: %s", i+1, trimmed)
		}
	}
}
