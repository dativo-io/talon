package tests

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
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

// The installer's one read of api.github.com is anonymous unless GH_TOKEN is
// set, and GitHub limits anonymous reads per network address. The Linux
// fleet-quickstart run for v1.18.0-rc.1 was refused with HTTP 403 while the
// release was published and reachable (#579); the installer then said "no
// such published release, or no network", which was neither. A refused read
// installs nothing, is not retried, and the message names the refusal and
// the one way to authenticate that read.
func TestInstaller_ARefusedMetadataReadSaysSoAndInstallsNothing(t *testing.T) {
	installer, err := filepath.Abs(filepath.Join("..", "scripts", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var authorizations []string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		authorizations = append(authorizations, r.Header.Get("Authorization"))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-RateLimit-Remaining", "0")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"message": "API rate limit exceeded for 203.0.113.7."}`))
	}))
	defer api.Close()

	run := func(t *testing.T, extra ...string) (dir, output string) {
		t.Helper()
		dir = t.TempDir()
		cmd := exec.CommandContext(t.Context(), "sh", installer)
		cmd.Env = append([]string{"PATH=/usr/bin:/bin", "HOME=" + t.TempDir(), "INSTALL_DIR=" + dir, "TALON_VERSION=v9.9.9", "TALON_INSTALL_API_BASE=" + api.URL}, extra...)
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("the installer succeeded although the release metadata was refused:\n%s", out)
		}
		return dir, string(out)
	}

	dir, out := run(t)
	for _, want := range []string{"HTTP 403 or 429", "GH_TOKEN", "HTTP 404: no such published release"} {
		if !strings.Contains(out, want) {
			t.Errorf("the message does not say %q:\n%s", want, out)
		}
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("something was installed after a refused metadata read: %v", entries)
	}
	mu.Lock()
	first := append([]string(nil), authorizations...)
	mu.Unlock()
	if len(first) != 1 || first[0] != "" {
		t.Errorf("the anonymous installation sent %d request(s) with Authorization %q; want one request and no credential", len(first), first)
	}

	// With GH_TOKEN the same single read is authenticated.
	_, _ = run(t, "GH_TOKEN=test-token-not-a-secret")
	mu.Lock()
	defer mu.Unlock()
	if len(authorizations) != 2 || authorizations[1] != "Bearer test-token-not-a-secret" {
		t.Errorf("with GH_TOKEN the metadata read carried %q; want one more request with the token", authorizations[1:])
	}
}
