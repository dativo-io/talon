package tests

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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

// Installing `latest` reads api.github.com once, anonymously unless GH_TOKEN
// is set, and GitHub limits anonymous reads per network address. The Linux
// fleet-quickstart run for v1.18.0-rc.1 was refused with HTTP 403 while the
// release was published and reachable (#579); the installer then said "no
// such published release, or no network", which was neither. A refused read
// installs nothing, downloads nothing, is not retried, and the message names
// the refusal, the one way to authenticate that read, and the pin that needs
// no read (#729).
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
		// Downloads would reach the same counting server: none may happen.
		cmd.Env = append([]string{"PATH=/usr/bin:/bin", "HOME=" + t.TempDir(), "INSTALL_DIR=" + dir, "TALON_INSTALL_API_BASE=" + api.URL, "TALON_INSTALL_DOWNLOAD_BASE=" + api.URL + "/dl"}, extra...)
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("the installer succeeded although the release metadata was refused:\n%s", out)
		}
		return dir, string(out)
	}

	dir, out := run(t)
	for _, want := range []string{"HTTP 403 or 429", "GH_TOKEN", "HTTP 404: no such published release", "TALON_VERSION=vX.Y.Z, which needs no API request"} {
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

// A pinned installation needs no api.github.com request (#729): the darwin/arm64
// fleet quickstart for v1.18.3-rc.1 and v1.18.3 failed because the macOS
// runner's address had spent GitHub's 60 anonymous API reads an hour
// (x-ratelimit-remaining: 0), although every asset was downloadable. Here the
// installer runs behind a proxy that refuses the API host and serves the
// download host: the pinned release installs with no API request, a token in
// the environment is sent nowhere, and a release whose download URLs answer
// 404 (what github.com answers for a draft's assets) installs nothing.
func TestInstaller_APinnedReleaseInstallsWithoutTheGitHubAPI(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skipf("the installer supports linux and darwin, not %s", runtime.GOOS)
	}
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		t.Skipf("the installer supports amd64 and arm64, not %s", runtime.GOARCH)
	}
	installer, err := filepath.Abs(filepath.Join("..", "scripts", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	executable := []byte("#!/bin/sh\necho 'Talon 9.9.9'\n")
	archiveName := fmt.Sprintf("talon_9.9.9_%s_%s.tar.gz", runtime.GOOS, runtime.GOARCH)
	archive := tarGz(t, "talon", executable)
	digest := sha256.Sum256(archive)
	proxy := &pinnedInstallProxy{published: true, assets: map[string][]byte{
		pinnedInstallPrefix + archiveName:     archive,
		pinnedInstallPrefix + "checksums.txt": []byte(hex.EncodeToString(digest[:]) + "  " + archiveName + "\n"),
	}}
	server := httptest.NewServer(proxy)
	defer server.Close()

	dir, out, err := runPinnedInstaller(t, installer, server.URL)
	if err != nil {
		t.Fatalf("the pinned installation failed while only the API host was refused: %v\n%s", err, out)
	}
	installed, err := os.ReadFile(filepath.Join(dir, "talon"))
	if err != nil || !bytes.Equal(installed, executable) {
		t.Fatalf("the installed talon is not the archive's executable (err %v)", err)
	}
	proxy.checkRequests(t, "the pinned installation", true)

	proxy.setPublished(false)
	dir, out, err = runPinnedInstaller(t, installer, server.URL)
	if err == nil {
		t.Fatalf("the installer succeeded although the release's download URLs answer 404:\n%s", out)
	}
	if !strings.Contains(out, "no published release "+pinnedInstallTag) {
		t.Errorf("the message does not name the unpublished release:\n%s", out)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("something was installed for an unpublished release: %v", entries)
	}
	proxy.checkRequests(t, "the pinned installation of an unpublished release", false)
}

const (
	pinnedInstallAPIHost      = "api.github.test"
	pinnedInstallDownloadHost = "downloads.github.test"
	pinnedInstallTag          = "v9.9.9"
	pinnedInstallPrefix       = "/dativo-io/talon/releases/download/" + pinnedInstallTag + "/"
)

// pinnedInstallProxy is a forward proxy (curl sends it the absolute URL of
// every request) that refuses the API host as GitHub does once an address's
// anonymous limit is spent, serves the release's assets from the download
// host while published, answers 404 for them otherwise, and records every
// request it sees.
type pinnedInstallProxy struct {
	mu        sync.Mutex
	published bool
	assets    map[string][]byte // by URL path
	requests  []pinnedInstallRequest
}

type pinnedInstallRequest struct{ host, path, authorization string }

func (p *pinnedInstallProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	p.requests = append(p.requests, pinnedInstallRequest{r.Host, r.URL.Path, r.Header.Get("Authorization")})
	published := p.published
	p.mu.Unlock()
	switch r.Host {
	case pinnedInstallAPIHost:
		w.Header().Set("X-RateLimit-Remaining", "0")
		http.Error(w, `{"message": "API rate limit exceeded for 203.0.113.7."}`, http.StatusForbidden)
	case pinnedInstallDownloadHost:
		body, ok := p.assets[r.URL.Path]
		if !published || !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(body)
	default:
		http.Error(w, "this proxy reaches only the test hosts", http.StatusBadGateway)
	}
}

func (p *pinnedInstallProxy) setPublished(published bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.published = published
}

// checkRequests fails the test for any request since the last check that
// reached the API host or carried a credential, and, with wantDownload, when
// no request reached the download host (the installer bypassed the proxy).
func (p *pinnedInstallProxy) checkRequests(t *testing.T, what string, wantDownload bool) {
	t.Helper()
	p.mu.Lock()
	requests := p.requests
	p.requests = nil
	p.mu.Unlock()
	downloads := 0
	for _, r := range requests {
		if r.host == pinnedInstallAPIHost {
			t.Errorf("%s requested the API: %s%s", what, r.host, r.path)
		}
		if r.authorization != "" {
			t.Errorf("%s: %s%s carried a credential; downloads are anonymous", what, r.host, r.path)
		}
		if r.host == pinnedInstallDownloadHost {
			downloads++
		}
	}
	if wantDownload && downloads == 0 {
		t.Errorf("%s: the proxy saw no download; the installer did not go through it", what)
	}
}

// runPinnedInstaller runs the installer for pinnedInstallTag behind the proxy
// at proxyURL, with GH_TOKEN set so that the test can prove it is sent nowhere.
func runPinnedInstaller(t *testing.T, installer, proxyURL string) (dir, output string, err error) {
	t.Helper()
	dir = t.TempDir()
	cmd := exec.CommandContext(t.Context(), "sh", installer)
	// curl reads the lower-case http_proxy for http:// URLs; nothing else from
	// this process's environment is passed on (no no_proxy).
	cmd.Env = []string{
		"PATH=/usr/bin:/bin", "HOME=" + t.TempDir(), "INSTALL_DIR=" + dir,
		"TALON_VERSION=" + pinnedInstallTag, "GH_TOKEN=test-token-not-a-secret", "http_proxy=" + proxyURL,
		"TALON_INSTALL_API_BASE=http://" + pinnedInstallAPIHost,
		"TALON_INSTALL_DOWNLOAD_BASE=http://" + pinnedInstallDownloadHost + "/dativo-io/talon/releases/download",
	}
	out, err := cmd.CombinedOutput()
	return dir, string(out), err
}

// tarGz is a gzip-compressed tar archive holding one executable file.
func tarGz(t *testing.T, name string, content []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(content)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}
