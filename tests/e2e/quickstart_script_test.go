//go:build e2e

package e2e

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// pinnedQuickstart matches the advertised one-command quickstart: the script
// from a release tag (vX.Y.Z or a concrete vN.N.N) and the same TALON_VERSION.
var pinnedQuickstart = regexp.MustCompile(`https://raw\.githubusercontent\.com/dativo-io/talon/v([0-9]+\.[0-9]+\.[0-9]+|X\.Y\.Z)/scripts/quickstart\.sh \| TALON_VERSION=([0-9]+\.[0-9]+\.[0-9]+|X\.Y\.Z) bash`)

// scripts/quickstart.sh (#463, #575) over the built binary instead of the
// published image (TALON_QUICKSTART_BIN). Both paths run the same thing next
// to Talon: `talon init --pack fleet-quickstart` and the quickstart.sh it
// writes, without the console (TestE2E_FleetQuickstart_* cover that script
// itself). This test is about what the wrapper adds: it runs that script to
// its PASS line, reports the download time, drops the script's closing lines
// about a directory that stays (the wrapper removes it), and links the docs
// of the version that ran. The Docker path is run by CI on the release image
// and by release.yml / install-smoke.yml on the published one.
func TestE2E_QuickstartScript_LocalBinary(t *testing.T) {
	script, err := filepath.Abs(filepath.Join("..", "..", "scripts", "quickstart.sh"))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", script)
	cmd.Env = append(os.Environ(), "TALON_QUICKSTART_BIN="+binaryPath, fmt.Sprintf("TALON_QUICKSTART_PORT=%d", freePortPair(t)), "TMPDIR="+t.TempDir())
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("quickstart failed: %v\n%s", err, out)
	}
	for _, want := range []string{
		"$ talon agents add customer-support",
		"PASS the answer is the synthetic provider's, labeled as such",
		"the synthetic provider's answer (no model was called): SYNTHETIC ANSWER",
		"PASS a request carrying an IBAN and an email address is blocked",
		"PASS gpt-4o is denied here: this use case's own file allows gpt-4o-mini only",
		"PASS the synthetic provider received three requests in all: the allowed ones",
		"PASS six evidence records verified",
		"Timing: registration ",
		"\nPASS talon quickstart in ",
		"Timing: artifact download ",
		"The temporary directory of this run was removed.",
	} {
		if !strings.Contains(string(out), want) {
			t.Errorf("quickstart output missing %q:\n%s", want, out)
		}
	}
	if n := strings.Count(string(out), "PASS signature verified: gw_"); n != 6 {
		t.Errorf("want 6 verified signatures, got %d:\n%s", n, out)
	}
	// The pack's script ends by saying its directory is kept and how to
	// remove it; the wrapper removes the directory, so those lines are not
	// shown, and no use-case key is.
	for _, not := range []string{"Remove everything:", "Run it again:", "Kept: "} {
		if strings.Contains(string(out), not) {
			t.Errorf("the wrapper must drop the closing line %q of the pack's script:\n%s", not, out)
		}
	}
	if fleetKeyRE.Match(out) {
		t.Error("the quickstart printed a use-case key")
	}
	if strings.Contains(string(out), "FAIL") {
		t.Errorf("quickstart reported a failure:\n%s", out)
	}
	// The next steps are documents of this repository that exist (#563):
	// the quickstart never points at a guide the release does not ship.
	links := regexp.MustCompile(`https://github\.com/dativo-io/talon/blob/[^/]+/(\S+)`).FindAllStringSubmatch(string(out), -1)
	if len(links) != 2 {
		t.Fatalf("want two next-step links, got %d:\n%s", len(links), out)
	}
	for _, l := range links {
		if _, err := os.Stat(filepath.Join("..", "..", l[1])); err != nil {
			t.Errorf("next-step link %s does not exist in this tree: %v", l[0], err)
		}
	}

	// The advertised command fetches the script from the release tag, the
	// same reference install-smoke.yml executes after publication; a script
	// from main is not a version-pinned installation (#563).
	for _, doc := range []string{script, filepath.Join("..", "..", "docs", "QUICKSTART.md")} {
		b, err := os.ReadFile(doc)
		if err != nil {
			t.Fatal(err)
		}
		// A concrete release (docs/QUICKSTART.md, kept on the latest release by
		// scripts/check-readme-quickstart.sh) or the vX.Y.Z template (the
		// script's own usage text); the URL tag and TALON_VERSION agree.
		m := pinnedQuickstart.FindStringSubmatch(string(b))
		if len(m) != 3 || m[1] != m[2] {
			t.Errorf("%s does not advertise a release-tag-pinned quickstart command (URL tag and TALON_VERSION must name one release)", doc)
		}
		if strings.Contains(string(b), "talon/main/scripts/quickstart.sh") {
			t.Errorf("%s advertises the quickstart script from main", doc)
		}
	}

	// Without a version or image the script refuses instead of assuming latest.
	cmd = exec.Command("bash", script)
	cmd.Env = append(os.Environ(), "TALON_VERSION=", "TALON_IMAGE=", "TALON_QUICKSTART_BIN=")
	out, err = cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "never assumes 'latest'") {
		t.Errorf("the script must refuse without a pinned version: %v\n%s", err, out)
	}
}
