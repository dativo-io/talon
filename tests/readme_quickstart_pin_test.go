package tests

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The README quickstart pin follows the branch's release line
// (scripts/check-readme-quickstart.sh): on a maintenance branch fix/vX.Y.x it
// must be the newest published stable vX.Y.Z, never a newer line's release, a
// draft or a pre-release. The selection runs here offline on a fixture list;
// the script's network reads are exercised by the Docs workflow.
func TestReadmeQuickstartPin_ReleaseLineSelection(t *testing.T) {
	if _, err := exec.LookPath("jq"); err != nil {
		t.Fatal("jq is required by scripts/check-readme-quickstart.sh and this test")
	}
	script, err := filepath.Abs(filepath.Join("..", "scripts", "check-readme-quickstart.sh"))
	if err != nil {
		t.Fatal(err)
	}
	// Newest first, as the releases API lists them.
	fixture := filepath.Join(t.TempDir(), "releases.json")
	releases := `[
	  {"tag_name": "v1.19.0", "draft": false, "prerelease": false},
	  {"tag_name": "v1.18.12", "draft": true, "prerelease": false},
	  {"tag_name": "v1.18.11-rc.1", "draft": false, "prerelease": true},
	  {"tag_name": "v1.18.11", "draft": false, "prerelease": true},
	  {"tag_name": "v1.18.10", "draft": false, "prerelease": false},
	  {"tag_name": "v1.18.3", "draft": false, "prerelease": false},
	  {"tag_name": "v1.118.0", "draft": false, "prerelease": false},
	  {"tag_name": "v1.17.0", "draft": false, "prerelease": false},
	  {"tag_name": "v1.17.1-rc.1", "draft": false, "prerelease": false}
	]`
	if err := os.WriteFile(fixture, []byte(releases), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(t *testing.T, call string) string {
		t.Helper()
		out, err := exec.CommandContext(t.Context(), "bash", "-c", `source "$1"; `+call, "bash", script, fixture).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v\n%s", call, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	for line, want := range map[string]string{
		"1.18": "v1.18.10", // numeric, not lexical (v1.18.3); not the draft v1.18.12, the pre-release v1.18.11 or the newer line v1.19.0
		"1.17": "v1.17.0",  // a pre-release-shaped tag is not stable even if not flagged
		"1.19": "v1.19.0",
		"1.1":  "", // v1.118.0 is not line 1.1
		"1.20": "",
	} {
		if got := run(t, `newest_release_in_line `+line+` < "$2"`); got != want {
			t.Errorf("newest_release_in_line %s = %q, want %q", line, got, want)
		}
	}
	for branch, want := range map[string]string{
		"fix/v1.18.x":      "1.18",
		"fix/v10.2.x":      "10.2",
		"main":             "",
		"fix/v1.18-typo":   "",
		"fix/v1.18.x-foo":  "",
		"docs/fix/v1.18.x": "",
	} {
		if got := run(t, `release_line_for_branch '`+branch+`'`); got != want {
			t.Errorf("release_line_for_branch %s = %q, want %q", branch, got, want)
		}
	}

	// An explicit line that is not X.Y is refused before any network read.
	cmd := exec.CommandContext(t.Context(), "bash", script, filepath.Join("..", "README.md"))
	cmd.Env = append(os.Environ(), "TALON_RELEASE_LINE=1.18.3", "GH_TOKEN=")
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "TALON_RELEASE_LINE=1.18.3 is not a release line") {
		t.Errorf("TALON_RELEASE_LINE=1.18.3 was not refused: %v\n%s", err, out)
	}
}
