package tests

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// onboardingStepRe is the marker the onboarding acceptance extracts the
// guide's commands by (tests/e2e, documentedStepRe).
var onboardingStepRe = regexp.MustCompile("(?s)<!-- onboarding-acceptance: ([a-z-]+) -->\n```[a-z]*\n(.*?)\n```")

// onboardingSteps returns the guide's marked blocks and fails when one the
// acceptance executes is missing.
func onboardingSteps(t *testing.T, guide string) map[string]string {
	t.Helper()
	steps := map[string]string{}
	for _, m := range onboardingStepRe.FindAllStringSubmatch(guide, -1) {
		steps[m[1]] = m[2]
	}
	for _, name := range []string{"init", "config", "provider-key", "register", "start", "check"} {
		if strings.TrimSpace(steps[name]) == "" {
			t.Fatalf("the guide has no block marked <!-- onboarding-acceptance: %s -->: the acceptance would not execute that step", name)
		}
	}
	return steps
}

// The onboarding guide's commands are executed as written by the onboarding
// acceptance (tests/e2e, TestE2E_Onboarding_DocumentedSecureStartup), which
// needs real processes and runs in its own CI step. This guard runs with the
// unit tests and fails as soon as an edit of the guide drops what makes the
// documented startup secure (#472, #567 review): the admin key is
// provisioned into a file only the operator can read, no key is typed as a
// command-line argument, and the server is bound to this machine.
//
// Since #575 the keys are provisioned by `talon init --gateway`: random, into
// a new file of mode 0600, never printed, never an argument and never in
// place of an existing file (internal/cmd TestInitGateway_*), and every
// command loads them from that file because the generated configuration
// names it (internal/config TestLoadCredentialsFile_*): no step sources a
// file into the shell. The listener's loopback address is in that
// configuration (serve.host). The documented check is `talon doctor`, which
// sends the running server one administrative request without a credential
// (internal/doctor TestCheckRunningGateway_*); the guide's three requests
// reproduce all three boundaries. The acceptance checks the mode and keys of
// the file, the listening sockets, doctor's verdict and the three boundaries
// on the real binary.
func TestOnboardingGuide_DocumentedStartupIsSecure(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "docs", "guides", "add-talon-to-existing-app.md"))
	if err != nil {
		t.Fatal(err)
	}
	guide := string(raw)
	steps := onboardingSteps(t, guide)

	if provision := strings.TrimSpace(steps["init"]); provision != "talon init --gateway" {
		t.Errorf("the installation's keys must be provisioned by `talon init --gateway` (random keys in a new 0600 file, never printed), got:\n%s", provision)
	}
	cfg := steps["config"]
	if !strings.Contains(cfg, "\ncredentials_file: talon.env\n") {
		t.Errorf("the generated configuration must name the key file init wrote (credentials_file: talon.env), got:\n%s", cfg)
	}
	if !loopbackServeBlock(cfg) {
		t.Errorf("the generated configuration must bind talon serve to this machine (serve: host: 127.0.0.1), got:\n%s", cfg)
	}
	if start := strings.TrimSpace(steps["start"]); start != "talon serve --gateway" && !strings.Contains(start, "--host 127.0.0.1") {
		t.Errorf("the documented start must bind this machine only (the serve block, or --host 127.0.0.1), got: %s", start)
	}
	if check := strings.TrimSpace(steps["check"]); check != "talon doctor" {
		t.Errorf("the documented check must be talon doctor (its request without a credential), got:\n%s", check)
	}
	// The boundary stays reproducible without doctor (#575 round 3): the
	// three requests, each credential on curl's stdin, never as an argument.
	for _, must := range []string{
		"curl -s -o /dev/null -w '%{http_code}\\n' http://127.0.0.1:8080/v1/secrets\n",
		"printf 'Authorization: Bearer %s\\n' \"$USE_CASE_KEY\" | curl -s -o /dev/null -w '%{http_code}\\n' -H @- http://127.0.0.1:8080/v1/secrets",
		"printf 'X-Talon-Admin-Key: %s\\n' \"$ADMIN_KEY\" | curl -s -o /dev/null -w '%{http_code}\\n' -H @- http://127.0.0.1:8080/v1/secrets",
	} {
		if !strings.Contains(guide, must) {
			t.Errorf("the guide no longer shows how to check the administrative boundary without doctor: %q", must)
		}
	}
	for _, must := range []string{
		"sends it one administrative request without a credential: it must be refused (`401`)",
		"Doctor sends no credential.",
		"They must print `401` (no credential), `401` (an application's key opens nothing administrative) and `200` (the operator's key)",
		"EnvironmentFile=/etc/talon/talon.env",
	} {
		if !strings.Contains(guide, must) {
			t.Errorf("the guide no longer says what the checks establish or how a service manager supplies the keys: %q", must)
		}
	}

	// The guide states the boundary it relies on.
	for _, must := range []string{
		"Without `TALON_ADMIN_KEY`, the administrative endpoints of `talon serve` refuse every request (`401`)",
		"in a file only you can read (mode `0600`)",
		"does not terminate TLS",
		"## Three credentials, three owners",
	} {
		if !strings.Contains(guide, must) {
			t.Errorf("the guide no longer states: %q", must)
		}
	}
}

// loopbackServeBlock reports whether a talon.config.yaml shown in the guide
// binds talon serve to 127.0.0.1 in its serve block.
func loopbackServeBlock(cfg string) bool {
	return regexp.MustCompile(`(?m)^serve:[^\n]*\n(?:[ \t]+[^\n]*\n)*?[ \t]+host: 127\.0\.0\.1\b`).MatchString(cfg + "\n")
}

// No command of the guide takes a key as an argument or sets one inline
// (values come from the key file, from stdin or from a variable), and every
// documented server start binds the listener: with --host 127.0.0.1, or
// with no --host while the guide's configuration binds 127.0.0.1.
func TestOnboardingGuide_NoCommandExposesAKeyOrAnOpenListener(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "docs", "guides", "add-talon-to-existing-app.md"))
	if err != nil {
		t.Fatal(err)
	}
	configBinds := loopbackServeBlock(onboardingSteps(t, string(raw))["config"])
	fence := regexp.MustCompile("(?s)```(?:bash|sh)\n(.*?)\n```")
	inline := regexp.MustCompile(`(?:TALON_(?:ADMIN|SECRETS|SIGNING)_KEY|OPENAI_API_KEY)=["']?[A-Za-z0-9]`)
	argument := regexp.MustCompile(`talon secrets set \S+ +["']?[A-Za-z0-9]`)
	lines := 0
	for _, m := range fence.FindAllStringSubmatch(string(raw), -1) {
		for _, line := range strings.Split(m[1], "\n") {
			lines++
			if inline.MatchString(line) {
				t.Errorf("a command sets a key inline (it would be in the shell history): %s", line)
			}
			if argument.MatchString(line) {
				t.Errorf("a secret is passed as a command-line argument (visible in the process list): %s", line)
			}
			if strings.HasPrefix(strings.TrimSpace(line), "talon serve") && !strings.Contains(line, "--host 127.0.0.1") &&
				(strings.Contains(line, "--host") || !configBinds) {
				t.Errorf("a documented server start does not bind the listener: %s", line)
			}
		}
	}
	if lines == 0 {
		t.Fatal("the guide has no shell block: the check read nothing")
	}
}

// No marked step sources a file into the shell (#575): every command loads
// the keys from the talon.env the generated configuration names, and the
// acceptance runs each step in a fresh shell.
func TestOnboardingGuide_NoStepSourcesTheKeyFile(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "docs", "guides", "add-talon-to-existing-app.md"))
	if err != nil {
		t.Fatal(err)
	}
	for name, block := range onboardingSteps(t, string(raw)) {
		if strings.Contains(block, "set -a") || strings.Contains(block, ". ./talon.env") || strings.Contains(block, "source ") {
			t.Errorf("the marked step %q sources a file into the shell; the configuration names talon.env instead:\n%s", name, block)
		}
	}
}
