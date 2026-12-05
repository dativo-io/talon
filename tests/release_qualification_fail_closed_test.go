package tests

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// Release qualification must test the artifact it names (#579). The n8n
// compatibility run dispatched for v1.18.0-rc.1 before the release was
// published wrote
//
//	echo "TALON_E2E_BINARY=$(bash scripts/fetch-release-binary.sh ...)" >> "$GITHUB_ENV"
//
// The download failed, the echo succeeded, the variable was empty, and
// scripts/n8n-compat.sh built Talon from source: a green job that had not
// tested the release. These tests run the workflows' own steps and the
// script with a download that fails, and require a failure each time.

type workflowStep struct {
	Name string `yaml:"name"`
	Run  string `yaml:"run"`
}

func workflowSteps(t *testing.T, rel string) map[string][]workflowStep {
	t.Helper()
	var wf struct {
		Jobs map[string]struct {
			Steps []workflowStep `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(readRepoFile(t, rel)), &wf); err != nil {
		t.Fatalf("%s: %v", rel, err)
	}
	out := map[string][]workflowStep{}
	for name, job := range wf.Jobs {
		out[name] = job.Steps
	}
	return out
}

// runStep executes a workflow step's script the way a runner does when the
// step names no shell (`bash -e`), in dir, with the given environment added.
func runStep(t *testing.T, dir, script string, env ...string) (exit int, output string) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "step.sh")
	if err := os.WriteFile(file, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "bash", "-e", file)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	var buf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	err := cmd.Run()
	var exitErr *exec.ExitError
	switch {
	case err == nil:
		return 0, buf.String()
	case errors.As(err, &exitErr):
		return exitErr.ExitCode(), buf.String()
	default:
		t.Fatalf("running the step: %v", err)
		return 0, ""
	}
}

// stubScripts writes scripts/<name> files into a scratch checkout.
func stubScripts(t *testing.T, scripts map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "scripts"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range scripts {
		if err := os.WriteFile(filepath.Join(dir, "scripts", name), []byte("#!/usr/bin/env bash\n"+body+"\n"), 0o755); err != nil { //nolint:gosec // a test stub that must be executable
			t.Fatal(err)
		}
	}
	return dir
}

// The published-release steps of the n8n workflows (the stock-node
// compatibility run, the two-template acceptance, the refund workflow in
// both of its modes): when the release cannot be downloaded and verified,
// the step fails and exports nothing; when it can, it exports the verified
// executable and the version the run must then report.
func TestN8nWorkflows_AFailedReleaseDownloadStopsTheJob(t *testing.T) {
	const stepName = "Published release under test (dispatch with a tag)"
	found := 0
	for _, rel := range []string{".github/workflows/n8n-compat.yml", ".github/workflows/n8n-refund-live.yml"} {
		for job, steps := range workflowSteps(t, rel) {
			for _, step := range steps {
				if step.Name != stepName {
					continue
				}
				found++
				t.Run(job+": the download fails", func(t *testing.T) {
					dir := stubScripts(t, map[string]string{
						"verify-release.sh": `echo "curl: (22) The requested URL returned error: 404" >&2; exit 1`,
					})
					envFile := filepath.Join(dir, "github-env")
					code, out := runStep(t, dir, step.Run, "TAG=v9.9.9", "RUNNER_TEMP="+filepath.Join(dir, "tmp"), "GITHUB_ENV="+envFile)
					if code == 0 {
						t.Errorf("the step succeeded although the release could not be downloaded:\n%s", out)
					}
					if exported, _ := os.ReadFile(envFile); len(bytes.TrimSpace(exported)) != 0 {
						t.Errorf("the step exported %q although the release could not be downloaded", exported)
					}
				})
				t.Run(job+": the release is verified", func(t *testing.T) {
					dir := stubScripts(t, map[string]string{
						// What scripts/verify-release.sh leaves behind: <work-dir>/talon/talon.
						"verify-release.sh": `while [ $# -gt 0 ]; do case "$1" in --work-dir) work="$2"; shift 2 ;; *) shift ;; esac; done
mkdir -p "$work/talon" && printf '#!/bin/sh\necho "Talon 9.9.9"\n' > "$work/talon/talon" && chmod +x "$work/talon/talon"`,
					})
					envFile := filepath.Join(dir, "github-env")
					code, out := runStep(t, dir, step.Run, "TAG=v9.9.9", "RUNNER_TEMP="+filepath.Join(dir, "tmp"), "GITHUB_ENV="+envFile)
					if code != 0 {
						t.Fatalf("the step failed on a verified release (exit %d):\n%s", code, out)
					}
					exported := map[string]string{}
					raw, _ := os.ReadFile(envFile)
					for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
						if k, v, ok := strings.Cut(line, "="); ok {
							exported[k] = v
						}
					}
					binary := exported["TALON_E2E_BINARY"] + exported["TALON_BIN"] // one of the two, by what the job's script reads
					if info, err := os.Stat(binary); err != nil || info.Mode()&0o111 == 0 {
						t.Errorf("the exported executable %q is not one (%v); exported: %v", binary, err, exported)
					}
					if exported["TALON_EXPECT_VERSION"] != "9.9.9" {
						t.Errorf("TALON_EXPECT_VERSION=%q, want 9.9.9: the run must be told which release it tests", exported["TALON_EXPECT_VERSION"])
					}
				})
			}
		}
	}
	if found != 4 {
		t.Errorf("found %d published-release steps, want 4 (n8n-compat: stock nodes, two templates; n8n-refund-live: single process, queue mode); update this test if they moved", found)
	}
}

// Every workflow step that downloads a released executable with
// scripts/fetch-release-binary.sh fails when the download fails: the
// preceding stable release and the historical v1.16.1 of the upgrade tests,
// in CI, the release workflow and the install smoke.
func TestWorkflows_AFailedReleaseBinaryDownloadFailsItsStep(t *testing.T) {
	found := 0
	for _, rel := range []string{
		".github/workflows/ci.yml",
		".github/workflows/release.yml",
		".github/workflows/install-smoke.yml",
	} {
		for job, steps := range workflowSteps(t, rel) {
			for _, s := range steps {
				if !strings.Contains(s.Run, "scripts/fetch-release-binary.sh") {
					continue
				}
				found++
				dir := stubScripts(t, map[string]string{
					"previous-stable.sh":      `echo 1.17.0`,
					"fetch-release-binary.sh": `echo "curl: (22) The requested URL returned error: 404" >&2; exit 22`,
				})
				envFile := filepath.Join(dir, "github-env")
				code, out := runStep(t, dir, s.Run, "TAG=v9.9.9", "RELEASE_TAG=v9.9.9", "RUNNER_TEMP="+filepath.Join(dir, "tmp"), "GITHUB_ENV="+envFile)
				if code == 0 {
					exported, _ := os.ReadFile(envFile)
					t.Errorf("%s, job %s, step %q: succeeded although every download failed (exported %q):\n%s", rel, job, s.Name, exported, out)
				}
			}
		}
	}
	if found != 3 {
		t.Errorf("found %d steps that download a released executable, expected 3 (CI, release, install smoke); update this test if they moved", found)
	}
}

// The shape that hid the failure, in any workflow: a script or a download
// run inside the argument of the command that writes $GITHUB_ENV or
// $GITHUB_OUTPUT. The command's own exit status is all the shell checks.
func TestWorkflows_NoCommandFailureHiddenInAnEnvironmentWrite(t *testing.T) {
	hidden := regexp.MustCompile(`\$\((bash|sh|curl|gh|docker) [^\n]*>>\s*"?\$\{?GITHUB_(ENV|OUTPUT)`)
	files, err := filepath.Glob(filepath.Join("..", ".github", "workflows", "*.yml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no workflows found: %v", err)
	}
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(raw), "\n") {
			if hidden.MatchString(line) {
				t.Errorf("%s:%d: a failure of the command inside $(...) is not checked; assign its output first, then write it:\n\t%s", filepath.Base(file), i+1, strings.TrimSpace(line))
			}
		}
	}
}

// scripts/n8n-compat.sh, told which published release it tests
// (TALON_EXPECT_VERSION), tests that release's executable or image or
// fails: it never builds Talon. The go and docker on PATH record every call;
// neither is ever started.
func TestN8nCompat_APublishedReleaseRunNeverBuildsTalon(t *testing.T) {
	script, err := filepath.Abs(filepath.Join("..", "scripts", "n8n-compat.sh"))
	if err != nil {
		t.Fatal(err)
	}
	fakeTalon := filepath.Join(t.TempDir(), "talon")
	if err := os.WriteFile(fakeTalon, []byte("#!/bin/sh\necho 'Talon 0.0.1'\necho 'Commit: abcdef0'\n"), 0o755); err != nil { //nolint:gosec // a test stub that must be executable
		t.Fatal(err)
	}
	fakeN8n := filepath.Join(filepath.Dir(fakeTalon), "n8n")
	if err := os.WriteFile(fakeN8n, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil { //nolint:gosec // a test stub that must be executable
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name     string
		env      []string
		wantExit int
		wantText string
	}{
		{
			name:     "the incident: the variable is set and empty",
			env:      []string{"TALON_EXPECT_VERSION=9.9.9", "TALON_E2E_BINARY="},
			wantExit: 2, wantText: "TALON_E2E_BINARY is set",
		},
		{
			name:     "a published release without its executable",
			env:      []string{"TALON_EXPECT_VERSION=9.9.9"},
			wantExit: 2, wantText: "a source build is not that release",
		},
		{
			name:     "an executable that does not exist, with no release named",
			env:      []string{"TALON_E2E_BINARY=/nonexistent/talon"},
			wantExit: 2, wantText: "TALON_E2E_BINARY is set",
		},
		{
			name:     "an executable of another version",
			env:      []string{"TALON_EXPECT_VERSION=9.9.9", "TALON_E2E_BINARY=" + fakeTalon, "TALON_N8N_BIN=" + fakeN8n},
			wantExit: 1, wantText: "reports 'Talon 0.0.1', not 'Talon 9.9.9'",
		},
		{
			name:     "the private network profile without the release image",
			env:      []string{"TALON_EXPECT_VERSION=9.9.9", "TALON_N8N_NETWORK=private"},
			wantExit: 2, wantText: "is not that release",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bin, calls := t.TempDir(), filepath.Join(t.TempDir(), "calls")
			for _, tool := range []string{"go", "docker"} {
				stub := "#!/bin/sh\necho \"" + tool + " $*\" >> \"" + calls + "\"\nexit 1\n"
				if err := os.WriteFile(filepath.Join(bin, tool), []byte(stub), 0o755); err != nil { //nolint:gosec // a test stub that must be executable
					t.Fatal(err)
				}
			}
			cmd := exec.CommandContext(t.Context(), "bash", script)
			cmd.Dir = t.TempDir()
			cmd.Env = []string{"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"), "HOME=" + t.TempDir(), "TMPDIR=" + t.TempDir()}
			cmd.Env = append(cmd.Env, tc.env...)
			out, err := cmd.CombinedOutput()
			var exitErr *exec.ExitError
			code := 0
			if errors.As(err, &exitErr) {
				code = exitErr.ExitCode()
			} else if err != nil {
				t.Fatalf("running n8n-compat.sh: %v", err)
			}
			if code != tc.wantExit {
				t.Errorf("exit %d, want %d:\n%s", code, tc.wantExit, out)
			}
			if !strings.Contains(string(out), tc.wantText) {
				t.Errorf("the output does not say %q:\n%s", tc.wantText, out)
			}
			if recorded, _ := os.ReadFile(calls); len(recorded) != 0 {
				t.Errorf("Talon was built or a container was started:\n%s", recorded)
			}
		})
	}
}
