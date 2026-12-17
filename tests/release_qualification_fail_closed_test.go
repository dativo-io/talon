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
	If   string `yaml:"if"`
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
// compatibility run, the two-template acceptance, the five example
// workflows, the refund workflow in both of its modes): when the release cannot be downloaded and verified,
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
				checkReleaseStep(t, rel, job, &step, steps)
			}
		}
	}
	if found != 5 {
		t.Errorf("found %d published-release steps, want 5 (n8n-compat: stock nodes, two templates, five examples; n8n-refund-live: single process, queue mode); update this test if they moved", found)
	}
}

// checkReleaseStep checks one published-release step: its condition, the
// conditions of the build steps beside it, and its behaviour on a release
// that does not verify and on one that does.
func checkReleaseStep(t *testing.T, rel, job string, step *workflowStep, steps []workflowStep) {
	t.Helper()
	// The release step runs only for a dispatch with a tag, and a
	// step that builds this commit only without one: never both,
	// never neither.
	if step.If != "inputs.tag != ''" {
		t.Errorf("%s, job %s: the release step's condition is %q, want inputs.tag != ''", rel, job, step.If)
	}
	for _, other := range steps {
		if strings.Contains(other.Run, "go build -o") && other.If != "inputs.tag == ''" {
			t.Errorf("%s, job %s: step %q builds Talon with condition %q; beside a release step it must run only when inputs.tag == ''", rel, job, other.Name, other.If)
		}
	}
	t.Run(job+": the release does not verify", func(t *testing.T) {
		// As the real verifier: it extracts the executable, then a
		// check fails. A step that ignored the verdict would
		// export an executable that failed verification.
		dir := stubScripts(t, map[string]string{
			"verify-release.sh": `while [ $# -gt 0 ]; do case "$1" in --work-dir) work="$2"; shift 2 ;; *) shift ;; esac; done
mkdir -p "$work/talon" && printf '#!/bin/sh\necho "Talon 9.9.9"\n' > "$work/talon/talon" && chmod +x "$work/talon/talon"
echo "FAIL talon was built from another commit than the tag points at" >&2; exit 1`,
		})
		envFile := filepath.Join(dir, "github-env")
		code, out := runStep(t, dir, step.Run, "TAG=v9.9.9", "RUNNER_TEMP="+filepath.Join(dir, "tmp"), "GITHUB_ENV="+envFile)
		if code == 0 {
			t.Errorf("the step succeeded although the release did not verify:\n%s", out)
		}
		if exported, _ := os.ReadFile(envFile); len(bytes.TrimSpace(exported)) != 0 {
			t.Errorf("the step exported %q although the release did not verify", exported)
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

// Every workflow step that downloads released executables with
// scripts/fetch-release-binary.sh (the release under test and the preceding
// stable release of the upgrade test, in CI, the release workflow and the
// install smoke) fails when any ONE of its
// downloads fails: each download is failed in turn while the others succeed.
func TestWorkflows_AFailedReleaseBinaryDownloadFailsItsStep(t *testing.T) {
	const fetch = `echo "$1" >> "$FETCH_LOG"
if [ "$1" = "${FAIL_VERSION:-}" ]; then echo "curl: (22) The requested URL returned error: 404" >&2; exit 22; fi
mkdir -p "$2" && printf '#!/bin/sh\necho "Talon %s"\n' "$1" > "$2/talon" && chmod +x "$2/talon" && echo "$2/talon"`
	run := func(t *testing.T, script, failVersion string) (code int, fetched []string, exported, out string) {
		t.Helper()
		dir := stubScripts(t, map[string]string{"previous-stable.sh": `echo 1.17.0`, "fetch-release-binary.sh": fetch})
		envFile, fetchLog := filepath.Join(dir, "github-env"), filepath.Join(dir, "fetched")
		code, out = runStep(t, dir, script, "TAG=v9.9.9", "RELEASE_TAG=v9.9.9", "RUNNER_TEMP="+filepath.Join(dir, "tmp"),
			"GITHUB_ENV="+envFile, "FETCH_LOG="+fetchLog, "FAIL_VERSION="+failVersion)
		log, _ := os.ReadFile(fetchLog)
		env, _ := os.ReadFile(envFile)
		return code, strings.Fields(string(log)), string(env), out
	}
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
				where := rel + ", job " + job + ", step " + s.Name
				code, fetched, exported, out := run(t, s.Run, "")
				if code != 0 {
					t.Fatalf("%s: failed although every download succeeded:\n%s", where, out)
				}
				if !strings.Contains(" "+strings.Join(fetched, " ")+" ", " 1.17.0 ") {
					t.Errorf("%s: did not download the preceding stable release 1.17.0 (downloaded %v); update this test if the step changed", where, fetched)
				}
				if strings.Contains(" "+strings.Join(fetched, " ")+" ", " 1.16.1 ") || strings.Contains(exported, "TALON_COMPAT_BINARIES=") {
					t.Errorf("%s: still downloads or exports the unsupported historical release (downloaded %v, exported %q)", where, fetched, exported)
				}
				if !strings.Contains(exported, "TALON_PREVIOUS_STABLE_BINARY=") || strings.Contains(exported, "=\n") {
					t.Errorf("%s: exported %q; want the preceding stable executable, not empty", where, exported)
				}
				for _, version := range fetched {
					if code, _, exported, out := run(t, s.Run, version); code == 0 {
						t.Errorf("%s: succeeded although the download of %s failed (exported %q):\n%s", where, version, exported, out)
					}
				}
			}
		}
	}
	if found != 3 {
		t.Errorf("found %d steps that download a released executable, expected 3 (CI, release, install smoke); update this test if they moved", found)
	}
}

// The private-network job tests the published image: an image that cannot be
// pulled fails its step and exports nothing; a pulled one is exported with
// the version the run must then report.
func TestN8nCompatWorkflow_AnUnpublishedImageStopsTheJob(t *testing.T) {
	const stepName = "Published release image under test (dispatch with a tag)"
	var step *workflowStep
	for _, s := range workflowSteps(t, ".github/workflows/n8n-compat.yml")["n8n-private-network"] {
		if s.Name == stepName {
			step = &s
			break
		}
	}
	if step == nil {
		t.Fatalf("n8n-compat.yml: job n8n-private-network has no step %q; update this test if it was renamed", stepName)
	}
	if step.If != "inputs.tag != ''" {
		t.Errorf("the image step's condition is %q, want inputs.tag != ''", step.If)
	}
	for name, tc := range map[string]struct {
		docker   string
		wantExit bool
	}{
		"the image is not published": {docker: "#!/bin/sh\necho \"docker $*\" >> \"$DOCKER_LOG\"\necho 'manifest unknown' >&2\nexit 1\n"},
		"the image is pulled":        {docker: "#!/bin/sh\necho \"docker $*\" >> \"$DOCKER_LOG\"\nexit 0\n", wantExit: true},
	} {
		t.Run(name, func(t *testing.T) {
			dir, bin := t.TempDir(), t.TempDir()
			if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(tc.docker), 0o755); err != nil { //nolint:gosec // a test stub that must be executable
				t.Fatal(err)
			}
			envFile, dockerLog := filepath.Join(dir, "github-env"), filepath.Join(dir, "docker-calls")
			code, out := runStep(t, dir, step.Run, "TAG=v9.9.9", "GITHUB_ENV="+envFile, "DOCKER_LOG="+dockerLog,
				"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
			exported, _ := os.ReadFile(envFile)
			calls, _ := os.ReadFile(dockerLog)
			if strings.TrimSpace(string(calls)) != "docker pull ghcr.io/dativo-io/talon:9.9.9" {
				t.Errorf("the step ran %q, want one pull of the release image", calls)
			}
			if !tc.wantExit {
				if code == 0 || len(bytes.TrimSpace(exported)) != 0 {
					t.Errorf("exit %d, exported %q: an image that cannot be pulled must fail the step and export nothing\n%s", code, exported, out)
				}
				return
			}
			if code != 0 || !strings.Contains(string(exported), "TALON_IMAGE=ghcr.io/dativo-io/talon:9.9.9\n") || !strings.Contains(string(exported), "TALON_EXPECT_VERSION=9.9.9\n") {
				t.Errorf("exit %d, exported %q: want the image and the version the run must report\n%s", code, exported, out)
			}
		})
	}
}

// The shape that hid the failure, in any workflow: a script or a download
// run inside the argument of the command that writes $GITHUB_ENV or
// $GITHUB_OUTPUT. The command's own exit status is all the shell checks.
func TestWorkflows_NoCommandFailureHiddenInAnEnvironmentWrite(t *testing.T) {
	// A script, a download or a registry call inside $(...) or backticks, on
	// a line that writes the environment file (also behind `export` or `tee`).
	hidden := regexp.MustCompile("(\\$\\(|`)\\s*(bash|sh|curl|gh|docker|\\./|scripts/)[^\\n]*(>>\\s*\"?\\$\\{?GITHUB_(ENV|OUTPUT)|tee -a \"?\\$\\{?GITHUB_(ENV|OUTPUT))")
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
