//go:build e2e

package e2e

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"
)

var bashBlockRE = regexp.MustCompile("(?ms)^```bash\n(.*?)^```$")

// walkthroughBlocks are the commands of the Fleet walkthrough as the guide
// prints them, in order.
func walkthroughBlocks(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "guides", "cost-governance-by-agent.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, section, found := strings.Cut(string(raw), "\n## Fleet walkthrough: ")
	if !found {
		t.Fatal("the guide has no Fleet walkthrough")
	}
	section, _, _ = strings.Cut(section, "\n## ")
	var blocks []string
	for _, m := range bashBlockRE.FindAllStringSubmatch(section, -1) {
		blocks = append(blocks, m[1])
	}
	return blocks
}

// bashSession is one interactive terminal: the blocks share its variables,
// functions and jobs.
type bashSession struct {
	t   *testing.T
	in  io.WriteCloser
	out *bufio.Reader
	log strings.Builder
}

// run types a block and returns what it printed.
func (s *bashSession) run(block string) string {
	s.t.Helper()
	const mark = "--- end of block ---"
	if _, err := io.WriteString(s.in, block+"\necho '"+mark+"'\n"); err != nil {
		s.t.Fatal(err)
	}
	var out strings.Builder
	for {
		line, err := s.out.ReadString('\n')
		if err != nil {
			s.t.Fatalf("the session ended: %v\n%s%s", err, s.log.String(), out.String())
		}
		if strings.TrimSpace(line) == mark {
			break
		}
		out.WriteString(line)
	}
	s.log.WriteString(out.String())
	return out.String()
}

// TestE2E_FleetWalkthrough_AsPrinted (#661, #760) types every command of the
// walkthrough into a terminal of its own, on the installation the quickstart
// writes: the price list it names is replaced by the exercise's and put back,
// and at the end both edited files are what they were, byte for byte. Only the
// ports are changed, and the download of the counting provider, which the guide
// says to copy when working from a checkout.
func TestE2E_FleetWalkthrough_AsPrinted(t *testing.T) {
	for _, tool := range []string{"bash", "curl", "perl", "python3"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("the walkthrough needs %s", tool)
		}
	}
	for name, stock := range map[string]func(p *fleetProject){
		"the configuration init writes": func(*fleetProject) {},
		// v1.18.6 and earlier wrote no llm block.
		"a configuration without a price file": func(p *fleetProject) {
			p.editConfig("llm:\n  pricing_file: pricing/models.yaml     # the price of every model; one without a price is refused\n\n", "")
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := newFleetProject(t)
			stock(p)
			quickstart := p.startWithConsole()
			quickstart.pairingCode() // all checks passed, and it waits

			files := []string{filepath.Join(p.dir, "talon.config.yaml"), filepath.Join(p.dir, "agents", "customer-support", "agent.talon.yaml"), filepath.Join(p.dir, "pricing", "models.yaml")}
			state := func() (all []string) {
				for _, f := range files {
					raw, err := os.ReadFile(f)
					if err != nil {
						t.Fatal(err)
					}
					info, err := os.Stat(f)
					if err != nil {
						t.Fatal(err)
					}
					all = append(all, info.Mode().String()+"\n"+string(raw))
				}
				return all
			}
			before := state()

			cmd := exec.Command("bash", "--noprofile", "--norc")
			cmd.Dir, cmd.Env = p.dir, append(p.env(), "TMPDIR="+t.TempDir())
			cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			in, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			out, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			cmd.Stderr = cmd.Stdout
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) })
			s := &bashSession{t: t, in: in, out: bufio.NewReader(out)}

			ports := strings.NewReplacer("18080", fmt.Sprint(p.gwPort), "18081", fmt.Sprint(p.synthPort), "18082", fmt.Sprint(freePort(t)), "8787", fmt.Sprint(p.uiPort))
			fixture, err := filepath.Abs(filepath.Join("..", "n8n", "mock_openai.py"))
			if err != nil {
				t.Fatal(err)
			}
			priced := false
			for _, block := range walkthroughBlocks(t) {
				switch {
				case strings.HasPrefix(block, "cd talon-fleet"):
					continue // this session is there
				case strings.Contains(block, `-o "$work/mock_openai.py"`):
					// Terminal A: Ctrl-C, then the provider from the checkout.
					if err := syscall.Kill(-quickstart.cmd.Process.Pid, syscall.SIGTERM); err != nil {
						t.Fatal(err)
					}
					quickstart.waitExit()
					block = `ok && unused 18080 18081 18082 && cp "` + fixture + `" "$work/mock_openai.py"`
				case strings.TrimSpace(block) == "finish":
					// Step 8 names the command in its text.
					if got := s.run("restore"); !strings.Contains(got, "restored in ") || !strings.Contains(got, " talon.config.yaml") {
						t.Fatalf("restore: %s", got)
					}
				}
				got := s.run(ports.Replace(block))
				if strings.Contains(got, "FAIL") {
					t.Fatalf("a printed command fails:\n%s\n%s", block, s.log.String())
				}
				if strings.Contains(block, "pricing.yaml") {
					priced = true
					raw, err := os.ReadFile(files[0])
					if err != nil {
						t.Fatal(err)
					}
					if n := strings.Count(string(raw), "\nllm:"); n != 1 || strings.Count(string(raw), "pricing_file:") != 1 {
						t.Fatalf("the edited configuration must have one llm block with one pricing_file:\n%s", raw)
					}
				}
			}
			if !priced || !strings.Contains(s.log.String(), "complete: 18 phases ok, 21 distinct records, 21 signatures valid") {
				t.Fatalf("the exercise is not complete:\n%s", s.log.String())
			}
			for i, now := range state() {
				if now != before[i] {
					t.Errorf("%s is not what it was before the walkthrough", files[i])
				}
			}
			if _, err := io.WriteString(in, "exit\n"); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			select {
			case <-done:
			case <-time.After(30 * time.Second):
				t.Fatal("the session did not end")
			}
			if again, err := p.headless(); err != nil {
				t.Fatalf("the quickstart does not run again: %v\n%s", err, again)
			}
		})
	}
}
