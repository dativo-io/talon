//go:build e2e

package e2e

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

// onboardingPhasePrefix marks a timed onboarding step of a passing journey in
// the test log; scripts/onboarding-acceptance.sh collects these lines into
// its summary (#575: adoption is measured where it is accepted, not by a
// separate benchmark).
const onboardingPhasePrefix = "onboarding-phase:"

// onboardingPhaseFailedPrefix marks the one line a failed journey prints
// instead of its phases: the last completed phase, the phase that failed and
// the time from the start of the journey to the failure. The acceptance
// script lists these lines in a block of their own, each with the failure's
// first line, so a failed journey's timing never mixes into the summary of
// the passing ones.
const onboardingPhaseFailedPrefix = "onboarding-phase-failed:"

// onboardingPhases records how long each customer-visible step of the
// onboarding journey takes on the binary under test. Only the step itself is
// timed, never the assertions around it, and a timing never fails a test:
// correctness assertions do. A passing test prints its phases; a failed one
// prints only where and when it failed, since its phase timings measure an
// incomplete journey.
type onboardingPhases struct {
	t       *testing.T
	journey string
	started time.Time
	order   []string
	took    map[string]time.Duration
	notes   map[string]string

	// mu guards what the failure watcher reads from its own goroutine.
	mu      sync.Mutex
	running string   // the step whose action is executing; "" between steps
	done    []string // the steps whose actions returned, in order
	failure string   // the failed-journey line, once the failure is seen

	stop, stopped chan struct{}
}

func newOnboardingPhases(t *testing.T, journey string) *onboardingPhases {
	t.Helper()
	p := &onboardingPhases{
		t: t, journey: journey, started: time.Now(),
		took: map[string]time.Duration{}, notes: map[string]string{},
		stop: make(chan struct{}), stopped: make(chan struct{}),
	}
	go p.watch()
	t.Cleanup(p.print)
	return p
}

// step runs fn and adds its duration to the named phase; a phase may be
// split around assertions. When fn ends the test (t.Fatal), the step stays
// the running one: that is the phase that failed.
func (p *onboardingPhases) step(name string, fn func()) {
	p.t.Helper()
	p.mu.Lock()
	p.running = name
	p.mu.Unlock()
	start := time.Now()
	fn()
	took := time.Since(start)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.running = ""
	p.done = append(p.done, name)
	if _, seen := p.took[name]; !seen {
		p.order = append(p.order, name)
	}
	p.took[name] += took
}

// note qualifies a phase's timing, e.g. with a setting that shapes it.
func (p *onboardingPhases) note(name, note string) { p.notes[name] = note }

// watch notes the failure as soon as the test is seen failed. It runs beside
// the test because t.Fatal ends the test function at once and its deferred
// teardown, such as a graceful server stop of up to 10s, runs before any
// cleanup: read at cleanup, the time to failure would include that teardown.
func (p *onboardingPhases) watch() {
	defer close(p.stopped)
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-p.stop:
			return
		case <-tick.C:
			if p.t.Failed() {
				p.noteFailure()
				return
			}
		}
	}
}

// noteFailure composes the failed-journey line once: the last completed
// phase, the phase that failed (the step that was running, or the checks
// after the last completed step) and the time since the journey started.
func (p *onboardingPhases) noteFailure() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.failure != "" {
		return
	}
	last := "none"
	for i := len(p.done) - 1; i >= 0; i-- {
		// A phase split around assertions is not completed while it runs again.
		if p.done[i] != p.running {
			last = p.done[i]
			break
		}
	}
	failed := p.running
	switch {
	case failed != "":
	case len(p.done) > 0:
		failed = "a check after " + p.done[len(p.done)-1]
	default:
		failed = "before the first step"
	}
	p.failure = fmt.Sprintf("%s %s | last completed: %s | failed: %s | %.2fs to failure",
		onboardingPhaseFailedPrefix, p.journey, last, failed, time.Since(p.started).Seconds())
}

func (p *onboardingPhases) print() {
	close(p.stop)
	<-p.stopped
	if p.t.Failed() {
		p.noteFailure() // the failure came after the watcher's last look
		p.t.Log(p.failure)
		return
	}
	for _, name := range p.order {
		line := fmt.Sprintf("%s %s | %s | %.2fs", onboardingPhasePrefix, p.journey, name, p.took[name].Seconds())
		if n := p.notes[name]; n != "" {
			line += " | " + n
		}
		p.t.Log(line)
	}
}
