package agent

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/dativo-io/talon/internal/classifier"
	talonctx "github.com/dativo-io/talon/internal/context"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/policy"
)

// runMounts is the shared context of one native run, loaded, scanned and
// classified once, before any decision of the run: the PII gate, the
// policy decision, the cost estimate, hooks, plan review and routing all
// see the mounts' tier and PII.
type runMounts struct {
	shared   *talonctx.SharedContext
	scans    []mountScan // same order as shared.Mounts
	tier     int
	piiNames []string
	// private holds the texts scrubPrivate removes from stored copies:
	// each <private> section and each of its lines long enough to be
	// specific, longest first.
	private []string
}

// minPrivateLine is the shortest line of a <private> section that is
// scrubbed on its own; shorter lines (a word, a label) would also match
// ordinary text.
const minPrivateLine = 8

// privateScrubbed replaces private mount text in stored copies.
const privateScrubbed = "[private]"

type mountScan struct {
	tier     int
	piiNames []string
}

// loadRunMounts reads and scans the policy's context mounts. It returns
// nil without error when the policy mounts nothing. Any mount that cannot
// be read or scanned is an error: the run must not proceed without
// context it was configured with, and must not send text it could not
// classify.
func loadRunMounts(ctx context.Context, pol *policy.Policy, baseDir string, cls classifier.Facade) (*runMounts, error) {
	if pol.Context == nil || len(pol.Context.SharedMounts) == 0 {
		return nil, nil
	}
	sc, err := talonctx.LoadSharedContext(pol, baseDir)
	if err != nil {
		return nil, err
	}
	if len(sc.Mounts) == 0 {
		return nil, nil
	}
	rm := &runMounts{shared: sc, scans: make([]mountScan, len(sc.Mounts))}
	for i, m := range sc.Mounts {
		class, scanErr := cls.Analyze(classifier.WithPIIDirection(ctx, classifier.PIIDirectionRequest), m.RawContent)
		if scanErr != nil {
			return nil, &talonctx.MountError{Name: m.Name, Err: fmt.Errorf("PII scan: %w", scanErr)}
		}
		s := mountScan{tier: m.Classification, piiNames: entityNames(class.Entities)}
		if class.Tier > s.tier {
			s.tier = class.Tier
		}
		rm.scans[i] = s
		if s.tier > rm.tier {
			rm.tier = s.tier
		}
		rm.piiNames = mergePIIEntityNames(rm.piiNames, s.piiNames)
		for _, sec := range m.PrivateSections {
			rm.addPrivate(strings.TrimSpace(sec), 1)
			for _, line := range strings.Split(sec, "\n") {
				rm.addPrivate(strings.TrimSpace(line), minPrivateLine)
			}
		}
	}
	sort.SliceStable(rm.private, func(i, j int) bool { return len(rm.private[i]) > len(rm.private[j]) })
	return rm, nil
}

func (m *runMounts) addPrivate(text string, minLen int) {
	if len(text) < minLen {
		return
	}
	for _, p := range m.private {
		if p == text {
			return
		}
	}
	m.private = append(m.private, text)
}

// hasPrivate reports whether any mount of the run has a <private> section.
func (m *runMounts) hasPrivate() bool {
	if m == nil {
		return false
	}
	for _, mt := range m.shared.Mounts {
		if mt.PrivateStripped > 0 {
			return true
		}
	}
	return false
}

// scrubPrivate removes the run's private mount text from text Talon is
// about to store (a step summary, an error, a memory observation): the
// model or a provider error may repeat it. Exact matches only; the
// caller's response is never passed through here.
func (m *runMounts) scrubPrivate(s string) string {
	if m == nil || s == "" {
		return s
	}
	for _, p := range m.private {
		s = strings.ReplaceAll(s, p, privateScrubbed)
	}
	return s
}

// evidence is the context_mounts section of the run's records.
func (m *runMounts) evidence() []evidence.ContextMount {
	if m == nil {
		return nil
	}
	out := make([]evidence.ContextMount, len(m.shared.Mounts))
	for i, mt := range m.shared.Mounts {
		out[i] = evidence.ContextMount{
			Name:            mt.Name,
			Tier:            m.scans[i].tier,
			PIITypes:        mergePIIEntityNames(nil, m.scans[i].piiNames),
			PrivateSections: mt.PrivateStripped,
		}
	}
	return out
}

// unavailableMountEvidence names the mount that refused the run.
func unavailableMountEvidence(err error) []evidence.ContextMount {
	var mErr *talonctx.MountError
	if !errors.As(err, &mErr) {
		return nil
	}
	return []evidence.ContextMount{{Name: mErr.Name, Unavailable: true}}
}

// mountDenyReason is the caller-facing reason of a run refused for a mount;
// the evidence record and the log carry the full error.
func mountDenyReason(err error) string {
	var mErr *talonctx.MountError
	if errors.As(err, &mErr) {
		return fmt.Sprintf("context_mount_unavailable: mount %q could not be read or scanned", mErr.Name)
	}
	return "context_mount_unavailable"
}
