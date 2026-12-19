package agent

import (
	"context"
	"errors"
	"fmt"

	"github.com/dativo-io/talon/internal/classifier"
	talonctx "github.com/dativo-io/talon/internal/context"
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
}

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
	}
	return rm, nil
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
