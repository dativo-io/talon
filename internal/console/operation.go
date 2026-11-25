package console

import (
	"context"

	"github.com/dativo-io/talon/internal/action"
	"github.com/dativo-io/talon/internal/evidence"
)

// operation builds the operation section of an action lifecycle record's
// evidence page (#577): the investigation of the operation the record
// belongs to, from its signed lifecycle records, and those records. The
// records are read in the record's own tenant by the operation reference
// (the record's correlation id), bounded like the approval page's list; a
// truncated read is a partial section whose lifecycle is never called
// verified. A store error is an unavailable section, never an empty one.
func (s *Service) operation(ctx context.Context, rec *evidence.Evidence) *OperationSection {
	if rec == nil || rec.ActionLifecycle == nil || rec.CorrelationID == "" {
		return nil
	}
	out := &OperationSection{}
	records, truncated, err := s.lifecycleRecords(ctx, rec.TenantID, rec.CorrelationID)
	if err != nil {
		out.Availability = unavailable(SourceEvidenceStore, err)
		out.Lifecycle = DecisionList{Records: []evidence.Index{}, Limit: maxLifecycleRecords, Availability: out.Availability}
		return out
	}
	out.Investigation = action.Investigate(records, s.cfg.Evidence.VerifyRecord, truncated, action.DiscloseOperational, s.now())
	verify := "talon audit verify --operation " + rec.ActionLifecycle.OperationID + " --tenant " + rec.TenantID
	if out.Investigation != nil {
		verify = out.Investigation.Evidence.Verify
	}
	out.Lifecycle = s.lifecycleList(records, truncated, verify)
	out.Availability = out.Lifecycle.Availability
	return out
}

// searchOperations resolves q as an exact caller-provided operation id in
// tenant (#577): for each operation with that id (one per use case), its
// newest lifecycle record, whose evidence page carries the operation's
// investigation. An installation that never established an operation has
// no action tables and answers nothing; an unreadable store is an error.
func (s *Service) searchOperations(ctx context.Context, tenant, q string, add func(*evidence.Evidence)) []string {
	reader, missing := s.actionReader(ctx)
	switch {
	case missing != nil && missing.State == StateEmpty:
		return nil
	case missing != nil:
		return []string{"operation id: " + missing.Error}
	}
	refs, err := reader.OperationRefs(ctx, tenant, q, maxSearchResults)
	if err != nil {
		return []string{"operation id: " + err.Error()}
	}
	var errs []string
	for _, ref := range refs {
		records, _, err := s.lifecycleRecords(ctx, tenant, ref)
		if err != nil {
			errs = append(errs, "operation id: "+err.Error())
			continue
		}
		if n := len(records); n > 0 {
			add(records[n-1])
		}
	}
	return errs
}
