package cmd

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/dativo-io/talon/internal/action"
	"github.com/dativo-io/talon/internal/evidence"
)

// renderInvestigation prints the investigation of one governed action
// operation (#577): one line per question, then the next step. It renders
// action.Investigate's projection only and never prints an argument value
// or a reviewer's free text.
func renderInvestigation(w io.Writer, inv *action.Investigation) {
	if inv == nil {
		return
	}
	fmt.Fprintf(w, "\n  %s\n\n", inv.Headline)
	line := func(label, value string) { fmt.Fprintf(w, "  %-12s %s\n", label, value) }
	line("Use case", fmt.Sprintf("%s · tenant %s · established %s", inv.UseCase, inv.Tenant, inv.EstablishedAt.UTC().Format(time.RFC3339)))
	line("Correlation", correlationText(inv.Correlation))
	line("Decision", decisionText(inv.Decision))
	line("Review", reviewText(inv.Review))
	line("Claim", claimText(inv.Claim))
	line("Dispatch", dispatchText(inv.Dispatch))
	dest := orNotRecorded(inv.Dispatch.Destination)
	if inv.Dispatch.IdempotencyKey != "" {
		dest += " · Idempotency-Key " + inv.Dispatch.IdempotencyKey
	}
	line("Destination", dest)
	line("Downstream", inv.Dispatch.Independent)
	line("Evidence", evidenceText(inv.Evidence))
	fmt.Fprintf(w, "\n  %-12s %s\n", "Next", inv.Next.Text)
	for _, c := range inv.Next.Commands {
		fmt.Fprintf(w, "  %-12s   %s\n", "", c)
	}
	fmt.Fprintln(w)
}

func correlationText(c action.InvestigationCorrelation) string {
	if c.SessionID == "" && c.CorrelationID == "" && c.Workload == "" {
		return "none supplied (no session, execution or correlation id was asserted when the operation was established)"
	}
	var parts []string
	if c.SessionID != "" {
		s := "session " + c.SessionID + " (" + strings.ReplaceAll(orNotRecorded(c.SessionSource), "_", "-")
		if c.Client != "" {
			s += ", client " + c.Client
		}
		parts = append(parts, s+")")
	} else {
		parts = append(parts, "session not supplied")
	}
	if c.CorrelationID != "" {
		parts = append(parts, "correlation id "+c.CorrelationID+" (client-asserted)")
	} else {
		parts = append(parts, "correlation id not supplied")
	}
	if c.Workload != "" {
		parts = append(parts, "workload "+c.Workload+" (verified)")
	}
	return strings.Join(parts, " · ")
}

func decisionText(d action.InvestigationDecision) string {
	s := d.Verdict
	switch {
	case d.RuleID != "":
		layer := "use-case"
		if d.RuleSource == action.PolicySourceCompany {
			layer = "company"
		}
		s += " by " + layer + " rule " + d.RuleID
	default:
		s += " · no rule matched"
	}
	if d.Reason != "" {
		s += " · " + d.Reason
	}
	return s
}

func reviewText(r action.InvestigationReview) string {
	if !r.Required {
		return "not required by the policy"
	}
	s := "required (" + strings.Join(r.ApproverGroups, " or ") + ")"
	if r.ApprovalID != "" {
		s += " · approval " + r.ApprovalID
	}
	switch r.Status {
	case "", action.ApprovalPending:
		s += " · pending"
		if r.ExpiresAt != nil {
			s += ", expires " + r.ExpiresAt.UTC().Format(time.RFC3339)
		}
	default:
		who := r.DecidedSubject
		if who == "" {
			who = r.DecidedBy
		}
		s += " · " + r.Status + " by " + who
		if r.DecidedSubject != "" && r.DecidedBy != "" && r.DecidedBy != r.DecidedSubject {
			s += " (principal " + r.DecidedBy + ")"
		}
		if r.DecidedGroup != "" {
			s += " in " + r.DecidedGroup
		}
		if r.DecidedAt != nil {
			s += " at " + r.DecidedAt.UTC().Format(time.RFC3339)
		}
		if r.ReasonRecorded {
			s += " · reason recorded (talon approvals show " + r.ApprovalID + ")"
		}
	}
	return s
}

func claimText(c action.InvestigationClaim) string {
	s := "not claimed"
	if a := c.LatestAttempt; a != nil {
		s = fmt.Sprintf("%d attempt(s) · latest #%d %s", c.Attempts, a.Ordinal, a.Status)
		if a.Armed {
			s += ", dispatch armed"
		} else {
			s += ", dispatch not armed"
		}
	}
	if c.LastRefusal != "" {
		s += " · last refusal " + c.LastRefusal
	}
	if c.Conflicts > 0 {
		s += fmt.Sprintf(" · %d request(s) with other arguments refused (operation_conflict)", c.Conflicts)
	}
	return s
}

func dispatchText(d action.InvestigationDispatch) string {
	switch d.State {
	case evidence.DispatchNotDispatched:
		s := "not dispatched: no request left Talon"
		if d.OutcomeCode != "" {
			s += " · outcome " + d.OutcomeCode
		}
		return s
	case evidence.DispatchDispatched:
		s := "dispatched · destination " + d.Downstream
		if d.HTTPStatus > 0 {
			s += fmt.Sprintf(" (HTTP %d)", d.HTTPStatus)
		}
		return s
	}
	s := "UNKNOWN"
	switch {
	case d.RequestWritten && !d.ResponseObserved:
		s += " · request written, no response observed"
	case d.ResponseObserved:
		s += fmt.Sprintf(" · answer outside the success contract (HTTP %d)", d.HTTPStatus)
	case d.EvidenceID == "":
		s += " · dispatch armed, no result recorded yet"
	}
	if d.OutcomeCode != "" {
		s += " · outcome " + d.OutcomeCode
	}
	return s
}

func evidenceText(e action.InvestigationEvidence) string {
	s := fmt.Sprintf("%d record(s) · %d signature(s) valid · lifecycle %s", e.Records, e.Verified, e.Lifecycle)
	if e.Truncated {
		s += " · more records exist than were read"
	}
	return s
}

func orNotRecorded(s string) string {
	if s == "" {
		return "not recorded"
	}
	return s
}

// renderActionLifecycle prints an action lifecycle record's own facts in
// `talon audit show`: the operation, the transition, Talon's decision as
// the canonical outcome reads it (an attempt whose result is unknown or
// failed is never a policy denial, whatever policy_decision.allowed says),
// and where the whole operation is read.
func renderActionLifecycle(w io.Writer, ev *evidence.Evidence) {
	l := ev.ActionLifecycle
	if l == nil {
		return
	}
	o := evidence.OutcomeOf(ev)
	fmt.Fprintln(w, "Action Gateway")
	fmt.Fprintf(w, "  Operation:   %s (ref %s) · transition %d %s\n", l.OperationID, l.OperationRef, l.Sequence, l.Event)
	rule := "no rule matched"
	if l.MatchedRuleID != "" {
		rule = "rule " + l.MatchedRuleID
		if l.MatchedRuleSource != "" {
			rule += " (" + l.MatchedRuleSource + ")"
		}
	}
	fmt.Fprintf(w, "  Action:      %s · verdict %s · %s\n", l.Action, l.Verdict, rule)
	fmt.Fprintf(w, "  Status:      operation %s\n", l.OperationStatus)
	fmt.Fprintf(w, "  Outcome:     decision %s · dispatch %s · destination %s (%s)\n", o.Decision, o.Dispatch, o.Downstream, o.Basis)
	if l.ApprovalID != "" {
		fmt.Fprintf(w, "  Review:      %s\n", recordReviewText(l))
	}
	if l.AttemptID != "" {
		fmt.Fprintf(w, "  Attempt:     %s\n", recordAttemptText(l))
	}
	if l.RefusalCode != "" {
		fmt.Fprintf(w, "  Refusal:     %s\n", l.RefusalCode)
	}
	if ev.SessionID != "" || l.ClientCorrelationID != "" {
		fmt.Fprintf(w, "  Correlation: session %s · correlation id %s\n", orNotRecorded(ev.SessionID), orNotRecorded(l.ClientCorrelationID))
	}
	fmt.Fprintf(w, "  Whole operation: talon audit verify --operation %s --tenant %s\n", l.OperationID, ev.TenantID)
}

// recordReviewText is a lifecycle record's approval and reviewer.
func recordReviewText(l *evidence.ActionLifecycle) string {
	s := "approval " + l.ApprovalID
	if l.ApprovalStatus != "" {
		s += " " + l.ApprovalStatus
	}
	if l.ReviewerPrincipal == "" {
		return s
	}
	s += " by " + l.ReviewerPrincipal
	if l.ReviewerSubject != "" {
		s += " (" + l.ReviewerSubject + ")"
	}
	if l.ReviewerGroup != "" {
		s += " in " + l.ReviewerGroup
	}
	return s
}

// recordAttemptText is a lifecycle record's attempt facts.
func recordAttemptText(l *evidence.ActionLifecycle) string {
	s := fmt.Sprintf("#%d %s", l.AttemptOrdinal, l.AttemptStatus)
	if l.ResultProvenance != "" {
		s += fmt.Sprintf(" · result %s · request written %t · response observed %t", l.ResultProvenance, l.RequestWritten, l.ResponseObserved)
	}
	if l.HTTPStatus > 0 {
		s += fmt.Sprintf(" · HTTP %d", l.HTTPStatus)
	}
	if l.IdempotencyKey != "" {
		s += " · Idempotency-Key " + l.IdempotencyKey
	}
	return s
}
