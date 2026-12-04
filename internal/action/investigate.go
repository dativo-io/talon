package action

import (
	"fmt"
	"strings"
	"time"

	"github.com/dativo-io/talon/internal/evidence"
)

// Investigation is one governed action operation as an operator reads it
// when the action failed or was denied (#577): which AI use case and which
// session or external execution, which rule decided, who reviewed it,
// whether it was claimed and dispatched, what the destination answered,
// whether the signed records verify, and what to do next.
//
// It is a pure reading of the operation's signed lifecycle records and of
// the verifier's finding over them (what `talon audit verify --operation`
// already holds), never of mutable state. Each question is worded once
// here, in Lines, and `talon audit verify --operation` and the Operations
// Console print the same text. Nothing here decides, retries, closes or
// reconciles anything, and it adds no state: Outcome is a reading of the
// recorded operation status, approval status and attempt facts.
type Investigation struct {
	OperationID string `json:"operation_id"`
	Tenant      string `json:"tenant"`
	UseCase     string `json:"use_case"`
	Action      string `json:"action"`
	// Outcome is the one reading of the records; "" when only part of the
	// records was read, which supports no reading at all.
	Outcome  string `json:"outcome,omitempty"`
	Headline string `json:"headline"`
	// Lines answer one question each, in order.
	Lines []InvestigationLine `json:"lines,omitempty"`
	Next  InvestigationNext   `json:"next"`
	// Verify is the command that reads and verifies every record of the
	// operation, selected by tenant and use case.
	Verify string `json:"verify"`
}

// InvestigationLine is one question and its answer. Link names what the
// line's subject opens on a surface that links: "use_case", "session"
// (Target is the session id) or "approval" (Target is the approval id).
type InvestigationLine struct {
	Label  string `json:"label"`
	Text   string `json:"text"`
	Link   string `json:"link,omitempty"`
	Target string `json:"target,omitempty"`
}

// InvestigationNext is the one thing to do next: a fixed mapping from the
// reading to a sentence and, where one exists, complete commands.
type InvestigationNext struct {
	Text     string   `json:"text"`
	Commands []string `json:"commands,omitempty"`
}

// Readings of an investigated operation (Investigation.Outcome). Only
// outcomeDenied is a Talon policy denial; outcomeUnknown is never a denial
// and never a failure.
const (
	outcomeDenied              = "denied"                // a policy rule denied it at establishment; nothing dispatched
	outcomeAwaitingApproval    = "awaiting_approval"     // a reviewer has not decided; nothing dispatched
	outcomeApprovalExpired     = "approval_expired"      // the approval lifetime ended before a decision; nothing dispatched
	outcomeRejected            = "rejected"              // a reviewer rejected it; nothing dispatched
	outcomeInvalidated         = "invalidated"           // policy or definition changed before a decision; nothing dispatched
	outcomeApprovedUnclaimed   = "approved_unclaimed"    // approved; the application has not claimed it
	outcomeAuthorizedUnclaimed = "authorized_unclaimed"  // allowed; the application has not claimed it
	outcomeInProgress          = "in_progress"           // claimed; no result recorded yet
	outcomeSucceeded           = "succeeded"             // dispatched; the destination answered within the success contract
	outcomeFailed              = "failed_not_dispatched" // the request never left Talon; an explicit new claim may retry it
	outcomeUnknown             = "unknown"               // dispatched or possibly dispatched; no trustworthy result
	outcomeUnverified          = "unverified"            // the signed lifecycle does not verify: no reading is offered
)

// VerifyCommand is the command that reads and verifies one operation's
// whole lifecycle: an operation id is unique per tenant and use case.
func VerifyCommand(tenant, useCase, operationID string) string {
	return "talon audit verify --operation " + operationID + " --tenant " + tenant + " --agent " + useCase
}

// facts are what the records say, one question at a time.
type facts struct {
	status, useCase, tenant                    string
	establishedAt                              time.Time
	sessionID, sessionSource, client           string
	correlationID, workload                    string
	verdict, ruleID, ruleSource, reason        string
	reviewRequired, reasonRecorded             bool
	approvalID, reviewStatus                   string
	groups                                     []string
	expiresAt, decidedAt                       *time.Time
	decidedBy, subject, reviewerGroup          string
	attempts, latestOrdinal, conflicts         int
	latestStatus, lastRefusal                  string
	armed, completed, requestWritten, answered bool
	dispatch, downstream, outcomeCode          string
	httpStatus                                 int
	destination, idempotencyKey                string
	records                                    int
	lifecycle                                  string
	details                                    []string
}

// Investigate reads one operation's lifecycle records (any order; records
// of other operations are ignored) with the verifier's finding over the
// same records. truncated says the caller read only part of the records:
// then no outcome, dispatch statement or lifecycle verdict is offered, only
// that more records exist and the command that reads all of them (the part
// read can miss the newest records, or even the establishing one). The
// disclosure decides the destination: the console's operational disclosure
// keeps its method, scheme and host. nil when no lifecycle record is given.
func Investigate(records []*evidence.Evidence, f Finding, truncated bool, disclosure Disclosure, now time.Time) *Investigation {
	chain := lifecycleChain(records)
	if len(chain) == 0 {
		return nil
	}
	first := chain[0]
	inv := &Investigation{
		OperationID: first.ActionLifecycle.OperationID, Tenant: first.TenantID, UseCase: first.AgentID, Action: first.ActionLifecycle.Action,
		Verify: VerifyCommand(first.TenantID, first.AgentID, first.ActionLifecycle.OperationID),
	}
	if truncated {
		inv.Headline = fmt.Sprintf("More signed records exist than the %d read here: no outcome is stated from part of them", len(chain))
		inv.Next = InvestigationNext{Text: "Read and verify the whole operation with the command below.", Commands: []string{inv.Verify}}
		return inv
	}
	fs := fold(chain, disclosure)
	fs.lifecycle, fs.details = f.Verdict, f.Details
	read(inv, &fs, now)
	inv.Lines = fs.lines()
	return inv
}

// fold reads the facts from a lifecycle chain ordered by sequence.
//
//nolint:gocyclo // one case per lifecycle event
func fold(chain []*evidence.Evidence, disclosure Disclosure) facts {
	first, last := chain[0], chain[len(chain)-1]
	fl := first.ActionLifecycle
	fs := facts{
		status: last.ActionLifecycle.OperationStatus, useCase: first.AgentID, tenant: first.TenantID, establishedAt: first.Timestamp,
		verdict: fl.Verdict, ruleID: fl.MatchedRuleID, ruleSource: fl.MatchedRuleSource, reviewRequired: fl.Verdict == VerdictRequireApproval,
		dispatch: evidence.DispatchNotDispatched, downstream: evidence.DownstreamNone, records: len(chain),
		destination: disclosedDestination(strings.TrimPrefix(fl.DestinationID, "http:"), disclosure),
	}
	if fl.Event == evidence.ActionEventOperationEstablished {
		fs.reason = strings.Join(first.PolicyDecision.Reasons, "; ")
	}
	if fs.ruleSource == "" {
		fs.ruleSource = RuleSource(fl.MatchedRuleID)
	}
	for _, r := range chain {
		fs.correlate(r)
		l := r.ActionLifecycle
		switch l.Event {
		case evidence.ActionEventApprovalRequested:
			fs.approvalID, fs.groups, fs.reviewStatus, fs.expiresAt = l.ApprovalID, l.ApproverGroups, ApprovalPending, parseRecordTime(l.ApprovalExpires)
		case evidence.ActionEventApprovalDecided:
			at := r.Timestamp
			fs.approvalID, fs.reviewStatus, fs.decidedAt = l.ApprovalID, l.ApprovalStatus, &at
			fs.decidedBy, fs.subject, fs.reviewerGroup, fs.reasonRecorded = l.ReviewerPrincipal, l.ReviewerSubject, l.ReviewerGroup, l.DecisionReason != ""
			if len(fs.groups) == 0 {
				fs.groups = l.ApproverGroups
			}
		case evidence.ActionEventAttemptClaimed:
			fs.attempts++
			fs.latestOrdinal, fs.latestStatus, fs.armed, fs.completed = l.AttemptOrdinal, l.AttemptStatus, false, false
			fs.dispatch, fs.downstream, fs.idempotencyKey = evidence.DispatchNotDispatched, evidence.DownstreamNone, l.IdempotencyKey
		case evidence.ActionEventAttemptArmed:
			if l.AttemptOrdinal == fs.latestOrdinal {
				// Armed and not completed: a dispatch may be occurring.
				fs.armed, fs.dispatch, fs.downstream = true, evidence.DispatchUnknown, evidence.DownstreamUnknown
			}
		case evidence.ActionEventAttemptCompleted:
			o := evidence.OutcomeOf(r)
			fs.latestStatus, fs.armed, fs.completed = l.AttemptStatus, fs.armed || l.DispatchArmed, true
			fs.dispatch, fs.downstream, fs.requestWritten, fs.answered = o.Dispatch, o.Downstream, l.RequestWritten, l.ResponseObserved
			fs.httpStatus, fs.outcomeCode, fs.idempotencyKey = l.HTTPStatus, l.OutcomeCode, l.IdempotencyKey
		case evidence.ActionEventAuthorizationRefused:
			fs.lastRefusal = l.RefusalCode
		case evidence.ActionEventOperationConflict:
			fs.conflicts++
		}
	}
	return fs
}

// correlate keeps the first session, client, correlation and workload facts
// the records carry (they are the establishing call's attribution).
func (fs *facts) correlate(r *evidence.Evidence) {
	verified := r.WorkloadIdentity != nil && r.WorkloadIdentity.Status == evidence.WorkloadIdentityVerified
	if fs.sessionID == "" && r.SessionID != "" {
		fs.sessionID, fs.sessionSource = r.SessionID, "client-asserted"
		if verified {
			fs.sessionSource = "verified workload session"
		}
	}
	if fs.client == "" && r.Orchestration != nil {
		fs.client = r.Orchestration.Client
	}
	if fs.correlationID == "" {
		fs.correlationID = r.ActionLifecycle.ClientCorrelationID
	}
	if fs.workload == "" && verified {
		fs.workload = r.WorkloadIdentity.Runtime
		if r.Enforcement != nil && r.Enforcement.Runtime != nil && r.Enforcement.Runtime.Reference != "" {
			fs.workload += " " + r.Enforcement.Runtime.Reference
		}
	}
}

func parseRecordTime(s string) *time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return nil
	}
	t = t.UTC()
	return &t
}

func orNone(s string) string {
	if s == "" {
		return "(none recorded)"
	}
	return s
}

// read sets Outcome, Headline and Next from the recorded facts.
//
//nolint:gocyclo // a fixed mapping from recorded facts to one reading
func read(inv *Investigation, fs *facts, now time.Time) {
	rule, reviewer, groups := fs.rule(), fs.reviewer(), strings.Join(fs.groups, " or ")
	switch {
	case fs.lifecycle == LifecycleInvalid:
		inv.Outcome = outcomeUnverified
		inv.Headline = "The signed lifecycle does not verify: its facts cannot be relied on"
		inv.Next = InvestigationNext{Text: "Do not act on these records: at least one changed after signing or the lifecycle is impossible. Verify it and treat the operation as unexplained.", Commands: []string{inv.Verify}}
	case fs.status == OpDenied:
		inv.Outcome = outcomeDenied
		inv.Headline = "Denied before dispatch by " + rule
		where := "the use case's agent file (applied at the next reload)"
		if fs.ruleSource == PolicySourceCompany {
			where = "the company policy in talon.config.yaml (applied at restart; a use case cannot weaken it)"
		}
		inv.Next = InvestigationNext{Text: "Nothing was sent to the destination. If the action should be allowed, change " + rule + " in " + where + ", then send a new operation: this operation keeps its denial.", Commands: []string{"talon agents show " + inv.UseCase + " --effective"}}
	case fs.status == OpAwaitingApproval && fs.expiresAt != nil && lifetimeElapsed(*fs.expiresAt, now):
		inv.Outcome = outcomeApprovalExpired
		inv.Headline = "Approval lifetime ended before a decision — not dispatched"
		inv.Next = InvestigationNext{Text: "Nothing was sent, and the approval can no longer be decided (the store closes it when the decision path next reads it). If the action is still wanted, send a new operation with a new operation_id."}
	case fs.status == OpAwaitingApproval:
		inv.Outcome = outcomeAwaitingApproval
		inv.Headline = "Waiting for a reviewer of " + groups + " — not dispatched"
		inv.Next = InvestigationNext{Text: "Nothing is sent until a reviewer of " + groups + " approves and the application then claims the operation. A reviewer reads the exact arguments and decides with their own approver credential."}
		if fs.approvalID != "" {
			inv.Next.Commands = []string{"talon approvals show " + fs.approvalID}
		}
	case fs.status == OpCancelled && fs.reviewStatus == ApprovalRejected:
		inv.Outcome = outcomeRejected
		inv.Headline = "Rejected by " + reviewer + " — not dispatched"
		inv.Next = InvestigationNext{Text: "Closed: the reviewer rejected it and nothing was sent. A changed request needs a new operation_id."}
		if fs.reasonRecorded && fs.approvalID != "" {
			inv.Next.Text += " The reviewer's reason is with the approval."
			inv.Next.Commands = []string{"talon approvals show " + fs.approvalID}
		}
	case fs.status == OpCancelled && fs.reviewStatus == ApprovalExpired:
		inv.Outcome = outcomeApprovalExpired
		inv.Headline = "Approval expired before a decision — not dispatched"
		inv.Next = InvestigationNext{Text: "Closed: the approval lifetime ended and nothing was sent. If the action is still wanted, send a new operation with a new operation_id."}
	case fs.status == OpCancelled:
		inv.Outcome = outcomeInvalidated
		inv.Headline = "Approval invalidated by a policy or action-definition change — not dispatched"
		inv.Next = InvestigationNext{Text: "Closed: what the approval was bound to changed before a decision, and nothing was sent. Send a new operation under the current policy."}
	case fs.status == OpAuthorized:
		inv.Outcome = outcomeAuthorizedUnclaimed
		inv.Headline = "Allowed — not claimed, not dispatched"
		if fs.reviewStatus == ApprovalApproved {
			inv.Outcome = outcomeApprovedUnclaimed
			inv.Headline = "Approved by " + reviewer + " — not claimed, not dispatched"
		}
		text := "Talon dispatches only when the application claims the operation (POST /v1/action-operations/" + inv.OperationID + "/attempts); a claim re-checks the policy and the binding first. Check the application or workflow that requested it."
		if fs.lastRefusal != "" {
			text = "The last claim was refused (" + fs.lastRefusal + "): " + refusalMeaning(fs.lastRefusal) + " " + text
		}
		inv.Next = InvestigationNext{Text: text}
	case fs.status == OpExecuting:
		inv.Outcome = outcomeInProgress
		inv.Headline = "Claimed — no result recorded yet"
		inv.Next = InvestigationNext{Text: "A claim is in progress. If the Talon process stopped during it, its next start records the attempt (unknown once dispatch was armed); look again then.", Commands: []string{inv.Verify}}
	case fs.status == OpSucceeded:
		inv.Outcome = outcomeSucceeded
		inv.Headline = "Dispatched — the destination answered " + httpStatus(fs.httpStatus) + " within the action's success contract"
		inv.Next = InvestigationNext{Text: "Nothing to do in Talon: it dispatched once and observed a success answer. What the destination did beyond that answer is the destination's record."}
	case fs.status == OpFailed:
		inv.Outcome = outcomeFailed
		inv.Headline = "Failed before dispatch — the request never left Talon (" + orNone(fs.outcomeCode) + ")"
		inv.Next = InvestigationNext{Text: "Nothing reached the destination. Fix the cause (for example the destination was unreachable), then claim the same operation again: Talon re-checks the policy and dispatches at most once, with the same Idempotency-Key."}
	case fs.status == OpUnknown:
		inv.Outcome = outcomeUnknown
		inv.Headline = "Outcome UNKNOWN — the request may have reached the destination (" + orNone(fs.outcomeCode) + ")"
		inv.Next = InvestigationNext{Text: "Reconcile downstream: Talon holds no trustworthy result and will not retry. Look the effect up in the destination (" + orNone(fs.destination) + ") by Idempotency-Key " + orNone(fs.idempotencyKey) + ". If it exists, nothing more is needed; if it does not, send a new operation with a new operation_id."}
	default:
		inv.Outcome = fs.status
		inv.Headline = "Operation status " + fs.status
		inv.Next = InvestigationNext{Text: "This status has no reading here; the signed records are the facts.", Commands: []string{inv.Verify}}
	}
}

// lines words each question once, for every surface.
func (fs *facts) lines() []InvestigationLine {
	dest := orNone(fs.destination)
	if fs.idempotencyKey != "" {
		dest += " · Idempotency-Key " + fs.idempotencyKey
	}
	out := []InvestigationLine{
		{Label: "Use case", Text: fs.useCase + " · tenant " + fs.tenant + " · established " + fs.establishedAt.UTC().Format(time.RFC3339), Link: "use_case"},
		{Label: "Correlation", Text: fs.correlation()},
		{Label: "Decision", Text: fs.decision()},
		{Label: "Review", Text: fs.review()},
		{Label: "Claim", Text: fs.claim()},
		{Label: "Dispatch", Text: fs.dispatchText()},
		{Label: "Destination", Text: dest},
		{Label: "Downstream", Text: fs.independent()},
		{Label: "Evidence", Text: fs.evidence()},
	}
	if fs.sessionID != "" {
		out[1].Link, out[1].Target = "session", fs.sessionID
	}
	if fs.approvalID != "" {
		out[3].Link, out[3].Target = "approval", fs.approvalID
	}
	return out
}

func (fs *facts) correlation() string {
	if fs.sessionID == "" && fs.correlationID == "" && fs.workload == "" {
		return "none supplied (no session, execution or correlation id was asserted when the operation was established)"
	}
	parts := []string{"session not supplied", "correlation id not supplied"}
	if fs.sessionID != "" {
		parts[0] = "session " + fs.sessionID + " (" + fs.sessionSource
		if fs.client != "" {
			parts[0] += ", client " + fs.client
		}
		parts[0] += ")"
	}
	if fs.correlationID != "" {
		parts[1] = "correlation id " + fs.correlationID + " (client-asserted)"
	}
	if fs.workload != "" {
		parts = append(parts, "workload "+fs.workload+" (verified)")
	}
	return strings.Join(parts, " · ")
}

func (fs *facts) rule() string {
	if fs.ruleID == "" {
		return "the effective action policy (no rule recorded)"
	}
	layer := "use-case"
	if fs.ruleSource == PolicySourceCompany {
		layer = "company"
	}
	return layer + " rule " + strings.TrimPrefix(strings.TrimPrefix(fs.ruleID, "company:"), "use_case:")
}

func (fs *facts) decision() string {
	s := fs.verdict + " · no rule matched"
	if fs.ruleID != "" {
		s = fs.verdict + " by " + fs.rule()
	}
	if fs.reason != "" {
		s += " · " + fs.reason
	}
	return s
}

func (fs *facts) reviewer() string {
	who := fs.subject
	if who == "" {
		who = fs.decidedBy
	}
	if who == "" {
		return "a reviewer"
	}
	if fs.reviewerGroup != "" {
		who += " (" + fs.reviewerGroup + ")"
	}
	return who
}

func (fs *facts) review() string {
	if !fs.reviewRequired {
		return "not required by the policy"
	}
	s := "required (" + strings.Join(fs.groups, " or ") + ")"
	if fs.reviewStatus == "" || fs.reviewStatus == ApprovalPending {
		s += " · pending"
		if fs.expiresAt != nil {
			s += ", expires " + fs.expiresAt.Format(time.RFC3339)
		}
		return s
	}
	s += " · " + fs.reviewStatus + " by " + fs.reviewer()
	if fs.subject != "" && fs.decidedBy != "" && fs.decidedBy != fs.subject {
		s += ", principal " + fs.decidedBy
	}
	if fs.decidedAt != nil {
		s += " at " + fs.decidedAt.UTC().Format(time.RFC3339)
	}
	if fs.reasonRecorded {
		s += " · a reason was recorded (talon approvals show " + fs.approvalID + ")"
	}
	return s
}

func (fs *facts) claim() string {
	s := "not claimed"
	if fs.attempts > 0 {
		armed := "not armed"
		if fs.armed {
			armed = "armed"
		}
		s = fmt.Sprintf("%d attempt(s) · latest #%d %s, dispatch %s", fs.attempts, fs.latestOrdinal, fs.latestStatus, armed)
	}
	if fs.lastRefusal != "" {
		s += " · last refusal " + fs.lastRefusal
	}
	if fs.conflicts > 0 {
		s += fmt.Sprintf(" · %d request(s) with other arguments refused (operation_conflict)", fs.conflicts)
	}
	return s
}

func (fs *facts) dispatchText() string {
	switch fs.dispatch {
	case evidence.DispatchNotDispatched:
		s := "not dispatched: no request left Talon"
		if fs.outcomeCode != "" {
			s += " · outcome " + fs.outcomeCode
		}
		return s
	case evidence.DispatchDispatched:
		return "dispatched · destination " + fs.downstream + " (" + httpStatus(fs.httpStatus) + ")"
	}
	s := "UNKNOWN"
	switch {
	case fs.requestWritten && !fs.answered:
		s += " · request written, no response observed"
	case fs.answered:
		s += " · answer outside the success contract (" + httpStatus(fs.httpStatus) + ")"
	case !fs.completed:
		s += " · dispatch armed, no result recorded yet"
	}
	if fs.outcomeCode != "" {
		s += " · outcome " + fs.outcomeCode
	}
	return s
}

// independent says what Talon did not observe and only the destination can
// establish.
func (fs *facts) independent() string {
	switch fs.dispatch {
	case evidence.DispatchNotDispatched:
		return "nothing to check: Talon recorded that no request left it"
	case evidence.DispatchUnknown:
		return "only the destination can say whether the effect exists: look it up there by Idempotency-Key " + orNone(fs.idempotencyKey)
	}
	return "Talon observed the destination's answer, not the business effect behind it: the destination's own record (Idempotency-Key " + orNone(fs.idempotencyKey) + ") is the independent observation"
}

// evidence words the verifier's finding. A valid or incomplete lifecycle
// implies that every signature verified: VerifyLifecycle fails on any.
func (fs *facts) evidence() string {
	switch fs.lifecycle {
	case LifecycleValid:
		return fmt.Sprintf("%d signed record(s): every signature and the lifecycle verify", fs.records)
	case LifecycleIncomplete:
		return fmt.Sprintf("%d signed record(s): every signature verifies; the lifecycle is incomplete (no violation, not terminal)", fs.records)
	}
	return fmt.Sprintf("%d signed record(s): the lifecycle does NOT verify: %s", fs.records, strings.Join(fs.details, "; "))
}

func httpStatus(s int) string {
	if s == 0 {
		return "no status recorded"
	}
	return fmt.Sprintf("HTTP %d", s)
}

// refusalMeaning words the claim refusals an operator meets.
func refusalMeaning(code string) string {
	switch code {
	case CodePolicyDenied:
		return "the current policy denies these arguments, so the earlier authorization cannot be used; a new operation is needed."
	case CodeApprovalRequired:
		return "the current policy requires an approval this operation does not hold."
	case CodeApprovalBindingStale:
		return "the policy or action definition changed since the authorization; a new operation is needed."
	case CodeApprovalExpired:
		return "the approval expired before the first attempt; a new operation is needed."
	case CodePayloadUnavailable:
		return "the sealed arguments cannot be opened (vault key changed or record damaged); nothing can be dispatched."
	case CodeApprovalNotAuthorized:
		return "a reviewer without authority for this approval tried to decide it; the operation is unchanged."
	}
	return "see the refusal record."
}
