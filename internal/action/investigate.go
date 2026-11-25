package action

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/dativo-io/talon/internal/evidence"
)

// Investigation is one governed action operation as an operator reads it
// when the action failed or was denied (#577): which AI use case and which
// session or external execution, which rule decided, who reviewed it,
// whether it was claimed and dispatched, what the destination answered,
// whether the signed records verify, and what to do next. Each question has
// its own field; none stands for another.
//
// It is a pure reading of the operation's signed lifecycle records (the
// records `talon audit verify --operation` verifies), never of mutable
// state: `talon audit verify --operation` and the Operations Console render
// the same projection. Nothing here decides, retries, closes or reconciles
// anything, and it adds no state: Outcome is a reading of the recorded
// operation status, approval status and attempt facts.
type Investigation struct {
	OperationID   string    `json:"operation_id"`
	OperationRef  string    `json:"operation_ref"`
	Tenant        string    `json:"tenant"`
	UseCase       string    `json:"use_case"`
	Action        string    `json:"action"`
	EstablishedAt time.Time `json:"established_at"`
	// Status is the operation status the newest record states.
	Status string `json:"status"`
	// Outcome is the one reading of the records (Investigation* constants);
	// Headline says it in one sentence.
	Outcome     string                   `json:"outcome"`
	Headline    string                   `json:"headline"`
	Correlation InvestigationCorrelation `json:"correlation"`
	Decision    InvestigationDecision    `json:"decision"`
	Review      InvestigationReview      `json:"review"`
	Claim       InvestigationClaim       `json:"claim"`
	Dispatch    InvestigationDispatch    `json:"dispatch"`
	Evidence    InvestigationEvidence    `json:"evidence"`
	Next        InvestigationNext        `json:"next"`
}

// Outcomes of an investigated operation. Only denied is a Talon policy
// denial; unknown is never a denial and never a failure.
const (
	InvestigationDenied              = "denied"                // a policy rule denied it at establishment; nothing dispatched
	InvestigationAwaitingApproval    = "awaiting_approval"     // a reviewer has not decided; nothing dispatched
	InvestigationApprovalExpired     = "approval_expired"      // the approval lifetime ended before a decision; nothing dispatched
	InvestigationRejected            = "rejected"              // a reviewer rejected it; nothing dispatched
	InvestigationInvalidated         = "invalidated"           // policy or definition changed before a decision; nothing dispatched
	InvestigationApprovedUnclaimed   = "approved_unclaimed"    // approved; the application has not claimed it
	InvestigationAuthorizedUnclaimed = "authorized_unclaimed"  // allowed; the application has not claimed it
	InvestigationInProgress          = "in_progress"           // claimed; no result recorded yet
	InvestigationSucceeded           = "succeeded"             // dispatched; the destination answered within the success contract
	InvestigationFailed              = "failed_not_dispatched" // the request never left Talon; an explicit new claim may retry it
	InvestigationUnknown             = "unknown"               // dispatched or possibly dispatched; no trustworthy result
	InvestigationUnverified          = "unverified"            // the signed lifecycle does not verify: no reading is offered
)

// InvestigationCorrelation joins the operation to the session or external
// execution it came from. Empty fields were not supplied.
type InvestigationCorrelation struct {
	// SessionID is the session the records are grouped under: the client's
	// asserted session (for example an n8n execution) or the session a
	// verified workload carried.
	SessionID string `json:"session_id,omitempty"`
	// SessionSource is client_asserted (attribution, not authentication) or
	// workload_verified.
	SessionSource string `json:"session_source,omitempty"`
	Client        string `json:"client,omitempty"`
	// CorrelationID is the client's own correlation id (for example the
	// workflow), as asserted when the operation was established.
	CorrelationID string `json:"correlation_id,omitempty"`
	// Workload names the verified external runtime and its reference.
	Workload string `json:"workload,omitempty"`
}

// InvestigationDecision is Talon's policy decision at establishment.
type InvestigationDecision struct {
	Verdict    string `json:"verdict"`
	RuleID     string `json:"rule_id,omitempty"`
	RuleSource string `json:"rule_source,omitempty"` // company | use_case
	// Reason is the establishing record's signed reason: it names the rule
	// and its argument, never a value.
	Reason       string `json:"reason,omitempty"`
	PolicyDigest string `json:"policy_digest"`
	EvidenceID   string `json:"evidence_id"`
}

// InvestigationReview is the approval, when the policy required one.
type InvestigationReview struct {
	Required       bool       `json:"required"`
	ApprovalID     string     `json:"approval_id,omitempty"`
	ApproverGroups []string   `json:"approver_groups,omitempty"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
	// Status is pending, approved, rejected, expired or invalidated.
	Status string `json:"status,omitempty"`
	// DecidedBy is the authenticated approver principal ("system" for an
	// expiry or invalidation), DecidedSubject its registered name.
	DecidedBy      string     `json:"decided_by,omitempty"`
	DecidedSubject string     `json:"decided_subject,omitempty"`
	DecidedGroup   string     `json:"decided_group,omitempty"`
	DecidedAt      *time.Time `json:"decided_at,omitempty"`
	// ReasonRecorded says the decision carries the reviewer's free text,
	// which is never part of this projection (it can quote the arguments).
	ReasonRecorded bool   `json:"reason_recorded"`
	EvidenceID     string `json:"evidence_id,omitempty"`
}

// InvestigationClaim is what the application did after the decision.
type InvestigationClaim struct {
	Attempts      int                   `json:"attempts"`
	LatestAttempt *InvestigationAttempt `json:"latest_attempt,omitempty"`
	// LastRefusal is the code of the newest refused authorization (a claim
	// the current policy or binding refused, or a reviewer without
	// authority), with its record.
	LastRefusal         string `json:"last_refusal,omitempty"`
	LastRefusalEvidence string `json:"last_refusal_evidence,omitempty"`
	// Conflicts counts requests under this operation id with other
	// arguments, refused with operation_conflict.
	Conflicts int `json:"conflicts,omitempty"`
}

// InvestigationAttempt is the latest attempt.
type InvestigationAttempt struct {
	Ordinal   int       `json:"ordinal"`
	Status    string    `json:"status"`
	ClaimedAt time.Time `json:"claimed_at"`
	// Armed: the attempt crossed the point after which a dispatch may
	// occur (an intent fact, not an observation).
	Armed bool `json:"armed"`
}

// InvestigationDispatch is whether the request left Talon and what Talon
// observed of the destination's answer.
type InvestigationDispatch struct {
	// State: not_dispatched | dispatched | unknown (evidence.Dispatch*).
	State string `json:"state"`
	// Downstream: none | completed | failed | unknown (evidence.Downstream*).
	Downstream       string `json:"downstream"`
	RequestWritten   bool   `json:"request_written"`
	ResponseObserved bool   `json:"response_observed"`
	HTTPStatus       int    `json:"http_status,omitempty"`
	ResultProvenance string `json:"result_provenance,omitempty"`
	OutcomeCode      string `json:"outcome_code,omitempty"`
	Destination      string `json:"destination,omitempty"`
	IdempotencyKey   string `json:"idempotency_key,omitempty"`
	// Independent says what only the destination itself can establish.
	Independent string `json:"independent"`
	EvidenceID  string `json:"evidence_id,omitempty"`
}

// InvestigationEvidence is the verification of the signed records read.
type InvestigationEvidence struct {
	Records  int `json:"records"`
	Verified int `json:"verified"`
	// Lifecycle is VerifyLifecycle's verdict: valid, incomplete (no
	// violation, not terminal) or invalid.
	Lifecycle string   `json:"lifecycle"`
	Details   []string `json:"details,omitempty"`
	// Truncated: the operation has more records than were read; the
	// reading rests on the oldest ones and the lifecycle is not verified.
	Truncated bool   `json:"truncated,omitempty"`
	NewestID  string `json:"newest_id"`
	Verify    string `json:"verify"`
}

// InvestigationNext is the one thing to do next: a fixed mapping from the
// outcome to a sentence and, where one exists, complete commands.
type InvestigationNext struct {
	Code     string   `json:"code"`
	Text     string   `json:"text"`
	Commands []string `json:"commands,omitempty"`
}

// Investigate reads one operation's lifecycle records (any order; records
// of other operations are ignored). verify checks one record's signature;
// truncated says the caller read only part of the records. The disclosure
// decides the destination: the console's operational disclosure keeps its
// method, scheme and host. nil when no lifecycle record is given.
//
//nolint:gocyclo // one reading per lifecycle fact; the branches are the questions
func Investigate(records []*evidence.Evidence, verify func(*evidence.Evidence) bool, truncated bool, disclosure Disclosure, now time.Time) *Investigation {
	var chain []*evidence.Evidence
	for _, r := range records {
		if r != nil && r.ActionLifecycle != nil {
			chain = append(chain, r)
		}
	}
	if len(chain) == 0 {
		return nil
	}
	sort.SliceStable(chain, func(i, j int) bool { return chain[i].ActionLifecycle.Sequence < chain[j].ActionLifecycle.Sequence })
	first, last := chain[0], chain[len(chain)-1]
	fl, ll := first.ActionLifecycle, last.ActionLifecycle
	inv := &Investigation{
		OperationID: fl.OperationID, OperationRef: fl.OperationRef, Tenant: first.TenantID, UseCase: first.AgentID, Action: fl.Action,
		EstablishedAt: first.Timestamp, Status: ll.OperationStatus,
		Decision: InvestigationDecision{
			Verdict: fl.Verdict, RuleID: fl.MatchedRuleID, RuleSource: fl.MatchedRuleSource,
			PolicyDigest: fl.PolicyDigest, EvidenceID: first.ID,
		},
		Review:   InvestigationReview{Required: fl.Verdict == VerdictRequireApproval},
		Dispatch: InvestigationDispatch{State: evidence.DispatchNotDispatched, Downstream: evidence.DownstreamNone, Destination: disclosedDestination(strings.TrimPrefix(fl.DestinationID, "http:"), disclosure)},
		Evidence: InvestigationEvidence{Records: len(chain), Truncated: truncated, NewestID: last.ID, Verify: "talon audit verify --operation " + fl.OperationID + " --tenant " + first.TenantID},
	}
	if fl.Event == evidence.ActionEventOperationEstablished {
		inv.Decision.Reason = strings.Join(first.PolicyDecision.Reasons, "; ")
	}
	if inv.Decision.RuleSource == "" {
		inv.Decision.RuleSource = RuleSource(fl.MatchedRuleID)
	}
	for _, r := range chain {
		if verify != nil && verify(r) {
			inv.Evidence.Verified++
		}
		readCorrelation(&inv.Correlation, r)
		l := r.ActionLifecycle
		switch l.Event {
		case evidence.ActionEventApprovalRequested:
			inv.Review.ApprovalID, inv.Review.ApproverGroups = l.ApprovalID, append([]string{}, l.ApproverGroups...)
			inv.Review.Status, inv.Review.ExpiresAt = ApprovalPending, parseRecordTime(l.ApprovalExpires)
		case evidence.ActionEventApprovalDecided:
			at := r.Timestamp
			inv.Review.ApprovalID, inv.Review.Status, inv.Review.DecidedAt = l.ApprovalID, l.ApprovalStatus, &at
			inv.Review.DecidedBy, inv.Review.DecidedSubject, inv.Review.DecidedGroup = l.ReviewerPrincipal, l.ReviewerSubject, l.ReviewerGroup
			inv.Review.ReasonRecorded, inv.Review.EvidenceID = l.DecisionReason != "", r.ID
			if len(inv.Review.ApproverGroups) == 0 {
				inv.Review.ApproverGroups = append([]string{}, l.ApproverGroups...)
			}
			if inv.Review.ExpiresAt == nil {
				inv.Review.ExpiresAt = parseRecordTime(l.ApprovalExpires)
			}
		case evidence.ActionEventAttemptClaimed:
			inv.Claim.Attempts++
			inv.Claim.LatestAttempt = &InvestigationAttempt{Ordinal: l.AttemptOrdinal, Status: l.AttemptStatus, ClaimedAt: r.Timestamp}
			inv.Dispatch = InvestigationDispatch{State: evidence.DispatchNotDispatched, Downstream: evidence.DownstreamNone, Destination: inv.Dispatch.Destination, IdempotencyKey: l.IdempotencyKey}
		case evidence.ActionEventAttemptArmed:
			if a := inv.Claim.LatestAttempt; a != nil && a.Ordinal == l.AttemptOrdinal {
				a.Armed = true
				// Armed and not completed: a dispatch may be occurring.
				inv.Dispatch.State, inv.Dispatch.Downstream = evidence.DispatchUnknown, evidence.DownstreamUnknown
			}
		case evidence.ActionEventAttemptCompleted:
			if a := inv.Claim.LatestAttempt; a != nil && a.Ordinal == l.AttemptOrdinal {
				a.Status, a.Armed = l.AttemptStatus, a.Armed || l.DispatchArmed
			}
			o := evidence.OutcomeOf(r)
			inv.Dispatch = InvestigationDispatch{
				State: o.Dispatch, Downstream: o.Downstream, RequestWritten: l.RequestWritten, ResponseObserved: l.ResponseObserved,
				HTTPStatus: l.HTTPStatus, ResultProvenance: l.ResultProvenance, OutcomeCode: l.OutcomeCode,
				Destination: inv.Dispatch.Destination, IdempotencyKey: l.IdempotencyKey, EvidenceID: r.ID,
			}
		case evidence.ActionEventAuthorizationRefused:
			inv.Claim.LastRefusal, inv.Claim.LastRefusalEvidence = l.RefusalCode, r.ID
		case evidence.ActionEventOperationConflict:
			inv.Claim.Conflicts++
		}
	}
	f := VerifyLifecycle(chain, verify)
	inv.Evidence.Lifecycle, inv.Evidence.Details = f.Verdict, f.Details
	if truncated && f.Verdict != LifecycleInvalid {
		inv.Evidence.Lifecycle = LifecycleIncomplete
	}
	inv.Dispatch.Independent = independentCheck(inv)
	read(inv, now)
	return inv
}

// readCorrelation keeps the first session, client and correlation facts
// the records carry (they are the establishing call's attribution).
func readCorrelation(c *InvestigationCorrelation, r *evidence.Evidence) {
	if c.SessionID == "" && r.SessionID != "" {
		c.SessionID = r.SessionID
		switch {
		case r.WorkloadIdentity != nil && r.WorkloadIdentity.Status == evidence.WorkloadIdentityVerified:
			c.SessionSource = "workload_verified"
		case r.Orchestration != nil && r.Orchestration.SessionSource != "":
			c.SessionSource = r.Orchestration.SessionSource
		default:
			c.SessionSource = "client_asserted"
		}
	}
	if c.Client == "" && r.Orchestration != nil {
		c.Client = r.Orchestration.Client
	}
	if c.CorrelationID == "" {
		c.CorrelationID = r.ActionLifecycle.ClientCorrelationID
	}
	if c.Workload == "" {
		c.Workload = verifiedWorkload(r)
	}
}

// verifiedWorkload names the verified external runtime of a hop-established
// record and its reference; "" for any other record.
func verifiedWorkload(r *evidence.Evidence) string {
	if r.WorkloadIdentity == nil || r.WorkloadIdentity.Status != evidence.WorkloadIdentityVerified {
		return ""
	}
	w := r.WorkloadIdentity.Runtime
	if r.Enforcement != nil && r.Enforcement.Runtime != nil && r.Enforcement.Runtime.Reference != "" {
		w += " " + r.Enforcement.Runtime.Reference
	}
	return w
}

func parseRecordTime(s string) *time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return nil
	}
	t = t.UTC()
	return &t
}

// independentCheck says what Talon did not observe and only the
// destination can establish.
func independentCheck(inv *Investigation) string {
	switch inv.Dispatch.State {
	case evidence.DispatchNotDispatched:
		return "nothing to check: Talon recorded that no request left it"
	case evidence.DispatchUnknown:
		return "only the destination can say whether the effect exists: look it up there by Idempotency-Key " + orNone(inv.Dispatch.IdempotencyKey)
	}
	return "Talon observed the destination's answer, not the business effect behind it: the destination's own record (Idempotency-Key " + orNone(inv.Dispatch.IdempotencyKey) + ") is the independent observation"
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
func read(inv *Investigation, now time.Time) {
	verify := inv.Evidence.Verify
	rule := describeRule(inv.Decision)
	rv := inv.Review
	reviewer := reviewerName(rv)
	switch {
	case inv.Evidence.Lifecycle == LifecycleInvalid:
		inv.Outcome = InvestigationUnverified
		inv.Headline = "The signed lifecycle does not verify: its facts cannot be relied on"
		inv.Next = InvestigationNext{Code: "verify_evidence", Text: "Do not act on these records: at least one changed after signing or the lifecycle is impossible. Verify it and treat the operation as unexplained.", Commands: []string{verify}}
	case inv.Status == OpDenied:
		inv.Outcome = InvestigationDenied
		inv.Headline = "Denied before dispatch by " + rule
		where := "the use case's agent file (applied at the next reload)"
		if inv.Decision.RuleSource == PolicySourceCompany {
			where = "the company policy in talon.config.yaml (applied at restart; a use case cannot weaken it)"
		}
		inv.Next = InvestigationNext{Code: "change_policy", Text: "Nothing was sent to the destination. If the action should be allowed, change " + rule + " in " + where + ", then send a new operation: this operation keeps its denial.", Commands: []string{"talon agents show " + inv.UseCase + " --effective"}}
	case inv.Status == OpAwaitingApproval && rv.ExpiresAt != nil && !now.Before(*rv.ExpiresAt):
		inv.Outcome = InvestigationApprovalExpired
		inv.Headline = "Approval lifetime ended before a decision — not dispatched"
		inv.Next = InvestigationNext{Code: "new_operation", Text: "Nothing was sent, and the approval can no longer be decided (the store closes it when the decision path next reads it). If the action is still wanted, send a new operation with a new operation_id."}
	case inv.Status == OpAwaitingApproval:
		inv.Outcome = InvestigationAwaitingApproval
		inv.Headline = "Waiting for a reviewer of " + strings.Join(rv.ApproverGroups, " or ") + " — not dispatched"
		next := InvestigationNext{Code: "await_review", Text: "Nothing is sent until a reviewer of " + strings.Join(rv.ApproverGroups, " or ") + " approves and the application then claims the operation. A reviewer reads the exact arguments and decides with their own approver credential."}
		if rv.ApprovalID != "" {
			next.Commands = []string{"talon approvals show " + rv.ApprovalID}
		}
		inv.Next = next
	case inv.Status == OpCancelled && rv.Status == ApprovalRejected:
		inv.Outcome = InvestigationRejected
		inv.Headline = "Rejected by " + reviewer + " — not dispatched"
		next := InvestigationNext{Code: "new_operation", Text: "Closed: the reviewer rejected it and nothing was sent. A changed request needs a new operation_id."}
		if rv.ReasonRecorded && rv.ApprovalID != "" {
			next.Text += " The reviewer's reason is with the approval."
			next.Commands = []string{"talon approvals show " + rv.ApprovalID}
		}
		inv.Next = next
	case inv.Status == OpCancelled && rv.Status == ApprovalExpired:
		inv.Outcome = InvestigationApprovalExpired
		inv.Headline = "Approval expired before a decision — not dispatched"
		inv.Next = InvestigationNext{Code: "new_operation", Text: "Closed: the approval lifetime ended and nothing was sent. If the action is still wanted, send a new operation with a new operation_id."}
	case inv.Status == OpCancelled:
		inv.Outcome = InvestigationInvalidated
		inv.Headline = "Approval invalidated by a policy or action-definition change — not dispatched"
		inv.Next = InvestigationNext{Code: "new_operation", Text: "Closed: what the approval was bound to changed before a decision, and nothing was sent. Send a new operation under the current policy."}
	case inv.Status == OpAuthorized:
		inv.Outcome = InvestigationAuthorizedUnclaimed
		inv.Headline = "Allowed — not claimed, not dispatched"
		if rv.Status == ApprovalApproved {
			inv.Outcome = InvestigationApprovedUnclaimed
			inv.Headline = "Approved by " + reviewer + " — not claimed, not dispatched"
		}
		text := "Talon dispatches only when the application claims the operation (POST /v1/action-operations/" + inv.OperationID + "/attempts); a claim re-checks the policy and the binding first. Check the application or workflow that requested it."
		if inv.Claim.LastRefusal != "" {
			text = "The last claim was refused (" + inv.Claim.LastRefusal + "): " + refusalMeaning(inv.Claim.LastRefusal) + " " + text
		}
		inv.Next = InvestigationNext{Code: "claim", Text: text}
	case inv.Status == OpExecuting:
		inv.Outcome = InvestigationInProgress
		inv.Headline = "Claimed — no result recorded yet"
		inv.Next = InvestigationNext{Code: "wait", Text: "A claim is in progress. If the Talon process stopped during it, its next start records the attempt (unknown once dispatch was armed); look again then.", Commands: []string{verify}}
	case inv.Status == OpSucceeded:
		inv.Outcome = InvestigationSucceeded
		inv.Headline = "Dispatched — the destination answered " + httpStatus(inv.Dispatch.HTTPStatus) + " within the action's success contract"
		inv.Next = InvestigationNext{Code: "none", Text: "Nothing to do in Talon: it dispatched once and observed a success answer. What the destination did beyond that answer is the destination's record."}
	case inv.Status == OpFailed:
		inv.Outcome = InvestigationFailed
		inv.Headline = "Failed before dispatch — the request never left Talon (" + orNone(inv.Dispatch.OutcomeCode) + ")"
		inv.Next = InvestigationNext{Code: "retry_claim", Text: "Nothing reached the destination. Fix the cause (for example the destination was unreachable), then claim the same operation again: Talon re-checks the policy and dispatches at most once, with the same Idempotency-Key."}
	case inv.Status == OpUnknown:
		inv.Outcome = InvestigationUnknown
		inv.Headline = "Outcome UNKNOWN — the request may have reached the destination (" + orNone(inv.Dispatch.OutcomeCode) + ")"
		inv.Next = InvestigationNext{Code: "reconcile_downstream", Text: "Reconcile downstream: Talon holds no trustworthy result and will not retry. Look the effect up in the destination (" + orNone(inv.Dispatch.Destination) + ") by Idempotency-Key " + orNone(inv.Dispatch.IdempotencyKey) + ". If it exists, nothing more is needed; if it does not, send a new operation with a new operation_id."}
	default:
		inv.Outcome = inv.Status
		inv.Headline = "Operation status " + inv.Status
		inv.Next = InvestigationNext{Code: "verify_evidence", Text: "This status has no reading here; the signed records are the facts.", Commands: []string{verify}}
	}
}

func describeRule(d InvestigationDecision) string {
	if d.RuleID == "" {
		return "the effective action policy (no rule recorded)"
	}
	layer := "use-case"
	if d.RuleSource == PolicySourceCompany {
		layer = "company"
	}
	return layer + " rule " + strings.TrimPrefix(strings.TrimPrefix(d.RuleID, "company:"), "use_case:")
}

func reviewerName(r InvestigationReview) string {
	who := r.DecidedSubject
	if who == "" {
		who = r.DecidedBy
	}
	if who == "" {
		return "a reviewer"
	}
	if r.DecidedGroup != "" {
		who += " (" + r.DecidedGroup + ")"
	}
	return who
}

func httpStatus(s int) string {
	if s == 0 {
		return "(no status recorded)"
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
