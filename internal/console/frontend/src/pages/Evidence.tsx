import { Link, useParams } from "react-router-dom";
import { api } from "../api/client";
import { useApi } from "../api/useApi";
import type { EvidenceDetail, EvidenceRecord, OperationSection } from "../api/types";
import { PageHead } from "../components/Layout";
import { Breadcrumbs, scopeCrumb } from "../components/Breadcrumbs";
import { ProofBoundary } from "../components/ProofBoundary";
import { outcomeStory } from "../lib/outcome";
import { evidenceProof } from "../lib/proof";
import { AvailabilityNotice, Badge, CopyableIdentifier, DecisionOutcome, DetailSection, EmptyState, ErrorState, EvidenceVerification, Loading, Chips } from "../components/ui";
import { duration, humanize, money, utc, utcShort } from "../lib/format";
import { claimText, decisionText, dispatchText, operationTone, reviewText, sessionText } from "../lib/operation";
import { installationEventView } from "../lib/installation";
import type { OutcomeStory } from "../lib/outcome";
import { scoped, useScope } from "../lib/scope";

// One signed evidence record: Talon's decision, the separately recorded
// dispatch and downstream outcome, the explanations, and the result of
// verifying the signature for this read. Standalone records (no session)
// are shown as such; no session is created for them.
export function EvidencePage() {
  const { id = "" } = useParams();
  const { tenant } = useScope();
  const res = useApi<EvidenceDetail>(api(`/evidence/${encodeURIComponent(id)}`), { tenant });
  const det = res.data?.detail;
  const r = det?.record;
  const withheld = det?.withheld ?? [];
  const reasonWithheld = withheld.find((w) => w.field === "action_lifecycle.decision_reason");
  // An installation event (#593) belongs to the installation, not to an AI
  // use case: it is reached from System, and its agent_id names a Talon
  // process.
  const installation = det?.installation_event === true;
  const crumbs = installation ? [{ label: "System", to: "/system" }, { label: "Installation activity", to: "/system" }] : [scopeCrumb(tenant)];
  if (r && !installation) {
    crumbs.push({ label: r.agent_id, to: scoped(`/use-cases/${encodeURIComponent(r.agent_id)}`, r.tenant_id) });
    if (r.session_id) crumbs.push({ label: `Session ${r.session_id}`, to: scoped(`/sessions/${encodeURIComponent(r.session_id)}`, r.tenant_id, { agent: r.agent_id }) });
  }
  crumbs.push({ label: `Evidence ${id}` });
  // A record whose signature fails tells no story: its outcome is a claim
  // from an altered record (#558 review).
  const tampered = det?.verification?.state === "invalid";
  const story = !det
    ? null
    : tampered
      ? { headline: "Signature invalid — this record's outcome cannot be relied on", detail: "The record changed after it was signed. Its decision, dispatch and destination facts are shown below only as claims; do not act on them.", tone: "error" as const }
      : installation && r
        ? installationStory(r.invocation_type, r.policy_decision.allowed)
        : outcomeStory(det.outcome);
  return (
    <>
      <Breadcrumbs items={crumbs} />
      <PageHead title="Evidence record" lede={<CopyableIdentifier value={id} label="evidence id" />} actions={<button type="button" onClick={res.reload}>Refresh</button>} />
      {res.error ? <ErrorState error={res.error} what={`evidence ${id}`} onRetry={res.reload} /> : null}
      {!res.data && res.loading ? <Loading what="evidence" /> : null}
      {res.data ? <AvailabilityNotice a={res.data.availability} what="Evidence" /> : null}
      {det && r && story ? (
        <div className="grid">
          <section className={`card story-card tone-border-${story.tone}`} aria-labelledby="ev-story" data-testid="outcome-story">
            <div className="card-body story">
              <h2 id="ev-story">{story.headline}</h2>
              <p>{story.detail}</p>
              {tampered ? null : <span className="small muted">The separate facts behind this sentence are under {installation ? "Recorded outcome" : "Decision and outcome"}.</span>}
            </div>
          </section>
          {res.data?.operation ? <OperationCard op={res.data.operation} recordID={r.id} tenant={r.tenant_id} /> : null}
          <ProofBoundary facts={evidenceProof(r, det.outcome, det.verification, installation)} />
          <DetailSection title="Verification" id="ev-verify">
            <div className="row">
              <EvidenceVerification v={det.verification} />
              <span className="small muted">HMAC signature checked by the console at {utc(det.verification.checked_at)}.</span>
            </div>
            <p className="small muted">
              Evidence is tamper-evident: a changed record fails this check. It is not immutable storage, and a valid signature proves the record is unchanged, not that every event was recorded.
            </p>
          </DetailSection>

          <div className="grid two">
            <DetailSection title={`${installation ? "Recorded outcome" : "Decision and outcome"}${tampered ? " — claimed, not verified" : ""}`} id="ev-outcome">
              {tampered ? <div className="notice error" role="note"><div>From an altered record: these values are what the record now says, not facts Talon vouches for.</div></div> : null}
              {installation ? (
                <InstallationOutcome type={r.invocation_type} allowed={r.policy_decision.allowed} />
              ) : (
                <>
                  <DecisionOutcome o={det.outcome} />
                  <p className="small">Why this outcome: {det.outcome.basis}</p>
                </>
              )}
              <dl className="facts">
                <dt>{installation ? "Recorded action" : "Policy action"}</dt><dd>{r.policy_decision.action}</dd>
                <dt>Reasons</dt><dd><Chips items={r.policy_decision.reasons} /></dd>
                <dt>Policy version</dt><dd>{r.policy_decision.policy_version ? <code>{r.policy_decision.policy_version}</code> : <span className="muted">not recorded</span>}</dd>
                {r.status ? (<><dt>Execution status</dt><dd>{humanize(r.status)}{r.failure_reason ? ` (${r.failure_reason})` : ""}</dd></>) : null}
                {r.execution.error ? (<><dt>Recorded error</dt><dd><code>{r.execution.error}</code></dd></>) : null}
                {r.enforcement ? (<><dt>Enforcement</dt><dd>{humanize(r.enforcement.mechanism)} at {humanize(r.enforcement.boundary)} · authority {humanize(r.enforcement.decision_authority)} · provenance {humanize(r.enforcement.provenance)}</dd></>) : null}
              </dl>
            </DetailSection>

            <DetailSection title="Identity" id="ev-identity">
              <dl className="facts">
                <dt>Recorded at</dt><dd>{utc(r.timestamp)}</dd>
                {installation ? (
                  <>
                    <dt>Recorded by</dt><dd><code>{r.agent_id}</code> <span className="small muted">(a Talon process, not an AI use case)</span></dd>
                    <dt>Scope</dt><dd>Installation event <span className="small muted">(recorded under the reserved namespace <code>{r.tenant_id}</code>; not a tenant)</span></dd>
                  </>
                ) : (
                  <>
                    <dt>AI use case</dt><dd><Link to={scoped(`/use-cases/${encodeURIComponent(r.agent_id)}`, r.tenant_id)}>{r.agent_id}</Link></dd>
                    <dt>Tenant</dt><dd>{r.tenant_id}</dd>
                  </>
                )}
                <dt>Record type</dt><dd><code>{r.invocation_type}</code></dd>
                <dt>Session</dt>
                <dd>
                  {r.session_id ? (
                    <Link to={scoped(`/sessions/${encodeURIComponent(r.session_id)}`, r.tenant_id, { agent: r.agent_id })}>{r.session_id}</Link>
                  ) : (
                    <span className="muted">none: a standalone record, not part of a session</span>
                  )}
                </dd>
                <dt>Correlation id</dt><dd><CopyableIdentifier value={r.correlation_id} label="correlation id" /></dd>
                {r.request_source_id ? (<><dt>Request source</dt><dd>{r.request_source_id} <span className="small muted">(attribution)</span></dd></>) : null}
                <dt>Model</dt><dd>{r.execution.model_used || <span className="muted">none</span>}</dd>
                <dt>Tools</dt><dd><Chips items={r.execution.tools_called} /></dd>
                <dt>Duration</dt><dd>{duration(r.execution.duration_ms)}</dd>
                <dt>Recorded cost</dt>
                <dd>{r.execution.cost.toFixed(6)} {r.execution.currency || "(no currency recorded)"} {r.execution.cost > 0 && !r.execution.pricing_known ? <span className="small muted">— no pricing-table price</span> : null}</dd>
                {r.failover ? (<><dt>Failover</dt><dd>{humanize(r.failover.role)} · {r.failover.provider}{r.failover.model ? `/${r.failover.model}` : ""} · position {r.failover.chain_position}{r.failover.error_class ? ` · ${r.failover.error_class}` : ""}</dd></>) : null}
              </dl>
            </DetailSection>
          </div>

          {(r.cost_budget || r.session_budget) && !installation ? <SpendingCapDecision r={r} tampered={tampered} /> : null}

          {r.action_lifecycle ? (
            <DetailSection title={tampered ? "Action decision — claimed, not verified" : "Action decision"} id="ev-action">
              <dl className="facts">
                <dt>Action</dt><dd><code>{r.action_lifecycle.action}</code></dd>
                <dt>Operation</dt><dd><CopyableIdentifier value={r.action_lifecycle.operation_id} label="operation id" /></dd>
                <dt>Lifecycle event</dt><dd>{humanize(r.action_lifecycle.event)} <span className="small muted">(transition {r.action_lifecycle.sequence})</span></dd>
                <dt>Verdict</dt><dd>{r.action_lifecycle.verdict ? <code>{r.action_lifecycle.verdict}</code> : <span className="muted">not on this transition</span>}</dd>
                <dt>Matched rule</dt>
                <dd>
                  {r.action_lifecycle.matched_rule_id ? (
                    <><code>{r.action_lifecycle.matched_rule_id}</code>{r.action_lifecycle.matched_rule_source ? ` (declared by ${humanize(r.action_lifecycle.matched_rule_source)})` : ""}</>
                  ) : (
                    <span className="muted">none recorded</span>
                  )}
                </dd>
                <dt>Operation status</dt><dd>{humanize(r.action_lifecycle.operation_status)}</dd>
                {r.action_lifecycle.approval_status ? (<><dt>Approval</dt><dd>{humanize(r.action_lifecycle.approval_status)}{r.action_lifecycle.approver_groups?.length ? ` · groups ${r.action_lifecycle.approver_groups.join(", ")}` : ""}{r.action_lifecycle.approval_id && !tampered ? <> · <Link to={scoped(`/approvals/${encodeURIComponent(r.action_lifecycle.approval_id)}`, r.tenant_id)}>open the approval</Link></> : null}</dd></>) : null}
                {r.action_lifecycle.reviewer_principal ? (<><dt>Reviewer</dt><dd>{r.action_lifecycle.reviewer_principal}{r.action_lifecycle.reviewer_group ? ` (${r.action_lifecycle.reviewer_group})` : ""}</dd></>) : null}
                {reasonWithheld ? (
                  <>
                    <dt>Decision reason</dt>
                    <dd data-testid="evidence-reason-withheld">
                      Recorded, not shown in the console.{reasonWithheld.read_with ? <> An approver of the required group reads it with <code>{reasonWithheld.read_with}</code>.</> : null}
                    </dd>
                  </>
                ) : null}
                <dt>Approval policy digest</dt><dd><CopyableIdentifier value={r.action_lifecycle.policy_digest} label="approval policy digest" /></dd>
              </dl>
              <p className="small muted">
                The record names the rule that decided, not the call's argument values. CLI: <code>talon audit verify --operation {r.action_lifecycle.operation_id}</code>
              </p>
            </DetailSection>
          ) : null}

          <DetailSection title="Explanations" id="ev-explanations">
            {r.explanations && r.explanations.length > 0 ? (
              <div className="table-wrap">
                <table>
                  <thead><tr><th>Code</th><th>Decision</th><th>Stage</th><th>Reason</th><th>Trigger</th><th>Fix</th><th>Policy reference</th></tr></thead>
                  <tbody>
                    {r.explanations.map((x, i) => (
                      <tr key={`${x.code}-${i}`}>
                        <td><code>{x.code}</code>{i === 0 ? <div className="small muted">primary</div> : null}</td>
                        <td>{x.decision}</td>
                        <td>{humanize(x.stage)}</td>
                        <td>{x.reason}</td>
                        <td className="small">{x.trigger ?? "—"}</td>
                        <td className="small">{x.fix ?? "—"}</td>
                        <td className="small">{x.policy_ref ? <code>{x.policy_ref}</code> : "—"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="muted">No explanation items on this record.</p>
            )}
          </DetailSection>

          <DetailSection title={withheld.length > 0 ? "Stored record (one field withheld)" : "Stored record"} id="ev-raw" actions={<CopyRaw value={JSON.stringify(r, null, 2)} />}>
            {withheld.length > 0 ? (
              <div className="notice info" role="status" data-testid="evidence-withheld">
                <div>
                  <strong>This is not the complete signed record.</strong> The signature above was verified by Talon over the complete stored record. The console does not return:
                  <ul className="small">
                    {withheld.map((w) => (
                      <li key={w.field}><code>{w.field}</code> — {w.why}.{w.read_with ? <> Read it with <code>{w.read_with}</code>.</> : null}</li>
                    ))}
                  </ul>
                </div>
              </div>
            ) : (
              <p className="small muted">The signed record as stored, with the redaction it was written with. Prompts and responses are not part of it.</p>
            )}
            <pre className="json">{JSON.stringify(r, null, 2)}</pre>
          </DetailSection>
        </div>
      ) : null}
    </>
  );
}

// OperationCard: the governed action operation this record belongs to
// (#577), read from all of its signed lifecycle records, one fact per
// question: who decided by which rule, who reviewed, whether the
// application claimed it, whether anything left Talon, what the destination
// answered, what only the destination can say, whether the records verify,
// and the next step. Go builds every fact; this card words and links them.
function OperationCard({ op, recordID, tenant }: { op: OperationSection; recordID: string; tenant: string }) {
  const inv = op.investigation;
  const records = op.lifecycle.records ?? [];
  return (
    <DetailSection title={inv ? `Operation ${inv.operation_id}` : "Operation"} id="ev-operation">
      <div className="stack" data-testid="operation-investigation">
        <AvailabilityNotice a={op.availability} what="The operation" />
        {inv ? (
          <>
            <div><Badge tone={operationTone(inv.outcome)}>{inv.headline}</Badge></div>
            <dl className="facts">
              <dt>AI use case</dt>
              <dd><Link to={scoped(`/use-cases/${encodeURIComponent(inv.use_case)}`, inv.tenant)}>{inv.use_case}</Link> · tenant {inv.tenant} · action <code>{inv.action}</code></dd>
              <dt>Session or execution</dt>
              <dd data-testid="operation-session">
                {inv.correlation.session_id ? (
                  <Link to={scoped(`/sessions/${encodeURIComponent(inv.correlation.session_id)}`, inv.tenant, { agent: inv.use_case })}>{sessionText(inv.correlation)}</Link>
                ) : (
                  <span className="muted">{sessionText(inv.correlation)}</span>
                )}
              </dd>
              <dt>Correlation id</dt>
              <dd>{inv.correlation.correlation_id ? <><code>{inv.correlation.correlation_id}</code> <span className="small muted">(asserted by the application)</span></> : <span className="muted">not supplied</span>}</dd>
              <dt>Decision</dt>
              <dd data-testid="operation-decision">{decisionText(inv.decision)}{inv.decision.reason ? <div className="small">{inv.decision.reason}</div> : null}</dd>
              <dt>Review</dt>
              <dd data-testid="operation-review">
                {reviewText(inv.review)}
                {inv.review.approval_id ? <> · approval <Link to={scoped(`/approvals/${encodeURIComponent(inv.review.approval_id)}`, inv.tenant)}><code>{inv.review.approval_id}</code></Link></> : null}
                {inv.review.reason_recorded ? <div className="small muted">A reason was recorded; it is the reviewer&apos;s own text and is not shown in the console.</div> : null}
              </dd>
              <dt>Claim</dt><dd data-testid="operation-claim">{claimText(inv.claim)}</dd>
              <dt>Dispatch</dt><dd data-testid="operation-dispatch">{dispatchText(inv.dispatch)}</dd>
              <dt>Destination</dt>
              <dd>{inv.dispatch.destination || <span className="muted">not recorded</span>}{inv.dispatch.idempotency_key ? <> · Idempotency-Key <code>{inv.dispatch.idempotency_key}</code></> : null}</dd>
              <dt>Not observed by Talon</dt><dd className="small">{inv.dispatch.independent}</dd>
              <dt>Signed records</dt>
              <dd>{inv.evidence.records} · {inv.evidence.verified} signature{inv.evidence.verified === 1 ? "" : "s"} valid · lifecycle {inv.evidence.lifecycle}{inv.evidence.truncated ? " (more records exist than were read)" : ""}</dd>
            </dl>
            <div className={`notice ${inv.outcome === "unverified" ? "error" : "info"}`} role="status" data-testid="operation-next">
              <div className="stack">
                <div><strong>Next step:</strong> {inv.next.text}</div>
                {(inv.next.commands ?? []).map((c) => <CopyableIdentifier key={c} value={c} label="command" />)}
              </div>
            </div>
          </>
        ) : null}
        {records.length === 0 ? <EmptyState title="No lifecycle record found" /> : (
          <div className="table-wrap">
            <table data-testid="operation-lifecycle">
              <thead><tr><th>Time (UTC)</th><th>Transition</th><th>What Talon recorded</th><th>Evidence</th></tr></thead>
              <tbody>
                {records.map((e) => (
                  <tr key={e.id} aria-current={e.id === recordID ? "true" : undefined}>
                    <td title={utc(e.timestamp)}>{utcShort(e.timestamp)}</td>
                    <td><code className="small">{e.primary_explanation_code ?? e.invocation_type}</code></td>
                    <td className="small">{e.primary_explanation_reason ?? ""}</td>
                    <td>{e.id === recordID ? <><code>{e.id}</code> <span className="small muted">(this record)</span></> : <Link to={scoped(`/evidence/${encodeURIComponent(e.id)}`, tenant)}><code>{e.id}</code></Link>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {inv ? <CopyableIdentifier value={inv.evidence.verify} label="verify command" /> : null}
      </div>
    </DetailSection>
  );
}

// SpendingCapDecision: the numbers a spending-cap decision was made on, as
// the signed record carries them (#144, #198): a budget_exceeded or
// session_budget_exceeded deny, or a budget_threshold warning. The estimate
// a request was refused on is not spend: the record's cost is what counts.
function SpendingCapDecision({ r, tampered }: { r: EvidenceRecord; tampered: boolean }) {
  const cur = r.execution.currency;
  const amount = (v: number | undefined) => (v === undefined ? <span className="muted">not recorded</span> : money(v, cur));
  const cb = r.cost_budget;
  const sb = r.session_budget;
  const warning = r.invocation_type === "budget_threshold";
  return (
    <DetailSection title={`Spending-cap decision${tampered ? " — claimed, not verified" : ""}`} id="ev-cap">
      <dl className="facts" data-testid="spending-cap-decision">
        {cb ? (
          <>
            <dt>Cap</dt><dd>{humanize(cb.period)} cap {amount(cb.limit)} <span className="small muted">(the binding effective cap at the time)</span></dd>
            <dt>Spend the decision saw</dt><dd>{amount(cb.spent)}</dd>
            {warning ? (
              <><dt>Warning threshold</dt><dd>{cb.threshold_pct}% crossed: a warning that the use case is approaching its cap; it denies nothing</dd></>
            ) : (
              <><dt>Pre-request estimate</dt><dd>{amount(cb.estimate)} <span className="small muted">— admission estimate, not spend: this request records cost {amount(r.execution.cost)}</span></dd></>
            )}
          </>
        ) : null}
        {sb ? (
          <>
            <dt>Session cap</dt><dd>{amount(sb.limit)}</dd>
            <dt>Session spend the decision saw</dt><dd>{amount(sb.spent)}</dd>
            <dt>Pre-request estimate</dt><dd>{amount(sb.estimate)} <span className="small muted">— admission estimate, not spend</span></dd>
          </>
        ) : null}
      </dl>
      <p className="small muted">
        {warning ? "" : "Spend plus the estimate exceeded the cap, so Talon denied the request before dispatch; the decision and dispatch facts are above. "}
        Caps admit requests on Talon&apos;s pre-request estimate; they are not a ceiling on the provider&apos;s invoice. The cap&apos;s source is in the{" "}
        <Link to={`${scoped(`/use-cases/${encodeURIComponent(r.agent_id)}`, r.tenant_id)}#uc-effective`}>effective policy of {r.agent_id}</Link>.
      </p>
    </DetailSection>
  );
}

function CopyRaw({ value }: { value: string }) {
  return (
    <button type="button" onClick={() => void navigator.clipboard?.writeText(value)}>
      Copy JSON
    </button>
  );
}

function installationStory(type: string, allowed: boolean): OutcomeStory {
  const v = installationEventView(type, allowed);
  return { headline: `${v.label} — ${v.outcome.toLowerCase()}`, detail: `${v.detail} An installation event: not traffic of an AI use case, and not a tenant.`.trim(), tone: v.tone };
}

// An installation event's outcome is that of a Talon operation on the
// installation (a reload activated or rejected, a recovery hold ended), never
// a policy decision on an AI use case's request (#593).
function InstallationOutcome({ type, allowed }: { type: string; allowed: boolean }) {
  const v = installationEventView(type, allowed);
  return (
    <>
      <Badge tone={v.tone}>{v.label}: {v.outcome}</Badge>
      <p className="small">An installation event: the outcome of a Talon operation on the installation, not a policy decision on an AI use case&apos;s request.</p>
    </>
  );
}
