import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api } from "../api/client";
import { useApi } from "../api/useApi";
import type { Costs as CostsDTO, Dimension, EvidenceIndex, UseCaseDetail as DetailDTO, UseCaseNextStep, UseCaseStatuses } from "../api/types";
import { PageHead } from "../components/Layout";
import {
  AvailabilityNotice,
  Badge,
  CopyableIdentifier,
  CurrencyAmount,
  EmptyState,
  ErrorState,
  FleetAttention,
  Loading,
  UseCaseStatusBadge,
} from "../components/ui";
import { Breadcrumbs, scopeCrumb } from "../components/Breadcrumbs";
import { EffectivePolicySection } from "../components/EffectivePolicy";
import { FindingsList, OverallBadge, ReadyBadge } from "../components/Readiness";
import { RoleTable } from "../components/RuntimeStatus";
import { ActivitySection } from "./Overview";
import type { Range } from "../components/TimeRange";
import { isMeasurement } from "../lib/availability";
import { rowSpend } from "../lib/costs";
import { goDuration, humanize, integer, money, relative, utc, utcShort } from "../lib/format";
import { outcomeStory } from "../lib/outcome";
import { scoped, useScope } from "../lib/scope";
import { claimsNoFinding } from "../lib/status";
import { ApprovalsCard } from "../components/Approvals";
import { Breakdown, Budgets, EconomicsDetails, EconomicsKpis, EconomicsWarnings, PeriodContext, PresetSelector, Trend } from "../components/Economics";
import { dimensionOf, presetOf, type TrendMetric } from "../lib/economics";

// The AI use case page answers four questions, one section each (#533 PR 2):
// Summary (is it operating as expected?), Economics (what does it cost, and
// who uses it? #645), Sessions & Activity (what happened when it ran?),
// Policy & Runtime (what is permitted, and which policy is active?). Every
// value is a backend projection; nothing is recomputed here.
const SECTIONS = [
  { id: "uc-summary", label: "Summary" },
  { id: "uc-economics", label: "Economics" },
  { id: "uc-activity", label: "Sessions & Activity" },
  { id: "uc-policy", label: "Policy & Runtime" },
];

const RANGES: Range[] = ["24h", "7d", "30d"];

export function UseCaseDetail() {
  const { name = "" } = useParams();
  const { tenant, params, set } = useScope();
  const res = useApi<DetailDTO>(api(`/use-cases/${encodeURIComponent(name)}`), { tenant });
  // Refresh reads the page and the policy report (its own read) again.
  const [refresh, setRefresh] = useState(0);
  const d = res.data;
  const row = d?.row;
  const ucTenant = tenant || row?.tenant_id || "";
  const rangeParam = params.get("range") as Range | null;
  const range: Range = rangeParam && RANGES.includes(rangeParam) ? rangeParam : "24h";
  return (
    <>
      <Breadcrumbs items={[scopeCrumb(tenant), { label: "AI Use Cases", to: scoped("/use-cases", tenant) }, { label: name }]} />
      <PageHead
        title={name}
        lede={row?.use_case?.purpose ?? (row ? `AI use case in tenant ${row.tenant_id}` : "AI use case")}
        actions={<button type="button" onClick={() => { res.reload(); setRefresh((n) => n + 1); }} disabled={res.loading}>Refresh</button>}
      />
      {res.error ? <ErrorState error={res.error} what={`AI use case ${name}`} onRetry={res.reload} /> : null}
      {!d && res.loading ? <Loading what="AI use case" /> : null}
      {d ? <AvailabilityNotice a={d.availability} what="This AI use case" /> : null}
      {d && row ? (
        <div className="stack">
          <nav className="uc-nav" aria-label="Sections of this AI use case">
            {SECTIONS.map((s) => <a key={s.id} href={`#${s.id}`}>{s.label}</a>)}
          </nav>
          <SummarySection d={d} tenant={ucTenant} refreshing={res.refreshing} />
          <EconomicsSection d={d} tenant={ucTenant} />
          <ActivityAndSessions d={d} tenant={ucTenant} range={range} onRange={(r) => set("range", r === "24h" ? "" : r)} />
          <PolicyAndRuntime d={d} tenant={ucTenant} refresh={refresh} />
        </div>
      ) : null}
    </>
  );
}

function SectionHead({ id, title, question }: { id: string; title: string; question: string }) {
  return (
    <div>
      <div className="section-head"><h2 id={`${id}-title`}>{title}</h2></div>
      <p className="uc-question">{question}</p>
    </div>
  );
}

// ------------------------------------------------------------ 1. Summary

function SummarySection({ d, tenant, refreshing }: { d: DetailDTO; tenant: string; refreshing: boolean }) {
  const row = d.row!;
  const uc = row.use_case;
  const r = d.readiness;
  const dims = (r?.dimensions ?? []).filter((x) => ["runtime.gateway", "runtime.mcp", "authentication.agent_keys"].includes(x.key));
  const top = (d.findings ?? [])[0];
  const status = d.statuses?.items?.[0];
  return (
    <section id="uc-summary" className="uc-section stack" aria-labelledby="uc-summary-title">
      <SectionHead id="uc-summary" title="Summary" question="Is this AI use case operating as expected?" />
      <StatusCard s={d.statuses} refreshing={refreshing} />
      <div className="grid two">
        <section className="card" aria-labelledby="uc-identity">
          <div className="card-head"><h3 id="uc-identity">Identity</h3></div>
          <div className="card-body">
            <dl className="facts">
              <dt>Name</dt><dd>{row.name}</dd>
              <dt>Tenant</dt><dd>{row.tenant_id}</dd>
              <dt>State</dt><dd>{row.state === "enabled" ? "Enabled" : <Badge tone="neutral">Disabled intentionally</Badge>}</dd>
              <dt>Purpose</dt><dd>{uc?.purpose ?? <span className="muted">not declared</span>}</dd>
              <dt>Business owner</dt><dd>{uc?.owner_business ?? <span className="muted">not declared</span>}</dd>
              <dt>Technical owner</dt><dd>{uc?.owner_technical ?? <span className="muted">not declared</span>}</dd>
              {uc?.department ? (<><dt>Department</dt><dd>{uc.department}</dd></>) : null}
              {uc?.criticality ? (<><dt>Criticality</dt><dd>{uc.criticality}</dd></>) : null}
              <dt>Configuration</dt><dd><code>{row.config_path}</code></dd>
            </dl>
            <p className="small muted">Owners and purpose are what the agent file declares (attribution for people reading the fleet); nothing here authenticates them.</p>
          </div>
        </section>
        <section className="card" aria-labelledby="uc-state">
          <div className="card-head"><h3 id="uc-state">State now</h3></div>
          <div className="card-body">
            <dl className="facts">
              <dt>Attention</dt><dd><FleetAttention health={row.health} why={row.why} long /></dd>
              <dt>Installation readiness</dt>
              <dd>{r ? <><OverallBadge overall={r.overall} /> <span className="small">{r.summary}</span></> : <span className="muted">not reported</span>}</dd>
              {dims.map((x) => (
                <div key={x.key} className="contents">
                  <dt>{x.label}</dt><dd><ReadyBadge state={x.state} /></dd>
                </div>
              ))}
              <dt>Requests, last {goDuration(d.counter_windows?.requests_denied)}</dt><dd>{integer(row.requests)} ({integer(row.denied)} denied requests)</dd>
              <dt>Last request (any time)</dt><dd title={utc(row.last_run)}>{relative(row.last_run)}</dd>
              <dt>Spend today / this month</dt>
              <dd>
                <CurrencyAmount amount={rowSpend(row, "spend_day")} currency={row.currency} reason={OTHER_CURRENCY} />
                {" / "}
                <CurrencyAmount amount={rowSpend(row, "spend_month")} currency={row.currency} reason={OTHER_CURRENCY} />
                {row.monthly_cap > 0 ? <span className="small muted"> · monthly cap {money(row.monthly_cap, row.currency)}</span> : null}
              </dd>
            </dl>
            <p className="small muted">Readiness is installation-wide: the runtimes serve every use case. Attention is canonical fleet health: it judges budgets, denials and failures, not whether the use case is served. Per-boundary proof that this use case's policy is active is under Policy &amp; Runtime.</p>
          </div>
        </section>
      </div>
      {top ? (
        <FindingsList findings={[top]} tenant={tenant} title="Most urgent finding" />
      ) : claimsNoFinding(status) && !refreshing ? (
        <div className="notice info" role="status"><div>No finding: readiness reports no problem and fleet health flags nothing for this use case.</div></div>
      ) : null}
      <div className="row small">
        <span className="muted">Investigate:</span>
        <a href="#uc-activity">Sessions and decisions</a>
        <a href="#uc-effective">Effective policy</a>
        <a href="#uc-economics">Economics</a>
        <Link to={scoped("/configuration", tenant, { use_case: row.name })}>Configuration file</Link>
      </div>
    </section>
  );
}

// ------------------------------------------------- 2. Sessions & Activity

function ActivityAndSessions({ d, tenant, range, onRange }: { d: DetailDTO; tenant: string; range: Range; onRange: (r: Range) => void }) {
  const row = d.row!;
  return (
    <section id="uc-activity" className="uc-section stack" aria-labelledby="uc-activity-title">
      <SectionHead id="uc-activity" title="Sessions & Activity" question="What happened when this AI use case ran?" />
      <div className="grid stats">
        <Stat label={`Requests, last ${goDuration(d.counter_windows?.requests_denied)}`} value={integer(row.requests)} />
        {/* Request-class records only (#590): a governed action decision (Action Gateway, HTTP or MCP) is not a request and is listed under Recent decisions. */}
        <Stat
          label={`Denied requests, last ${goDuration(d.counter_windows?.requests_denied)}`}
          value={integer(row.denied)}
          sub={`LLM and tool requests, ${integer(row.budget_denied)} of them by a spending cap; governed action decisions are listed under Recent decisions`}
        />
        {/* #577: distinct operations a policy rule denied before dispatch; their own record class, never in the request counters. */}
        <Stat
          label={`Denied governed actions, last ${goDuration(d.counter_windows?.requests_denied)}`}
          value={integer(row.denied_actions)}
          sub="distinct Action Gateway operations a policy rule denied before dispatch; an UNKNOWN outcome or a reviewer's rejection is not a denial"
        />
        <Stat label={`Provider fallbacks, last ${goDuration(d.counter_windows?.fallbacks)}`} value={integer(row.fallbacks)} />
        <Stat label={`Failed sessions, last ${goDuration(d.counter_windows?.failed_sessions)}`} value={integer(row.failed_sessions)} />
      </div>
      {row.causes && row.causes.length > 0 ? (
        <div className="notice warn" role="status">
          <div>
            <strong>Why fleet health flags it:</strong>
            <ul className="small">{row.causes.map((c) => <li key={c.kind}><code>{c.kind}</code> — {c.detail}</li>)}</ul>
          </div>
        </div>
      ) : null}
      <ActivitySection tenant={tenant} agent={row.name} range={range} onRange={onRange} />
      <ApprovalsCard a={d.approvals} tenant={tenant} />
      <RecentDecisions d={d} />
      <section className="card" aria-labelledby="uc-sessions">
        <div className="card-head">
          <h3 id="uc-sessions">Recent sessions</h3>
          <Link to={scoped("/sessions", tenant, { agent: row.name })}>All sessions of {row.name}</Link>
        </div>
        <div className="card-body"><RecentSessions d={d} tenant={tenant} /></div>
      </section>
    </section>
  );
}

function Stat({ label, value, sub }: { label: string; value: string; sub?: string }) {
  return (
    <div className="card stat">
      <div className="label">{label}</div>
      <div className="value">{value}</div>
      {sub ? <div className="sub">{sub}</div> : null}
    </div>
  );
}

// RecentDecisions: this use case's newest decisions in plain language first,
// then the record type and the explanation code, each linked to its signed
// evidence and, when it has one, its session.
function RecentDecisions({ d }: { d: DetailDTO }) {
  const rd = d.recent_decisions;
  const records: EvidenceIndex[] = rd?.records ?? [];
  return (
    <section className="card" aria-labelledby="uc-decisions">
      <div className="card-head">
        <h3 id="uc-decisions">Recent decisions</h3>
        <span className="small muted">newest first · at most {rd?.limit ?? 0} · the rows <code>talon audit list --json</code> prints</span>
      </div>
      {rd ? <AvailabilityNotice a={rd.availability} what="Recent decisions" /> : null}
      {rd && isMeasurement(rd.availability) && records.length === 0 ? <EmptyState title="No decision recorded for this AI use case" /> : null}
      {records.length > 0 ? (
        <div className="table-wrap">
          <table>
            <thead><tr><th>Time (UTC)</th><th>What happened</th><th>Record</th><th>Session</th><th>Evidence</th></tr></thead>
            <tbody>
              {records.map((e) => {
                const story = outcomeStory(e.outcome);
                return (
                  <tr key={e.id} data-evidence={e.id}>
                    <td title={utc(e.timestamp)}>{utcShort(e.timestamp)}</td>
                    <td>
                      <span className="story">
                        <span><Badge tone={story.tone}>{story.headline}</Badge>{e.outcome?.tool ? <> <span className="chip">{e.outcome.tool}</span></> : null}{e.model_used ? <> <span className="chip">{e.model_used}</span></> : null}</span>
                        <span className="small muted">{e.primary_explanation_reason ?? ""}</span>
                      </span>
                    </td>
                    <td><code className="small">{e.invocation_type}</code>{e.primary_explanation_code ? <div className="small"><code>{e.primary_explanation_code}</code></div> : null}</td>
                    <td>{e.session_id ? <Link to={scoped(`/sessions/${encodeURIComponent(e.session_id)}`, e.tenant_id, { agent: e.agent_id })}>{e.session_id}</Link> : <span className="muted small">standalone</span>}</td>
                    <td><Link to={scoped(`/evidence/${encodeURIComponent(e.id)}`, e.tenant_id)}>{e.id}</Link></td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      ) : null}
      <div className="card-body small muted">
        Advertised tools are not invocations: a forbidden tool removed from the tool list appears here only if a client actually attempted it. Only traffic through Talon's gateway and MCP proxy is listed.
      </div>
    </section>
  );
}

function RecentSessions({ d, tenant }: { d: DetailDTO; tenant: string }) {
  const list = d.recent_sessions;
  const managed = list.sessions ?? [];
  const observed = list.observed ?? [];
  return (
    <div className="stack">
      <AvailabilityNotice a={list.availability} what="Managed sessions" />
      <AvailabilityNotice a={list.observed_availability} what="Observed sessions" />
      {managed.length === 0 && observed.length === 0 && isMeasurement(list.availability) ? <EmptyState title="No sessions recorded for this AI use case" /> : null}
      {managed.length + observed.length > 0 ? (
        <div className="table-wrap">
          <table>
            <thead><tr><th>Session</th><th>Source</th><th>Status</th><th className="num">Last activity (UTC)</th></tr></thead>
            <tbody>
              {managed.map((s) => (
                <tr key={`m${s.id}`}>
                  <td><Link to={scoped(`/sessions/${encodeURIComponent(s.id)}`, tenant, { agent: d.row?.name })}>{s.external_session_id || s.id}</Link></td>
                  <td>managed{s.source ? ` · ${humanize(s.source)}` : ""}</td>
                  <td>{humanize(s.status)}</td>
                  <td className="num">{utcShort(s.updated_at)}</td>
                </tr>
              ))}
              {observed.map((o) => (
                <tr key={`o${o.session_id}/${o.agent_id}`}>
                  <td><Link to={scoped(`/sessions/${encodeURIComponent(o.session_id)}`, tenant, { agent: o.agent_id })}>{o.session_id}</Link></td>
                  <td>observed in evidence · {o.record_count} records</td>
                  <td className="muted">no lifecycle tracked</td>
                  <td className="num">{utcShort(o.last_seen)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
      <span className="small muted">Showing at most {list.limit} of each kind. Managed sessions have a lifecycle Talon tracks; observed ones are ids seen on evidence (for example asserted by the client), with no lifecycle inferred.</span>
    </div>
  );
}

// ---------------------------------------------------- 3. Policy & Runtime

function PolicyAndRuntime({ d, tenant, refresh }: { d: DetailDTO; tenant: string; refresh: number }) {
  const row = d.row!;
  const roles = (d.runtime.roles ?? []).filter((r) => r.role !== "native" || r.state !== "not_configured");
  const rejected = (d.runtime.processes ?? []).filter((p) => p.current && p.catalog?.reload_rejected);
  const issues = d.issues ?? [];
  return (
    <section id="uc-policy" className="uc-section stack" aria-labelledby="uc-policy-title">
      <SectionHead id="uc-policy" title="Policy & Runtime" question="What is permitted, and which policy is currently active?" />
      {row.config_error ? <div className="notice error" role="alert"><div><strong>Configuration error:</strong> {row.config_error}</div></div> : null}
      {issues.map((i) => (
        <div key={i.path} className="notice warn" role="status"><div><strong>{humanize(i.status)}:</strong> <code>{i.path}</code> — {i.reason}</div></div>
      ))}
      {rejected.map((p) => (
        <div key={p.instance_id} className="notice warn" role="status">
          <div><strong>Rejected reload</strong> on process <code>{p.instance_id}</code>: it keeps serving its previous generation{p.catalog?.rejected_at ? ` since ${utc(p.catalog.rejected_at)}` : ""}.
            {(p.catalog?.rejected_causes ?? []).map((c) => <div key={c} className="small">{c}</div>)}
          </div>
        </div>
      ))}
      <section className="card section" aria-labelledby="uc-effective">
        <div className="card-head">
          <h2 id="uc-effective">Effective policy</h2>
          <Link to={scoped("/configuration", tenant, { use_case: row.name })}>Open in Configuration</Link>
        </div>
        <div className="card-body">
          <p className="small muted">
            The organization baseline, this agent file's override and the hard constraints, as the gateway's own resolver combines them, with the winning rule. The LLM gateway and the MCP proxy are proved active separately: a running proxy proves nothing about the gateway policy, and the reverse.
          </p>
          <EffectivePolicySection name={row.name} tenant={tenant} refresh={refresh} />
        </div>
      </section>
      <section className="card" aria-labelledby="uc-runtime">
        <div className="card-head">
          <h3 id="uc-runtime">Runtime processes</h3>
          <Link to={scoped("/system", tenant)}>System</Link>
        </div>
        <div className="card-body">
          <AvailabilityNotice a={d.runtime.availability} what="Runtime" />
          {d.runtime.availability.state === "ok" ? <RoleTable roles={roles} /> : null}
          <p className="small muted">Shared by every AI use case of this installation. Policy digest of the current file: {row.policy_digest ? <CopyableIdentifier value={row.policy_digest} label="policy digest" /> : "—"}</p>
        </div>
      </section>
    </section>
  );
}

// ---------------------------------------------------------- 2. Economics

// The dimensions that say something about one application.
const APP_DIMENSIONS: Dimension[] = ["model", "provider", "consumer_department", "consumer_team", "consumer"];

// EconomicsSection: the period report (#645) of this application, read with
// the page's period: four figures, the conditions that qualify them, budget
// utilization with the requests a budget denied, the trend beside the
// breakdown, and the tables behind them.
function EconomicsSection({ d, tenant }: { d: DetailDTO; tenant: string }) {
  const row = d.row!;
  const { params, set } = useScope();
  const preset = presetOf(params.get("period"));
  const wanted = dimensionOf(params.get("dimension"));
  const dimension = APP_DIMENSIONS.includes(wanted) ? wanted : "model";
  const metric = (params.get("trend") as TrendMetric) || "spend";
  const res = useApi<CostsDTO>(api("/costs"), { tenant, agent: row.name, period: preset, dimension });
  const r = res.data?.period;
  const keep = { agent: row.name, period: preset === "7d" ? undefined : preset };
  return (
    <section id="uc-economics" className="uc-section stack" aria-labelledby="uc-economics-title">
      <div>
        <div className="section-head">
          <h2 id="uc-economics-title">Economics</h2>
          <PresetSelector value={preset} onChange={(p) => set("period", p === "7d" ? "" : p)} />
          <Link to={scoped("/sessions", tenant, keep)}>Sessions</Link>
          <Link to={scoped("/costs", tenant, keep)}>Open in Costs</Link>
        </div>
        <p className="uc-question">What does this AI use case cost, and who uses it?{r ? <> <span className="small muted"><PeriodContext r={r} asOf={res.data?.availability.as_of} /></span></> : null}</p>
      </div>
      {res.error ? <ErrorState error={res.error} what="economics" onRetry={res.reload} /> : null}
      {!res.data && res.loading ? <Loading what="economics" /> : null}
      {res.data ? <AvailabilityNotice a={res.data.availability} what="Economics" /> : null}
      {r ? (
        <>
          <EconomicsKpis r={r} level={3} />
          <EconomicsWarnings r={r} tenant={tenant} budgets={false} />
          <section className="card" aria-labelledby="uc-budgets">
            <div className="card-head"><h3 id="uc-budgets">Budgets</h3></div>
            <div className="card-body">
              <Budgets r={r} note={res.data?.budget_note} tenant={tenant} />
            </div>
          </section>
          <div className="grid two">
            <Trend r={r} metric={metric} onMetric={(m) => set("trend", m === "spend" ? "" : m)} level={3} />
            <Breakdown r={r} dimension={dimension} onDimension={(x) => set("dimension", x === "model" ? "" : x)} allTenants={false} dimensions={APP_DIMENSIONS} level={3} />
          </div>
          <EconomicsDetails r={r} tenant={tenant} level={3} />
        </>
      ) : null}
    </section>
  );
}

// Why a Summary amount is absent: the fleet row's own reason, as on the
// AI use cases list.
const OTHER_CURRENCY = "priced records in another currency: not comparable with the cap";

// StatusCard heads the Summary (#575) with what `talon agents show <name>`
// leads with: the status, the one next step with its commands (after a
// blocking condition, the verification's own step as well), and the one-line
// connection and verification reading it rests on (has a running process
// loaded this use case, has an authenticated request been observed, and
// under which policy). All of it is computed in Go with the page's own
// response; the detail is in Policy & Runtime.
function StatusCard({ s, refreshing }: { s: UseCaseStatuses | undefined; refreshing: boolean }) {
  const st = s?.items?.[0];
  return (
    <section className="card" aria-labelledby="uc-status">
      <div className="card-head">
        <h3 id="uc-status">Status</h3>
        <span className="small muted">the Status and Next <code>talon agents show</code> prints</span>
      </div>
      <div className="card-body">
        <AvailabilityNotice a={s?.availability} what="The status" />
        {/* The page and the policy report are two reads and can finish in either order: until this one answers, what it said before is shown as that, never as the state now. */}
        {refreshing ? (
          <div className="notice info" role="status" data-testid="status-refreshing">
            <div>Reading the status again. This earlier one was read at {utc(s?.availability.as_of)} and may no longer hold.</div>
          </div>
        ) : null}
        <dl className="facts status-facts" aria-busy={refreshing}>
          <dt>{refreshing ? "Earlier status" : "Status"}</dt>
          <dd role="status"><UseCaseStatusBadge status={st} earlier={refreshing} /></dd>
          {st?.next ? (<><dt>Next step</dt><dd><Step testid="use-case-next" step={st.next} /><a className="small" href="#uc-effective">View policy and verification</a></dd></>) : null}
          {st?.also ? (<><dt>Also</dt><dd><Step testid="use-case-also" step={st.also} /></dd></>) : null}
          {st?.error ? (<><dt>Not determined</dt><dd className="small">{st.error}</dd></>) : null}
          <dt>Connection and verification</dt>
          <dd data-testid="connection-reading">
            {st?.reading ? <span className="small" data-code={st.reading.code}>{st.reading.text}</span> : <span className="muted">not available</span>}
          </dd>
        </dl>
      </div>
    </section>
  );
}

function Step({ step, testid }: { step: UseCaseNextStep; testid: string }) {
  return (
    <div className="small" data-testid={testid} data-code={step.code}>
      {step.text}
      {step.commands?.map((c) => <div key={c}><code>{c}</code></div>)}
    </div>
  );
}
