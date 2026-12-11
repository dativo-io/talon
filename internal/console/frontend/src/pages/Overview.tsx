import { useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api/client";
import { useApi } from "../api/useApi";
import type { Activity, Costs as CostsDTO, Finding, Overview as OverviewDTO, PeriodReport } from "../api/types";
import { ActivityChart } from "../components/ActivityChart";
import { ChangeLine, Kpi, PeriodContext, PresetSelector, SpendChange, Trend } from "../components/Economics";
import { PageHead } from "../components/Layout";
import { AvailabilityNotice, EmptyState, ErrorState, Loading, SourceFreshness } from "../components/ui";
import { TimeRangeSelector, rangeQuery, type Range } from "../components/TimeRange";
import { isMeasurement } from "../lib/availability";
import { amountText, plural, presetOf, type TrendMetric } from "../lib/economics";
import { humanize, integer, money, utcShort } from "../lib/format";
import { scoped, useScope } from "../lib/scope";
import { FindingLines, OverallBadge } from "../components/Readiness";

const TREND: TrendMetric[] = ["spend", "requests", "people"];

// Overview: what is wrong with the installation, four figures, the
// applications that need attention and one trend. The status facts are the
// overview read's (readiness, findings, fleet health); the two economic
// figures and the trend are the period report's (#645), for the same scope.
// Everything else is one link away on the page that owns it.
export function Overview() {
  const { tenant, params, set } = useScope();
  const preset = presetOf(params.get("period"));
  const wanted = params.get("trend") as TrendMetric;
  const metric = TREND.includes(wanted) ? wanted : "spend";
  const ov = useApi<OverviewDTO>(api("/overview"), { tenant });
  const eco = useApi<CostsDTO>(api("/costs"), tenant ? { tenant, period: preset } : { scope: "all_tenants", period: preset });
  const o = ov.data;
  const r = eco.data?.period;
  const reload = () => { ov.reload(); eco.reload(); };
  const keep = { period: preset === "7d" ? undefined : preset };
  return (
    <>
      <PageHead
        title="Overview"
        actions={
          <>
            <PresetSelector value={preset} onChange={(p) => set("period", p === "7d" ? "" : p)} />
            <button type="button" onClick={reload} disabled={ov.loading || eco.loading}>Refresh</button>
          </>
        }
      />
      {ov.error ? <ErrorState error={ov.error} what="the overview" onRetry={ov.reload} /> : null}
      {!o && ov.loading ? <Loading what="overview" /> : null}
      {o ? (
        <div className="stack">
          <Problems o={o} tenant={tenant} />
          <Figures o={o} r={r} tenant={tenant} keep={keep} />
          <AvailabilityNotice a={o.use_cases.availability} what="AI applications" />
          <Attention o={o} tenant={tenant} />
          {eco.error ? <ErrorState error={eco.error} what="spend and adoption" onRetry={eco.reload} /> : null}
          {eco.data ? <AvailabilityNotice a={eco.data.availability} what="Spend and adoption" /> : null}
          {r ? (
            <>
              <Trend r={r} metric={metric} onMetric={(m) => set("trend", m === "spend" ? "" : m)} metrics={TREND} />
              <p className="small muted"><PeriodContext r={r} asOf={eco.data?.availability.as_of} /></p>
            </>
          ) : eco.loading ? <Loading what="spend and adoption" /> : null}
          <Issues o={o} />
        </div>
      ) : null}
    </>
  );
}

const installation = (f: Finding) => f.scope === "installation";

// Problems: the installation's readiness in one line and each installation
// finding in one more. Never filtered by the tenant scope; the dimensions
// behind it are on System.
function Problems({ o, tenant }: { o: OverviewDTO; tenant: string }) {
  const r = o.readiness;
  return (
    <section className={`card readiness readiness-${r.overall}`} aria-labelledby="readiness-title" data-testid="readiness">
      <div className="card-head">
        <div className="section-head">
          <h2 id="readiness-title">Operational readiness <OverallBadge overall={r.overall} /></h2>
          <span>{r.summary}</span>
        </div>
        <Link to={scoped("/system", tenant)} className="small">Installation-wide · System →</Link>
      </div>
      <FindingLines findings={(o.findings ?? []).filter(installation)} tenant={tenant} testid="findings" label="Installation problems" />
    </section>
  );
}

function Figures({ o, r, tenant, keep }: { o: OverviewDTO; r: PeriodReport | undefined; tenant: string; keep: Record<string, string | undefined> }) {
  const uc = o.use_cases;
  const measured = isMeasurement(uc.availability);
  const unpriced = r?.current.receipt.completeness.find((g) => g.code === "unpriced_usage");
  const na = <span className="muted">unavailable</span>;
  return (
    <section aria-labelledby="kpi-title">
      <h2 id="kpi-title" className="visually-hidden">Summary</h2>
      <div className="grid stats">
        <Kpi testid="kpi-applications" label="AI applications" value={measured ? integer((uc.rows ?? []).length) : na} sub={<Link to={scoped("/use-cases", tenant)}>All applications →</Link>} />
        <Kpi testid="kpi-spend" label="Observed spend" value={r ? amountText({ amounts: r.current.receipt.amounts, unknown_currency: r.current.receipt.unknown_currency }, money(0, r.currency)) : na}
          change={r ? <SpendChange changes={r.change.spend} /> : undefined}
          sub={<>{unpriced ? `understated: ${plural(unpriced.records ?? 0, "request")} without a price · ` : ""}<Link to={scoped("/costs", tenant, keep)}>Costs →</Link></>} />
        <Kpi testid="kpi-people" label="Active people" value={r ? integer(r.current.active_consumers.humans) : na}
          change={r ? <ChangeLine change={r.change.active_humans} format={integer} /> : undefined}
          sub={r ? plural(r.current.active_consumers.services, "service") : undefined} />
        <Kpi testid="kpi-attention" label="Applications needing attention" value={measured ? integer((uc.attention ?? []).length) : na} sub="flagged by fleet health" />
      </div>
    </section>
  );
}

// Attention: the findings about applications in scope, most urgent first,
// as the overview read orders them. An approval awaiting a decision is one.
function Attention({ o, tenant }: { o: OverviewDTO; tenant: string }) {
  const uc = o.use_cases;
  const rows = uc.rows ?? [];
  const findings = (o.findings ?? []).filter((f) => !installation(f));
  const scope = o.meta.tenant_scope === "all_tenants" ? "all tenants" : `tenant ${o.meta.tenant_id}`;
  if (!isMeasurement(uc.availability)) return null;
  return (
    <section className="card" aria-labelledby="attention-title">
      <div className="card-head">
        <h2 id="attention-title">Needs attention</h2>
        <span className="small muted">{scope}</span>
      </div>
      {rows.length === 0 ? (
        <EmptyState title={o.meta.tenant_scope === "tenant" ? `No AI application is configured in tenant ${o.meta.tenant_id}` : "No AI application is configured"}>
          Each <code>agent.talon.yaml</code> is one application; see <code>talon init</code>.
        </EmptyState>
      ) : findings.length === 0 ? (
        <div className="card-body"><p>No application in {scope} needs attention.</p></div>
      ) : (
        <FindingLines findings={findings} tenant={tenant} testid="attention" label="Applications needing attention" />
      )}
    </section>
  );
}

// Issues: agent files Talon could not load. Absent when there is none.
function Issues({ o }: { o: OverviewDTO }) {
  const issues = o.use_cases.issues ?? [];
  if (issues.length === 0) return null;
  return (
    <section className="card" aria-labelledby="issues-title">
      <div className="card-head"><h2 id="issues-title">Configuration issues</h2></div>
      <div className="table-wrap">
        <table>
          <thead><tr><th>File</th><th>Status</th><th>Reason</th></tr></thead>
          <tbody>
            {issues.map((i) => (
              <tr key={i.path}><td><code>{i.path}</code></td><td>{humanize(i.status)}</td><td>{i.reason}</td></tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

// The chart draws requests and denials. A window whose bucket cost is not one
// sum (priced records in another currency) leaves those counts measurements,
// and the cost is shown nowhere here, so that state alone raises no notice.
function costOnlyUnavailable(a: Activity["availability"]): boolean {
  const fields = a.unavailable ?? [];
  return a.state === "partial" && fields.length > 0 && fields.every((f) => f === "cost");
}

// ActivitySection: request-class buckets for the scope. When range and
// onRange are given (the use-case page), the range lives in the URL so a
// deep link and back/forward keep it; otherwise it is local to the page.
function ActivitySection({ tenant, agent, range: urlRange, onRange }: { tenant: string; agent?: string; range?: Range; onRange?: (r: Range) => void }) {
  const [localRange, setLocalRange] = useState<Range>("24h");
  const range = urlRange ?? localRange;
  const setRange = onRange ?? setLocalRange;
  const act = useApi<Activity>(api("/activity"), { tenant, agent, ...rangeQuery(range) });
  return (
    <section className="card" aria-labelledby="activity-title">
      <div className="card-head">
        <h2 id="activity-title">Operational activity</h2>
        <div className="row">
          <TimeRangeSelector value={range} onChange={setRange} />
        </div>
      </div>
      <div className="card-body">
        {act.error ? <ErrorState error={act.error} what="activity" onRetry={act.reload} /> : null}
        {act.data ? (
          <>
            {costOnlyUnavailable(act.data.availability) ? null : <AvailabilityNotice a={act.data.availability} what="Activity" />}
            {act.data.series && isMeasurement(act.data.availability) ? (
              (act.data.series.buckets ?? []).every((b) => b.requests === 0) ? (
                <EmptyState title="No requests recorded in this range">The evidence store was read; it holds no request-class records here.</EmptyState>
              ) : (
                <ActivityChart buckets={act.data.series.buckets ?? []} label={`Requests per ${act.data.series.bucket}`} />
              )
            ) : null}
            <div className="row small muted">
              <SourceFreshness a={act.data.availability} />
              {act.data.series ? (
                <span>
                  · tenant {act.data.series.tenant_id} · {utcShort(act.data.series.from)} – {utcShort(act.data.series.to)} UTC · {act.data.series.bucket} buckets · request-class records
                </span>
              ) : null}
            </div>
          </>
        ) : act.loading ? <Loading what="activity" /> : null}
      </div>
    </section>
  );
}
export { ActivitySection };
