import { Link } from "react-router-dom";
import { api } from "../api/client";
import { useApi } from "../api/useApi";
import type { Costs as CostsDTO, PeriodReport, ReceiptFigures } from "../api/types";
import { PageHead } from "../components/Layout";
import { AvailabilityNotice, BudgetUtilization, ErrorState, Loading } from "../components/ui";
import { Breakdown, ChangeLine, Kpi, PresetSelector, SessionLine, SpendChange, SpendingChange, Trend } from "../components/Economics";
import { cacheTokens } from "../lib/costs";
import { DIMENSIONS, amountText, dimensionOf, plural, presetOf, ratioText, reasonText, warningLines, type TrendMetric } from "../lib/economics";
import { humanize, integer, money, relative, utcShort } from "../lib/format";
import { scoped, useScope } from "../lib/scope";

// AI economics from the period report (#645), the projection behind
// `talon costs --period`: a period against the previous one of equal elapsed
// length. The page leads with the four figures and the highest-spending row;
// definitions are one keystroke away in each figure's help. With no tenant
// and no application selected the report covers every tenant.
export function Costs() {
  const { tenant, params, set } = useScope();
  const agent = params.get("agent") ?? "";
  const preset = presetOf(params.get("period"));
  const allTenants = !tenant && !agent;
  const wanted = dimensionOf(params.get("dimension"));
  // A dimension whose names belong to one tenant is not asked across tenants.
  const dimension = allTenants && DIMENSIONS.find((d) => d.key === wanted)?.oneTenant ? "application" : wanted;
  const metric = (params.get("trend") as TrendMetric) || "spend";
  const res = useApi<CostsDTO>(api("/costs"), allTenants ? { scope: "all_tenants", period: preset, dimension } : { tenant, agent, period: preset, dimension });
  const c = res.data;
  const r = c?.period;
  const keep = { period: preset === "7d" ? undefined : preset };
  return (
    <>
      <PageHead title="Costs" actions={<button type="button" onClick={res.reload} disabled={res.loading}>Refresh</button>} />
      <div className="filter-bar context-bar" data-testid="context-bar">
        <PresetSelector value={preset} onChange={(p) => set("period", p === "7d" ? "" : p)} />
        <label>
          Application
          <input key={agent} defaultValue={agent} placeholder={tenant ? "all in tenant" : "all in every tenant"} onBlur={(e) => set("agent", e.target.value.trim())} onKeyDown={(e) => { if (e.key === "Enter") set("agent", (e.target as HTMLInputElement).value.trim()); }} />
        </label>
        {r ? (
          <span className="small muted" data-testid="period-bounds">
            {utcShort(r.period.from)} – {utcShort(r.period.to)} UTC, compared with {utcShort(r.previous_period.from)} – {utcShort(r.previous_period.to)} ·{" "}
            {r.scope.tenant_scope === "all_tenants" ? "all tenants" : `tenant ${r.scope.tenant_id}`} · {r.currency} · read {relative(c?.availability.as_of)}
          </span>
        ) : null}
      </div>
      {!tenant && agent ? (
        <p className="small muted">One application is read in tenant <strong>{r?.scope.tenant_id ?? "default"}</strong>; pick a tenant in the header to change it.</p>
      ) : null}
      {res.error ? <ErrorState error={res.error} what="costs" onRetry={res.reload} /> : null}
      {!c && res.loading ? <Loading what="costs" /> : null}
      {c ? <AvailabilityNotice a={c.availability} what="Cost report" /> : null}
      {r ? (
        <div className="grid">
          <Kpis r={r} />
          <Warnings r={r} tenant={tenant} />
          <Breakdown r={r} dimension={dimension} onDimension={(d) => set("dimension", d === "application" ? "" : d)} allTenants={allTenants} extra={keep} />
          <Trend r={r} metric={metric} onMetric={(m) => set("trend", m === "spend" ? "" : m)} />
          <SpendingChange r={r} />
          <SessionLine r={r} tenant={tenant || r.scope.tenant_id || ""} />
          <Details r={r} note={c?.budget_note} tenant={tenant || r.scope.tenant_id || ""} />
        </div>
      ) : null}
    </>
  );
}

function Kpis({ r }: { r: PeriodReport }) {
  const cur = r.current;
  const spend = { amounts: cur.receipt.amounts, unknown_currency: cur.receipt.unknown_currency };
  const cpr = ratioText(cur.cost_per_request, (n) => money(n, cur.cost_per_request.currency));
  const people = cur.active_consumers;
  return (
    <section aria-labelledby="kpi-title">
      <h2 id="kpi-title" className="visually-hidden">Summary</h2>
      <div className="grid stats">
        <Kpi testid="kpi-spend" label="Observed spend" value={amountText(spend, money(0, r.currency))} change={<SpendChange changes={r.change.spend} />}
          help={<>What Talon calculated from its pricing table for the traffic it recorded: not a provider invoice, and usage outside Talon&apos;s route is not in it. Amounts stay in their recorded currency.</>} />
        <Kpi testid="kpi-requests" label="Model requests" value={integer(cur.model_requests)} change={<ChangeLine change={r.change.model_requests} format={integer} />}
          sub={cur.refused_requests > 0 ? `${integer(cur.refused_requests)} refused, not counted` : undefined}
          help={<>Requests Talon admitted, including those answered from its cache. Refused requests, provider retries inside one request and settlement records are not requests.</>} />
        <Kpi testid="kpi-cost-per-request" label="Cost per request" value={cpr.text} unavailable={!cpr.available}
          change={cpr.available ? <ChangeLine change={r.change.cost_per_request} format={(n) => money(n, cur.cost_per_request.currency)} /> : undefined}
          sub={cur.cost_per_request.provisional ? "provisional: settlement crosses the period" : undefined}
          help={<>Recorded cost of model requests, with their failed attempts, retries and settlements counted once, over admitted requests. Tool and action cost is not in it.</>} />
        <Kpi testid="kpi-people" label="Active people" value={integer(people.humans)} change={<ChangeLine change={r.change.active_humans} format={integer} />}
          sub={`${integer(people.services)} services`}
          help={<>People whose own credential made a governed request in the period, a refused one included. {r.consumers.active_windows.map((a) => `${a.window}: ${integer(a.humans)}`).join(", ")} to the read time. A credential in use is not proof the person was present; requests without an established consumer count for nobody.</>} />
      </div>
    </section>
  );
}

function Warnings({ r, tenant }: { r: PeriodReport; tenant: string }) {
  const lines = warningLines(r);
  if (lines.length === 0) return null;
  return (
    <ul className="plain warnings" data-testid="warnings">
      {lines.map((l) => (
        <li key={l.key} className={`notice ${l.tone}`}>
          <span>
            {l.text}{" "}
            {l.evidenceId ? <Link to={scoped(`/evidence/${encodeURIComponent(l.evidenceId)}`, tenant)}>View evidence</Link> : null}
          </span>
        </li>
      ))}
    </ul>
  );
}

function figureRows(m: Record<string, ReceiptFigures>): [string, ReceiptFigures][] {
  return Object.entries(m).filter(([, f]) => f.records > 0).sort(([a], [b]) => a.localeCompare(b));
}

function FigureTable({ title, figures }: { title: string; figures: Record<string, ReceiptFigures> }) {
  return (
    <div className="table-wrap">
      <table>
        <thead><tr><th>{title}</th><th className="num">Records</th><th className="num">Recorded cost</th></tr></thead>
        <tbody>
          {figureRows(figures).map(([k, f]) => (
            <tr key={k}><td>{humanize(k)}</td><td className="num">{integer(f.records)}</td><td className="num">{amountText({ amounts: f.amounts ?? {}, unknown_currency: f.unknown_currency_amount ? { records: 0, amount: f.unknown_currency_amount } : undefined }, "—")}</td></tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

// Details: the tables behind the figures, closed by default.
function Details({ r, note, tenant }: { r: PeriodReport; note?: string; tenant: string }) {
  const t = r.current.receipt.tokens;
  const read = cacheTokens(t, "cache_read");
  const write = cacheTokens(t, "cache_write");
  const cache = (v: ReturnType<typeof cacheTokens>) => (v === null ? "unknown" : `${v.lowerBound ? "≥ " : ""}${integer(v.value)}`);
  const share = ratioText(r.current.cache_read_share, (n) => `${(n * 100).toFixed(1)}%`);
  const b = r.budgets;
  const d = r.budget_denials;
  return (
    <section className="card disclosures" aria-labelledby="details-title">
      <h2 id="details-title" className="visually-hidden">Details</h2>
      <details data-testid="details-tokens">
        <summary>Tokens and cache</summary>
        <dl className="facts">
          <dt>Fresh input</dt><dd>{integer(t.input)}</dd>
          <dt>Output</dt><dd>{integer(t.output)}</dd>
          <dt>Cache read</dt><dd>{cache(read)}</dd>
          <dt>Cache write</dt><dd>{cache(write)}</dd>
          <dt>Cache-read share of input</dt><dd>{share.text}</dd>
        </dl>
        <p className="small muted">
          Provider-reported counts.{t.records_without_cache_count > 0 ? ` ${integer(t.records_without_cache_count)} of ${integer(t.records_with_usage)} calls with usage carry no cache count: unknown, not zero.` : ""} Cache figures are token facts; no amount saved is derived from them.
        </p>
      </details>
      <details data-testid="details-attempts">
        <summary>Retries and failed attempts</summary>
        <FigureTable title="Outcome" figures={r.current.receipt.by_outcome} />
        <FigureTable title="Sequence" figures={r.current.receipt.by_sequence} />
      </details>
      <details data-testid="details-budgets">
        <summary>Budgets and denials</summary>
        {b ? (
          <div className="grid two">
            <div><h3>Daily budget</h3><BudgetUtilization b={b.daily} currency={r.currency} unavailable={(b.unavailable ?? []).length > 0} reason={reasonText(b.unavailable)} /></div>
            <div><h3>Monthly budget</h3><BudgetUtilization b={b.monthly} currency={r.currency} unavailable={(b.unavailable ?? []).length > 0} reason={reasonText(b.unavailable)} /></div>
          </div>
        ) : null}
        {note ? <p className="small muted" data-testid="budget-note">{note.replace(/^./, (ch) => ch.toUpperCase())}.</p> : null}
        <p className="small" data-testid="budget-denials">
          {d && d.total > 0 ? (
            <>
              {plural(d.total, "request")} denied by a budget in this period ({Object.entries(d.by_code ?? {}).map(([code, n]) => `${humanize(code)}: ${integer(n)}`).join(", ")}).{" "}
              {d.newest_evidence_id ? <Link to={scoped(`/evidence/${encodeURIComponent(d.newest_evidence_id)}`, tenant)}>View evidence</Link> : null}
            </>
          ) : "No request was denied by a budget in this period."}
        </p>
      </details>
      <details data-testid="details-pricing">
        <summary>Pricing used</summary>
        <FigureTable title="How the amount was derived" figures={r.current.receipt.by_source} />
        <div className="table-wrap">
          <table>
            <thead><tr><th>Pricing revision</th><th>Digest</th><th className="num">Records</th></tr></thead>
            <tbody>
              {r.current.receipt.pricing.map((p) => (
                <tr key={`${p.revision ?? ""}/${p.digest ?? ""}`}><td>{p.revision || <span className="muted">{humanize(p.provenance)}</span>}</td><td><code>{p.digest ? p.digest.slice(0, 19) : "—"}</code></td><td className="num">{integer(p.records)}</td></tr>
              ))}
            </tbody>
          </table>
        </div>
        <p className="small muted">Against the previous period the prices were {r.change.pricing_identity === "unknown" ? "not all identified" : r.change.pricing_identity === "same" ? "the same" : "different"}. Amounts are kept as recorded, never repriced. Receipts for an external comparison: <code>talon costs receipt --json</code>.</p>
      </details>
    </section>
  );
}
