import type { ReactNode } from "react";
import { Link } from "react-router-dom";
import type { Change, Dimension, PeriodReport, Preset, TrendBucket } from "../api/types";
import { DIMENSIONS, PRESETS, TREND_METRICS, amountText, changeView, driverLines, plural, ratioText, reasonText, rowName, signed, trendFormat, trendValue, type TrendMetric } from "../lib/economics";
import { integer, money, percent, relative, utcShort } from "../lib/format";
import { scoped } from "../lib/scope";
import { EmptyState } from "./ui";

// Shared pieces of the economics views (#645). They present the period
// report; no figure is computed here.

// Help: an explanation one keystroke away, closed by default.
export function Help({ about, children }: { about: string; children: ReactNode }) {
  return (
    <details className="help">
      <summary aria-label={`About ${about}`}>?</summary>
      <div className="help-body small">{children}</div>
    </details>
  );
}

export function PresetSelector({ value, onChange }: { value: Preset; onChange: (p: Preset) => void }) {
  return (
    <div className="segmented" role="group" aria-label="Period (UTC)">
      {PRESETS.map((p) => (
        <button key={p.key} type="button" aria-pressed={value === p.key} onClick={() => onChange(p.key)}>
          {p.label}
        </button>
      ))}
    </div>
  );
}

// PeriodContext: the bounds of both periods, the scope, the currency and
// the read time.
export function PeriodContext({ r, asOf }: { r: PeriodReport; asOf?: string }) {
  return (
    <span data-testid="period-bounds">
      {utcShort(r.period.from)} – {utcShort(r.period.to)} UTC, compared with {utcShort(r.previous_period.from)} – {utcShort(r.previous_period.to)} ·{" "}
      {r.scope.tenant_scope === "all_tenants" ? "all tenants" : `tenant ${r.scope.tenant_id}`} · {r.currency} · read {relative(asOf)}
    </span>
  );
}

// ChangeLine: a change against the previous period, as sign, amount and
// percentage in words and digits; the arrow repeats the sign, it does not
// carry it. Without a comparison it says why.
export function ChangeLine({ change, format }: { change: Change | undefined; format: (n: number) => string }) {
  const v = changeView(change, format);
  const arrow = v.direction === "up" ? "▲" : v.direction === "down" ? "▼" : "";
  return (
    <span className={`change change-${v.direction}`} data-testid="change">
      {arrow ? <span aria-hidden="true">{arrow} </span> : null}
      {v.text}
    </span>
  );
}

export function Kpi({ label, value, unavailable, change, sub, help, testid }: { label: string; value: ReactNode; unavailable?: boolean; change?: ReactNode; sub?: ReactNode; help?: ReactNode; testid: string }) {
  return (
    <div className="card stat kpi" data-testid={testid}>
      <div className="label row">
        <span>{label}</span>
        {help ? <Help about={label}>{help}</Help> : null}
      </div>
      <div className={`value${unavailable ? " muted unavailable" : ""}`}>{value}</div>
      {change ? <div className="sub">{change}</div> : null}
      {sub ? <div className="sub">{sub}</div> : null}
    </div>
  );
}

// SpendChange: one line per recorded currency, never combined.
export function SpendChange({ changes }: { changes: Record<string, Change> }) {
  const entries = Object.entries(changes).sort(([a], [b]) => a.localeCompare(b));
  if (entries.length === 0) return <span className="change change-none">no spend in either period</span>;
  return (
    <>
      {entries.map(([cur, c]) => (
        <div key={cur}>
          {entries.length > 1 ? `${cur}: ` : null}
          <ChangeLine change={c} format={(n) => money(n, cur)} />
        </div>
      ))}
    </>
  );
}

function bucketLabel(b: TrendBucket, hourly: boolean): string {
  return hourly ? utcShort(b.start).slice(6) : b.start.slice(5, 10);
}

// Trend: the period's buckets as bars, the previous period's as outlines at
// the same position. Every bar is one bucket of the report; the bucket the
// read time falls in is marked as still open. The table holds the same
// numbers.
export function Trend({ r, metric, onMetric, metrics }: { r: PeriodReport; metric: TrendMetric; onMetric: (m: TrendMetric) => void; metrics?: TrendMetric[] }) {
  const format = trendFormat(metric, r.currency);
  const hourly = r.period.bucket === "1h";
  const cur = r.trend.map((b) => trendValue(b, metric, r.currency));
  const prev = r.previous_trend.map((b) => trendValue(b, metric, r.currency));
  const n = Math.max(cur.length, prev.length);
  const w = 720, h = 170;
  const pad = { l: 8, r: 8, t: 10, b: 2 };
  const max = Math.max(1e-12, ...cur, ...prev);
  const bw = n > 0 ? (w - pad.l - pad.r) / n : 0;
  const y = (v: number) => pad.t + (h - pad.t - pad.b) * (1 - Math.max(0, v) / max);
  const ticks = n > 0 ? Array.from(new Set([0, Math.floor(n / 2), n - 1])) : [];
  const label = TREND_METRICS.find((m) => m.key === metric)?.label ?? metric;
  const windows = r.consumers.active_windows;
  // The chart draws one unit. The table lists a bucket's spend in every
  // recorded currency.
  const others = metric === "spend" && [...r.trend, ...r.previous_trend].some((b) => b.unknown_currency_amount || Object.keys(b.amounts).some((c) => c !== r.currency));
  const cell = (b: TrendBucket | undefined, v: number | undefined) =>
    b === undefined ? "—" : metric === "spend" ? amountText({ amounts: b.amounts, unknown_currency: b.unknown_currency_amount ? { records: 0, amount: b.unknown_currency_amount } : undefined }, format(0)) : format(v ?? 0);
  return (
    <section className="card" aria-labelledby="trend-title">
      <div className="card-head">
        <h2 id="trend-title">Trend</h2>
        <div className="segmented" role="group" aria-label="Trend metric">
          {TREND_METRICS.filter((m) => !metrics || metrics.includes(m.key)).map((m) => (
            <button key={m.key} type="button" aria-pressed={metric === m.key} onClick={() => onMetric(m.key)}>
              {m.label}
            </button>
          ))}
        </div>
      </div>
      <div className="card-body stack">
        <figure className="stack" data-testid="trend">
          <svg className="chart" viewBox={`0 0 ${w} ${h}`} preserveAspectRatio="none" role="img" aria-label={`${label} per ${hourly ? "hour" : "day"}, UTC; highest ${format(Math.max(0, ...cur, ...prev))}`}>
            <line className="axis" x1={pad.l} x2={w - pad.r} y1={h - pad.b} y2={h - pad.b} />
            {Array.from({ length: n }, (_, i) => {
              const b = r.trend[i];
              const x = pad.l + i * bw + bw * 0.14;
              const bwi = Math.max(1, bw * 0.72);
              const c = cur[i], p = prev[i];
              return (
                <g key={i}>
                  <title>{`${b ? `${utcShort(b.start)} UTC: ${format(c ?? 0)}${b.provisional ? " (still open)" : ""}` : ""}${p !== undefined ? `; previous period: ${format(p)}` : ""}`}</title>
                  {c !== undefined && c > 0 ? <rect className={b?.provisional ? "bar bar-open" : "bar"} x={x} width={bwi} y={y(c)} height={h - pad.b - y(c)} /> : null}
                  {p !== undefined && p > 0 ? <rect className="bar-prev" x={x} width={bwi} y={y(p)} height={h - pad.b - y(p)} /> : null}
                </g>
              );
            })}
          </svg>
          <div className="chart-ticks small muted" aria-hidden="true">
            {ticks.map((i) => <span key={i}>{r.trend[i] ? bucketLabel(r.trend[i]!, hourly) : ""}</span>)}
          </div>
          <figcaption className="legend">
            <span><i className="l-req" />This period</span>
            <span><i className="l-prev" />Previous period</span>
            <span className="muted">highest {format(Math.max(0, ...cur, ...prev))} · the last bar is still open{others ? ` · chart in ${r.currency} only, other currencies in the table` : ""}</span>
          </figcaption>
        </figure>
        {metric === "people" ? (
          <p className="small" data-testid="active-windows">
            Distinct people to {utcShort(r.period.to)} UTC:{" "}
            {windows.map((a, i) => (
              <span key={a.window}>
                {i > 0 ? " · " : ""}
                <strong>{integer(a.humans)}</strong> {a.window === "1d" ? "today" : a.window === "7d" ? "in 7 days" : "in 30 days"}
              </span>
            ))}
          </p>
        ) : null}
        <details>
          <summary data-testid="trend-table-toggle">Show as table</summary>
          <div className="table-wrap">
            <table data-testid="trend-table">
              <thead><tr><th>{hourly ? "Hour (UTC)" : "Day (UTC)"}</th><th className="num">{label}</th><th className="num">Previous period</th></tr></thead>
              <tbody>
                {r.trend.map((b, i) => (
                  <tr key={b.start} data-bucket={b.start}>
                    <td>{hourly ? utcShort(b.start) : b.start.slice(0, 10)}{b.provisional ? " (open)" : ""}</td>
                    <td className="num">{cell(b, cur[i])}</td>
                    <td className="num">{cell(r.previous_trend[i], prev[i])}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </details>
      </div>
    </section>
  );
}

// Breakdown: the report's rows in the report's order (highest spend first).
export function Breakdown({ r, dimension, onDimension, allTenants, extra }: { r: PeriodReport; dimension: Dimension; onDimension: (d: Dimension) => void; allTenants: boolean; extra?: Record<string, string | undefined> }) {
  const rows = r.breakdown.rows;
  const people = rows.some((row) => row.active_humans !== undefined);
  const tenantOf = (row: { tenant_id?: string }) => row.tenant_id ?? r.scope.tenant_id ?? "";
  return (
    <section className="card" aria-labelledby="breakdown-title">
      <div className="card-head">
        <h2 id="breakdown-title">Where the spend is</h2>
        <label className="small">
          By{" "}
          <select value={dimension} onChange={(e) => onDimension(e.target.value as Dimension)} data-testid="dimension">
            {DIMENSIONS.map((d) => (
              <option key={d.key} value={d.key} disabled={d.oneTenant && allTenants}>
                {d.label}{d.oneTenant && allTenants ? " (pick a tenant)" : ""}
              </option>
            ))}
          </select>
        </label>
      </div>
      {rows.length === 0 ? (
        <EmptyState title="No recorded activity in this period" />
      ) : (
        <div className="table-wrap">
          <table data-testid="breakdown">
            <thead>
              <tr>
                <th>{DIMENSIONS.find((d) => d.key === dimension)?.label}</th>
                {allTenants && dimension === "application" ? <th>Tenant</th> : null}
                <th className="num">Spend</th><th className="num">{Object.keys(r.current.receipt.amounts).some((c) => c !== r.currency) ? `Share of ${r.currency}` : "Share"}</th><th className="num">Requests</th><th className="num">Cost per request</th>
                {people ? <th className="num">People</th> : null}
                <th>Change</th>
                {dimension === "application" ? <th><span className="visually-hidden">Sessions</span></th> : null}
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => {
                const name = rowName(row, dimension);
                const cpr = ratioText(row.cost_per_request, (n) => money(n, row.cost_per_request.currency));
                return (
                  <tr key={`${row.tenant_id ?? ""}/${row.key}/${row.principal_type ?? ""}/${row.unknown_consumer ? "u" : ""}`}>
                    <td>
                      {dimension === "application" ? <Link to={scoped(`/use-cases/${encodeURIComponent(row.key)}`, tenantOf(row), extra)}>{name}</Link> : row.key === "" || row.unknown_consumer ? <span className="muted">{name}</span> : name}
                      {row.principal_type ? <span className="muted small"> {row.principal_type}</span> : null}
                    </td>
                    {allTenants && dimension === "application" ? <td>{row.tenant_id}</td> : null}
                    <td className="num">{amountText(row.spend, "—")}</td>
                    <td className="num">{row.share === undefined || row.spend.amounts[r.currency] === undefined ? "—" : percent(row.share * 100)}</td>
                    <td className="num">{integer(row.model_requests)}</td>
                    <td className="num">{cpr.available ? cpr.text : <span className="muted" title={cpr.text}>—<span className="visually-hidden"> {cpr.text}</span></span>}</td>
                    {people ? <td className="num">{row.active_humans === undefined ? "—" : integer(row.active_humans)}</td> : null}
                    <td className="small"><SpendChange changes={row.spend_change} /></td>
                    {dimension === "application" ? <td className="small"><Link to={scoped("/sessions", tenantOf(row), { agent: row.key })}>Sessions</Link></td> : null}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

// SpendingChange: the report's contributions to the change in spend. They
// add up to the total; the report says when it cannot split it.
export function SpendingChange({ r }: { r: PeriodReport }) {
  const d = r.drivers;
  const lines = driverLines(r);
  const total = d.total;
  const largest = Math.max(1e-12, ...lines.map((l) => Math.abs(l.amount)));
  return (
    <section className="card" aria-labelledby="drivers-title">
      <div className="card-head">
        <h2 id="drivers-title" className="row">
          Spending change
          <Help about="spending change">
            Arithmetic over recorded requests, models, tokens and applied rates. It shows where the difference sits, not why it happened, and no part of it is a saving. Prices and tokens per request are separated only for models whose applied rates are recorded in both periods.
          </Help>
        </h2>
        {total !== undefined ? <strong data-testid="drivers-total">{signed(total, (n) => money(n, d.currency))}</strong> : null}
      </div>
      <div className="card-body">
        {total === undefined ? (
          <p className="muted" data-testid="drivers-unavailable">Not split into drivers: {reasonText(d.unavailable)}.</p>
        ) : (
          <table className="drivers" data-testid="drivers">
            <tbody>
              {lines.map((l) => (
                <tr key={l.key}>
                  <td>{l.label}</td>
                  <td className="num">{signed(l.amount, (n) => money(n, d.currency))}</td>
                  <td className="driver-bar" aria-hidden="true">
                    <span className={l.amount < 0 ? "neg" : "pos"} ref={(el) => el && (el.style.width = `${Math.round((Math.abs(l.amount) / largest) * 100)}%`)} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </section>
  );
}

// SessionLine: session economics in one line, only when a session exists.
export function SessionLine({ r, tenant }: { r: PeriodReport; tenant: string }) {
  const s = r.sessions;
  if (s.sessions === 0) return null;
  const per = ratioText(s.cost_per_session, (n) => money(n, s.cost_per_session.currency));
  return (
    <p className="small" data-testid="session-line">
      <Link to={scoped("/sessions", tenant, { agent: r.scope.agent_id })}>{plural(s.sessions, "identified session")}</Link>: {amountText(s.identified.spend)}
      {s.coverage.value !== undefined ? ` (${percent(s.coverage.value * 100)} of spend)` : ""}
      {per.available ? `, ${per.text} per session in this period` : ""}. Outside sessions: {amountText(s.ungrouped.spend)}.
      {s.ambiguous_identifiers ? ` ${plural(s.ambiguous_identifiers, "identifier")} with more than one owner not counted.` : ""}
    </p>
  );
}
