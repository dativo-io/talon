import type { ReactNode } from "react";
import { Link } from "react-router-dom";
import type { CacheCoverage, CacheEconomics, Change, Dimension, PeriodReport, Preset, Ratio, Receipt, ReceiptFigures, TokenTotals, TrendBucket } from "../api/types";
import { cacheTokens } from "../lib/costs";
import { DEFAULT_PRESET, DIMENSIONS, PRESETS, TREND_METRICS, amountText, axisTop, cacheCoverageLeftOut, cacheCoverageQualified, cacheCoverageQualifiers, cacheCoverageText, changeView, driverLines, peopleView, plural, ratioText, reasonText, recordedCurrencies, rowName, shownCurrency, signed, sortRows, trendFormat, trendDrawing, trendValue, warningLines, windowsText, type Sort, type SortKey, type TrendMetric } from "../lib/economics";
import { humanize, integer, money, percent, relative, utcShort } from "../lib/format";
import { scoped } from "../lib/scope";
import { Badge, BudgetUtilization, EmptyState } from "./ui";

// Shared pieces of the economics views (#645). They present the period
// report; no figure is computed here.

// Heading level of a card: 2 where it is a section of its page, 3 inside a
// page section (the application's Economics).
type Level = 2 | 3;

function Heading({ level, id, hidden, children }: { level: Level; id: string; hidden?: boolean; children: ReactNode }) {
  const cls = hidden ? "visually-hidden" : undefined;
  return level === 2 ? <h2 id={id} className={cls}>{children}</h2> : <h3 id={id} className={cls}>{children}</h3>;
}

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
      {r.scope.tenant_scope === "all_tenants" ? "all tenants" : `tenant ${r.scope.tenant_id}`} · {shownCurrency(r)} · read {relative(asOf)}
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
          {entries.length > 1 ? <span className="muted">{cur} </span> : null}
          <ChangeLine change={c} format={(n) => money(n, cur)} />
        </div>
      ))}
    </>
  );
}

const DAY = new Intl.DateTimeFormat("en", { month: "short", day: "numeric", timeZone: "UTC" });

function bucketLabel(b: TrendBucket, hourly: boolean): string {
  return hourly ? `${b.start.slice(11, 13)}:00` : DAY.format(new Date(b.start));
}

// Trend: the period's buckets as bars, the previous period's as outlines at
// the same position. Every bar is one bucket of the report; the bucket the
// read time falls in is marked as still open. The table holds the same
// numbers. currency is the recorded currency spend is drawn in.
export function Trend({ r, metric, onMetric, metrics, currency = r.currency, level = 2 }: { r: PeriodReport; metric: TrendMetric; onMetric: (m: TrendMetric) => void; metrics?: TrendMetric[]; currency?: string; level?: Level }) {
  const format = trendFormat(metric, currency);
  const hourly = r.period.bucket === "1h";
  const cur = r.trend.map((b) => trendValue(b, metric, currency));
  const prev = r.previous_trend.map((b) => trendValue(b, metric, currency));
  const n = Math.max(cur.length, prev.length);
  const w = 720, h = 170;
  const pad = { l: 8, r: 8, t: 10, b: 2 };
  const drawing = trendDrawing([...cur, ...prev]);
  const highest = Math.max(0, ...[...cur, ...prev].filter((v): v is number => v !== undefined));
  const top = axisTop(highest);
  const bw = n > 0 ? (w - pad.l - pad.r) / n : 0;
  const y = (v: number) => pad.t + (h - pad.t - pad.b) * (1 - Math.max(0, v) / top);
  const every = Math.max(1, Math.ceil(n / 8));
  const label = TREND_METRICS.find((m) => m.key === metric)?.label ?? metric;
  const unit = `${metric === "spend" ? currency : label.toLowerCase()} per ${hourly ? "hour" : "day"}, UTC`;
  const unmeasured = metric === "people" && !peopleView(r.current.active_consumers).measured;
  // Buckets whose requests identify no consumer: no count, and not a zero.
  const gaps = metric === "people" ? r.trend.filter((b) => b.consumers_unidentified).length : 0;
  const gapNote = gaps > 0 ? `${plural(gaps, hourly ? "hour" : "day")} not measured: no request identified its consumer.` : "";
  // The chart draws one unit. The table lists a bucket's spend in every
  // recorded currency.
  const others = metric === "spend" && [...r.trend, ...r.previous_trend].some((b) => b.unknown_currency_amount || Object.keys(b.amounts).some((c) => c !== currency));
  const cell = (b: TrendBucket | undefined, v: number | undefined) =>
    b === undefined ? "—" : metric === "spend" ? amountText({ amounts: b.amounts, unknown_currency: b.unknown_currency_amount ? { records: 0, amount: b.unknown_currency_amount } : undefined }, format(0)) : v === undefined ? "not measured" : format(v);
  return (
    <section className="card" aria-labelledby="trend-title">
      <div className="card-head">
        <Heading level={level} id="trend-title">Trend</Heading>
        <div className="segmented" role="group" aria-label="Trend metric">
          {TREND_METRICS.filter((m) => !metrics || metrics.includes(m.key)).map((m) => (
            <button key={m.key} type="button" aria-pressed={metric === m.key} onClick={() => onMetric(m.key)}>
              {m.label}
            </button>
          ))}
        </div>
      </div>
      <div className="card-body stack">
        {unmeasured ? (
          <p className="muted" data-testid="trend-unavailable">Active people not measured: no request in this period identifies its consumer.</p>
        ) : drawing === "signed" ? (
          <p className="muted" data-testid="trend-signed">Amounts below zero (adjustments) in this series: not drawn as bars. Every amount is in the table.</p>
        ) : drawing === "empty" ? (
          <p className="muted" data-testid="trend-unavailable">{metric === "spend" ? `No ${currency} spend` : `No ${label.toLowerCase()}`} recorded in this period or the previous one.{gapNote ? ` ${gapNote}` : ""}</p>
        ) : (
          <figure className="stack" data-testid="trend">
            <div className="chart-frame">
              <span className="chart-y y-top small muted" aria-hidden="true">{format(top)}</span>
              <span className="chart-y y-mid small muted" aria-hidden="true">{format(top / 2)}</span>
              <svg className="chart" viewBox={`0 0 ${w} ${h}`} preserveAspectRatio="none" role="img" aria-label={`${label}: ${unit}; highest ${format(highest)}`}>
                <line className="grid-line" x1={pad.l} x2={w - pad.r} y1={y(top)} y2={y(top)} />
                <line className="grid-line" x1={pad.l} x2={w - pad.r} y1={y(top / 2)} y2={y(top / 2)} />
                <line className="axis" x1={pad.l} x2={w - pad.r} y1={h - pad.b} y2={h - pad.b} />
                {Array.from({ length: n }, (_, i) => {
                  const b = r.trend[i];
                  const x = pad.l + i * bw + bw * 0.14;
                  const bwi = Math.max(1, bw * 0.72);
                  const c = cur[i], p = prev[i];
                  return (
                    <g key={i}>
                      <title>{`${b ? `${utcShort(b.start)} UTC: ${c === undefined ? "not measured" : format(c)}${b.provisional ? " (still open)" : ""}` : ""}${p !== undefined ? `; previous period: ${format(p)}` : ""}`}</title>
                      {b && c === undefined ? <rect className="bar-gap" x={x} width={bwi} y={pad.t} height={h - pad.b - pad.t} /> : null}
                      {c !== undefined && c > 0 ? <rect className={b?.provisional ? "bar bar-open" : "bar"} x={x} width={bwi} y={y(c)} height={h - pad.b - y(c)} /> : null}
                      {p !== undefined && p > 0 ? <rect className="bar-prev" x={x} width={bwi} y={y(p)} height={h - pad.b - y(p)} /> : null}
                    </g>
                  );
                })}
              </svg>
            </div>
            <div className="chart-ticks small muted" aria-hidden="true" ref={(el) => { if (el) el.style.gridTemplateColumns = `repeat(${n}, 1fr)`; }}>
              {Array.from({ length: n }, (_, i) => <span key={i} className={(i / every) % 2 === 1 ? "tick-alt" : undefined}>{r.trend[i] && i % every === 0 ? bucketLabel(r.trend[i]!, hourly) : ""}</span>)}
            </div>
            <figcaption className="legend">
              <span><i className="l-req" />This period</span>
              <span><i className="l-prev" />Previous period</span>
              <span><i className="l-open" />Still open</span>
              {gaps > 0 ? <span data-testid="trend-gaps"><i className="l-gap" />{gapNote}</span> : null}
              <span className="muted">{unit}{others ? ` · other currencies in the table` : ""}</span>
            </figcaption>
          </figure>
        )}
        <details open={drawing === "signed" && !unmeasured ? true : undefined}>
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

// CurrencySelector: the recorded currency the breakdown is ranked in and
// the trend is drawn in. Shown only when more than one was recorded; nothing
// is converted.
export function CurrencySelector({ r, onChange }: { r: PeriodReport; onChange: (c: string) => void }) {
  const shown = shownCurrency(r);
  const options = recordedCurrencies(r);
  if (!options.includes(shown)) options.push(shown);
  if (options.length < 2) return null;
  return (
    <label>
      Currency
      <select value={shown} onChange={(e) => onChange(e.target.value === r.currency ? "" : e.target.value)} data-testid="currency">
        {options.map((c) => <option key={c} value={c}>{c}</option>)}
      </select>
    </label>
  );
}

function SortHeader({ label, k, sort, onSort }: { label: string; k: SortKey; sort: Sort | null; onSort?: (s: string) => void }) {
  // Without a chosen sort the rows are in the report's order: spend, highest first.
  const active = sort ? sort.key === k : k === "spend";
  const desc = sort ? sort.desc : true;
  if (!onSort) return <th className="num">{label}</th>;
  const next = active && desc ? `${k}:asc` : k === "spend" ? "" : k;
  return (
    <th className="num" aria-sort={active ? (desc ? "descending" : "ascending") : "none"}>
      <button type="button" className="sort" onClick={() => onSort(next)} data-sort={k}>
        {label}
        <span aria-hidden="true">{active ? (desc ? " ▼" : " ▲") : ""}</span>
      </button>
    </th>
  );
}

// Breakdown: the report's rows, highest spend first unless the reader sorts
// by another of the rows' own figures. Ranking, shares and sorting are in
// one recorded currency; a row without an amount in it is listed after.
export function Breakdown({ r, dimension, onDimension, allTenants, extra, dimensions, sort = null, onSort, level = 2 }: { r: PeriodReport; dimension: Dimension; onDimension: (d: Dimension) => void; allTenants: boolean; extra?: Record<string, string | undefined>; dimensions?: Dimension[]; sort?: Sort | null; onSort?: (s: string) => void; level?: Level }) {
  const currency = shownCurrency(r);
  const rows = sortRows(r.breakdown.rows, sort, currency);
  const people = rows.some((row) => row.active_humans !== undefined);
  const several = recordedCurrencies(r).length > 1;
  const tenantOf = (row: { tenant_id?: string }) => row.tenant_id ?? r.scope.tenant_id ?? "";
  return (
    <section className="card" aria-labelledby="breakdown-title">
      <div className="card-head">
        <Heading level={level} id="breakdown-title">Where the spend is</Heading>
        <label className="small">
          By{" "}
          <select value={dimension} onChange={(e) => onDimension(e.target.value as Dimension)} data-testid="dimension">
            {DIMENSIONS.filter((d) => !dimensions || dimensions.includes(d.key)).map((d) => (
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
          <table data-testid="breakdown" className="breakdown">
            <thead>
              <tr>
                <th>{DIMENSIONS.find((d) => d.key === dimension)?.label}</th>
                {allTenants && dimension === "application" ? <th>Tenant</th> : null}
                <SortHeader label="Spend" k="spend" sort={sort} onSort={onSort} />
                <th className="num">{several ? `Share of ${currency}` : "Share"}</th>
                <SortHeader label="Requests" k="requests" sort={sort} onSort={onSort} />
                <SortHeader label="Cost per request" k="cost_per_request" sort={sort} onSort={onSort} />
                {people ? <SortHeader label="Active people" k="people" sort={sort} onSort={onSort} /> : null}
                <th aria-sort={sort?.key === "change" ? (sort.desc ? "descending" : "ascending") : "none"}>
                  {onSort ? <button type="button" className="sort" data-sort="change" onClick={() => onSort(sort?.key === "change" && sort.desc ? "change:asc" : "change")}>Change<span aria-hidden="true">{sort?.key === "change" ? (sort.desc ? " ▼" : " ▲") : ""}</span></button> : "Change"}
                </th>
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
                    <td className="num share">
                      {row.share === undefined ? "—" : (
                        <>
                          {percent(row.share * 100)}
                          <span className="share-bar" aria-hidden="true"><i ref={(el) => { if (el) el.style.width = `${Math.round(Math.min(1, Math.max(0, row.share ?? 0)) * 100)}%`; }} /></span>
                        </>
                      )}
                    </td>
                    <td className="num">{integer(row.model_requests)}</td>
                    <td className="num">{cpr.available ? cpr.text : <span className="muted" title={cpr.text}>—<span className="visually-hidden"> {cpr.text}</span></span>}</td>
                    {people ? <td className="num">{row.consumers_unidentified ? <span className="muted">Not measured</span> : row.active_humans === undefined ? "—" : integer(row.active_humans)}</td> : null}
                    <td className="small"><SpendChange changes={row.spend_change} /></td>
                    {dimension === "application" ? <td className="small"><Link to={scoped("/sessions", tenantOf(row), { agent: row.key, ...extra })}>Sessions</Link></td> : null}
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
      <Link to={scoped("/sessions", tenant, { agent: r.scope.agent_id, period: r.period.preset === DEFAULT_PRESET ? undefined : r.period.preset })}>{plural(s.sessions, "identified session")}</Link>: {amountText(s.identified.spend)}
      {s.coverage.value !== undefined ? ` (${percent(s.coverage.value * 100)} of spend)` : ""}
      {per.available ? `, ${per.text} per session in this period` : ""}. Outside sessions: {amountText(s.ungrouped.spend)}.
      {s.ambiguous_identifiers ? ` ${plural(s.ambiguous_identifiers, "identifier")} with more than one owner not counted.` : ""}
    </p>
  );
}

// PeopleKpi: distinct people of the period, with what the count was
// measured over (services, requests from unknown consumers) and the same
// count today, in 7 and in 30 days. Not measured is never shown as zero.
export function PeopleKpi({ r }: { r: PeriodReport }) {
  const a = r.current.active_consumers;
  const p = peopleView(a);
  // Today, 7 and 30 days, unless none of them could be measured either.
  const windows = (r.consumers.active_windows ?? []).some((w) => peopleView(w).measured) ? windowsText(r.consumers.active_windows) : [];
  const attribution = [a.services > 0 ? plural(a.services, "service") : "", p.note ?? ""].filter(Boolean).join(" · ");
  return (
    <Kpi testid="kpi-people" label="Active people" value={p.value} unavailable={!p.measured}
      change={p.measured ? <ChangeLine change={r.change.active_humans} format={integer} /> : undefined}
      sub={
        <>
          {attribution ? <div data-testid="people-attribution">{attribution}</div> : null}
          {windows.length > 0 ? <div className="windows" data-testid="active-windows">{windows.map((w) => <span key={w}>{w}</span>)}</div> : null}
        </>
      }
      help={<>People whose own credential made a governed request in the period, a refused one included; today, 7 days and 30 days are the same count to the read time and overlap. A request through a shared key identifies no consumer and counts for nobody. A credential in use is not proof the person was present.</>} />
  );
}

// EconomicsKpis: the four figures of a period, each with its change.
export function EconomicsKpis({ r, level = 2 }: { r: PeriodReport; level?: Level }) {
  const cur = r.current;
  const spend = { amounts: cur.receipt.amounts, unknown_currency: cur.receipt.unknown_currency };
  const cpr = ratioText(cur.cost_per_request, (n) => money(n, cur.cost_per_request.currency));
  return (
    <section aria-labelledby="kpi-title">
      <Heading level={level} id="kpi-title" hidden>Figures</Heading>
      <div className="grid stats">
        <Kpi testid="kpi-spend" label="Observed spend" value={amountText(spend, money(0, r.currency))} change={<SpendChange changes={r.change.spend} />}
          help={<>What Talon calculated from its pricing table for the traffic it recorded: not a provider invoice, and usage outside Talon&apos;s route is not in it. Amounts stay in their recorded currency.</>} />
        <Kpi testid="kpi-requests" label="Model requests" value={integer(cur.model_requests)} change={<ChangeLine change={r.change.model_requests} format={integer} />}
          sub={cur.refused_requests > 0 ? `${integer(cur.refused_requests)} refused, not counted` : undefined}
          help={<>Requests Talon admitted, including those answered from its cache. Refused requests, provider retries inside one request and settlement records are not requests.</>} />
        <Kpi testid="kpi-cost-per-request" label="Cost per request" value={cpr.text} unavailable={!cpr.available}
          change={cpr.available ? <ChangeLine change={r.change.cost_per_request} format={(n) => money(n, cur.cost_per_request.currency)} /> : undefined}
          help={<>Recorded cost of model requests, with their failed attempts, retries and settlements counted once, over admitted requests. Stated only when the cost and the requests are the same requests: not while a settlement ties an amount to a request of another period. Tool and action cost is not in it.</>} />
        <PeopleKpi r={r} />
      </div>
    </section>
  );
}

// EconomicsWarnings: one line per condition that qualifies the figures.
// budgets=false leaves out the budget and denial lines, for a page that shows
// the budgets themselves.
export function EconomicsWarnings({ r, tenant, budgets = true }: { r: PeriodReport; tenant: string; budgets?: boolean }) {
  const lines = warningLines(r).filter((l) => budgets || !(l.key.startsWith("budget-") || l.key === "denials"));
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

// Budgets: utilization against the effective caps of the UTC day and month,
// as the report resolved them, and the requests a budget denied in the period.
export function Budgets({ r, note, tenant }: { r: PeriodReport; note?: string; tenant: string }) {
  const b = r.budgets;
  const d = r.budget_denials;
  const unavailable = (b?.unavailable ?? []).length > 0;
  return (
    <div className="stack" data-testid="budgets">
      {b ? (
        <div className="grid two">
          <div><h3>Daily budget</h3><BudgetUtilization b={b.daily} currency={r.currency} unavailable={unavailable} reason={reasonText(b.unavailable)} /></div>
          <div><h3>Monthly budget</h3><BudgetUtilization b={b.monthly} currency={r.currency} unavailable={unavailable} reason={reasonText(b.unavailable)} /></div>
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
    </div>
  );
}

function cacheText(t: TokenTotals, field: "cache_read" | "cache_write"): string {
  const v = cacheTokens(t, field);
  return v === null ? "unknown" : `${v.lowerBound ? "≥ " : ""}${integer(v.value)}`;
}

// ratioMoney: an amount the report computed, or why it has none. Nothing is
// calculated here.
function ratioMoney(r: Ratio | undefined, withSign = false): string {
  const format = (n: number) => (withSign ? signed(n, (v) => money(v, r?.currency)) : money(n, r?.currency));
  return ratioText(r, format).text;
}

// modelAmount: an amount of a table row, or "n/a". Why it has none is in the
// coverage note under the table.
function modelAmount(r: Ratio | undefined, withSign = false): string {
  return r?.value === undefined ? "n/a" : ratioMoney(r, withSign);
}

// CacheSummary: whether caching made the input side cheaper or dearer, by
// about how much, and over how much of the data, at a glance. Every amount
// is the report's; the bars only draw two of them side by side.
function CacheSummary({ ce }: { ce: CacheEconomics }) {
  const input = ce.input_cost.value;
  const uncached = ce.input_cost_uncached_estimate.value;
  const diff = ce.difference_estimate.value;
  const currency = ce.input_cost.currency;
  if (input === undefined) {
    return <p className="cache-unavailable" data-testid="cache-comparison-unavailable">Input cost not available: {reasonText(ce.input_cost.unavailable).toLowerCase() || "not reported"}.</p>;
  }
  const widest = Math.max(input, uncached ?? 0) || 1;
  const width = (v: number) => `${Math.max(1, (v / widest) * 100)}%`;
  return (
    <div className="cache-summary">
      <div className="cache-bars" role="group" aria-label="Input cost against the same tokens uncached">
        <span className="cache-bar-label">Input cost</span>
        <span className="cache-bar"><i style={{ width: width(input) }} /></span>
        <strong className="num" data-testid="cache-input-cost">{money(input, currency)}</strong>
        {uncached !== undefined ? (
          <>
            <span className="cache-bar-label">Uncached, est.</span>
            <span className="cache-bar estimate"><i style={{ width: width(uncached) }} /></span>
            <span className="num" data-testid="cache-uncached-estimate">{money(uncached, currency)}</span>
          </>
        ) : null}
      </div>
      {diff !== undefined ? (
        <p className={`cache-verdict ${diff < 0 ? "worse" : "better"}`} data-testid="cache-difference">
          <strong>{signed(diff, (v) => money(v, currency))}</strong> {diff < 0 ? "dearer with cache" : diff > 0 ? "cheaper with cache" : "no difference"}
          <span className="muted">, estimated</span>
        </p>
      ) : (
        <p className="cache-unavailable" data-testid="cache-comparison-unavailable">
          Comparison unavailable: {reasonText(ce.difference_estimate.unavailable).toLowerCase()}.
        </p>
      )}
    </div>
  );
}

// TokenMix: fresh input, cache reads and cache writes as one bar, with the
// report's cache-read share. No bar when any cache count is unknown: its
// proportions would be wrong.
function TokenMix({ t, share }: { t: TokenTotals; share: Ratio | undefined }) {
  const read = cacheTokens(t, "cache_read");
  const write = cacheTokens(t, "cache_write");
  const complete = read !== null && write !== null && !read.lowerBound && !write.lowerBound;
  const total = t.input + (read?.value ?? 0) + (write?.value ?? 0);
  const shareText = ratioText(share, (n) => `${(n * 100).toFixed(1)}%`);
  const part = (v: number) => `${(v / (total || 1)) * 100}%`;
  return (
    <div className="token-mix">
      <div className="token-share">
        <strong data-testid="cache-read-share">{shareText.available ? shareText.text : "—"}</strong>
        <span className="muted">cache-read share of input</span>
      </div>
      {complete && total > 0 ? (
        <span className="token-bar" aria-hidden="true">
          <i className="fresh" style={{ width: part(t.input) }} />
          <i className="read" style={{ width: part(read.value) }} />
          <i className="write" style={{ width: part(write.value) }} />
        </span>
      ) : null}
      <span className="token-legend small">
        <span><i className="swatch fresh" />Fresh <b data-testid="tokens-fresh">{integer(t.input)}</b></span>
        <span><i className="swatch read" />Read <b data-testid="tokens-read">{cacheText(t, "cache_read")}</b></span>
        <span><i className="swatch write" />Written <b data-testid="tokens-write">{cacheText(t, "cache_write")}</b></span>
      </span>
    </div>
  );
}

// CacheCoverageLine: one indication of how much of the data the cache
// figures stand on. The reasons are behind the help; unknown is never zero.
function CacheCoverageLine({ cov, t, completeness }: { cov: CacheCoverage; t: TokenTotals; completeness: Receipt["completeness"] }) {
  const unpriced = completeness.find((c) => c.code === "unpriced_usage")?.records ?? 0;
  const charged = t.records_cost_without_usage;
  const partial = cacheCoverageQualified(cov) || charged > 0;
  const left = cacheCoverageLeftOut(cov, unpriced);
  const qualified = cacheCoverageQualifiers(cov);
  return (
    <div className="cache-coverage" data-testid="cache-coverage">
      <span>{integer(cov.records_included)} of {integer(cov.records_with_usage)} calls with usage in input cost</span>
      <span data-testid="cache-coverage-status"><Badge tone={partial ? "warn" : "ok"}>{partial ? "Partial" : "Complete"}</Badge></span>
      {charged > 0 ? <span className="muted" data-testid="cache-charged-without-usage">{plural(charged, "charged call")} without usage</span> : null}
      {partial ? (
        <Help about="cache coverage">
          {left.length > 0 ? <><strong>Left out</strong><ul>{left.map((l) => <li key={l}>{l}</li>)}</ul></> : null}
          {qualified.length > 0 ? <><strong>Included, qualified</strong> (a call can be in more than one)<ul>{qualified.map((l) => <li key={l}>{l}</li>)}</ul></> : null}
          {charged > 0 ? <p>{plural(charged, "charged call")} without usable usage: the booked estimate is in the spend, not in these figures.</p> : null}
          <p>Unknown counts are not zero.</p>
        </Help>
      ) : null}
    </div>
  );
}

// EconomicsDetails: the tables behind the figures, closed by default.
// budgets adds the budget disclosure, for a page that does not show the
// budgets above.
export function EconomicsDetails({ r, note, tenant, budgets, level = 2 }: { r: PeriodReport; note?: string; tenant: string; budgets?: boolean; level?: Level }) {
  const t = r.current.receipt.tokens;
  const models = r.current.receipt.models.filter((m) => m.model !== "");
  const ce = r.current.cache_economics;
  const cov = ce?.coverage;
  const byModel = r.current.cache_economics_by_model ?? [];
  const modelEconomics = (provider: string, model: string) => byModel.find((e) => e.provider === provider && e.model === model);
  const modelNotes = byModel.filter((e) => cacheCoverageQualified(e.coverage));
  // The provider is shown only where a model name alone is ambiguous.
  const ambiguous = new Set(byModel.map((e) => e.model).filter((m, i, all) => all.indexOf(m) !== i));
  const hasFigures = ce !== undefined && cov !== undefined && cov.records_with_usage > 0;
  return (
    <section className="card disclosures" aria-labelledby="details-title">
      <Heading level={level} id="details-title" hidden>Details</Heading>
      <details data-testid="details-tokens">
        <summary>Tokens and cache</summary>
        {hasFigures ? <CacheSummary ce={ce} /> : null}
        <TokenMix t={t} share={r.current.cache_read_share} />
        {hasFigures ? <CacheCoverageLine cov={cov} t={t} completeness={r.current.receipt.completeness} /> : null}
        {byModel.length > 1 ? (
          <div className="table-wrap">
            <table className="cache-models" data-testid="cache-by-model">
              <thead><tr><th>Model</th><th className="num">Input cost</th><th className="num">Difference, est.</th><th className="num">Coverage</th></tr></thead>
              <tbody>
                {byModel.map((e) => (
                  <tr key={`${e.provider}/${e.model}`}>
                    <td><code>{e.model}</code>{ambiguous.has(e.model) ? <span className="muted"> · {e.provider || "provider not recorded"}</span> : null}</td>
                    <td className="num">{modelAmount(e.input_cost)}</td>
                    <td className="num">{modelAmount(e.difference_estimate, true)}</td>
                    <td className="num coverage">{integer(e.coverage.records_included)} of {integer(e.coverage.records_with_usage)}{cacheCoverageQualified(e.coverage) ? " · partial" : ""}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : null}
        <details className="technical" data-testid="details-cache-technical">
          <summary>Technical details</summary>
          <dl className="facts">
            <dt>Output</dt><dd data-testid="tokens-output">{integer(t.output)}</dd>
            {t.cache_write_extended ? <><dt>Cache write, extended retention</dt><dd>{integer(t.cache_write_extended)}</dd></> : null}
            {hasFigures ? <><dt>Effective input per 1M tokens</dt><dd data-testid="cache-effective-rate">{ratioMoney(ce.effective_input_per_1m)}</dd></> : null}
            {hasFigures ? <><dt>Calls behind the figures</dt><dd data-testid="cache-coverage-text">{cacheCoverageText(cov)}</dd></> : null}
          </dl>
          {models.length > 0 ? (
            <div className="table-wrap">
              <table data-testid="tokens-by-model">
                <thead><tr><th>Provider</th><th>Model</th><th className="num">Fresh input</th><th className="num">Cache read</th><th className="num">Cache write</th><th className="num">Output</th><th className="num">Calls included</th></tr></thead>
                <tbody>
                  {models.map((m) => {
                    const e = modelEconomics(m.provider, m.model);
                    return (
                      <tr key={`${m.provider}/${m.model}`}>
                        <td>{m.provider || <span className="muted">not recorded</span>}</td><td><code>{m.model}</code></td>
                        <td className="num">{integer(m.tokens.input)}</td><td className="num">{cacheText(m.tokens, "cache_read")}</td><td className="num">{cacheText(m.tokens, "cache_write")}</td><td className="num">{integer(m.tokens.output)}</td>
                        <td className="num">{e ? `${integer(e.coverage.records_included)} of ${integer(e.coverage.records_with_usage)}` : "n/a"}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          ) : null}
          {modelNotes.length > 0 ? (
            <ul className="small" data-testid="cache-coverage-by-model">
              {modelNotes.map((e) => <li key={`${e.provider}/${e.model}`}><code>{e.model}</code>: {cacheCoverageText(e.coverage)}</li>)}
            </ul>
          ) : null}
          <p className="small muted">
            Provider-reported counts; an unknown count is not zero. The uncached amount prices the same tokens at the recorded input rate: a price-list estimate, not a measured baseline or a saving.
          </p>
        </details>
      </details>
      <details data-testid="details-attempts">
        <summary>Retries and failed attempts</summary>
        <FigureTable title="Outcome" figures={r.current.receipt.by_outcome} />
        <FigureTable title="Sequence" figures={r.current.receipt.by_sequence} />
      </details>
      {budgets ? (
        <details data-testid="details-budgets">
          <summary>Budgets and denials</summary>
          <Budgets r={r} note={note} tenant={tenant} />
        </details>
      ) : null}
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
