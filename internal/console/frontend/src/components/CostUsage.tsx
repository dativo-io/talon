import { Link } from "react-router-dom";
import type { CostReport, TokenTotals } from "../api/types";
import { AMOUNT_WINDOWS, amountItemsText, budgetDenialsFor, cacheTokens, dailySpend, tokensFor, type AmountWindow, type DaySpendRow } from "../lib/costs";
import { integer } from "../lib/format";
import { scoped } from "../lib/scope";

// The usage facts of the shared cost report (#580): provider-reported token
// categories, the requests a spending cap denied before dispatch, and a
// window's amounts per recorded currency. Every number is a field of
// costs.Report; nothing is added up, converted or estimated here.

// Heading level of a card: 2 where it is a section of its page (Costs), 3
// inside a page section (the use case's Costs).
type Level = 2 | 3;

function CardHeading({ level, id, children }: { level: Level; id: string; children: string }) {
  return level === 2 ? <h2 id={id}>{children}</h2> : <h3 id={id}>{children}</h3>;
}

// DailySpend: the recorded spend of each UTC day of the report's windows,
// newest first (costs.Report.daily, also in talon costs --json). The last
// seven days are listed; the earlier days of the month open on request.
export function DailySpend({ r, id, level = 3 }: { r: CostReport; id: string; level?: Level }) {
  const days = dailySpend(r);
  const recent = (days ?? []).filter((d) => d.inLastSevenDays);
  const earlier = (days ?? []).filter((d) => !d.inLastSevenDays);
  return (
    <section className="card" aria-labelledby={id} data-testid="daily-spend">
      <div className="card-head">
        <CardHeading level={level} id={id}>Recorded spend per day</CardHeading>
        <span className="small muted">UTC days · the last 7 days and this calendar month</span>
      </div>
      {days === null ? (
        <div className="card-body muted">unavailable: the daily amounts could not be read</div>
      ) : (
        <>
          <DayTable days={recent} />
          {earlier.length > 0 ? (
            <details className="card-body">
              <summary className="small">Earlier this month ({integer(earlier.length)} days)</summary>
              <DayTable days={earlier} />
            </details>
          ) : null}
        </>
      )}
      <div className="card-body small muted">
        A day&apos;s amount is the cost Talon recorded that day for calls on its route, every priced record included: an accounting estimate from its pricing table, not the provider&apos;s invoice.
        A failed provider attempt that may have been processed is recorded at its pre-request estimate and is not a request. Amounts in different currencies are listed side by side, never added.
        A day without recorded spend says nothing about usage outside Talon&apos;s route.
      </div>
    </section>
  );
}

function DayTable({ days }: { days: DaySpendRow[] }) {
  return (
    <div className="table-wrap">
      <table>
        <thead><tr><th>Day (UTC)</th><th className="num">Priced records</th><th className="num">Recorded spend</th></tr></thead>
        <tbody>
          {days.map((d) => (
            <tr key={d.day} data-day={d.day}>
              <td>{d.day}</td>
              <td className="num">{integer(d.records)}</td>
              <td className="num">{d.amounts.length > 0 ? amountItemsText(d.amounts) : <span className="muted">no recorded spend</span>}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

// TokenUsage: fresh input, cache read, cache write and output per UTC window.
export function TokenUsage({ r, id, level = 3 }: { r: CostReport; id: string; level?: Level }) {
  const month = tokensFor(r, "month");
  return (
    <section className="card" aria-labelledby={id} data-testid="token-usage">
      <div className="card-head">
        <CardHeading level={level} id={id}>Tokens</CardHeading>
        <span className="small muted">as providers reported them on calls through Talon · UTC windows</span>
      </div>
      <div className="table-wrap">
        <table>
          <thead>
            <tr><th>Window</th><th className="num">Fresh input</th><th className="num">Cache read</th><th className="num">Cache write</th><th className="num">Output</th><th className="num">Calls with usage</th></tr>
          </thead>
          <tbody>
            {AMOUNT_WINDOWS.map((w) => {
              const t = tokensFor(r, w.key);
              return (
                <tr key={w.key} data-window={w.key}>
                  <td>{w.label}</td>
                  {t ? <><TokenCells t={t} /><td className="num">{integer(t.records_with_usage)}</td></> : <td colSpan={5} className="muted">unavailable: the token counts could not be read</td>}
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      <div className="card-body small muted stack">
        {month && month.records_without_cache_count > 0 ? (
          <span data-testid="tokens-cache-unknown">
            {integer(month.records_without_cache_count)} of {integer(month.records_with_usage)} calls with usage this month carry no cache count: the provider reported none or sent no cache telemetry, so their cache figures are unknown, not zero.
          </span>
        ) : null}
        {month && month.records_cost_without_usage > 0 ? (
          <span data-testid="tokens-cost-without-usage">
            {integer(month.records_cost_without_usage)} calls this month have a recorded cost but no reported usage: that cost is Talon&apos;s pre-request estimate, not a price of reported tokens.
          </span>
        ) : null}
        <span>
          On gateway records fresh input excludes cache reads; a native talon run record carries the provider&apos;s prompt count as input. Cache figures are token counts, not a saving. Amounts on this page are Talon&apos;s calculation from its pricing table: an accounting estimate, not the provider&apos;s invoice.
        </span>
      </div>
    </section>
  );
}

// TokenCells: fresh input, cache read, cache write and output of one row.
export function TokenCells({ t }: { t: TokenTotals }) {
  return (
    <>
      <td className="num">{integer(t.input)}</td>
      <CacheCell t={t} field="cache_read" />
      <CacheCell t={t} field="cache_write" />
      <td className="num">{integer(t.output)}</td>
    </>
  );
}

// MonthTokenCells: a model's or provider's TokenCells, or why there are none
// (monthTokensFor: null unavailable, undefined no reported usage).
export function MonthTokenCells({ t }: { t: TokenTotals | null | undefined }) {
  if (t) return <TokenCells t={t} />;
  return <td colSpan={4} className="muted small">{t === null ? "unavailable: the token counts could not be read" : "no reported usage"}</td>;
}

// CacheCell: a cache category as far as the calls carry a cache count.
function CacheCell({ t, field }: { t: TokenTotals; field: "cache_read" | "cache_write" }) {
  const c = cacheTokens(t, field);
  const why = `${integer(t.records_without_cache_count)} of ${integer(t.records_with_usage)} calls with usage carry no cache count: unknown, not zero`;
  if (!c) return <td className="num muted" title={why}>unknown</td>;
  return <td className="num" title={c.lowerBound ? why : undefined}>{c.lowerBound ? "≥ " : ""}{integer(c.value)}</td>;
}

const CAP_CODE: Record<string, string> = {
  budget_exceeded: "daily or monthly cap",
  session_budget_exceeded: "session cap",
};

// BudgetDenials: the gateway requests a spending cap refused before
// dispatch, per window, each window with its newest signed record. A warning
// about an approaching limit is a different signal, and so says the card.
export function BudgetDenials({ r, id, tenant, level = 3 }: { r: CostReport; id: string; tenant: string; level?: Level }) {
  return (
    <section className="card" aria-labelledby={id} data-testid="budget-denials">
      <div className="card-head">
        <CardHeading level={level} id={id}>Gateway requests denied by a spending cap</CardHeading>
        <span className="small muted">refused before dispatch · signed evidence</span>
      </div>
      <div className="card-body stack">
        <dl className="facts">
          {AMOUNT_WINDOWS.map((w) => (
            <div key={w.key} className="contents">
              <dt>{w.label}</dt>
              <dd data-window={w.key}><DenialCount r={r} w={w.key} tenant={tenant} /></dd>
            </div>
          ))}
        </dl>
        <p className="small muted">
          A denied request was not sent to the provider and records no cost; the estimate it was refused on is not spend, and no saving is derived from it.
          A native talon run cost denial records no machine code and is not counted here. Approaching a limit is a separate signal: WARNING from 80% and
          CRITICAL from 95% of an effective cap, and Flagged under Attention on the Overview. Caps admit requests on Talon&apos;s pre-request estimate: they are not a
          ceiling on the provider&apos;s invoice, and usage that does not pass through Talon is not seen.
        </p>
      </div>
    </section>
  );
}

function DenialCount({ r, w, tenant }: { r: CostReport; w: AmountWindow; tenant: string }) {
  const d = budgetDenialsFor(r, w);
  if (!d) return <span className="muted">unavailable: the count could not be read</span>;
  const codes = Object.entries(d.by_code ?? {}).filter(([, n]) => n > 0);
  return (
    <span>
      <strong>{integer(d.total)}</strong>
      {codes.length > 0 ? (
        <span className="small muted"> ({codes.map(([code, n]) => `${integer(n)} ${CAP_CODE[code] ?? code}`).join(", ")})</span>
      ) : null}
      {d.newest_evidence_id ? (
        <span className="small"> · newest <Link to={scoped(`/evidence/${encodeURIComponent(d.newest_evidence_id)}`, tenant)}>{d.newest_evidence_id}</Link></span>
      ) : null}
    </span>
  );
}
