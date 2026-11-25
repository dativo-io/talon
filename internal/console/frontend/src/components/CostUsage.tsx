import { Link } from "react-router-dom";
import type { CostReport, TokenTotals } from "../api/types";
import { AMOUNT_WINDOWS, budgetDenialsFor, currencyAmounts, newestBudgetDenial, tokensFor, type AmountWindow } from "../lib/costs";
import { integer, money, utc } from "../lib/format";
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
                  {t ? <TokenCells t={t} /> : <td colSpan={5} className="muted">unavailable: the token counts could not be read</td>}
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
          Fresh input excludes cache reads. Cache figures are token counts, not a saving. Amounts on this page are Talon&apos;s calculation from its pricing table: an accounting estimate, not the provider&apos;s invoice.
        </span>
      </div>
    </section>
  );
}

function TokenCells({ t }: { t: TokenTotals }) {
  return (
    <>
      <td className="num">{integer(t.input)}</td>
      <td className="num">{integer(t.cache_read)}</td>
      <td className="num">{integer(t.cache_write)}</td>
      <td className="num">{integer(t.output)}</td>
      <td className="num">{integer(t.records_with_usage)}</td>
    </>
  );
}

const CAP_CODE: Record<string, string> = {
  budget_exceeded: "daily or monthly cap",
  session_budget_exceeded: "session cap",
};

// BudgetDenials: the requests a spending cap refused before dispatch, per
// window, with the newest signed record to open. A warning about an
// approaching limit is a different signal, and so says the card.
export function BudgetDenials({ r, id, tenant, level = 3 }: { r: CostReport; id: string; tenant: string; level?: Level }) {
  const newest = newestBudgetDenial(r);
  return (
    <section className="card" aria-labelledby={id} data-testid="budget-denials">
      <div className="card-head">
        <CardHeading level={level} id={id}>Requests denied by a spending cap</CardHeading>
        <span className="small muted">refused before dispatch · signed evidence</span>
      </div>
      <div className="card-body stack">
        <dl className="facts">
          {AMOUNT_WINDOWS.map((w) => (
            <div key={w.key} className="contents">
              <dt>{w.label}</dt>
              <dd data-window={w.key}><DenialCount r={r} w={w.key} /></dd>
            </div>
          ))}
          {newest ? (
            <>
              <dt>Newest</dt>
              <dd>
                <Link to={scoped(`/evidence/${encodeURIComponent(newest.id)}`, tenant)}>{newest.id}</Link>{" "}
                <span className="small muted">{utc(newest.at)}: the decision, the cap it was decided on and its verified signature</span>
              </dd>
            </>
          ) : null}
        </dl>
        <p className="small muted">
          A denied request was not sent to the provider and records no cost; the estimate it was refused on is not spend, and no saving is derived from it.
          Approaching a limit is a separate signal: WARNING from 80% and CRITICAL from 95% of an effective cap, and Attention on the Overview. Caps admit requests
          on Talon&apos;s pre-request estimate: they are not a ceiling on the provider&apos;s invoice, and usage that does not pass through Talon is not seen.
        </p>
      </div>
    </section>
  );
}

function DenialCount({ r, w }: { r: CostReport; w: AmountWindow }) {
  const d = budgetDenialsFor(r, w);
  if (!d) return <span className="muted">unavailable: the count could not be read</span>;
  const codes = Object.entries(d.by_code ?? {}).filter(([, n]) => n > 0);
  return (
    <span>
      <strong>{integer(d.total)}</strong>
      {codes.length > 0 ? (
        <span className="small muted"> ({codes.map(([code, n]) => `${integer(n)} ${CAP_CODE[code] ?? code}`).join(", ")})</span>
      ) : null}
    </span>
  );
}

// currencyAmountsText: a window's amounts, one per recorded currency, for a
// window that is not one sum in the report currency.
export function currencyAmountsText(r: CostReport, w: AmountWindow): string {
  return currencyAmounts(r, w)
    .map((c) => `${money(c.amount, c.currency)}${c.unstamped ? " (unstamped)" : ""}`)
    .join(" · ");
}
