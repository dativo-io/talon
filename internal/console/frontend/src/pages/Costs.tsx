import { Link } from "react-router-dom";
import { api } from "../api/client";
import { useApi } from "../api/useApi";
import type { Costs as CostsDTO, CostReport, Meta, UseCases as UseCasesDTO } from "../api/types";
import { PageHead } from "../components/Layout";
import { AvailabilityNotice, Badge, BudgetUtilization, CurrencyAmount, DetailSection, EmptyState, ErrorState, Loading, SourceFreshness } from "../components/ui";
import { BudgetDenials, DailySpend, MonthTokenCells, TokenUsage } from "../components/CostUsage";
import { BREAKDOWN_FIELDS, breakdownRows, currencyAmountsText, fieldValue, monthTokensFor, rowSpend, warningsFor, type AmountWindow, type Breakdown } from "../lib/costs";
import { integer, money, utc } from "../lib/format";
import { scoped, useScope } from "../lib/scope";

// Costs from costs.Build, the projection behind `talon costs --json`. The
// windows are fixed UTC accounting windows; every figure the report lists in
// unavailable_fields is shown as unavailable with its warning, never as the
// number it still carries for compatibility. With no tenant and no use case
// selected, the report covers every tenant (scope=all_tenants, #580; `talon
// costs --all-tenants`).
export function Costs() {
  const { tenant, params, set } = useScope();
  const agent = params.get("agent") ?? "";
  const breakdown = (params.get("breakdown") as Breakdown) || "agents";
  const allTenants = !tenant && !agent && breakdown !== "team";
  const res = useApi<CostsDTO>(api("/costs"), allTenants ? { scope: "all_tenants", breakdown } : { tenant, agent, breakdown });
  const c = res.data;
  const r = c?.report;
  const unavailable = new Set(r?.unavailable_fields ?? []);
  return (
    <>
      <PageHead
        title="Costs"
        lede="Talon-observed priced API usage: recorded spend and provider-reported tokens by AI use case, model and provider, the effective caps and the requests a cap denied, from the same projection as talon costs. Usage outside Talon's route is unobserved."
        actions={<button type="button" onClick={res.reload} disabled={res.loading}>Refresh</button>}
      />
      <div className="filter-bar">
        <label>
          AI use case
          <input defaultValue={agent} placeholder={tenant ? "all in tenant" : "all in every tenant"} onBlur={(e) => set("agent", e.target.value.trim())} onKeyDown={(e) => { if (e.key === "Enter") set("agent", (e.target as HTMLInputElement).value.trim()); }} />
        </label>
        <div className="segmented" role="group" aria-label="Breakdown">
          {(Object.keys(BREAKDOWN_FIELDS) as Breakdown[]).map((b) => (
            <button key={b} type="button" aria-pressed={breakdown === b} onClick={() => set("breakdown", b === "agents" ? "" : b)}>
              {BREAKDOWN_FIELDS[b].label}
            </button>
          ))}
        </div>
      </div>
      {!tenant && !allTenants ? (
        <div className="notice info" role="note">
          <div>{breakdown === "team" ? "Team spend" : "One AI use case's report"} needs one tenant: with all tenants selected it shows tenant <strong>{r?.tenant_id ?? "default"}</strong>. Pick a tenant in the header to change it.</div>
        </div>
      ) : null}
      {res.error ? <ErrorState error={res.error} what="costs" onRetry={res.reload} /> : null}
      {!c && res.loading ? <Loading what="costs" /> : null}
      {c ? <AvailabilityNotice a={c.availability} what="Cost report" /> : null}
      {c && r ? (
        <div className="grid">
          <section aria-labelledby="cost-summary">
            <h2 id="cost-summary" className="visually-hidden">Summary</h2>
            <div className="grid stats">
              <Figure label="Today" sub={`UTC ${utc(r.window.day_start)} – ${utc(r.window.day_end)}`} amount={fieldValue(r, "today_eur")} currency={r.currency} reason={amountReason(r, "day", ["day window"])} />
              <Figure label="Last 7 days" sub={`from ${utc(r.window.week_start)}`} amount={fieldValue(r, "seven_days_eur")} currency={r.currency} reason={amountReason(r, "seven_days", ["seven_days window", "seven_days_eur"])} />
              <Figure label="This calendar month" sub={`UTC ${utc(r.window.month_start)} – ${utc(r.window.month_end)}`} amount={fieldValue(r, "month_eur")} currency={r.currency} reason={amountReason(r, "month", ["month window"])} />
              <div className="card stat">
                <div className="label">Pricing</div>
                <div className="value">{r.unpriced_records > 0 ? <Badge tone="warn">{integer(r.unpriced_records)} unpriced</Badge> : <Badge tone="ok" plain>all priced</Badge>}</div>
                <div className="sub">{r.unpriced_records > 0 ? "allowed model calls this month without a pricing-table price: amounts understate spend" : "every allowed model call this month had a price"}</div>
              </div>
            </div>
            <div className="row small muted">
              <span>Currency: <strong>{r.currency}</strong> (the active pricing table; amounts are never converted).</span>
              <span>Scope: {r.tenant_scope === "all_tenants" ? "all tenants" : `tenant ${r.tenant_id}`}{r.agent_id ? `, AI use case ${r.agent_id}` : ""}.</span>
              <SourceFreshness a={c.availability} />
            </div>
          </section>

          {r.warnings && r.warnings.length > 0 ? (
            <div className="notice warn" role="status">
              <div>
                <strong>Some figures are not measurements.</strong>
                <ul className="small">{r.warnings.map((w) => <li key={w}>{w}</li>)}</ul>
              </div>
            </div>
          ) : null}

          {r.tenant_scope === "all_tenants" ? (
            <p className="small muted" data-testid="no-installation-cap">{(c.budget_note ?? "").replace(/^./, (ch) => ch.toUpperCase())}. Each AI use case&apos;s effective caps are on its page.</p>
          ) : (
            <>
              <div className="grid two">
                <DetailSection title="Daily budget" id="budget-daily">
                  <BudgetUtilization b={r.daily_budget} currency={r.currency} unavailable={unavailable.has("daily_budget")} reason={warningsFor(r, ["budget"]).join("; ")} />
                </DetailSection>
                <DetailSection title="Monthly budget" id="budget-monthly">
                  <BudgetUtilization b={r.monthly_budget} currency={r.currency} unavailable={unavailable.has("monthly_budget")} reason={warningsFor(r, ["budget"]).join("; ")} />
                </DetailSection>
              </div>
              {c.budget_note ? <p className="small muted">{c.budget_note}</p> : null}
              {!r.agent_id && !r.daily_budget && !r.monthly_budget && !unavailable.has("daily_budget") ? (
                <p className="small muted">Effective caps are per AI use case: choose one above, or open it from the table below.</p>
              ) : null}
            </>
          )}

          <BudgetDenials r={r} id="cost-budget-denials" tenant={tenant} level={2} />

          <Breakdowns c={c} breakdown={breakdown} tenant={tenant} />

          <DailySpend r={r} id="cost-daily" level={2} />

          <TokenUsage r={r} id="cost-tokens" level={2} />

          {r.currencies ? (
            <DetailSection title="Priced records by currency" id="currencies">
              <div className="table-wrap">
                <table>
                  <thead><tr><th>Window</th><th>Currencies (records)</th><th>Recorded amount per currency</th></tr></thead>
                  <tbody>
                    {Object.entries(r.currencies).map(([win, m]) => (
                      <tr key={win}>
                        <td>{win.replace("_", " ")}</td>
                        <td>{Object.entries(m).map(([cur, n]) => `${cur || `(unstamped, counted as ${r.currency})`}: ${n}`).join(", ")}</td>
                        <td>{currencyAmountsText(r, win as AmountWindow)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <p className="small muted">Each amount stays in the unit it was recorded in: amounts in different currencies are listed side by side, never added or converted.</p>
            </DetailSection>
          ) : null}
        </div>
      ) : null}
    </>
  );
}

// amountReason is why a window's total is not shown: the report's warning
// for that window and, when the cause is a currency other than the table's,
// the window's amounts per recorded currency, each in its own unit.
function amountReason(r: CostReport, w: AmountWindow, needles: string[]): string {
  const reasons = warningsFor(r, needles);
  const foreign = Object.keys(r.currencies?.[w] ?? {}).some((cur) => cur !== "" && cur !== r.currency);
  if (foreign) reasons.push(`recorded: ${currencyAmountsText(r, w)} (not added)`);
  return reasons.join("; ");
}

function Figure({ label, sub, amount, currency, reason }: { label: string; sub: string; amount: number | null; currency: string; reason?: string }) {
  return (
    <div className="card stat">
      <div className="label">{label}</div>
      <div className="value"><CurrencyAmount amount={amount} currency={currency} reason={reason} /></div>
      <div className="sub">{amount === null && reason ? reason : sub}</div>
    </div>
  );
}

function Breakdowns({ c, breakdown, tenant }: { c: CostsDTO; breakdown: Breakdown; tenant: string }) {
  const r = c.report!;
  if (breakdown === "agents" && r.tenant_scope === "all_tenants") return <UseCaseSpendTable r={r} />;
  const rows = breakdownRows(r, breakdown);
  const label = BREAKDOWN_FIELDS[breakdown].label;
  const tokens = breakdown === "model" || breakdown === "provider";
  return (
    <section className="card" aria-labelledby="breakdown-title">
      <div className="card-head">
        <h2 id="breakdown-title">By {label === "AI use case" ? label : label.toLowerCase()}</h2>
        <span className="small muted">Today and this calendar month, UTC, in {r.currency}{tokens ? "; tokens this month" : ""}</span>
      </div>
      {rows.length === 0 ? (
        <EmptyState title="No recorded spend in this scope" />
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>{label}</th><th className="num">Today</th><th className="num">This month</th>
                {tokens ? <><th className="num">Fresh input</th><th className="num">Cache read</th><th className="num">Cache write</th><th className="num">Output</th></> : null}
                {breakdown === "agents" ? <th>Drill down</th> : null}
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => {
                return (
                  <tr key={row.key}>
                    <td>{breakdown === "agents" ? <Link to={scoped(`/use-cases/${encodeURIComponent(row.key)}`, tenant || r.tenant_id)}>{row.key}</Link> : <code>{row.key}</code>}</td>
                    <td className="num"><CurrencyAmount amount={row.day} currency={r.currency} reason="not comparable in this currency; see warnings" /></td>
                    <td className="num"><CurrencyAmount amount={row.month} currency={r.currency} reason="not comparable in this currency; see warnings" /></td>
                    {tokens ? <MonthTokenCells t={monthTokensFor(r, breakdown, row.key)} /> : null}
                    {breakdown === "agents" ? <td><Link to={scoped("/sessions", tenant || r.tenant_id, { agent: row.key })}>Sessions</Link></td> : null}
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

// UseCaseSpendTable: with all tenants selected, the spend of every (tenant,
// AI use case) from the cost report, configured or not, with the effective
// monthly cap of the fleet row (as talon agents) where it is configured.
// Rows are per (tenant, use case): one name in two tenants is two rows.
function UseCaseSpendTable({ r }: { r: CostReport }) {
  const fleet = useApi<{ meta: Meta; use_cases: UseCasesDTO }>(api("/use-cases"), {});
  const configured = new Map((fleet.data?.use_cases.rows ?? []).map((row) => [`${row.tenant_id}/${row.name}`, row]));
  const rows = [...(r.by_use_case ?? [])].sort((a, b) => (rowSpend(b, "spend_month") ?? -1) - (rowSpend(a, "spend_month") ?? -1) || a.tenant_id.localeCompare(b.tenant_id) || a.agent_id.localeCompare(b.agent_id));
  const capCell = (tenant: string, name: string) => {
    if (!fleet.data) return <span className="muted">{fleet.error ? "unavailable" : "…"}</span>;
    const row = configured.get(`${tenant}/${name}`);
    if (!row) return <span className="muted">not configured</span>;
    return row.monthly_cap > 0 ? money(row.monthly_cap, row.currency) : <span className="muted">no cap</span>;
  };
  return (
    <section className="card" aria-labelledby="breakdown-title">
      <div className="card-head">
        <h2 id="breakdown-title">By AI use case</h2>
        <span className="small muted">every tenant, configured or not · today and this calendar month, UTC, in {r.currency}</span>
      </div>
      {rows.length === 0 ? (
        <EmptyState title="No recorded spend in any tenant" />
      ) : (
        <div className="table-wrap">
          <table>
            <thead><tr><th>AI use case</th><th>Tenant</th><th className="num">Today</th><th className="num">This month</th><th className="num">Effective monthly cap</th><th>Drill down</th></tr></thead>
            <tbody>
              {rows.map((row) => (
                <tr key={`${row.tenant_id}/${row.agent_id}`}>
                  <td><Link to={scoped(`/use-cases/${encodeURIComponent(row.agent_id)}`, row.tenant_id)}>{row.agent_id}</Link></td>
                  <td>{row.tenant_id}</td>
                  <td className="num"><CurrencyAmount amount={rowSpend(row, "spend_day")} currency={r.currency} reason="priced records in another currency: not a sum in this unit" /></td>
                  <td className="num"><CurrencyAmount amount={rowSpend(row, "spend_month")} currency={r.currency} reason="priced records in another currency: not a sum in this unit" /></td>
                  <td className="num">{capCell(row.tenant_id, row.agent_id)}</td>
                  <td className="row small">
                    <Link to={scoped("/costs", row.tenant_id, { agent: row.agent_id })}>Costs</Link>
                    <Link to={scoped("/sessions", row.tenant_id, { agent: row.agent_id })}>Sessions</Link>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <div className="card-body small muted">Spend comes from the cost report and caps from the current configuration. A use case that is no longer configured keeps its rows and its spend in the totals, and has no cap; its sessions and evidence stay readable.</div>
    </section>
  );
}
