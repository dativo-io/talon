import type { BudgetDenials, BudgetUsage, CostReport, TokenTotals } from "../api/types";
import { money } from "./format";

// Field names of the cost report. The `_eur` suffix is historical: the unit
// of every amount is CostReport.currency.

export type Breakdown = "agents" | "model" | "provider" | "team";

export const BREAKDOWN_FIELDS: Record<Breakdown, { day: keyof CostReport; month: keyof CostReport; label: string }> = {
  agents: { day: "by_agent_eur", month: "by_agent_month_eur", label: "AI use case" },
  model: { day: "by_model_eur", month: "by_model_month_eur", label: "Model" },
  provider: { day: "by_provider_eur", month: "by_provider_month_eur", label: "Provider" },
  team: { day: "by_team_eur", month: "by_team_month_eur", label: "Team" },
};

export interface BreakdownRow {
  key: string;
  day: number | null; // null: not a measurement (field unavailable)
  month: number | null;
}

// breakdownRows lists the keys of both windows, ordered by month amount
// descending then name. A window listed in unavailable_fields yields null,
// never its retained number.
export function breakdownRows(r: CostReport, b: Breakdown): BreakdownRow[] {
  const f = BREAKDOWN_FIELDS[b];
  const unavailable = new Set(r.unavailable_fields ?? []);
  const day = (r[f.day] as Record<string, number> | undefined) ?? {};
  const month = (r[f.month] as Record<string, number> | undefined) ?? {};
  const dayOk = !unavailable.has(String(f.day));
  const monthOk = !unavailable.has(String(f.month));
  const keys = Array.from(new Set([...Object.keys(day), ...Object.keys(month)]));
  const rows = keys.map((key) => ({
    key,
    day: dayOk ? (day[key] ?? 0) : null,
    month: monthOk ? (month[key] ?? 0) : null,
  }));
  rows.sort((a, b2) => (b2.month ?? -1) - (a.month ?? -1) || a.key.localeCompare(b2.key));
  return rows;
}

export function fieldValue(r: CostReport, field: "today_eur" | "seven_days_eur" | "month_eur"): number | null {
  return (r.unavailable_fields ?? []).includes(field) ? null : r[field];
}

// budgetUsage is a report's budget utilization, or null when the report lists
// that budget in unavailable_fields (spend in a currency the cap cannot be
// compared with): the percentage must then not be shown at all. undefined
// means no effective cap was reported.
export function budgetUsage(r: CostReport, field: "daily_budget" | "monthly_budget"): BudgetUsage | null | undefined {
  return (r.unavailable_fields ?? []).includes(field) ? null : r[field];
}

// warningsFor returns the report warnings that mention the given window
// name, so an unavailable figure can show its own reason.
export function warningsFor(r: CostReport, needles: string[]): string[] {
  return (r.warnings ?? []).filter((w) => needles.some((n) => w.includes(n)));
}

// rowSpend is a fleet row's or an all-tenants row's spend for one period,
// or null when the row says that period's priced records are not comparable
// with its currency.
export function rowSpend(r: { unavailable_fields?: string[]; spend_day?: number; spend_month?: number }, period: "spend_day" | "spend_month"): number | null {
  return (r.unavailable_fields ?? []).includes(period) ? null : (r[period] ?? null);
}

// The report's amount windows (#580): the keys of tokens, budget_denials,
// currencies and currency_amounts.
export type AmountWindow = "day" | "seven_days" | "month";

export const AMOUNT_WINDOWS: { key: AmountWindow; label: string }[] = [
  { key: "day", label: "Today" },
  { key: "seven_days", label: "Last 7 days" },
  { key: "month", label: "This calendar month" },
];

// tokensFor is a window's provider-reported token usage, or null when the
// report names it unavailable (its query failed) or carries none: never
// zeros standing in for a missing measurement.
export function tokensFor(r: CostReport, w: AmountWindow): TokenTotals | null {
  if ((r.unavailable_fields ?? []).includes(`tokens.${w}`)) return null;
  return r.tokens?.[w] ?? null;
}

// budgetDenialsFor is a window's requests denied by a spending cap, or null
// when the count could not be read.
export function budgetDenialsFor(r: CostReport, w: AmountWindow): BudgetDenials | null {
  if ((r.unavailable_fields ?? []).includes(`budget_denials.${w}`)) return null;
  return r.budget_denials?.[w] ?? null;
}

export interface CurrencyAmountItem {
  currency: string; // the unit of amount
  amount: number;
  unstamped: boolean; // recorded before the currency field; shown in the table currency
}

// currencyAmounts lists a window's recorded amounts per stamped currency,
// each in its own unit and never added together or converted.
export function currencyAmounts(r: CostReport, w: AmountWindow): CurrencyAmountItem[] {
  return amountItems(r.currency_amounts?.[w], r.currency);
}

function amountItems(m: Record<string, number> | undefined, tableCurrency: string): CurrencyAmountItem[] {
  return Object.entries(m ?? {})
    .map(([cur, amount]) => ({ currency: cur || tableCurrency, amount, unstamped: cur === "" }))
    .sort((a, b) => a.currency.localeCompare(b.currency) || Number(a.unstamped) - Number(b.unstamped));
}

export interface DaySpendRow {
  day: string; // YYYY-MM-DD, UTC
  records: number; // priced records that day
  amounts: CurrencyAmountItem[]; // one per recorded currency; empty: no recorded spend
  inLastSevenDays: boolean;
}

// dailySpend lists the report's days newest first, each with its amounts per
// recorded currency as the report carries them, or null when the report
// names the series unavailable or carries none: never days of zeros standing
// in for a series that could not be read. Nothing is added up here.
export function dailySpend(r: CostReport): DaySpendRow[] | null {
  if ((r.unavailable_fields ?? []).includes("daily") || !r.daily) return null;
  const weekStart = r.window.week_start.slice(0, 10);
  return [...r.daily].reverse().map((d) => ({
    day: d.day,
    records: d.records,
    amounts: amountItems(d.amounts, r.currency),
    inLastSevenDays: d.day >= weekStart,
  }));
}

// amountItemsText: amounts side by side, each in its own unit.
export function amountItemsText(items: CurrencyAmountItem[]): string {
  return items.map((c) => `${money(c.amount, c.currency)}${c.unstamped ? " (unstamped)" : ""}`).join(" · ");
}

// currencyAmountsText: a window's amounts, one per recorded currency, for a
// window that is not one sum in the report currency.
export function currencyAmountsText(r: CostReport, w: AmountWindow): string {
  return amountItemsText(currencyAmounts(r, w));
}

// monthTokensFor is a model's or provider's token usage this month, keyed
// as the money maps: null when the report could not read the map
// (unavailable), undefined when the key has no token row (no reported usage).
export function monthTokensFor(r: CostReport, b: Breakdown, key: string): TokenTotals | null | undefined {
  const field = b === "model" ? "tokens_by_model_month" : b === "provider" ? "tokens_by_provider_month" : null;
  if (!field) return undefined;
  if ((r.unavailable_fields ?? []).includes(field)) return null;
  return r[field]?.[key];
}

// cacheTokens is a cache category of a token row as far as it is known:
// null when no call with usage carries a cache count (unknown, not 0), a
// lower bound when some do not, exact otherwise.
export function cacheTokens(t: TokenTotals, field: "cache_read" | "cache_write"): { value: number; lowerBound: boolean } | null {
  if (t.records_with_usage > 0 && t.records_without_cache_count === t.records_with_usage) return null;
  return { value: t[field], lowerBound: t.records_without_cache_count > 0 };
}
