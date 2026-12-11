import type { Amount, BreakdownRow, Change, Dimension, PeriodReport, Preset, Ratio, TrendBucket } from "../api/types";
import { integer, money } from "./format";

// Presentation of the period report (#645). Every number shown is one the
// report carries: nothing here adds, converts or compares amounts.

export const PRESETS: { key: Preset; label: string }[] = [
  { key: "today", label: "Today" },
  { key: "7d", label: "Last 7 days" },
  { key: "30d", label: "Last 30 days" },
  { key: "month", label: "This month" },
];

export const DEFAULT_PRESET: Preset = "7d";

export function presetOf(v: string | null): Preset {
  return PRESETS.some((p) => p.key === v) ? (v as Preset) : DEFAULT_PRESET;
}

// oneTenant: the dimension's names (a principal, a department, a team) only
// mean something inside one tenant.
export const DIMENSIONS: { key: Dimension; label: string; oneTenant: boolean }[] = [
  { key: "application", label: "Application", oneTenant: false },
  { key: "model", label: "Model", oneTenant: false },
  { key: "provider", label: "Provider", oneTenant: false },
  { key: "consumer_department", label: "Consumer department", oneTenant: true },
  { key: "consumer_team", label: "Consumer team", oneTenant: true },
  { key: "application_team", label: "Application team", oneTenant: true },
  { key: "consumer", label: "Person or service", oneTenant: true },
];

export function dimensionOf(v: string | null): Dimension {
  return DIMENSIONS.some((d) => d.key === v) ? (v as Dimension) : "application";
}

// Why a figure is absent, in the operator's words. Codes are the financial
// vocabulary's (internal/economics/economics.yaml).
const REASONS: Record<string, string> = {
  zero_baseline: "nothing in the previous period",
  unequal_period_length: "the previous month is shorter",
  unpriced_usage: "unpriced usage in scope",
  pending_settlement: "settlement still open",
  currency_mismatch: "more than one currency",
  empty_side: "no requests on one side",
  zero_denominator: "no requests",
  no_single_currency: "more than one currency",
  no_identified_sessions: "no identified sessions",
  non_positive_amount: "adjusted below zero",
  periods_not_comparable: "periods not comparable",
  no_baseline_requests: "no requests in the previous period",
  cache_counts_unknown: "cache counts not reported",
};

export function reasonText(codes: string[] | undefined): string {
  return (codes ?? []).map((c) => REASONS[c] ?? c.replace(/_/g, " ")).join("; ");
}

// amountText lists an amount per recorded currency, each in its own unit; an
// amount without a recorded currency is shown without a symbol.
export function amountText(a: Amount | undefined, empty = "none recorded"): string {
  const parts = Object.entries(a?.amounts ?? {})
    .sort(([x], [y]) => x.localeCompare(y))
    .map(([cur, v]) => money(v, cur));
  if (a?.unknown_currency) parts.push(money(a.unknown_currency.amount, ""));
  return parts.length > 0 ? parts.join(" · ") : empty;
}

// plural: "1 request", "2 requests".
export function plural(n: number, one: string, many = `${one}s`): string {
  return `${integer(n)} ${n === 1 ? one : many}`;
}

export function signed(v: number, format: (n: number) => string): string {
  return `${v < 0 ? "−" : "+"}${format(Math.abs(v))}`;
}

export interface ChangeView {
  text: string; // "+$18.35 (+282.3%)", or why there is no comparison
  direction: "up" | "down" | "flat" | "none";
}

// changeView renders a change against the previous period. Without an
// absolute value there is no comparison and the text says why; a percentage
// appears only when the report derived one.
export function changeView(c: Change | undefined, format: (n: number) => string): ChangeView {
  if (!c || c.absolute === undefined) {
    return { text: `not compared: ${reasonText(c?.reasons) || "no previous figure"}`, direction: "none" };
  }
  const pct = c.relative === undefined ? "" : ` (${signed(c.relative * 100, (n) => `${n.toFixed(Math.abs(n) >= 100 ? 0 : 1)}%`)})`;
  const direction = c.absolute > 0 ? "up" : c.absolute < 0 ? "down" : "flat";
  const note = c.relative === undefined && c.absolute !== 0 ? `, ${reasonText(c.reasons)}` : "";
  return { text: c.absolute === 0 ? "no change" : `${signed(c.absolute, format)}${pct}${note}`, direction };
}

export function ratioText(r: Ratio | undefined, format: (n: number) => string): { text: string; available: boolean } {
  if (!r || r.value === undefined) return { text: reasonText(r?.unavailable) || "not available", available: false };
  return { text: format(r.value), available: true };
}

export function rowName(row: BreakdownRow, dimension: Dimension): string {
  if (row.unknown_consumer) return "Unknown consumer";
  if (row.key !== "") return row.key;
  switch (dimension) {
    case "consumer_department":
      return "No department";
    case "consumer_team":
    case "application_team":
      return "No team";
    case "model":
      return "No model (tool or action)";
    default:
      return "Not recorded";
  }
}

export type TrendMetric = "spend" | "requests" | "tokens" | "people";

export const TREND_METRICS: { key: TrendMetric; label: string }[] = [
  { key: "spend", label: "Spend" },
  { key: "requests", label: "Requests" },
  { key: "tokens", label: "Tokens" },
  { key: "people", label: "Active people" },
];

// trendValue is one bucket's value of a metric. Spend is the bucket's amount
// in the report's currency; amounts in other currencies are not in it (the
// page says so).
export function trendValue(b: TrendBucket, metric: TrendMetric, currency: string): number {
  switch (metric) {
    case "spend":
      return b.amounts[currency] ?? 0;
    case "requests":
      return b.model_requests;
    case "tokens":
      return b.tokens.input + b.tokens.output + b.tokens.cache_read + b.tokens.cache_write;
    case "people":
      return b.active_humans;
  }
}

export function trendFormat(metric: TrendMetric, currency: string): (n: number) => string {
  return metric === "spend" ? (n) => money(n, currency) : integer;
}

// otherCurrencies names the currencies of the period other than the
// report's, and whether an amount has no recorded currency at all.
export function otherCurrencies(r: PeriodReport): { codes: string[]; unknown: boolean } {
  const codes = Object.keys(r.current.receipt.amounts).filter((c) => c !== r.currency).sort();
  return { codes, unknown: r.current.receipt.unknown_currency !== undefined };
}

export interface WarningLine {
  key: string;
  tone: "warn" | "info";
  text: string;
  evidenceId?: string;
}

// warningLines: one line per condition that changes how the figures read,
// only those that apply.
export function warningLines(r: PeriodReport): WarningLine[] {
  const out: WarningLine[] = [];
  const gap = (code: string) => r.current.receipt.completeness.find((g) => g.code === code);
  const unpriced = gap("unpriced_usage");
  if (unpriced) out.push({ key: "unpriced", tone: "warn", text: `Spend is understated: ${plural(unpriced.records ?? 0, "model request")} had no price.` });
  const other = otherCurrencies(r);
  if (other.codes.length > 0) out.push({ key: "currencies", tone: "warn", text: `Amounts in ${other.codes.join(", ")} are listed apart, not added to ${r.currency}.` });
  if (r.current.receipt.unknown_currency) {
    const u = r.current.receipt.unknown_currency;
    out.push({ key: "unknown-currency", tone: "warn", text: `${plural(u.records, "record carries", "records carry")} an amount without a recorded currency; it is in no total.` });
  }
  if (r.current.settlement.pending > 0) out.push({ key: "pending", tone: "info", text: `${plural(r.current.settlement.pending, "request is", "requests are")} not settled yet; their cost is not in this period.` });
  for (const [label, b] of [["Daily", r.budgets?.daily], ["Monthly", r.budgets?.monthly]] as const) {
    if (b && b.status !== "OK") out.push({ key: `budget-${label}`, tone: "warn", text: `${label} budget ${b.status.toLowerCase()}: ${money(b.used_eur, r.currency)} of ${money(b.limit_eur, r.currency)} used.` });
  }
  const d = r.budget_denials;
  if (d && d.total > 0) out.push({ key: "denials", tone: "warn", text: `${plural(d.total, "request was", "requests were")} denied by a budget before being sent.`, evidenceId: d.newest_evidence_id });
  return out;
}

export interface DriverLine {
  key: string;
  label: string;
  amount: number;
}

// driverLines lists the contributions the report carries, in reading order.
// The report makes them add up to drivers.total.
export function driverLines(r: PeriodReport): DriverLine[] {
  const d = r.drivers;
  const lines: [string, string, number | undefined][] = [
    ["request_volume", "Request volume", d.request_volume],
    ["model_mix", "Model mix", d.model_mix],
    ["recorded_prices", "Recorded prices", d.recorded_prices],
    ["tokens_per_request", "Tokens per request", d.tokens_per_request],
    ["within_model_not_separated", "Within a model, not separated", d.within_model_not_separated],
    ["other_activity", "Tool and other activity", d.other_activity],
    ["not_explained", "Not explained", d.not_explained],
  ];
  return lines.filter(([, , v]) => v !== undefined).map(([key, label, v]) => ({ key, label, amount: v as number }));
}
