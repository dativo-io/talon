import type { ActiveConsumers, Amount, BreakdownRow, CacheCoverage, Change, Dimension, PeriodReport, Preset, Ratio, TrendBucket } from "../api/types";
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
  zero_baseline: "no prior activity",
  unequal_period_length: "previous month is shorter",
  unpriced_usage: "unpriced usage",
  pending_settlement: "settlement pending",
  settlement_crosses_period: "settlement crosses the period",
  consumer_unidentified: "consumers not identified",
  currency_mismatch: "more than one currency",
  empty_side: "no requests on one side",
  zero_denominator: "no requests",
  no_single_currency: "more than one currency",
  no_identified_sessions: "no identified sessions",
  non_positive_amount: "adjusted below zero",
  periods_not_comparable: "periods not comparable",
  no_baseline_requests: "no prior requests",
  cache_counts_unknown: "cache counts not reported",
  recorded_rates_insufficient: "recorded rates do not support it",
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
    const why = reasonText(c?.reasons);
    return { text: why === REASONS.zero_baseline ? sentence(why) : why ? `Not compared: ${why}` : "Not compared", direction: "none" };
  }
  const pct = c.relative === undefined ? "" : ` (${signed(c.relative * 100, (n) => `${n.toFixed(Math.abs(n) >= 100 ? 0 : 1)}%`)})`;
  const direction = c.absolute > 0 ? "up" : c.absolute < 0 ? "down" : "flat";
  const note = c.relative === undefined && c.absolute !== 0 ? `, ${reasonText(c.reasons)}` : "";
  return { text: c.absolute === 0 ? "no change" : `${signed(c.absolute, format)}${pct}${note}`, direction };
}

function sentence(s: string): string {
  return s.charAt(0).toUpperCase() + s.slice(1);
}

export function ratioText(r: Ratio | undefined, format: (n: number) => string): { text: string; available: boolean } {
  if (!r || r.value === undefined) return { text: sentence(reasonText(r?.unavailable) || "not available"), available: false };
  return { text: format(r.value), available: true };
}

// cacheCoverageText: which calls the cache figures were computed over, in
// the words of `talon costs`. Two scopes with the same amounts and different
// coverage must not read alike.
// cacheCoverageQualified: some call with usage is left out of the cache
// figures, or an included one qualifies them.
export function cacheCoverageQualified(c: CacheCoverage): boolean {
  return c.records_included < c.records_with_usage || c.records_cache_count_unknown + c.records_cache_at_input_rate + c.records_prompt_tier_estimated > 0;
}

// cacheCoverageLeftOut: the calls with usage the cache figures leave out,
// by reason. unpriced is the receipt's count of unpriced calls with usage,
// a part of those without recorded rates.
export function cacheCoverageLeftOut(c: CacheCoverage, unpriced = 0): string[] {
  const out: string[] = [];
  if (c.records_rates_not_recorded > 0) {
    const of = unpriced > 0 ? `, of which ${integer(Math.min(unpriced, c.records_rates_not_recorded))} unpriced` : "";
    out.push(`${integer(c.records_rates_not_recorded)} without recorded rates${of}`);
  }
  if (c.records_cache_write_estimated > 0) out.push(`${integer(c.records_cache_write_estimated)} with an estimated cache-write amount`);
  if (c.records_settlement_adjustment > 0) out.push(`${integer(c.records_settlement_adjustment)} settlement adjustments of an earlier estimate`);
  return out;
}

// cacheCoverageQualifiers: included calls that qualify the figures. A call
// can be in more than one.
export function cacheCoverageQualifiers(c: CacheCoverage): string[] {
  const out: string[] = [];
  if (c.records_cache_count_unknown > 0) out.push(`${integer(c.records_cache_count_unknown)} without a complete cache count`);
  if (c.records_cache_at_input_rate > 0) out.push(`${integer(c.records_cache_at_input_rate)} with cache tokens at the input rate`);
  if (c.records_prompt_tier_estimated > 0) out.push(`${integer(c.records_prompt_tier_estimated)} at highest-tier rates, an upper estimate`);
  return out;
}

export function cacheCoverageText(c: CacheCoverage): string {
  const parts = [`${integer(c.records_included)} of ${integer(c.records_with_usage)} calls with usage in input cost`];
  const notes: [number, string][] = [
    [c.records_rates_not_recorded, "left out, no recorded rates"],
    [c.records_cache_write_estimated, "left out, cache-write amount estimated"],
    [c.records_settlement_adjustment, "left out, settlement adjustment of an earlier estimate"],
    [c.records_cache_count_unknown, "without a complete cache count"],
    [c.records_cache_at_input_rate, "with cache tokens priced at the input rate"],
    [c.records_prompt_tier_estimated, "at highest-tier rates, an upper estimate"],
  ];
  for (const [n, what] of notes) if (n > 0) parts.push(`${integer(n)} ${what}`);
  return parts.join("; ");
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
// in one recorded currency; amounts in other currencies are not in it (the
// page says so). People have no value in a bucket whose requests identify
// no consumer: that is not a zero.
export function trendValue(b: TrendBucket, metric: TrendMetric, currency: string): number | undefined {
  switch (metric) {
    case "spend":
      return b.amounts[currency] ?? 0;
    case "requests":
      return b.model_requests;
    case "tokens":
      return b.tokens.input + b.tokens.output + b.tokens.cache_read + b.tokens.cache_write;
    case "people":
      return b.consumers_unidentified ? undefined : b.active_humans;
  }
}

// trendDrawing says what bars rising from zero can show of a series. A
// bucket below zero (an adjustment) cannot be drawn that way, so the series
// is then left to the table, which keeps every sign; a series without a
// value above or below zero has nothing to draw.
export type TrendDrawing = "bars" | "signed" | "empty";

export function trendDrawing(values: (number | undefined)[]): TrendDrawing {
  const known = values.filter((v): v is number => v !== undefined);
  if (known.some((v) => v < 0)) return "signed";
  return known.some((v) => v > 0) ? "bars" : "empty";
}

// axisTop is a chart's upper bound: the next 1, 2 or 5 times a power of ten
// at or above the highest value, so the axis reads in round figures.
export function axisTop(highest: number): number {
  if (!(highest > 0)) return 1;
  const unit = 10 ** Math.floor(Math.log10(highest));
  return unit * ([1, 2, 5, 10].find((m) => m * unit >= highest * (1 - 1e-9)) ?? 10);
}

export function trendFormat(metric: TrendMetric, currency: string): (n: number) => string {
  return metric === "spend" ? (n) => money(n, currency) : integer;
}

// currencyOf reads a recorded currency code from the URL; anything else is
// the installation's.
export function currencyOf(v: string | null): string {
  return /^[A-Z]{3}$/.test(v ?? "") ? (v as string) : "";
}

// recordedCurrencies lists the currencies amounts of either period were
// recorded in, the installation's first.
export function recordedCurrencies(r: PeriodReport): string[] {
  const seen = new Set([...Object.keys(r.current.receipt.amounts ?? {}), ...Object.keys(r.previous.receipt.amounts ?? {})]);
  seen.delete(r.currency);
  return [r.currency, ...[...seen].sort()];
}

// shownCurrency is the recorded currency a page ranks and charts in: the
// breakdown's, as the report resolved it.
export function shownCurrency(r: PeriodReport): string {
  return r.breakdown?.currency || r.currency;
}

export interface PeopleView {
  value: string;
  measured: boolean;
  note?: string;
}

// peopleView words a count of people with what it was measured over. People
// are counted only where a request identifies its consumer: with none
// identified there is no count, which is not a count of zero.
export function peopleView(a: ActiveConsumers): PeopleView {
  if (a.requests === 0) return { value: integer(a.humans), measured: true, note: "no activity" };
  if (a.unidentified_requests === a.requests) return { value: "Not measured", measured: false, note: "no request identifies its consumer" };
  const note = a.unidentified_requests > 0 ? `unknown consumer on ${integer(a.unidentified_requests)} of ${plural(a.requests, "governed request")}` : undefined;
  return { value: integer(a.humans), measured: true, note };
}

const WINDOW_LABELS: Record<string, string> = { "1d": "today", "7d": "7 days", "30d": "30 days" };

// windowsText: distinct people today, in 7 and in 30 days to the read time.
// The three counts overlap; they are never added.
export function windowsText(windows: (ActiveConsumers & { window: string })[] | undefined): string[] {
  return (windows ?? []).map((w) => `${WINDOW_LABELS[w.window] ?? w.window} ${peopleView(w).measured ? integer(w.humans) : "—"}`);
}

export type SortKey = "spend" | "requests" | "cost_per_request" | "people" | "change";

export interface Sort {
  key: SortKey;
  desc: boolean;
}

const SORT_KEYS: SortKey[] = ["spend", "requests", "cost_per_request", "people", "change"];

// sortOf reads a sort from the URL ("requests", "requests:asc"); null is the
// report's own order, highest spend first.
export function sortOf(v: string | null): Sort | null {
  const [key, dir] = (v ?? "").split(":");
  return SORT_KEYS.includes(key as SortKey) ? { key: key as SortKey, desc: dir !== "asc" } : null;
}

function sortValue(row: BreakdownRow, key: SortKey, currency: string): number | undefined {
  switch (key) {
    case "spend":
      return row.spend.amounts?.[currency];
    case "requests":
      return row.model_requests;
    case "cost_per_request":
      return row.cost_per_request.currency === currency ? row.cost_per_request.value : undefined;
    case "people":
      return row.consumers_unidentified ? undefined : row.active_humans;
    case "change":
      return row.spend_change[currency]?.absolute;
  }
}

// sortRows orders the report's rows by one of their own figures, in one
// recorded currency. A row without that figure is listed after every row
// that has it, in either direction; ties keep the report's order.
export function sortRows(rows: BreakdownRow[], sort: Sort | null, currency: string): BreakdownRow[] {
  if (!sort) return rows;
  return rows
    .map((row, i) => ({ row, i, v: sortValue(row, sort.key, currency) }))
    .sort((a, b) => {
      if (a.v === undefined || b.v === undefined) return a.v === b.v ? a.i - b.i : a.v === undefined ? 1 : -1;
      return a.v === b.v ? a.i - b.i : sort.desc ? b.v - a.v : a.v - b.v;
    })
    .map((x) => x.row);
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
  if (unpriced) out.push({ key: "unpriced", tone: "warn", text: `${plural(unpriced.records ?? 0, "unpriced request")}: spend is understated.` });
  const tier = gap("prompt_tier_estimated");
  if (tier) out.push({ key: "prompt-tier", tone: "info", text: `${plural(tier.records ?? 0, "request")} priced at the model's highest prompt-length tier: an upper estimate.` });
  const currencies = Object.keys(r.current.receipt.amounts ?? {}).sort();
  if (currencies.length > 1) out.push({ key: "currencies", tone: "warn", text: `Recorded in ${currencies.join(" and ")}: totals stay apart, nothing is converted.` });
  if (r.current.receipt.unknown_currency) {
    const u = r.current.receipt.unknown_currency;
    out.push({ key: "unknown-currency", tone: "warn", text: `${plural(u.records, "record")} without a recorded currency: in no total.` });
  }
  if (r.current.settlement.pending > 0) out.push({ key: "pending", tone: "info", text: `Settlement pending for ${plural(r.current.settlement.pending, "request")}: their cost is not in this period yet.` });
  else if (r.current.settlement.carried_in > 0) out.push({ key: "carried-in", tone: "info", text: `${plural(r.current.settlement.carried_in, "settlement")} of earlier requests in this period: no cost per request.` });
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
