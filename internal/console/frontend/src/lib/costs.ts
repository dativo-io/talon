import type { TokenTotals } from "../api/types";

// rowSpend is a fleet row's spend for one period, or null when the row says
// that period's priced records are not comparable with its currency.
export function rowSpend(r: { unavailable_fields?: string[]; spend_day?: number; spend_month?: number }, period: "spend_day" | "spend_month"): number | null {
  return (r.unavailable_fields ?? []).includes(period) ? null : (r[period] ?? null);
}

// cacheTokens is a cache category of a token row as far as it is known:
// null when no call with usage carries a cache count (unknown, not 0), a
// lower bound when some do not, exact otherwise.
export function cacheTokens(t: TokenTotals, field: "cache_read" | "cache_write"): { value: number; lowerBound: boolean } | null {
  if (t.records_with_usage > 0 && t.records_without_cache_count === t.records_with_usage) return null;
  return { value: t[field], lowerBound: t.records_without_cache_count > 0 };
}

// What qualifies a record's cost: how it was derived, when it is not the price
// of the usage the provider reported. Empty for a priced or a zero amount.
export function costQualifier(e: { cost: number; pricing_known?: boolean; pricing_basis?: string }): string {
  if (!(e.cost > 0)) return "";
  switch (e.pricing_basis) {
    case "estimate_no_usage":
      return "an estimate: the provider reported no usage";
    case "estimate_unsettled":
      return "an estimate: no answer was observed in time";
    case "estimate_pricing_unrecoverable":
      return "an estimate: the prices recorded at admission cannot be read";
    case "late_reconciliation":
      return "added to an estimate recorded earlier";
  }
  if (e.pricing_known) return "";
  return e.pricing_basis ? "no pricing-table price" : "no pricing basis recorded";
}
