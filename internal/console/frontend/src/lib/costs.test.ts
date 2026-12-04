import { describe, expect, it } from "vitest";
import { amountItemsText, budgetDenialsFor, budgetUsage, cacheTokens, currencyAmounts, dailySpend, monthTokensFor, rowSpend, tokensFor } from "./costs";
import type { BudgetUsage, CostReport, DaySpend, TokenTotals } from "../api/types";

const usage: BudgetUsage = { used_eur: 80, limit_eur: 100, percent: 80, status: "WARNING", source: "agent" } as BudgetUsage;
const report = (over: Partial<CostReport>): CostReport => ({ currency: "EUR", unpriced_records: 0, monthly_budget: usage, ...over }) as CostReport;

// #558 review P1: a budget listed in unavailable_fields (spend in a currency
// the cap cannot be compared with) must not yield a percentage.
describe("budgetUsage", () => {
  it("returns the backend utilization when the budget is comparable", () => {
    expect(budgetUsage(report({}), "monthly_budget")?.percent).toBe(80);
  });
  it("returns null when the report lists the budget as unavailable, even if a stale value is present", () => {
    expect(budgetUsage(report({ unavailable_fields: ["monthly_budget"] }), "monthly_budget")).toBeNull();
  });
  it("returns undefined when no effective cap is reported", () => {
    expect(budgetUsage(report({ monthly_budget: undefined }), "monthly_budget")).toBeUndefined();
  });
});

const tok = (input: number): TokenTotals => ({ input, output: 1, cache_read: 0, cache_write: 0, records_with_usage: 1, records_without_cache_count: 1, records_cost_without_usage: 0 });

// #580: a token or denial count the backend could not read is not a zero.
describe("tokensFor / budgetDenialsFor", () => {
  it("return the window's counts", () => {
    const r = report({ tokens: { day: tok(5) }, budget_denials: { day: { total: 2, by_code: { budget_exceeded: 2 } } } });
    expect(tokensFor(r, "day")?.input).toBe(5);
    expect(budgetDenialsFor(r, "day")?.total).toBe(2);
  });
  it("return null for a window listed as unavailable, even if a value is present", () => {
    const r = report({ tokens: { day: tok(5) }, budget_denials: { day: { total: 0 } }, unavailable_fields: ["tokens.day", "budget_denials.day"] });
    expect(tokensFor(r, "day")).toBeNull();
    expect(budgetDenialsFor(r, "day")).toBeNull();
  });
  it("return null when the report carries no count for the window", () => {
    expect(tokensFor(report({}), "month")).toBeNull();
    expect(budgetDenialsFor(report({}), "month")).toBeNull();
  });
});

describe("currencyAmounts", () => {
  it("keeps one amount per unit, never a sum, and names unstamped records in the table currency", () => {
    const r = report({ currency: "USD", currency_amounts: { month: { EUR: 2.5, USD: 0.03, "": 0.01 } } });
    expect(currencyAmounts(r, "month")).toEqual([
      { currency: "EUR", amount: 2.5, unstamped: false },
      { currency: "USD", amount: 0.03, unstamped: false },
      { currency: "USD", amount: 0.01, unstamped: true },
    ]);
  });
});

describe("rowSpend", () => {
  it("reads an all-tenants row as a fleet row: null for a period that is not a sum", () => {
    const row = { tenant_id: "t", agent_id: "eur", spend_day: 1, unavailable_fields: ["spend_month"] };
    expect(rowSpend(row, "spend_day")).toBe(1);
    expect(rowSpend(row, "spend_month")).toBeNull();
  });
});

describe("monthTokensFor", () => {
  it("reads the model or provider token row of a key", () => {
    const r = report({ tokens_by_provider_month: { openai: tok(7) } });
    expect(monthTokensFor(r, "provider", "openai")?.input).toBe(7);
  });
  // #580 review D1: an unreadable map is unavailable (null), a key without a row has no usage (undefined).
  it("tells an unreadable map from a key without reported usage", () => {
    expect(monthTokensFor(report({ tokens_by_provider_month: { openai: tok(7) } }), "provider", "anthropic")).toBeUndefined();
    expect(monthTokensFor(report({ tokens_by_provider_month: { openai: tok(7) }, unavailable_fields: ["tokens_by_provider_month"] }), "provider", "openai")).toBeNull();
  });
});

// #580 review D2: a cache count no record carries is unknown, not 0.
describe("cacheTokens", () => {
  const row = (cr: number, withUsage: number, withoutCache: number): TokenTotals => ({ ...tok(1), cache_read: cr, records_with_usage: withUsage, records_without_cache_count: withoutCache });
  it("is exact when every call with usage carries a cache count", () => {
    expect(cacheTokens(row(400, 2, 0), "cache_read")).toEqual({ value: 400, lowerBound: false });
  });
  it("is unknown when no call with usage carries one", () => {
    expect(cacheTokens(row(0, 3, 3), "cache_read")).toBeNull();
  });
  it("is a lower bound when some calls carry none", () => {
    expect(cacheTokens(row(400, 3, 1), "cache_read")).toEqual({ value: 400, lowerBound: true });
  });
  it("is zero when no call reported usage", () => {
    expect(cacheTokens(row(0, 0, 0), "cache_read")).toEqual({ value: 0, lowerBound: false });
  });
});

// #580: the daily series is shown as the report carries it. A series the
// backend could not read is unavailable, never days of zeros; a day's
// amounts stay one per recorded currency.
describe("dailySpend", () => {
  const window = { week_start: "2026-03-09T00:00:00Z" } as CostReport["window"];
  const daily: DaySpend[] = [
    { day: "2026-03-08", records: 1, amounts: { EUR: 0.4 } },
    { day: "2026-03-09", records: 0 },
    { day: "2026-03-10", records: 3, amounts: { USD: 0.33, EUR: 0.07, "": 0.01 } },
  ];
  it("lists the days newest first with their own amounts and marks the 7-day window", () => {
    const rows = dailySpend(report({ window, daily })) ?? [];
    expect(rows.map((d) => d.day)).toEqual(["2026-03-10", "2026-03-09", "2026-03-08"]);
    expect(rows.map((d) => d.inLastSevenDays)).toEqual([true, true, false]);
    const [newest] = rows;
    expect(newest?.records).toBe(3);
    expect(newest?.amounts).toEqual([
      { currency: "EUR", amount: 0.07, unstamped: false },
      { currency: "EUR", amount: 0.01, unstamped: true },
      { currency: "USD", amount: 0.33, unstamped: false },
    ]);
    expect(amountItemsText(newest?.amounts ?? [])).toBe("€0.07 · €0.01 (unstamped) · $0.33");
  });
  it("keeps a day without a priced record as a day with no amounts, not an amount of zero", () => {
    const rows = dailySpend(report({ window, daily })) ?? [];
    expect(rows[1]).toEqual({ day: "2026-03-09", records: 0, amounts: [], inLastSevenDays: true });
  });
  it("returns null when the report names the series unavailable, even if days are present", () => {
    expect(dailySpend(report({ window, daily, unavailable_fields: ["daily"] }))).toBeNull();
  });
  it("returns null when the report carries no series", () => {
    expect(dailySpend(report({ window }))).toBeNull();
  });
});
