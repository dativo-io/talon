import { describe, expect, it } from "vitest";
import { budgetDenialsFor, budgetUsage, currencyAmounts, monthTokensFor, newestBudgetDenial, tokensFor, useCaseSpendRows } from "./costs";
import type { BudgetUsage, CostReport, TokenTotals } from "../api/types";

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

describe("newestBudgetDenial", () => {
  it("takes the later of the 7-day and month windows (the 7 days can reach into last month)", () => {
    const r = report({
      budget_denials: {
        seven_days: { total: 1, newest_evidence_id: "gw_old_month", newest_at: "2026-04-30T23:00:00Z" },
        month: { total: 0 },
      },
    });
    expect(newestBudgetDenial(r)).toEqual({ id: "gw_old_month", at: "2026-04-30T23:00:00Z" });
    expect(newestBudgetDenial(report({}))).toBeNull();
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

describe("useCaseSpendRows", () => {
  it("keeps one row per (tenant, use case), ordered by month spend", () => {
    const r = report({
      by_use_case: [
        { tenant_id: "acme", agent_id: "bot", spend_day: 1, spend_month: 1 },
        { tenant_id: "default", agent_id: "bot", spend_day: 0, spend_month: 3 },
      ],
    });
    expect(useCaseSpendRows(r).map((x) => `${x.tenant}/${x.agent}`)).toEqual(["default/bot", "acme/bot"]);
  });
  it("yields null for the period a row lists as unavailable, and keeps the other rows", () => {
    const r = report({
      by_use_case: [
        { tenant_id: "t", agent_id: "eur", spend_day: 1, spend_month: 2, unavailable_fields: ["spend_month"] },
        { tenant_id: "t", agent_id: "usd", spend_day: 0.5, spend_month: 0.5 },
      ],
    });
    expect(useCaseSpendRows(r)).toEqual([
      { tenant: "t", agent: "usd", day: 0.5, month: 0.5 },
      { tenant: "t", agent: "eur", day: 1, month: null },
    ]);
  });
});

describe("monthTokensFor", () => {
  it("reads the model or provider token row of a key, and null when the map is unavailable", () => {
    const r = report({ tokens_by_provider_month: { openai: tok(7) } });
    expect(monthTokensFor(r, "provider", "openai")?.input).toBe(7);
    expect(monthTokensFor(r, "provider", "anthropic")).toBeNull();
    expect(monthTokensFor(r, "model", "openai")).toBeNull();
    expect(monthTokensFor(report({ tokens_by_provider_month: { openai: tok(7) }, unavailable_fields: ["tokens_by_provider_month"] }), "provider", "openai")).toBeNull();
  });
});
