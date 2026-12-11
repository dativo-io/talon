import { describe, expect, it } from "vitest";
import { cacheTokens, rowSpend } from "./costs";
import type { TokenTotals } from "../api/types";

const tok = (input: number): TokenTotals => ({ input, output: 1, cache_read: 0, cache_write: 0, records_with_usage: 1, records_without_cache_count: 1, records_cost_without_usage: 0 });

describe("rowSpend", () => {
  it("is null for a period that is not a sum", () => {
    const row = { tenant_id: "t", agent_id: "eur", spend_day: 1, unavailable_fields: ["spend_month"] };
    expect(rowSpend(row, "spend_day")).toBe(1);
    expect(rowSpend(row, "spend_month")).toBeNull();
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
