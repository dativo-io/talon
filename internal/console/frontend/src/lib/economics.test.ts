import { describe, expect, it } from "vitest";
import type { BreakdownRow, PeriodReport } from "../api/types";
import { amountText, changeView, dimensionOf, driverLines, otherCurrencies, presetOf, ratioText, reasonText, rowName, trendValue, warningLines } from "./economics";
import { integer, money } from "./format";

const usd = (n: number) => money(n, "USD");

// report builds the part of a period report these helpers read.
function report(over: Partial<PeriodReport> = {}, receipt: Partial<PeriodReport["current"]["receipt"]> = {}): PeriodReport {
  const base = {
    currency: "USD",
    current: {
      receipt: { currency: "USD", amounts: { USD: 24.85 }, records: 8, completeness: [], ...receipt },
      settlement: { pending: 0, carried_in: 0, carried_in_amount: { amounts: {} } },
    },
    drivers: { models_separated: 0, models_not_separated: 0 },
    budget_denials: { total: 0 },
  };
  return { ...base, ...over } as unknown as PeriodReport;
}

describe("period and dimension parameters", () => {
  it("fall back to the default for anything the API would refuse", () => {
    expect(presetOf(null)).toBe("7d");
    expect(presetOf("quarter")).toBe("7d");
    expect(presetOf("month")).toBe("month");
    expect(dimensionOf("leaderboard")).toBe("application");
    expect(dimensionOf("consumer_team")).toBe("consumer_team");
  });
});

describe("amountText", () => {
  it("lists each recorded currency in its own unit and never adds them", () => {
    expect(amountText({ amounts: { USD: 24.85, EUR: 7 } })).toBe("€7.00 · $24.85");
  });
  it("shows an amount without a recorded currency without a symbol", () => {
    const text = amountText({ amounts: {}, unknown_currency: { records: 1, amount: 0.75 } });
    expect(text).toContain("0.75");
    expect(text).toContain("(no currency)");
    expect(text).not.toContain("$");
  });
  it("keeps a tiny positive amount visible", () => {
    expect(amountText({ amounts: { USD: 0.00003225 } })).not.toBe("$0.00");
  });
  it("says so when nothing was recorded", () => {
    expect(amountText({ amounts: {} })).toBe("none recorded");
  });
});

describe("changeView", () => {
  it("shows the absolute and the relative change with their sign", () => {
    expect(changeView({ absolute: 18.35, relative: 2.823 }, usd)).toEqual({ text: "+$18.35 (+282%)", direction: "up" });
    expect(changeView({ absolute: -3, relative: -1 }, usd)).toEqual({ text: "−$3.00 (−100%)", direction: "down" });
    expect(changeView({ absolute: 2, relative: 0.0667 }, integer).text).toBe("+2 (+6.7%)");
  });
  it("gives no percentage over a zero baseline and says why", () => {
    const v = changeView({ absolute: 10, reasons: ["zero_baseline"] }, usd);
    expect(v.text).toBe("+$10.00, nothing in the previous period");
    expect(v.text).not.toContain("%");
  });
  it("does not compare when the report did not", () => {
    expect(changeView({ reasons: ["unequal_period_length"] }, usd)).toEqual({ text: "not compared: the previous month is shorter", direction: "none" });
    expect(changeView({ reasons: ["unpriced_usage", "pending_settlement"] }, usd).text).toBe("not compared: unpriced usage in scope; settlement still open");
    expect(changeView(undefined, usd).direction).toBe("none");
  });
  it("reads an unchanged figure as no change, not as +0", () => {
    expect(changeView({ absolute: 0, reasons: ["zero_baseline"] }, integer)).toEqual({ text: "no change", direction: "flat" });
  });
});

describe("ratioText", () => {
  it("never shows an absent ratio as a number", () => {
    expect(ratioText({ unavailable: ["zero_denominator"] }, usd)).toEqual({ text: "no requests", available: false });
    expect(ratioText({ unavailable: ["no_single_currency", "unpriced_usage"] }, usd).text).toBe("more than one currency; unpriced usage in scope");
    expect(ratioText({ value: 4.92, currency: "USD" }, usd)).toEqual({ text: "$4.92", available: true });
  });
  it("keeps an unknown code readable", () => {
    expect(reasonText(["some_new_code"])).toBe("some new code");
  });
});

describe("rowName", () => {
  const row = (over: Partial<BreakdownRow>) => ({ key: "", ...over }) as BreakdownRow;
  it("keeps unknown consumption apart from a recorded absence", () => {
    expect(rowName(row({ unknown_consumer: true }), "consumer_department")).toBe("Unknown consumer");
    expect(rowName(row({}), "consumer_department")).toBe("No department");
    expect(rowName(row({}), "application_team")).toBe("No team");
    expect(rowName(row({ key: "support" }), "application")).toBe("support");
  });
});

describe("trendValue", () => {
  const bucket = { start: "2026-03-11T00:00:00Z", amounts: { USD: 10, EUR: 7 }, model_requests: 2, tokens: { input: 3, output: 1, cache_read: 2, cache_write: 0 }, active_humans: 2, active_services: 1 };
  it("reads spend in the report's currency only", () => {
    expect(trendValue(bucket, "spend", "USD")).toBe(10);
    expect(trendValue(bucket, "spend", "GBP")).toBe(0);
  });
  it("reads requests, tokens and people from the bucket", () => {
    expect(trendValue(bucket, "requests", "USD")).toBe(2);
    expect(trendValue(bucket, "tokens", "USD")).toBe(6);
    expect(trendValue(bucket, "people", "USD")).toBe(2);
  });
});

describe("warningLines", () => {
  it("is empty when nothing qualifies the figures", () => {
    expect(warningLines(report())).toEqual([]);
  });
  it("names each condition once, with the evidence for a budget denial", () => {
    const r = report(
      {
        budget_denials: { total: 2, newest_evidence_id: "ev_1" },
        budgets: { day_start: "", month_start: "", daily: { used_eur: 0.5, limit_eur: 2, percent: 25, source: "x", status: "OK" }, monthly: { used_eur: 81.35, limit_eur: 100, percent: 81.35, source: "x", status: "WARNING" } },
      } as Partial<PeriodReport>,
      { amounts: { USD: 24.85, EUR: 7 }, unknown_currency: { records: 1, amount: 0.75 }, completeness: [{ code: "unpriced_usage", records: 3, detail: "" }] },
    );
    r.current.settlement.pending = 1;
    const lines = warningLines(r);
    expect(lines.map((l) => l.key)).toEqual(["unpriced", "currencies", "unknown-currency", "pending", "budget-Monthly", "denials"]);
    expect(lines[0]!.text).toBe("Spend is understated: 3 model requests had no price.");
    expect(lines[1]!.text).toContain("EUR");
    expect(lines[4]!.text).toBe("Monthly budget warning: $81.35 of $100.00 used.");
    expect(lines[5]!.evidenceId).toBe("ev_1");
    expect(otherCurrencies(r)).toEqual({ codes: ["EUR"], unknown: true });
  });
});

describe("driverLines", () => {
  it("lists only the contributions the report carries", () => {
    const r = report({ drivers: { currency: "USD", total: 0.5, request_volume: 0, model_mix: 0, within_model_not_separated: 0.5, other_activity: 0, not_explained: 0, models_separated: 0, models_not_separated: 1 } });
    const lines = driverLines(r);
    expect(lines.map((l) => l.key)).toEqual(["request_volume", "model_mix", "within_model_not_separated", "other_activity", "not_explained"]);
    expect(lines.reduce((s, l) => s + l.amount, 0)).toBeCloseTo(0.5, 9);
  });
  it("is empty when the report has no decomposition", () => {
    expect(driverLines(report({ drivers: { models_separated: 0, models_not_separated: 0, unavailable: ["no_baseline_requests"] } }))).toEqual([]);
  });
});
