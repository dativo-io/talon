import { describe, expect, it } from "vitest";
import { isMeasurement, viewOf } from "./availability";
import { rowSpend } from "./costs";
import { money, utc, isZeroTime, relative, goDuration } from "./format";

describe("availability", () => {
  it("only ok, empty and partial sections hold measurements", () => {
    expect(viewOf({ state: "ok", source: "evidence_store" }).measured).toBe(true);
    expect(viewOf({ state: "empty", source: "evidence_store" }).measured).toBe(true);
    expect(viewOf({ state: "partial", source: "evidence_store" }).measured).toBe(true);
    expect(viewOf({ state: "unavailable", source: "evidence_store" }).measured).toBe(false);
    expect(viewOf({ state: "unknown", source: "none" }).measured).toBe(false);
    expect(viewOf(undefined).measured).toBe(false);
  });
  it("a field listed unavailable is not a measurement even in a partial section", () => {
    const a = { state: "partial" as const, source: "evidence_store", unavailable: ["cost"] };
    expect(isMeasurement(a, "cost")).toBe(false);
    expect(isMeasurement(a, "requests")).toBe(true);
    expect(isMeasurement({ state: "ok", source: "x" }, "month_eur", ["month_eur"])).toBe(false);
    expect(isMeasurement({ state: "unavailable", source: "x" }, "requests")).toBe(false);
  });
});

describe("format", () => {
  it("formats in the given currency and never converts", () => {
    expect(money(12.5, "USD")).toBe("$12.50");
    expect(money(12.5, "EUR")).toBe("€12.50");
    expect(money(0.0042, "USD")).toBe("$0.0042");
    expect(money(0.0123, "USD")).toBe("$0.0123");
    expect(money(0.5, "USD")).toBe("$0.50");
    expect(money(3, "")).toBe("3.0000 (no currency)");
  });
  it("never renders a positive amount as zero (#645, #679)", () => {
    expect(money(0, "USD")).toBe("$0.00");
    // a $0.000001 cap and a $0.00003225 request both rendered "$0.0000" / "$0.00"
    expect(money(0.000001, "USD")).toBe("$0.000001");
    expect(money(0.00003225, "USD")).toBe("$0.000032");
    expect(money(0.00007, "EUR")).toBe("€0.00007");
    expect(money(1e-12, "USD")).toBe("< $0.0000000001");
    expect(money(0.000001, "")).toBe("0.000001 (no currency)");
  });
  it("treats Go's zero time as unset", () => {
    expect(isZeroTime("0001-01-01T00:00:00Z")).toBe(true);
    expect(utc("0001-01-01T00:00:00Z")).toBe("—");
    expect(relative("0001-01-01T00:00:00Z")).toBe("never");
    expect(utc("2026-11-09T10:11:12.345Z")).toBe("2026-11-09 10:11:12 UTC");
  });
});

describe("goDuration", () => {
  it("renders Go duration strings compactly", () => {
    expect(goDuration("1h0m0s")).toBe("1h");
    expect(goDuration("24h0m0s")).toBe("24h");
    expect(goDuration("30m0s")).toBe("30m");
    expect(goDuration("1h30m0s")).toBe("1h30m");
  });
});

describe("fleet spend", () => {
  it("is null for a period whose records are not comparable", () => {
    const row = { spend_month: 99, spend_day: 1, unavailable_fields: ["spend_month"] } as unknown as Parameters<typeof rowSpend>[0];
    expect(rowSpend(row, "spend_month")).toBeNull();
    expect(rowSpend(row, "spend_day")).toBe(1);
  });
});
