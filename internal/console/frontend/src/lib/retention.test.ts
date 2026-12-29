import { describe, expect, it } from "vitest";
import type { Configuration, ProviderView, UseCaseConfig } from "../api/types";
import { days, limitInForce, retentionInUse } from "./retention";

function config(orgLimit: number | undefined, providers: Partial<ProviderView>[], useCases: Partial<UseCaseConfig>[]): Configuration {
  return {
    organization: { max_provider_retention_days: orgLimit, providers: providers as ProviderView[] },
    use_cases: { items: useCases as UseCaseConfig[] },
  } as unknown as Configuration;
}

describe("provider retention on the Configuration page", () => {
  it("words 0 days as a value and nothing as nothing", () => {
    expect(days(0)).toBe("0 days");
    expect(days(1)).toBe("1 day");
    expect(days(30)).toBe("30 days");
    expect(days(undefined)).toBeUndefined();
  });

  it("is not in use on an installation that sets none of the keys", () => {
    expect(retentionInUse(config(undefined, [{ name: "openai" }], [{ name: "a" }]))).toBe(false);
    expect(retentionInUse(config(undefined, [], []))).toBe(false);
  });

  it("is in use with a declaration or a limit of either layer, 0 included", () => {
    expect(retentionInUse(config(0, [], []))).toBe(true);
    expect(retentionInUse(config(undefined, [{ name: "anthropic-zdr", provider_retention_days: 0 }], []))).toBe(true);
    expect(retentionInUse(config(undefined, [{ name: "openai" }], [{ name: "a", max_provider_retention_days: 0 }]))).toBe(true);
  });

  it("names the lower limit and the layer that set it", () => {
    expect(limitInForce(undefined, undefined)).toBe("no limit");
    expect(limitInForce(0, undefined)).toBe("0 days (use case)");
    expect(limitInForce(undefined, 30)).toBe("30 days (organization)");
    expect(limitInForce(0, 30)).toBe("0 days (use case)");
    expect(limitInForce(30, 0)).toBe("0 days (organization)");
    expect(limitInForce(30, 30)).toBe("30 days (organization)");
  });
});
