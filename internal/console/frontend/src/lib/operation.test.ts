import { describe, expect, it } from "vitest";
import { operationTone } from "./operation";

describe("operationTone (#577)", () => {
  it("only a policy denial and an unverifiable lifecycle are errors; UNKNOWN is never a denial", () => {
    expect(operationTone("denied")).toBe("error");
    expect(operationTone("unverified")).toBe("error");
    expect(operationTone("unknown")).toBe("warn");
    expect(operationTone("rejected")).toBe("neutral");
    expect(operationTone("succeeded")).toBe("ok");
    expect(operationTone(undefined)).toBe("neutral");
  });
});
