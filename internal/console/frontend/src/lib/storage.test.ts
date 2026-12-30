import { describe, expect, it } from "vitest";
import { semanticCacheFact } from "./storage";

describe("semanticCacheFact", () => {
  it("on names what the cache can keep and where, as a fact of the file", () => {
    expect(semanticCacheFact("on")).toBe("on in this file: can keep response text in cache.db");
  });
  it("off is said of the file, not of a running process", () => {
    expect(semanticCacheFact("off")).toBe("off in this file");
  });
  it("a state the server could not read is unknown, never off", () => {
    for (const state of ["unknown", "", undefined, "enabled"]) {
      expect(semanticCacheFact(state)).toBe("unknown: this file's cache block cannot be read as on or off");
    }
  });
});
