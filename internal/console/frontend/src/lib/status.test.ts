import { describe, expect, it } from "vitest";
import { awaitsTraffic, claimsNoFinding, readingTone, statusFor, statusTone } from "./status";
import type { UseCaseStatus, UseCaseStatusCode, UseCaseStatuses } from "../api/types";

const codes: UseCaseStatusCode[] = [
  "working",
  "disabled",
  "not_active",
  "runtime_not_confirmed",
  "waiting_for_first_request",
  "awaiting_traffic",
  "needs_attention",
  "blocked",
  "not_determined",
];

const item = (name: string, tenant: string, code: UseCaseStatusCode): UseCaseStatus => ({ name, tenant_id: tenant, code, headline: code });

// #575: the status is Go's; the browser only colours it. Green is "working"
// alone: unknown stays unknown, and a use case nothing serves is not fine.
describe("use-case status presentation", () => {
  it("is green only when working", () => {
    for (const c of codes) expect(statusTone(c) === "ok").toBe(c === "working");
    expect(statusTone(undefined)).toBe("info");
    // Waiting for traffic is not a warning: nothing is wrong, nothing is proved yet.
    expect(statusTone("awaiting_traffic")).toBe("accent");
    expect(statusTone("not_active")).toBe("warn");
    expect(statusTone("a_code_this_build_does_not_know")).toBe("info");
  });
  it("shows the policy report's reading by the server's decision", () => {
    // The same difference: waiting for traffic is information, anything else a warning.
    expect(readingTone("traffic_observed_policy_differs", "send_check_request")).toBe("info");
    for (const next of ["send_new_request", "check_policy", "restart_runtime", "wait_reload", "start_runtime", undefined]) {
      expect(readingTone("traffic_observed_policy_differs", next)).toBe("warn");
      expect(awaitsTraffic(next)).toBe(false);
    }
    // A match is settled only when nothing is left to do.
    expect(readingTone("traffic_observed_policy_matches", "none")).toBe("info");
    expect(readingTone("traffic_observed_policy_matches", "restart_runtime")).toBe("warn");
    // Real problems keep their tone whatever the step.
    expect(readingTone("traffic_record_unverified", "send_check_request")).toBe("error");
    expect(readingTone("evidence_unavailable", "check_evidence")).toBe("warn");
    expect(readingTone("traffic_predates_current_credential", "use_current_key")).toBe("warn");
    expect(readingTone("loaded_no_traffic_observed", "send_request")).toBe("info");
  });
  it("finds the status of a use case by tenant and name", () => {
    const s: UseCaseStatuses = { availability: { state: "ok", source: "config_files" }, items: [item("bot", "acme", "blocked"), item("bot", "default", "working")] };
    expect(statusFor(s, "default", "bot")?.code).toBe("working");
    expect(statusFor(s, "acme", "bot")?.code).toBe("blocked");
    expect(statusFor(s, "other", "bot")).toBeUndefined();
    expect(statusFor(undefined, "default", "bot")).toBeUndefined();
    expect(statusFor({ ...s, items: null }, "default", "bot")).toBeUndefined();
  });
  it("says 'no finding' only for a working use case", () => {
    for (const c of codes) expect(claimsNoFinding(item("bot", "default", c))).toBe(c === "working");
    expect(claimsNoFinding(undefined)).toBe(false);
  });
});
