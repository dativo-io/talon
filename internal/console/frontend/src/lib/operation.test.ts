import { describe, expect, it } from "vitest";
import { claimText, decisionText, dispatchText, operationTone, reviewText, sessionText } from "./operation";
import type { Investigation } from "../api/types";

const dispatch = (over: Partial<Investigation["dispatch"]>): Investigation["dispatch"] => ({
  state: "not_dispatched",
  downstream: "none",
  request_written: false,
  response_observed: false,
  independent: "",
  ...over,
});

describe("operation words (#577)", () => {
  it("only a policy denial and an unverifiable lifecycle are errors; UNKNOWN is never a denial", () => {
    expect(operationTone("denied")).toBe("error");
    expect(operationTone("unverified")).toBe("error");
    expect(operationTone("unknown")).toBe("warn");
    expect(operationTone("rejected")).toBe("neutral");
    expect(operationTone("succeeded")).toBe("ok");
  });

  it("a missing correlation reads not supplied; an application's session is attribution", () => {
    expect(sessionText({})).toBe("not supplied");
    expect(sessionText({ session_id: "n8n-exec-1005", session_source: "client_asserted", client: "n8n" })).toBe("n8n-exec-1005 (asserted by the application, client n8n)");
    expect(sessionText({ session_id: "sb-1", session_source: "workload_verified" })).toBe("sb-1 (verified workload session)");
  });

  it("names the rule and the layer that decided", () => {
    expect(decisionText({ verdict: "DENY", rule_id: "company:refund-too-large", rule_source: "company", policy_digest: "d", evidence_id: "e" })).toBe("DENY by company rule company:refund-too-large");
    expect(decisionText({ verdict: "ALLOW", policy_digest: "d", evidence_id: "e" })).toBe("ALLOW — no rule matched");
  });

  it("names the reviewer by registered name, group and principal", () => {
    expect(reviewText({ required: false, reason_recorded: false })).toBe("Not required by the policy");
    expect(reviewText({ required: true, approver_groups: ["support-leads"], status: "pending", reason_recorded: false })).toBe("Required (support-leads) — pending, no decision recorded");
    expect(reviewText({ required: true, approver_groups: ["support-leads"], status: "rejected", decided_by: "apr_1", decided_subject: "lead-1", decided_group: "support-leads", reason_recorded: true })).toBe(
      "Required (support-leads) — rejected by lead-1 in support-leads, principal apr_1",
    );
  });

  it("an approval is not a claim, a claim is not a dispatch", () => {
    expect(claimText({ attempts: 0 })).toBe("Not claimed by the application");
    expect(claimText({ attempts: 1, latest_attempt: { ordinal: 1, status: "unknown", claimed_at: "", armed: true } })).toBe("1 attempt — latest #1 unknown, dispatch armed");
    expect(dispatchText(dispatch({}))).toBe("Not dispatched: no request left Talon");
    expect(dispatchText(dispatch({ state: "dispatched", downstream: "completed", http_status: 201 }))).toBe("Dispatched — destination completed (HTTP 201)");
    expect(dispatchText(dispatch({ state: "unknown", downstream: "unknown", request_written: true, outcome_code: "dispatch_response_lost", evidence_id: "act_1" }))).toBe(
      "UNKNOWN — request written, no response observed (dispatch_response_lost)",
    );
  });
});
