import type { UseCaseStatus, UseCaseStatusCode, UseCaseStatuses } from "../api/types";
import type { Tone } from "./availability";

// Presentation of the use-case status (#575). The status itself is computed
// in Go (effective.StatusOf, the function `talon agents show` prints its
// Status with); this file only decides how it looks. Only "working" is
// green: a use case that nothing serves, that waits for its first request, or
// whose state is not known never reads as fine.
const TONES: Record<UseCaseStatusCode, Tone | "ok" | "accent"> = {
  working: "ok",
  waiting_for_first_request: "accent",
  // The changed policy is active and no request was decided under it yet:
  // informational like waiting, never green and never a warning.
  awaiting_traffic: "accent",
  not_active: "warn",
  needs_attention: "warn",
  blocked: "error",
  disabled: "neutral",
  runtime_not_confirmed: "info",
  not_determined: "info",
};

export function statusTone(code: string | undefined): Tone | "ok" | "accent" {
  return (code && TONES[code as UseCaseStatusCode]) || "info";
}

// statusFor finds one use case's status in a statuses section.
export function statusFor(s: UseCaseStatuses | undefined | null, tenant: string, name: string): UseCaseStatus | undefined {
  return (s?.items ?? []).find((i) => i.name === name && i.tenant_id === tenant);
}

// claimsNoFinding: "no finding" may be said of a use case only when its
// status is working. Readiness and fleet health find nothing wrong with a
// use case that nothing serves or that no request has reached; its status
// says what is going on instead.
export function claimsNoFinding(s: UseCaseStatus | undefined): boolean {
  return s?.code === "working";
}

// awaitsTraffic: the server decided that the files are active and wait for
// a request (next.code). The earlier record then still differs, and that is
// history, not a warning.
export function awaitsTraffic(nextCode: string | undefined): boolean {
  return nextCode === "send_check_request";
}

// readingTone is the notice the policy report's one-line reading is shown
// in; the text and both codes are Go's. The reading says what the newest
// record is; whether that asks for anything is the server's next step, so a
// match that still has a step (a pending gateway config, a key) is not
// shown as settled, and a difference that only waits for traffic is no
// warning.
export function readingTone(code: string, nextCode: string | undefined): "info" | "warn" | "error" {
  switch (code) {
    case "traffic_record_unverified":
      return "error";
    case "traffic_observed_policy_matches":
      return nextCode === undefined || nextCode === "none" ? "info" : "warn";
    case "traffic_observed_policy_differs":
      return awaitsTraffic(nextCode) ? "info" : "warn";
    case "evidence_unavailable":
    case "traffic_predates_current_credential":
    case "traffic_observed_current_credential_not_established":
      return "warn";
  }
  return "info";
}
