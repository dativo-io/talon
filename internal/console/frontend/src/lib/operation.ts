import type { Investigation } from "../api/types";

// Words for one investigated governed action operation (#577). Every fact
// is Go's (action.Investigate, the projection `talon audit verify
// --operation` prints); this file only words them, and an absent fact reads
// "not supplied" or "not recorded", never a guess.

export type OperationTone = "ok" | "warn" | "error" | "info" | "neutral";

// operationTone: only a policy denial and a lifecycle that does not verify
// are errors. UNKNOWN is a warning, never a denial; a reviewer's rejection
// or an expiry closed the operation without any fault of Talon's.
export function operationTone(outcome: string): OperationTone {
  switch (outcome) {
    case "denied":
    case "unverified":
      return "error";
    case "succeeded":
      return "ok";
    case "unknown":
    case "failed_not_dispatched":
    case "approved_unclaimed":
    case "authorized_unclaimed":
      return "warn";
    case "awaiting_approval":
    case "in_progress":
      return "info";
  }
  return "neutral";
}

// sessionText: the session the records are grouped under, and on what it
// rests (an application's assertion is attribution, not authentication).
export function sessionText(c: Investigation["correlation"]): string {
  if (!c.session_id) return "not supplied";
  const source = c.session_source === "workload_verified" ? "verified workload session" : "asserted by the application";
  return `${c.session_id} (${source}${c.client ? `, client ${c.client}` : ""})`;
}

export function decisionText(d: Investigation["decision"]): string {
  if (!d.rule_id) return `${d.verdict} — no rule matched`;
  const layer = d.rule_source === "company" ? "company" : "use-case";
  return `${d.verdict} by ${layer} rule ${d.rule_id}`;
}

export function reviewText(r: Investigation["review"]): string {
  if (!r.required) return "Not required by the policy";
  const groups = (r.approver_groups ?? []).join(" or ") || "no group recorded";
  if (!r.status || r.status === "pending") return `Required (${groups}) — pending, no decision recorded`;
  const who = r.decided_subject || r.decided_by || "a reviewer";
  const principal = r.decided_subject && r.decided_by && r.decided_by !== r.decided_subject ? `, principal ${r.decided_by}` : "";
  return `Required (${groups}) — ${r.status} by ${who}${r.decided_group ? ` in ${r.decided_group}` : ""}${principal}`;
}

export function claimText(c: Investigation["claim"]): string {
  const a = c.latest_attempt;
  let s = a ? `${c.attempts} attempt${c.attempts === 1 ? "" : "s"} — latest #${a.ordinal} ${a.status}, dispatch ${a.armed ? "armed" : "not armed"}` : "Not claimed by the application";
  if (c.last_refusal) s += ` · last refusal ${c.last_refusal}`;
  if (c.conflicts) s += ` · ${c.conflicts} request${c.conflicts === 1 ? "" : "s"} with other arguments refused`;
  return s;
}

export function dispatchText(d: Investigation["dispatch"]): string {
  switch (d.state) {
    case "not_dispatched":
      return `Not dispatched: no request left Talon${d.outcome_code ? ` (${d.outcome_code})` : ""}`;
    case "dispatched":
      return `Dispatched — destination ${d.downstream}${d.http_status ? ` (HTTP ${d.http_status})` : ""}`;
  }
  let s = "UNKNOWN";
  if (d.request_written && !d.response_observed) s += " — request written, no response observed";
  else if (d.response_observed) s += ` — answer outside the success contract${d.http_status ? ` (HTTP ${d.http_status})` : ""}`;
  else if (!d.evidence_id) s += " — dispatch armed, no result recorded yet";
  return d.outcome_code ? `${s} (${d.outcome_code})` : s;
}
