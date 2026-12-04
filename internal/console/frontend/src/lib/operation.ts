// The tone of one investigated governed action operation (#577). Go words
// every line (action.Investigate); this only picks a colour. Only a policy
// denial and a lifecycle that does not verify are errors; UNKNOWN is a
// warning, never a denial; a reviewer's rejection or an expiry closed the
// operation without any fault of Talon's; a partial read states no outcome.
export type OperationTone = "ok" | "warn" | "error" | "info" | "neutral";

export function operationTone(outcome: string | undefined): OperationTone {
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
