import type { Configuration } from "../api/types";

// Provider retention as the Configuration page words it. The periods are the
// operator's declarations; nothing here is checked with a provider.

// days words a number of days; undefined when none is set (0 is a value).
export function days(n: number | undefined): string | undefined {
  return n === undefined ? undefined : n === 1 ? "1 day" : `${n} days`;
}

// retentionInUse: does the installation declare a retention period for a
// provider entry, or set a limit anywhere? Without either the page says
// nothing about retention.
export function retentionInUse(c: Configuration): boolean {
  const o = c.organization;
  return (
    o.max_provider_retention_days !== undefined ||
    (o.providers ?? []).some((p) => p.provider_retention_days !== undefined) ||
    c.use_cases.items.some((u) => u.max_provider_retention_days !== undefined)
  );
}

// limitInForce words the limit a use case is held to: the lower of its own
// and the organization's, the organization's when they are equal.
export function limitInForce(own: number | undefined, organization: number | undefined): string {
  if (own !== undefined && (organization === undefined || own < organization)) return `${days(own)} (use case)`;
  if (organization !== undefined) return `${days(organization)} (organization)`;
  return "no limit";
}
