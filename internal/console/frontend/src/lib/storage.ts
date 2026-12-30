// Words what the gateway config file sets for the optional semantic cache
// (organization.semantic_cache). The cache keeps response text in cache.db
// whatever the evidence holds, so the Configuration page shows it beside the
// statement about gateway evidence. It is what the file says: whether a
// running process loaded these bytes is the page's own banner, and a value
// the server could not read as on or off is shown as unknown, never as off.
export function semanticCacheFact(state: string | undefined): string {
  switch (state) {
    case "on":
      return "on in this file: can keep response text in cache.db";
    case "off":
      return "off in this file";
    default:
      return "unknown: this file's cache block cannot be read as on or off";
  }
}
