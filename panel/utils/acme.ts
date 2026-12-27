// SPDX-License-Identifier: GPL-3.0-only
/** Actionable hint for a failed ACME issuance/renewal message, or null when the text is unknown. */
export function acmeHintKey(error: string | null | undefined): string | null {
  const text = String(error ?? "").toLowerCase();
  if (!text) return null;
  if (text.includes("rate") && text.includes("limit") || text.includes("too many") || text.includes("429")) {
    return "hosts.acmeHintRate";
  }
  if (text.includes("nxdomain") || text.includes("dns problem") || text.includes("no valid a records") || text.includes("dns")) {
    return "hosts.acmeHintDns";
  }
  if (text.includes("caa")) return "hosts.acmeHintCaa";
  if (text.includes("timeout") || text.includes("timed out") || text.includes("connection refused") || text.includes("unreachable")) {
    return "hosts.acmeHintTimeout";
  }
  if (text.includes("unauthorized") || text.includes("invalidcontact") || text.includes("contact") || text.includes("mailto")) {
    return "hosts.acmeHintContact";
  }
  if (text.includes("rejectedidentifier") || text.includes("403") || text.includes("unauthorized")) {
    return "hosts.acmeHintUnauthorized";
  }
  return null;
}
