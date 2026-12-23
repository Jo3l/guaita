// SPDX-License-Identifier: GPL-3.0-only
/** Cloudflare Tunnel: outbound-only exposure when the router is behind CGNAT. */
export type TunnelStatus = {
  enabled: boolean;
  /** A token is saved; the token itself is never returned by the API. */
  configured: boolean;
  /** Only this address may set `CF-Connecting-IP` (cloudflared's source). */
  source: string;
  binary: string;
  binary_found: boolean;
  running: boolean;
  pid: number | null;
  restarts: number;
  last_error: string | null;
  /** cloudflared said something retrying cannot fix (a rejected token, an unknown tunnel). */
  fatal: boolean;
  /** Last characters of the token, enough to tell two tunnels apart. */
  token_hint: string;
  /** Last lines of cloudflared's output. */
  log: string[];
};
