// SPDX-License-Identifier: GPL-3.0-only
/** Cloudflare Tunnel: local `cloudflared` login, tunnel creation and ingress config. */
export type TunnelLoginStatus = {
  /** `cloudflared tunnel login` is running and waiting for the browser sign-in. */
  active: boolean;
  /** URL the operator must open to authorise this machine in Cloudflare. */
  url: string | null;
  error: string | null;
  log: string[];
};

export type TunnelStatus = {
  enabled: boolean;
  /** A tunnel was created: id, credentials file and config are available. */
  configured: boolean;
  /** `cert.pem` exists, either in the managed copy or a standard cloudflared directory. */
  logged_in: boolean;
  cert_path: string | null;
  tunnel_id: string;
  tunnel_name: string;
  credentials_file: string;
  /** Only this address may set `CF-Connecting-IP` (cloudflared's source). */
  source: string;
  binary: string;
  binary_found: boolean;
  running: boolean;
  pid: number | null;
  restarts: number;
  last_error: string | null;
  /** cloudflared said something retrying cannot fix (bad credentials, missing config). */
  fatal: boolean;
  /** Last lines of cloudflared's output. */
  log: string[];
  /** Hostnames currently in the generated cloudflared ingress config. */
  ingress_hosts: string[];
  login: TunnelLoginStatus;
};
