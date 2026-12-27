// SPDX-License-Identifier: GPL-3.0-only
/** A host destination: nginx or the core balance across several. */
export type UpstreamTarget = { url: string; weight: number; backup: boolean };

/** Distribution strategy across destinations. */
export type Balance = "round_robin" | "least_conn" | "ip_hash";

/** What nginx does with the host's requests. */
export type ResponseMode = "proxy" | "not_found" | "no_response" | "redirect" | "html";

/** How nginx talks to the upstream. 0 = keep nginx's own default. */
export type UpstreamOptions = {
  connect_timeout_ms: number;
  read_timeout_ms: number;
  send_timeout_ms: number;
  max_body_kib: number;
  verify_tls: boolean;
  sni: string;
  retry_next: boolean;
};

/** Request limits per client IP, and per visitor (the `guaita_vid` cookie). 0 = disabled. */
export type HostLimits = {
  rps: number;
  burst: number;
  connections: number;
  dry_run: boolean;
  /** A house behind one address shares the counter above; this one names the browser. */
  profile_rps: number;
  profile_burst: number;
  profile_connections: number;
};

/** Delegated authentication (`auth_request`): oauth2-proxy, Authelia… */
export type ForwardAuth = {
  url: string;
  login_url: string;
  timeout_ms: number;
};

export type ClientTlsMode = "off" | "optional" | "required";

/** mTLS: the client must present a certificate signed by `ca_pem`. */
export type ClientTls = {
  mode: ClientTlsMode;
  ca_pem: string;
  headers: boolean;
};

export type CountryMode = "off" | "allow" | "block";
export type CountryAction = "block" | "challenge" | "drop";

/**
 * What a ban does on this host, step by strike. `challenge` asks the visitor (or the address,
 * when there is no visitor cookie) for the proof of work; `ip` bans the address.
 */
export type BanStep = "challenge" | "ip";

/** Reachability by the country of the client address. */
export type CountryPolicy = {
  mode: CountryMode;
  /** ISO 3166-1 alpha-2 codes, upper case. */
  list: string[];
  action: CountryAction;
};

/** The table the panel loaded: the ranges come from the operator, not from the product. */
export type CountryTable = {
  ranges: number;
  codes: number;
  updated_ms: number;
  source: string;
  file: string;
  in_use: string[];
  missing: string[];
};

/** Header added to the request sent to the app or to the response given to the visitor. */
export type HostHeader = { name: string; value: string; response: boolean };

/** Where the `Host` and `Origin` the app sees come from. */
export type OriginMode = "internal" | "external" | "custom";

/** `Host` and `Origin` presented to the app; `value` is only used by `custom`. */
export type HostOrigin = { mode: OriginMode; value: string };

/** Where the `X-Forwarded-Host` the app sees comes from. */
export type ForwardedHostMode = "client" | "internal" | "custom";

/** `X-Forwarded-Host` announced to the app; `value` is only used by `custom`. */
export type HostForwardedHost = { mode: ForwardedHostMode; value: string };

/** What a custom location does: forward, refuse the local networks, or refuse everybody. */
export type LocationAccess = "proxy" | "lan_only" | "deny";

/** Path with its own destination or access rule, served before `location /` (custom location). */
export type HostLocation = {
  path: string;
  upstream: string;
  access: LocationAccess;
  /** `proxy_pass` with a trailing slash: strip the matched prefix. */
  strip_prefix: boolean;
  options: UpstreamOptions;
};

/** Full host as returned by `/api/hosts/{id}`. */
export type HostConfig = {
  id: string;
  hostname: string;
  aliases: string[];
  upstream: string;
  upstreams: UpstreamTarget[];
  balance: Balance;
  response: ResponseMode;
  redirect_to: string;
  redirect_code: number;
  html: string;
  inspect: boolean;
  grpc: boolean;
  /** `Host` and `Origin` the app sees. */
  origin: HostOrigin;
  /** `X-Forwarded-Host` the app sees. */
  forwarded_host: HostForwardedHost;
  tls: boolean;
  acme: boolean;
  acme_challenge?: "http" | "dns";
  acme_staging?: boolean;
  dns_account?: string;
  /** HTTPS only: the hosts port answers 301 to the HTTPS one. */
  force_https: boolean;
  /** `Strict-Transport-Security` header in the TLS vhost. */
  hsts: boolean;
  /** Adds `includeSubDomains` to HSTS. */
  hsts_subdomains: boolean;
  /** Protective response headers and no software banner. */
  security_headers: boolean;
  /** OCSP stapling. */
  ocsp: boolean;
  /** HTTP/2 on the listener (ALPN); gRPC forces it. */
  http2: boolean;
  /** gzip for this host. */
  gzip: boolean;
  /** Request rate and simultaneous connections per client IP. */
  limits: HostLimits;
  /** Authentication delegated to an external service. */
  forward_auth: ForwardAuth;
  /** Client certificates (mTLS). */
  client_tls: ClientTls;
  /** Who may reach the host, by the country of the client address. */
  countries: CountryPolicy[];
  /** Autonomous systems refused on this host (`AS` numbers). */
  blocked_asns?: number[];
  /** Active upstream check summary from the core. */
  probe?: { ok: boolean; latency_ms?: number | null; last_error?: string | null; checked_ms?: number } | null;
  /** What a ban does on this host, step by strike: challenge or address. */  ban_steps: BanStep[];
  /** Published through Cloudflare Tunnel: Cloudflare adds the certificate. */
  tunnel: boolean;
  /** Custom locations before `location /`. */
  locations: HostLocation[];
  /** Timeouts, body limit and TLS handling for the upstream. */
  upstream_options: UpstreamOptions;
  /** Extra request/response headers. */
  headers: HostHeader[];
  /** Linked access lists. */
  access_lists: string[];
  /** Standalone access users. */
  access_users: string[];
  enabled: boolean;
  snippet: string;
  /** nginx wildcard host: always exists and cannot be deleted. */
  default: boolean;
  /** Rule summary the list carries (`/api/hosts`); absent on a single-host fetch. */
  rules?: HostRuleSummary;
};

/** What a host's bound rules add up to: how it is protected, without opening it. */
export type HostRuleSummary = {
  /** Bindings switched on in both the library and the host. */
  active: number;
  /** Of those, the ones only measuring. */
  dry_run: number;
  /** Of those, the ones that ban (the host's Ban tab decides how). */
  ban: number;
  /** Of those, the ones that need `inspect: on` to run. */
  needs_inspection: number;
};

/** Certificate state per host (`/api/certificates`), enough to label a row. */
export type HostCertificate = {
  id: string;
  tls: boolean;
  acme: boolean;
  present: boolean;
  info: { self_signed: boolean; not_after: number } | null;
  days_left: number | null;
};

/** Host as returned by `/api/hosts`, with the minimum to draw the diagram. */
export type DiagramHost = {
  id: string;
  hostname: string;
  aliases: string[];
  upstream: string;
  upstreams: UpstreamTarget[];
  balance: Balance;
  response?: ResponseMode;
  inspect: boolean;
  grpc: boolean;
  tls: boolean;
  acme: boolean;
  /** Published through Cloudflare Tunnel (`force_https` is ignored). */
  tunnel?: boolean;
  enabled: boolean;
  default?: boolean;
};

/** State of the nginx that the core renders (`/api/nginx/status`). */
export type NginxStatus = {
  running: boolean;
  version: string;
  /** Edge port for hosts without TLS (80 in production). */
  hosts_port?: number;
  /** Edge port for hosts with TLS (443 in production). */
  https_port?: number;
  server_blocks: number;
  banned_ips?: number;
  generation: number;
  last_error: string | null;
  last_applied_ms?: number | null;
  conf_path?: string;
  host_errors?: Record<string, string>;
};

export type HistoryMeta = {
  version: number;
  created_ms: number;
  author: string | null;
  action: string;
  hostname: string;
};

export type HistoryEntry = {
  version: number;
  created_ms: number;
  author: string | null;
  action: string;
  host: HostConfig;
};

export type CertInfo = {
  subject: string;
  issuer: string;
  san: string[];
  not_after: number;
  not_before: number;
  self_signed: boolean;
  bytes: number;
};

/** Last ACME issuance attempt, as reported by the core. */
export type AcmeStatus = { ok: boolean; message: string; at_ms: number };

export type CertState = {
  present: boolean;
  cert_path: string;
  key_path: string;
  info: CertInfo | null;
  renewal?: AcmeStatus | null;
  dns_records?: { name: string; value: string; domain: string }[] | null;
};

export type Preflight = {
  binary: string;
  checked: number;
  failures: { host_id: string; hostname: string; error: string }[];
};
