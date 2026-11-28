// SPDX-License-Identifier: GPL-3.0-only
/** Un destino del host: nginx o el core reparten entre varios. */
export type UpstreamTarget = { url: string; weight: number; backup: boolean };

/** Estrategia de reparto entre destinos. */
export type Balance = "round_robin" | "least_conn" | "ip_hash";

/** Qué hace nginx con las peticiones del host. */
export type ResponseMode = "proxy" | "not_found" | "no_response" | "redirect" | "html";

/** Ruta con su propio destino, servida antes del `location /` (estilo NPM). */
export type HostLocation = { path: string; upstream: string };

/** Host completo tal como lo devuelve `/api/hosts/{id}`. */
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
  tls: boolean;
  acme: boolean;
  /** Solo HTTPS: el puerto de hosts responde 301 al de HTTPS. */
  force_https: boolean;
  /** Cabecera `Strict-Transport-Security` en el vhost TLS. */
  hsts: boolean;
  /** OCSP stapling. */
  ocsp: boolean;
  /** Ubicaciones propias antes del `location /`. */
  locations: HostLocation[];
  /** Listas de acceso vinculadas. */
  access_lists: string[];
  /** Usuarios de acceso sueltos. */
  access_users: string[];
  enabled: boolean;
  snippet: string;
  /** Host comodín de nginx: existe siempre y no se puede borrar. */
  default: boolean;
};

/** Host tal como lo devuelve `/api/hosts`, con lo mínimo para dibujar el diagrama. */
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
  enabled: boolean;
  default?: boolean;
};

/** Estado del nginx que renderiza el core (`/api/nginx/status`). */
export type NginxStatus = {
  running: boolean;
  version: string;
  /** Puerto del borde para los hosts sin TLS (80 en producción). */
  hosts_port?: number;
  /** Puerto del borde para los hosts con TLS (443 en producción). */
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

/** Último intento de emisión ACME, tal como lo cuenta el core. */
export type AcmeStatus = { ok: boolean; message: string; at_ms: number };

export type CertState = {
  present: boolean;
  cert_path: string;
  key_path: string;
  info: CertInfo | null;
  renewal?: AcmeStatus | null;
};

export type Preflight = {
  binary: string;
  checked: number;
  failures: { host_id: string; hostname: string; error: string }[];
};
