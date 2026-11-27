// SPDX-License-Identifier: GPL-3.0-only
/** Un destino del host: nginx o el core reparten entre varios. */
export type UpstreamTarget = { url: string; weight: number; backup: boolean };

/** Estrategia de reparto entre destinos. */
export type Balance = "round_robin" | "least_conn" | "ip_hash";

/** Host tal como lo devuelve `/api/hosts`, con lo mínimo para dibujar el diagrama. */
export type DiagramHost = {
  id: string;
  hostname: string;
  aliases: string[];
  upstream: string;
  upstreams: UpstreamTarget[];
  balance: Balance;
  inspect: boolean;
  grpc: boolean;
  tls: boolean;
  acme: boolean;
  enabled: boolean;
};

/** Estado del nginx que renderiza el core (`/api/nginx/status`). */
export type NginxStatus = {
  running: boolean;
  version: string;
  server_blocks: number;
  generation: number;
  last_error: string | null;
};
