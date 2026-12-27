// SPDX-License-Identifier: GPL-3.0-only
/** Proxies de capa 4: espejo de `core/src/streams.rs`. */

export type StreamProtocol = "tcp" | "udp";
export type StreamBalance = "round_robin" | "least_conn";

export type StreamCountryPolicy = { mode: "off" | "allow" | "block"; list: string[]; action: "block" | "challenge" | "drop" };

export type StreamProxy = {
  id: string;
  name: string;
  listen_port: number;
  protocol: StreamProtocol;
  targets: string[];
  balance: StreamBalance;
  proxy_protocol: boolean;
  allow: string[];
  deny: string[];
  limit_conn: number;
  countries: StreamCountryPolicy[];
  enabled: boolean;
  created_at_ms: number;
  probe?: { ok: boolean; latency_ms?: number | null; last_error?: string | null; checked_ms?: number } | null;
};

export type StreamOverview = { streams: StreamProxy[]; count: number };
