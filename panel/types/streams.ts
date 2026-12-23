// SPDX-License-Identifier: GPL-3.0-only
/** Proxies de capa 4: espejo de `core/src/streams.rs`. */

export type StreamProtocol = "tcp" | "udp";
export type StreamBalance = "round_robin" | "least_conn";

export type StreamProxy = {
  id: string;
  name: string;
  listen_port: number;
  protocol: StreamProtocol;
  targets: string[];
  balance: StreamBalance;
  proxy_protocol: boolean;
  enabled: boolean;
  created_at_ms: number;
};

export type StreamOverview = { streams: StreamProxy[]; count: number };
