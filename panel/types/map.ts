// SPDX-License-Identifier: GPL-3.0-only
// Shapes of the Monitoring → Map view: locations folded from the address entries returned by
// /api/stats/map, and the live route pulses drawn over the world silhouette.
import type { CodeCount, MapIpEntry, NamedCount } from "~/types/monitoring";
import type { GeoInfo } from "~/composables/useGeo";

export type MapLocationIp = {
  ip: string;
  requests: number;
  bytes: number;
  errors: number;
  statuses: CodeCount[];
  hosts: NamedCount[];
  last: MapIpEntry["last"];
  geo: GeoInfo | null;
};

export type MapLocation = {
  id: string;
  code: string;
  country: string;
  city: string;
  region: string;
  flag: string;
  lat: number;
  lon: number;
  requests: number;
  uniqueIps: number;
  errors: number;
  lastTs: number | null;
  last: MapIpEntry["last"];
  ips: MapLocationIp[];
};

export type MapPulse = {
  id: number;
  fromLat: number;
  fromLon: number;
  toLat: number;
  toLon: number;
  startedAt: number;
  duration: number;
  status: number;
  requestId: number;
  ip: string;
};

export type MapView = {
  minX: number;
  minY: number;
  w: number;
  h: number;
  width: number;
  height: number;
};
