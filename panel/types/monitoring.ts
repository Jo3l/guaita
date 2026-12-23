// SPDX-License-Identifier: GPL-3.0-only
// Shapes shared by the monitoring pages: recent requests, the IP inspector, error logs and the
// muted list. They mirror the JSON the Rust core returns.

export type NamedCount = { name: string; count: number };
export type CodeCount = { code: number; count: number };

export type GeoData = {
  country_code: string;
  country: string;
  region: string;
  city: string;
  continent: string;
  lat: number | null;
  lon: number | null;
  timezone: string;
  asn: number | null;
  asn_org: string;
  asn_class: string;
  flag: string;
};

export type GeoIpStatus = {
  configured: boolean;
  key_hint: string;
  enabled: boolean;
  city_present: boolean;
  asn_present: boolean;
  city_build_ms: number | null;
  asn_build_ms: number | null;
  city_bytes: number;
  asn_bytes: number;
  downloading: boolean;
  last_error: string | null;
  last_check_ms: number;
  hosting_asns: number;
};

export type TrafficRequest = {
  id: number;
  ts_ms: number;
  host: string;
  status: number;
  bytes: number;
  bytes_in: number;
  rt_ms: number | null;
  ut_ms: number | null;
  method: string;
  uri: string;
  query: string;
  ip: string;
  proto: string;
  tls: string;
  upstream_status: string;
  agent: string;
  referer: string;
  user: string;
  vid: string;
  connection: number | null;
  country_code: string;
  country: string;
  city: string;
  asn: number | null;
  asn_org: string;
  asn_class: string;
};

export type RequestsPage = {
  entries: TrafficRequest[];
  total: number;
  page: number;
  page_size: number;
  latest_id: number;
  hosts: string[];
  countries: string[];
  max_entries: number;
};

export type IpProfile = {
  ip: string;
  requests: number;
  bytes: number;
  bytes_in: number;
  errors: number;
  first_ts: number | null;
  last_ts: number | null;
  statuses: CodeCount[];
  methods: NamedCount[];
  protocols: NamedCount[];
  tls: NamedCount[];
  hosts: NamedCount[];
  top_paths: NamedCount[];
  top_agents: NamedCount[];
  top_referers: NamedCount[];
  recent: TrafficRequest[];
  muted: boolean;
  muted_by: string[];
  geo: GeoData | null;
};

export type BanInfo = {
  ip: string;
  rule_name: string;
  reason: string;
  manual: boolean;
  created_at_ms: number;
  until_ms: number;
};

export type IpInspectorResponse = {
  profile: IpProfile;
  banned: boolean;
  ban: BanInfo | null;
};

export type ErrorEntry = {
  id: number;
  ts: number;
  level: string;
  message: string;
  signature: string;
  client_ip: string | null;
  server_name: string | null;
  method: string | null;
  url: string | null;
  http_version: string | null;
  upstream: string | null;
  host: string | null;
  referrer: string | null;
  connection: number | null;
  raw: string;
};

export type ErrorProblem = {
  key: string;
  level: string;
  signature: string;
  count: number;
  first_ts: number;
  last_ts: number;
  hosts: NamedCount[];
  clients: NamedCount[];
  unique_clients: number;
  sample: string;
  sample_url: string | null;
};

export type ErrorLines = {
  entries: ErrorEntry[];
  total: number;
  page: number;
  page_size: number;
  levels: NamedCount[];
  hosts: string[];
  enabled: boolean;
};

export type ErrorProblems = {
  problems: ErrorProblem[];
  total: number;
  page: number;
  page_size: number;
  levels: NamedCount[];
  hosts: string[];
  enabled: boolean;
};

export type MutedEntry = {
  id: number;
  network: string;
  note: string;
  created_at: number;
};

export type MutedList = { entries: MutedEntry[]; max: number };

export type MapLastRequest = {
  ts_ms: number;
  host: string;
  method: string;
  uri: string;
  query: string;
  status: number;
};

export type MapIpEntry = {
  ip: string;
  requests: number;
  bytes: number;
  bytes_in: number;
  errors: number;
  statuses: CodeCount[];
  hosts: NamedCount[];
  top_paths: NamedCount[];
  first_ts: number | null;
  last_ts: number | null;
  last: MapLastRequest | null;
};

export type MapResponse = {
  ips: MapIpEntry[];
  totals: {
    requests: number;
    bytes: number;
    bytes_in: number;
    s2xx: number;
    s3xx: number;
    s4xx: number;
    s5xx: number;
  };
  unique_ips: number;
  from_ms: number;
  to_ms: number;
  geo_enabled: boolean;
};

export type TrafficFlowCell = {
  ip: string;
  host: string;
  status: "2xx" | "3xx" | "4xx" | "5xx" | "other";
  hits: number;
  country_code: string;
  asn: number | null;
};

export type TrafficFlowResponse = {
  cells: TrafficFlowCell[];
  total: number;
  from_ms: number;
  to_ms: number;
  geo_enabled: boolean;
  truncated: boolean;
};
