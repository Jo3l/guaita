// SPDX-License-Identifier: GPL-3.0-only
/** Contract for the action rules, mirror of `core/src/rules.rs`. */

export type ActionKind = "block" | "status" | "redirect" | "ban" | "log" | "dom";

/**
 * What a ban names. `ip` is the address the request came from; `profile` is the visitor's signed
 * cookie, so one abusive browser behind a shared NAT does not cut its neighbours. A profile ban
 * needs `inspect: on`: the core issues and reads that cookie.
 */
export type BanScope = "ip" | "profile";

export interface RuleConditions {
  path: string;
  query: string;
  method: string;
  agent: string;
  status: number[];
}

export interface RuleAction {
  kind: ActionKind;
  status: number;
  body: string;
  to: string;
  /** Regex over the response body (`dom` only). */
  find: string;
  /** Substitution for `find`; accepts `$1`, `$2`… */
  replace: string;
  /** Body cap for the rewrite; 0 = 1 MiB. */
  max_bytes: number;
  ttl_s: number;
  escalate: number[];
  max_per_day: number;
  /** `ip` (default) or `profile`. */
  ban_scope: BanScope;
}

export interface Rule {
  id: string;
  name: string;
  description: string;
  enabled: boolean;
  dry_run: boolean;
  builtin: boolean;
  /** Built-in text revision; the core refreshes name and description when it bumps. */
  builtin_rev: number;
  host_id: string;
  when: RuleConditions;
  threshold: number;
  window_s: number;
  action: RuleAction;
  created_at_ms: number;
}

/** `POST /api/rules/import`: what the pack did, entry by entry. */
export interface RuleImportSkip {
  name: string;
  reason: string;
}

export interface RuleImportReport {
  imported: Rule[];
  updated: Rule[];
  skipped: RuleImportSkip[];
}

export interface Evidence {
  ts_ms: number;
  host_id: string;
  ip: string;
  method: string;
  path: string;
  status: number | null;
}

/** A ban that names a visitor instead of an address (`profiles.json`). */
export interface ProfileBan {
  /** The cookie's id; the HMAC is not stored. */
  id: string;
  host_id: string;
  rule_id: string;
  rule_name: string;
  reason: string;
  manual: boolean;
  created_at_ms: number;
  until_ms: number;
  strikes: number;
  /** Addresses this visitor was seen from (bounded). */
  ips: string[];
  evidence: Evidence[];
}

/**
 * An address on a challenge instead of a ban: nginx answers 418 and the core asks for the proof of
 * work. It lasts minutes and lives in memory.
 */
export interface Challenge {
  ip: string;
  created_at_ms: number;
  until_ms: number;
  rule_id: string;
  rule_name: string;
}

export interface Ban {
  ip: string;
  rule_id: string;
  rule_name: string;
  reason: string;
  manual: boolean;
  created_at_ms: number;
  until_ms: number;
  strikes: number;
  evidence: Evidence[];
}

export interface Hit {
  ts_ms: number;
  rule_id: string;
  rule_name: string;
  host_id: string;
  ip: string;
  method: string;
  path: string;
  status: number | null;
  action: string;
  simulated: boolean;
}

/** A ban as it happened, kept after it expires (`ban-history.json`). */
export interface BanRecord {
  ip: string;
  host_id: string;
  rule_id: string;
  rule_name: string;
  reason: string;
  manual: boolean;
  created_at_ms: number;
  until_ms: number;
  strikes: number;
  /** Visitor id when the ban named one; empty for an address ban. */
  profile: string;
}

export interface BanHistory {
  entries: BanRecord[];
  count: number;
  /** `false` when the on-disk history is off: what the panel shows dies on restart. */
  on_disk: boolean;
}

export interface RuleStats {
  rules: number;
  enabled: number;
  bans: number;
  hits_24h: number;
  blocked_24h: number;
  /** IPs already in the nginx geo map (batched reload). */
  nginx_bans?: number;
}

export interface RulesOverview {
  rules: Rule[];
  count: number;
  enabled: number;
  activity: Record<string, { hits: number; last_ms: number }>;
  recent: Hit[];
  bans: Ban[];
  /** Bans keyed by the visitor cookie. */
  profiles: ProfileBan[];
  stats: RuleStats;
}

export interface SimulateResult {
  rule_id: string;
  /** Lines examined: the traffic log when it has usable lines, the core's flows otherwise. */
  flows: number;
  matches: number;
  threshold: number;
  window_s: number;
  /** Where the lines came from: nginx's log covers every host, the flows only the inspected one. */
  source: "log" | "flows";
  offenders: {
    ip: string;
    /** The visitor the rule names, when its scope is `profile`; empty otherwise. */
    visitor: string;
    hits: number;
    first_ms: number;
    last_ms: number;
  }[];
}

/** Library rule enabled on a host, with its own parameters. */
export interface Binding {
  rule_id: string;
  enabled: boolean;
  dry_run: boolean | null;
  action: RuleAction | null;
}

export interface HostActions {
  host_id: string;
  inspect: boolean;
  bindings: Binding[];
  rules: Rule[];
}
