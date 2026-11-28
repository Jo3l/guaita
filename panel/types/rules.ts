// SPDX-License-Identifier: GPL-3.0-only
/** Contrato de las reglas de acción, espejo de `core/src/rules.rs`. */

export type ActionKind = "block" | "status" | "redirect" | "ban" | "log" | "dom";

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
  /** Regex sobre el cuerpo de la respuesta (solo `dom`). */
  find: string;
  /** Sustitución de `find`; admite `$1`, `$2`… */
  replace: string;
  /** Tope de cuerpo que se reescribe; 0 = 1 MiB. */
  max_bytes: number;
  ttl_s: number;
  escalate: number[];
  max_per_day: number;
}

export interface Rule {
  id: string;
  name: string;
  description: string;
  enabled: boolean;
  dry_run: boolean;
  builtin: boolean;
  /** Revisión del texto de serie; el core refresca nombre y descripción si sube. */
  builtin_rev: number;
  host_id: string;
  when: RuleConditions;
  threshold: number;
  window_s: number;
  action: RuleAction;
  created_at_ms: number;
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
  evidence: { ts_ms: number; host_id: string; ip: string; method: string; path: string; status: number | null }[];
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

export interface RuleStats {
  rules: number;
  enabled: number;
  bans: number;
  hits_24h: number;
  blocked_24h: number;
  /** IPs que ya están en el mapa geo de nginx (recarga en lote). */
  nginx_bans?: number;
}

export interface RulesOverview {
  rules: Rule[];
  count: number;
  enabled: number;
  activity: Record<string, { hits: number; last_ms: number }>;
  recent: Hit[];
  bans: Ban[];
  stats: RuleStats;
}

export interface SimulateResult {
  rule_id: string;
  flows: number;
  matches: number;
  threshold: number;
  window_s: number;
  offenders: { ip: string; hits: number; first_ms: number; last_ms: number }[];
}

/** Regla de la biblioteca activada en un host, con sus parámetros propios. */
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
