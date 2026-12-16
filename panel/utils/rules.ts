// SPDX-License-Identifier: GPL-3.0-only
/** Human formatting of durations and summary of a rule's conditions. */
import type { ActionKind, Binding, Rule, RuleAction } from "~/types/rules";

export function formatDuration(seconds: number): string {
  const value = Math.max(0, Math.round(seconds));
  if (value < 60) return `${value} s`;
  if (value < 3600) return `${Math.round(value / 60)} min`;
  if (value < 86_400) return `${Math.round(value / 3600)} h`;
  return `${Math.round(value / 86_400)} d`;
}

export function parseList(value: string): number[] {
  return value
    .split(/[,;\s]+/)
    .map((part) => Number(part.trim()))
    .filter((num) => Number.isFinite(num) && num > 0);
}

export function actionKindKey(kind: ActionKind): string {
  const map: Record<ActionKind, string> = {
    block: "kindBlock",
    status: "kindStatus",
    redirect: "kindRedirect",
    ban: "kindBan",
    log: "kindLog",
    dom: "kindDom",
  };
  return `actions.${map[kind]}`;
}

/**
 * Kinds that have to cut (or shape) the response, so the core must be in the path: they only work
 * on hosts with `inspect: on`. Mirror of `ActionKind::needs_inspection` in `core/src/rules.rs`:
 * banning and logging are decided from nginx's log, everything else is not.
 */
export function kindNeedsInspection(kind: ActionKind): boolean {
  return kind !== "ban" && kind !== "log";
}

/**
 * A ban that names a visitor is one more case: the cookie is issued and read by the core, so a
 * host without inspection cannot run it. Mirror of `Action::needs_inspection`.
 */
export function actionNeedsInspection(action: RuleAction): boolean {
  // A ban by visitor runs from the traffic log too: the cookie travels in the line.
  return kindNeedsInspection(action.kind);
}

export function needsInspection(rule: Rule): boolean {
  return actionNeedsInspection(rule.action);
}

export function isResponseRule(rule: Rule): boolean {
  // A dom rule can carry status codes, but only as a response filter.
  return rule.action.kind !== "dom" && rule.when.status.length > 0;
}

/** Trims a pattern or text for the action column. */
export function shortText(value: string, max = 32): string {
  const text = value.replace(/\s+/g, " ").trim();
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}

/** Rule with the parameters the host overrides, to render it in its table. */
export function effectiveRule(rule: Rule, binding?: Binding | null): Rule {
  if (!binding) return rule;
  return {
    ...rule,
    dry_run: binding.dry_run ?? rule.dry_run,
    action: binding.action ?? rule.action,
  };
}

/** Readable summary of the conditions, shared by the library and the host tab. */
export function whenText(
  rule: Rule,
  t: (key: string, named?: Record<string, unknown>) => string,
): string {
  const parts: string[] = [];
  if (rule.when.method) parts.push(rule.when.method);
  if (rule.when.path) parts.push(t("actions.inPath", { pattern: rule.when.path }));
  if (rule.when.query) parts.push(t("actions.inQuery", { pattern: rule.when.query }));
  if (rule.when.agent) parts.push(t("actions.inAgent", { pattern: rule.when.agent }));
  if (rule.when.access_auth) parts.push(t("actions.inAccessAuth"));
  if (rule.when.status.length) parts.push(`HTTP ${rule.when.status.join("/")}`);
  if (rule.threshold > 0) {
    parts.push(
      t("actions.thresholdShort", {
        n: rule.threshold,
        window: formatDuration(rule.window_s),
      }),
    );
  }
  return parts.join(" · ");
}

/** i18n key for the effect an activity hit left behind. */
export function actionLabelKey(action: string): string {
  const map: Record<string, string> = {
    block: "effectBlock",
    respond: "effectRespond",
    redirect: "effectRedirect",
    ban: "effectBan",
    log: "effectLog",
    rewrite: "effectRewrite",
  };
  return `actions.${map[action] ?? "effectUnknown"}`;
}
