// SPDX-License-Identifier: GPL-3.0-only
/** Formato humano de duraciones y resumen de condiciones de una regla. */
import type { ActionKind, Binding, Rule } from "~/types/rules";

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

export function isResponseRule(rule: Rule): boolean {
  // Una regla dom puede llevar status, pero solo como filtro de respuestas.
  return rule.action.kind !== "dom" && rule.when.status.length > 0;
}

/** Recorta un patrón o texto para la columna de acción. */
export function shortText(value: string, max = 32): string {
  const text = value.replace(/\s+/g, " ").trim();
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}

/** Regla con los parámetros que el host sobrescribe, para pintarla en su tabla. */
export function effectiveRule(rule: Rule, binding?: Binding | null): Rule {
  if (!binding) return rule;
  return {
    ...rule,
    dry_run: binding.dry_run ?? rule.dry_run,
    action: binding.action ?? rule.action,
  };
}

/** Resumen legible de las condiciones, compartido por la biblioteca y la pestaña del host. */
export function whenText(
  rule: Rule,
  t: (key: string, named?: Record<string, unknown>) => string,
): string {
  const parts: string[] = [];
  if (rule.when.method) parts.push(rule.when.method);
  if (rule.when.path) parts.push(t("actions.inPath", { pattern: rule.when.path }));
  if (rule.when.query) parts.push(t("actions.inQuery", { pattern: rule.when.query }));
  if (rule.when.agent) parts.push(t("actions.inAgent", { pattern: rule.when.agent }));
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

/** Clave i18n para el efecto que dejó un impacto en la actividad. */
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
