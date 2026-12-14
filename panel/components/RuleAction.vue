<script setup lang="ts">
import type { Rule } from "~/types/rules";
import { actionKindKey, formatDuration, shortText } from "~/utils/rules";

const props = defineProps<{ rule: Rule }>();
const { t } = useI18n();

/**
 * A ban names an address or a visitor, and the two cut different things: the row has to say which
 * one, or the only way to find out is opening the parameters dialog. The scope goes in the tag —
 * `Ban · IP`, `Ban · visitor` — because it is what the rule does, not a number of it.
 */
const scopeShort = computed(() =>
  props.rule.action.ban_scope === "profile"
    ? t("actions.scopeProfileShort")
    : t("actions.scopeIpShort"),
);
const kindLabel = computed(() =>
  props.rule.action.kind === "ban"
    ? `${t(actionKindKey(props.rule.action.kind))} · ${scopeShort.value}`
    : t(actionKindKey(props.rule.action.kind)),
);
const scopeTitle = computed(() =>
  props.rule.action.kind === "ban"
    ? t(props.rule.action.ban_scope === "profile" ? "actions.scopeProfile" : "actions.scopeIp")
    : undefined,
);

const variant = computed(() => {
  switch (props.rule.action.kind) {
    case "block":
      return "danger";
    case "ban":
      return "warning";
    case "status":
    case "redirect":
      return "info";
    case "dom":
      return "primary";
    default:
      return "default";
  }
});

const detail = computed(() => {
  const action = props.rule.action;
  switch (action.kind) {
    case "status":
    case "redirect":
      return action.kind === "redirect" ? `${action.status} → ${action.to}` : `HTTP ${action.status}`;
    case "ban":
      return `TTL ${formatDuration(action.ttl_s)}`;
    case "dom":
      return `${shortText(action.find, 24)} → ${shortText(action.replace, 24)}`;
    default:
      return "";
  }
});
</script>

<template>
  <div class="rule-action">
    <STag size="sm" :variant="variant" :title="scopeTitle">{{ kindLabel }}</STag>
    <span class="detail mono">{{ detail }}</span>
  </div>
</template>

<style scoped>
.rule-action { display: flex; align-items: center; gap: 8px; min-width: 0; }
.detail { color: var(--s-text-secondary); font-size: 12px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
</style>
