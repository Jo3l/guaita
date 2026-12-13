<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
// Parameters of a library rule, for this host only.
import type { BanScope, Binding, Rule, RuleAction } from "~/types/rules";

const props = defineProps<{ hostId: string; rule: Rule; binding: Binding }>();
const emit = defineEmits<{ saved: []; close: [] }>();
const { t } = useI18n();

const error = ref<string | null>(null);
const saving = ref(false);

const base = computed<RuleAction>(() => props.binding.action ?? props.rule.action);
const kind = computed(() => props.rule.action.kind);
const banScopes = computed(() => [
  { label: t("actions.scopeIp"), value: "ip" },
  { label: t("actions.scopeProfile"), value: "profile" },
]);

const draft = ref({
  enabled: props.binding.enabled,
  dry_run: props.binding.dry_run ?? props.rule.dry_run,
  status: base.value.status || 404,
  body: base.value.body,
  to: base.value.to,
  ttlMin: Math.max(1, Math.round(base.value.ttl_s / 60)),
  maxPerDay: base.value.max_per_day,
  escalate: base.value.escalate.join(", "),
  banScope: (base.value.ban_scope ?? "ip") as BanScope,
  find: base.value.find,
  replace: base.value.replace,
});

function parseList(value: string): number[] {
  return value
    .split(/[,;\s]+/)
    .map((part) => Number(part.trim()))
    .filter((num) => Number.isFinite(num) && num > 0);
}

async function submit() {
  error.value = null;
  if (kind.value === "redirect" && !draft.value.to.trim()) {
    error.value = t("actions.errTo");
    return;
  }
  if (kind.value === "dom" && !draft.value.find.trim()) {
    error.value = t("actions.errFind");
    return;
  }

  const action: RuleAction = { ...props.rule.action };
  switch (kind.value) {
    case "status":
      action.status = Math.min(599, Math.max(100, Number(draft.value.status) || 404));
      action.body = draft.value.body;
      break;
    case "redirect":
      action.status = Math.min(399, Math.max(300, Number(draft.value.status) || 302));
      action.to = draft.value.to.trim();
      break;
    case "ban":
      action.ttl_s = Math.max(60, Math.round((Number(draft.value.ttlMin) || 60) * 60));
      action.max_per_day = Math.max(0, Number(draft.value.maxPerDay) || 0);
      action.escalate = parseList(draft.value.escalate);
      action.ban_scope = draft.value.banScope;
      break;
    case "dom":
      action.find = draft.value.find.trim();
      action.replace = draft.value.replace;
      break;
    default:
      break;
  }

  const payload: Binding = {
    rule_id: props.rule.id,
    enabled: draft.value.enabled,
    dry_run: draft.value.dry_run,
    action,
  };

  saving.value = true;
  try {
    await apiJson(`/admin/api/hosts/${props.hostId}/actions/${props.rule.id}`, {
      method: "PUT",
      body: JSON.stringify(payload),
    });
    emit("saved");
  } catch (err) {
    error.value = err instanceof Error ? err.message : String(err);
  } finally {
    saving.value = false;
  }
}
</script>

<template>
  <form class="editor" @submit.prevent="submit">
    <SAlert v-if="error" variant="error" closable class="block-alert">{{ error }}</SAlert>

    <div class="two">
      <SFormItem :label="$t('actions.fEnabled')">
        <SSwitch v-model="draft.enabled" />
      </SFormItem>
      <SFormItem :label="$t('actions.fDryRun')">
        <SSwitch v-model="draft.dry_run" />
      </SFormItem>
    </div>
    <p class="muted small">{{ $t("hosts.actionsEffective") }}</p>

    <div v-if="kind === 'status'" class="two">
      <SFormItem :label="$t('actions.fStatusCode')">
        <SInputNumber v-model="draft.status" :min="100" :max="599" />
      </SFormItem>
      <SFormItem :label="$t('actions.fBody')">
        <SInput v-model="draft.body" />
      </SFormItem>
    </div>

    <div v-if="kind === 'redirect'" class="two">
      <SFormItem :label="$t('actions.fStatusCode')">
        <SInputNumber v-model="draft.status" :min="300" :max="399" />
      </SFormItem>
      <SFormItem :label="$t('actions.fTo')">
        <SInput v-model="draft.to" placeholder="https://ejemplo.com/nuevo" />
      </SFormItem>
    </div>

    <template v-if="kind === 'ban'">
      <SFormItem :label="$t('actions.fBanScope')">
        <SSelect v-model="draft.banScope" :options="banScopes" />
      </SFormItem>
      <p class="muted small">{{ $t(`actions.scope${draft.banScope === "profile" ? "Profile" : "Ip"}Help`) }}</p>
      <div class="two">
        <SFormItem :label="$t('actions.fTtl')">
          <SInputNumber v-model="draft.ttlMin" :min="1" :max="525600" />
        </SFormItem>
        <SFormItem :label="$t('actions.fMaxPerDay')">
          <SInputNumber v-model="draft.maxPerDay" :min="0" :max="100" />
        </SFormItem>
      </div>
      <SFormItem :label="$t('actions.fEscalate')">
        <SInput v-model="draft.escalate" placeholder="3600, 21600, 86400, 604800" />
      </SFormItem>
    </template>

    <template v-if="kind === 'dom'">
      <SFormItem :label="$t('actions.fFind')">
        <SInput v-model="draft.find" placeholder="</body>" />
      </SFormItem>
      <SFormItem :label="$t('actions.fReplace')">
        <SInput v-model="draft.replace" type="textarea" :rows="3" />
      </SFormItem>
      <p class="muted small">{{ $t("actions.fFindHelp") }}</p>
    </template>

    <div class="footer">
      <SButton :label="$t('common.cancel')" @click="emit('close')" />
      <SButton :label="$t('common.save')" variant="primary" native-type="submit" :loading="saving" />
    </div>
  </form>
</template>

<style scoped>
.editor { display: grid; gap: 10px; }
.block-alert { margin: 0; }
.two { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 10px; }
.muted { color: var(--s-text-secondary); }
.small { font-size: 12px; margin: -4px 0 4px; }
.footer { display: flex; justify-content: flex-end; gap: 8px; margin-top: 6px; }
</style>
