<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
// A host's actions: which library rules are active here and with which parameters.
import type { BanStep } from "~/types/hosts";
import type { Binding, HostActions, Rule } from "~/types/rules";
import { banLadderText } from "~/utils/ban";
import { effectiveRule, kindNeedsInspection, needsInspection, whenText } from "~/utils/rules";

const props = defineProps<{ hostId: string; inspect: boolean; banSteps?: BanStep[] }>();
const emit = defineEmits<{ changed: [] }>();
const { t } = useI18n();

const data = ref<HostActions | null>(null);
const loading = ref(true);
const error = ref<string | null>(null);
const busy = ref<string | null>(null);
const pickerOpen = ref(false);

interface Row {
  key: string;
  binding: Binding;
  rule: Rule;
  effective: Rule;
}

const editing = ref<Row | null>(null);
const editorOpen = computed({
  get: () => editing.value !== null,
  set: (value: boolean) => {
    if (!value) editing.value = null;
  },
});

const rules = computed(() => data.value?.rules ?? []);
const bindings = computed(() => data.value?.bindings ?? []);
const rulesById = computed(() => new Map(rules.value.map((rule) => [rule.id, rule])));

const rows = computed<Row[]>(() =>
  bindings.value.flatMap((binding) => {
    const rule = rulesById.value.get(binding.rule_id);
    return rule
      ? [{ key: rule.id, binding, rule, effective: effectiveRule(rule, binding) }]
      : [];
  }),
);

const available = computed(() =>
  rules.value.filter(
    (rule) =>
      rule.host_id === "" && !bindings.value.some((binding) => binding.rule_id === rule.id),
  ),
);

const pinned = computed(() => rules.value.filter((rule) => rule.host_id === props.hostId));

/** At least one active rule here bans: where it goes is the host's Ban tab ladder. */
const hasBan = computed(() =>
  rows.value.some((row) => row.effective.action.kind === "ban"),
);
const banLadder = computed(() => banLadderText(props.banSteps ?? [], t));

/** Enabled here, but the action has to cut the response and inspection is off: it does nothing. */
function inert(row: Row): boolean {
  return !props.inspect && needsInspection(row.effective);
}

function inertRule(rule: Rule): boolean {
  return !props.inspect && needsInspection(rule);
}

/** Which inspection mode the rule's action needs: Fast or Advanced. */
function modeLabel(rule: Rule): string {
  return t(kindNeedsInspection(rule.action.kind) ? "actions.modeAdvanced" : "actions.modeFast");
}

function modeHelp(rule: Rule): string {
  return t(kindNeedsInspection(rule.action.kind) ? "actions.modeAdvancedHelp" : "actions.modeFastHelp");
}

const columns = computed(() => [
  { key: "enabled", label: "", width: 56 },
  { key: "rule", label: t("actions.colRule"), width: "38%" },
  { key: "when", label: t("actions.colWhen"), width: "24%" },
  { key: "action", label: t("actions.colAction"), width: 180 },
  { key: "row-actions", label: "", width: 112, align: "right" as const },
]);

function message(err: unknown) {
  return err instanceof Error ? err.message : String(err);
}

async function load(quiet = false) {
  if (!quiet) loading.value = true;
  try {
    data.value = await apiJson<HostActions>(`/admin/api/hosts/${props.hostId}/actions`);
    error.value = null;
  } catch (err) {
    error.value = message(err);
  } finally {
    loading.value = false;
  }
}

async function saveBinding(rule: Rule, binding: Binding) {
  busy.value = rule.id;
  try {
    await apiJson(`/admin/api/hosts/${props.hostId}/actions/${rule.id}`, {
      method: "PUT",
      body: JSON.stringify(binding),
    });
    await load(true);
    emit("changed");
  } catch (err) {
    error.value = message(err);
  } finally {
    busy.value = null;
  }
}

function toggle(row: Row) {
  void saveBinding(row.rule, { ...row.binding, enabled: !row.binding.enabled });
}

async function add(rule: Rule) {
  await saveBinding(rule, {
    rule_id: rule.id,
    enabled: true,
    dry_run: null,
    action: null,
  });
  pickerOpen.value = false;
}

async function remove(row: Row) {
  busy.value = row.rule.id;
  try {
    await apiJson(`/admin/api/hosts/${props.hostId}/actions/${row.rule.id}`, {
      method: "DELETE",
    });
    await load(true);
    emit("changed");
  } catch (err) {
    error.value = message(err);
  } finally {
    busy.value = null;
  }
}

function configure(row: Row) {
  editing.value = row;
}

async function onSaved() {
  editing.value = null;
  await load(true);
  emit("changed");
}

onMounted(() => {
  void load();
});
</script>

<template>
  <div class="host-actions">
    <SAlert v-if="!inspect" variant="warning" class="block-alert">
      {{ $t("hosts.actionsInspectOff") }}
    </SAlert>
    <SAlert v-if="error" variant="error" closable class="block-alert">{{ error }}</SAlert>
    <p v-if="hasBan" class="muted small ban-policy">
      {{ $t("hosts.actionsBanPolicy", { steps: banLadder }) }}
    </p>

    <AppPanel :title="$t('hosts.actionsTitle')" :subtitle="$t('hosts.actionsSubtitle')" flush>
      <template #actions>
        <SButton size="sm" icon="mdi-plus" :label="$t('hosts.actionsAdd')" @click="pickerOpen = true" />
      </template>

      <STable :data="rows" :columns="columns" row-key="key" :loading="loading && !rows.length">
        <template #cell-enabled="{ row }">
          <SSwitch
            :model-value="row.binding.enabled"
            :disabled="busy === row.rule.id"
            @update:model-value="toggle(row)"
          />
        </template>
        <template #cell-rule="{ row }">
          <div class="cell-rule">
            <RuleName :rule="row.effective" />
            <STag v-if="inert(row)" size="sm" variant="warning" :title="$t('actions.needsInspectionInert')">
              {{ $t("actions.needsInspection") }}
            </STag>
            <STag v-else size="sm" :title="modeHelp(row.effective)">
              {{ modeLabel(row.effective) }}
            </STag>
          </div>
        </template>
        <template #cell-when="{ row }">
          <span class="mono when" :title="whenText(row.effective, t)">{{ whenText(row.effective, t) }}</span>
        </template>
        <template #cell-action="{ row }">
          <RuleAction :rule="row.effective" />
        </template>
        <template #cell-row-actions="{ row }">
          <span class="row-actions">
            <SButton size="mini" icon="mdi-tune" :title="$t('hosts.actionsConfigure')" :disabled="busy === row.rule.id" @click="configure(row)" />
            <SButton size="mini" icon="mdi-link-off" variant="danger" :title="$t('hosts.actionsRemove')" :disabled="busy === row.rule.id" @click="remove(row)" />
          </span>
        </template>
        <template #empty>{{ $t("hosts.actionsEmpty") }}</template>
      </STable>
    </AppPanel>

    <p v-if="pinned.length" class="muted small">
      {{ $t("hosts.actionsPinned") }}
      <span v-for="rule in pinned" :key="rule.id" class="pinned-name mono">{{ rule.name }}</span>
    </p>

    <SDialog v-model="pickerOpen" :title="$t('hosts.actionsAvailable')" size="lg">
      <p v-if="!available.length" class="muted">{{ $t("hosts.actionsPickerEmpty") }}</p>
      <div v-else class="pick-list">
        <div v-for="rule in available" :key="rule.id" class="pick-row">
          <div class="cell-rule">
            <RuleName :rule="rule" />
            <STag v-if="inertRule(rule)" size="sm" variant="warning" :title="$t('actions.needsInspectionInert')">
              {{ $t("actions.needsInspection") }}
            </STag>
            <STag v-else size="sm" :title="modeHelp(rule)">
              {{ modeLabel(rule) }}
            </STag>
          </div>
          <RuleAction :rule="rule" />
          <SButton size="mini" icon="mdi-plus" :loading="busy === rule.id" :label="$t('hosts.actionsAdd')" @click="add(rule)" />
        </div>
      </div>
    </SDialog>

    <SDialog v-model="editorOpen" :title="$t('hosts.actionsConfigure')" size="md">
      <HostActionEditor
        v-if="editing"
        :host-id="hostId"
        :rule="editing.rule"
        :binding="editing.binding"
        @saved="onSaved"
        @close="editing = null"
      />
    </SDialog>
  </div>
</template>

<style scoped>
.host-actions { display: grid; gap: 14px; }
.block-alert { margin: 0; }
.ban-policy { margin: 0; }
.muted { color: var(--s-text-secondary); }
.small { font-size: 12px; }
.mono { font-family: var(--s-font-mono, ui-monospace, monospace); }
.when { font-size: 12px; color: var(--s-text-secondary); }
.row-actions { display: inline-flex; gap: 4px; justify-content: flex-end; }
.cell-rule { display: grid; gap: 4px; justify-items: start; min-width: 0; }
.pinned-name { margin-left: 6px; padding: 1px 6px; border: 1px solid var(--s-border); border-radius: 6px; font-size: 11px; }
.pick-list { display: grid; gap: 8px; }
.pick-row { display: grid; grid-template-columns: minmax(0, 1fr) 180px auto; align-items: center; gap: 10px; padding: 8px 0; border-bottom: 1px solid var(--s-border); }
.pick-row:last-child { border-bottom: 0; }
</style>
