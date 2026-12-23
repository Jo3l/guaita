<!-- SPDX-License-Identifier: GPL-3.0-only -->
<template>
  <div class="headers">
    <div class="head">
      <div>
        <h3>{{ $t("hosts.headersTitle") }}</h3>
        <p class="muted small">{{ $t("hosts.headersSubtitle") }}</p>
      </div>
      <SButton size="sm" icon="mdi-plus" :label="$t('hosts.headerAdd')" @click="open(null)" />
    </div>

    <STable :data="headers" :columns="columns">
      <template #cell-name="{ row }"><span class="mono">{{ row.name }}</span></template>
      <template #cell-value="{ row }"><span class="mono value">{{ row.value }}</span></template>
      <template #cell-target="{ row }">
        <STag :variant="row.response ? 'info' : 'success'" size="sm">
          {{ row.response ? $t("hosts.headerResponse") : $t("hosts.headerRequest") }}
        </STag>
      </template>
      <template #cell-row-actions="{ row, index }">
        <span class="row-actions">
          <SButton size="mini" icon="mdi-pencil" :title="$t('common.edit')" @click="open(index)" />
          <SButton
            size="mini"
            icon="mdi-delete-outline"
            variant="danger"
            :title="$t('common.delete')"
            @click="remove(index)"
          />
        </span>
      </template>
      <template #empty>{{ $t("hosts.headersEmpty") }}</template>
    </STable>

    <SDialog v-model="dialogOpen" :title="editing === null ? $t('hosts.headerAdd') : $t('common.edit')">
      <form class="form" @submit.prevent="apply">
        <SFormItem :label="$t('hosts.headerName')">
          <SInput v-model="draft.name" placeholder="X-Api-Key" />
        </SFormItem>
        <SFormItem :label="$t('hosts.headerValue')">
          <SInput v-model="draft.value" placeholder="$host" />
        </SFormItem>
        <SFormItem :label="$t('hosts.headerTarget')">
          <SSelect :model-value="draft.response ? 'response' : 'request'" :options="targetOptions" @update:model-value="draft.response = $event === 'response'" />
        </SFormItem>
        <p class="muted small">{{ $t("hosts.headerHelp") }}</p>
        <SAlert v-if="error" variant="error">{{ error }}</SAlert>
        <div class="footer">
          <SButton :label="$t('common.cancel')" @click="dialogOpen = false" />
          <SButton :label="$t('common.save')" variant="primary" native-type="submit" />
        </div>
      </form>
    </SDialog>
  </div>
</template>

<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
import type { HostHeader } from "~/types/hosts";

const { t } = useI18n();
const props = defineProps<{ modelValue: HostHeader[] }>();
const emit = defineEmits<{ "update:modelValue": [HostHeader[]] }>();

const headers = computed(() => props.modelValue ?? []);
const dialogOpen = ref(false);
const editing = ref<number | null>(null);
const draft = ref<HostHeader>({ name: "", value: "", response: false });
const error = ref<string | null>(null);

const columns = computed(() => [
  { key: "name", label: t("hosts.headerName"), width: "28%" },
  { key: "value", label: t("hosts.headerValue"), width: "40%" },
  { key: "target", label: t("hosts.headerTarget"), width: 110 },
  { key: "row-actions", label: "", width: 78, align: "right" as const },
]);

const targetOptions = computed(() => [
  { label: t("hosts.headerRequest"), value: "request" },
  { label: t("hosts.headerResponse"), value: "response" },
]);

function open(index: number | null) {
  editing.value = index;
  draft.value =
    index === null
      ? { name: "", value: "", response: false }
      : { ...(headers.value[index] as HostHeader) };
  error.value = null;
  dialogOpen.value = true;
}

function apply() {
  const name = draft.value.name.trim();
  const value = draft.value.value.trim();
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(name)) {
    error.value = t("hosts.headerErrName");
    return;
  }
  if (/[\r\n"\\]/.test(value)) {
    error.value = t("hosts.headerErrValue");
    return;
  }
  const next = [...headers.value];
  const entry: HostHeader = { name, value, response: draft.value.response };
  if (editing.value === null) next.push(entry);
  else next[editing.value] = entry;
  emit("update:modelValue", next);
  dialogOpen.value = false;
}

function remove(index: number) {
  emit(
    "update:modelValue",
    headers.value.filter((_, current) => current !== index),
  );
}
</script>

<style scoped>
.headers {
  display: grid;
  gap: 10px;
  padding: 16px;
  border: 1px solid var(--s-border);
  border-radius: var(--s-radius);
  background: var(--s-bg-surface);
}
.head { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; }
h3 { margin: 0; font-size: 14px; }
.muted { color: var(--s-text-secondary); }
.small { font-size: 12px; margin: 2px 0 0; }
.mono { font-family: var(--s-font-mono, ui-monospace, monospace); font-size: 12px; }
.value { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; display: inline-block; max-width: 100%; }
.row-actions { display: inline-flex; gap: 4px; justify-content: flex-end; }
.form { display: grid; gap: 10px; }
.footer { display: flex; justify-content: flex-end; gap: 8px; margin-top: 4px; }
</style>
