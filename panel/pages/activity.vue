<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
type AuditEntry = {
  at_ms: number;
  user: string | null;
  action: string;
  target: string;
  detail: string;
  ip: string;
};

const { t } = useI18n();
const entries = ref<AuditEntry[]>([]);
const loading = ref(true);
const error = ref<string | null>(null);
const query = ref("");

const columns = computed(() => [
  { key: "at", label: t("activity.colTime"), width: 170 },
  { key: "user", label: t("activity.colUser"), width: "18%" },
  { key: "action", label: t("activity.colAction"), width: 130 },
  { key: "target", label: t("activity.colTarget"), width: "34%" },
  { key: "ip", label: t("activity.colIp"), width: 150 },
]);

const visible = computed(() => {
  const needle = query.value.trim().toLowerCase();
  if (!needle) return entries.value;
  return entries.value.filter((entry) =>
    `${entry.action} ${entry.target} ${entry.detail} ${entry.user ?? ""}`
      .toLowerCase()
      .includes(needle),
  );
});

function when(ms: number) {
  return new Date(ms).toLocaleString();
}

function tone(action: string): "danger" | "info" | "default" | "success" {
  if (action.startsWith("login.failed")) return "danger";
  if (action.startsWith("login") || action === "setup") return "info";
  if (action === "logout") return "default";
  return "success";
}

function label(action: string) {
  const key = `activity.action.${action.replace(".", "_")}`;
  const text = t(key);
  return text === key ? action : text;
}

async function load() {
  loading.value = true;
  error.value = null;
  try {
    const data = await apiJson<{ entries: AuditEntry[] }>("/admin/api/audit?limit=300");
    entries.value = data.entries ?? [];
  } catch (err) {
    error.value = err instanceof Error ? err.message : String(err);
  } finally {
    loading.value = false;
  }
}

onMounted(load);
</script>

<template>
  <div class="page">
    <AppPageHeader :title="$t('activity.title')" :subtitle="$t('activity.subtitle')">
      <SButton :label="$t('common.refresh')" icon="mdi-refresh" @click="load" />
    </AppPageHeader>

    <SAlert v-if="error" variant="error" closable class="block-alert">
      {{ $t("activity.loadError", { error }) }}
    </SAlert>

    <div class="toolbar">
      <SInput v-model="query" :placeholder="$t('activity.filter')" />
    </div>

    <AppPanel flush>
      <STable :data="visible" :columns="columns" row-key="at_ms" :loading="loading">
        <template #cell-at="{ row }"><span class="mono">{{ when(row.at_ms) }}</span></template>
        <template #cell-user="{ row }">
          <span class="mono">{{ row.user ?? $t("activity.system") }}</span>
        </template>
        <template #cell-action="{ row }">
          <STag size="sm" :variant="tone(row.action)">{{ label(row.action) }}</STag>
        </template>
        <template #cell-target="{ row }">
          <span class="target">{{ row.target }}</span>
          <span v-if="row.detail && !row.detail.includes(row.target)" class="muted small"> · {{ row.detail }}</span>
        </template>
        <template #cell-ip="{ row }">
          <IpDetails v-if="row.ip" class="mono muted" :ip="row.ip" />
          <span v-else class="mono muted">—</span>
        </template>
        <template #empty><span class="muted">{{ $t("activity.empty") }}</span></template>
      </STable>
    </AppPanel>
  </div>
</template>

<style scoped>
.page { display: grid; gap: 16px; }
.block-alert { margin: 0; }
.toolbar { display: flex; justify-content: flex-end; }
.toolbar :deep(.s-input-wrap) { max-width: 280px; }
.mono { font-family: var(--s-font-mono, ui-monospace, monospace); font-size: 12px; }
.muted { color: var(--s-text-secondary); }
.small { font-size: 12px; }
.target { font-weight: 550; }
</style>
