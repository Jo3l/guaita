<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
type LogResponse = {
  file: string;
  path: string;
  enabled: boolean;
  lines: string[];
  total: number;
  truncated: boolean;
};

const { t } = useI18n();
const file = ref("access");
const lines = ref<string[]>([]);
const info = ref<LogResponse | null>(null);
const loading = ref(true);
const error = ref<string | null>(null);
const query = ref("");
const follow = ref(true);
const viewer = ref<HTMLElement | null>(null);

const fileOptions = computed(() => [
  { label: t("logs.fileAccess"), value: "access" },
  { label: t("logs.fileError"), value: "error" },
  { label: t("logs.fileStream"), value: "stream" },
]);

const visible = computed(() => {
  const needle = query.value.trim().toLowerCase();
  if (!needle) return lines.value;
  return lines.value.filter((line) => line.toLowerCase().includes(needle));
});

function level(line: string) {
  if (/\[(emerg|alert|crit|error)\]/.test(line)) return "error";
  if (/\[(warn|warning)\]/.test(line)) return "warn";
  return "";
}

function atBottom() {
  const el = viewer.value;
  if (!el) return true;
  return el.scrollHeight - el.scrollTop - el.clientHeight < 24;
}

function onScroll() {
  follow.value = atBottom();
}

async function load(quiet = false) {
  if (!quiet) loading.value = true;
  const keep = follow.value;
  try {
    const data = await apiJson<LogResponse>(`/admin/api/logs?file=${file.value}&lines=300`);
    lines.value = data.lines ?? [];
    info.value = data;
    error.value = null;
    if (keep) {
      await nextTick();
      if (viewer.value) viewer.value.scrollTop = viewer.value.scrollHeight;
    }
  } catch (err) {
    error.value = err instanceof Error ? err.message : String(err);
  } finally {
    loading.value = false;
  }
}

watch(file, () => {
  lines.value = [];
  follow.value = true;
  void load();
});

let timer: ReturnType<typeof setInterval> | null = null;

function startTimer() {
  timer = setInterval(() => {
    if (follow.value) void load(true);
  }, 5000);
}

onMounted(() => {
  // `/logs?file=stream` is where the Streams page sends the operator.
  const wanted = String(useRoute().query.file ?? "");
  if (["access", "error", "stream"].includes(wanted) && wanted !== file.value) {
    // The `file` watcher loads it; loading here as well would ask twice.
    file.value = wanted;
  } else {
    void load();
  }
  startTimer();
});

onBeforeUnmount(() => {
  if (timer) clearInterval(timer);
});
</script>

<template>
  <div class="page">
    <AppPageHeader :title="$t('logs.title')" :subtitle="$t('logs.subtitle')">
      <SButton :label="$t('common.refresh')" icon="mdi-refresh" @click="load()" />
    </AppPageHeader>

    <SAlert v-if="error" variant="error" closable class="block-alert">
      {{ $t("logs.loadError", { error }) }}
    </SAlert>

    <SAlert v-if="info && !info.enabled" variant="info" class="block-alert">
      {{ $t("logs.disabled") }}
    </SAlert>

    <AppPanel flush>
      <div class="toolbar">
        <SSelect
          :model-value="file"
          :options="fileOptions"
          @update:model-value="file = String($event)"
        />
        <SInput v-model="query" :placeholder="$t('logs.search')" />
        <label class="follow">
          <SSwitch v-model="follow" />
          <span>{{ $t("logs.follow") }}</span>
        </label>
      </div>

      <div ref="viewer" class="viewer" @scroll="onScroll">
        <p v-if="!loading && visible.length === 0" class="empty">{{ $t("logs.empty") }}</p>
        <pre v-else class="lines"><span
          v-for="(line, index) in visible"
          :key="`${index}-${line.slice(0, 24)}`"
          class="line"
          :class="level(line)"
        >{{ line }}</span></pre>
      </div>

      <div class="foot muted small">
        <span>{{ $t("logs.shown", { n: visible.length, total: info?.total ?? 0 }) }}</span>
        <span v-if="info?.truncated"> · {{ $t("logs.truncated") }}</span>
        <span v-if="info?.path" class="path" :title="info.path">{{ info.path }}</span>
      </div>
    </AppPanel>
  </div>
</template>

<style scoped>
.page { display: grid; gap: 16px; }
.block-alert { margin: 0; }
.toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
  padding: 12px 14px;
  border-bottom: 1px solid var(--s-border);
}
.toolbar :deep(.s-input-wrap) { flex: 1; min-width: 180px; }
.follow { display: inline-flex; align-items: center; gap: 8px; font-size: 13px; }
.viewer {
  height: min(58vh, 620px);
  overflow: auto;
  padding: 10px 14px;
  background: var(--s-bg);
  font-family: var(--s-font-mono, ui-monospace, monospace);
}
.lines { margin: 0; font-size: 12px; line-height: 1.55; white-space: pre-wrap; word-break: break-word; }
.line { display: block; }
.line.error { color: var(--s-danger, #e5484d); }
.line.warn { color: var(--s-warning, #f5a524); }
.empty { margin: 0; padding: 40px 0; text-align: center; color: var(--s-text-secondary); font-size: 13px; }
.foot { display: flex; gap: 4px; align-items: center; padding: 8px 14px; border-top: 1px solid var(--s-border); }
.muted { color: var(--s-text-secondary); }
.small { font-size: 12px; }
.path { margin-left: auto; max-width: 50%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
</style>
