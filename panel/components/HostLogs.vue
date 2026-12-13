<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
// One host's lines from nginx's logs. Error first: a host page is opened because something is
// wrong, and the access log is the long one.
type LogResponse = {
  file: string;
  path: string;
  host: string | null;
  enabled: boolean;
  lines: string[];
  total: number;
  truncated: boolean;
};

const props = defineProps<{ hostname: string }>();

const { t } = useI18n();
const file = ref("error");
const lines = ref<string[]>([]);
const info = ref<LogResponse | null>(null);
const loading = ref(true);
const error = ref<string | null>(null);
const query = ref("");
const follow = ref(true);
const viewer = ref<HTMLElement | null>(null);

const fileOptions = computed(() => [
  { label: t("hostLogs.fileError"), value: "error" },
  { label: t("hostLogs.fileAccess"), value: "access" },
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
    const data = await apiJson<LogResponse>(
      `/admin/api/logs?file=${file.value}&lines=400&host=${encodeURIComponent(props.hostname)}`,
    );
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

watch(
  () => props.hostname,
  () => {
    lines.value = [];
    void load();
  },
);

let timer: ReturnType<typeof setInterval> | null = null;

onMounted(() => {
  void load();
  timer = setInterval(() => {
    if (follow.value) void load(true);
  }, 5000);
});

onBeforeUnmount(() => {
  if (timer) clearInterval(timer);
});
</script>

<template>
  <AppPanel flush>
    <div class="toolbar">
      <SSelect
        :model-value="file"
        :options="fileOptions"
        @update:model-value="file = String($event)"
      />
      <SInput v-model="query" :placeholder="$t('hostLogs.search')" />
      <label class="follow">
        <SSwitch v-model="follow" />
        <span>{{ $t("hostLogs.follow") }}</span>
      </label>
      <SButton :label="$t('common.refresh')" icon="mdi-refresh" size="sm" @click="load()" />
    </div>

    <SAlert v-if="error" variant="error" class="block-alert">
      {{ $t("hostLogs.loadError", { error }) }}
    </SAlert>
    <SAlert v-if="info && !info.enabled" variant="info" class="block-alert">
      {{ $t("hostLogs.disabled") }}
    </SAlert>

    <div ref="viewer" class="viewer" @scroll="onScroll">
      <p v-if="!loading && visible.length === 0" class="empty">{{ $t("hostLogs.empty") }}</p>
      <pre v-else class="lines"><span
        v-for="(line, index) in visible"
        :key="`${index}-${line.slice(0, 24)}`"
        class="line"
        :class="level(line)"
      >{{ line }}</span></pre>
    </div>

    <div class="foot muted small">
      <span>{{ $t("hostLogs.shown", { n: visible.length, total: info?.total ?? 0 }) }}</span>
      <span v-if="info?.truncated"> · {{ $t("hostLogs.truncated") }}</span>
      <NuxtLink to="/logs?file=error" class="path-link">{{ $t("hostLogs.wholeServer") }}</NuxtLink>
    </div>
  </AppPanel>
</template>

<style scoped>
.block-alert { margin: 0 12px 10px; }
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
  height: min(52vh, 560px);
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
.foot { display: flex; gap: 8px; align-items: center; padding: 8px 14px; border-top: 1px solid var(--s-border); }
.muted { color: var(--s-text-secondary); }
.small { font-size: 12px; }
.path-link { margin-left: auto; color: var(--s-accent); text-decoration: none; }
.path-link:hover { text-decoration: underline; }
</style>
