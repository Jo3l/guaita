<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
import type { HistoryEntry, HistoryMeta, HostConfig } from "~/types/hosts";
import { diffLines, diffSummary } from "~/utils/diff";

const props = defineProps<{ hostId: string; hostname: string }>();
const emit = defineEmits<{ restored: [] }>();

const { t, locale } = useI18n();

const entries = ref<HistoryMeta[]>([]);
const entry = ref<HistoryEntry | null>(null);
const prev = ref<HistoryEntry | null>(null);
const loading = ref(true);
const loadingVersion = ref(false);
const restoring = ref(false);
const error = ref<string | null>(null);
const comparePrev = ref(true);

function message(err: unknown) {
  return err instanceof Error ? err.message : String(err);
}

function when(ms: number) {
  return new Date(ms).toLocaleString(locale.value, { dateStyle: "short", timeStyle: "short" });
}

function targets(host: HostConfig) {
  if (host.response !== "proxy") return responseText(host);
  const list = host.upstreams?.length ? host.upstreams : host.upstream ? [{ url: host.upstream, weight: 1, backup: false }] : [];
  return list
    .map((u) => `${u.url}${u.weight > 1 ? ` ×${u.weight}` : ""}${u.backup ? ` (${t("hosts.backupTag")})` : ""}`)
    .join(", ");
}

function responseText(host: HostConfig) {
  if (host.response === "redirect") return `${host.redirect_code} → ${host.redirect_to}`;
  if (host.response === "not_found") return t("hosts.responseNotFound");
  if (host.response === "no_response") return t("hosts.responseNoResponse");
  if (host.response === "html") return t("hosts.responseHtml");
  return t("hosts.responseProxy");
}

async function showVersion(version: number) {
  loadingVersion.value = true;
  try {
    entry.value = await apiJson<HistoryEntry>(`/admin/api/hosts/${props.hostId}/history/${version}`);
    prev.value =
      comparePrev.value && version > 1
        ? await apiJson<HistoryEntry>(`/admin/api/hosts/${props.hostId}/history/${version - 1}`)
        : null;
    error.value = null;
  } catch (err) {
    error.value = message(err);
  } finally {
    loadingVersion.value = false;
  }
}

async function load() {
  loading.value = true;
  error.value = null;
  entry.value = null;
  prev.value = null;
  try {
    const data = await apiJson<{ entries: HistoryMeta[] }>(`/admin/api/hosts/${props.hostId}/history`);
    entries.value = data.entries;
    if (data.entries.length) await showVersion(data.entries[0].version);
  } catch (err) {
    error.value = message(err);
  } finally {
    loading.value = false;
  }
}

async function toggleCompare() {
  if (entry.value) await showVersion(entry.value.version);
}

async function restore(version: number) {
  restoring.value = true;
  error.value = null;
  try {
    await apiJson(`/admin/api/hosts/${props.hostId}/rollback/${version}`, { method: "POST" });
    emit("restored");
    await load();
  } catch (err) {
    error.value = message(err);
  } finally {
    restoring.value = false;
  }
}

const fieldChanges = computed(() => {
  const before = prev.value?.host;
  const after = entry.value?.host;
  if (!before || !after) return [];
  const si = (value: boolean) => (value ? t("common.yes") : t("common.no"));
  const rows = [
    { label: t("hosts.field_hostname"), from: before.hostname, to: after.hostname },
    { label: t("hosts.field_alias"), from: before.aliases.join(", "), to: after.aliases.join(", ") },
    { label: t("hosts.field_response"), from: responseText(before), to: responseText(after) },
    { label: t("hosts.field_targets"), from: targets(before), to: targets(after) },
    { label: t("hosts.field_balance"), from: before.balance ?? "round_robin", to: after.balance ?? "round_robin" },
    { label: t("hosts.field_inspect"), from: si(before.inspect), to: si(after.inspect) },
    { label: t("hosts.field_grpc"), from: si(before.grpc), to: si(after.grpc) },
    { label: t("hosts.field_https"), from: si(before.tls), to: si(after.tls) },
    { label: t("hosts.field_acme"), from: si(before.acme ?? false), to: si(after.acme ?? false) },
    { label: t("hosts.field_active"), from: si(before.enabled), to: si(after.enabled) },
  ];
  return rows.filter((row) => row.from !== row.to);
});

const snippetDiff = computed(() => {
  const before = prev.value?.host.snippet ?? "";
  const after = entry.value?.host.snippet ?? "";
  if (!prev.value || before === after) return null;
  return diffLines(before, after);
});

const snippetSummary = computed(() => (snippetDiff.value ? diffSummary(snippetDiff.value) : null));

onMounted(load);
watch(
  () => props.hostId,
  () => void load(),
);
</script>

<template>
  <AppPanel :title="$t('hosts.historyTitle', { name: hostname })" :subtitle="$t('hosts.historySubtitle')">
    <template #actions>
      <SButton
        v-if="entry"
        :label="$t('hosts.restore', { version: entry.version })"
        variant="primary"
        :loading="restoring"
        @click="restore(entry.version)"
      />
    </template>

    <p v-if="loading" class="muted small">{{ $t("common.loading") }}</p>
    <div v-else class="history">
      <div class="versions">
        <p v-if="!entries.length" class="muted small">{{ $t("hosts.historyEmpty") }}</p>
        <button
          v-for="item in entries"
          :key="item.version"
          type="button"
          class="version"
          :class="{ active: entry?.version === item.version }"
          @click="showVersion(item.version)"
        >
          <span class="v">v{{ item.version }}</span>
          <span class="meta">{{ when(item.created_ms) }}</span>
          <span class="meta">{{ item.action }}</span>
          <span v-if="item.author" class="meta mail">{{ item.author }}</span>
        </button>
      </div>
      <div class="detail">
        <SAlert v-if="error" variant="error">{{ error }}</SAlert>
        <template v-if="entry">
          <div class="detail-head">
            <span><b>{{ entry.host.hostname }}</b></span>
            <span class="muted small">v{{ entry.version }} · {{ when(entry.created_ms) }}</span>
          </div>
          <p class="muted small">
            {{ responseText(entry.host) }} · {{ targets(entry.host) || "—" }}
            <template v-if="entry.host.response === 'proxy' && entry.host.grpc"> · gRPC</template>
            <template v-if="!entry.host.enabled"> · {{ $t("hosts.disabled") }}</template>
          </p>
          <div class="detail-tools">
            <SCheckbox
              v-if="entry.version > 1"
              v-model="comparePrev"
              :label="$t('hosts.comparePrev')"
              @update:model-value="toggleCompare"
            />
            <span v-if="snippetSummary" class="muted small">
              {{ $t("hosts.diffSummary", { added: snippetSummary.added, removed: snippetSummary.removed }) }}
            </span>
            <span v-else-if="prev" class="muted small">{{ $t("hosts.snippetUnchanged") }}</span>
            <span v-if="loadingVersion" class="muted small">{{ $t("common.loading") }}</span>
          </div>
          <ul v-if="fieldChanges.length" class="changes">
            <li v-for="row in fieldChanges" :key="row.label">
              <b>{{ row.label }}</b>
              <span class="old">{{ row.from || "—" }}</span>
              <span class="arrow">→</span>
              <span class="new">{{ row.to || "—" }}</span>
            </li>
          </ul>
          <pre v-if="snippetDiff" class="diff"><span v-for="(line, i) in snippetDiff" :key="i" :class="`d-${line.kind}`">{{ (line.kind === "add" ? "+ " : line.kind === "del" ? "- " : "  ") + line.text }}</span></pre>
          <pre v-else class="pre">{{ entry.host.snippet || $t("hosts.noSnippet") }}</pre>
        </template>
        <p v-else class="muted small">{{ $t("hosts.pickVersion") }}</p>
      </div>
    </div>
  </AppPanel>
</template>

<style scoped>
.history { display: grid; grid-template-columns: 260px 1fr; gap: 16px; min-height: 300px; }
.versions { display: flex; flex-direction: column; gap: 4px; max-height: 460px; overflow: auto; }
.version {
  display: grid;
  grid-template-columns: 44px 1fr;
  gap: 2px 8px;
  text-align: left;
  padding: 8px 10px;
  border: 1px solid var(--s-border);
  border-radius: 6px;
  background: transparent;
  color: var(--s-text);
  font: inherit;
  cursor: pointer;
}
.version:hover { background: var(--s-bg-hover); }
.version.active { border-color: var(--s-primary); background: var(--s-bg-hover); }
.version .v { font-weight: 600; font-size: 12px; }
.version .meta { font-size: 11px; color: var(--s-text-secondary); }
.version .mail { grid-column: 2; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.detail { display: flex; flex-direction: column; gap: 8px; min-width: 0; }
.detail-head { display: flex; justify-content: space-between; gap: 8px; align-items: baseline; }
.detail-tools { display: flex; align-items: center; gap: 12px; margin: 4px 0 8px; flex-wrap: wrap; }
.changes { list-style: none; margin: 0 0 10px; padding: 0; display: grid; gap: 4px; font-size: 12px; }
.changes b { display: inline-block; min-width: 88px; font-weight: 600; }
.changes .old { color: var(--s-danger, #e05353); text-decoration: line-through; }
.changes .arrow { color: var(--s-text-secondary); margin: 0 6px; }
.changes .new { color: var(--s-success, #3fa66a); }
.diff { margin: 0; padding: 10px 12px; border: 1px solid var(--s-border); border-radius: 6px; background: var(--s-bg-input, var(--s-bg)); font-size: 12px; line-height: 1.5; overflow: auto; max-height: 40vh; }
.diff span { display: block; white-space: pre; }
.diff .d-add { background: rgba(63, 166, 106, 0.15); color: var(--s-success, #3fa66a); }
.diff .d-del { background: rgba(224, 83, 83, 0.15); color: var(--s-danger, #e05353); }
.diff .d-same { color: var(--s-text-secondary); }
.pre {
  margin: 0;
  padding: 10px 12px;
  border-radius: 6px;
  background: var(--s-bg-input, var(--s-bg));
  border: 1px solid var(--s-border);
  font-family: var(--s-font-mono, ui-monospace, monospace);
  font-size: 12px;
  line-height: 1.45;
  white-space: pre-wrap;
  overflow: auto;
  max-height: 320px;
}
.muted { color: var(--s-text-secondary); }
.small { font-size: 12px; }
@media (max-width: 900px) {
  .history { grid-template-columns: 1fr; }
  .versions { max-height: 220px; }
}
</style>
