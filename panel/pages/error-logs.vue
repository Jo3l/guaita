<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
// Error logs: nginx's error log parsed into structured lines and grouped into problems by a
// masked signature. Both views share one filter bar so the same slice can be read two ways.
import type {
  ErrorEntry,
  ErrorLines,
  ErrorProblem,
  ErrorProblems,
  MutedList,
  NamedCount,
} from "~/types/monitoring";

const { t } = useI18n();

const tab = ref("problems");
const filters = reactive({
  level: "",
  host: "",
  ip: "",
  search: "",
  includeMuted: false,
});
const problemFilter = ref<{ signature: string; level: string; sample: string } | null>(null);
const problemSort = ref("last");
const problems = ref<ErrorProblem[]>([]);
const problemsTotal = ref(0);
const problemsPage = ref(1);
const problemsLoading = ref(true);
const lines = ref<ErrorEntry[]>([]);
const linesTotal = ref(0);
const linesPage = ref(1);
const linesLoading = ref(true);
const hostChoices = ref<string[]>([]);
const levelCounts = ref<NamedCount[]>([]);
const enabled = ref(true);
const error = ref<string | null>(null);
const mutedCount = ref(0);
const inspectorOpen = ref(false);
const inspectorIp = ref("");
const detailOpen = ref(false);
const selectedLine = ref<ErrorEntry | null>(null);
const pageSize = 50;
let debounce: ReturnType<typeof setTimeout> | null = null;

const panes = computed(() => [
  { name: "problems", label: t("errorLogs.problems") },
  { name: "lines", label: t("errorLogs.lines") },
]);

const levelNames = ["emerg", "alert", "crit", "error", "warn", "notice", "info", "debug"];
const levelOptions = computed(() => [
  { label: t("errorLogs.allLevels"), value: "" },
  ...levelNames.map((name) => {
    const count = levelCounts.value.find((item) => item.name === name)?.count;
    return { label: count ? `${name} (${count})` : name, value: name };
  }),
]);
const hostOptions = computed(() => [
  { label: t("errorLogs.allHosts"), value: "" },
  ...hostChoices.value.map((name) => ({ label: name, value: name })),
]);
const sortOptions = computed(() => [
  { label: t("errorLogs.sortLast"), value: "last" },
  { label: t("errorLogs.sortCount"), value: "count" },
  { label: t("errorLogs.sortFirst"), value: "first" },
]);

const problemColumns = computed(() => [
  { key: "level", label: t("errorLogs.colLevel"), width: 88 },
  { key: "signature", label: t("errorLogs.colProblem"), width: 360 },
  { key: "count", label: t("errorLogs.colCount"), width: 70 },
  { key: "last_ts", label: t("errorLogs.colLast"), width: 158 },
  { key: "first_ts", label: t("errorLogs.colFirst"), width: 158 },
  { key: "hosts", label: t("errorLogs.colHosts"), width: 150 },
  { key: "clients", label: t("errorLogs.colClients"), width: 100 },
]);

const lineColumns = computed(() => [
  { key: "ts", label: t("errorLogs.colTime"), width: 158 },
  { key: "level", label: t("errorLogs.colLevel"), width: 86 },
  { key: "message", label: t("errorLogs.colMessage"), width: 340 },
  { key: "client_ip", label: t("errorLogs.colIp"), width: 156 },
  { key: "host", label: t("errorLogs.colHost"), width: 140 },
  { key: "request", label: t("errorLogs.colRequest"), width: 220 },
]);

function buildQuery(extra: Record<string, string> = {}): URLSearchParams {
  const query = new URLSearchParams();
  query.set("level", problemFilter.value?.level || filters.level);
  if (filters.host) query.set("host", filters.host);
  if (filters.ip.trim()) query.set("ip", filters.ip.trim());
  if (filters.search.trim()) query.set("search", filters.search.trim());
  if (filters.includeMuted) query.set("include_muted", "1");
  if (problemFilter.value) query.set("signature", problemFilter.value.signature);
  for (const [key, value] of Object.entries(extra)) query.set(key, value);
  return query;
}

function acceptMeta(response: { levels: NamedCount[]; hosts: string[]; enabled: boolean }) {
  levelCounts.value = response.levels ?? [];
  hostChoices.value = response.hosts ?? [];
  enabled.value = response.enabled;
}

async function loadProblems() {
  problemsLoading.value = true;
  error.value = null;
  try {
    const query = buildQuery({
      sort: problemSort.value,
      order: "desc",
      page: String(problemsPage.value),
      page_size: String(pageSize),
    });
    query.delete("signature");
    query.set("level", filters.level);
    const response = await apiJson<ErrorProblems>(`/admin/api/error-logs/problems?${query.toString()}`);
    problems.value = response.problems ?? [];
    problemsTotal.value = response.total;
    acceptMeta(response);
  } catch (err) {
    error.value = err instanceof Error ? err.message : String(err);
  } finally {
    problemsLoading.value = false;
  }
}

async function loadLines() {
  linesLoading.value = true;
  error.value = null;
  try {
    const query = buildQuery({
      order: "desc",
      page: String(linesPage.value),
      page_size: String(pageSize),
    });
    const response = await apiJson<ErrorLines>(`/admin/api/error-logs?${query.toString()}`);
    lines.value = response.entries ?? [];
    linesTotal.value = response.total;
    acceptMeta(response);
  } catch (err) {
    error.value = err instanceof Error ? err.message : String(err);
  } finally {
    linesLoading.value = false;
  }
}

function loadActive() {
  if (tab.value === "problems") void loadProblems();
  else void loadLines();
}

function scheduleReload() {
  if (debounce) clearTimeout(debounce);
  debounce = setTimeout(() => {
    problemsPage.value = 1;
    linesPage.value = 1;
    loadActive();
  }, 250);
}

watch(filters, () => scheduleReload(), { deep: true });
watch(tab, () => loadActive());
watch(problemSort, () => {
  problemsPage.value = 1;
  void loadProblems();
});
watch(problemsPage, () => {
  if (tab.value === "problems") void loadProblems();
});
watch(linesPage, () => {
  if (tab.value === "lines") void loadLines();
});

function setTab(value: string | number) {
  tab.value = String(value);
}

function openProblem(row: ErrorProblem) {
  problemFilter.value = { signature: row.signature, level: row.level, sample: row.sample };
  linesPage.value = 1;
  tab.value = "lines";
  void loadLines();
}

function clearProblem() {
  problemFilter.value = null;
  linesPage.value = 1;
  void loadLines();
}

function openIp(ip: string) {
  inspectorIp.value = ip;
  inspectorOpen.value = true;
}

function openLine(row: ErrorEntry) {
  selectedLine.value = row;
  detailOpen.value = true;
}

function clearFilters() {
  filters.level = "";
  filters.host = "";
  filters.ip = "";
  filters.search = "";
  filters.includeMuted = false;
  problemFilter.value = null;
}

function refresh() {
  if (tab.value === "problems") void loadProblems();
  else void loadLines();
}

async function loadMuted() {
  try {
    const muted = await apiJson<MutedList>("/admin/api/muted");
    mutedCount.value = muted.entries?.length ?? 0;
  } catch {
    mutedCount.value = 0;
  }
}

function when(ts: number): string {
  if (!ts) return "—";
  return new Date(ts * 1000).toLocaleString();
}

function tone(level: string): "danger" | "warning" | "info" | "default" {
  if (["emerg", "alert", "crit", "error"].includes(level)) return "danger";
  if (level === "warn") return "warning";
  if (["notice", "info"].includes(level)) return "info";
  return "default";
}

function requestText(line: ErrorEntry): string {
  if (!line.method && !line.url) return "—";
  return `${line.method ?? ""} ${line.url ?? ""} ${line.http_version ?? ""}`.trim();
}

function lineHost(line: ErrorEntry): string {
  return line.server_name || line.host || "—";
}

onMounted(() => {
  void loadProblems();
  void loadMuted();
});
</script>

<template>
  <div class="page">
    <AppPageHeader :title="$t('errorLogs.title')" :subtitle="$t('errorLogs.subtitle')">
      <SButton :label="$t('common.refresh')" icon="mdi-refresh" @click="refresh" />
    </AppPageHeader>

    <SAlert v-if="error" variant="error" closable>{{ $t("errorLogs.error", { error }) }}</SAlert>
    <SAlert v-if="!enabled" variant="warning">{{ $t("errorLogs.disabled") }}</SAlert>

    <AppPanel flush>
      <div class="toolbar">
        <STabs :model-value="tab" :panes="panes" @update:model-value="setTab" />
        <div class="filters">
          <SSelect v-model="filters.level" class="filter-level" :options="levelOptions" :disabled="Boolean(problemFilter)" />
          <SSelect v-model="filters.host" class="filter-host" :options="hostOptions" />
          <SInput v-model="filters.ip" class="filter-short" :placeholder="$t('errorLogs.ipPlaceholder')" />
          <SInput v-model="filters.search" class="filter-search" :placeholder="$t('errorLogs.searchPlaceholder')" />
          <label v-if="mutedCount > 0" class="switch">
            <SSwitch v-model="filters.includeMuted" />
            <span>{{ $t("errorLogs.includeMuted") }} ({{ mutedCount }})</span>
          </label>
          <NuxtLink v-if="mutedCount > 0" to="/settings?tab=muted" class="muted-link">{{ $t("errorLogs.mutedLink") }}</NuxtLink>
          <SSelect v-if="tab === 'problems'" v-model="problemSort" class="filter-sort" :options="sortOptions" />
          <SButton v-if="tab === 'lines' || problemFilter" size="sm" icon="mdi-filter-remove-outline" :label="$t('errorLogs.clear')" @click="clearFilters" />
        </div>
      </div>

      <div v-if="problemFilter && tab === 'lines'" class="problem-chip">
        <span>{{ $t("errorLogs.filteredByProblem", { signature: problemFilter.signature }) }}</span>
        <SButton size="sm" icon="mdi-close" :label="$t('errorLogs.clearProblem')" @click="clearProblem" />
      </div>

      <template v-if="tab === 'problems'">
        <STable :data="problems" :columns="problemColumns" row-key="key" :loading="problemsLoading" :max-height="620" @row-click="openProblem">
          <template #cell-level="{ row }"><STag size="sm" :variant="tone(row.level)">{{ row.level }}</STag></template>
          <template #cell-signature="{ row }">
            <span class="mono ellipsis" :title="row.sample || row.signature">{{ row.signature }}</span>
          </template>
          <template #cell-count="{ row }"><span class="count">{{ row.count }}</span></template>
          <template #cell-last_ts="{ row }"><span class="mono muted">{{ when(row.last_ts) }}</span></template>
          <template #cell-first_ts="{ row }"><span class="mono muted">{{ when(row.first_ts) }}</span></template>
          <template #cell-hosts="{ row }"><span class="ellipsis" :title="row.hosts.map((h: { name: string }) => h.name).join(', ')">{{ row.hosts.map((h: { name: string }) => h.name).join(", ") || "—" }}</span></template>
          <template #cell-clients="{ row }"><span class="muted small">{{ $t("errorLogs.uniqueClients", { n: row.unique_clients }) }}</span></template>
          <template #empty><span class="muted">{{ $t("errorLogs.emptyProblems") }}</span></template>
        </STable>
        <PanelPager :page="problemsPage" :page-size="pageSize" :total="problemsTotal" @update:page="problemsPage = $event" />
      </template>

      <template v-else>
        <STable :data="lines" :columns="lineColumns" row-key="id" :loading="linesLoading" :max-height="620" @row-click="openLine">
          <template #cell-ts="{ row }"><span class="mono muted">{{ when(row.ts) }}</span></template>
          <template #cell-level="{ row }"><STag size="sm" :variant="tone(row.level)">{{ row.level }}</STag></template>
          <template #cell-message="{ row }"><span class="ellipsis" :title="row.message">{{ row.message }}</span></template>
          <template #cell-client_ip="{ row }">
            <span v-if="row.client_ip" class="ip-cell" @click.stop="openIp(row.client_ip)"><IpDetails :ip="row.client_ip" /></span>
            <span v-else class="muted">—</span>
          </template>
          <template #cell-host="{ row }"><span class="ellipsis" :title="lineHost(row)">{{ lineHost(row) }}</span></template>
          <template #cell-request="{ row }"><span class="mono ellipsis" :title="requestText(row)">{{ requestText(row) }}</span></template>
          <template #empty><span class="muted">{{ $t("errorLogs.emptyLines") }}</span></template>
        </STable>
        <PanelPager :page="linesPage" :page-size="pageSize" :total="linesTotal" @update:page="linesPage = $event" />
      </template>
    </AppPanel>

    <SDialog v-model="detailOpen" :title="$t('errorLogs.detailTitle')" size="lg">
      <div v-if="selectedLine" class="detail-wrap">
        <p class="mono message">{{ selectedLine.message }}</p>
        <dl class="detail">
          <div><dt>{{ $t("errorLogs.detailTime") }}</dt><dd class="mono">{{ when(selectedLine.ts) }}</dd></div>
          <div><dt>{{ $t("errorLogs.detailLevel") }}</dt><dd><STag size="sm" :variant="tone(selectedLine.level)">{{ selectedLine.level }}</STag></dd></div>
          <div v-if="selectedLine.client_ip"><dt>{{ $t("errorLogs.detailClient") }}</dt><dd><span class="ip-cell" @click="openIp(selectedLine.client_ip)"><IpDetails :ip="selectedLine.client_ip" /></span></dd></div>
          <div v-if="selectedLine.server_name || selectedLine.host"><dt>{{ $t("errorLogs.detailServer") }}</dt><dd>{{ selectedLine.server_name || selectedLine.host }}</dd></div>
          <div v-if="selectedLine.host"><dt>{{ $t("errorLogs.detailHost") }}</dt><dd>{{ selectedLine.host }}</dd></div>
          <div v-if="selectedLine.method || selectedLine.url"><dt>{{ $t("errorLogs.detailRequest") }}</dt><dd class="mono break">{{ requestText(selectedLine) }}</dd></div>
          <div v-if="selectedLine.upstream"><dt>{{ $t("errorLogs.detailUpstream") }}</dt><dd class="mono break">{{ selectedLine.upstream }}</dd></div>
          <div v-if="selectedLine.referrer"><dt>{{ $t("errorLogs.detailReferer") }}</dt><dd class="break">{{ selectedLine.referrer }}</dd></div>
          <div v-if="selectedLine.connection"><dt>{{ $t("errorLogs.detailConnection") }}</dt><dd class="mono">{{ selectedLine.connection }}</dd></div>
          <div><dt>{{ $t("errorLogs.detailRaw") }}</dt><dd class="mono break small">{{ selectedLine.raw }}</dd></div>
        </dl>
      </div>
      <template #footer>
        <SButton v-if="selectedLine?.client_ip" :label="$t('errorLogs.inspectIp')" icon="mdi-account-search-outline" @click="detailOpen = false; openIp(selectedLine.client_ip)" />
        <SButton :label="$t('common.close')" @click="detailOpen = false" />
      </template>
    </SDialog>

    <IpInspector v-model="inspectorOpen" :ip="inspectorIp" @changed="refresh" />
  </div>
</template>

<style scoped>
.page { display: grid; gap: 16px; }
.toolbar { display: grid; gap: 10px; padding: 10px 14px 12px; border-bottom: 1px solid var(--s-border); }
.filters { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.filter-level { width: 140px; }
.filter-host { width: 160px; }
.filter-short { width: 145px; }
.filter-search { flex: 1; min-width: 190px; }
.filter-sort { width: 130px; }
.switch { display: inline-flex; align-items: center; gap: 7px; font-size: 12px; white-space: nowrap; }
.muted-link { font-size: 12px; color: var(--s-text-secondary); text-decoration: underline; text-underline-offset: 2px; }
.muted-link:hover { color: var(--s-text); }
.problem-chip { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; padding: 8px 14px; border-bottom: 1px solid var(--s-border); background: var(--s-bg-surface-alt); font-size: 12px; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
.muted { color: var(--s-text-secondary); }
.small { font-size: 12px; }
.ellipsis { display: block; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.count { font-weight: 600; font-variant-numeric: tabular-nums; }
.ip-cell { cursor: pointer; }
.detail-wrap { display: grid; gap: 12px; }
.message { margin: 0; padding: 10px 12px; border: 1px solid var(--s-border); border-radius: 10px; background: var(--s-bg-surface-alt); white-space: pre-wrap; word-break: break-word; }
.detail { display: grid; gap: 8px; margin: 0; font-size: 13px; }
.detail div { display: grid; grid-template-columns: 130px minmax(0, 1fr); gap: 10px; align-items: start; }
.detail dt { color: var(--s-text-muted); font-size: 12px; padding-top: 2px; }
.detail dd { margin: 0; overflow-wrap: anywhere; }
.break { word-break: break-word; }
</style>
