<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
// Access logs: the bounded ring of complete requests the core keeps from the traffic log,
// with server-side filters, paging and a live tail. It works for every host, including those
// where inspection is off, because nginx writes the same line either way.
import type { MutedList, RequestsPage, TrafficRequest } from "~/types/monitoring";
import { formatBytes } from "~/utils/bytes";
import { flagFromCode } from "~/composables/useGeo";

const { t } = useI18n();

const filters = reactive({
  host: "",
  ip: "",
  status: "",
  method: "",
  country: "",
  city: "",
  asn: "",
  origin: "",
  search: "",
  sort: "ts",
  order: "desc",
  includeMuted: false,
});

const route = useRoute();
// Deep links from the IP inspector, the map and the traffic flow seed the filters.
for (const key of ["host", "ip", "status", "method", "country", "city", "asn", "search"] as const) {
  const raw = route.query[key];
  if (typeof raw === "string" && raw.trim()) {
    const value = key === "asn" ? raw.trim().replace(/^AS/i, "") : raw.trim();
    if (key === "host" || key === "method" || key === "country") filters[key] = value;
    else (filters as Record<string, unknown>)[key] = value;
  }
}
if (route.query.asn_class === "hosting" || route.query.asn_class === "other") {
  filters.origin = route.query.asn_class;
}

const page = ref(1);
const pageSize = 50;
const loading = ref(true);
const error = ref<string | null>(null);
const data = ref<RequestsPage | null>(null);
const live = ref(false);
const paused = ref(false);
const liveEntries = ref<TrafficRequest[]>([]);
const latestId = ref(0);
const mutedCount = ref(0);
const inspectorOpen = ref(false);
const inspectorIp = ref("");
const detailOpen = ref(false);
const selected = ref<TrafficRequest | null>(null);
let timer: ReturnType<typeof setTimeout> | null = null;
let debounce: ReturnType<typeof setTimeout> | null = null;

const hostOptions = computed(() => [
  { label: t("accessLogs.allHosts"), value: "" },
  ...(data.value?.hosts ?? []).map((name) => ({ label: name === "*" ? t("monitor.otherHosts") : name, value: name })),
]);
const methodOptions = computed(() => [
  { label: t("accessLogs.allMethods"), value: "" },
  ...["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].map((name) => ({ label: name, value: name })),
]);
const originOptions = computed(() => [
  { label: t("accessLogs.allOrigins"), value: "" },
  { label: t("accessLogs.originHosting"), value: "hosting" },
  { label: t("accessLogs.originOther"), value: "other" },
]);
const countryOptions = computed(() => [
  { label: t("accessLogs.allCountries"), value: "" },
  ...(data.value?.countries ?? []).map((code) => ({
    label: `${flagFromCode(code)} ${code}`,
    value: code,
  })),
]);
const sortOptions = computed(() => [
  { label: t("accessLogs.sortNewest"), value: "ts:desc" },
  { label: t("accessLogs.sortOldest"), value: "ts:asc" },
  { label: t("accessLogs.sortSlowest"), value: "rt:desc" },
  { label: t("accessLogs.sortLargest"), value: "bytes:desc" },
  { label: t("accessLogs.sortStatus"), value: "status:desc" },
]);
const sortValue = computed(() => `${filters.sort}:${filters.order}`);

const rows = computed<TrafficRequest[]>(() => (live.value ? liveEntries.value : (data.value?.entries ?? [])));
const total = computed(() => data.value?.total ?? 0);

const columns = computed(() => [
  { key: "time", label: t("accessLogs.colTime"), width: 158 },
  { key: "host", label: t("accessLogs.colHost"), width: 140 },
  { key: "ip", label: t("accessLogs.colIp"), width: 156 },
  { key: "geo", label: t("accessLogs.colGeo"), width: 150 },
  { key: "method", label: t("accessLogs.colMethod"), width: 70 },
  { key: "path", label: t("accessLogs.colPath"), width: 330 },
  { key: "status", label: t("accessLogs.colStatus"), width: 76 },
  { key: "bytes", label: t("accessLogs.colBytes"), width: 90 },
  { key: "rt_ms", label: t("accessLogs.colTimeTaken"), width: 78 },
  { key: "upstream_status", label: t("accessLogs.colUpstream"), width: 86 },
]);

function buildQuery(extra: Record<string, string> = {}): string {
  const query = new URLSearchParams();
  if (filters.host) query.set("host", filters.host);
  if (filters.ip.trim()) query.set("ip", filters.ip.trim());
  if (filters.status.trim()) query.set("status", filters.status.trim());
  if (filters.method) query.set("method", filters.method);
  if (filters.country) query.set("country", filters.country);
  if (filters.city.trim()) query.set("city", filters.city.trim());
  if (filters.asn.trim()) query.set("asn", filters.asn.trim());
  if (filters.origin) query.set("asn_class", filters.origin);
  if (filters.search.trim()) query.set("search", filters.search.trim());
  if (filters.includeMuted) query.set("include_muted", "1");
  query.set("sort", filters.sort);
  query.set("order", filters.order);
  for (const [key, value] of Object.entries(extra)) query.set(key, value);
  return query.toString();
}

async function load(quiet = false) {
  if (!quiet) loading.value = true;
  error.value = null;
  try {
    const query = buildQuery({ page: String(page.value), page_size: String(pageSize) });
    const res = await apiJson<RequestsPage>(`/admin/api/stats/requests?${query}`);
    data.value = res;
    if (!live.value && res.page !== page.value) page.value = res.page;
  } catch (err) {
    error.value = err instanceof Error ? err.message : String(err);
  } finally {
    loading.value = false;
  }
}

async function seedLive() {
  loading.value = true;
  error.value = null;
  try {
    const query = buildQuery({ page: "1", page_size: "100" });
    const res = await apiJson<RequestsPage>(`/admin/api/stats/requests?${query}`);
    data.value = res;
    liveEntries.value = res.entries;
    latestId.value = res.latest_id;
  } catch (err) {
    error.value = err instanceof Error ? err.message : String(err);
  } finally {
    loading.value = false;
  }
}

let polling = false;

async function pollLive() {
  if (!live.value || paused.value || polling || document.visibilityState !== "visible") return;
  polling = true;
  try {
    const query = buildQuery({ after: String(latestId.value), page_size: "200" });
    const res = await apiJson<RequestsPage>(`/admin/api/stats/requests?${query}`);
    if (res.latest_id < latestId.value) {
      // The ring was reset or the core restarted: start the view over.
      await seedLive();
    } else {
      if (res.entries.length) {
        liveEntries.value = res.entries.slice().reverse().concat(liveEntries.value).slice(0, 500);
      }
      latestId.value = res.latest_id;
      error.value = null;
    }
  } catch (err) {
    error.value = err instanceof Error ? err.message : String(err);
  } finally {
    polling = false;
  }
}

function startTimer() {
  if (timer) clearInterval(timer);
  timer = setInterval(() => void pollLive(), 2000);
}

function stopTimer() {
  if (timer) clearInterval(timer);
  timer = null;
}

function scheduleReload() {
  if (debounce) clearTimeout(debounce);
  debounce = setTimeout(() => {
    page.value = 1;
    if (live.value) void seedLive();
    else void load();
  }, 250);
}

watch(
  filters,
  () => scheduleReload(),
  { deep: true },
);

watch(page, () => {
  if (!live.value) void load();
});

watch(live, (on) => {
  if (on) {
    paused.value = false;
    void seedLive();
    startTimer();
  } else {
    stopTimer();
    page.value = 1;
    void load();
  }
});

watch(paused, (value) => {
  if (!value && live.value) void pollLive();
});

function onVisible() {
  if (document.visibilityState === "visible") void pollLive();
}

function clearFilters() {
  filters.host = "";
  filters.ip = "";
  filters.status = "";
  filters.method = "";
  filters.country = "";
  filters.city = "";
  filters.asn = "";
  filters.origin = "";
  filters.search = "";
  filters.includeMuted = false;
}

function setSort(value: string | number) {
  const [sort, order] = String(value).split(":");
  filters.sort = sort ?? "ts";
  filters.order = order ?? "desc";
}

function openIp(ip: string) {
  inspectorIp.value = ip;
  inspectorOpen.value = true;
}

function openRequest(row: TrafficRequest) {
  selected.value = row;
  detailOpen.value = true;
}

async function loadMuted() {
  try {
    const muted = await apiJson<MutedList>("/admin/api/muted");
    mutedCount.value = muted.entries?.length ?? 0;
  } catch {
    mutedCount.value = 0;
  }
}

function when(ms: number): string {
  return new Date(ms).toLocaleString();
}

function millis(value: number | null): string {
  if (value === null) return "—";
  return `${Math.round(value)} ms`;
}

function fullPath(row: { uri: string; query: string }): string {
  return row.query ? `${row.uri}?${row.query}` : row.uri;
}

function statusTone(status: number): "success" | "info" | "warning" | "danger" | "default" {
  if (status >= 500) return "danger";
  if (status >= 400) return "warning";
  if (status >= 300) return "info";
  if (status >= 200) return "success";
  return "default";
}

function geoLabel(row: TrafficRequest): string {
  if (!row.country_code && !row.asn) return "—";
  const parts: string[] = [];
  if (row.country_code) parts.push(`${flagFromCode(row.country_code)} ${row.country || row.country_code}`);
  if (row.city) parts.push(row.city);
  if (row.asn) parts.push(`AS${row.asn}`);
  if (row.asn_class === "hosting") parts.push(t("accessLogs.originHostingTag"));
  return parts.join(" · ");
}

function geoTitle(row: TrafficRequest): string {
  return [
    row.country,
    row.city,
    row.asn ? `AS${row.asn} ${row.asn_org}` : row.asn_org,
    row.asn_class === "hosting" ? t("accessLogs.originHosting") : row.asn_class === "other" ? t("accessLogs.originOther") : "",
  ]
    .filter(Boolean)
    .join(" · ");
}

function upstreamLabel(row: TrafficRequest): string {
  const raw = row.upstream_status.trim();
  return raw && raw !== "-" ? raw : "—";
}

function refresh() {
  if (live.value) void pollLive();
  else void load();
}

onMounted(() => {
  void load();
  void loadMuted();
  window.addEventListener("visibilitychange", onVisible);
});

onBeforeUnmount(() => {
  stopTimer();
  if (debounce) clearTimeout(debounce);
  window.removeEventListener("visibilitychange", onVisible);
});
</script>

<template>
  <div class="page">
    <AppPageHeader :title="$t('accessLogs.title')" :subtitle="$t('accessLogs.subtitle')">
      <SButton :label="$t('common.refresh')" icon="mdi-refresh" @click="refresh" />
    </AppPageHeader>

    <SAlert v-if="error" variant="error" closable>{{ $t("accessLogs.error", { error }) }}</SAlert>

    <AppPanel flush>
      <div class="filters">
        <SSelect v-model="filters.host" class="filter-host" :options="hostOptions" />
        <SInput v-model="filters.ip" class="filter-short" :placeholder="$t('accessLogs.ipPlaceholder')" />
        <SInput v-model="filters.status" class="filter-status" :placeholder="$t('accessLogs.statusPlaceholder')" />
        <SSelect v-model="filters.method" class="filter-method" :options="methodOptions" />
        <SSelect v-model="filters.country" class="filter-country" :options="countryOptions" />
        <SInput v-model="filters.city" class="filter-city" :placeholder="$t('accessLogs.cityPlaceholder')" />
        <SInput v-model="filters.asn" class="filter-asn" :placeholder="$t('accessLogs.asnPlaceholder')" />
        <SSelect v-model="filters.origin" class="filter-origin" :options="originOptions" />
        <SInput v-model="filters.search" class="filter-search" :placeholder="$t('accessLogs.searchPlaceholder')" />
        <SSelect :model-value="sortValue" class="filter-sort" :options="sortOptions" @update:model-value="setSort" />
        <span class="toolbar-sep" />
        <label v-if="mutedCount > 0" class="switch">
          <SSwitch v-model="filters.includeMuted" />
          <span>{{ $t("accessLogs.includeMuted") }} ({{ mutedCount }})</span>
        </label>
        <NuxtLink v-if="mutedCount > 0" to="/settings?tab=muted" class="muted-link">{{ $t("accessLogs.mutedLink") }}</NuxtLink>
        <span class="toolbar-sep" />
        <label class="switch">
          <SSwitch v-model="live" />
          <span>{{ $t("accessLogs.live") }}</span>
        </label>
        <SButton v-if="live" size="sm" :icon="paused ? 'mdi-play' : 'mdi-pause'" :label="paused ? $t('accessLogs.resume') : $t('accessLogs.pause')" @click="paused = !paused" />
        <SButton v-if="!live" size="sm" icon="mdi-filter-remove-outline" :label="$t('accessLogs.clear')" @click="clearFilters" />
      </div>

      <STable :data="rows" :columns="columns" row-key="id" :loading="loading" :max-height="620" @row-click="openRequest">
        <template #cell-time="{ row }"><span class="mono muted">{{ when(row.ts_ms) }}</span></template>
        <template #cell-host="{ row }"><span class="ellipsis" :title="row.host">{{ row.host === "*" ? $t("monitor.otherHosts") : row.host }}</span></template>
        <template #cell-ip="{ row }">
          <span class="ip-cell" @click.stop="openIp(row.ip)"><IpDetails :ip="row.ip" /></span>
        </template>
        <template #cell-geo="{ row }"><span class="ellipsis" :title="geoTitle(row)">{{ geoLabel(row) }}</span></template>
        <template #cell-method="{ row }"><span class="mono">{{ row.method }}</span></template>
        <template #cell-path="{ row }">
          <span class="mono ellipsis" :title="`${row.method} ${fullPath(row)}`">{{ fullPath(row) }}</span>
        </template>
        <template #cell-status="{ row }"><STag size="sm" :variant="statusTone(row.status)">{{ row.status }}</STag></template>
        <template #cell-bytes="{ row }"><span class="mono muted">{{ formatBytes(row.bytes) }}</span></template>
        <template #cell-rt_ms="{ row }"><span class="mono muted">{{ millis(row.rt_ms) }}</span></template>
        <template #cell-upstream_status="{ row }"><span class="mono muted">{{ upstreamLabel(row) }}</span></template>
        <template #empty><span class="muted">{{ $t("accessLogs.empty") }}</span></template>
      </STable>

      <div v-if="live" class="live-foot">
        <STag size="sm" variant="success">{{ $t("accessLogs.liveEntries", { n: liveEntries.length }) }}</STag>
        <span class="muted small">{{ paused ? $t("accessLogs.paused") : $t("accessLogs.liveHint") }}</span>
      </div>
      <PanelPager v-else :page="page" :page-size="pageSize" :total="total" @update:page="page = $event" />
      <p class="foot-note muted small">{{ $t("accessLogs.keptHint", { n: data?.max_entries ?? 0 }) }}</p>
    </AppPanel>

    <SDialog v-model="detailOpen" :title="$t('accessLogs.detailTitle')" size="md">
      <dl v-if="selected" class="detail">
        <div><dt>{{ $t("accessLogs.detailTime") }}</dt><dd class="mono">{{ when(selected.ts_ms) }}</dd></div>
        <div><dt>{{ $t("accessLogs.detailHost") }}</dt><dd>{{ selected.host }}</dd></div>
        <div><dt>{{ $t("accessLogs.detailIp") }}</dt><dd><span class="ip-cell" @click="openIp(selected.ip)"><IpDetails :ip="selected.ip" /></span></dd></div>
        <div v-if="selected.country_code"><dt>{{ $t("accessLogs.detailGeo") }}</dt><dd>{{ geoLabel(selected) }}</dd></div>
        <div v-if="selected.asn"><dt>{{ $t("accessLogs.detailAsn") }}</dt><dd>{{ selected.asn_org }}</dd></div>
        <div v-if="selected.asn_class"><dt>{{ $t("accessLogs.detailOrigin") }}</dt><dd>{{ selected.asn_class === "hosting" ? $t("accessLogs.originHosting") : $t("accessLogs.originOther") }}</dd></div>
        <div><dt>{{ $t("accessLogs.detailRequest") }}</dt><dd class="mono">{{ selected.method }} {{ fullPath(selected) }} {{ selected.proto }}</dd></div>
        <div><dt>{{ $t("accessLogs.detailTls") }}</dt><dd>{{ selected.tls || $t("accessLogs.noTls") }}</dd></div>
        <div><dt>{{ $t("accessLogs.detailStatus") }}</dt><dd>{{ selected.status }}</dd></div>
        <div><dt>{{ $t("accessLogs.detailBytes") }}</dt><dd>{{ formatBytes(selected.bytes) }}</dd></div>
        <div><dt>{{ $t("accessLogs.detailIn") }}</dt><dd>{{ formatBytes(selected.bytes_in) }}</dd></div>
        <div><dt>{{ $t("accessLogs.detailTimeTaken") }}</dt><dd>{{ millis(selected.rt_ms) }}</dd></div>
        <div><dt>{{ $t("accessLogs.detailUpstreamTime") }}</dt><dd>{{ millis(selected.ut_ms) }}</dd></div>
        <div><dt>{{ $t("accessLogs.detailUpstreamStatus") }}</dt><dd class="mono">{{ upstreamLabel(selected) }}</dd></div>
        <div v-if="selected.agent"><dt>{{ $t("accessLogs.detailUserAgent") }}</dt><dd class="break">{{ selected.agent }}</dd></div>
        <div v-if="selected.referer"><dt>{{ $t("accessLogs.detailReferer") }}</dt><dd class="break">{{ selected.referer }}</dd></div>
        <div v-if="selected.user"><dt>{{ $t("accessLogs.detailUser") }}</dt><dd>{{ selected.user }}</dd></div>
        <div v-if="selected.vid"><dt>{{ $t("accessLogs.detailVisitor") }}</dt><dd class="mono break">{{ selected.vid }}</dd></div>
        <div v-if="selected.connection"><dt>{{ $t("accessLogs.detailConnection") }}</dt><dd class="mono">{{ selected.connection }}</dd></div>
      </dl>
      <template #footer>
        <SButton v-if="selected" :label="$t('accessLogs.detailInspect')" icon="mdi-account-search-outline" @click="detailOpen = false; openIp(selected.ip)" />
        <SButton :label="$t('common.close')" @click="detailOpen = false" />
      </template>
    </SDialog>

    <IpInspector v-model="inspectorOpen" :ip="inspectorIp" @changed="refresh" />
  </div>
</template>

<style scoped>
.page { display: grid; gap: 16px; }
.filters { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; padding: 12px 14px; border-bottom: 1px solid var(--s-border); }
.filter-host { min-width: 150px; }
.filter-short { width: 150px; }
.filter-status { width: 104px; }
.filter-method { width: 120px; }
.filter-country { width: 132px; }
.filter-city { width: 124px; }
.filter-asn { width: 92px; }
.filter-origin { width: 150px; }
.filter-search { flex: 1; min-width: 200px; }
.filter-sort { width: 150px; }
.toolbar-sep { width: 1px; height: 22px; background: var(--s-border); }
.switch { display: inline-flex; align-items: center; gap: 7px; font-size: 12px; white-space: nowrap; }
.muted-link { font-size: 12px; color: var(--s-text-secondary); text-decoration: underline; text-underline-offset: 2px; }
.muted-link:hover { color: var(--s-text); }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
.muted { color: var(--s-text-secondary); }
.small { font-size: 12px; }
.ellipsis { display: block; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.ip-cell { cursor: pointer; }
.live-foot { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; padding: 10px 12px; border-top: 1px solid var(--s-border); }
.foot-note { margin: 0; padding: 2px 14px 10px; }
.detail { display: grid; gap: 8px; margin: 0; font-size: 13px; }
.detail div { display: grid; grid-template-columns: 130px minmax(0, 1fr); gap: 10px; align-items: start; }
.detail dt { color: var(--s-text-muted); font-size: 12px; padding-top: 2px; }
.detail dd { margin: 0; overflow-wrap: anywhere; }
.break { word-break: break-word; }
</style>
