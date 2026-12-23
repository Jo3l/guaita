<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
// Traffic flow: follow requests across three columns (country, network, host, status).
// Wider bands mean more requests; selecting a label or a band narrows the flow. The cells come
// from the recent request ring and every address is resolved to a country and ASN through the
// same geo lookup the rest of the panel uses.
import type { TrafficFlowResponse, TrafficRequest } from "~/types/monitoring";
import { useGeo } from "~/composables/useGeo";
import { classColor, compactCount, countryName, dateTime, shareLabel } from "~/utils/monitoring";
import {
  changeAxis,
  FLOW_DIMENSIONS,
  flowLayouts,
  foldCells,
  initialFlow,
  pinsQuery,
  summarize,
  visibleCells,
  type Dimension,
  type FlowAxes,
  type FlowCell,
  type FlowKey,
  type FlowState,
  type Pins,
  type StatusClass,
} from "~/utils/trafficFlow";
import { flagFromCode } from "~/composables/useGeo";
import { formatBytes } from "~/utils/bytes";

definePageMeta({ alias: ["/monitoring/flow"] });

const { t, locale } = useI18n();
const { info, resolve } = useGeo();

const hours = ref(1);
const host = ref("");
const loading = ref(true);
const error = ref<string | null>(null);
const data = ref<TrafficFlowResponse | null>(null);
const updatedAt = ref<number | null>(null);
const paused = ref(false);

const flow = reactive<FlowState>(initialFlow());
const narrow = ref(false);
const waves = ref(true);

const rangeOptions = computed(() => [
  { hours: 1, label: t("monitor.range1h") },
  { hours: 6, label: t("monitor.range6h") },
  { hours: 24, label: t("monitor.range24h") },
]);

const hostOptions = computed(() => [
  { label: t("monitor.allHosts"), value: "" },
  ...Array.from(new Set((data.value?.cells ?? []).map((cell) => cell.host)))
    .filter(Boolean)
    .sort()
    .map((name) => ({ label: name === "*" ? t("monitor.otherHosts") : name, value: name })),
]);

const dimensionOptions = computed(() =>
  FLOW_DIMENSIONS.map((dimension) => ({ label: dimensionLabel(dimension), value: dimension })),
);

const layoutOptions = computed(() =>
  flowLayouts.map((layout) => ({ label: layoutLabel(layout.name), value: layout.name })),
);

const currentLayout = computed(
  () =>
    flowLayouts.find((layout) =>
      layout.axes.every((axis, index) => flow.axes[index] === axis),
    )?.name ?? "custom",
);

const layoutValue = computed({
  get: () => currentLayout.value,
  set: (name: string) => {
    const layout = flowLayouts.find((option) => option.name === name);
    if (layout) applyLayout(layout);
  },
});

function dimensionLabel(dimension: Dimension): string {
  return t(`flow.dim_${dimension}` as "flow.dim_country");
}

function layoutLabel(name: string): string {
  return t(`flow.layout_${name}` as "flow.layout_countries");
}

function statusLabel(key: FlowKey, short = false): string {
  if (key === null || key === undefined) return t("flow.other");
  if (key === "other") return short ? t("flow.other") : t("flow.otherStatuses");
  const code = String(key);
  return short ? code : t(`flow.status${code}` as "flow.status2xx");
}

function valueLabel(dimension: Dimension, key: FlowKey, short = false): string {
  if (key === null || key === undefined) return t("flow.other");
  if (dimension === "country") {
    const code = String(key).toUpperCase();
    return short ? code : countryName(code, code, locale.value);
  }
  if (dimension === "asn") return `AS${key}`;
  if (dimension === "status") return statusLabel(key, short);
  return String(key) || t("flow.empty");
}

function glyph(dimension: Dimension, key: FlowKey): string {
  if (key === null || key === undefined) return "mdi-dots-horizontal";
  if (dimension === "country") return flagFromCode(String(key).toUpperCase()) || "🌐";
  if (dimension === "asn") return "mdi-ip-network-outline";
  if (dimension === "host") return "mdi-server-outline";
  return "mdi-circle-small";
}

// ── Data loading and geolocation ─────────────────────────────────────────────
let activeRequests = 0;
const resolveQueue: string[] = [];
const resolving = new Set<string>();

function enqueueResolve(ips: string[]) {
  for (const ip of ips) {
    if (resolving.has(ip) || info(ip)?.detail) continue;
    resolving.add(ip);
    resolveQueue.push(ip);
  }
  drainResolve();
}

function drainResolve() {
  while (activeRequests < 5 && resolveQueue.length) {
    const ip = resolveQueue.shift();
    if (!ip) break;
    activeRequests += 1;
    void resolve(ip).finally(() => {
      activeRequests -= 1;
      resolving.delete(ip);
      drainResolve();
    });
  }
}

async function load() {
  try {
    const query = new URLSearchParams({ hours: String(hours.value) });
    if (host.value) query.set("host", host.value);
    const res = await apiJson<TrafficFlowResponse>(`/admin/api/stats/traffic-flow?${query}`);
    data.value = res;
    updatedAt.value = Date.now();
    error.value = null;
    const ips: string[] = [];
    const seen = new Set<string>();
    for (const cell of res.cells) {
      if (seen.has(cell.ip)) continue;
      seen.add(cell.ip);
      ips.push(cell.ip);
      if (ips.length >= 200) break;
    }
    enqueueResolve(ips);
  } catch (err) {
    error.value = err instanceof Error ? err.message : String(err);
  } finally {
    loading.value = false;
  }
}

let timer: ReturnType<typeof setInterval> | null = null;

function tick() {
  if (paused.value || document.visibilityState !== "visible") return;
  void load();
}

function onVisible() {
  if (document.visibilityState === "visible" && !paused.value) void load();
}

watch([hours, host], () => {
  loading.value = true;
  void load();
});

onMounted(() => {
  narrow.value = window.matchMedia("(max-width: 760px)").matches;
  window.addEventListener("resize", onResize);
  try {
    const stored = localStorage.getItem("guaita-flow-waves");
    if (stored === "0") waves.value = false;
  } catch {
    // storage unavailable
  }
  if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) waves.value = false;
  void load();
  timer = setInterval(tick, 5000);
  document.addEventListener("visibilitychange", onVisible);
});

onBeforeUnmount(() => {
  if (timer) clearInterval(timer);
  window.removeEventListener("resize", onResize);
  document.removeEventListener("visibilitychange", onVisible);
});

function onResize() {
  narrow.value = window.matchMedia("(max-width: 760px)").matches;
}

watch(waves, (value) => {
  if (!import.meta.client) return;
  try {
    localStorage.setItem("guaita-flow-waves", value ? "1" : "0");
  } catch {
    // storage unavailable
  }
});

// ── Cells: resolve addresses, fold the tail, apply pins ─────────────────────
const orgs = computed<Record<number, string>>(() => {
  const out: Record<number, string> = {};
  for (const cell of data.value?.cells ?? []) {
    const asn = info(cell.ip)?.asn ?? cell.asn;
    const org = info(cell.ip)?.org ?? "";
    if (asn !== null && asn !== undefined && org && !out[asn]) out[asn] = org;
  }
  return out;
});

const baseCells = computed<FlowCell[]>(() => {
  const out: FlowCell[] = [];
  for (const cell of data.value?.cells ?? []) {
    const geo = info(cell.ip);
    const code = (geo?.code || cell.country_code || "").toUpperCase();
    const asn = geo?.asn ?? cell.asn ?? null;
    out.push({
      country: code || null,
      asn: asn === null || asn === undefined ? null : asn,
      host: cell.host || null,
      status: cell.status as StatusClass,
      hits: cell.hits,
      organization: geo?.org ?? "",
    });
  }
  return out;
});

const folded = computed(() => foldCells(baseCells.value));
const visible = computed(() => visibleCells(folded.value, flow));
const summary = computed(() => summarize(visible.value, flow));

const activePins = computed(() => FLOW_DIMENSIONS.filter((dim) => flow.pins[dim] !== undefined));
const done = computed(() => flow.axes.every((axis) => flow.pins[axis] !== undefined));
const diagramAxes = computed<Dimension[]>(() => {
  if (!narrow.value) return [...flow.axes];
  return flow.axes.slice(flow.side, flow.side + 2) as Dimension[];
});
const diagramRows = computed(() => summary.value.rows);
const diagramCells = computed(() => visible.value);
const diagramTotal = computed(() => summary.value.total);

const targetLabel = computed(() =>
  summary.value.target === "other" ? t("flow.otherStatuses") : String(summary.value.target),
);
const focused = computed(
  () => flow.pins[summary.value.group] !== undefined || summary.value.top?.matching === summary.value.outOf,
);
const groupName = computed(() =>
  summary.value.group === "asn" ? "ASN" : dimensionLabel(summary.value.group),
);
const responseLabel = computed(() =>
  summary.value.target === "other" ? t("flow.otherStatuses") : String(summary.value.target),
);

const logsQuery = computed(() => ({
  ...pinsQuery(flow.pins),
  ...(host.value && typeof flow.pins.host !== "string" ? { host: host.value } : {}),
}));
const logsUrl = computed(() => ({
  path: "/access-logs",
  query: logsQuery.value,
}));

const hostCount = computed(() => new Set(visible.value.map((cell) => cell.host ?? "").filter(Boolean)).size);
const sideTab = computed({
  get: () => String(flow.side),
  set: (value: string) => {
    flow.side = value === "1" ? 1 : 0;
  },
});
const sidePanes = computed(() => [
  {
    name: "0",
    label: `${dimensionLabel(flow.axes[0])} → ${dimensionLabel(flow.axes[1])}`,
  },
  {
    name: "1",
    label: `${dimensionLabel(flow.axes[1])} → ${dimensionLabel(flow.axes[2])}`,
  },
]);

function applyLayout(layout: (typeof flowLayouts)[number]) {
  flow.axes = [...layout.axes] as FlowAxes;
  flow.side = layout.group === "asn" ? (flow.pins.status !== undefined ? 1 : 0) : 0;
}

function setAxis(index: number, dimension: string) {
  flow.axes = changeAxis(flow.axes, index, dimension as Dimension);
}

function pick(patch: Pins) {
  flow.pins = { ...flow.pins, ...patch };
}

function clearPins() {
  flow.pins = {};
}

watch(
  () => flow.hideOther,
  (hide) => {
    if (!hide) return;
    const next: Pins = { ...flow.pins };
    for (const axis of FLOW_DIMENSIONS) {
      if (next[axis] === null || (axis === "status" && next.status === "other")) delete next[axis];
    }
    flow.pins = next;
  },
);

// ── Latest requests once all three columns are selected ─────────────────────
const latest = ref<TrafficRequest[]>([]);
const latestLoading = ref(false);
const latestError = ref<string | null>(null);

async function loadLatest() {
  if (!done.value) {
    latest.value = [];
    return;
  }
  latestLoading.value = true;
  latestError.value = null;
  try {
    const query = new URLSearchParams({
      ...logsQuery.value,
      page: "1",
      page_size: "5",
      sort: "ts",
      order: "desc",
    });
    const res = await apiJson<{ entries: TrafficRequest[] }>(`/admin/api/stats/requests?${query}`);
    latest.value = res.entries;
  } catch (err) {
    latestError.value = err instanceof Error ? err.message : String(err);
  } finally {
    latestLoading.value = false;
  }
}

watch(
  () => [done.value, JSON.stringify(flow.pins), hours.value, host.value, updatedAt.value] as const,
  () => {
    if (done.value) void loadLatest();
    else latest.value = [];
  },
);

function shareClass(hits: number, total: number): number {
  if (!total) return 0;
  return Math.round((hits / total) * 100);
}

function formatCount(value: number): string {
  return narrow.value && value >= 10000 ? compactCount(value, locale.value) : value.toLocaleString(locale.value);
}

function byteSize(value: number): string {
  return formatBytes(value);
}

function when(ms: number | null | undefined): string {
  return ms ? dateTime(ms) : "—";
}

function focusOrTrace() {
  if (flow.pins.status === undefined) {
    pick({ status: summary.value.target });
  } else if (flow.pins[summary.value.group] === undefined && summary.value.top) {
    pick({ [summary.value.group]: summary.value.top.key });
  } else {
    void navigateTo(logsUrl.value);
  }
}
</script>

<template>
  <div class="page">
    <AppPageHeader :title="$t('flow.title')" :subtitle="$t('flow.subtitle')">
      <div class="controls">
        <SSelect v-model="host" class="host-filter" :options="hostOptions" :disabled="!hostOptions.length" />
        <div class="ranges">
          <SButton
            v-for="option in rangeOptions"
            :key="option.hours"
            size="sm"
            :variant="hours === option.hours ? 'primary' : 'default'"
            :label="option.label"
            @click="hours = option.hours"
          />
        </div>
        <SButton
          size="sm"
          :icon="paused ? 'mdi-play' : 'mdi-pause'"
          :label="paused ? $t('monitor.resume') : $t('monitor.pause')"
          @click="paused = !paused"
        />
        <span class="stamp">{{ paused ? $t("monitor.pausedAt", { time: updatedAt ? new Date(updatedAt).toLocaleTimeString() : "" }) : $t("monitor.live") }}</span>
      </div>
    </AppPageHeader>

    <MonitorTabs />

    <SAlert v-if="error" variant="error">{{ error }}</SAlert>

    <AppPanel class="flow-panel">
      <div class="flow-head">
        <div class="flow-title">
          <h2>{{ $t("flow.panelTitle") }}</h2>
          <p class="flow-sub">{{ $t("flow.panelSub") }}</p>
        </div>
        <div class="flow-switches">
          <label class="switch-label">
            <span>{{ $t("flow.showOther") }}</span>
            <SSwitch :model-value="!flow.hideOther" @update:model-value="flow.hideOther = !$event" />
          </label>
          <label v-if="summary.total > 0" class="switch-label">
            <span>{{ $t("flow.waves") }}</span>
            <SSwitch v-model="waves" />
          </label>
        </div>
      </div>

      <div class="flow-summary">
        <strong>{{ summary.total.toLocaleString(locale) }} {{ summary.total === 1 ? $t("flow.request") : $t("flow.requests") }}</strong>
        <template v-if="activePins.length > 0 && summary.baseline > 0">
          · {{ shareLabel(summary.total, summary.baseline) }} {{ $t("flow.of") }} {{ summary.baseline.toLocaleString(locale) }}
        </template>
        <template v-else-if="flow.hideOther"> · {{ $t("flow.shown") }}</template>
        <template v-else-if="!summary.total"> · {{ $t("flow.inLogs") }}</template>
        <template v-else> · {{ $t("flow.across") }} {{ hostCount }} {{ hostCount === 1 ? $t("flow.hostOne") : $t("flow.hostMany") }}</template>
      </div>
      <p v-if="summary.total > 0" class="flow-hint">{{ $t("flow.bandHint") }}</p>

      <div class="flow-toolbar">
        <div class="flow-pickers">
          <SSelect v-model="layoutValue" :options="layoutOptions" :placeholder="$t('flow.layout')" />
          <SSelect
            v-for="(axis, index) in flow.axes"
            :key="`axis-${index}`"
            :model-value="axis"
            :options="dimensionOptions"
            :disabled="narrow"
            @update:model-value="setAxis(index, String($event))"
          />
        </div>
        <SButton
          size="sm"
          icon="mdi-open-in-new"
          :label="$t('flow.accessLogs')"
          :disabled="!summary.total"
          @click="navigateTo(logsUrl)"
        />
      </div>

      <div v-if="activePins.length" class="pins">
        <button
          v-for="axis in activePins"
          :key="axis"
          type="button"
          class="pin-chip"
          :title="$t('flow.clearPin')"
          @click="pick({ [axis]: undefined })"
        >
          <span class="pin-axis">{{ dimensionLabel(axis) }}</span>
          {{ valueLabel(axis, flow.pins[axis] ?? null, axis === "status") }}
          <span class="mdi mdi-close" />
        </button>
        <SButton size="sm" variant="text" :label="$t('flow.clear')" @click="clearPins" />
      </div>

      <STabs
        v-if="narrow && summary.total > 0 && flow.axes.length === 3"
        v-model="sideTab"
        :panes="sidePanes"
        class="flow-side-tabs"
      />

      <template v-if="loading && !data">
        <p class="muted small">{{ $t("monitor.loading") }}</p>
      </template>
      <template v-else-if="!summary.total">
        <p class="empty">{{ $t("flow.emptyState") }}</p>
      </template>
      <template v-else>
        <TrafficFlowDiagram
          :axes="diagramAxes"
          :cells="diagramCells"
          :rows="diagramRows"
          :total="diagramTotal"
          :pins="flow.pins"
          :compact="narrow"
          :waves="waves"
          :orgs="orgs"
          @pick="pick"
        />

        <div class="flow-callout">
          <span class="mdi mdi-subdirectory-arrow-right callout-icon" />
          <p>
            <strong>{{ summary.top ? valueLabel(summary.group, summary.top.key) : "—" }}</strong>
            {{ $t(`flow.verb_${summary.group}` as "flow.verb_host") }}
            <strong>{{ summary.top ? summary.top.matching.toLocaleString(locale) : "0" }}</strong>{{ " " }}
            <template v-if="!focused && summary.outOf">{{ $t("flow.of") }} {{ summary.outOf.toLocaleString(locale) }} </template>
            {{ responseLabel }} {{ $t("flow.responses") }} ({{ summary.top ? shareLabel(summary.top.matching, focused ? summary.top.hits : summary.outOf) : "0%" }}<template v-if="focused">{{ " " }}{{ $t("flow.ofItsRequests") }}</template>).
          </p>
          <SButton
            v-if="!done"
            size="sm"
            variant="text"
            :label="flow.pins.status === undefined ? $t('flow.trace', { target: responseLabel }) : flow.pins[summary.group] === undefined ? $t('flow.focus', { group: groupName }) : $t('flow.viewLogs')"
            @click="focusOrTrace"
          />
        </div>

        <template v-if="done">
          <section class="latest">
            <h3>{{ $t("flow.latestRequests") }}</h3>
            <ul v-if="latest.length" class="latest-list">
              <li v-for="item in latest" :key="item.id" class="latest-row">
                <span class="mono time">{{ dateTime(item.ts_ms) }}</span>
                <span class="ellipsis host">{{ item.host }}</span>
                <span class="mono ellipsis request">{{ item.method }} {{ item.uri }}{{ item.query ? `?${item.query}` : "" }}</span>
                <STag size="sm" :variant="item.status >= 500 ? 'danger' : item.status >= 400 ? 'warning' : item.status >= 300 ? 'info' : 'success'">{{ item.status }}</STag>
                <span class="mono size">{{ byteSize(item.bytes) }}</span>
              </li>
            </ul>
            <p v-else-if="latestLoading" class="muted small">{{ $t("monitor.loading") }}</p>
            <p v-else-if="latestError" class="muted small">{{ latestError }}</p>
            <p v-else class="muted small">{{ $t("flow.noMatchingRequests") }}</p>
          </section>
        </template>
        <template v-else>
          <section class="breakdown">
            <div class="breakdown-head">
              <h3>{{ flow.pins.status !== undefined ? (responseLabel === "Other statuses" ? $t("flow.otherStatuses") : responseLabel) : $t("flow.responses") }} {{ $t("flow.by") }} {{ groupName }}</h3>
              <span v-if="!narrow && data" class="muted small">{{ when(data.from_ms) }} – {{ when(data.to_ms) }}</span>
            </div>
            <div class="break-row break-head">
              <span>{{ dimensionLabel(summary.group) }}</span>
              <span>{{ $t("flow.allHits") }}</span>
              <span v-if="!narrow" class="mix-head">{{ $t("flow.responseMix") }}</span>
              <span>{{ responseLabel }}</span>
              <span>{{ $t("flow.rate") }}</span>
              <span />
            </div>
            <button
              v-for="row in summary.breakdown"
              :key="JSON.stringify(row.key)"
              type="button"
              class="break-row break-row-btn"
              :disabled="!row.matching"
              :aria-label="`${valueLabel(summary.group, row.key)}, ${row.matching} ${responseLabel} ${$t('flow.of')} ${row.hits} ${$t('flow.requests')}`"
              @click="pick({ [summary.group]: row.key, status: summary.target })"
            >
              <span class="break-name">
                <span class="glyph" :style="{ background: `color-mix(in srgb, ${classColor(row.mix.find((part) => part.hits)?.status ?? '2xx')} 14%, transparent)` }">
                  <template v-if="summary.group === 'country'">{{ flagFromCode(String(row.key ?? "")) || "🌐" }}</template>
                  <span v-else class="mdi" :class="glyph(summary.group, row.key)" />
                </span>
                {{ valueLabel(summary.group, row.key) }}
              </span>
              <span class="num">{{ formatCount(row.hits) }}</span>
              <span v-if="!narrow" class="mix" :title="row.mix.map((part) => `${part.status} ${part.hits}`).join(', ')">
                <span
                  v-for="part in row.mix.filter((part) => part.hits)"
                  :key="part.status"
                  :style="{ width: `${(part.hits / Math.max(1, row.hits)) * 100}%`, background: classColor(part.status) }"
                />
              </span>
              <span class="num" :style="row.matching ? { color: classColor(summary.target) } : undefined">{{ formatCount(row.matching) }}</span>
              <span class="num">{{ shareLabel(row.matching, row.hits) }}</span>
              <span class="mdi mdi-chevron-right row-arrow" />
            </button>
          </section>
        </template>
      </template>

      <p class="flow-note">{{ $t("flow.note") }}</p>
      <p v-if="data && !data.geo_enabled" class="flow-note">
        {{ $t("flow.geoFallbackNote") }}
        <NuxtLink to="/settings?tab=geolocation" class="geo-link">{{ $t("monitor.geoConfigure") }}</NuxtLink>
      </p>
    </AppPanel>
  </div>
</template>

<style scoped>
.page { display: grid; gap: 16px; grid-template-columns: minmax(0, 1fr); }
.controls { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.host-filter { min-width: 190px; }
.ranges { display: flex; gap: 6px; }
.stamp { font-size: 12px; color: var(--s-text-secondary); font-variant-numeric: tabular-nums; }
.flow-panel { min-width: 0; }
.flow-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
.flow-title h2 { margin: 0; font-size: 15px; font-weight: 650; letter-spacing: -0.01em; }
.flow-sub { margin: 3px 0 0; font-size: 12px; color: var(--s-text-secondary); }
.flow-switches { display: flex; align-items: center; gap: 16px; flex-wrap: wrap; }
.switch-label { display: inline-flex; align-items: center; gap: 7px; font-size: 12px; color: var(--s-text-secondary); cursor: pointer; }
.flow-summary { margin-top: 10px; font-size: 13px; color: var(--s-text-secondary); }
.flow-summary strong { color: var(--s-text); font-weight: 600; }
.flow-hint { margin: 4px 0 0; font-size: 12px; color: var(--s-text-secondary); }
.flow-toolbar { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; margin-top: 12px; }
.flow-pickers { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.flow-pickers :deep(.s-select) { width: auto; }
.flow-pickers :deep(.s-select select) { min-width: 128px; }
.pins { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; margin-top: 10px; }
.pin-chip {
  display: inline-flex; align-items: center; gap: 6px; min-height: 28px; padding: 0 8px;
  border: 1px solid color-mix(in srgb, var(--s-accent) 35%, var(--s-border));
  border-radius: 8px; background: var(--s-accent-subtle); color: var(--s-accent);
  font-size: 11px; cursor: pointer; font-family: inherit; max-width: 100%;
}
.pin-axis { color: var(--s-text-secondary); }
.pin-chip .mdi { font-size: 13px; }
.flow-side-tabs { margin-top: 10px; }
.flow-callout {
  display: flex; align-items: center; gap: 8px; padding: 8px 10px; margin-top: 12px;
  border: 1px solid var(--s-border); border-radius: 10px; background: var(--s-bg-surface-alt);
  font-size: 12px; color: var(--s-text-secondary);
}
.flow-callout p { margin: 0; flex: 1 1 auto; overflow-wrap: anywhere; }
.flow-callout strong { color: var(--s-text); font-weight: 600; }
.callout-icon { font-size: 16px; color: var(--s-accent); flex: 0 0 auto; }
.empty { padding: 46px 0; text-align: center; color: var(--s-text-secondary); font-size: 13px; }
.breakdown { margin-top: 16px; }
.breakdown-head { display: flex; align-items: baseline; justify-content: space-between; gap: 8px; margin-bottom: 6px; }
.breakdown-head h3 { margin: 0; font-size: 13px; font-weight: 600; }
.break-row {
  display: grid; grid-template-columns: minmax(0, 2fr) 0.8fr 1.5fr 0.8fr 0.6fr 18px;
  align-items: center; gap: 8px; width: 100%; padding: 6px 0; border-top: 1px solid var(--s-border-light);
  text-align: right; font-size: 12px; font-variant-numeric: tabular-nums;
}
.break-row:not(.break-head) { grid-template-columns: minmax(0, 2fr) 0.8fr 1.5fr 0.8fr 0.6fr 18px; }
.break-head { color: var(--s-text-muted); font-size: 10px; text-transform: uppercase; letter-spacing: 0.05em; border-top: 0; }
.break-row-btn {
  border: 0; border-top: 1px solid var(--s-border-light); background: transparent; color: var(--s-text);
  font-family: inherit; cursor: pointer; min-height: 36px;
}
.break-row-btn:hover:not(:disabled) { background: var(--s-bg-hover); }
.break-row-btn:disabled { color: var(--s-text-muted); cursor: default; }
.break-name { display: flex; align-items: center; gap: 6px; min-width: 0; text-align: left; overflow-wrap: anywhere; }
.glyph { display: grid; place-items: center; width: 22px; height: 22px; flex: 0 0 auto; border-radius: 6px; font-size: 13px; }
.glyph .mdi { font-size: 14px; }
.glyph .mdi-circle-small { font-size: 20px; }
.mix { display: flex; height: 7px; overflow: hidden; border-radius: 999px; margin: 0 8px; }
.mix span { display: block; height: 100%; }
.mix-head { text-align: left; padding-left: 8px; }
.num { text-align: right; }
.row-arrow { font-size: 14px; color: var(--s-text-muted); }
.latest { margin-top: 16px; }
.latest h3 { margin: 0 0 8px; font-size: 13px; font-weight: 600; }
.latest-list { list-style: none; margin: 0; padding: 0; border-top: 1px solid var(--s-border); }
.latest-row {
  display: grid; grid-template-columns: 140px minmax(0, 0.9fr) minmax(0, 2fr) 56px 64px;
  align-items: center; gap: 8px; padding: 6px 0; border-bottom: 1px solid var(--s-border-light); font-size: 12px;
}
.latest-row .time { color: var(--s-text-secondary); white-space: nowrap; }
.latest-row .request { text-align: left; }
.latest-row .size { text-align: right; color: var(--s-text-secondary); }
.ellipsis { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.flow-note { margin: 12px 0 0; font-size: 11px; color: var(--s-text-muted); }
.geo-link { color: var(--s-accent); text-decoration: underline; text-underline-offset: 2px; }
.muted { color: var(--s-text-secondary); }
.small { font-size: 12px; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
@media (max-width: 760px) {
  .break-row:not(.break-head) { grid-template-columns: minmax(0, 1fr) 58px 58px 44px 16px; }
  .break-head { grid-template-columns: minmax(0, 1fr) 58px 58px 44px 16px; }
  .flow-pickers :deep(.s-select) { flex: 1 1 120px; }
  .latest-row { grid-template-columns: minmax(0, 1fr) 48px 54px; }
  .latest-row .time, .latest-row .host { display: none; }
  .latest-row .request { grid-column: 1; }
}
</style>
