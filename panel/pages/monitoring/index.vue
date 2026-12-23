<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
// Real-time monitoring: the per-minute series nginx writes, its own counters read over the
// status socket, and the exact breakdowns (codes, protocol, TLS, upstream) it logs per
// request. Nothing here is invented: a minute with no traffic is a zero, and a metric we
// cannot measure stays out of the page.
import type { ChartSeries } from "~/utils/chart";
import { formatBytes } from "~/utils/bytes";
import { flagFromCode } from "~/composables/useGeo";
import { countryName } from "~/utils/monitoring";

definePageMeta({ alias: ["/monitoring/analytics"] });

type Point = {
  t: number;
  requests: number;
  bytes: number;
  bytes_in: number;
  s2xx: number;
  s3xx: number;
  s4xx: number;
  s5xx: number;
  p50_ms: number | null;
  p95_ms: number | null;
  max_ms: number | null;
  upstream_ms: number | null;
};

type NamedCount = { name: string; count: number };
type AsnCount = NamedCount & { class: string };
type TrafficOrigin = { requests: number; hosting: number; other: number };

type Connections = {
  active: number;
  reading: number;
  writing: number;
  waiting: number;
  accepts: number;
  handled: number;
  requests: number;
  at: number;
};

type TopPath = NamedCount & { host: string };

type HostRow = {
  host: string;
  requests: number;
  bytes: number;
  bytes_in: number;
  s2xx: number;
  s3xx: number;
  s4xx: number;
  s5xx: number;
};

type Monitor = {
  minutes: Point[];
  hosts: HostRow[];
  totals: { requests: number; bytes: number; bytes_in: number; s2xx: number; s3xx: number; s4xx: number; s5xx: number };
  codes: { code: number; count: number }[];
  protocols: NamedCount[];
  tls: NamedCount[];
  methods: NamedCount[];
  upstream: { requests: number; errors: number; gateways: number };
  top_paths: TopPath[];
  top_ips: NamedCount[];
  top_agents: NamedCount[];
  top_referers: NamedCount[];
  top_countries: NamedCount[];
  top_cities: NamedCount[];
  top_asns: AsnCount[];
  traffic_origin: TrafficOrigin;
  geo_enabled: boolean;
  connections: Connections;
  retain_minutes: number;
  top_minutes: number;
  host: string | null;
};

const { t, locale } = useI18n();
function inspectIp(ip: string) {
  return navigateTo({ path: "/ip-inspector", query: { ip } });
}

const range = ref(1);
const host = ref("");
const paused = ref(false);
const data = ref<Monitor | null>(null);
const loading = ref(true);
const error = ref<string | null>(null);
const updatedAt = ref<number | null>(null);

const ranges = computed(() => [
  { hours: 1, label: t("monitor.range1h") },
  { hours: 6, label: t("monitor.range6h") },
  { hours: 24, label: t("monitor.range24h") },
]);

const hostOptions = computed(() => [
  { label: t("monitor.allHosts"), value: "" },
  ...(data.value?.hosts ?? []).map((row) => ({
    label: row.host === "*" ? t("monitor.otherHosts") : row.host,
    value: row.host,
  })),
]);

async function load() {
  try {
    const query = new URLSearchParams({ hours: String(range.value) });
    if (host.value) query.set("host", host.value);
    const res = await apiFetch(`/admin/api/stats/monitor?${query.toString()}`, {
      headers: { accept: "application/json" },
    });
    if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
    data.value = (await res.json()) as Monitor;
    updatedAt.value = Date.now();
    error.value = null;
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

function start() {
  stop();
  timer = setInterval(tick, 5000);
}

function stop() {
  if (timer) clearInterval(timer);
  timer = null;
}

function onVisible() {
  if (document.visibilityState === "visible") tick();
}

watch([range, host], () => {
  loading.value = true;
  void load();
});

onMounted(() => {
  void load();
  start();
  document.addEventListener("visibilitychange", onVisible);
});

onBeforeUnmount(() => {
  stop();
  document.removeEventListener("visibilitychange", onVisible);
});

const points = computed(() => data.value?.minutes ?? []);
const labels = computed(() => points.value.map((point) => point.t));

function series(name: string, color: string, values: (number | null)[]): ChartSeries {
  return { name, color, values };
}

const rateSeries = computed<ChartSeries[]>(() => [
  series(t("monitor.seriesRequests"), "var(--s-accent)", points.value.map((point) => point.requests / 60)),
]);

const bandwidthSeries = computed<ChartSeries[]>(() => [
  series(t("monitor.seriesIn"), "var(--s-info)", points.value.map((point) => point.bytes_in / 60)),
  series(t("monitor.seriesOut"), "var(--s-success)", points.value.map((point) => point.bytes / 60)),
]);

const statusSeries = computed<ChartSeries[]>(() => [
  series(t("monitor.status2xx"), "var(--s-success)", points.value.map((point) => point.s2xx)),
  series(t("monitor.status3xx"), "var(--s-info)", points.value.map((point) => point.s3xx)),
  series(t("monitor.status4xx"), "var(--s-warning)", points.value.map((point) => point.s4xx)),
  series(t("monitor.status5xx"), "var(--s-danger)", points.value.map((point) => point.s5xx)),
]);

const latencySeries = computed<ChartSeries[]>(() => [
  series("p50", "var(--s-success)", points.value.map((point) => point.p50_ms)),
  series("p95", "var(--s-warning)", points.value.map((point) => point.p95_ms)),
  series(t("monitor.worst"), "var(--s-danger)", points.value.map((point) => point.max_ms)),
]);

const upstreamSeries = computed<ChartSeries[]>(() => [
  series(t("monitor.seriesUpstream"), "var(--s-accent)", points.value.map((point) => point.upstream_ms)),
]);

const totals = computed(
  () => data.value?.totals ?? { requests: 0, bytes: 0, bytes_in: 0, s2xx: 0, s3xx: 0, s4xx: 0, s5xx: 0 },
);

const errorShare = computed(() => {
  const value = totals.value;
  if (!value.requests) return "0%";
  return `${(((value.s4xx + value.s5xx) / value.requests) * 100).toFixed(1)}%`;
});

const averageRate = computed(() => {
  const minutes = points.value.length || 1;
  return perSecond(totals.value.requests / minutes / 60);
});

const connections = computed(() => data.value?.connections ?? null);

const connectionsStale = computed(() => {
  const sample = connections.value;
  if (!sample || !sample.at) return true;
  return Date.now() / 1000 - sample.at > 20;
});

/// Cumulative since nginx started: the connections it accepted but could not handle.
const dropped = computed(() => {
  const sample = connections.value;
  if (!sample) return 0;
  return Math.max(0, sample.accepts - sample.handled);
});

const codes = computed(() => data.value?.codes ?? []);
const protocols = computed(() => data.value?.protocols ?? []);
const tlsUses = computed(() =>
  (data.value?.tls ?? []).map((item) => ({
    ...item,
    name: item.name === "none" ? t("monitor.noTls") : item.name,
  })),
);
const upstream = computed(() => data.value?.upstream ?? { requests: 0, errors: 0, gateways: 0 });
const topPaths = computed(() => data.value?.top_paths ?? []);
const topIps = computed(() => data.value?.top_ips ?? []);
const topAgents = computed(() => data.value?.top_agents ?? []);
const topReferers = computed(() => data.value?.top_referers ?? []);
const namedMax = computed(() =>
  Math.max(1, ...topAgents.value.map((item) => item.count), ...topReferers.value.map((item) => item.count)),
);

const geoEnabled = computed(() => data.value?.geo_enabled ?? false);
const topCountries = computed(() =>
  (data.value?.top_countries ?? []).map((item) => ({
    ...item,
    label: countryName(item.name, item.name, locale.value),
    flag: flagFromCode(item.name),
  })),
);
const topCities = computed(() =>
  (data.value?.top_cities ?? []).map((item) => {
    const cut = item.name.indexOf("|");
    const code = cut >= 0 ? item.name.slice(0, cut) : "";
    const city = cut >= 0 ? item.name.slice(cut + 1) : item.name;
    return { ...item, label: city, code, flag: flagFromCode(code) };
  }),
);
const topAsns = computed(() =>
  (data.value?.top_asns ?? []).map((item) => {
    const cut = item.name.indexOf("|");
    return {
      ...item,
      label: cut >= 0 ? item.name.slice(0, cut) : item.name,
      org: cut >= 0 ? item.name.slice(cut + 1) : "",
    };
  }),
);
const geoCountryTotal = computed(() => topCountries.value.reduce((sum, item) => sum + item.count, 0));
const geoCityTotal = computed(() => topCities.value.reduce((sum, item) => sum + item.count, 0));
const geoAsnTotal = computed(() => topAsns.value.reduce((sum, item) => sum + item.count, 0));
const trafficOrigin = computed<TrafficOrigin>(
  () => data.value?.traffic_origin ?? { requests: 0, hosting: 0, other: 0 },
);

function namedWidth(count: number): number {
  return Math.round((count / namedMax.value) * 100);
}

const hosts = computed(() => data.value?.hosts ?? []);

const codeTotal = computed(() => codes.value.reduce((sum, item) => sum + item.count, 0));
const protocolTotal = computed(() => protocols.value.reduce((sum, item) => sum + item.count, 0));
const tlsTotal = computed(() => tlsUses.value.reduce((sum, item) => sum + item.count, 0));
const topMax = computed(() => Math.max(1, ...topPaths.value.map((item) => item.count), ...topIps.value.map((item) => item.count)));

function perSecond(value: number): string {
  if (value >= 100) return String(Math.round(value));
  return value.toFixed(2).replace(/\.?0+$/, "");
}

function share(count: number, total: number): number {
  if (!total) return 0;
  return Math.round((count / total) * 100);
}

/// A real share under 0.1% says so instead of rounding down to "0%".
function percent(count: number, total: number): string {
  if (!total || !count) return "0%";
  const value = (count / total) * 100;
  if (value >= 10) return `${Math.round(value)}%`;
  if (value >= 1) return `${value.toFixed(1)}%`;
  return "<0.1%";
}

function barWidth(count: number): number {
  return Math.round((count / topMax.value) * 100);
}

function codeColor(code: number): string {
  if (code >= 500) return "var(--s-danger)";
  if (code >= 400) return "var(--s-warning)";
  if (code >= 300) return "var(--s-info)";
  return "var(--s-success)";
}

function updated(): string {
  if (!updatedAt.value) return "";
  return new Date(updatedAt.value).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}
</script>

<template>
  <div class="page">
    <AppPageHeader :title="$t('monitor.title')" :subtitle="$t('monitor.subtitle')">
      <div class="controls">
        <SSelect v-model="host" class="host-filter" :options="hostOptions" :disabled="!hostOptions.length" />
        <SButton size="sm" icon="mdi-format-list-text" :label="$t('monitor.openAccessLogs')" @click="navigateTo('/access-logs')" />
        <SButton size="sm" icon="mdi-alert-octagon-outline" :label="$t('monitor.openErrorLogs')" @click="navigateTo('/error-logs')" />
        <div class="ranges">
          <SButton v-for="option in ranges" :key="option.hours" size="sm" :variant="range === option.hours ? 'primary' : 'default'" :label="option.label" @click="range = option.hours" />
        </div>
        <SButton
          size="sm"
          :icon="paused ? 'mdi-play' : 'mdi-pause'"
          :label="paused ? $t('monitor.resume') : $t('monitor.pause')"
          @click="paused = !paused"
        />
        <span class="stamp">{{ paused ? $t("monitor.pausedAt", { time: updated() }) : $t("monitor.live") }}</span>
      </div>
    </AppPageHeader>

    <MonitorTabs />

    <SAlert v-if="error" variant="error">{{ error }}</SAlert>

    <section class="stats">
      <AppStat :label="$t('monitor.statRequests')" :value="totals.requests.toLocaleString()" icon="mdi-swap-horizontal" tone="accent" :hint="$t('monitor.statRequestsHint', { hours: range })" />
      <AppStat :label="$t('monitor.statRate')" :value="averageRate" icon="mdi-speedometer" tone="info" :hint="$t('monitor.statRateHint')" />
      <AppStat :label="$t('monitor.statBytes')" :value="formatBytes(totals.bytes)" icon="mdi-download-network-outline" tone="success" :hint="$t('monitor.statBytesHint')" />
      <AppStat :label="$t('monitor.statIn')" :value="formatBytes(totals.bytes_in)" icon="mdi-upload-network-outline" tone="muted" :hint="$t('monitor.statInHint')" />
      <AppStat :label="$t('monitor.statErrors')" :value="errorShare" icon="mdi-alert-circle-outline" :tone="totals.s5xx > 0 ? 'danger' : 'muted'" :hint="$t('monitor.statErrorsHint')" />
    </section>

    <section class="grid">
      <AppPanel :title="$t('monitor.panelRate')" :subtitle="$t('monitor.panelRateSub')">
        <MonitorChart :labels="labels" :series="rateSeries" unit="count" />
      </AppPanel>

      <AppPanel :title="$t('monitor.panelBandwidth')" :subtitle="$t('monitor.panelBandwidthSub')">
        <MonitorChart :labels="labels" :series="bandwidthSeries" unit="bytes" />
      </AppPanel>

      <AppPanel :title="$t('monitor.panelStatus')" :subtitle="$t('monitor.panelStatusSub')">
        <MonitorChart :labels="labels" :series="statusSeries" mode="stack" unit="count" />
      </AppPanel>

      <AppPanel :title="$t('monitor.panelLatency')" :subtitle="$t('monitor.panelLatencySub')">
        <MonitorChart :labels="labels" :series="latencySeries" unit="ms" />
      </AppPanel>

      <AppPanel :title="$t('monitor.panelUpstream')" :subtitle="$t('monitor.panelUpstreamSub')">
        <MonitorChart :labels="labels" :series="upstreamSeries" unit="ms" />
      </AppPanel>

      <AppPanel :title="$t('monitor.panelConnections')" :subtitle="$t('monitor.panelConnectionsSub')">
        <template #actions>
          <STag size="sm" :variant="connectionsStale ? 'default' : 'success'">
            {{ connectionsStale ? $t("monitor.connStale") : $t("monitor.connLive") }}
          </STag>
        </template>
        <div class="conns">
          <div class="conn"><span>{{ $t("monitor.connActive") }}</span><strong>{{ connections?.active ?? "—" }}</strong></div>
          <div class="conn"><span>{{ $t("monitor.connReading") }}</span><strong>{{ connections?.reading ?? "—" }}</strong></div>
          <div class="conn"><span>{{ $t("monitor.connWriting") }}</span><strong>{{ connections?.writing ?? "—" }}</strong></div>
          <div class="conn"><span>{{ $t("monitor.connWaiting") }}</span><strong>{{ connections?.waiting ?? "—" }}</strong></div>
          <div class="conn"><span>{{ $t("monitor.connDropped") }}</span><strong>{{ dropped }}</strong></div>
        </div>
        <p class="muted small">{{ $t("monitor.connTotal", { n: (connections?.requests ?? 0).toLocaleString() }) }}</p>
      </AppPanel>

    </section>

    <section class="grid">
      <AppPanel :title="$t('monitor.panelCodes')" :subtitle="$t('monitor.panelCodesSub')">
        <ul v-if="codes.length" class="rank">
          <li v-for="item in codes" :key="item.code">
            <span class="rank-name mono">{{ item.code }}</span>
            <span class="rank-bar"><span :style="{ width: `${share(item.count, codeTotal)}%`, background: codeColor(item.code) }" /></span>
            <span class="rank-share">{{ percent(item.count, codeTotal) }}</span>
            <span class="rank-count">{{ item.count }}</span>
          </li>
        </ul>
        <p v-else class="muted small">{{ $t("monitor.noData") }}</p>
      </AppPanel>

      <AppPanel :title="$t('monitor.panelProto')" :subtitle="$t('monitor.panelProtoSub')">
        <div class="split">
          <div class="split-col">
            <h3>{{ $t("monitor.protoLabel") }}</h3>
            <ul v-if="protocols.length" class="rank tight">
              <li v-for="item in protocols" :key="item.name">
                <span class="rank-name mono">{{ item.name }}</span>
                <span class="rank-count">{{ item.count }}</span>
                <span class="rank-share">{{ percent(item.count, protocolTotal) }}</span>
              </li>
            </ul>
            <p v-else class="muted small">{{ $t("monitor.noData") }}</p>
          </div>
          <div class="split-col">
            <h3>{{ $t("monitor.tlsLabel") }}</h3>
            <ul v-if="tlsUses.length" class="rank tight">
              <li v-for="item in tlsUses" :key="item.name">
                <span class="rank-name mono">{{ item.name }}</span>
                <span class="rank-count">{{ item.count }}</span>
                <span class="rank-share">{{ percent(item.count, tlsTotal) }}</span>
              </li>
            </ul>
            <p v-else class="muted small">{{ $t("monitor.noData") }}</p>
          </div>
        </div>
      </AppPanel>

      <AppPanel :title="$t('monitor.panelUpstreamOutcome')" :subtitle="$t('monitor.panelUpstreamOutcomeSub')">
        <div class="conns">
          <div class="conn"><span>{{ $t("monitor.upRequests") }}</span><strong>{{ upstream.requests.toLocaleString() }}</strong></div>
          <div class="conn"><span>{{ $t("monitor.upErrors") }}</span><strong :class="{ bad: upstream.errors > 0 }">{{ upstream.errors.toLocaleString() }}</strong></div>
          <div class="conn"><span>{{ $t("monitor.upGateways") }}</span><strong :class="{ bad: upstream.gateways > 0 }">{{ upstream.gateways.toLocaleString() }}</strong></div>
        </div>
        <p class="muted small">{{ $t("monitor.upstreamHint") }}</p>
      </AppPanel>
    </section>

    <section class="grid two">
      <AppPanel :title="$t('monitor.panelPaths')" :subtitle="$t('monitor.topSub', { minutes: data?.top_minutes ?? 60 })">
        <ul v-if="topPaths.length" class="rank plain">
          <li v-for="item in topPaths" :key="`${item.host}\u0000${item.name}`">
            <span class="rank-name mono" :title="`${item.host} · ${item.name}`">
              <span class="rank-host">{{ item.host }}</span> {{ item.name }}
            </span>
            <span class="rank-bar"><span :style="{ width: `${barWidth(item.count)}%` }" /></span>
            <span class="rank-count">{{ item.count }}</span>
          </li>
        </ul>
        <p v-else class="muted small">{{ $t("monitor.noData") }}</p>
      </AppPanel>

      <AppPanel :title="$t('monitor.panelIps')" :subtitle="$t('monitor.topSub', { minutes: data?.top_minutes ?? 60 })">
        <ul v-if="topIps.length" class="rank plain">
          <li v-for="item in topIps" :key="item.name">
            <span class="rank-name mono ip-link" @click="inspectIp(item.name)"><IpDetails :ip="item.name" /></span>
            <span class="rank-bar"><span :style="{ width: `${barWidth(item.count)}%` }" /></span>
            <span class="rank-count">{{ item.count }}</span>
          </li>
        </ul>
        <p v-else class="muted small">{{ $t("monitor.noData") }}</p>
      </AppPanel>

      <AppPanel :title="$t('monitor.panelAgents')" :subtitle="$t('monitor.topSub', { minutes: data?.top_minutes ?? 60 })">
        <ul v-if="topAgents.length" class="rank plain">
          <li v-for="item in topAgents" :key="item.name">
            <span class="rank-name" :title="item.name">{{ item.name }}</span>
            <span class="rank-bar"><span :style="{ width: `${namedWidth(item.count)}%` }" /></span>
            <span class="rank-count">{{ item.count }}</span>
          </li>
        </ul>
        <p v-else class="muted small">{{ $t("monitor.noData") }}</p>
      </AppPanel>

      <AppPanel :title="$t('monitor.panelReferers')" :subtitle="$t('monitor.topSub', { minutes: data?.top_minutes ?? 60 })">
        <ul v-if="topReferers.length" class="rank plain">
          <li v-for="item in topReferers" :key="item.name">
            <span class="rank-name" :title="item.name">{{ item.name }}</span>
            <span class="rank-bar"><span :style="{ width: `${namedWidth(item.count)}%` }" /></span>
            <span class="rank-count">{{ item.count }}</span>
          </li>
        </ul>
        <p v-else class="muted small">{{ $t("monitor.noData") }}</p>
      </AppPanel>
    </section>

    <AppPanel :title="$t('monitor.panelGeo')" :subtitle="$t('monitor.panelGeoSub', { hours: range })">
      <template #actions>
        <STag v-if="geoEnabled" size="sm" variant="success">{{ $t("monitor.geoActive") }}</STag>
      </template>
      <p v-if="!geoEnabled" class="muted small">
        {{ $t("monitor.geoDisabled") }}
        <NuxtLink to="/settings?tab=geolocation" class="geo-link">{{ $t("monitor.geoConfigure") }}</NuxtLink>
      </p>
      <template v-else>
        <p v-if="trafficOrigin.requests > 0" class="origin-summary">
          {{ $t("monitor.originSummary", {
            share: percent(trafficOrigin.hosting, trafficOrigin.requests),
            hosting: trafficOrigin.hosting.toLocaleString(),
            asn: trafficOrigin.requests.toLocaleString(),
            total: totals.requests.toLocaleString(),
          }) }}
        </p>
        <p v-else class="muted small">{{ $t("monitor.originNoAsn") }}</p>
      <div class="split geo-split">
        <div class="split-col">
          <h3>{{ $t("monitor.geoCountries") }}</h3>
          <ul v-if="topCountries.length" class="rank tight">
            <li v-for="item in topCountries" :key="item.name">
              <span class="rank-name" :title="item.label"><span class="flag">{{ item.flag }}</span> {{ item.label }}</span>
              <span class="rank-count">{{ item.count.toLocaleString() }}</span>
              <span class="rank-share">{{ percent(item.count, geoCountryTotal) }}</span>
            </li>
          </ul>
          <p v-else class="muted small">{{ $t("monitor.noData") }}</p>
        </div>
        <div class="split-col">
          <h3>{{ $t("monitor.geoCities") }}</h3>
          <ul v-if="topCities.length" class="rank tight">
            <li v-for="item in topCities" :key="item.name">
              <span class="rank-name" :title="`${item.label} ${item.code}`"><span class="flag">{{ item.flag }}</span> {{ item.label }}</span>
              <span class="rank-count">{{ item.count.toLocaleString() }}</span>
              <span class="rank-share">{{ percent(item.count, geoCityTotal) }}</span>
            </li>
          </ul>
          <p v-else class="muted small">{{ $t("monitor.noData") }}</p>
        </div>
        <div class="split-col">
          <h3>{{ $t("monitor.geoAsns") }}</h3>
          <ul v-if="topAsns.length" class="rank tight">
            <li v-for="item in topAsns" :key="item.name">
              <span class="rank-name" :title="`${item.label} ${item.org}`"><span class="mono">{{ item.label }}</span> <span class="rank-host">{{ item.org }}</span> <span v-if="item.class === 'hosting'" class="asn-tag">{{ $t("monitor.originHostingTag") }}</span></span>
              <span class="rank-count">{{ item.count.toLocaleString() }}</span>
              <span class="rank-share">{{ percent(item.count, geoAsnTotal) }}</span>
            </li>
          </ul>
          <p v-else class="muted small">{{ $t("monitor.noData") }}</p>
        </div>
      </div>
      </template>
    </AppPanel>

    <AppPanel :title="$t('monitor.panelHosts')" :subtitle="$t('monitor.panelHostsSub')">
      <ul v-if="hosts.length" class="rank hosts">
        <li class="rank-head">
          <span>{{ $t("monitor.colHost") }}</span>
          <span />
          <span>{{ $t("monitor.colRequests") }}</span>
          <span>{{ $t("monitor.colBytes") }}</span>
          <span>{{ $t("monitor.colErrors") }}</span>
        </li>
        <li v-for="row in hosts" :key="row.host" :class="{ current: row.host === host }">
          <span class="rank-name">{{ row.host === "*" ? $t("monitor.otherHosts") : row.host }}</span>
          <span class="rank-bar"><span :style="{ width: `${Math.round((row.requests / Math.max(1, hosts[0]?.requests ?? 1)) * 100)}%` }" /></span>
          <span class="rank-count">{{ row.requests.toLocaleString() }}</span>
          <span class="rank-bytes">{{ formatBytes(row.bytes) }}</span>
          <span class="rank-errors" :class="{ bad: row.s4xx + row.s5xx > 0 }">{{ row.s4xx + row.s5xx }}</span>
        </li>
      </ul>
      <p v-else class="muted small">{{ loading ? $t("monitor.loading") : $t("monitor.noData") }}</p>
    </AppPanel>

  </div>
</template>

<style scoped>
/* `minmax(min(N, 100%), 1fr)`: on a phone a fixed track wider than the screen would push the
   whole page sideways; the min() lets the track shrink to the container instead. */
.page { display: grid; gap: 16px; grid-template-columns: minmax(0, 1fr); }
.controls { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.host-filter { min-width: 190px; }
.ranges { display: flex; gap: 6px; }
.stamp { font-size: 12px; color: var(--s-text-secondary); font-variant-numeric: tabular-nums; }
.stats { display: grid; gap: 14px; grid-template-columns: repeat(auto-fit, minmax(min(200px, 100%), 1fr)); }
.grid { display: grid; gap: 16px; grid-template-columns: repeat(auto-fit, minmax(min(420px, 100%), 1fr)); }
.grid.two { grid-template-columns: repeat(auto-fit, minmax(min(360px, 100%), 1fr)); }
.flag { margin-right: 2px; }
.geo-link { color: var(--s-accent); text-decoration: underline; text-underline-offset: 2px; }
.geo-split { grid-template-columns: repeat(auto-fit, minmax(min(190px, 100%), 1fr)); }
.origin-summary { margin: 0 0 12px; font-size: 12px; color: var(--s-text-secondary); }
.asn-tag {
  margin-left: 4px;
  padding: 1px 5px;
  border-radius: 999px;
  border: 1px solid var(--s-warning);
  color: var(--s-warning);
  font-size: 9px;
  text-transform: uppercase;
  letter-spacing: 0.04em;
}
.muted { color: var(--s-text-secondary); }
.small { font-size: 12px; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }

.conns { display: grid; gap: 10px; grid-template-columns: repeat(auto-fit, minmax(110px, 1fr)); }
.conn {
  display: grid;
  gap: 2px;
  padding: 10px 12px;
  border: 1px solid var(--s-border);
  border-radius: 10px;
  background: var(--s-bg-surface-alt);
}
.conn span { font-size: 11px; color: var(--s-text-secondary); }
.conn strong { font-size: 20px; font-weight: 600; font-variant-numeric: tabular-nums; }
.conn strong.bad { color: var(--s-danger); }

.split { display: grid; gap: 18px; grid-template-columns: repeat(auto-fit, minmax(min(210px, 100%), 1fr)); }
.split h3 {
  margin: 0 0 8px;
  font-size: 11px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--s-text-muted);
}

.rank { display: grid; gap: 8px; margin: 0; padding: 0; list-style: none; }
.rank li { display: grid; grid-template-columns: minmax(0, 1fr) 90px 50px 60px; align-items: center; gap: 10px; font-size: 12px; }
.rank.plain li { grid-template-columns: minmax(0, 1fr) 90px 60px; }
.rank.tight li { grid-template-columns: minmax(0, 1fr) 46px 52px; }
.rank.hosts li { grid-template-columns: minmax(0, 1fr) 80px 92px 92px 56px; }
.rank li.current .rank-name { font-weight: 600; color: var(--s-text); }
.rank-name { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.ip-link { cursor: pointer; }
.rank-host { color: var(--s-text-secondary); }
.rank-bar { height: 6px; border-radius: 999px; background: var(--s-bg-hover); overflow: hidden; }
.rank-bar span { display: block; height: 100%; border-radius: 999px; background: var(--s-accent); }
.rank-count, .rank-bytes, .rank-errors, .rank-share {
  text-align: right;
  color: var(--s-text-secondary);
  font-variant-numeric: tabular-nums;
}
.rank-errors.bad { color: var(--s-danger); }
.rank-head {
  font-size: 10px;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--s-text-muted);
  white-space: nowrap;
}
</style>
