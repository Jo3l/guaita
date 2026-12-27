<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
import type { DiagramHost, NginxStatus } from "~/types/hosts";
import type { NetworkSnapshot } from "~/types/network";
import type { TunnelStatus } from "~/types/tunnel";
import { useGeo } from "~/composables/useGeo";

type Health = {
  status: string;
  name: string;
  version: string;
  uptime_s: number;
  license: string;
  hosts_port: number;
  https_port: number;
};

type FlowEvent = {
  kind: string;
  flow: {
    id: number;
    host_id: string;
    client_ip?: string;
    status: number | null;
    error: string | null;
  };
};

type TrafficHistory = {
  minutes: { t: number; requests: number; bytes: number }[];
  totals: { requests: number; bytes: number; s2xx: number; s3xx: number; s4xx: number; s5xx: number };
  retain_minutes: number;
};

type IpEntry = {
  ip: string;
  count: number;
  errors: number;
  last: number;
  host: string;
};

const { t } = useI18n();
const { resolve } = useGeo();
const { state: auth } = useAuth();

const health = ref<Health | null>(null);
const hosts = ref<DiagramHost[]>([]);
// The diagram only draws hosts that forward; the default and the 404/444 ones have no target.
const diagramHosts = computed(() =>
  hosts.value.filter((host) => (host.response ?? "proxy") === "proxy" && host.upstream.trim()),
);
const nginx = ref<NginxStatus | null>(null);
const network = ref<NetworkSnapshot | null>(null);
const tunnel = ref<TunnelStatus | null>(null);
const history = ref<TrafficHistory | null>(null);
const error = ref<string | null>(null);
const loading = ref(true);

// ─── Statistics accumulated in this browser since the dashboard was opened ───
const total = ref(0);
const errors = ref(0);
const beganAt = ref(Date.now());
const ipMap = reactive(new Map<string, IpEntry>());
const flowIp = new Map<number, string>();
const begins: number[] = [];
const nowTick = ref(Date.now());

const rate = computed(() => {
  const since = nowTick.value - 60_000;
  return begins.filter((ms) => ms >= since).length;
});

const uniqueIps = computed(() => ipMap.size);

const errorRate = computed(() =>
  total.value === 0 ? "0%" : `${((errors.value / total.value) * 100).toFixed(1)}%`,
);

const ipRows = computed(() =>
  [...ipMap.values()].sort((a, b) => b.count - a.count).slice(0, 12),
);

const maxIp = computed(() => ipRows.value[0]?.count ?? 1);

function share(count: number) {
  return total.value ? Math.round((count / total.value) * 100) : 0;
}

function relative(ms: number) {
  const seconds = Math.max(0, Math.round((nowTick.value - ms) / 1000));
  if (seconds < 5) return "now";
  if (seconds < 60) return `${seconds}s`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m`;
  return `${Math.floor(minutes / 60)}h`;
}

function account(flow: FlowEvent["flow"], kind: string) {
  const ip = flow.client_ip && flow.client_ip.trim() ? flow.client_ip : t("dashboard.unknownIp");
  const known = flowIp.get(flow.id);
  flowIp.set(flow.id, known ?? ip);
  const key = known ?? ip;

  if (kind === "begin") {
    if (known) return;
    total.value += 1;
    begins.push(Date.now());
    if (begins.length > 2000) begins.splice(0, begins.length - 2000);
    const entry = ipMap.get(key);
    if (entry) {
      entry.count += 1;
      entry.last = Date.now();
      entry.host = flow.host_id;
    } else {
      ipMap.set(key, { ip: key, count: 1, errors: 0, last: Date.now(), host: flow.host_id });
      void resolve(key);
    }
    return;
  }

  if (kind === "finish" || kind === "fail") {
    const failed = kind === "fail" || Boolean(flow.error) || (flow.status ?? 0) >= 500;
    if (failed) {
      errors.value += 1;
      const entry = ipMap.get(key);
      if (entry) entry.errors += 1;
    }
  }
}

let source: EventSource | null = null;

function connect() {
  source?.close();
  source = new EventSource("/admin/api/events");
  for (const kind of ["begin", "finish", "fail"]) {
    source.addEventListener(kind, (event) => {
      try {
        const data = JSON.parse((event as MessageEvent).data) as FlowEvent;
        if (data.flow) account(data.flow, kind);
      } catch {
        // malformed event: ignored
      }
    });
  }
  source.onerror = () => {
    // EventSource reconnects on its own.
  };
}

function disconnect() {
  source?.close();
  source = null;
}

async function get<T>(path: string): Promise<T> {
  const res = await apiFetch(path, { headers: { accept: "application/json" } });
  if (!res.ok) throw new Error(`${res.status} ${res.statusText} en ${path}`);
  return (await res.json()) as T;
}

async function refresh(quiet = false) {
  if (!quiet) loading.value = true;
  try {
    const [h, hs, st, net, hist, tn] = await Promise.all([
      get<Health>("/admin/api/health"),
      get<{ hosts: DiagramHost[] }>("/admin/api/hosts"),
      get<NginxStatus>("/admin/api/nginx/status"),
      get<NetworkSnapshot>("/admin/api/system/network"),
      get<TrafficHistory>("/admin/api/stats/history?hours=24"),
      get<TunnelStatus>("/admin/api/system/tunnel"),
    ]);
    health.value = h;
    hosts.value = hs.hosts;
    nginx.value = st;
    network.value = net;
    history.value = hist;
    tunnel.value = tn;
    error.value = null;
  } catch (err) {
    error.value = err instanceof Error ? err.message : String(err);
  } finally {
    if (!quiet) loading.value = false;
  }
}

function humanBytes(bytes: number) {
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let value = bytes / 1024;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${value.toFixed(value >= 10 ? 0 : 1)} ${units[unit]}`;
}

const historyErrorShare = computed(() => {
  const totals = history.value?.totals;
  if (!totals || totals.requests === 0) return "0%";
  return `${(((totals.s4xx + totals.s5xx) / totals.requests) * 100).toFixed(1)}%`;
});

const columns = computed(() => [
  { key: "ip", label: t("dashboard.colIp") },
  { prop: "count", label: t("dashboard.colRequests"), width: 140 },
  { key: "share", label: t("dashboard.colShare"), width: 160 },
  { key: "last", label: t("dashboard.colLast"), width: 120 },
  { key: "state", label: t("dashboard.colStatus"), width: 110 },
]);

let poll: ReturnType<typeof setInterval> | null = null;
let clock: ReturnType<typeof setInterval> | null = null;

onMounted(() => {
  void refresh();
  connect();
  poll = setInterval(() => void refresh(true), 30_000);
  clock = setInterval(() => (nowTick.value = Date.now()), 5_000);
});

onBeforeUnmount(() => {
  disconnect();
  if (poll) clearInterval(poll);
  if (clock) clearInterval(clock);
});
</script>

<template>
  <div class="page">
    <AppPageHeader :title="$t('dashboard.title')" :subtitle="$t('dashboard.subtitle')">
      <SButton
        v-if="auth.role === 'admin'"
        :label="$t('hosts.add')"
        icon="mdi-plus"
        variant="primary"
        @click="navigateTo('/hosts/new')"
      />
    </AppPageHeader>

    <SAlert v-if="error" variant="error" closable class="block-alert">
      {{ $t("environment.noConnection", { error }) }}
    </SAlert>

    <SAlert v-if="network?.hidden_traffic" variant="warning" class="block-alert">
      {{ $t("dashboard.hiddenTraffic", { ip: network.hidden_traffic.ip, requests: network.hidden_traffic.requests }) }}
      <NuxtLink to="/networking" class="link">{{ $t("dashboard.hiddenTrafficLink") }}</NuxtLink>
    </SAlert>

    <section class="stats">
      <AppStat
        :label="$t('dashboard.statRequests')"
        :value="total"
        icon="mdi-swap-horizontal"
        tone="accent"
        :hint="$t('dashboard.sinceLoad')"
      />
      <AppStat
        :label="$t('dashboard.statRate')"
        :value="rate"
        icon="mdi-speedometer"
        tone="info"
        :hint="$t('dashboard.lastMinute')"
      />
      <AppStat
        :label="$t('dashboard.statIps')"
        :value="uniqueIps"
        icon="mdi-ip-network-outline"
        tone="success"
        :hint="$t('dashboard.sinceLoad')"
      />
      <AppStat
        :label="$t('dashboard.statErrors')"
        :value="errorRate"
        icon="mdi-alert-circle-outline"
        :tone="errors > 0 ? 'danger' : 'muted'"
        :hint="$t('dashboard.lastMinute')"
      />
    </section>

    <AppPanel :title="$t('dashboard.historyTitle')" :subtitle="$t('dashboard.historySub')">
      <template #actions>
        <SButton
          size="sm"
          icon="mdi-chart-timeline-variant"
          :label="$t('monitor.open')"
          @click="navigateTo('/monitoring')"
        />
      </template>
      <div class="history">
        <div class="history-numbers">
          <div class="number">
            <span class="muted small">{{ $t("dashboard.historyRequests") }}</span>
            <strong>{{ history?.totals.requests ?? 0 }}</strong>
          </div>
          <div class="number">
            <span class="muted small">{{ $t("dashboard.historyBytes") }}</span>
            <strong>{{ humanBytes(history?.totals.bytes ?? 0) }}</strong>
          </div>
          <div class="number">
            <span class="muted small">{{ $t("dashboard.historyErrors") }}</span>
            <strong>{{ historyErrorShare }}</strong>
          </div>
        </div>
        <TrafficChart :points="history?.minutes ?? []" :hours="24" />
      </div>
    </AppPanel>

    <TopologyCanvas
      :hosts="diagramHosts"
      :nginx="nginx"
      :hosts-port="health?.hosts_port ?? 80"
      :https-port="health?.https_port ?? 443"
      :networks="network?.interfaces ?? []"
      :has-tailscale="network?.has_tailscale ?? false"
      :tailscale="network?.tailscale ?? []"
      :public-ip="network?.public_ip?.address ?? null"
      :hidden-traffic="network?.hidden_traffic ?? null"
      :tunnel="
        tunnel && tunnel.enabled && tunnel.configured
          ? {
              active: true,
              running: tunnel.running,
              restarts: tunnel.restarts,
              source: tunnel.source,
            }
          : null
      "
      @open="navigateTo('/hosts')"
    />

    <AppPanel :title="$t('dashboard.trafficTitle')" :subtitle="$t('dashboard.trafficSub')" flush>
      <template #actions>
        <STag size="sm" variant="success" class="live-tag">{{ $t("flows.live") }}</STag>
      </template>
      <STable
        :data="ipRows"
        :columns="columns"
        row-key="ip"
        :loading="loading && ipRows.length === 0"
      >
        <template #cell-ip="{ row }">
          <IpDetails class="mono" :ip="row.ip" />
        </template>
        <template #cell-count="{ row }">
          <span class="count">{{ row.count }}</span>
          <span class="muted small"> · {{ share(row.count) }}%</span>
        </template>
        <template #cell-share="{ row }">
          <span class="share">
            <span class="share-bar">
              <span class="share-fill" :style="{ width: `${(row.count / maxIp) * 100}%` }" />
            </span>
          </span>
        </template>
        <template #cell-last="{ row }">
          <span class="muted">{{ relative(row.last) }}</span>
        </template>
        <template #cell-state="{ row }">
          <STag :variant="row.errors > 0 ? 'danger' : 'success'" size="sm">
            {{ row.errors > 0 ? $t("dashboard.errors", { n: row.errors }) : "ok" }}
          </STag>
        </template>
        <template #empty>
          <span class="muted">{{ $t("dashboard.noTraffic") }}</span>
        </template>
      </STable>
    </AppPanel>
  </div>
</template>

<style scoped>
.page { display: grid; gap: 16px; }
.block-alert { margin: 0; }
.stats {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
  gap: 14px;
}
.muted { color: var(--s-text-secondary); }
.small { font-size: 12px; }
.mono { font-family: var(--s-font-mono, ui-monospace, monospace); }
.history { display: grid; gap: 12px; }
.history-numbers { display: flex; flex-wrap: wrap; gap: 24px; }
.number { display: grid; gap: 2px; }
.number strong { font-size: 20px; font-variant-numeric: tabular-nums; }
.count { font-weight: 600; font-variant-numeric: tabular-nums; }
.share { display: flex; align-items: center; width: 100%; }
.share-bar {
  display: block;
  width: 100%;
  height: 6px;
  border-radius: 999px;
  background: var(--s-bg-hover);
  overflow: hidden;
}
.share-fill {
  display: block;
  height: 100%;
  border-radius: 999px;
  background: linear-gradient(90deg, var(--s-accent), var(--s-accent-hover));
}
.live-tag { letter-spacing: 0.04em; }
</style>
