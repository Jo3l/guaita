<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
import { useGeo } from "~/composables/useGeo";
import type { ResponseMode } from "~/types/hosts";

type FlowSummary = {
  id: number;
  host_id: string;
  client_ip?: string;
  method: string;
  path: string;
  upstream: string;
  status: number | null;
  started_at_ms: number;
  duration_ms: number | null;
  request_bytes: number;
  response_bytes: number;
  request_captured: number;
  body_captured: number;
  truncated: boolean;
  error: string | null;
};

type FlowDetail = FlowSummary & {
  request_headers: [string, string][];
  response_headers: [string, string][];
  request_body: string;
  request_encoding: string | null;
  request_captured: number;
  request_body_bytes: number;
  request_binary: boolean;
  request_body_truncated: boolean;
  request_decode_error: string | null;
  body: string;
  body_encoding: string | null;
  body_captured: number;
  body_bytes: number;
  binary: boolean;
  body_truncated: boolean;
  decode_error: string | null;
};

const { t, locale } = useI18n();
const { resolve, flag } = useGeo();

const hosts = ref<
  { id: string; hostname: string; response?: ResponseMode; upstream?: string }[]
>([]);
const hostId = ref("");
const selectedIp = ref("");
const flows = ref<FlowSummary[]>([]);
const selected = ref<FlowSummary | null>(null);
const detail = ref<FlowDetail | null>(null);
const detailError = ref<string | null>(null);
const loading = ref(true);
const error = ref<string | null>(null);
const live = ref(true);
const detailTab = ref("request");

const detailPanes = computed(() => [
  { name: "request", label: t("flows.requestBody") },
  { name: "response", label: t("flows.responseBody") },
]);

const proxyHosts = computed(() =>
  hosts.value.filter((host) => (host.response ?? "proxy") === "proxy" && (host.upstream ?? "").trim()),
);
const hostOptions = computed(() =>
  proxyHosts.value.map((h) => ({ label: h.hostname, value: h.id })),
);

function ipOf(flow: FlowSummary): string {
  return flow.client_ip && flow.client_ip.trim() ? flow.client_ip : t("dashboard.unknownIp");
}

/** Busiest IP of a host, to select it by default without waiting for the watchers. */
function firstIpFor(id: string): string {
  const counts = new Map<string, number>();
  for (const flow of flows.value) {
    if (flow.host_id !== id) continue;
    const ip = ipOf(flow);
    counts.set(ip, (counts.get(ip) ?? 0) + 1);
  }
  return [...counts.entries()].sort((a, b) => b[1] - a[1])[0]?.[0] ?? "";
}

function changeHost(value: string | number) {
  hostId.value = String(value);
  selected.value = null;
  detail.value = null;
  selectedIp.value = firstIpFor(hostId.value);
}

const hostFlows = computed(() => flows.value.filter((f) => f.host_id === hostId.value));

const ipGroups = computed(() => {
  const map = new Map<string, { ip: string; count: number; errors: number; last: number }>();
  for (const flow of hostFlows.value) {
    const ip = ipOf(flow);
    const current = map.get(ip);
    const failed = Boolean(flow.error) || (flow.status ?? 0) >= 500;
    if (current) {
      current.count += 1;
      current.last = Math.max(current.last, flow.started_at_ms);
      if (failed) current.errors += 1;
    } else {
      map.set(ip, { ip, count: 1, errors: failed ? 1 : 0, last: flow.started_at_ms });
    }
  }
  return [...map.values()].sort((a, b) => b.count - a.count);
});

const ipOptions = computed(() =>
  ipGroups.value.map((g) => ({
    label: `${flag(g.ip)}  ${g.ip} · ${g.count}`,
    value: g.ip,
  })),
);

const requests = computed(() =>
  hostFlows.value
    .filter((f) => ipOf(f) === selectedIp.value)
    .sort((a, b) => b.started_at_ms - a.started_at_ms),
);

const requestColumns = computed(() => [
  { key: "time", label: t("flows.colTime"), width: 92 },
  { key: "method", label: t("flows.colMethod"), width: 84 },
  { key: "path", label: t("flows.colPath") },
  { key: "status", label: t("flows.colStatus"), width: 92 },
  { key: "ms", label: t("flows.colMs"), width: 72, align: "right" as const },
]);

function statusVariant(status: number | null) {
  if (status === null) return "danger";
  if (status >= 500) return "danger";
  if (status >= 400) return "warning";
  if (status >= 300) return "info";
  return "success";
}

function compact(value: number) {
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB`;
  return `${(value / 1024 / 1024).toFixed(1)} MB`;
}

function timeOf(ms: number) {
  return new Date(ms).toLocaleTimeString(locale.value);
}

async function api<T>(path: string): Promise<T> {
  const res = await apiFetch(path, { headers: { accept: "application/json" } });
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
  return (await res.json()) as T;
}

async function load() {
  loading.value = true;
  try {
    const [list, data] = await Promise.all([
      api<{ hosts: { id: string; hostname: string; response?: ResponseMode; upstream?: string }[] }>(
        "/admin/api/hosts",
      ),
      api<{ flows: FlowSummary[] }>("/admin/api/flows?limit=300"),
    ]);
    hosts.value = list.hosts;
    flows.value = data.flows;
    if (!hostId.value && proxyHosts.value[0]) hostId.value = proxyHosts.value[0].id;
    if (!selectedIp.value) selectedIp.value = firstIpFor(hostId.value);
    error.value = null;
  } catch (err) {
    error.value = err instanceof Error ? err.message : String(err);
  } finally {
    loading.value = false;
  }
}

async function open(flow: FlowSummary) {
  selected.value = flow;
  detail.value = null;
  detailError.value = null;
  try {
    detail.value = await api<FlowDetail>(`/admin/api/flows/${flow.id}`);
  } catch (err) {
    detailError.value = err instanceof Error ? err.message : String(err);
  }
}

// ─── SSE ────────────────────────────────────────────────────────────────────
let source: EventSource | null = null;

function applyEvent(kind: string, payload: string) {
  let flow: FlowSummary | undefined;
  try {
    const parsed = JSON.parse(payload) as { flow?: FlowSummary } & Partial<FlowSummary>;
    flow = parsed.flow ?? (parsed as FlowSummary);
  } catch {
    return;
  }
  if (!flow?.id) return;
  const index = flows.value.findIndex((f) => f.id === flow!.id);
  if (index >= 0) {
    flows.value[index] = { ...flows.value[index], ...flow };
  } else if (kind === "begin" || kind === "finish") {
    flows.value.unshift(flow);
    if (flows.value.length > 500) flows.value.pop();
  }
  if (selected.value?.id === flow.id) {
    selected.value = { ...selected.value, ...flow };
  }
  void resolve(ipOf(flow));
}

function connect() {
  disconnect();
  source = new EventSource("/admin/api/events");
  for (const kind of ["begin", "finish", "fail"]) {
    source.addEventListener(kind, (event) => applyEvent(kind, (event as MessageEvent).data));
  }
  source.onopen = () => {
    error.value = null;
  };
  source.onerror = () => {
    error.value = t("flows.streamError");
  };
}

function disconnect() {
  source?.close();
  source = null;
}

function toggleLive() {
  live.value = !live.value;
  if (live.value) {
    void load();
    connect();
  } else {
    disconnect();
  }
}

// Only fills the selection if there is none yet (e.g. when the first flow arrives).
watch(ipGroups, (groups) => {
  if (selectedIp.value || !groups.length) return;
  selectedIp.value = groups[0].ip;
});

watch(selectedIp, (ip) => {
  selected.value = null;
  detail.value = null;
  if (!ip) return;
  const first = hostFlows.value
    .filter((f) => ipOf(f) === ip)
    .sort((a, b) => b.started_at_ms - a.started_at_ms)[0];
  if (first) void open(first);
});

watchEffect(() => {
  for (const group of ipGroups.value) void resolve(group.ip);
});

onMounted(async () => {
  await load();
  connect();
});

onBeforeUnmount(disconnect);
</script>

<template>
  <div class="page">
    <AppPageHeader :title="$t('flows.title')" :subtitle="$t('flows.subtitle')">
      <STag :variant="live ? 'success' : 'default'">{{ live ? $t("flows.live") : $t("flows.paused") }}</STag>
      <SButton size="sm" :label="live ? $t('flows.pause') : $t('flows.resume')" @click="toggleLive" />
    </AppPageHeader>

    <SAlert v-if="error" variant="warning" closable class="block-alert">{{ error }}</SAlert>

    <div v-if="!hosts.length && !loading" class="empty-hosts">
      <span class="mdi mdi-server-network-off" />
      <p>{{ $t("flows.noHosts") }}</p>
    </div>

    <template v-else>
      <section class="toolbar">
        <label class="field">
          <span class="field-label">{{ $t("flows.hostLabel") }}</span>
          <SSelect :model-value="hostId" :options="hostOptions" @update:model-value="changeHost" />
        </label>
        <label class="field ip-field">
          <span class="field-label">{{ $t("flows.ipLabel") }}</span>
          <SSelect v-model="selectedIp" :options="ipOptions" :disabled="!ipOptions.length" />
        </label>
        <span class="ip-count muted small">{{ $t("flows.ips") }}: {{ ipGroups.length }}</span>
      </section>

      <div class="flow-grid">
        <AppPanel :title="$t('flows.requests')" flush>
          <template v-if="selectedIp" #subtitle>
            <IpDetails :ip="selectedIp" />
          </template>
          <STable
            :data="requests"
            :columns="requestColumns"
            row-key="id"
            :loading="loading"
            @row-click="open"
          >
            <template #cell-time="{ row }">
              <span class="mono muted">{{ timeOf(row.started_at_ms) }}</span>
            </template>
            <template #cell-method="{ row }">
              <span class="method">{{ row.method }}</span>
            </template>
            <template #cell-path="{ row }">
              <span class="mono path">{{ row.path }}</span>
            </template>
            <template #cell-status="{ row }">
              <STag v-if="row.error" variant="danger" size="sm">{{ $t("flows.errorTag") }}</STag>
              <STag v-else-if="row.status === null" variant="info" size="sm">{{ $t("flows.inProgress") }}</STag>
              <STag v-else :variant="statusVariant(row.status)" size="sm">{{ row.status }}</STag>
            </template>
            <template #cell-ms="{ row }">
              <span class="mono muted">{{ row.duration_ms ?? "—" }}</span>
            </template>
            <template #empty>
              <span class="muted">{{ $t("flows.noFlows") }}</span>
            </template>
          </STable>
        </AppPanel>

        <AppPanel
          :title="$t('flows.inspector')"
          :subtitle="selected ? `#${selected.id} · ${selected.method} ${selected.path}` : ''"
        >
          <p v-if="!selected" class="muted small">{{ $t("flows.pickRequest") }}</p>
          <template v-else>
            <div class="detail-head">
              <STag :variant="selected.error ? 'danger' : statusVariant(selected.status)">
                {{ selected.error ? $t("flows.errorTag") : (selected.status ?? $t("flows.inProgress")) }}
              </STag>
              <span class="mono">{{ selected.method }} {{ selected.path }}</span>
              <span class="muted small">
                {{ selected.duration_ms ?? "—" }} ms · {{ compact(selected.response_bytes) }}
              </span>
            </div>
            <p class="muted small meta-line">
              <IpDetails v-if="selected.client_ip?.trim()" :ip="selected.client_ip ?? ''" />
              <span v-else>{{ ipOf(selected) }}</span>
              <span>·</span>
              <span>{{ selected.host_id }}</span>
              <span>→</span>
              <span class="mono">{{ selected.upstream }}</span>
              <span>·</span>
              <span>{{ new Date(selected.started_at_ms).toLocaleString(locale) }}</span>
            </p>

            <SAlert v-if="selected.error" variant="error">{{ selected.error }}</SAlert>
            <SAlert v-if="detailError" variant="error">
              {{ $t("flows.detailError", { error: detailError }) }}
            </SAlert>
            <p v-if="!detail && !detailError" class="muted small">{{ $t("flows.loadingDetail") }}</p>

            <template v-if="detail">
              <STabs v-model="detailTab" :panes="detailPanes" variant="card" />
              <STabPane name="request" :active="detailTab === 'request'">
                <h4>{{ $t("flows.requestHeaders") }}</h4>
                <dl>
                  <template v-for="[name, value] in detail.request_headers" :key="name">
                    <dt>{{ name }}</dt><dd>{{ value }}</dd>
                  </template>
                </dl>
                <h4>
                  {{ $t("flows.requestBody") }}
                  <STag v-if="detail.request_encoding" size="sm" variant="info">{{ detail.request_encoding }}</STag>
                  <STag v-if="detail.request_body_truncated" size="sm" variant="warning">{{ $t("flows.truncated") }}</STag>
                  <STag v-if="detail.request_binary" size="sm" variant="default">{{ $t("flows.binary") }}</STag>
                </h4>
                <p class="muted small">
                  {{ $t("flows.capturedOf", { captured: compact(detail.request_captured), total: compact(detail.request_bytes) }) }}
                  · {{ $t("flows.decoded", { decoded: compact(detail.request_body_bytes) }) }}
                </p>
                <SAlert v-if="detail.request_decode_error" variant="warning">
                  {{ $t("flows.requestDecodeError", { error: detail.request_decode_error }) }}
                </SAlert>
                <pre v-if="!detail.request_binary" class="body">{{ detail.request_body || $t("flows.emptyBody") }}</pre>
                <p v-else class="muted small">{{ $t("flows.requestBinary") }}</p>
              </STabPane>
              <STabPane name="response" :active="detailTab === 'response'">
                <h4>{{ $t("flows.responseHeaders") }}</h4>
                <dl>
                  <template v-for="[name, value] in detail.response_headers" :key="name">
                    <dt>{{ name }}</dt><dd>{{ value }}</dd>
                  </template>
                </dl>
                <h4>
                  {{ $t("flows.responseBody") }}
                  <STag v-if="detail.body_encoding" size="sm" variant="info">{{ detail.body_encoding }}</STag>
                  <STag v-if="detail.body_truncated" size="sm" variant="warning">{{ $t("flows.truncated") }}</STag>
                  <STag v-if="detail.binary" size="sm" variant="default">{{ $t("flows.binary") }}</STag>
                </h4>
                <p class="muted small">
                  {{ $t("flows.capturedOf", { captured: compact(detail.body_captured), total: compact(detail.response_bytes) }) }}
                  · {{ $t("flows.decoded", { decoded: compact(detail.body_bytes) }) }}
                </p>
                <SAlert v-if="detail.decode_error" variant="warning">
                  {{ $t("flows.responseDecodeError", { error: detail.decode_error }) }}
                </SAlert>
                <pre v-if="!detail.binary" class="body">{{ detail.body || $t("flows.emptyBody") }}</pre>
                <p v-else class="muted small">{{ $t("flows.responseBinary") }}</p>
              </STabPane>
            </template>
          </template>
        </AppPanel>
      </div>
    </template>
  </div>
</template>

<style scoped>
.page { display: grid; gap: 16px; }
.block-alert { margin: 0; }
.toolbar {
  display: flex;
  align-items: flex-end;
  gap: 14px;
  flex-wrap: wrap;
  padding: 14px 16px;
  background: var(--s-bg-surface);
  border: 1px solid var(--s-border);
  border-radius: 14px;
  box-shadow: var(--s-shadow);
}
.field { display: grid; gap: 5px; min-width: 220px; }
.field.ip-field { min-width: 260px; }
.field-label { font-size: 12px; color: var(--s-text-secondary); }
.ip-count { align-self: center; margin-left: auto; }
.small { font-size: 12px; }
.muted { color: var(--s-text-secondary); }
.mono { font-family: var(--s-font-mono, ui-monospace, monospace); }
.empty-hosts {
  display: grid;
  place-items: center;
  gap: 10px;
  padding: 64px 24px;
  background: var(--s-bg-surface);
  border: 1px dashed var(--s-border);
  border-radius: 14px;
  color: var(--s-text-secondary);
}
.empty-hosts .mdi { font-size: 42px; color: var(--s-text-muted); }
.empty-hosts p { margin: 0; font-size: 13px; }

.flow-grid {
  display: grid;
  grid-template-columns: minmax(0, 1.05fr) minmax(0, 1fr);
  gap: 16px;
  align-items: start;
}
@media (max-width: 1100px) {
  .flow-grid { grid-template-columns: 1fr; }
}

.method { font-weight: 650; font-size: 12px; letter-spacing: 0.02em; }
.path { display: block; overflow: hidden; text-overflow: ellipsis; }

.detail-head { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; margin-bottom: 4px; }
.meta-line { display: flex; gap: 6px; flex-wrap: wrap; align-items: baseline; margin: 0 0 10px; }
.detail-head .mono { overflow: hidden; text-overflow: ellipsis; }
h4 {
  display: flex;
  align-items: center;
  gap: 6px;
  margin: 14px 0 6px;
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: 0.07em;
  color: var(--s-text-secondary);
}
dl { margin: 0; display: grid; grid-template-columns: minmax(90px, auto) 1fr; gap: 4px 10px; font-size: 12px; }
dt { color: var(--s-text-muted); }
dd { margin: 0; word-break: break-all; }
.body {
  margin: 6px 0 0;
  padding: 12px;
  background: var(--s-bg-input, var(--s-bg));
  border: 1px solid var(--s-border);
  border-radius: 8px;
  font-size: 12px;
  max-height: 260px;
  overflow: auto;
  white-space: pre-wrap;
  word-break: break-all;
}
</style>
