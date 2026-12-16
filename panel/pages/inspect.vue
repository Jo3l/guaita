<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
// The inspector: what the core captured for one host, read like a browser's developer tools.
// The list is Chrome's Network panel (method, name, status, type, size, time and its type
// filters); the detail is its request view (headers, payload, preview, response, timing).
import { useGeo } from "~/composables/useGeo";
import type { ResponseMode } from "~/types/hosts";

definePageMeta({ alias: ["/flows"] });

type FlowKind = "doc" | "css" | "js" | "img" | "font" | "media" | "fetch" | "ws" | "other";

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
  kind: FlowKind;
  content_type: string | null;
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
  /** Base64 of a binary body small enough to inline: what the image preview draws. */
  body_b64: string | null;
  body_truncated: boolean;
  decode_error: string | null;
};

type HostRow = {
  id: string;
  hostname: string;
  response?: ResponseMode;
  upstream?: string;
  inspect?: boolean;
};

const { t, locale } = useI18n();
const { resolve, flag } = useGeo();

const hosts = ref<HostRow[]>([]);
const hostId = ref("");
const selectedIp = ref("");
const flows = ref<FlowSummary[]>([]);
const selected = ref<FlowSummary | null>(null);
const detail = ref<FlowDetail | null>(null);
const detailError = ref<string | null>(null);
const loading = ref(true);
const error = ref<string | null>(null);
const live = ref(true);
const detailTab = ref("headers");
const kindFilter = ref<FlowKind | "all">("all");
const search = ref("");

// Inspection is the host's own switch: it saves on change, locks while in flight and goes back
// where the server has it when the write fails.
const hostInspect = ref(true);
const savingInspect = ref(false);

const detailPanes = computed(() => [
  { name: "headers", label: t("flows.tabHeaders") },
  { name: "payload", label: t("flows.tabPayload") },
  { name: "preview", label: t("flows.tabPreview") },
  { name: "response", label: t("flows.tabResponse") },
  { name: "timing", label: t("flows.tabTiming") },
]);

const kindOptions = computed<{ value: FlowKind | "all"; label: string }[]>(() => [
  { value: "all", label: t("flows.filterAll") },
  { value: "doc", label: t("flows.kindDoc") },
  { value: "css", label: t("flows.kindCss") },
  { value: "js", label: t("flows.kindJs") },
  { value: "img", label: t("flows.kindImg") },
  { value: "font", label: t("flows.kindFont") },
  { value: "media", label: t("flows.kindMedia") },
  { value: "fetch", label: t("flows.kindFetch") },
  { value: "ws", label: t("flows.kindWs") },
  { value: "other", label: t("flows.kindOther") },
]);

const proxyHosts = computed(() =>
  hosts.value.filter((host) => (host.response ?? "proxy") === "proxy" && (host.upstream ?? "").trim()),
);
const hostOptions = computed(() => proxyHosts.value.map((h) => ({ label: h.hostname, value: h.id })));
const currentHost = computed(() => hosts.value.find((host) => host.id === hostId.value) ?? null);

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
  hostInspect.value = currentHost.value?.inspect ?? true;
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
  ipGroups.value.map((g) => ({ label: `${flag(g.ip)}  ${g.ip} · ${g.count}`, value: g.ip })),
);

/** Requests of the chosen host and visitor, filtered the way the Network panel does. */
const requests = computed(() => {
  const needle = search.value.trim().toLowerCase();
  return hostFlows.value
    .filter((f) => ipOf(f) === selectedIp.value)
    .filter((f) => kindFilter.value === "all" || f.kind === kindFilter.value)
    .filter((f) => !needle || f.path.toLowerCase().includes(needle))
    .sort((a, b) => b.started_at_ms - a.started_at_ms);
});

const kindCounts = computed(() => {
  const counts = new Map<string, number>();
  for (const flow of hostFlows.value.filter((f) => ipOf(f) === selectedIp.value)) {
    counts.set(flow.kind, (counts.get(flow.kind) ?? 0) + 1);
  }
  return counts;
});

const requestColumns = computed(() => [
  { key: "method", label: t("flows.colMethod"), width: 74 },
  { key: "path", label: t("flows.colName") },
  { key: "status", label: t("flows.colStatus"), width: 88 },
  { key: "kind", label: t("flows.colType"), width: 104 },
  { key: "size", label: t("flows.colSize"), width: 84, align: "right" as const },
  { key: "ms", label: t("flows.colMs"), width: 72, align: "right" as const },
]);

function statusVariant(status: number | null) {
  if (status === null) return "danger";
  if (status >= 500) return "danger";
  if (status >= 400) return "warning";
  if (status >= 300) return "info";
  return "success";
}

function kindLabel(kind: FlowKind): string {
  const key = `flows.kind${kind.charAt(0).toUpperCase()}${kind.slice(1)}`;
  return t(key);
}

function compact(value: number) {
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB`;
  return `${(value / 1024 / 1024).toFixed(1)} MB`;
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
      api<{ hosts: HostRow[] }>("/admin/api/hosts"),
      api<{ flows: FlowSummary[] }>("/admin/api/flows?limit=300"),
    ]);
    hosts.value = list.hosts;
    flows.value = data.flows;
    if (!hostId.value && proxyHosts.value[0]) hostId.value = proxyHosts.value[0].id;
    if (!selectedIp.value) selectedIp.value = firstIpFor(hostId.value);
    hostInspect.value = currentHost.value?.inspect ?? true;
    error.value = null;
  } catch (err) {
    error.value = err instanceof Error ? err.message : String(err);
  } finally {
    loading.value = false;
  }
}

async function setInspect(next: boolean) {
  const id = hostId.value;
  if (!id || savingInspect.value) return;
  const previous = hostInspect.value;
  savingInspect.value = true;
  hostInspect.value = next;
  try {
    const res = await apiFetch(`/admin/api/hosts/${encodeURIComponent(id)}`, {
      method: "PATCH",
      headers: { "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify({ inspect: next }),
    });
    if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
    const host = hosts.value.find((row) => row.id === id);
    if (host) host.inspect = next;
    error.value = null;
  } catch (err) {
    hostInspect.value = previous;
    error.value = t("flows.inspectSaveError", {
      error: err instanceof Error ? err.message : String(err),
    });
  } finally {
    savingInspect.value = false;
  }
}

async function open(flow: FlowSummary) {
  selected.value = flow;
  detail.value = null;
  detailError.value = null;
  detailTab.value = "headers";
  try {
    detail.value = await api<FlowDetail>(`/admin/api/flows/${flow.id}`);
  } catch (err) {
    detailError.value = err instanceof Error ? err.message : String(err);
  }
}

/** The query string as a list, the way the Payload pane shows it. */
const queryParams = computed<[string, string][]>(() => {
  const path = selected.value?.path ?? "";
  const index = path.indexOf("?");
  if (index < 0) return [];
  return path
    .slice(index + 1)
    .split("&")
    .filter(Boolean)
    .map((pair) => {
      const [key, ...rest] = pair.split("=");
      let value = rest.join("=");
      try {
        value = decodeURIComponent(value);
      } catch {
        // A malformed escape is shown exactly as it arrived.
      }
      return [key ?? "", value] as [string, string];
    });
});

const contentType = computed(() => (detail.value?.content_type ?? "").toLowerCase());
const isHtml = computed(
  () => contentType.value.startsWith("text/html") || contentType.value.startsWith("application/xhtml"),
);
const isSvg = computed(() => contentType.value.includes("svg"));
const isImage = computed(() => contentType.value.startsWith("image/"));
const isRaster = computed(() => isImage.value && !isSvg.value);

/// JS, CSS and JSON get the code view: re-indented and coloured. HTML keeps its sandbox frame,
/// because the point of a preview is to see the page, not to read it.
const codeLang = computed(() => codeLanguageFor(contentType.value));
const codeHtml = computed(() => {
  const body = detail.value?.body ?? "";
  if (!codeLang.value || !body) return "";
  return highlightCode(body, codeLang.value);
});

/// The SVG travels as text, so it is drawn from its own source. An `<img>` runs no script inside it.
const svgSrc = computed(() =>
  isSvg.value && detail.value?.body ? textDataUrl("image/svg+xml", detail.value.body) : "",
);

/// A raster image only exists in the capture if the core kept its bytes.
const imageSrc = computed(() => {
  const bytes = detail.value?.body_b64;
  if (!isRaster.value || !bytes) return "";
  return binaryDataUrl(contentType.value || "application/octet-stream", bytes);
});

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

    <div v-if="!proxyHosts.length && !loading" class="empty-hosts">
      <span class="mdi mdi-server-network-off" />
      <p>{{ $t("flows.noHosts") }}</p>
    </div>

    <template v-else>
      <section class="toolbar">
        <label class="field">
          <span class="field-label">{{ $t("flows.hostLabel") }}</span>
          <SSelect :model-value="hostId" :options="hostOptions" @update:model-value="changeHost" />
        </label>
        <div class="field inspect-field">
          <span class="field-label">{{ $t("flows.inspectLabel") }}</span>
          <label class="inspect-toggle">
            <SSwitch
              :model-value="hostInspect"
              :disabled="savingInspect || !hostId"
              @update:model-value="setInspect"
            />
            <span class="small">{{ hostInspect ? $t("flows.inspectOn") : $t("flows.inspectOff") }}</span>
          </label>
        </div>
        <label class="field ip-field">
          <span class="field-label">{{ $t("flows.ipLabel") }}</span>
          <SSelect v-model="selectedIp" :options="ipOptions" :disabled="!ipOptions.length" />
        </label>
        <span class="ip-count muted small">{{ $t("flows.ips") }}: {{ ipGroups.length }}</span>
      </section>

      <SAlert v-if="!hostInspect" variant="info" class="block-alert">
        {{ $t("flows.inspectOffHint") }}
      </SAlert>

      <section class="filters">
        <button
          v-for="option in kindOptions"
          :key="option.value"
          type="button"
          class="chip"
          :class="{ active: kindFilter === option.value }"
          @click="kindFilter = option.value"
        >
          {{ option.label }}
          <span v-if="option.value !== 'all' && kindCounts.get(option.value)" class="chip-count">
            {{ kindCounts.get(option.value) }}
          </span>
        </button>
      </section>

      <div class="path-filter">
        <SInput v-model="search" :placeholder="$t('flows.searchPlaceholder')" />
      </div>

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
            <template #cell-method="{ row }">
              <span class="method">{{ row.method }}</span>
            </template>
            <template #cell-path="{ row }">
              <span class="mono path" :title="row.path">{{ row.path }}</span>
            </template>
            <template #cell-status="{ row }">
              <STag v-if="row.error" variant="danger" size="sm">{{ $t("flows.errorTag") }}</STag>
              <STag v-else-if="row.status === null" variant="info" size="sm">{{ $t("flows.inProgress") }}</STag>
              <STag v-else :variant="statusVariant(row.status)" size="sm">{{ row.status }}</STag>
            </template>
            <template #cell-kind="{ row }">
              <span class="kind">{{ kindLabel(row.kind) }}</span>
            </template>
            <template #cell-size="{ row }">
              <span class="mono muted">{{ compact(row.response_bytes) }}</span>
            </template>
            <template #cell-ms="{ row }">
              <span class="mono muted">{{ row.duration_ms ?? "—" }}</span>
            </template>
            <template #empty>
              <span class="muted">
                {{ kindFilter === "all" && !search ? $t("flows.noFlows") : $t("flows.noMatch") }}
              </span>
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
              <span class="mono detail-url">{{ selected.method }} {{ selected.path }}</span>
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
              <STabs v-model="detailTab" :panes="detailPanes" variant="card">
                <STabPane name="headers" :active="detailTab === 'headers'">
                  <h4>{{ $t("flows.general") }}</h4>
                  <dl>
                    <dt>{{ $t("flows.requestUrl") }}</dt>
                    <dd class="mono">{{ detail.path }}</dd>
                    <dt>{{ $t("flows.requestMethod") }}</dt>
                    <dd class="mono">{{ detail.method }}</dd>
                    <dt>{{ $t("flows.statusCode") }}</dt>
                    <dd class="mono">
                      {{ detail.status ?? "—" }}
                      <span v-if="detail.content_type" class="muted">· {{ detail.content_type }}</span>
                    </dd>
                    <dt>{{ $t("flows.remoteAddress") }}</dt>
                    <dd class="mono">{{ detail.upstream }}</dd>
                    <dt>{{ $t("flows.timingTotal") }}</dt>
                    <dd class="mono">{{ detail.duration_ms ?? "—" }} ms</dd>
                  </dl>

                  <h4>{{ $t("flows.responseHeaders") }}</h4>
                  <dl>
                    <template v-for="[name, value] in detail.response_headers" :key="`r-${name}`">
                      <dt>{{ name }}</dt><dd>{{ value }}</dd>
                    </template>
                  </dl>

                  <h4>{{ $t("flows.requestHeaders") }}</h4>
                  <dl>
                    <template v-for="[name, value] in detail.request_headers" :key="`q-${name}`">
                      <dt>{{ name }}</dt><dd>{{ value }}</dd>
                    </template>
                  </dl>
                </STabPane>

                <STabPane name="payload" :active="detailTab === 'payload'">
                  <h4>{{ $t("flows.queryString") }}</h4>
                  <dl v-if="queryParams.length">
                    <template v-for="[name, value] in queryParams" :key="`p-${name}`">
                      <dt>{{ name }}</dt><dd>{{ value }}</dd>
                    </template>
                  </dl>
                  <p v-else class="muted small">{{ $t("flows.noQuery") }}</p>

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

                <STabPane name="preview" :active="detailTab === 'preview'">
                  <p class="muted small preview-hint">{{ $t("flows.previewHint") }}</p>

                  <!-- Una imagen se dibuja, no se imprime: el SVG desde su propio texto (un
                       `<img>` no ejecuta scripts) y el resto desde los bytes del core. -->
                  <img
                    v-if="isSvg && svgSrc"
                    class="preview-image"
                    :src="svgSrc"
                    :alt="detail.path"
                  />
                  <template v-else-if="isRaster">
                    <img
                      v-if="imageSrc"
                      class="preview-image"
                      :src="imageSrc"
                      :alt="detail.path"
                    />
                    <p v-else class="muted small">{{ $t("flows.previewImageMissing") }}</p>
                  </template>
                  <iframe
                    v-else-if="isHtml && detail.body"
                    class="preview-frame"
                    sandbox=""
                    referrerpolicy="no-referrer"
                    :srcdoc="detail.body"
                  />
                  <!-- JS, CSS y JSON: reindentado y con color, que es como se lee un cuerpo
                       minificado. El texto va escapado dentro de `highlightCode`. -->
                  <pre v-else-if="codeLang && detail.body" class="code" v-html="codeHtml" />
                  <p v-else-if="detail.binary" class="muted small">{{ $t("flows.previewBinary") }}</p>
                  <pre v-else class="body">{{ detail.body || $t("flows.emptyBody") }}</pre>
                  <p v-if="detail.body_truncated" class="muted small">{{ $t("flows.previewTruncated") }}</p>
                </STabPane>

                <STabPane name="response" :active="detailTab === 'response'">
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

                <STabPane name="timing" :active="detailTab === 'timing'">
                  <dl>
                    <dt>{{ $t("flows.timingTotal") }}</dt>
                    <dd class="mono">{{ detail.duration_ms ?? "—" }} ms</dd>
                    <dt>{{ $t("flows.timingRequest") }}</dt>
                    <dd class="mono">{{ compact(detail.request_bytes) }}</dd>
                    <dt>{{ $t("flows.timingResponse") }}</dt>
                    <dd class="mono">{{ compact(detail.response_bytes) }}</dd>
                    <dt>{{ $t("flows.timingCaptured") }}</dt>
                    <dd class="mono">{{ compact(detail.body_captured) }}</dd>
                    <dt>{{ $t("flows.timingStarted") }}</dt>
                    <dd class="mono">{{ new Date(detail.started_at_ms).toLocaleString(locale) }}</dd>
                    <dt>{{ $t("flows.colType") }}</dt>
                    <dd>
                      {{ kindLabel(detail.kind) }}
                      <span v-if="detail.content_type" class="muted">· {{ detail.content_type }}</span>
                    </dd>
                  </dl>
                  <p class="muted small">{{ $t("flows.timingHint") }}</p>
                </STabPane>
              </STabs>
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
.inspect-field { min-width: 0; }
.inspect-toggle { display: inline-flex; align-items: center; gap: 8px; height: 34px; }
.field-label { font-size: 12px; color: var(--s-text-secondary); }
.ip-count { align-self: center; margin-left: auto; }
.small { font-size: 12px; }
.muted { color: var(--s-text-secondary); }
.mono { font-family: var(--s-font-mono, ui-monospace, monospace); }

.filters { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.chip {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 4px 10px;
  border: 1px solid var(--s-border);
  border-radius: 999px;
  background: var(--s-bg-surface);
  color: var(--s-text-secondary);
  font-size: 12px;
  cursor: pointer;
}
.chip:hover { color: var(--s-text); background: var(--s-bg-hover); }
.chip.active {
  border-color: var(--s-accent);
  color: var(--s-text-inverse);
  background: var(--s-accent);
}
.chip-count { font-size: 11px; opacity: 0.75; }
.path-filter { max-width: 420px; }
.path-filter :deep(.s-input-wrap) { width: 100%; }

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
.kind { font-size: 12px; color: var(--s-text-secondary); }
.path { display: block; overflow: hidden; text-overflow: ellipsis; }

.detail-head { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; margin-bottom: 4px; }
.detail-url { overflow: hidden; text-overflow: ellipsis; min-width: 0; }
.meta-line { display: flex; gap: 6px; flex-wrap: wrap; align-items: baseline; margin: 0 0 10px; }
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
  max-height: 320px;
  overflow: auto;
  white-space: pre-wrap;
  word-break: break-all;
}
.preview-frame {
  width: 100%;
  height: 320px;
  margin-top: 6px;
  border: 1px solid var(--s-border);
  border-radius: 8px;
  background: #fff;
}

/* La imagen se ve entera o encogida, nunca recortada, y sobre el fondo del tema porque un PNG
   con transparencia se pierde sobre blanco. */
.preview-image {
  display: block;
  max-width: 100%;
  max-height: 420px;
  margin: 6px auto;
  object-fit: contain;
  border: 1px solid var(--s-border);
  border-radius: 8px;
  background: var(--s-bg-input, var(--s-bg));
}

.code {
  margin: 6px 0 0;
  padding: 10px 12px;
  background: var(--s-bg-input, var(--s-bg));
  border: 1px solid var(--s-border);
  border-radius: 8px;
  font-family: var(--s-font-mono, ui-monospace, monospace);
  font-size: 12px;
  line-height: 1.55;
  max-height: 460px;
  overflow: auto;
  tab-size: 2;
  white-space: pre;
}

/* El color de cada token sale de los del tema: cualquier paleta los deja legibles sin que esta
   página conozca un tema concreto. `:deep` porque el HTML lo escribe `v-html`, y un span inyectado
   no lleva el atributo de scoped. */
.code :deep(.tok-kw) {
  color: var(--s-accent);
  font-weight: 600;
}
.code :deep(.tok-str) {
  color: var(--s-success);
}
.code :deep(.tok-num) {
  color: var(--s-warning);
}
.code :deep(.tok-com) {
  color: var(--s-text-muted);
  font-style: italic;
}
.code :deep(.tok-prop),
.code :deep(.tok-sel) {
  color: var(--s-info);
}
.code :deep(.tok-at) {
  color: var(--s-danger);
}
.code :deep(.tok-punct) {
  color: var(--s-text-secondary);
}
.preview-hint { margin: 0; }
</style>
