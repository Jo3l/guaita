<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
import type { HostConfig, NginxStatus, Preflight } from "~/types/hosts";
import { reactive } from "vue";

const { t, locale } = useI18n();
const { state: auth } = useAuth();

const hosts = ref<HostConfig[]>([]);
const status = ref<NginxStatus | null>(null);
const loading = ref(true);
const error = ref<string | null>(null);
const confirmDelete = ref(false);
const target = ref<HostConfig | null>(null);
const deleting = ref(false);

const preflightOpen = ref(false);
const preflightLoading = ref(false);
const preflightError = ref<string | null>(null);
const preflight = ref<Preflight | null>(null);

const columns = computed(() => [
  { key: "hostname", label: t("hosts.colHostname") },
  { key: "response", label: t("hosts.colResponse") },
  { prop: "id", label: t("hosts.colId"), width: 100 },
  { key: "inspect", label: t("hosts.colInspect"), width: 172 },
  { key: "enabled", label: t("hosts.colStatus"), width: 100 },
  { key: "row-actions", label: "", width: 92, align: "right" as const },
]);

const menu = reactive({ visible: false, x: 0, y: 0, row: null as HostConfig | null });

async function load(quiet = false) {
  if (!quiet) loading.value = true;
  try {
    const [list, nginx] = await Promise.all([
      apiJson<{ hosts: HostConfig[] }>("/admin/api/hosts"),
      apiJson<NginxStatus>("/admin/api/nginx/status"),
    ]);
    hosts.value = list.hosts;
    status.value = nginx;
    error.value = null;
  } catch (err) {
    error.value = message(err);
  } finally {
    if (!quiet) loading.value = false;
  }
}

function message(err: unknown) {
  return err instanceof Error ? err.message : String(err);
}

function openHost(host: HostConfig) {
  menu.visible = false;
  navigateTo(`/hosts/${host.id}`);
}

function openTab(host: HostConfig, tab: string) {
  menu.visible = false;
  navigateTo(`/hosts/${host.id}?tab=${tab}`);
}

function openCreate() {
  navigateTo("/hosts/new");
}

function askDelete(host: HostConfig) {
  menu.visible = false;
  target.value = host;
  confirmDelete.value = true;
}

async function destroy() {
  if (!target.value) return;
  deleting.value = true;
  try {
    await apiJson(`/admin/api/hosts/${target.value.id}`, { method: "DELETE" });
    confirmDelete.value = false;
    target.value = null;
    await load(true);
  } catch (err) {
    error.value = message(err);
  } finally {
    deleting.value = false;
  }
}

function openMenu(row: HostConfig, event: MouseEvent) {
  menu.visible = true;
  menu.x = event.clientX;
  menu.y = event.clientY;
  menu.row = row;
}

function closeMenu() {
  menu.visible = false;
}

function responseText(host: HostConfig) {
  if (host.response === "redirect") return `${host.redirect_code} → ${host.redirect_to}`;
  if (host.response === "not_found") return t("hosts.responseNotFound");
  if (host.response === "no_response") return t("hosts.responseNoResponse");
  if (host.response === "html") return t("hosts.responseHtml");
  return host.upstream || "—";
}

function responseVariant(host: HostConfig) {
  if (host.response === "not_found") return "warning";
  if (host.response === "no_response") return "danger";
  return "info";
}

/** Edge URL: the port is only rendered if it is not the scheme's default. */
function edgeUrl(scheme: "http" | "https", target: string) {
  const port = scheme === "https" ? status.value?.https_port : status.value?.hosts_port;
  const standard = scheme === "https" ? 443 : 80;
  return `${scheme}://${target}${port && port !== standard ? `:${port}` : ""}`;
}

/** Where the host's hostname points to. The `_` wildcard and the `*` ones are not navigable. */
function hostUrl(host: HostConfig) {
  const name = (host.hostname ?? "").trim();
  if (!name || name === "_" || name.includes("*")) return null;
  return edgeUrl(host.tls ? "https" : "http", name);
}

/** The response also opens in another tab when it points to a real URL. */
function responseUrl(host: HostConfig) {
  const value = host.response === "redirect" ? host.redirect_to : host.upstream;
  const url = (value ?? "").trim();
  return /^https?:\/\//i.test(url) ? url : null;
}

async function runPreflight() {
  preflightOpen.value = true;
  preflightLoading.value = true;
  preflightError.value = null;
  preflight.value = null;
  try {
    preflight.value = await apiJson<Preflight>("/admin/api/nginx/preflight", {
      method: "POST",
      body: JSON.stringify({}),
    });
  } catch (err) {
    preflightError.value = message(err);
  } finally {
    preflightLoading.value = false;
  }
}

function appliedAt(ms: number | null | undefined) {
  if (!ms) return "—";
  return new Date(ms).toLocaleTimeString(locale.value);
}

let timer: ReturnType<typeof setInterval> | null = null;

onMounted(() => {
  load();
  timer = setInterval(() => void load(true), 30_000);
  window.addEventListener("click", closeMenu);
});

onUnmounted(() => {
  if (timer) clearInterval(timer);
  window.removeEventListener("click", closeMenu);
});
</script>

<template>
  <div class="page">
    <AppPageHeader :title="$t('hosts.title')" :subtitle="$t('hosts.subtitle')">
      <SButton
        v-if="auth.role === 'admin'"
        size="sm"
        :label="$t('hosts.add')"
        variant="primary"
        @click="openCreate"
      />
      <SButton size="sm" :label="$t('hosts.preflight')" :loading="preflightLoading" @click="runPreflight" />
    </AppPageHeader>

    <SAlert v-if="error" variant="error" closable class="block-alert">{{ error }}</SAlert>
    <SAlert v-else-if="status?.last_error" variant="warning" class="block-alert">
      {{ $t("hosts.lastError", { error: status.last_error }) }}
    </SAlert>

    <section v-if="status" class="card status">
      <span class="kv"><b>{{ $t("hosts.statusVersion") }}</b> {{ (status.version ?? $t("hosts.unknown")).replace("nginx version: ", "") }}</span>
      <span class="kv"><b>{{ $t("hosts.statusGeneration") }}</b> {{ status.generation }}</span>
      <span class="kv"><b>{{ $t("hosts.statusServers") }}</b> {{ status.server_blocks }}</span>
      <span class="kv"><b>{{ $t("hosts.statusApplied") }}</b> {{ appliedAt(status.last_applied_ms) }}</span>
      <STag :variant="status.running ? 'success' : 'warning'">{{ status.running ? $t("hosts.running") : $t("hosts.stopped") }}</STag>
    </section>

    <section class="card">
      <STable
        :data="hosts"
        :columns="columns"
        row-key="id"
        :loading="loading"
        @row-contextmenu="openMenu"
      >
        <template #cell-hostname="{ row }">
          <template v-if="row.default">
            <STag variant="info">{{ $t("hosts.defaultBadge") }}</STag>
            <span class="muted small ml">{{ $t("hosts.defaultHint") }}</span>
          </template>
          <template v-else>
            <a v-if="hostUrl(row)" :href="hostUrl(row)!" target="_blank" rel="noopener" class="hostname" :title="hostUrl(row)!">{{ row.hostname }}</a>
            <span v-else class="hostname">{{ row.hostname }}</span>
            <span v-if="row.aliases.length" class="muted small"> + {{ row.aliases.join(", ") }}</span>
          </template>
        </template>
        <template #cell-response="{ row }">
          <template v-if="row.response === 'proxy'">
            <a v-if="responseUrl(row)" :href="responseUrl(row)!" target="_blank" rel="noopener" class="mono link">{{ row.upstream }}</a>
            <span v-else class="mono">{{ row.upstream || "—" }}</span>
            <STag v-if="(row.upstreams?.length ?? 0) > 1" variant="info" class="ml">+{{ (row.upstreams?.length ?? 1) - 1 }}</STag>
          </template>
          <a v-else-if="responseUrl(row)" :href="responseUrl(row)!" target="_blank" rel="noopener" class="link">
            <STag :variant="responseVariant(row)">{{ responseText(row) }}</STag>
          </a>
          <STag v-else :variant="responseVariant(row)">{{ responseText(row) }}</STag>
        </template>
        <template #cell-inspect="{ row }">
          <template v-if="row.response === 'proxy'">
            <STag :variant="row.inspect ? 'info' : 'default'">{{ row.inspect ? $t("hosts.core") : $t("hosts.direct") }}</STag>
            <STag v-if="row.grpc" variant="warning" class="ml">gRPC</STag>
            <STag v-if="row.tls" variant="success" class="ml">TLS</STag>
          </template>
          <span v-else class="muted small">—</span>
        </template>
        <template #cell-enabled="{ row }">
          <STag :variant="row.enabled ? 'success' : 'default'">{{ row.enabled ? $t("hosts.enabled") : $t("hosts.disabled") }}</STag>
          <STag v-if="status?.host_errors?.[row.id]" variant="danger" class="ml">error</STag>
        </template>
        <template #cell-row-actions="{ row }">
          <SButton size="mini" icon="mdi-pencil" :label="$t('hosts.edit')" @click="openHost(row)" />
        </template>
        <template #empty>{{ $t("hosts.empty") }}</template>
      </STable>
    </section>

    <SContextMenu :visible="menu.visible" :x="menu.x" :y="menu.y">
      <div class="menu-item" @click="menu.row && openHost(menu.row)">
        <span class="mdi mdi-open-in-new" /> {{ $t("hosts.open") }}
      </div>
      <div class="menu-item" @click="menu.row && openTab(menu.row, 'certificate')">
        <span class="mdi mdi-certificate" /> {{ $t("hosts.certificate") }}
      </div>
      <div class="menu-item" @click="menu.row && openTab(menu.row, 'history')">
        <span class="mdi mdi-history" /> {{ $t("hosts.history") }}
      </div>
      <div v-if="menu.row && !menu.row.default" class="menu-item" @click="askDelete(menu.row)">
        <span class="mdi mdi-delete" /> {{ $t("hosts.delete") }}
      </div>
    </SContextMenu>

    <SDialog v-model="preflightOpen" :title="$t('hosts.preflightTitle')">
      <p class="muted small">{{ $t("hosts.preflightHelp") }}</p>
      <p v-if="preflightLoading" class="muted small">{{ $t("hosts.validating") }}</p>
      <SAlert v-else-if="preflightError" variant="error">{{ preflightError }}</SAlert>
      <template v-else-if="preflight">
        <SAlert v-if="!preflight.failures.length" variant="success">
          {{ $t("hosts.preflightOk", { checked: preflight.checked, binary: preflight.binary }) }}
        </SAlert>
        <template v-else>
          <SAlert variant="error">
            {{ $t("hosts.preflightFail", { failures: preflight.failures.length, checked: preflight.checked, binary: preflight.binary }) }}
          </SAlert>
          <ul class="failures">
            <li v-for="failure in preflight.failures" :key="failure.host_id">
              <b>{{ failure.hostname }}</b>
              <span class="muted small">{{ failure.error }}</span>
            </li>
          </ul>
        </template>
      </template>
      <template #footer>
        <SButton :label="$t('common.close')" @click="preflightOpen = false" />
      </template>
    </SDialog>

    <SDialog v-model="confirmDelete" :title="$t('hosts.deleteTitle')">
      <p>{{ $t("hosts.deleteConfirm", { name: target?.hostname ?? "" }) }}</p>
      <template #footer>
        <SButton :label="$t('common.cancel')" @click="confirmDelete = false" />
        <SButton :label="$t('common.delete')" variant="danger" :loading="deleting" @click="destroy" />
      </template>
    </SDialog>
  </div>
</template>

<style scoped>
.page { display: grid; gap: 14px; }
.card { background: var(--s-bg-surface); border: 1px solid var(--s-border); border-radius: 14px; box-shadow: var(--s-shadow); padding: 16px 18px; }
.block-alert { margin-bottom: 14px; }
.status { display: flex; flex-wrap: wrap; gap: 18px; align-items: center; font-size: 12px; color: var(--s-text-secondary); margin-bottom: 14px; }
.kv b { color: var(--s-text); font-weight: 600; }
.hostname { font-weight: 500; }
.link { color: inherit; text-decoration: none; }
.hostname:hover, .link:hover { text-decoration: underline; }
.muted { color: var(--s-text-secondary); }
.small { font-size: 12px; }
.mono { font-family: var(--s-font-mono, ui-monospace, monospace); }
.menu-item { display: flex; align-items: center; gap: 8px; padding: 8px 14px; cursor: pointer; font-size: 13px; }
.menu-item:hover { background: var(--s-bg-hover); }
.ml { margin-left: 6px; }
.failures { margin: 10px 0 0; padding-left: 18px; display: grid; gap: 8px; font-size: 13px; }
.failures li { display: grid; gap: 2px; }
</style>
