<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
import type { HostConfig, HostCertificate, NginxStatus, Preflight } from "~/types/hosts";
import { reactive } from "vue";

const { t, locale } = useI18n();
const { state: auth } = useAuth();

const hosts = ref<HostConfig[]>([]);
/** Certificate state per host, for the line under the hostname. */
const certs = ref<Record<string, HostCertificate>>({});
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
  { key: "protection", label: t("hosts.colProtection"), width: 300 },
  { prop: "id", label: t("hosts.colId"), width: 120 },
  { key: "inspect", label: t("hosts.colInspect"), width: 140 },
  { key: "enabled", label: t("hosts.colStatus"), width: 100 },
  { key: "row-actions", label: "", width: 80, align: "right" as const },
]);

const menu = reactive({ visible: false, x: 0, y: 0, row: null as HostConfig | null });

async function load(quiet = false) {
  if (!quiet) loading.value = true;
  try {
    const [list, nginx, certificates] = await Promise.all([
      apiJson<{ hosts: HostConfig[] }>("/admin/api/hosts"),
      apiJson<NginxStatus>("/admin/api/nginx/status"),
      // Decoration only: a host list that will not draw because the certificates endpoint
      // stumbled would be worse than one without the certificate line.
      apiJson<{ certificates: HostCertificate[] }>("/admin/api/certificates").catch(() => ({
        certificates: [] as HostCertificate[],
      })),
    ]);
    hosts.value = list.hosts;
    status.value = nginx;
    certs.value = Object.fromEntries(certificates.certificates.map((cert) => [cert.id, cert]));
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

/** How a protection badge is drawn; `title` explains it on hover. */
type ProtectionBadge = {
  label: string;
  variant: "default" | "info" | "warning" | "danger";
  title: string;
};

/**
 * Certificate line under the hostname: type and days left, with a tone that asks for action.
 * `null` for the wildcard default host, which never carries one.
 */
function certState(host: HostConfig) {
  if (host.default) return null;
  if (!host.tls) return { label: t("hosts.badgeNoTls"), tone: "muted", icon: "mdi-lock-open-variant-outline" };
  const cert = certs.value[host.id];
  if (!cert?.present) return { label: t("certificates.missing"), tone: "warning", icon: "mdi-lock-alert" };
  const days = cert.days_left ?? 0;
  const type = cert.info?.self_signed ? t("hosts.selfSigned") : cert.acme ? "ACME" : t("certificates.manual");
  // A self-signed certificate from rcgen is valid until 4096: "755705 days" tells nobody
  // anything, so past ten years the type is the whole label.
  const left =
    days < 0
      ? ` · ${t("certificates.expired")}`
      : days > 3650
        ? ""
        : ` · ${t("certificates.days", { n: days })}`;
  const tone = days < 0 ? "danger" : days <= 30 ? "warning" : "muted";
  return { label: `${type}${left}`, tone, icon: cert.info?.self_signed ? "mdi-lock-outline" : "mdi-lock" };
}

/**
 * What protects the host, as badges: the list answers "what is on this host" without opening
 * it. Only what is actually on: an empty list is a host with nothing in front of the app.
 */
function protection(host: HostConfig): ProtectionBadge[] {
  const badges: ProtectionBadge[] = [];
  const lists = host.access_lists?.length ?? 0;
  const users = host.access_users?.length ?? 0;
  if (lists + users > 0) {
    badges.push({
      label: t("hosts.badgeAccess", { n: lists + users }),
      variant: "info",
      title: t("hosts.badgeAccessTitle", { lists, users }),
    });
  }
  if (host.forward_auth?.url) {
    badges.push({ label: t("hosts.badgeSso"), variant: "info", title: host.forward_auth.url });
  }
  if (host.client_tls?.mode && host.client_tls.mode !== "off") {
    badges.push({ label: t("hosts.badgeMtls"), variant: "info", title: t("hosts.badgeMtlsTitle") });
  }
  for (const policy of host.countries ?? []) {
    if (policy.mode === "off" || !policy.list?.length) continue;
    badges.push({
      label: t("hosts.badgeCountry", { codes: policy.list.join(" ") }),
      variant:
        policy.action === "challenge" ? "info" : policy.mode === "allow" ? "info" : "warning",
      title: t("hosts.badgeCountryTitle"),
    });
  }
  const limits = host.limits;
  if (limits?.rps || limits?.connections) {
    badges.push({
      label: limits.rps ? t("hosts.badgeRps", { n: limits.rps }) : t("hosts.badgeConn", { n: limits.connections }),
      variant: limits.dry_run ? "warning" : "info",
      title: limits.dry_run ? t("hosts.badgeLimitDryTitle") : t("hosts.badgeLimitTitle"),
    });
  }
  if (limits?.profile_rps || limits?.profile_connections) {
    badges.push({
      label: t("hosts.badgeProfile", { n: limits.profile_rps || limits.profile_connections }),
      variant: limits.dry_run ? "warning" : "info",
      title: t("hosts.badgeProfileTitle"),
    });
  }
  const rules = host.rules;
  if (rules?.active) {
    badges.push({
      label: rules.dry_run ? t("hosts.badgeRulesDry", { n: rules.active, dry: rules.dry_run }) : t("hosts.badgeRules", { n: rules.active }),
      variant: rules.dry_run === rules.active ? "warning" : "default",
      title: t("hosts.badgeRulesTitle", { needs: rules.needs_inspection }),
    });
  }
  if (host.tunnel) {
    badges.push({ label: t("hosts.badgeTunnel"), variant: "info", title: t("hosts.badgeTunnelTitle") });
  }
  if (host.snippet?.trim()) {
    badges.push({ label: t("hosts.badgeSnippet"), variant: "default", title: t("hosts.badgeSnippetTitle") });
  }
  return badges;
}

/** Per-row decoration, computed once per load instead of once per cell. */
const certLabels = computed(() => Object.fromEntries(hosts.value.map((host) => [host.id, certState(host)])));
const rowBadges = computed(() => Object.fromEntries(hosts.value.map((host) => [host.id, protection(host)])));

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
            <div>
              <a v-if="hostUrl(row)" :href="hostUrl(row)!" target="_blank" rel="noopener" class="hostname" :title="hostUrl(row)!">{{ row.hostname }}</a>
              <span v-else class="hostname">{{ row.hostname }}</span>
              <span v-if="row.aliases.length" class="muted small"> + {{ row.aliases.join(", ") }}</span>
            </div>
            <div v-if="certLabels[row.id]" class="cert" :class="`cert--${certLabels[row.id]?.tone}`">
              <span class="mdi" :class="certLabels[row.id]?.icon" />
              {{ certLabels[row.id]?.label }}
            </div>
          </template>
        </template>
        <template #cell-response="{ row }">
          <template v-if="row.response === 'proxy'">
            <a v-if="responseUrl(row)" :href="responseUrl(row)!" target="_blank" rel="noopener" class="mono link">{{ row.upstream }}</a>
            <span v-else class="mono">{{ row.upstream || "—" }}</span>
            <STag v-if="(row.upstreams?.length ?? 0) > 1" variant="info" class="ml">+{{ (row.upstreams?.length ?? 1) - 1 }}</STag>
            <STag
              v-if="row.probe && !row.probe.ok"
              variant="danger"
              class="ml"
              :title="row.probe.last_error ?? ''"
            >{{ $t("hosts.probeDown") }}</STag>
          </template>
          <a v-else-if="responseUrl(row)" :href="responseUrl(row)!" target="_blank" rel="noopener" class="link">
            <STag :variant="responseVariant(row)">{{ responseText(row) }}</STag>
          </a>
          <STag v-else :variant="responseVariant(row)">{{ responseText(row) }}</STag>
        </template>
        <template #cell-protection="{ row }">
          <div v-if="rowBadges[row.id]?.length" class="badges">
            <span v-for="badge in rowBadges[row.id]" :key="badge.label" :title="badge.title">
              <STag :variant="badge.variant">{{ badge.label }}</STag>
            </span>
          </div>
          <span v-else class="muted small">—</span>
        </template>
        <template #cell-inspect="{ row }">
          <template v-if="row.response === 'proxy'">
            <STag :variant="row.inspect ? 'info' : 'default'">{{ row.inspect ? $t("hosts.core") : $t("hosts.direct") }}</STag>
            <STag v-if="row.grpc" variant="warning" class="ml">gRPC</STag>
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
.card { background: var(--s-bg-surface); border: 1px solid var(--s-border); border-radius: 14px; box-shadow: var(--s-shadow); padding: 16px 18px; min-width: 0; }
.block-alert { margin-bottom: 14px; }
.status { display: flex; flex-wrap: wrap; gap: 18px; align-items: center; font-size: 12px; color: var(--s-text-secondary); margin-bottom: 14px; }
.kv b { color: var(--s-text); font-weight: 600; }
.hostname { font-weight: 500; }
/* Under the hostname: certificate type and days left, so a row answers it without opening. */
.cert { display: flex; align-items: center; gap: 4px; margin-top: 2px; font-size: 11px; line-height: 1.3; white-space: nowrap; }
.cert--muted { color: var(--s-text-secondary); }
.cert--warning { color: var(--s-warning); }
.cert--danger { color: var(--s-danger); }
/* Several protections on one host wrap inside the column instead of widening the table. */
.badges { display: flex; flex-wrap: wrap; gap: 4px 6px; white-space: normal; }
/* Seven columns do not fit on a narrow laptop: the table scrolls sideways inside its wrapper
   (`.s-table-wrap` already scrolls) instead of splitting 47 px between hostname and response. */
.card :deep(.s-table) { min-width: 1100px; }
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
