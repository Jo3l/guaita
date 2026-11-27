<script setup lang="ts">
type Host = {
  id: string;
  hostname: string;
  aliases: string[];
  upstream: string;
  upstreams?: UpstreamTarget[];
  balance?: Balance;
  inspect: boolean;
  grpc: boolean;
  tls: boolean;
  acme?: boolean;
  enabled: boolean;
  snippet: string;
};

type HistoryMeta = {
  version: number;
  created_ms: number;
  author: string | null;
  action: string;
  hostname: string;
};

type HistoryEntry = {
  version: number;
  created_ms: number;
  author: string | null;
  action: string;
  host: Host;
};

type CertInfo = {
  subject: string;
  issuer: string;
  san: string[];
  not_after: number;
  not_before: number;
  self_signed: boolean;
  bytes: number;
};

type CertState = {
  present: boolean;
  cert_path: string;
  key_path: string;
  info: CertInfo | null;
};

import { diffLines, diffSummary } from "~/utils/diff";
import type { Balance, UpstreamTarget } from "~/types/hosts";

const { t, locale } = useI18n();

type Preflight = {
  binary: string;
  checked: number;
  failures: { host_id: string; hostname: string; error: string }[];
};

type NginxStatus = {
  generation: number;
  last_error: string | null;
  last_applied_ms: number | null;
  server_blocks: number;
  version: string | null;
  running: boolean;
  conf_path: string;
  host_errors: Record<string, string>;
};

const hosts = ref<Host[]>([]);
const status = ref<NginxStatus | null>(null);
const loading = ref(true);
const error = ref<string | null>(null);
const saving = ref(false);
const formError = ref<string | null>(null);

const dialog = ref(false);
const confirmDelete = ref(false);
const target = ref<Host | null>(null);
const formId = ref("");
const formHostname = ref("");
const formUpstream = ref("");
const formAliases = ref("");
const formInspect = ref(true);
const formGrpc = ref(false);
const formTargets = ref([{ url: "http://127.0.0.1:3000", weight: 1, backup: false }]);
const formBalance = ref<Balance>("round_robin");
const formTls = ref(false);
const formAcme = ref(false);
const formEnabled = ref(true);
const formSnippet = ref("");

const historyOpen = ref(false);
const historyHost = ref<Host | null>(null);
const historyEntries = ref<HistoryMeta[]>([]);
const historyLoading = ref(false);
const historyError = ref<string | null>(null);
const historyEntry = ref<HistoryEntry | null>(null);
const historyPrev = ref<HistoryEntry | null>(null);
const comparePrev = ref(true);
const historyLoadingVersion = ref(false);
const restoring = ref(false);

const preflightOpen = ref(false);
const preflightLoading = ref(false);
const preflightError = ref<string | null>(null);
const preflight = ref<Preflight | null>(null);

const certOpen = ref(false);
const certHost = ref<Host | null>(null);
const certData = ref<CertState | null>(null);
const certLoading = ref(false);
const certError = ref<string | null>(null);
const certNotice = ref<string | null>(null);
const certPem = ref("");
const keyPem = ref("");
const savingCert = ref(false);

function fillForm(host: Host | null) {
  formId.value = host?.id ?? "";
  formHostname.value = host?.hostname ?? "";
  formTargets.value = host?.upstreams?.length
    ? host.upstreams.map((t) => ({ ...t }))
    : [{ url: host?.upstream ?? "http://127.0.0.1:3000", weight: 1, backup: false }];
  formBalance.value = host?.balance ?? "round_robin";
  formAliases.value = (host?.aliases ?? []).join(", ");
  formInspect.value = host?.inspect ?? true;
  formGrpc.value = host?.grpc ?? false;
  formTls.value = host?.tls ?? false;
  formAcme.value = host?.acme ?? false;
  formEnabled.value = host?.enabled ?? true;
  formSnippet.value = host?.snippet ?? "";
}

const columns = computed(() => [
  { key: "hostname", label: t("hosts.colHostname") },
  { key: "upstream", label: t("hosts.colUpstream") },
  { prop: "id", label: t("hosts.colId"), width: 140 },
  { key: "inspect", label: t("hosts.colInspect"), width: 120 },
  { key: "enabled", label: t("hosts.colStatus"), width: 110 },
]);

async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await apiFetch(path, {
    headers: { accept: "application/json", "content-type": "application/json" },
    ...init,
  });
  const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
  if (!res.ok) throw new Error(String(data.error ?? `${res.status} ${res.statusText}`));
  if (data.error) throw new Error(String(data.error));
  return data as T;
}

async function load(quiet = false) {
  if (!quiet) loading.value = true;
  try {
    const [list, nginx] = await Promise.all([
      api<{ hosts: Host[] }>("/admin/api/hosts"),
      api<NginxStatus>("/admin/api/nginx/status"),
    ]);
    hosts.value = list.hosts;
    status.value = nginx;
    error.value = null;
  } catch (err) {
    error.value = err instanceof Error ? err.message : String(err);
  } finally {
    if (!quiet) loading.value = false;
  }
}

function openCreate() {
  target.value = null;
  formError.value = null;
  fillForm(null);
  dialog.value = true;
}

function openEdit(host: Host) {
  target.value = host;
  menu.visible = false;
  formError.value = null;
  fillForm(host);
  dialog.value = true;
}

function askDelete(host: Host) {
  target.value = host;
  menu.visible = false;
  confirmDelete.value = true;
}

const menu = reactive({ visible: false, x: 0, y: 0, row: null as Host | null });

function openMenu(row: Host, event: MouseEvent) {
  menu.visible = true;
  menu.x = event.clientX;
  menu.y = event.clientY;
  menu.row = row;
}

function closeMenu() {
  menu.visible = false;
}

let timer: ReturnType<typeof setInterval> | null = null;

onMounted(() => {
  load();
  // Sondeo suave: mantiene estado y lista frescos sin spinner ni parpadeo.
  timer = setInterval(() => void load(true), 30_000);
  window.addEventListener("click", closeMenu);
});

onUnmounted(() => {
  if (timer) clearInterval(timer);
  window.removeEventListener("click", closeMenu);
});

async function save() {
  const targets = formTargets.value
    .map((t) => ({
      url: t.url.trim(),
      weight: Math.min(100, Math.max(1, Number(t.weight) || 1)),
      backup: t.backup,
    }))
    .filter((t) => t.url);
  if (targets.length === 0) {
    formError.value = t("hosts.needServer");
    return;
  }
  saving.value = true;
  formError.value = null;
  const payload = {
    id: formId.value,
    hostname: formHostname.value,
    upstream: targets[0].url,
    upstreams: targets,
    balance: formBalance.value,
    aliases: formAliases.value
      .split(",")
      .map((a) => a.trim())
      .filter(Boolean),
    inspect: formInspect.value,
    grpc: formGrpc.value,
    tls: formTls.value,
    acme: formAcme.value,
    enabled: formEnabled.value,
    snippet: formSnippet.value,
  };
  try {
    if (target.value) {
      await api(`/admin/api/hosts/${target.value.id}`, { method: "PATCH", body: JSON.stringify(payload) });
    } else {
      await api("/admin/api/hosts", { method: "POST", body: JSON.stringify(payload) });
    }
    dialog.value = false;
    await load(true);
  } catch (err) {
    formError.value = err instanceof Error ? err.message : String(err);
  } finally {
    saving.value = false;
  }
}

async function destroy() {
  if (!target.value) return;
  saving.value = true;
  try {
    await api(`/admin/api/hosts/${target.value.id}`, { method: "DELETE" });
    confirmDelete.value = false;
    await load(true);
  } catch (err) {
    error.value = err instanceof Error ? err.message : String(err);
  } finally {
    saving.value = false;
  }
}

function message(err: unknown) {
  return err instanceof Error ? err.message : String(err);
}

async function openHistory(host: Host) {
  menu.visible = false;
  historyHost.value = host;
  historyOpen.value = true;
  historyEntries.value = [];
  historyEntry.value = null;
  historyError.value = null;
  historyLoading.value = true;
  try {
    const data = await api<{ entries: HistoryMeta[] }>(`/admin/api/hosts/${host.id}/history`);
    historyEntries.value = data.entries;
    if (data.entries.length) await showVersion(data.entries[0].version);
  } catch (err) {
    historyError.value = message(err);
  } finally {
    historyLoading.value = false;
  }
}

async function showVersion(version: number) {
  if (!historyHost.value) return;
  const id = historyHost.value.id;
  historyLoadingVersion.value = true;
  try {
    historyEntry.value = await api<HistoryEntry>(`/admin/api/hosts/${id}/history/${version}`);
    historyPrev.value =
      comparePrev.value && version > 1
        ? await api<HistoryEntry>(`/admin/api/hosts/${id}/history/${version - 1}`)
        : null;
    historyError.value = null;
  } catch (err) {
    historyError.value = message(err);
  } finally {
    historyLoadingVersion.value = false;
  }
}

async function toggleCompare() {
  if (historyEntry.value) await showVersion(historyEntry.value.version);
}

/** Qué campos del host cambian respecto a la versión anterior. */
const fieldChanges = computed(() => {
  const before = historyPrev.value?.host;
  const after = historyEntry.value?.host;
  if (!before || !after) return [];

  const targets = (host: Host) =>
    (host.upstreams?.length
      ? host.upstreams.map((u) => `${u.url}${u.weight > 1 ? ` ×${u.weight}` : ""}${u.backup ? ` (${t("hosts.backupTag")})` : ""}`)
      : [host.upstream]
    ).join(", ");
  const si = (value: boolean) => (value ? t("common.yes") : t("common.no"));

  const rows = [
    { label: t("hosts.field_hostname"), from: before.hostname, to: after.hostname },
    { label: t("hosts.field_alias"), from: before.aliases.join(", "), to: after.aliases.join(", ") },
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
  const before = historyPrev.value?.host.snippet ?? "";
  const after = historyEntry.value?.host.snippet ?? "";
  if (!historyPrev.value) return null;
  if (before === after) return null;
  return diffLines(before, after);
});

const snippetSummary = computed(() => (snippetDiff.value ? diffSummary(snippetDiff.value) : null));

async function restoreVersion(version: number) {
  if (!historyHost.value) return;
  restoring.value = true;
  historyError.value = null;
  try {
    await api(`/admin/api/hosts/${historyHost.value.id}/rollback/${version}`, { method: "POST" });
    historyOpen.value = false;
    await load(true);
  } catch (err) {
    historyError.value = message(err);
  } finally {
    restoring.value = false;
  }
}

const certDays = computed(() => {
  const end = certData.value?.info?.not_after;
  if (!end) return null;
  return Math.ceil((end * 1000 - Date.now()) / 86_400_000);
});

async function openCert(host: Host) {
  menu.visible = false;
  certHost.value = host;
  certOpen.value = true;
  certData.value = null;
  certError.value = null;
  certNotice.value = null;
  certPem.value = "";
  keyPem.value = "";
  certLoading.value = true;
  try {
    certData.value = await api<CertState>(`/admin/api/hosts/${host.id}/certificate`);
  } catch (err) {
    certError.value = message(err);
  } finally {
    certLoading.value = false;
  }
}

async function issueAcme() {
  if (!certHost.value) return;
  savingCert.value = true;
  certError.value = null;
  certNotice.value = null;
  try {
    const resultado = await api<{ acme?: string }>(`/admin/api/hosts/${certHost.value.id}/acme`, {
      method: "POST",
    });
    certData.value = await api<CertState>(`/admin/api/hosts/${certHost.value.id}/certificate`);
    certNotice.value = resultado.acme ?? "certificado emitido";
  } catch (err) {
    certError.value = message(err);
  } finally {
    savingCert.value = false;
  }
}

async function saveCert() {
  if (!certHost.value) return;
  savingCert.value = true;
  certError.value = null;
  certNotice.value = null;
  try {
    await api(`/admin/api/hosts/${certHost.value.id}/certificate`, {
      method: "PUT",
      body: JSON.stringify({ cert: certPem.value, key: keyPem.value }),
    });
    certData.value = await api<CertState>(`/admin/api/hosts/${certHost.value.id}/certificate`);
    certPem.value = "";
    keyPem.value = "";
    certNotice.value = "Certificado guardado y nginx recargado.";
    await load(true);
  } catch (err) {
    certError.value = message(err);
  } finally {
    savingCert.value = false;
  }
}

async function runPreflight() {
  preflightOpen.value = true;
  preflightLoading.value = true;
  preflightError.value = null;
  preflight.value = null;
  try {
    preflight.value = await api<Preflight>("/admin/api/nginx/preflight", {
      method: "POST",
      body: JSON.stringify({}),
    });
  } catch (err) {
    preflightError.value = message(err);
  } finally {
    preflightLoading.value = false;
  }
}

function when(ms: number) {
  return new Date(ms).toLocaleString(locale.value, { dateStyle: "short", timeStyle: "short" });
}

function appliedAt(ms: number | null) {
  if (!ms) return "—";
  return new Date(ms).toLocaleTimeString(locale.value);
}

</script>

<template>
  <div class="page">
    <AppPageHeader :title="$t('hosts.title')" :subtitle="$t('hosts.subtitle')">
      <SButton size="sm" :label="$t('hosts.add')" variant="primary" @click="openCreate" />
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
        @row-click="openEdit"
        @row-contextmenu="openMenu"
      >
        <template #cell-hostname="{ row }">
          <span class="hostname">{{ row.hostname }}</span>
          <span v-if="row.aliases.length" class="muted small"> + {{ row.aliases.join(", ") }}</span>
        </template>
        <template #cell-upstream="{ row }">
          <span>{{ row.upstream }}</span>
          <STag v-if="(row.upstreams?.length ?? 0) > 1" variant="info" class="ml">
            +{{ (row.upstreams?.length ?? 1) - 1 }}
          </STag>
        </template>
        <template #cell-inspect="{ row }">
          <STag :variant="row.inspect ? 'info' : 'default'">{{ row.inspect ? $t("hosts.core") : $t("hosts.direct") }}</STag>
          <STag v-if="row.grpc" variant="warning" class="ml">gRPC</STag>
          <STag v-if="row.tls" variant="success" class="ml">TLS</STag>
        </template>
        <template #cell-enabled="{ row }">
          <STag :variant="row.enabled ? 'success' : 'default'">{{ row.enabled ? $t("hosts.enabled") : $t("hosts.disabled") }}</STag>
          <STag v-if="status?.host_errors?.[row.id]" variant="danger" class="ml">error</STag>
        </template>
        <template #empty>{{ $t("hosts.empty") }}</template>
      </STable>
    </section>

    <SContextMenu :visible="menu.visible" :x="menu.x" :y="menu.y">
      <div class="menu-item" @click="menu.row && openEdit(menu.row)">
        <span class="mdi mdi-pencil" /> {{ $t("hosts.edit") }}
      </div>
      <div class="menu-item" @click="menu.row && openCert(menu.row)">
        <span class="mdi mdi-certificate" /> {{ $t("hosts.certificate") }}
      </div>
      <div class="menu-item" @click="menu.row && openHistory(menu.row)">
        <span class="mdi mdi-history" /> {{ $t("hosts.history") }}
      </div>
      <div class="menu-item" @click="menu.row && askDelete(menu.row)">
        <span class="mdi mdi-delete" /> {{ $t("hosts.delete") }}
      </div>
    </SContextMenu>

    <SDialog v-model="dialog" :title="target ? $t('hosts.editTitle', { name: target.hostname }) : $t('hosts.newTitle')">
      <div class="form">
        <SFormItem :label="$t('hosts.hostname')">
          <SInput v-model="formHostname" placeholder="app.ejemplo.com" />
        </SFormItem>
        <SFormItem :label="$t('hosts.aliases')">
          <SInput v-model="formAliases" placeholder="www.ejemplo.com, ejemplo.com" />
        </SFormItem>
        <div class="form-item">
          <span class="form-label">{{ $t("hosts.servers") }}</span>
          <HostUpstreams v-model="formTargets" v-model:balance="formBalance" />
        </div>
        <div class="switches">
          <SFormItem :label="$t('hosts.inspect')">
            <SSwitch v-model="formInspect" />
          </SFormItem>
          <SFormItem :label="$t('hosts.grpc')">
            <SSwitch v-model="formGrpc" />
          </SFormItem>
          <SFormItem :label="$t('hosts.https')">
            <SSwitch v-model="formTls" />
          </SFormItem>
          <SFormItem :label="$t('hosts.acme')">
            <SSwitch v-model="formAcme" />
          </SFormItem>
          <SFormItem :label="$t('hosts.active')">
            <SSwitch v-model="formEnabled" />
          </SFormItem>
        </div>
        <p class="muted small">
          {{ $t("hosts.httpsHelp") }}
        </p>
        <p class="muted small">
          {{ $t("hosts.inspectHelp") }}
        </p>

        <SFormItem :label="$t('hosts.snippetLabel')">
          <textarea
            v-model="formSnippet"
            class="snippet"
            spellcheck="false"
            :placeholder="$t('hosts.snippetPlaceholder')"
          />
        </SFormItem>
        <SAlert v-if="formError" variant="error">{{ formError }}</SAlert>
        <SAlert v-else-if="target && status?.host_errors?.[target.id]" variant="error">
          {{ status.host_errors[target.id] }}
        </SAlert>
        <p class="muted small">
          {{ $t("hosts.snippetHelp") }}
        </p>


      </div>
      <template #footer>
        <SButton :label="$t('common.cancel')" @click="dialog = false" />
        <SButton :label="$t('common.save')" variant="primary" :loading="saving" @click="save" />
      </template>
    </SDialog>

    <SDialog v-model="certOpen" :title="$t('hosts.certTitle', { name: certHost?.hostname ?? '' })" size="lg">
      <p v-if="certLoading" class="muted small">{{ $t("common.loading") }}</p>
      <template v-else>
        <SAlert v-if="certError" variant="error">{{ certError }}</SAlert>
        <SAlert v-if="certNotice" variant="success">{{ certNotice }}</SAlert>

        <section v-if="certData?.present && certData.info" class="cert">
          <div class="cert-grid">
            <span><b>{{ $t("hosts.certCn") }}</b> {{ certData.info.subject || "—" }}</span>
            <span><b>{{ $t("hosts.certIssuer") }}</b> {{ certData.info.issuer || "—" }}</span>
            <span>
              <b>{{ $t("hosts.certExpires") }}</b> {{ when(certData.info.not_after * 1000) }}
              <STag v-if="certDays !== null && certDays < 30" variant="danger" class="ml">
                {{ $t("hosts.certDays", { days: certDays }) }}
              </STag>
              <span v-else-if="certDays !== null" class="muted small"> · {{ certDays }} días</span>
            </span>
            <span><b>{{ $t("hosts.certType") }}</b> {{ certData.info.self_signed ? $t("hosts.selfSigned") : $t("hosts.caIssued") }}</span>
          </div>
          <p class="muted small">{{ $t("hosts.certSan", { san: certData.info.san.join(", ") || "—" }) }}</p>
          <p class="muted small"><code>{{ certData.cert_path }}</code></p>
        </section>
        <SAlert v-else variant="warning">
          {{ $t("hosts.certMissing") }}
        </SAlert>

        <div class="acme">
          <SButton :label="$t('hosts.issueAcme')" variant="primary" :loading="savingCert" @click="issueAcme" />
          <span class="muted small">
            {{ $t("hosts.acmeHelp") }}
          </span>
        </div>

        <div class="form">
          <SFormItem :label="$t('hosts.certPemLabel')">
            <textarea v-model="certPem" class="snippet" spellcheck="false" placeholder="-----BEGIN CERTIFICATE-----" />
          </SFormItem>
          <SFormItem :label="$t('hosts.keyPemLabel')">
            <textarea v-model="keyPem" class="snippet" spellcheck="false" placeholder="-----BEGIN PRIVATE KEY-----" />
          </SFormItem>
          <p class="muted small">
            {{ $t("hosts.certPemHelp") }}
          </p>
          <SButton
            :label="$t('hosts.savePair')"
            variant="primary"
            :loading="savingCert"
            :disabled="!certPem.trim() || !keyPem.trim()"
            @click="saveCert"
          />
        </div>
      </template>
      <template #footer>
        <SButton :label="$t('common.close')" @click="certOpen = false" />
      </template>
    </SDialog>

    <SDialog v-model="historyOpen" :title="$t('hosts.historyTitle', { name: historyHost?.hostname ?? '' })" size="lg">
      <div class="history">
        <div class="versions">
          <p v-if="historyLoading" class="muted small">{{ $t("common.loading") }}</p>
          <p v-else-if="!historyEntries.length" class="muted small">
            {{ $t("hosts.historyEmpty") }}
          </p>
          <button
            v-for="entry in historyEntries"
            :key="entry.version"
            type="button"
            class="version"
            :class="{ active: historyEntry?.version === entry.version }"
            @click="showVersion(entry.version)"
          >
            <span class="v">v{{ entry.version }}</span>
            <span class="meta">{{ when(entry.created_ms) }}</span>
            <span class="meta">{{ entry.action }}</span>
            <span v-if="entry.author" class="meta mail">{{ entry.author }}</span>
          </button>
        </div>
        <div class="detail">
          <SAlert v-if="historyError" variant="error">{{ historyError }}</SAlert>
          <template v-if="historyEntry">
            <div class="detail-head">
              <span><b>{{ historyEntry.host.hostname }}</b></span>
              <span class="muted small">v{{ historyEntry.version }} · {{ when(historyEntry.created_ms) }}</span>
            </div>
            <p class="muted small">
              upstream {{ historyEntry.host.upstream }} ·
              {{ historyEntry.host.inspect ? $t("hosts.field_inspect") : $t("hosts.direct") }}
              <template v-if="historyEntry.host.grpc"> · gRPC</template>
              <template v-if="!historyEntry.host.enabled"> · {{ $t("hosts.disabled") }}</template>
            </p>
            <div class="detail-tools">
              <SCheckbox
                v-if="historyEntry.version > 1"
                v-model="comparePrev"
                :label="$t('hosts.comparePrev')"
                @update:model-value="toggleCompare"
              />
              <span v-if="snippetSummary" class="muted small">
                {{ $t("hosts.diffSummary", { added: snippetSummary.added, removed: snippetSummary.removed }) }}
              </span>
              <span v-else-if="historyPrev" class="muted small">{{ $t("hosts.snippetUnchanged") }}</span>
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
            <pre v-else class="pre">{{ historyEntry.host.snippet || $t("hosts.noSnippet") }}</pre>
          </template>
          <p v-else class="muted small">{{ $t("hosts.pickVersion") }}</p>
        </div>
      </div>
      <template #footer>
        <SButton :label="$t('common.close')" @click="historyOpen = false" />
        <SButton
          v-if="historyEntry"
          :label="$t('hosts.restore', { version: historyEntry.version })"
          variant="primary"
          :loading="restoring"
          @click="restoreVersion(historyEntry.version)"
        />
      </template>
    </SDialog>

    <SDialog v-model="preflightOpen" :title="$t('hosts.preflightTitle')">
      <p class="muted small">
        {{ $t("hosts.preflightHelp") }}
      </p>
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
        <SButton :label="$t('common.delete')" variant="danger" :loading="saving" @click="destroy" />
      </template>
    </SDialog>
  </div>
</template>

<style scoped>
.page { display: grid; gap: 14px; }
.head { display: flex; flex-wrap: wrap; gap: 12px; align-items: flex-start; justify-content: space-between; margin-bottom: 16px; }
.head h1 { margin: 0 0 4px; font-size: 20px; }
.actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }

.card { background: var(--s-bg-surface); border: 1px solid var(--s-border); border-radius: 14px; box-shadow: var(--s-shadow); padding: 16px 18px; }
.block-alert { margin-bottom: 14px; }

.status { display: flex; flex-wrap: wrap; gap: 18px; align-items: center; font-size: 12px; color: var(--s-text-secondary); margin-bottom: 14px; }
.kv b { color: var(--s-text); font-weight: 600; }

.hostname { font-weight: 500; }
.muted { color: var(--s-text-secondary); }
.small { font-size: 12px; }
.form { display: grid; gap: 12px; }
.switches { display: flex; gap: 24px; }
.menu-item { display: flex; align-items: center; gap: 8px; padding: 8px 14px; cursor: pointer; font-size: 13px; }
.menu-item:hover { background: var(--s-bg-hover); }
.ml { margin-left: 6px; }
.acme { display: flex; align-items: center; gap: 12px; margin: 10px 0 6px; }
.detail-tools { display: flex; align-items: center; gap: 12px; margin: 4px 0 8px; }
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
.snippet {
  width: 100%;
  min-height: 120px;
  resize: vertical;
  padding: 8px 10px;
  border-radius: 6px;
  border: 1px solid var(--s-border);
  background: var(--s-bg-input, var(--s-bg));
  color: var(--s-text);
  font-family: var(--s-font-mono, ui-monospace, monospace);
  font-size: 12px;
  line-height: 1.45;
}
.snippet:focus { outline: none; border-color: var(--s-primary); }

.history { display: grid; grid-template-columns: 260px 1fr; gap: 16px; min-height: 300px; }
.versions { display: flex; flex-direction: column; gap: 4px; max-height: 420px; overflow: auto; }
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
.cert { margin-bottom: 14px; padding: 12px; border: 1px solid var(--s-border); border-radius: 6px; background: var(--s-bg-input, var(--s-bg)); }
.cert-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 6px 16px; font-size: 12px; }
.cert-grid b { font-weight: 600; margin-right: 4px; }
.failures { margin: 10px 0 0; padding-left: 18px; display: grid; gap: 8px; font-size: 13px; }
.failures li { display: grid; gap: 2px; }
</style>
