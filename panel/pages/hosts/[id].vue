<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
import type {
  Balance,
  HostConfig,
  HostLocation,
  NginxStatus,
  ResponseMode,
  UpstreamTarget,
} from "~/types/hosts";

const route = useRoute();
const { t } = useI18n();

const id = computed(() => String(route.params.id ?? ""));
const isNew = computed(() => id.value === "new");

const host = ref<HostConfig | null>(null);
const status = ref<NginxStatus | null>(null);
const loading = ref(true);
const loadError = ref<string | null>(null);
const saving = ref(false);
const saveError = ref<string | null>(null);
const saved = ref(false);
const activeTab = ref("general");
const confirmDelete = ref(false);
const deleting = ref(false);

const isDefault = computed(() => host.value?.default ?? false);
const title = computed(() => {
  if (isNew.value) return t("hosts.newTitle");
  if (host.value?.default) return t("hosts.defaultTitle");
  return host.value?.hostname ?? t("common.loading");
});
const subtitle = computed(() => (isNew.value ? t("hosts.newSubtitle") : t("hosts.detailSubtitle")));

const panes = computed(() => {
  const list = [
    { name: "general", label: t("hosts.tabGeneral") },
    { name: "config", label: t("hosts.tabConfig") },
  ];
  if (!isNew.value) {
    list.push({ name: "access", label: t("hosts.tabAccess") });
    list.push({ name: "actions", label: t("hosts.tabActions") });
    list.push({ name: "certificate", label: t("hosts.tabCertificate") });
    list.push({ name: "history", label: t("hosts.tabHistory") });
  }
  return list;
});

const responseOptions = computed(() => [
  { label: t("hosts.responseProxy"), value: "proxy" },
  { label: t("hosts.responseNotFound"), value: "not_found" },
  { label: t("hosts.responseNoResponse"), value: "no_response" },
  { label: t("hosts.responseRedirect"), value: "redirect" },
  { label: t("hosts.responseHtml"), value: "html" },
]);

const redirectCodeOptions = computed(() =>
  [301, 302, 303, 307, 308].map((code) => ({
    label: `${code} · ${t(`hosts.code${code}`)}`,
    value: code,
  })),
);

const form = ref({
  hostname: "",
  aliases: [] as string[],
  response: "proxy" as ResponseMode,
  targets: [{ url: "http://127.0.0.1:3000", weight: 1, backup: false }] as UpstreamTarget[],
  balance: "round_robin" as Balance,
  inspect: true,
  grpc: false,
  tls: false,
  acme: false,
  forceHttps: false,
  hsts: false,
  ocsp: false,
  locations: [] as HostLocation[],
  accessLists: [] as string[],
  accessUsers: [] as string[],
  enabled: true,
  redirectTo: "",
  redirectCode: 302,
  html: "",
  snippet: "",
});

const responseHelp = computed(() => {
  const keys: Record<ResponseMode, string> = {
    proxy: "responseProxyHelp",
    not_found: "responseNotFoundHelp",
    no_response: "responseNoResponseHelp",
    redirect: "responseRedirectHelp",
    html: "responseHtmlHelp",
  };
  return t(`hosts.${keys[form.value.response]}`);
});

function fill(source: HostConfig | null) {
  form.value.hostname = source?.hostname ?? "";
  form.value.aliases = [...(source?.aliases ?? [])];
  form.value.response = source?.response ?? "proxy";
  const targets = source?.upstreams?.length
    ? source.upstreams.map((target) => ({ ...target }))
    : source?.upstream
      ? [{ url: source.upstream, weight: 1, backup: false }]
      : [];
  form.value.targets = targets.length ? targets : [{ url: "http://127.0.0.1:3000", weight: 1, backup: false }];
  form.value.balance = source?.balance ?? "round_robin";
  form.value.inspect = source?.inspect ?? true;
  form.value.grpc = source?.grpc ?? false;
  form.value.tls = source?.tls ?? false;
  form.value.acme = source?.acme ?? false;
  form.value.forceHttps = source?.force_https ?? false;
  form.value.hsts = source?.hsts ?? false;
  form.value.ocsp = source?.ocsp ?? false;
  form.value.locations = (source?.locations ?? []).map((entry) => ({ ...entry }));
  form.value.accessLists = [...(source?.access_lists ?? [])];
  form.value.accessUsers = [...(source?.access_users ?? [])];
  form.value.enabled = source?.enabled ?? true;
  form.value.redirectTo = source?.redirect_to ?? "";
  form.value.redirectCode = source?.redirect_code ?? 302;
  form.value.html = source?.html ?? "";
  form.value.snippet = source?.snippet ?? "";
}

function message(err: unknown) {
  return err instanceof Error ? err.message : String(err);
}

async function reloadStatus() {
  try {
    status.value = await apiJson<NginxStatus>("/admin/api/nginx/status");
  } catch {
    // el estado del panel no debe romper la edición
  }
}

async function load() {
  loading.value = true;
  loadError.value = null;
  try {
    await reloadStatus();
    if (isNew.value) {
      host.value = null;
      fill(null);
    } else {
      const data = await apiJson<{ host: HostConfig }>(`/admin/api/hosts/${id.value}`);
      host.value = data.host;
      fill(data.host);
      const tab = String(route.query.tab ?? "");
      if (
        tab === "certificate" ||
        tab === "history" ||
        tab === "config" ||
        tab === "access" ||
        tab === "actions"
      ) {
        activeTab.value = tab;
      }
    }
  } catch (err) {
    loadError.value = message(err);
  } finally {
    loading.value = false;
  }
}

function saveTargets() {
  return form.value.targets
    .map((target) => ({
      url: target.url.trim(),
      weight: Math.min(100, Math.max(1, Number(target.weight) || 1)),
      backup: target.backup,
    }))
    .filter((target) => target.url);
}

async function save() {
  saveError.value = null;
  saved.value = false;
  const response = form.value.response;
  const targets = response === "proxy" ? saveTargets() : [];
  if (response === "proxy" && !targets.length) {
    saveError.value = t("hosts.needServer");
    return;
  }
  if (response === "redirect" && !form.value.redirectTo.trim()) {
    saveError.value = t("hosts.needRedirect");
    return;
  }
  if (response === "html" && !form.value.html.trim()) {
    saveError.value = t("hosts.needHtml");
    return;
  }

  const payload = {
    hostname: isDefault.value ? "_" : form.value.hostname.trim(),
    aliases: isDefault.value
      ? []
      : form.value.aliases.map((alias) => alias.trim()).filter(Boolean),
    upstream: response === "proxy" ? (targets[0]?.url ?? "") : "",
    upstreams: targets,
    balance: form.value.balance,
    response,
    redirect_to: response === "redirect" ? form.value.redirectTo.trim() : "",
    redirect_code: form.value.redirectCode,
    html: response === "html" ? form.value.html : "",
    inspect: response === "proxy" && !isDefault.value ? form.value.inspect : false,
    grpc: response === "proxy" && !isDefault.value ? form.value.grpc : false,
    tls: form.value.tls || form.value.forceHttps || form.value.hsts || form.value.acme,
    acme: form.value.acme,
    force_https: isDefault.value ? false : form.value.forceHttps,
    hsts: isDefault.value ? false : form.value.hsts,
    ocsp: isDefault.value ? false : form.value.ocsp,
    locations: isDefault.value ? [] : form.value.locations,
    access_lists: isDefault.value ? [] : form.value.accessLists,
    access_users: isDefault.value ? [] : form.value.accessUsers,
    enabled: isDefault.value ? true : form.value.enabled,
    snippet: form.value.snippet,
  };

  saving.value = true;
  try {
    if (isNew.value) {
      const data = await apiJson<{ host: HostConfig }>("/admin/api/hosts", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      await navigateTo(`/hosts/${data.host.id}`);
      return;
    }
    const data = await apiJson<{ host: HostConfig }>(`/admin/api/hosts/${id.value}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    });
    host.value = data.host;
    fill(data.host);
    saved.value = true;
    await reloadStatus();
  } catch (err) {
    saveError.value = message(err);
  } finally {
    saving.value = false;
  }
}

async function destroy() {
  if (!host.value || host.value.default) return;
  deleting.value = true;
  try {
    await apiJson(`/admin/api/hosts/${host.value.id}`, { method: "DELETE" });
    await navigateTo("/hosts");
  } catch (err) {
    saveError.value = message(err);
  } finally {
    deleting.value = false;
  }
}

onMounted(load);
</script>

<template>
  <div class="page">
    <AppPageHeader :title="title" :subtitle="subtitle">
      <SButton size="sm" :label="$t('hosts.back')" icon="mdi-arrow-left" @click="navigateTo('/hosts')" />
      <SButton
        v-if="host && !host.default"
        size="sm"
        :label="$t('common.delete')"
        variant="danger"
        @click="confirmDelete = true"
      />
      <SButton size="sm" :label="$t('common.save')" variant="primary" :loading="saving" @click="save" />
    </AppPageHeader>

    <SAlert v-if="loadError" variant="error" closable class="block-alert">{{ loadError }}</SAlert>
    <SAlert v-if="saveError" variant="error" closable class="block-alert">{{ saveError }}</SAlert>
    <SAlert v-if="saved" variant="success" closable class="block-alert">{{ $t("hosts.saved") }}</SAlert>
    <SAlert v-if="host && status?.host_errors?.[host.id]" variant="error" class="block-alert">
      {{ status.host_errors[host.id] }}
    </SAlert>

    <p v-if="loading" class="muted small">{{ $t("common.loading") }}</p>
    <template v-else>
      <STabs v-model="activeTab" :panes="panes" />

      <STabPane name="general" :active="activeTab === 'general'">
        <div class="grid">
          <AppPanel :title="$t('hosts.generalTitle')" :subtitle="$t('hosts.generalSubtitle')">
            <div class="form">
              <SFormItem :label="$t('hosts.hostname')">
                <SInput v-model="form.hostname" :disabled="isDefault" placeholder="app.ejemplo.com" />
              </SFormItem>
              <p v-if="isDefault" class="muted small">{{ $t("hosts.defaultHelp") }}</p>

              <SFormItem :label="$t('hosts.aliases')">
                <STagsInput v-model="form.aliases" :disabled="isDefault" placeholder="www.ejemplo.com" />
              </SFormItem>
              <p v-if="!isDefault" class="muted small">{{ $t("hosts.aliasesHelp") }}</p>

              <SFormItem :label="$t('hosts.response')">
                <SSelect
                  :model-value="form.response"
                  :options="responseOptions"
                  @update:model-value="form.response = $event as ResponseMode"
                />
              </SFormItem>
              <p class="muted small">{{ responseHelp }}</p>

              <template v-if="form.response === 'proxy'">
                <div class="form-item">
                  <span class="form-label">{{ $t("hosts.servers") }}</span>
                  <HostUpstreams v-model="form.targets" v-model:balance="form.balance" />
                </div>
              </template>

              <template v-else-if="form.response === 'redirect'">
                <SFormItem :label="$t('hosts.redirectTo')">
                  <SInput v-model="form.redirectTo" placeholder="https://ejemplo.com/nuevo" />
                </SFormItem>
                <SFormItem :label="$t('hosts.redirectCode')">
                  <SSelect
                    :model-value="form.redirectCode"
                    :options="redirectCodeOptions"
                    number
                    @update:model-value="form.redirectCode = Number($event)"
                  />
                </SFormItem>
              </template>

              <template v-else-if="form.response === 'html'">
                <SFormItem :label="$t('hosts.html')">
                  <textarea
                    v-model="form.html"
                    class="snippet"
                    spellcheck="false"
                    :placeholder="$t('hosts.htmlPlaceholder')"
                  />
                </SFormItem>
              </template>

            </div>
          </AppPanel>

          <AppPanel :title="$t('hosts.optionsTitle')" :subtitle="$t('hosts.optionsSubtitle')">
            <div class="options">
              <SFormItem :label="$t('hosts.active')">
                <SSwitch v-model="form.enabled" :disabled="isDefault" />
              </SFormItem>
              <SFormItem :label="$t('hosts.https')">
                <SSwitch v-model="form.tls" />
              </SFormItem>
              <SFormItem :label="$t('hosts.acme')">
                <SSwitch v-model="form.acme" :disabled="isDefault" />
              </SFormItem>
              <SFormItem :label="$t('hosts.forceHttps')">
                <SSwitch v-model="form.forceHttps" :disabled="isDefault" />
              </SFormItem>
              <SFormItem :label="$t('hosts.hsts')">
                <SSwitch v-model="form.hsts" :disabled="isDefault" />
              </SFormItem>
              <SFormItem :label="$t('hosts.ocsp')">
                <SSwitch v-model="form.ocsp" :disabled="isDefault" />
              </SFormItem>
              <template v-if="form.response === 'proxy' && !isDefault">
                <SFormItem :label="$t('hosts.inspect')">
                  <SSwitch v-model="form.inspect" />
                </SFormItem>
                <SFormItem :label="$t('hosts.grpc')">
                  <SSwitch v-model="form.grpc" />
                </SFormItem>
              </template>
            </div>
            <p class="muted small">{{ $t("hosts.httpsHelp") }}</p>
            <p class="muted small">{{ $t("hosts.tlsOptionsHelp") }}</p>
            <p class="muted small">{{ $t("hosts.inspectHelp") }}</p>
          </AppPanel>
        </div>
      </STabPane>

      <STabPane name="config" :active="activeTab === 'config'">
        <div class="grid">
          <HostLocations v-model="form.locations" />
          <AppPanel :title="$t('hosts.hostConfigTitle')" :subtitle="$t('hosts.hostConfigSubtitle')">
          <div class="form">
            <SFormItem :label="$t('hosts.snippetLabel')">
              <textarea
                v-model="form.snippet"
                class="snippet"
                spellcheck="false"
                :placeholder="$t('hosts.snippetPlaceholder')"
              />
            </SFormItem>
            <p class="muted small">{{ $t("hosts.snippetHelp") }}</p>
          </div>
          </AppPanel>
        </div>
      </STabPane>

      <STabPane name="access" :active="activeTab === 'access'">
        <HostAccess v-model:lists="form.accessLists" v-model:users="form.accessUsers" />
      </STabPane>

      <STabPane name="actions" :active="activeTab === 'actions'">
        <HostActions
          v-if="host && activeTab === 'actions'"
          :host-id="host.id"
          :inspect="host.inspect"
        />
      </STabPane>

      <STabPane name="certificate" :active="activeTab === 'certificate'">
        <HostCertificate
          v-if="host && activeTab === 'certificate'"
          :host-id="host.id"
          :hostname="host.hostname"
          @changed="reloadStatus"
        />
      </STabPane>

      <STabPane name="history" :active="activeTab === 'history'">
        <HostHistory
          v-if="host && activeTab === 'history'"
          :host-id="host.id"
          :hostname="host.hostname"
          @restored="load"
        />
      </STabPane>
    </template>

    <SDialog v-model="confirmDelete" :title="$t('hosts.deleteTitle')">
      <p>{{ $t("hosts.deleteConfirm", { name: host?.hostname ?? "" }) }}</p>
      <template #footer>
        <SButton :label="$t('common.cancel')" @click="confirmDelete = false" />
        <SButton :label="$t('common.delete')" variant="danger" :loading="deleting" @click="destroy" />
      </template>
    </SDialog>
  </div>
</template>

<style scoped>
.page { display: grid; gap: 14px; }
.block-alert { margin: 0; }
.grid { display: grid; grid-template-columns: minmax(0, 2fr) minmax(260px, 1fr); gap: 14px; align-items: start; }
.form { display: grid; gap: 12px; }
.options { display: grid; gap: 10px; margin-bottom: 12px; }
.options :deep(.s-form-item) { margin: 0; }
.muted { color: var(--s-text-secondary); }
.small { font-size: 12px; }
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
@media (max-width: 900px) {
  .grid { grid-template-columns: 1fr; }
}
</style>
