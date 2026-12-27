<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
import type { Balance, BanStep, ClientTlsMode, CountryAction, CountryMode, CountryPolicy, ForwardedHostMode, HostConfig, HostForwardedHost, HostHeader, HostLocation, HostOrigin, NginxStatus, OriginMode, ResponseMode, UpstreamOptions, UpstreamTarget } from "~/types/hosts";
import { normalizeSteps } from "~/utils/ban";

const route = useRoute();
const { t } = useI18n();
const { state: auth } = useAuth();
const { state: tunnel, load: loadTunnel } = useTunnel();
const tunnelReady = computed(() => Boolean(tunnel.value?.configured && tunnel.value?.logged_in));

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
    // Ordered as the host is configured: what it serves, then how it is capped, who gets in,
    // what runs on it, its certificate and finally what it leaves behind.
    list.push({ name: "limits", label: t("hosts.tabLimits") });
    list.push({ name: "access", label: t("hosts.tabAccess") });
    list.push({ name: "actions", label: t("hosts.tabActions") });
    list.push({ name: "ban", label: t("hosts.tabBan") });
    list.push({ name: "certificate", label: t("hosts.tabCertificate") });
    list.push({ name: "logs", label: t("hosts.tabLogs") });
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

/** A blank row to fill in; the core drops it on save if it stays blank. */
function addCountryPolicy() {
  form.value.countries.push({ mode: "off", action: "block", text: "" });
}

function removeCountryPolicy(index: number) {
  if (form.value.countries.length > 1) {
    form.value.countries.splice(index, 1);
  }
}

/**
 * An allow-list fails closed: combined with a block or a challenge, every address outside the
 * allow-list is refused before the other policy is looked at. Allowed, and said out loud.
 */
const countryConflicts = computed(
  () =>
    form.value.countries.some((policy) => policy.mode === "allow") &&
    form.value.countries.some(
      (policy) => policy.mode === "block" && policy.text.trim().length > 0,
    ),
);

/** `es, fr PT` -> `["ES", "FR", "PT"]`: upper case, de-duplicated, only two letters survive. */
function parseCountryCodes(value: string): string[] {
  const codes = value
    .split(/[\s,;]+/)
    .map((code) => code.trim().toUpperCase())
    .filter((code) => /^[A-Z]{2}$/.test(code))
    .slice(0, 250);
  return [...new Set(codes)];
}

const clientTlsOptions = computed(() => [
  { label: t("hosts.clientTlsOff"), value: "off" },
  { label: t("hosts.clientTlsOptional"), value: "optional" },
  { label: t("hosts.clientTlsRequired"), value: "required" },
]);

const redirectCodeOptions = computed(() =>
  [301, 302, 303, 307, 308].map((code) => ({
    label: `${code} · ${t(`hosts.code${code}`)}`,
    value: code,
  })),
);

/** Empty upstream options: 0/true keep nginx's own defaults. */
function defaultOptions(): UpstreamOptions {
  return {
    connect_timeout_ms: 0,
    read_timeout_ms: 0,
    send_timeout_ms: 0,
    max_body_kib: 0,
    verify_tls: true,
    sni: "",
    retry_next: false,
  };
}

const dnsAccounts = ref<{ id: string; name: string; provider: string; zone: string }[]>([]);
const acmeChallengeOptions = computed(() => [
  { label: t("hosts.acmeChallengeHttp"), value: "http" },
  { label: t("hosts.acmeChallengeDns"), value: "dns" },
]);
const dnsAccountOptions = computed(() => [
  { label: t("hosts.dnsAccountManual"), value: "" },
  ...dnsAccounts.value.map((account) => ({
    label: `${account.name} (${account.provider} · ${account.zone})`,
    value: account.id,
  })),
]);
async function loadDnsAccounts() {
  try {
    const data = await apiJson<{ accounts: { id: string; name: string; provider: string; zone: string }[] }>(
      "/admin/api/dns",
    );
    dnsAccounts.value = data.accounts ?? [];
  } catch {
    dnsAccounts.value = [];
  }
}
const presetId = ref("");
const presetOptions = computed(() => [
  { label: t("hosts.presetPlaceholder"), value: "" },
  ...HOST_PRESETS.map((preset) => ({
    label: `${preset.name} · ${preset.scheme} : ${preset.port}`,
    value: preset.id,
  })),
]);
const presetHint = computed(() => {
  const preset = HOST_PRESETS.find((item) => item.id === presetId.value);
  if (!preset) return "";
  return t("hosts.presetHint", {
    name: preset.name,
    scheme: preset.scheme,
    port: preset.port,
    path: preset.loginPath,
  });
});
const testingUpstream = ref(false);
const testResult = ref<{ ok: boolean; text: string } | null>(null);

function applyPreset(id: string) {
  presetId.value = id;
  const preset = HOST_PRESETS.find((item) => item.id === id);
  const first = form.value.targets[0];
  if (!preset || !first) return;
  let host = "127.0.0.1";
  const match = first.url.match(/^(?:https?:\/\/)?(\[[^\]]+\]|[^/:]+)/);
  if (match?.[1]) host = match[1];
  first.url = `${preset.scheme}://${host}:${preset.port}`;
  testResult.value = null;
}

async function testUpstream() {
  const url = form.value.targets[0]?.url?.trim();
  if (!url) return;
  testingUpstream.value = true;
  testResult.value = null;
  try {
    const result = await apiJson<{ ok: boolean; ms?: number; error?: string }>(
      "/admin/api/hosts/test-upstream",
      { method: "POST", body: JSON.stringify({ url }) },
    );
    testResult.value = result.ok
      ? { ok: true, text: t("hosts.testUpstreamOk", { ms: result.ms ?? 0 }) }
      : { ok: false, text: t("hosts.testUpstreamFail", { error: result.error ?? "" }) };
  } catch (err) {
    testResult.value = { ok: false, text: message(err) };
  } finally {
    testingUpstream.value = false;
  }
}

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
  acmeChallenge: "http" as "http" | "dns",
  acmeStaging: false,
  dnsAccount: "",
  forceHttps: false,
  hsts: false,
  hstsSubdomains: false,
  securityHeaders: false,
  ocsp: false,
  http2: true,
  gzip: true,
  limits: {
    rps: 0,
    burst: 0,
    connections: 0,
    dry_run: false,
    profile_rps: 0,
    profile_burst: 0,
    profile_connections: 0,
  },
  forwardAuth: { url: "", login_url: "", timeout_ms: 0 },
  clientTls: { mode: "off" as ClientTlsMode, ca_pem: "", headers: false },
  // One row per country policy. The codes travel as text: rewriting the field while somebody
  // types "e", "es" is worse than parsing once, on save.
  countries: [{ mode: "off" as CountryMode, action: "block" as CountryAction, text: "" }],
  blockedAsns: [] as string[],
  banSteps: ["challenge", "challenge", "ip"] as BanStep[],  tunnel: false,
  locations: [] as HostLocation[],
  upstreamOptions: defaultOptions(),
  headers: [] as HostHeader[],
  accessLists: [] as string[],
  accessUsers: [] as string[],
  enabled: true,
  redirectTo: "",
  redirectCode: 302,
  html: "",
  snippet: "",
  origin: { mode: "external" as OriginMode, value: "" } as HostOrigin,
  forwardedHost: { mode: "client" as ForwardedHostMode, value: "" } as HostForwardedHost,
});

const originOptions = computed(() => [
  { label: t("hosts.originExternal"), value: "external" },
  { label: t("hosts.originInternal"), value: "internal" },
  { label: t("hosts.originCustom"), value: "custom" },
]);

const inspectModeOptions = computed(() => [
  { label: t("hosts.modeFast"), value: "fast" },
  { label: t("hosts.modeAdvanced"), value: "advanced" },
]);

const originHelp = computed(() => {
  const keys: Record<OriginMode, string> = {
    internal: "originHelpInternal",
    external: "originHelpExternal",
    custom: "originHelpCustom",
  };
  return t(`hosts.${keys[form.value.origin.mode]}`);
});

const forwardedHostOptions = computed(() => [
  { label: t("hosts.forwardedHostClient"), value: "client" },
  { label: t("hosts.forwardedHostInternal"), value: "internal" },
  { label: t("hosts.forwardedHostCustom"), value: "custom" },
]);

const forwardedHostHelp = computed(() => {
  const keys: Record<ForwardedHostMode, string> = {
    client: "forwardedHostHelpClient",
    internal: "forwardedHostHelpInternal",
    custom: "forwardedHostHelpCustom",
  };
  return t(`hosts.${keys[form.value.forwardedHost.mode]}`);
});

// The hostname is a single tag: same component as the aliases, but `max=1` replaces
// instead of adding a second one.
const hostnameTags = computed({
  get: () => (form.value.hostname ? [form.value.hostname] : []),
  set: (tags: string[]) => {
    form.value.hostname = tags[0] ?? "";
  },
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

// What a visitor actually gets, in one sentence (the switches below are technical).
const tlsState = computed(() => {
  if (!form.value.tls) return "off";
  return form.value.acme ? "acme" : "self";
});
const tlsIcon = computed(
  () =>
    ({
      off: "mdi-lock-open-variant-outline",
      self: "mdi-lock-alert",
      acme: "mdi-lock-check",
    })[tlsState.value],
);
const tlsSummary = computed(() => {
  if (!form.value.tls) return t("hosts.tlsSummaryOff");
  return form.value.acme ? t("hosts.tlsSummaryAcme") : t("hosts.tlsSummarySelf");
});

// Behind the tunnel Cloudflare terminates TLS: nginx must answer plain HTTP or the
// redirect would come back to itself (`ERR_TOO_MANY_REDIRECTS`).
function setTunnel(value: boolean) {
  form.value.tunnel = value;
  if (value) form.value.forceHttps = false;
}

// Turning HTTPS off must clear the options that only exist on top of it.
function setTls(value: boolean) {
  form.value.tls = value;
  if (!value) {
    form.value.acme = false;
    form.value.forceHttps = false;
    form.value.hsts = false;
    form.value.hstsSubdomains = false;
    form.value.ocsp = false;
    // mTLS lives in the TLS handshake: without TLS there is nothing to verify.
    form.value.clientTls.mode = "off";
  }
}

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
  form.value.acmeChallenge = (source?.acme_challenge as "http" | "dns") ?? "http";
  form.value.acmeStaging = source?.acme_staging ?? false;
  form.value.dnsAccount = source?.dns_account ?? "";
  form.value.forceHttps = source?.force_https ?? false;
  form.value.hsts = source?.hsts ?? false;
  form.value.hstsSubdomains = source?.hsts_subdomains ?? false;
  form.value.securityHeaders = source?.security_headers ?? false;
  form.value.ocsp = source?.ocsp ?? false;
  form.value.http2 = source?.http2 ?? true;
  form.value.gzip = source?.gzip ?? true;
  form.value.limits = {
    rps: 0,
    burst: 0,
    connections: 0,
    dry_run: false,
    profile_rps: 0,
    profile_burst: 0,
    profile_connections: 0,
    ...(source?.limits ?? {}),
  };
  form.value.forwardAuth = {
    url: "",
    login_url: "",
    timeout_ms: 0,
    ...(source?.forward_auth ?? {}),
  };
  form.value.clientTls = {
    mode: "off",
    ca_pem: "",
    headers: false,
    ...(source?.client_tls ?? {}),
  };
  // A host written before the list existed carries one object; take both shapes, so a panel
  // reloaded against an older core still edits it.
  const raw = source?.countries as unknown;
  const stored: CountryPolicy[] = Array.isArray(raw)
    ? (raw as CountryPolicy[])
    : raw
      ? [raw as CountryPolicy]
      : [];
  const rows: Partial<CountryPolicy>[] = stored.length ? stored : [{}];
  form.value.countries = rows.map((policy) => ({
    mode: (policy.mode ?? "off") as CountryMode,
    action: (policy.action ?? "block") as CountryAction,
    text: (policy.list ?? []).join(", "),
  }));
  form.value.blockedAsns = (source?.blocked_asns ?? []).map((asn) => String(asn));
  form.value.banSteps = normalizeSteps(source?.ban_steps);
  form.value.tunnel = source?.tunnel ?? false;
  form.value.locations = (source?.locations ?? []).map((entry) => ({
    ...entry,
    strip_prefix: Boolean(entry.strip_prefix),
    options: { ...defaultOptions(), ...(entry.options ?? {}) },
  }));
  form.value.upstreamOptions = { ...defaultOptions(), ...(source?.upstream_options ?? {}) };
  form.value.headers = (source?.headers ?? []).map((header) => ({ ...header }));
  form.value.accessLists = [...(source?.access_lists ?? [])];
  form.value.accessUsers = [...(source?.access_users ?? [])];
  form.value.enabled = source?.enabled ?? true;
  form.value.origin = {
    mode: "external",
    value: "",
    ...(source?.origin ?? {}),
  };
  form.value.forwardedHost = {
    mode: "client",
    value: "",
    ...(source?.forwarded_host ?? {}),
  };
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
    // the panel status must not break the editing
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
        tab === "config" ||
        tab === "certificate" ||
        tab === "history" ||
        tab === "limits" ||
        tab === "logs" ||
        tab === "access" ||
        tab === "actions" ||
        tab === "ban"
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
    acme_challenge: form.value.acmeChallenge,
    acme_staging: form.value.acmeStaging,
    dns_account: form.value.dnsAccount,
    force_https: isDefault.value || form.value.tunnel ? false : form.value.forceHttps,
    hsts: isDefault.value ? false : form.value.hsts,
    hsts_subdomains: isDefault.value ? false : form.value.hsts && form.value.hstsSubdomains,
    security_headers: isDefault.value ? false : form.value.securityHeaders,
    ocsp: isDefault.value ? false : form.value.ocsp,
    http2: form.value.http2,
    gzip: form.value.gzip,
    limits: isDefault.value
      ? {
          rps: 0,
          burst: 0,
          connections: 0,
          dry_run: false,
          profile_rps: 0,
          profile_burst: 0,
          profile_connections: 0,
        }
      : form.value.limits,
    forward_auth: isDefault.value
      ? { url: "", login_url: "", timeout_ms: 0 }
      : form.value.forwardAuth,
    client_tls: isDefault.value
      ? { mode: "off", ca_pem: "", headers: false }
      : form.value.clientTls,
    countries: isDefault.value
      ? []
      : form.value.countries.map((policy) => ({
          mode: policy.mode,
          list: parseCountryCodes(policy.text),
          action: policy.action,
        })),
    blocked_asns: isDefault.value
      ? []
      : form.value.blockedAsns
          .map((value) => Number(String(value).replace(/^AS/i, "")))
          .filter((asn) => Number.isInteger(asn) && asn > 0),
    ban_steps: normalizeSteps(form.value.banSteps),
    tunnel: isDefault.value ? false : form.value.tunnel,
    locations: isDefault.value ? [] : form.value.locations,
    upstream_options: isDefault.value ? defaultOptions() : form.value.upstreamOptions,
    headers: isDefault.value ? [] : form.value.headers,
    access_lists: isDefault.value ? [] : form.value.accessLists,
    access_users: isDefault.value ? [] : form.value.accessUsers,
    enabled: isDefault.value ? true : form.value.enabled,
    origin:
      isDefault.value || response !== "proxy"
        ? { mode: "external", value: "" }
        : {
            mode: form.value.origin.mode,
            value: form.value.origin.mode === "custom" ? form.value.origin.value.trim() : "",
          },
    forwarded_host:
      isDefault.value || response !== "proxy"
        ? { mode: "client", value: "" }
        : {
            mode: form.value.forwardedHost.mode,
            value:
              form.value.forwardedHost.mode === "custom"
                ? form.value.forwardedHost.value.trim()
                : "",
          },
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

onMounted(() => {
  void load();
void loadTunnel();
void loadDnsAccounts();});
</script>

<template>
  <div class="page">
    <AppPageHeader :title="title" :subtitle="subtitle">
      <SButton size="sm" :label="$t('hosts.back')" icon="mdi-arrow-left" @click="navigateTo('/hosts')" />
      <SButton
        v-if="host && !host.default && auth.role === 'admin'"
        size="sm"
        :label="$t('common.delete')"
        variant="danger"
        @click="confirmDelete = true"
      />
      <SButton
        v-if="auth.role === 'admin'"
        :label="$t('common.save')"
        variant="warning"
        :loading="saving"
        @click="save"
      />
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
                <STagsInput
                  v-model="hostnameTags"
                  :max="1"
                  :disabled="isDefault"
                  placeholder="app.ejemplo.com"
                />
              </SFormItem>
              <p v-if="isDefault" class="muted small">{{ $t("hosts.defaultHelp") }}</p>
              <p v-else class="muted small">{{ $t("hosts.hostnameHelp") }}</p>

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
                <div class="preset-row">
                  <SSelect
                    :model-value="presetId"
                    :options="presetOptions"
                    @update:model-value="applyPreset(String($event))"
                  />
                  <SButton
                    size="sm"
                    icon="mdi-lan-connect"
                    :label="$t('hosts.testUpstream')"
                    :loading="testingUpstream"
                    :disabled="!form.targets[0]?.url?.trim()"
                    @click="testUpstream"
                  />
                </div>
                <p v-if="presetHint" class="muted small">{{ presetHint }}</p>
                <p v-if="testResult" :class="testResult.ok ? 'test-ok' : 'test-fail'">
                  {{ testResult.text }}
                </p>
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
            <p v-if="isDefault" class="default-note">{{ $t("hosts.defaultOptionsNote") }}</p>

            <div class="options">
              <section class="option-group">
                <h3 class="option-group-title">
                  <span class="mdi mdi-toggle-switch-outline" />
                  {{ $t("hosts.optionsGroupAvailability") }}
                </h3>
                <HostOptionRow
                  :model-value="form.enabled"
                  :label="$t('hosts.active')"
                  :description="$t('hosts.activeHelp')"
                  :disabled="isDefault"
                  :locked="isDefault ? $t('hosts.alwaysOn') : ''"
                  @update:model-value="form.enabled = $event"
                />
              </section>

              <template v-if="!isDefault">
                <section class="option-group">
                  <h3 class="option-group-title">
                    <span class="mdi mdi-cloud-outline" />
                    {{ $t("hosts.optionsGroupPublish") }}
                  </h3>
                  <HostOptionRow
                    :model-value="form.tunnel"
                    :label="$t('hosts.tunnel')"
                    :description="$t('hosts.tunnelHelp')"
                    :disabled="!tunnelReady && !form.tunnel"
                    :locked="!tunnelReady && !form.tunnel ? $t('hosts.tunnelNeedsSetup') : ''"
                    @update:model-value="setTunnel"
                  />
                  <p v-if="form.tunnel" class="option-group-hint">
                    {{ $t("hosts.tunnelHint") }}
                  </p>
                  <p v-else-if="!tunnelReady" class="option-group-hint">
                    {{ $t("hosts.tunnelNeedsSetupHelp") }}
                  </p>
                </section>

                <section class="option-group">
                  <h3 class="option-group-title">
                    <span class="mdi mdi-truck-delivery-outline" />
                    {{ $t("hosts.optionsGroupDelivery") }}
                  </h3>
                  <HostOptionRow
                    :model-value="form.http2"
                    :label="$t('hosts.http2')"
                    :description="form.tls ? $t('hosts.http2Help') : $t('hosts.http2NeedsTls')"
                    :disabled="!form.tls && !form.grpc"
                    @update:model-value="form.http2 = $event"
                  />
                  <HostOptionRow
                    :model-value="form.gzip"
                    :label="$t('hosts.gzip')"
                    :description="$t('hosts.gzipHelp')"
                    @update:model-value="form.gzip = $event"
                  />
                  <HostOptionRow
                    :model-value="form.securityHeaders"
                    :label="$t('hosts.securityHeaders')"
                    :description="$t('hosts.securityHeadersHelp')"
                    @update:model-value="form.securityHeaders = $event"
                  />
                </section>

                <section v-if="form.response === 'proxy'" class="option-group">
                  <h3 class="option-group-title">
                    <span class="mdi mdi-radar" />
                    {{ $t("hosts.optionsGroupTraffic") }}
                  </h3>
                  <SFormItem :label="$t('hosts.inspect')">
                    <SSelect
                      :model-value="form.inspect ? 'advanced' : 'fast'"
                      :options="inspectModeOptions"
                      @update:model-value="form.inspect = $event === 'advanced'"
                    />
                  </SFormItem>
                  <p class="option-group-hint">
                    {{ form.inspect ? $t("hosts.inspectAdvancedHelp") : $t("hosts.inspectFastHelp") }}
                  </p>
                  <HostOptionRow
                    :model-value="form.grpc"
                    :label="$t('hosts.grpc')"
                    :description="$t('hosts.grpcHelp')"
                    @update:model-value="form.grpc = $event"
                  />
                </section>
              </template>
            </div>
          </AppPanel>
        </div>
      </STabPane>

      <STabPane name="config" :active="activeTab === 'config'">
        <div class="stack">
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

          <div class="grid">
            <AppPanel :title="$t('hosts.upstreamTitle')" :subtitle="$t('hosts.upstreamSubtitle')">
              <UpstreamOptionsForm
                v-model="form.upstreamOptions"
                :inspect="form.response === 'proxy' && form.inspect"
              />
            </AppPanel>
            <HostHeaders v-model="form.headers" />

            <AppPanel
              v-if="form.response === 'proxy' && !isDefault"
              :title="$t('hosts.originTitle')"
              :subtitle="$t('hosts.originSubtitle')"
            >
              <div class="form">
                <SFormItem :label="$t('hosts.originMode')">
                  <SSelect
                    :model-value="form.origin.mode"
                    :options="originOptions"
                    @update:model-value="form.origin.mode = $event as OriginMode"
                  />
                </SFormItem>
                <SFormItem v-if="form.origin.mode === 'custom'" :label="$t('hosts.originValue')">
                  <SInput
                    v-model="form.origin.value"
                    :placeholder="$t('hosts.originValuePlaceholder')"
                  />
                </SFormItem>
                <p class="muted small">{{ originHelp }}</p>
              </div>
            </AppPanel>

            <AppPanel
              v-if="form.response === 'proxy' && !isDefault"
              :title="$t('hosts.forwardedHostTitle')"
              :subtitle="$t('hosts.forwardedHostSubtitle')"
            >
              <div class="form">
                <SFormItem :label="$t('hosts.forwardedHostMode')">
                  <SSelect
                    :model-value="form.forwardedHost.mode"
                    :options="forwardedHostOptions"
                    @update:model-value="form.forwardedHost.mode = $event as ForwardedHostMode"
                  />
                </SFormItem>
                <SFormItem
                  v-if="form.forwardedHost.mode === 'custom'"
                  :label="$t('hosts.forwardedHostValue')"
                >
                  <SInput
                    v-model="form.forwardedHost.value"
                    :placeholder="$t('hosts.forwardedHostValuePlaceholder')"
                  />
                </SFormItem>
                <p class="muted small">{{ forwardedHostHelp }}</p>
              </div>
            </AppPanel>
          </div>
        </div>
      </STabPane>

      <STabPane name="limits" :active="activeTab === 'limits'">
        <AppPanel :title="$t('hosts.limitsTitle')" :subtitle="$t('hosts.limitsSubtitle')">
          <div class="options">
            <section class="option-group">
              <h3 class="option-group-title">
                <span class="mdi mdi-account-multiple-outline" />
                {{ $t("hosts.limitPerAddress") }}
              </h3>
              <div class="limit-grid">
                <SFormItem :label="$t('hosts.limitRps')">
                  <SInputNumber v-model="form.limits.rps" :min="0" :max="100000" />
                </SFormItem>
                <SFormItem :label="$t('hosts.limitBurst')">
                  <SInputNumber v-model="form.limits.burst" :min="0" :max="1000000" />
                </SFormItem>
                <SFormItem :label="$t('hosts.limitConn')">
                  <SInputNumber v-model="form.limits.connections" :min="0" :max="100000" />
                </SFormItem>
              </div>
              <p class="option-group-hint">{{ $t("hosts.limitsHint") }}</p>
            </section>

            <section class="option-group">
              <h3 class="option-group-title">
                <span class="mdi mdi-account-outline" />
                {{ $t("hosts.limitPerVisitor") }}
              </h3>
              <div class="limit-grid">
                <SFormItem :label="$t('hosts.limitProfileRps')">
                  <SInputNumber v-model="form.limits.profile_rps" :min="0" :max="100000" />
                </SFormItem>
                <SFormItem :label="$t('hosts.limitProfileBurst')">
                  <SInputNumber v-model="form.limits.profile_burst" :min="0" :max="1000000" />
                </SFormItem>
                <SFormItem :label="$t('hosts.limitProfileConn')">
                  <SInputNumber
                    v-model="form.limits.profile_connections"
                    :min="0"
                    :max="100000"
                  />
                </SFormItem>
              </div>
              <p class="option-group-hint">{{ $t("hosts.limitProfileHint") }}</p>
              <p v-if="form.response === 'proxy' && !form.inspect" class="option-group-hint">
                {{ $t("hosts.limitProfileNeedsInspect") }}
              </p>
            </section>

            <HostOptionRow
              :model-value="form.limits.dry_run"
              :label="$t('hosts.limitDryRun')"
              :description="$t('hosts.limitDryRunHelp')"
              :disabled="
                form.limits.rps === 0 &&
                form.limits.connections === 0 &&
                form.limits.profile_rps === 0 &&
                form.limits.profile_connections === 0
              "
              @update:model-value="form.limits.dry_run = $event"
            />
          </div>
        </AppPanel>
      </STabPane>

      <STabPane name="access" :active="activeTab === 'access'">
        <div class="stack">
          <HostAccess v-model:lists="form.accessLists" v-model:users="form.accessUsers" />

          <AppPanel
            v-if="!isDefault"
            :title="$t('hosts.forwardAuthTitle')"
            :subtitle="$t('hosts.forwardAuthSub')"
          >
            <p class="muted small">{{ $t("hosts.forwardAuthHelp") }}</p>
            <div class="limit-grid">
              <SFormItem :label="$t('hosts.forwardAuthUrl')">
                <SInput v-model="form.forwardAuth.url" placeholder="http://127.0.0.1:4181/verify" />
              </SFormItem>
              <SFormItem :label="$t('hosts.forwardAuthLogin')">
                <SInput
                  v-model="form.forwardAuth.login_url"
                  placeholder="https://auth.example.com/login"
                />
              </SFormItem>
              <SFormItem :label="$t('hosts.forwardAuthTimeout')">
                <SInputNumber v-model="form.forwardAuth.timeout_ms" :min="0" :max="30000" />
              </SFormItem>
            </div>
            <p class="option-group-hint">{{ $t("hosts.forwardAuthHint") }}</p>
          </AppPanel>
        </div>
      </STabPane>

      <STabPane name="actions" :active="activeTab === 'actions'">
        <HostActions
          v-if="host && activeTab === 'actions'"
          :host-id="host.id"
          :inspect="host.inspect"
          :ban-steps="host.ban_steps"
        />
      </STabPane>

      <STabPane name="ban" :active="activeTab === 'ban'">
        <div class="stack">
          <HostBan
            v-model="form.banSteps"
            :can-challenge="form.response === 'proxy' && !form.grpc"
          />

          <AppPanel
            v-if="!isDefault"
            :title="$t('hosts.countriesTitle')"
            :subtitle="$t('hosts.countriesHint')"
          >
            <SFormItem :label="$t('hosts.countryPolicies')">
              <div class="policy-list">
                <HostCountryRow
                  v-for="(policy, index) in form.countries"
                  :key="index"
                  v-model="form.countries[index]"
                  :removable="form.countries.length > 1"
                  @remove="removeCountryPolicy(index)"
                />
                <SButton
                  size="sm"
                  icon="mdi-plus"
                  :label="$t('hosts.countryAdd')"
                  @click="addCountryPolicy"
                />
              </div>
            </SFormItem>
            <SAlert v-if="countryConflicts" variant="warning">
              {{ $t("hosts.countryAllowBlockWarn") }}
            </SAlert>
          </AppPanel>

          <AppPanel
            v-if="!isDefault"
            :title="$t('hosts.blockedAsnsTitle')"
            :subtitle="$t('hosts.blockedAsnsHint')"
          >
            <SFormItem :label="$t('hosts.blockedAsns')">
              <STagsInput v-model="form.blockedAsns" placeholder="AS13335" />
            </SFormItem>
            <p class="muted small">{{ $t("hosts.blockedAsnsHelp") }}</p>
          </AppPanel>
        </div>
      </STabPane>

      <STabPane name="certificate" :active="activeTab === 'certificate'">
        <div class="stack">
          <AppPanel
            v-if="!isDefault"
            :title="$t('hosts.certTlsGroup')"
            :subtitle="$t('hosts.optionsGroupSecure')"
          >
            <div class="tls-banner" :class="`is-${tlsState}`">
              <span class="mdi" :class="tlsIcon" />
              <span>
                {{ tlsSummary }}
                <template v-if="form.tls && form.forceHttps">
                  {{ $t("hosts.tlsSummaryRedirect") }}
                </template>
              </span>
            </div>
            <div class="options">
              <section class="option-group">
                <p v-if="!form.tls" class="option-group-hint">
                  {{ $t("hosts.httpsGroupHint") }}
                </p>
                <HostOptionRow
                  :model-value="form.tls"
                  :label="$t('hosts.https')"
                  :description="$t('hosts.httpsHelp')"
                  @update:model-value="setTls"
                />
                <HostOptionRow
                  :model-value="form.acme"
                  :label="$t('hosts.acme')"
                  :description="$t('hosts.acmeRowHelp')"
                  :disabled="!form.tls"
                  @update:model-value="form.acme = $event"
                />
                <template v-if="form.acme && !isDefault">
                  <SFormItem :label="$t('hosts.acmeChallenge')">
                    <SSelect
                      :model-value="form.acmeChallenge"
                      :options="acmeChallengeOptions"
                      @update:model-value="form.acmeChallenge = $event as 'http' | 'dns'"
                    />
                  </SFormItem>
                  <SFormItem v-if="form.acmeChallenge === 'dns'" :label="$t('hosts.dnsAccount')">
                    <SSelect
                      :model-value="form.dnsAccount"
                      :options="dnsAccountOptions"
                      @update:model-value="form.dnsAccount = String($event)"
                    />
                  </SFormItem>
                  <HostOptionRow
                    :model-value="form.acmeStaging"
                    :label="$t('hosts.acmeStaging')"
                    :description="$t('hosts.acmeStagingHelp')"
                    @update:model-value="form.acmeStaging = $event"
                  />
                </template>
                <HostOptionRow
                  :model-value="form.forceHttps"
                  :label="$t('hosts.forceHttps')"
                  :description="$t('hosts.forceHttpsHelp')"
                  :disabled="!form.tls || form.tunnel"
                  :locked="form.tunnel ? $t('hosts.tunnelHttpsOff') : ''"
                  @update:model-value="form.forceHttps = $event"
                />
                <HostOptionRow
                  :model-value="form.hsts"
                  :label="$t('hosts.hsts')"
                  :description="$t('hosts.hstsHelp')"
                  :disabled="!form.tls"
                  @update:model-value="form.hsts = $event"
                />
                <HostOptionRow
                  :model-value="form.hstsSubdomains"
                  :label="$t('hosts.hstsSubdomains')"
                  :description="$t('hosts.hstsSubdomainsHelp')"
                  :disabled="!form.tls || !form.hsts"
                  @update:model-value="form.hstsSubdomains = $event"
                />
                <HostOptionRow
                  :model-value="form.ocsp"
                  :label="$t('hosts.ocsp')"
                  :description="$t('hosts.ocspHelp')"
                  :disabled="!form.tls"
                  @update:model-value="form.ocsp = $event"
                />
              </section>
            </div>
          </AppPanel>

          <HostCertificate
            v-if="host && activeTab === 'certificate'"
            :host-id="host.id"
            :hostname="host.hostname"
            @changed="reloadStatus"
          />

          <AppPanel
            v-if="!isDefault"
            :title="$t('hosts.clientTlsTitle')"
            :subtitle="$t('hosts.clientTlsSub')"
          >
            <p class="muted small">{{ $t("hosts.clientTlsHelp") }}</p>
            <SFormItem :label="$t('hosts.clientTlsMode')">
              <SSelect
                :model-value="form.clientTls.mode"
                :options="clientTlsOptions"
                @update:model-value="form.clientTls.mode = $event as ClientTlsMode"
              />
            </SFormItem>
            <template v-if="form.clientTls.mode !== 'off'">
              <SFormItem :label="$t('hosts.clientTlsCa')">
                <textarea
                  v-model="form.clientTls.ca_pem"
                  class="snippet"
                  spellcheck="false"
                  :placeholder="$t('hosts.clientTlsCaPlaceholder')"
                />
              </SFormItem>
              <HostOptionRow
                :model-value="form.clientTls.headers"
                :label="$t('hosts.clientTlsHeaders')"
                :description="$t('hosts.clientTlsHeadersHelp')"
                @update:model-value="form.clientTls.headers = $event"
              />
            </template>
            <p v-if="!form.tls" class="option-group-hint">{{ $t("hosts.clientTlsNeedsTls") }}</p>
          </AppPanel>
        </div>
      </STabPane>

      <STabPane name="logs" :active="activeTab === 'logs'">
        <HostLogs v-if="host && activeTab === 'logs'" :hostname="host.hostname" />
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
.stack { display: grid; gap: 14px; }
.form { display: grid; gap: 12px; }
.options { display: grid; gap: 14px; }
.option-group { display: grid; gap: 0; }
.limit-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
  gap: 10px;
}
.option-group-title {
  display: flex;
  align-items: center;
  gap: 6px;
  margin: 0 0 2px;
  font-size: 12px;
  font-weight: 650;
  color: var(--s-text);
}
.option-group-title .mdi { font-size: 14px; color: var(--s-text-muted); }
.option-group-hint {
  margin: 0 0 2px;
  font-size: 11.5px;
  line-height: 1.4;
  color: var(--s-text-muted);
}
.tls-banner {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  margin-bottom: 12px;
  padding: 9px 11px;
  border: 1px solid var(--s-border);
  border-radius: 10px;
  background: var(--s-bg-input);
  font-size: 12.5px;
  line-height: 1.45;
  color: var(--s-text-secondary);
}
.tls-banner .mdi { font-size: 16px; margin-top: 1px; flex: none; }
.tls-banner.is-acme {
  background: var(--s-success-subtle);
  border-color: transparent;
  color: var(--s-text);
}
.tls-banner.is-acme .mdi { color: var(--s-success); }
.tls-banner.is-self {
  background: var(--s-warning-subtle);
  border-color: transparent;
  color: var(--s-text);
}
.tls-banner.is-self .mdi { color: var(--s-warning); }
.tls-banner.is-off .mdi { color: var(--s-text-muted); }
.default-note {
  margin: 0 0 12px;
  padding: 9px 11px;
  border: 1px dashed var(--s-border);
  border-radius: 10px;
  font-size: 12.5px;
  line-height: 1.45;
  color: var(--s-text-secondary);
}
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
.snippet:focus { outline: none; border-color: var(--s-accent); }
@media (max-width: 900px) {
  .grid { grid-template-columns: 1fr; }
}
.preset-row { display: flex; align-items: center; gap: 8px; }
.preset-row > :first-child { flex: 1; }
.test-ok { color: var(--s-success); font-size: 12px; }
.test-fail { color: var(--s-danger); font-size: 12px; }
</style>
