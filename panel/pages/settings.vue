<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
import type { ThemeId } from "~/composables/useTheme";
import type { CountryTable } from "~/types/hosts";
import type { GeoIpStatus, MutedEntry, MutedList } from "~/types/monitoring";
import { setServerGeoMode } from "~/composables/useGeo";
import type { TotpEnrollment } from "~/composables/useAuth";
import { formatBytes } from "~/utils/bytes";

type Health = {
  status: string;
  name: string;
  version: string;
  uptime_s: number;
  license: string;
};

type NginxStatus = {
  version: string | null;
  running: boolean;
  server_blocks: number;
  generation: number;
};

type LogPrefs = {
  access: boolean;
  traffic: boolean;
  stream: boolean;
  error: boolean;
  alert_percent: number;
  /** Keeps stats.json and ban-history.json on disk so a restart does not lose them. */
  history: boolean;
};

type LogFileUsage = {
  key: string;
  name: string;
  bytes: number;
  enabled: boolean;
};

type DiskInfo = {
  path: string;
  total_bytes: number;
  used_bytes: number;
  avail_bytes: number;
  used_percent: number;
  alert_percent: number;
  level: "ok" | "warning" | "critical";
  files: LogFileUsage[];
};

type StorageResponse = {
  prefs: LogPrefs;
  disk: DiskInfo | null;
  /** What the history files weigh and whether they are being written. */
  history: { enabled: boolean; bytes: number };
};

const { currentTheme, setTheme, themes, THEME_META } = useTheme();
const { locale, apply, locales } = useAppLocale();
const { t } = useI18n();
const { state, startTotp, confirmTotp, disableTotp } = useAuth();
const route = useRoute();

const startTab = ["storage", "geolocation", "muted"].includes(String(route.query.tab))
  ? String(route.query.tab)
  : "appearance";
const tab = ref(startTab);

// The topbar's disk chip links here with ?tab=storage; clicking it while already on the
// page does not remount the view, so the query has to be watched, not only read.
watch(
  () => route.query.tab,
  (value) => {
    if (value === "storage" || value === "geolocation" || value === "muted") tab.value = value;
  },
);

// ─── Account: self-service TOTP enrollment ───
const totpOpen = ref(false);
const totpEnrollment = ref<TotpEnrollment | null>(null);
const totpCode = ref("");
const totpBusy = ref(false);
const totpError = ref<string | null>(null);
const totpNotice = ref<string | null>(null);

const totpDisableOpen = ref(false);
const totpPassword = ref("");

// ─── Account: passkeys ───
const {
  keys: passkeys,
  busy: passkeyBusy,
  supported: passkeySupported,
  reload: reloadPasskeys,
  add: addPasskey,
  remove: dropPasskey,
} = usePasskey();
const passkeyOpen = ref(false);
const passkeyName = ref("");
const passkeyError = ref<string | null>(null);
const passkeyNotice = ref<string | null>(null);

function openPasskey() {
  passkeyError.value = null;
  passkeyNotice.value = null;
  passkeyName.value = deviceName();
  passkeyOpen.value = true;
}

async function confirmPasskey() {
  passkeyError.value = null;
  const error = await addPasskey(passkeyName.value);
  if (error) {
    passkeyError.value = error;
    return;
  }
  passkeyOpen.value = false;
  passkeyNotice.value = t("settings.passkeyAddedNow");
}

async function forgetPasskey(id: string) {
  passkeyNotice.value = null;
  const error = await dropPasskey(id);
  if (error) passkeyError.value = error;
}

function passkeyDate(ms: number) {
  return new Date(ms).toLocaleDateString();
}

const passkeyColumns = computed(() => [
  { key: "name", label: t("settings.passkeyName") },
  { key: "created", label: t("settings.passkeyCreated"), width: 150 },
  { key: "row-actions", label: "", width: 64, align: "right" as const },
]);

// ─── Account: remembered browsers (the code is replaced by a cookie for 30 days) ───
const { keys: devices, reload: reloadDevices, revoke: forgetDeviceId } = useDevices();
const deviceError = ref<string | null>(null);
const deviceNotice = ref<string | null>(null);

async function forgetDevice(id: string) {
  deviceError.value = null;
  deviceNotice.value = null;
  const error = await forgetDeviceId(id);
  if (error) {
    deviceError.value = error;
    return;
  }
  deviceNotice.value = t("settings.deviceRevokedNow");
}

function deviceDate(ms: number) {
  return ms ? new Date(ms).toLocaleDateString() : "—";
}

const deviceColumns = computed(() => [
  { key: "name", label: t("settings.deviceName") },
  { key: "lastUsed", label: t("settings.deviceLastUsed"), width: 120 },
  { key: "expires", label: t("settings.deviceExpires"), width: 120 },
  { key: "ip", label: t("settings.deviceIp"), width: 150 },
  { key: "row-actions", label: "", width: 64, align: "right" as const },
]);

function resetTotpDialog() {
  totpEnrollment.value = null;
  totpCode.value = "";
  totpPassword.value = "";
  totpError.value = null;
  totpBusy.value = false;
}

async function openTotp() {
  resetTotpDialog();
  totpNotice.value = null;
  totpOpen.value = true;
  totpBusy.value = true;
  const result = await startTotp();
  totpBusy.value = false;
  if (result.error) {
    totpError.value = result.error;
    return;
  }
  totpEnrollment.value = result.totp ?? null;
}

async function confirmTotpSetup() {
  totpError.value = null;
  if (!totpCode.value.trim()) {
    totpError.value = t("settings.totpCodeRequired");
    return;
  }
  totpBusy.value = true;
  const error = await confirmTotp(totpCode.value);
  totpBusy.value = false;
  if (error) {
    totpError.value = error;
    return;
  }
  totpOpen.value = false;
  resetTotpDialog();
  totpNotice.value = t("settings.totpEnabledNow");
}

function openTotpDisable() {
  resetTotpDialog();
  totpNotice.value = null;
  totpDisableOpen.value = true;
}

async function confirmTotpDisable() {
  totpError.value = null;
  if (!totpPassword.value) {
    totpError.value = t("settings.totpPasswordRequired");
    return;
  }
  totpBusy.value = true;
  const error = await disableTotp(totpPassword.value, totpCode.value);
  totpBusy.value = false;
  if (error) {
    totpError.value = error;
    return;
  }
  totpDisableOpen.value = false;
  resetTotpDialog();
  totpNotice.value = t("settings.totpDisabledNow");
}

const panes = computed(() => [
  { name: "appearance", label: t("settings.tabAppearance") },
  { name: "language", label: t("settings.tabLanguage") },
  { name: "storage", label: t("settings.tabStorage") },
  { name: "geolocation", label: t("settings.tabGeo") },
  { name: "muted", label: t("settings.tabMuted") },
  { name: "notify", label: t("settings.tabNotify") },
  { name: "account", label: t("settings.tabAccount") },
  { name: "about", label: t("settings.tabAbout") },
]);

const themeOptions = computed(() =>
  themes.map((id) => ({ label: THEME_META[id].name, value: id })),
);

const themeDescription = computed(() => {
  const keys: Record<string, string> = {
    tron: "settings.themeTronDesc",
    sark: "settings.themeSarkDesc",
    florida: "settings.themeFloridaDesc",
    "rustgrid-light": "settings.themeRustgridLightDesc",
    "rustgrid-dark": "settings.themeRustgridDarkDesc",
    "vervet-light": "settings.themeVervetLightDesc",
    "vervet-dark": "settings.themeVervetDarkDesc",
  };
  return t(keys[currentTheme.value] ?? "settings.themeTronDesc");
});

const languageOptions = computed(() =>
  locales.map((l) => ({ label: l.name, value: l.code })),
);

function changeTheme(value: string | number) {
  setTheme(String(value) as ThemeId);
}

function changeLocale(value: string | number) {
  void apply(String(value));
}

const health = ref<Health | null>(null);
const nginx = ref<NginxStatus | null>(null);
const error = ref<string | null>(null);
const loading = ref(true);

async function load() {
  loading.value = true;
  error.value = null;
  try {
    const [h, n] = await Promise.all([
      apiFetch("/admin/api/health", { headers: { accept: "application/json" } }).then(async (res) => {
        if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
        return (await res.json()) as Health;
      }),
      apiFetch("/admin/api/nginx/status", { headers: { accept: "application/json" } }).then(async (res) => {
        if (!res.ok) return null;
        return (await res.json()) as NginxStatus;
      }),
    ]);
    health.value = h;
    nginx.value = n;
  } catch (err) {
    error.value = err instanceof Error ? err.message : String(err);
  } finally {
    loading.value = false;
  }
}

function uptime(seconds: number) {
  if (seconds < 60) return `${seconds}s`;
  const m = Math.floor(seconds / 60);
  return m < 60 ? `${m}m ${seconds % 60}s` : `${Math.floor(m / 60)}h ${m % 60}m`;
}

onMounted(() => {
  if (route.query.tab === "storage") tab.value = "storage";
  if (route.query.tab === "geolocation") tab.value = "geolocation";
  void load();
  void loadStorage();
  void loadCountries();
  void loadGeoIp();
  void loadMuted();
  void reloadPasskeys();
  void reloadDevices();
});


const isAdmin = computed(() => state.value.role === "admin");

// ─── Geolocation: optional GeoLite2 City/ASN databases downloaded with a MaxMind license key ───
const geoip = ref<GeoIpStatus | null>(null);
const geoipKey = ref("");
const geoipBusy = ref(false);
const geoipError = ref<string | null>(null);
let geoipTimer: ReturnType<typeof setInterval> | null = null;

function applyGeoIp(status: GeoIpStatus) {
  geoip.value = status;
  setServerGeoMode(status.enabled);
  if (status.downloading && !geoipTimer) {
    geoipTimer = setInterval(() => void loadGeoIp(true), 2000);
  } else if (!status.downloading && geoipTimer) {
    clearInterval(geoipTimer);
    geoipTimer = null;
  }
}

async function loadGeoIp(quiet = false) {
  try {
    const data = await apiJson<{ geoip: GeoIpStatus }>("/admin/api/system/geoip");
    applyGeoIp(data.geoip);
    if (!quiet) geoipError.value = null;
  } catch (err) {
    if (!quiet) geoipError.value = err instanceof Error ? err.message : String(err);
  }
}

async function saveGeoIpKey() {
  if (!geoipKey.value.trim()) return;
  geoipBusy.value = true;
  geoipError.value = null;
  try {
    const data = await apiJson<{ geoip: GeoIpStatus }>("/admin/api/system/geoip", {
      method: "PUT",
      body: JSON.stringify({ license_key: geoipKey.value.trim() }),
    });
    geoipKey.value = "";
    applyGeoIp(data.geoip);
  } catch (err) {
    geoipError.value = err instanceof Error ? err.message : String(err);
  } finally {
    geoipBusy.value = false;
  }
}

async function forgetGeoIpKey() {
  geoipBusy.value = true;
  geoipError.value = null;
  try {
    const data = await apiJson<{ geoip: GeoIpStatus }>("/admin/api/system/geoip", {
      method: "PUT",
      body: JSON.stringify({ license_key: "" }),
    });
    applyGeoIp(data.geoip);
  } catch (err) {
    geoipError.value = err instanceof Error ? err.message : String(err);
  } finally {
    geoipBusy.value = false;
  }
}

async function updateGeoIp() {
  geoipBusy.value = true;
  geoipError.value = null;
  try {
    const data = await apiJson<{ geoip: GeoIpStatus }>("/admin/api/system/geoip/update", {
      method: "POST",
    });
    applyGeoIp(data.geoip);
  } catch (err) {
    geoipError.value = err instanceof Error ? err.message : String(err);
  } finally {
    geoipBusy.value = false;
  }
}

function geoipDate(ms: number | null | undefined): string {
  return ms ? new Date(ms).toLocaleDateString() : "—";
}

// ─── Muted IPs: addresses and networks hidden from the detailed traffic views ───
const muted = ref<MutedEntry[]>([]);
const mutedMax = ref(20);
const mutedNetwork = ref("");
const mutedNote = ref("");
const mutedError = ref<string | null>(null);
const mutedBusy = ref(false);
const mutedLoaded = ref(false);

async function loadMuted() {
  try {
    const data = await apiJson<MutedList>("/admin/api/muted");
    muted.value = data.entries ?? [];
    mutedMax.value = data.max ?? 20;
    mutedError.value = null;
  } catch (err) {
    mutedError.value = err instanceof Error ? err.message : String(err);
  } finally {
    mutedLoaded.value = true;
  }
}

async function addMuted() {
  if (mutedBusy.value || !mutedNetwork.value.trim()) return;
  mutedBusy.value = true;
  mutedError.value = null;
  try {
    const data = await apiJson<{ entries: MutedEntry[] }>("/admin/api/muted", {
      method: "POST",
      body: JSON.stringify({
        network: mutedNetwork.value.trim(),
        note: mutedNote.value.trim(),
      }),
    });
    muted.value = data.entries ?? [];
    mutedNetwork.value = "";
    mutedNote.value = "";
  } catch (err) {
    mutedError.value = err instanceof Error ? err.message : String(err);
  } finally {
    mutedBusy.value = false;
  }
}

async function removeMuted(id: number) {
  if (mutedBusy.value) return;
  mutedBusy.value = true;
  mutedError.value = null;
  try {
    const data = await apiJson<{ entries: MutedEntry[] }>(`/admin/api/muted/${id}`, {
      method: "DELETE",
    });
    muted.value = data.entries ?? [];
  } catch (err) {
    mutedError.value = err instanceof Error ? err.message : String(err);
  } finally {
    mutedBusy.value = false;
  }
}

function mutedWhen(seconds: number): string {
  return seconds ? new Date(seconds * 1000).toLocaleDateString() : "—";
}

// ─── Countries: the range table every country policy is resolved against ───
const geo = ref<CountryTable | null>(null);
const geoUrl = ref("");
const geoBusy = ref(false);
const geoError = ref<string | null>(null);
const geoSaved = ref(false);

async function loadCountries() {
  try {
    geo.value = await apiJson<CountryTable>("/admin/api/system/countries");
    geoError.value = null;
  } catch (err) {
    geoError.value = err instanceof Error ? err.message : String(err);
  }
}

async function updateCountries() {
  if (!geoUrl.value.trim()) return;
  geoBusy.value = true;
  geoError.value = null;
  geoSaved.value = false;
  try {
    geo.value = await apiJson<CountryTable>("/admin/api/system/countries", {
      method: "POST",
      body: JSON.stringify({ url: geoUrl.value.trim() }),
    });
    geoSaved.value = true;
  } catch (err) {
    geoError.value = err instanceof Error ? err.message : String(err);
  } finally {
    geoBusy.value = false;
  }
}

// ─── Storage: which logs nginx writes to disk, and free space on that partition ───
const storage = ref<StorageResponse | null>(null);
const draft = ref<LogPrefs | null>(null);
const storageError = ref<string | null>(null);
const storageSaved = ref(false);
const saving = ref(false);
const canEdit = computed(() => state.value.role === "admin" || state.value.role === "operator");
const disk = computed(() => storage.value?.disk ?? null);
const alertOptions = computed(() =>
  [70, 75, 80, 85, 90, 95].map((value) => ({ label: `${value}%`, value })),
);

async function loadStorage() {
  try {
    const data = await apiJson<StorageResponse>("/admin/api/system/storage");
    storage.value = data;
    draft.value = { ...data.prefs };
    storageError.value = null;
  } catch (err) {
    storageError.value = err instanceof Error ? err.message : String(err);
  }
}

// There is no Save button: each switch and the alert threshold are written as soon as they
// change, like the interface switches in Networking. A failed write puts the control back
// where the server has it instead of leaving the panel lying about the state.
let savedTimer: ReturnType<typeof setTimeout> | null = null;

async function saveStorage() {
  if (!draft.value) return;
  saving.value = true;
  storageError.value = null;
  storageSaved.value = false;
  if (savedTimer) clearTimeout(savedTimer);
  try {
    const data = await apiJson<StorageResponse>("/admin/api/system/storage", {
      method: "PUT",
      body: JSON.stringify(draft.value),
    });
    storage.value = data;
    draft.value = { ...data.prefs };
    storageSaved.value = true;
    savedTimer = setTimeout(() => {
      storageSaved.value = false;
    }, 2500);
  } catch (err) {
    storageError.value = err instanceof Error ? err.message : String(err);
    if (storage.value) draft.value = { ...storage.value.prefs };
  } finally {
    saving.value = false;
  }
}

onBeforeUnmount(() => {
  if (savedTimer) clearTimeout(savedTimer);
  if (geoipTimer) clearInterval(geoipTimer);
});

function fileSize(key: string) {
  return formatBytes(disk.value?.files.find((file) => file.key === key)?.bytes ?? 0);
}

function setPref(key: "access" | "traffic" | "stream" | "error" | "history", value: boolean) {
  if (!draft.value) return;
  draft.value[key] = value;
  void saveStorage();
}

function setAlertPercent(value: number) {
  if (!draft.value) return;
  draft.value.alert_percent = value;
  void saveStorage();
}
</script>

<template>
  <div class="page">
    <AppPageHeader :title="$t('settings.title')" :subtitle="$t('settings.subtitle')" />

    <SAlert v-if="error" variant="warning" closable class="block-alert">
      {{ $t("settings.noConnection", { error }) }}
    </SAlert>

    <STabs v-model="tab" :panes="panes" class="settings-tabs">
      <STabPane name="appearance" :active="tab === 'appearance'" class="pane">
        <section class="grid">
          <AppPanel :title="$t('settings.tabAppearance')" :subtitle="$t('settings.themeHint')">
            <div class="field">
              <SFormItem :label="$t('settings.themeLabel')">
                <SSelect
                  :model-value="currentTheme"
                  :options="themeOptions"
                  @update:model-value="changeTheme"
                />
              </SFormItem>
              <p class="muted small">{{ themeDescription }}</p>
            </div>
          </AppPanel>
        </section>
      </STabPane>

      <STabPane name="language" :active="tab === 'language'" class="pane">
        <section class="grid">
          <AppPanel :title="$t('settings.tabLanguage')" :subtitle="$t('settings.languageHint')">
            <div class="field">
              <SFormItem :label="$t('settings.languageLabel')">
                <SSelect
                  :model-value="locale"
                  :options="languageOptions"
                  @update:model-value="changeLocale"
                />
              </SFormItem>
            </div>
          </AppPanel>
        </section>
      </STabPane>

      <STabPane name="storage" :active="tab === 'storage'" class="pane">
        <section class="grid">
          <SAlert v-if="storageError" variant="error" closable>
            {{ $t("settings.storageSaveError", { error: storageError }) }}
          </SAlert>

          <AppPanel :title="$t('settings.panelDisk')" :subtitle="$t('settings.panelDiskSub')">
            <SAlert v-if="disk && disk.level !== 'ok'" :variant="disk.level === 'critical' ? 'error' : 'warning'">
              {{ $t("settings.storageLow", { free: formatBytes(disk.avail_bytes), path: disk.path }) }}
            </SAlert>

            <template v-if="draft">
              <div class="field">
                <SFormItem :label="$t('settings.storageAlertAt')">
                  <SSelect
                    :model-value="draft.alert_percent"
                    :options="alertOptions"
                    :number="true"
                    :disabled="!canEdit || saving"
                    @update:model-value="setAlertPercent(Number($event))"
                  />
                </SFormItem>
                <p class="muted small">{{ $t("settings.storageAlertHint") }}</p>
              </div>

              <div v-if="disk" class="usage">
                <div class="usage-bar">
                  <div class="usage-fill" :class="disk.level" :style="{ width: `${disk.used_percent}%` }" />
                </div>
                <div class="usage-legend">
                  <span>
                    {{ $t("settings.storageUsed", {
                      used: formatBytes(disk.used_bytes),
                      total: formatBytes(disk.total_bytes),
                    }) }}
                  </span>
                  <span>{{ $t("settings.storageFree", { free: formatBytes(disk.avail_bytes) }) }}</span>
                </div>
                <p class="muted small">{{ $t("settings.storagePath", { path: disk.path }) }}</p>
              </div>
              <p v-else class="muted small">{{ $t("settings.storageUnavailable") }}</p>
            </template>
            <p v-else class="muted small">{{ $t("settings.querying") }}</p>
          </AppPanel>

          <AppPanel :title="$t('settings.panelLogs')" :subtitle="$t('settings.panelLogsSub')">
            <template #actions>
              <STag v-if="storageSaved" size="sm" variant="success">{{ $t("settings.storageSaved") }}</STag>
            </template>
            <template v-if="draft">
              <HostOptionRow
                :label="$t('settings.storageAccess')"
                :note="fileSize('access')"
                :description="$t('settings.storageAccessHint')"
                :model-value="draft.access"
                :disabled="!canEdit || saving"
                @update:model-value="setPref('access', $event)"
              />
              <HostOptionRow
                :label="$t('settings.storageTraffic')"
                :note="fileSize('traffic')"
                :description="$t('settings.storageTrafficHint')"
                :model-value="draft.traffic"
                :disabled="!canEdit || saving"
                @update:model-value="setPref('traffic', $event)"
              />
              <HostOptionRow
                :label="$t('settings.storageStream')"
                :note="fileSize('stream')"
                :description="$t('settings.storageStreamHint')"
                :model-value="draft.stream"
                :disabled="!canEdit || saving"
                @update:model-value="setPref('stream', $event)"
              />
              <HostOptionRow
                :label="$t('settings.storageError')"
                :note="fileSize('error')"
                :description="$t('settings.storageErrorHint')"
                :model-value="draft.error"
                :disabled="!canEdit || saving"
                @update:model-value="setPref('error', $event)"
              />

              <HostOptionRow
                :label="$t('settings.storageHistory')"
                :note="formatBytes(storage?.history.bytes ?? 0)"
                :description="$t('settings.storageHistoryHint')"
                :model-value="draft.history"
                :disabled="!canEdit || saving"
                @update:model-value="setPref('history', $event)"
              />
              <p v-if="!draft.history" class="muted small history-off">
                {{ $t("settings.storageHistoryOff") }}
              </p>

              <p class="muted small">{{ $t("settings.storageHint") }}</p>
            </template>
            <p v-else class="muted small">{{ $t("settings.querying") }}</p>
          </AppPanel>

          <AppPanel
            :title="$t('settings.countriesTitle')"
            :subtitle="$t('settings.countriesHint')"
          >
            <template #actions>
              <STag v-if="geoSaved" size="sm" variant="success">
                {{ $t("settings.countriesUpdated") }}
              </STag>
            </template>
            <p v-if="geo && geo.ranges > 0" class="muted small">
              {{
                $t("settings.countriesLoaded", {
                  ranges: geo.ranges,
                  codes: geo.codes,
                })
              }}
            </p>
            <p v-else class="muted small">{{ $t("settings.countriesEmpty") }}</p>
            <p v-if="geo?.missing?.length" class="muted small">
              {{ $t("settings.countriesMissing", { codes: geo.missing.join(", ") }) }}
            </p>
            <SFormItem :label="$t('settings.countriesSource')">
              <div class="geo-row">
                <SInput
                  v-model="geoUrl"
                  :placeholder="$t('settings.countriesSourcePlaceholder')"
                  :disabled="!canEdit || geoBusy"
                />
                <SButton
                  :disabled="!canEdit || geoBusy || !geoUrl.trim()"
                  :label="$t('settings.countriesUpdate')"
                  @click="updateCountries"
                />
              </div>
            </SFormItem>
            <p v-if="geoError" class="muted small error">{{ geoError }}</p>
            <p class="muted small">{{ $t("settings.countriesFormat") }}</p>
            <p v-if="geo" class="muted small">
              {{ $t("settings.countriesFile") }}: <code>{{ geo.file }}</code>
            </p>
          </AppPanel>
        </section>
      </STabPane>

      <STabPane name="geolocation" :active="tab === 'geolocation'" class="pane">
        <section class="grid">
          <AppPanel :title="$t('settings.geoipTitle')" :subtitle="$t('settings.geoipHint')">
            <template #actions>
              <STag size="sm" :variant="geoip?.enabled ? 'success' : 'default'">
                {{ geoip?.enabled ? $t("settings.geoipReady") : $t("settings.geoipFallback") }}
              </STag>
            </template>
            <SAlert v-if="geoipError" variant="error" closable>{{ geoipError }}</SAlert>
            <SAlert v-if="geoip?.last_error" variant="warning">{{ geoip.last_error }}</SAlert>
            <dl class="facts">
              <dt>{{ $t("settings.geoipCity") }}</dt>
              <dd>
                <span class="inline">
                  <STag size="sm" :variant="geoip?.city_present ? 'success' : 'default'">
                    {{ geoip?.city_present ? $t("settings.geoipLoaded") : $t("settings.geoipMissing") }}
                  </STag>
                  <span v-if="geoip?.city_present" class="muted small">
                    {{ formatBytes(geoip.city_bytes) }} · {{ geoipDate(geoip.city_build_ms) }}
                  </span>
                </span>
              </dd>
              <dt>{{ $t("settings.geoipAsn") }}</dt>
              <dd>
                <span class="inline">
                  <STag size="sm" :variant="geoip?.asn_present ? 'success' : 'default'">
                    {{ geoip?.asn_present ? $t("settings.geoipLoaded") : $t("settings.geoipMissing") }}
                  </STag>
                  <span v-if="geoip?.asn_present" class="muted small">
                    {{ formatBytes(geoip.asn_bytes) }} · {{ geoipDate(geoip.asn_build_ms) }}
                  </span>
                </span>
              </dd>
              <dt>{{ $t("settings.geoipKey") }}</dt>
              <dd>{{ geoip?.configured ? `••••${geoip.key_hint}` : $t("settings.geoipNoKey") }}</dd>
              <dt>{{ $t("settings.geoipHostingList") }}</dt>
              <dd>{{ $t("settings.geoipHostingCount", { n: geoip?.hosting_asns ?? 0 }) }}</dd>
              <template v-if="geoip?.downloading">
                <dt>{{ $t("settings.geoipState") }}</dt>
                <dd><STag size="sm" variant="info">{{ $t("settings.geoipDownloading") }}</STag></dd>
              </template>
            </dl>
            <SFormItem :label="$t('settings.geoipKeyLabel')">
              <div class="geo-row">
                <SInput
                  v-model="geoipKey"
                  type="password"
                  autocomplete="off"
                  :placeholder="geoip?.configured ? $t('settings.geoipKeyKeep') : $t('settings.geoipKeyPlaceholder')"
                  :disabled="!isAdmin || geoipBusy"
                />
                <SButton
                  variant="primary"
                  :label="$t('settings.geoipSave')"
                  :disabled="!isAdmin || geoipBusy || !geoipKey.trim()"
                  :loading="geoipBusy"
                  @click="saveGeoIpKey"
                />
              </div>
            </SFormItem>
            <div class="geoip-actions">
              <SButton
                size="sm"
                icon="mdi-cloud-download-outline"
                :label="$t('settings.geoipUpdate')"
                :disabled="!isAdmin || geoipBusy || !geoip?.configured || geoip?.downloading"
                @click="updateGeoIp"
              />
              <SButton
                v-if="geoip?.configured"
                size="sm"
                variant="danger"
                :label="$t('settings.geoipForget')"
                :disabled="!isAdmin || geoipBusy"
                @click="forgetGeoIpKey"
              />
            </div>
            <div class="geoip-guide">
              <p class="geoip-guide-title">{{ $t("settings.geoipGuideTitle") }}</p>
              <p class="muted small">{{ $t("settings.geoipGuideIntro") }}</p>
              <ol class="geoip-guide-steps">
                <li>
                  <span>{{ $t("settings.geoipGuideStep1") }}</span>
                  <a
                    class="geoip-link"
                    href="https://www.maxmind.com/en/geolite2/signup"
                    target="_blank"
                    rel="noopener noreferrer"
                  >
                    {{ $t("settings.geoipGuideCreate") }}
                    <span class="mdi mdi-open-in-new" aria-hidden="true" />
                  </a>
                </li>
                <li>
                  <span>{{ $t("settings.geoipGuideStep2") }}</span>
                  <a
                    class="geoip-link"
                    href="https://www.maxmind.com/en/accounts/current/license-key"
                    target="_blank"
                    rel="noopener noreferrer"
                  >
                    {{ $t("settings.geoipGuideKeys") }}
                    <span class="mdi mdi-open-in-new" aria-hidden="true" />
                  </a>
                  <a
                    class="geoip-link"
                    href="https://support.maxmind.com/knowledge-base/articles/generate-a-maxmind-license-key"
                    target="_blank"
                    rel="noopener noreferrer"
                  >
                    {{ $t("settings.geoipGuideHow") }}
                    <span class="mdi mdi-open-in-new" aria-hidden="true" />
                  </a>
                </li>
                <li>{{ $t("settings.geoipGuideStep3") }}</li>
                <li>{{ $t("settings.geoipGuideStep4") }}</li>
              </ol>
              <p class="geoip-guide-links muted small">
                <a
                  class="geoip-link"
                  href="https://www.maxmind.com/en/accounts/current/geoip/downloads"
                  target="_blank"
                  rel="noopener noreferrer"
                >
                  {{ $t("settings.geoipGuideDownloads") }}
                  <span class="mdi mdi-open-in-new" aria-hidden="true" />
                </a>
                <a
                  class="geoip-link"
                  href="https://dev.maxmind.com/geoip/geolite2-free-geolocation-data/"
                  target="_blank"
                  rel="noopener noreferrer"
                >
                  {{ $t("settings.geoipGuideDocs") }}
                  <span class="mdi mdi-open-in-new" aria-hidden="true" />
                </a>
              </p>
            </div>
            <p v-if="!isAdmin" class="muted small">{{ $t("settings.geoipAdminOnly") }}</p>
            <p class="muted small">{{ $t("settings.geoipWhere") }}</p>
          </AppPanel>
        </section>
      </STabPane>

      <STabPane name="muted" :active="tab === 'muted'" class="pane">
        <section class="grid">
          <AppPanel :title="$t('settings.mutedTitle')" :subtitle="$t('settings.mutedHint', { max: mutedMax })">
            <SAlert v-if="mutedError" variant="error" closable>
              {{ $t("settings.mutedError", { error: mutedError }) }}
            </SAlert>
            <div class="muted-form">
              <SFormItem :label="$t('settings.mutedNetwork')">
                <SInput v-model="mutedNetwork" :placeholder="$t('settings.mutedNetworkPlaceholder')" :disabled="!canEdit || mutedBusy" />
              </SFormItem>
              <SFormItem :label="$t('settings.mutedNote')">
                <SInput v-model="mutedNote" :disabled="!canEdit || mutedBusy" />
              </SFormItem>
              <SButton
                variant="primary"
                icon="mdi-plus"
                :label="$t('settings.mutedAdd')"
                :disabled="!canEdit || mutedBusy || !mutedNetwork.trim()"
                :loading="mutedBusy"
                @click="addMuted"
              />
            </div>
            <p v-if="!canEdit" class="muted small">{{ $t("settings.mutedReadOnly") }}</p>
            <ul v-if="muted.length" class="muted-list">
              <li v-for="entry in muted" :key="entry.id">
                <span class="mono">{{ entry.network }}</span>
                <span class="muted note">{{ entry.note || "—" }}</span>
                <span class="muted small date">{{ mutedWhen(entry.created_at) }}</span>
                <SButton
                  v-if="canEdit"
                  size="sm"
                  icon="mdi-close"
                  :title="$t('settings.mutedRemove')"
                  :aria-label="$t('settings.mutedRemove')"
                  :disabled="mutedBusy"
                  @click="removeMuted(entry.id)"
                />
              </li>
            </ul>
            <p v-else class="muted small">{{ mutedLoaded ? $t("settings.mutedEmpty") : $t("settings.querying") }}</p>
          </AppPanel>
        </section>
      </STabPane>

      <STabPane name="notify" :active="tab === 'notify'" class="pane">
        <section class="grid">
          <NotifyChannels />
        </section>
      </STabPane>

      <STabPane name="account" :active="tab === 'account'" class="pane">
        <section class="grid">
          <AppPanel :title="$t('settings.tabAccount')" :subtitle="$t('settings.accountSub')">
            <dl class="facts">
              <dt>{{ $t("settings.email") }}</dt>
              <dd>{{ state.email ?? "—" }}</dd>
              <dt>{{ $t("settings.totpCode") }}</dt>
              <dd>
                <span class="inline">
                  <STag :variant="state.totp_enabled ? 'success' : 'default'">
                    {{ state.totp_enabled ? $t("settings.totpEnabled") : $t("settings.totpDisabled") }}
                  </STag>
                  <SButton
                    v-if="!state.dev"
                    size="sm"
                    :variant="state.totp_enabled ? 'danger' : 'primary'"
                    :label="state.totp_enabled ? $t('settings.totpDisable') : $t('settings.totpEnable')"
                    @click="state.totp_enabled ? openTotpDisable() : openTotp()"
                  />
                </span>
              </dd>
            </dl>
            <SAlert v-if="totpNotice" variant="success">{{ totpNotice }}</SAlert>
            <p class="muted small">{{ $t("settings.totpHint") }}</p>
            <p class="muted small">{{ $t("settings.passwordNote") }}</p>
          </AppPanel>

          <AppPanel :title="$t('settings.passkeysTitle')" :subtitle="$t('settings.passkeyHint')">
            <template #actions>
              <SButton
                v-if="!state.dev"
                size="sm"
                variant="primary"
                icon="mdi-plus"
                :label="$t('settings.passkeyAdd')"
                :disabled="!passkeySupported"
                @click="openPasskey"
              />
            </template>
            <SAlert v-if="passkeyNotice" variant="success">{{ passkeyNotice }}</SAlert>
            <SAlert v-if="passkeyError" variant="error">{{ passkeyError }}</SAlert>

            <STable :data="passkeys" :columns="passkeyColumns" row-key="id">
              <template #cell-name="{ row }">
                <span class="inline">
                  <span class="mdi mdi-key-chain-variant lead" />
                  <strong>{{ row.name }}</strong>
                </span>
              </template>
              <template #cell-created="{ row }">
                <span class="muted small">{{ passkeyDate(row.created_ms) }}</span>
              </template>
              <template #cell-row-actions="{ row }">
                <SButton
                  size="mini"
                  variant="danger"
                  icon="mdi-delete-outline"
                  :title="$t('common.delete')"
                  @click="forgetPasskey(row.id)"
                />
              </template>
              <template #empty>{{ $t("settings.passkeyNone") }}</template>
            </STable>

            <p v-if="!passkeySupported" class="muted small">{{ $t("settings.passkeyUnsupported") }}</p>
          </AppPanel>

          <AppPanel :title="$t('settings.devicesTitle')" :subtitle="$t('settings.devicesHint')">
            <SAlert v-if="deviceNotice" variant="success">{{ deviceNotice }}</SAlert>
            <SAlert v-if="deviceError" variant="error">{{ deviceError }}</SAlert>

            <STable :data="devices" :columns="deviceColumns" row-key="id">
              <template #cell-name="{ row }">
                <span class="inline">
                  <span class="mdi mdi-laptop lead" />
                  <strong>{{ row.name }}</strong>
                  <STag v-if="row.current" variant="info">{{ $t("settings.deviceCurrent") }}</STag>
                </span>
              </template>
              <template #cell-lastUsed="{ row }">
                <span class="muted small">{{ deviceDate(row.last_used_ms) }}</span>
              </template>
              <template #cell-expires="{ row }">
                <span class="muted small">{{ deviceDate(row.expires_ms) }}</span>
              </template>
              <template #cell-ip="{ row }">
                <span class="mono small">{{ row.ip }}</span>
              </template>
              <template #cell-row-actions="{ row }">
                <SButton
                  size="mini"
                  variant="danger"
                  icon="mdi-delete-outline"
                  :title="$t('settings.deviceRevoke')"
                  @click="forgetDevice(row.id)"
                />
              </template>
              <template #empty>{{ $t("settings.deviceNone") }}</template>
            </STable>
          </AppPanel>
        </section>
      </STabPane>

      <STabPane name="about" :active="tab === 'about'" class="pane">
        <AppPanel :title="$t('settings.tabAbout')" :subtitle="$t('settings.product')">
          <div class="about-intro">
            <AboutScene :active="tab === 'about'" :text="$t('settings.aboutIntro')" />
            <GithubRepoCard class="about-repo" />
          </div>
          <dl v-if="health" class="facts">
            <dt>{{ $t("settings.status") }}</dt>
            <dd>
              <STag :variant="health.status === 'ok' ? 'success' : 'danger'">{{ health.status }}</STag>
            </dd>
            <dt>{{ $t("settings.version") }}</dt>
            <dd>{{ health.name }} {{ health.version }}</dd>
            <dt v-if="nginx">{{ $t("settings.nginxVersion") }}</dt>
            <dd v-if="nginx">{{ (nginx.version ?? $t("settings.noData")).replace("nginx version: ", "") }}</dd>
            <dt>{{ $t("settings.license") }}</dt>
            <dd>{{ health.license }}</dd>
            <dt>{{ $t("settings.uptime") }}</dt>
            <dd>{{ uptime(health.uptime_s) }}</dd>
          </dl>
          <p v-else class="muted small">{{ loading ? $t("settings.querying") : $t("settings.noData") }}</p>
        </AppPanel>
      </STabPane>
    </STabs>

    <SDialog v-model="passkeyOpen" :title="$t('settings.passkeyAddTitle')">
      <form class="form" @submit.prevent="confirmPasskey">
        <p class="muted small">{{ $t("settings.passkeyAddText") }}</p>
        <SFormItem :label="$t('settings.passkeyName')">
          <SInput v-model="passkeyName" />
        </SFormItem>
        <SAlert v-if="passkeyError" variant="error">{{ passkeyError }}</SAlert>
        <div class="dialog-actions">
          <SButton :label="$t('common.cancel')" @click="passkeyOpen = false" />
          <SButton
            :label="$t('settings.passkeyAdd')"
            variant="primary"
            native-type="submit"
            :loading="passkeyBusy"
          />
        </div>
      </form>
    </SDialog>

    <SDialog v-model="totpOpen" :title="$t('settings.totpEnableTitle')">
      <form class="form" @submit.prevent="confirmTotpSetup">
        <p class="muted small">{{ $t("settings.totpScan") }}</p>
        <QrCode
          v-if="totpEnrollment"
          :value="totpEnrollment.url"
          :label="$t('settings.totpQrAlt')"
        />
        <p v-else-if="totpBusy" class="muted small">{{ $t("settings.totpPreparing") }}</p>
        <SFormItem :label="$t('settings.totpSecret')">
          <SInput :model-value="totpEnrollment?.secret ?? ''" readonly />
        </SFormItem>
        <SFormItem :label="$t('settings.totpCodeLabel')">
          <SInput
            v-model="totpCode"
            placeholder="123456"
            inputmode="numeric"
            autocomplete="one-time-code"
            autofocus
          />
        </SFormItem>
        <SAlert v-if="totpError" variant="error">{{ totpError }}</SAlert>
        <div class="dialog-actions">
          <SButton :label="$t('common.cancel')" @click="totpOpen = false" />
          <SButton
            :label="$t('settings.totpConfirm')"
            variant="primary"
            native-type="submit"
            :loading="totpBusy"
          />
        </div>
      </form>
    </SDialog>

    <SDialog v-model="totpDisableOpen" :title="$t('settings.totpDisableTitle')">
      <form class="form" @submit.prevent="confirmTotpDisable">
        <p class="muted small">{{ $t("settings.totpDisableText") }}</p>
        <SFormItem :label="$t('settings.password')">
          <SInput v-model="totpPassword" type="password" autocomplete="current-password" />
        </SFormItem>
        <SFormItem :label="$t('settings.totpCodeLabel')">
          <SInput
            v-model="totpCode"
            placeholder="123456"
            inputmode="numeric"
            autocomplete="one-time-code"
          />
        </SFormItem>
        <SAlert v-if="totpError" variant="error">{{ totpError }}</SAlert>
        <div class="dialog-actions">
          <SButton :label="$t('common.cancel')" @click="totpDisableOpen = false" />
          <SButton
            :label="$t('settings.totpDisable')"
            variant="danger"
            native-type="submit"
            :loading="totpBusy"
          />
        </div>
      </form>
    </SDialog>
  </div>
</template>

<style scoped>
.geo-row {
  display: flex;
  gap: 8px;
  align-items: center;
}

.geo-row > :first-child {
  flex: 1;
  min-width: 0;
}
.geoip-actions { display: flex; gap: 8px; flex-wrap: wrap; margin: 10px 0 4px; }
.geoip-guide {
  margin: 12px 0;
  padding: 12px 14px;
  border: 1px solid var(--s-border);
  border-radius: 10px;
  background: var(--s-bg-surface-alt);
  font-size: 13px;
}
.geoip-guide p { margin: 0; }
.geoip-guide-title { font-weight: 600; margin-bottom: 4px; }
.geoip-guide-steps { margin: 8px 0; padding-left: 20px; display: grid; gap: 5px; }
.geoip-guide-links { display: flex; flex-wrap: wrap; gap: 6px 12px; }
.geoip-link {
  display: inline-flex;
  align-items: center;
  gap: 3px;
  color: var(--s-accent);
  text-decoration: none;
}
.geoip-link:hover, .geoip-link:focus-visible { text-decoration: underline; }
.geoip-link .mdi { font-size: 13px; }

.page { display: grid; gap: 16px; }
.block-alert { margin: 0; }
.settings-tabs :deep(.s-tabs__content) { padding: 16px 0 0; }
.pane { display: grid; gap: 16px; }
.grid { display: grid; gap: 16px; grid-template-columns: repeat(auto-fit, minmax(min(420px, 100%), 1fr)); }
.field { display: grid; gap: 8px; max-width: 380px; }
.muted { color: var(--s-text-secondary); }
.small { font-size: 12px; }
.inline { display: inline-flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.lead { color: var(--s-text-muted); font-size: 16px; }
.form { display: grid; gap: 10px; }
.dialog-actions { display: flex; justify-content: flex-end; gap: 8px; margin-top: 4px; }

/* Label/value pairs: the account details and the core data of About. */
.facts {
  display: grid;
  grid-template-columns: 140px minmax(0, 1fr);
  gap: 10px 16px;
  margin: 0 0 12px;
  font-size: 13px;
}
.facts dt { color: var(--s-text-secondary); }
.facts dd { margin: 0; min-width: 0; overflow-wrap: anywhere; }
.facts code { font-family: var(--s-font-mono, ui-monospace, monospace); font-size: 12px; }

/* About: the intro screen and the repository side by side, stacked when there is no room. */
.about-intro {
  display: grid;
  gap: 16px;
  grid-template-columns: minmax(0, 480px) minmax(0, 1fr);
  align-items: stretch;
  margin-bottom: 18px;
}

@media (max-width: 760px) {
  .about-intro {
    grid-template-columns: minmax(0, 1fr);
  }
}

/* Partition usage */
.usage { display: grid; gap: 6px; margin-top: 14px; }
.usage-bar {
  height: 8px;
  border-radius: 5px;
  background: var(--s-border);
  overflow: hidden;
}
.usage-fill {
  height: 100%;
  border-radius: 5px;
  background: var(--s-accent);
  transition: width 0.4s ease;
}
.usage-fill.warning { background: var(--s-warning); }
.usage-fill.critical { background: var(--s-danger); }
.usage-legend {
  display: flex;
  gap: 14px;
  flex-wrap: wrap;
  font-size: 12px;
  color: var(--s-text-secondary);
  font-variant-numeric: tabular-nums;
}
.usage p { margin: 0; }

.muted-form { display: flex; gap: 10px; align-items: flex-end; flex-wrap: wrap; }
.muted-form :deep(.s-form-item) { flex: 1; min-width: 190px; margin: 0; }
.muted-list { display: grid; gap: 8px; margin: 12px 0 0; padding: 0; list-style: none; }
.muted-list li { display: grid; grid-template-columns: minmax(120px, 190px) minmax(0, 1fr) 110px 34px; align-items: center; gap: 10px; padding: 8px 10px; border: 1px solid var(--s-border); border-radius: 10px; background: var(--s-bg-surface-alt); font-size: 12px; }
.muted-list .note { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.muted-list .date { text-align: right; white-space: nowrap; }
.mono { font-family: var(--s-font-mono, ui-monospace, monospace); }
.muted { color: var(--s-text-secondary); }
</style>
