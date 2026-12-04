<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
import type { ThemeId } from "~/composables/useTheme";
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

type StorageResponse = { prefs: LogPrefs; disk: DiskInfo | null };

const { currentTheme, setTheme, themes, THEME_META } = useTheme();
const { locale, apply, locales } = useAppLocale();
const { t } = useI18n();
const { state, startTotp, confirmTotp, disableTotp } = useAuth();
const route = useRoute();

const tab = ref(route.query.tab === "storage" ? "storage" : "appearance");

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
  void load();
  void loadStorage();
  void reloadPasskeys();
});

// ─── Storage: which logs nginx writes to disk, and free space on that partition ───
const storage = ref<StorageResponse | null>(null);
const draft = ref<LogPrefs | null>(null);
const storageError = ref<string | null>(null);
const storageSaved = ref(false);
const saving = ref(false);
const canEdit = computed(() => state.value.role === "admin");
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

async function saveStorage() {
  if (!draft.value) return;
  saving.value = true;
  storageError.value = null;
  storageSaved.value = false;
  try {
    const data = await apiJson<StorageResponse>("/admin/api/system/storage", {
      method: "PUT",
      body: JSON.stringify(draft.value),
    });
    storage.value = data;
    draft.value = { ...data.prefs };
    storageSaved.value = true;
  } catch (err) {
    storageError.value = err instanceof Error ? err.message : String(err);
  } finally {
    saving.value = false;
  }
}

function fileSize(key: string) {
  return formatBytes(disk.value?.files.find((file) => file.key === key)?.bytes ?? 0);
}

function setPref(key: "access" | "traffic" | "stream" | "error", value: boolean) {
  if (!draft.value) return;
  draft.value[key] = value;
  storageSaved.value = false;
}

function setAlertPercent(value: number) {
  if (!draft.value) return;
  draft.value.alert_percent = value;
  storageSaved.value = false;
}
</script>

<template>
  <div class="page">
    <AppPageHeader :title="$t('settings.title')" :subtitle="$t('settings.subtitle')" />

    <SAlert v-if="error" variant="warning" closable class="block-alert">
      {{ $t("settings.noConnection", { error }) }}
    </SAlert>

    <section class="card">
      <STabs v-model="tab" :panes="panes" />

      <STabPane name="appearance" :active="tab === 'appearance'">
        <div class="pane">
          <div class="field">
            <SFormItem :label="$t('settings.themeLabel')">
              <SSelect :model-value="currentTheme" :options="themeOptions" @update:model-value="changeTheme" />
            </SFormItem>
            <p class="muted small">{{ themeDescription }}</p>
            <p class="muted small">{{ $t("settings.themeHint") }}</p>
          </div>
        </div>
      </STabPane>

      <STabPane name="language" :active="tab === 'language'">
        <div class="pane">
          <div class="field">
            <SFormItem :label="$t('settings.languageLabel')">
              <SSelect :model-value="locale" :options="languageOptions" @update:model-value="changeLocale" />
            </SFormItem>
            <p class="muted small">{{ $t("settings.languageHint") }}</p>
          </div>
        </div>
      </STabPane>

      <STabPane name="storage" :active="tab === 'storage'">
        <div class="pane">
          <SAlert v-if="storageError" variant="error" closable>
            {{ $t("settings.storageSaveError", { error: storageError }) }}
          </SAlert>
          <SAlert v-if="storageSaved" variant="success" closable>
            {{ $t("settings.storageSaved") }}
          </SAlert>
          <template v-if="draft">
            <SAlert
              v-if="disk && disk.level !== 'ok'"
              :variant="disk.level === 'critical' ? 'error' : 'warning'"
            >
              {{ $t("settings.storageLow", { free: formatBytes(disk.avail_bytes), path: disk.path }) }}
            </SAlert>

            <div class="field">
              <SFormItem :label="$t('settings.storageAlertAt')">
                <SSelect
                  :model-value="draft.alert_percent"
                  :options="alertOptions"
                  :number="true"
                  :disabled="!canEdit"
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

            <div class="log-list">
              <div class="log-row">
                <div class="log-text">
                  <strong>{{ $t("settings.storageAccess") }} <span class="size">{{ fileSize("access") }}</span></strong>
                  <small class="muted">{{ $t("settings.storageAccessHint") }}</small>
                </div>
                <SSwitch :model-value="draft.access" :disabled="!canEdit" @update:model-value="setPref('access', $event)" />
              </div>
              <div class="log-row">
                <div class="log-text">
                  <strong>{{ $t("settings.storageTraffic") }} <span class="size">{{ fileSize("traffic") }}</span></strong>
                  <small class="muted">{{ $t("settings.storageTrafficHint") }}</small>
                </div>
                <SSwitch :model-value="draft.traffic" :disabled="!canEdit" @update:model-value="setPref('traffic', $event)" />
              </div>
              <div class="log-row">
                <div class="log-text">
                  <strong>{{ $t("settings.storageStream") }} <span class="size">{{ fileSize("stream") }}</span></strong>
                  <small class="muted">{{ $t("settings.storageStreamHint") }}</small>
                </div>
                <SSwitch :model-value="draft.stream" :disabled="!canEdit" @update:model-value="setPref('stream', $event)" />
              </div>
              <div class="log-row">
                <div class="log-text">
                  <strong>{{ $t("settings.storageError") }} <span class="size">{{ fileSize("error") }}</span></strong>
                  <small class="muted">{{ $t("settings.storageErrorHint") }}</small>
                </div>
                <SSwitch :model-value="draft.error" :disabled="!canEdit" @update:model-value="setPref('error', $event)" />
              </div>
            </div>
            <p class="muted small">{{ $t("settings.storageHint") }}</p>

            <div>
              <SButton
                :label="$t('common.save')"
                icon="mdi-content-save"
                :loading="saving"
                :disabled="!canEdit"
                @click="saveStorage"
              />
            </div>
          </template>
          <p v-else class="muted small">{{ $t("settings.querying") }}</p>
        </div>
      </STabPane>

      <STabPane name="account" :active="tab === 'account'">
        <div class="pane">
          <div class="rows">
            <div class="row">
              <span class="muted">{{ $t("settings.email") }}</span>
              <span>{{ state.email ?? "—" }}</span>
            </div>
            <div class="row">
              <span class="muted">{{ $t("settings.totpCode") }}</span>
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
            </div>
          </div>
          <SAlert v-if="totpNotice" variant="success">{{ totpNotice }}</SAlert>
          <p class="muted small">{{ $t("settings.totpHint") }}</p>
          <p class="muted small">{{ $t("settings.passwordNote") }}</p>

          <h3 class="section">{{ $t("settings.passkeysTitle") }}</h3>
          <div class="row">
            <span class="muted">{{ $t("settings.passkeys") }}</span>
            <STag :variant="passkeys.length ? 'success' : 'default'">
              {{ passkeys.length ? $t("settings.passkeyCount", { n: passkeys.length }) : $t("settings.passkeyNone") }}
            </STag>
            <SButton
              v-if="!state.dev"
              size="sm"
              variant="primary"
              :label="$t('settings.passkeyAdd')"
              :disabled="!passkeySupported"
              @click="openPasskey"
            />
          </div>
          <div v-for="key in passkeys" :key="key.id" class="row passkey-row">
            <span>{{ key.name }}</span>
            <span class="muted small">{{ passkeyDate(key.created_ms) }}</span>
            <SButton size="sm" variant="danger" :label="$t('common.delete')" @click="forgetPasskey(key.id)" />
          </div>
          <SAlert v-if="passkeyNotice" variant="success">{{ passkeyNotice }}</SAlert>
          <SAlert v-if="passkeyError" variant="error">{{ passkeyError }}</SAlert>
          <p class="muted small">{{ $t("settings.passkeyHint") }}</p>
          <p v-if="!passkeySupported" class="muted small">{{ $t("settings.passkeyUnsupported") }}</p>
        </div>
      </STabPane>

      <STabPane name="about" :active="tab === 'about'">
        <div class="pane">
          <p class="muted small">{{ $t("settings.product") }}</p>
          <div v-if="health" class="rows">
            <div class="row">
              <span class="muted">{{ $t("settings.status") }}</span>
              <STag :variant="health.status === 'ok' ? 'success' : 'danger'">{{ health.status }}</STag>
            </div>
            <div class="row">
              <span class="muted">{{ $t("settings.version") }}</span>
              <span>{{ health.name }} {{ health.version }}</span>
            </div>
            <div v-if="nginx" class="row">
              <span class="muted">{{ $t("settings.nginxVersion") }}</span>
              <span>{{ (nginx.version ?? $t("settings.noData")).replace("nginx version: ", "") }}</span>
            </div>
            <div class="row">
              <span class="muted">{{ $t("settings.license") }}</span>
              <span>{{ health.license }}</span>
            </div>
            <div class="row">
              <span class="muted">{{ $t("settings.uptime") }}</span>
              <span>{{ uptime(health.uptime_s) }}</span>
            </div>
          </div>
          <div v-else class="muted small">{{ loading ? $t("settings.querying") : $t("settings.noData") }}</div>
        </div>
      </STabPane>
    </section>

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
.page { display: grid; gap: 16px; }
.head { display: flex; align-items: flex-start; justify-content: space-between; gap: 16px; flex-wrap: wrap; }
.head h1 { margin: 0 0 2px; font-size: 20px; }
.head p { margin: 0; font-size: 13px; }
.actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.card {
  background: var(--s-bg-surface);
  border: 1px solid var(--s-border);
  border-radius: 14px;
  box-shadow: var(--s-shadow);
  padding: 16px 18px;
  max-width: 720px;
}
.block-alert { max-width: 720px; }
.pane { display: grid; gap: 10px; padding-top: 14px; }
.field { display: grid; gap: 6px; max-width: 320px; }
.muted { color: var(--s-text-secondary); }
.small { font-size: 12px; }
.rows { display: grid; gap: 6px; }
.row { display: flex; align-items: center; gap: 10px; font-size: 13px; }
.section { margin: 8px 0 0; font-size: 14px; }
.passkey-row { padding: 4px 0; border-top: 1px solid var(--s-border); }
.row .muted { min-width: 120px; }
.form { display: grid; gap: 10px; }
.dialog-actions { display: flex; justify-content: flex-end; gap: 8px; margin-top: 4px; }

/* Log partition usage */
.usage { display: grid; gap: 6px; }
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
.usage code {
  font-family: var(--s-font-mono, ui-monospace, monospace);
  font-size: 11.5px;
  word-break: break-all;
}

/* One row per log file */
.log-list {
  display: grid;
  border: 1px solid var(--s-border);
  border-radius: 10px;
  overflow: hidden;
}
.log-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 14px;
  padding: 10px 12px;
}
.log-row + .log-row { border-top: 1px solid var(--s-border); }
.log-text { display: grid; gap: 2px; min-width: 0; }
.log-text strong { font-size: 13px; font-weight: 600; }
.log-text small { font-size: 11.5px; line-height: 1.35; }
.log-text .size {
  margin-left: 6px;
  font-size: 11px;
  font-weight: 500;
  color: var(--s-text-muted);
  font-variant-numeric: tabular-nums;
}
</style>
