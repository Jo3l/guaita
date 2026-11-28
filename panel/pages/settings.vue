<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
import type { ThemeId } from "~/composables/useTheme";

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

const { currentTheme, setTheme, themes, THEME_META } = useTheme();
const { locale, apply, locales } = useAppLocale();
const { t } = useI18n();
const { state } = useAuth();

const tab = ref("appearance");

const panes = computed(() => [
  { name: "appearance", label: t("settings.tabAppearance") },
  { name: "language", label: t("settings.tabLanguage") },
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

onMounted(load);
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
            </div>
          </div>
          <p class="muted small">{{ $t("settings.passwordNote") }}</p>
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
.row .muted { min-width: 120px; }
</style>
