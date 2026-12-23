<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
// IP inspector: a main-menu section to look up any address. The address lives in the URL
// (`?ip=`) so links from the IP hover card land here with it already selected.
import { isIpAddress } from "~/utils/monitoring";

definePageMeta({ alias: ["/ip"] });

const { t } = useI18n();
const route = useRoute();
const router = useRouter();

const HISTORY_KEY = "guaita-ip-history";
const input = ref("");
const current = ref("");
const hours = ref(24);
const error = ref<string | null>(null);
const history = ref<string[]>([]);

const ranges = computed(() => [
  { hours: 1, label: t("ipInspector.range1h") },
  { hours: 6, label: t("ipInspector.range6h") },
  { hours: 24, label: t("ipInspector.range24h") },
]);

function remember(ip: string) {
  if (!isIpAddress(ip)) return;
  history.value = [ip, ...history.value.filter((entry) => entry !== ip)].slice(0, 12);
  if (import.meta.client) {
    try {
      localStorage.setItem(HISTORY_KEY, JSON.stringify(history.value));
    } catch {
      // storage unavailable: history is only a convenience
    }
  }
}

function readHistory() {
  if (!import.meta.client) return;
  try {
    const raw = JSON.parse(localStorage.getItem(HISTORY_KEY) ?? "[]");
    if (Array.isArray(raw)) history.value = raw.filter((value): value is string => typeof value === "string");
  } catch {
    history.value = [];
  }
}

function clearHistory() {
  history.value = [];
  if (import.meta.client) localStorage.removeItem(HISTORY_KEY);
}

function syncFromRoute() {
  const raw = route.query.ip;
  const ip = typeof raw === "string" ? raw.trim() : "";
  if (!ip) {
    current.value = "";
    error.value = null;
    return;
  }
  if (!isIpAddress(ip)) {
    current.value = "";
    error.value = t("ipInspector.invalidIp");
    return;
  }
  current.value = ip;
  input.value = ip;
  error.value = null;
  remember(ip);
}

function submit() {
  const value = input.value.trim();
  if (!isIpAddress(value)) {
    error.value = t("ipInspector.invalidIp");
    return;
  }
  error.value = null;
  void router.replace({ path: "/ip-inspector", query: { ...route.query, ip: value } });
}

function lookup(ip: string) {
  input.value = ip;
  submit();
}

watch(() => route.query.ip, syncFromRoute, { immediate: true });
onMounted(readHistory);
</script>

<template>
  <div class="page">
    <AppPageHeader :title="$t('ipInspector.pageTitle')" :subtitle="$t('ipInspector.pageSubtitle')" />

    <AppPanel>
      <form class="search" @submit.prevent="submit">
        <SInput
          v-model="input"
          class="search-input"
          :placeholder="$t('ipInspector.searchPlaceholder')"
          autocomplete="off"
          inputmode="text"
        >
          <template #prefix><span class="mdi mdi-radar" /></template>
        </SInput>
        <SButton variant="primary" icon="mdi-magnify" :label="$t('ipInspector.searchAction')" native-type="submit" />
      </form>
      <SAlert v-if="error" variant="error" class="search-alert">{{ error }}</SAlert>
      <div v-if="history.length" class="history">
        <span class="history-label">{{ $t("ipInspector.recentSearches") }}</span>
        <button
          v-for="ip in history"
          :key="ip"
          type="button"
          class="history-chip mono"
          @click="lookup(ip)"
        >
          {{ ip }}
        </button>
        <button type="button" class="history-clear" :title="$t('ipInspector.clearRecent')" @click="clearHistory">
          <span class="mdi mdi-close" />
        </button>
      </div>
    </AppPanel>

    <template v-if="current">
      <div class="toolbar">
        <div class="target">
          <span class="mdi mdi-radar" />
          <span class="mono target-ip">{{ current }}</span>
        </div>
        <div class="ranges">
          <SButton
            v-for="option in ranges"
            :key="option.hours"
            size="sm"
            :variant="hours === option.hours ? 'primary' : 'default'"
            :label="option.label"
            @click="hours = option.hours"
          />
        </div>
      </div>
      <AppPanel class="inspector-panel">
        <IpInspectorContent :key="`${current}-${hours}`" :ip="current" :hours="hours" />
      </AppPanel>
    </template>

    <AppPanel v-else :title="$t('ipInspector.emptyTitle')">
      <p class="muted small">{{ $t("ipInspector.emptyBody") }}</p>
      <div class="empty-links">
        <NuxtLink class="ext-link" to="/access-logs">
          <span class="mdi mdi-format-list-text" /> {{ $t("ipInspector.openAccessLogs") }}
        </NuxtLink>
        <NuxtLink class="ext-link" to="/monitoring/map">
          <span class="mdi mdi-map-outline" /> {{ $t("nav.monitorMap") }}
        </NuxtLink>
      </div>
    </AppPanel>
  </div>
</template>

<style scoped>
.page { display: grid; gap: 16px; grid-template-columns: minmax(0, 1fr); }
.search { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
.search-input { flex: 1 1 280px; min-width: 0; }
.search-alert { margin-top: 10px; }
.history { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; margin-top: 12px; }
.history-label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--s-text-muted); margin-right: 2px; }
.history-chip {
  height: 24px; padding: 0 8px; border: 1px solid var(--s-border); border-radius: 999px;
  background: var(--s-bg-surface-alt); color: var(--s-text-secondary); font-size: 11px; cursor: pointer;
}
.history-chip:hover { color: var(--s-text); border-color: var(--s-border-focus); }
.history-clear {
  display: grid; place-items: center; width: 22px; height: 22px; border: 0; border-radius: 50%;
  background: transparent; color: var(--s-text-muted); cursor: pointer;
}
.history-clear:hover { background: var(--s-bg-hover); color: var(--s-text); }
.toolbar { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }
.target { display: flex; align-items: center; gap: 8px; min-width: 0; }
.target .mdi { font-size: 18px; color: var(--s-accent); }
.target-ip { font-size: 15px; font-weight: 600; overflow-wrap: anywhere; }
.ranges { display: flex; gap: 6px; }
.inspector-panel { min-width: 0; }
.muted { color: var(--s-text-secondary); }
.small { font-size: 12px; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
.empty-links { display: flex; gap: 8px; flex-wrap: wrap; margin-top: 10px; }
.ext-link {
  display: inline-flex; align-items: center; gap: 5px; height: 28px; padding: 0 10px;
  border: 1px solid var(--s-border); border-radius: 999px; background: var(--s-bg-surface);
  color: var(--s-text-secondary); font-size: 12px; text-decoration: none;
}
.ext-link:hover { color: var(--s-text); border-color: var(--s-border-focus); background: var(--s-bg-hover); }
</style>
