<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
// Shared subnavigation of the Monitoring section: Map, Analytics and Traffic flow.
const { t } = useI18n();
const route = useRoute();

const tabs = computed(() => [
  { to: "/monitoring/map", key: "nav.monitorMap", icon: "mdi-map-outline" },
  { to: "/monitoring/analytics", key: "nav.monitorAnalytics", icon: "mdi-chart-areaspline" },
  {
    to: "/monitoring/traffic-flow",
    key: "nav.monitorTrafficFlow",
    icon: "mdi-transit-connection-variant",
  },
]);

function isActive(to: string): boolean {
  if (to === "/monitoring/analytics")
    return route.path === "/monitoring" || route.path.startsWith("/monitoring/analytics");
  return route.path === to || route.path.startsWith(`${to}/`);
}
</script>

<template>
  <nav class="monitor-tabs" :aria-label="t('nav.monitoring')">
    <NuxtLink
      v-for="tab in tabs"
      :key="tab.to"
      :to="tab.to"
      class="monitor-tab"
      :class="{ 'is-active': isActive(tab.to) }"
    >
      <span class="mdi" :class="tab.icon" />
      <span>{{ t(tab.key) }}</span>
    </NuxtLink>
  </nav>
</template>

<style scoped>
.monitor-tabs {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
  padding: 4px;
  width: fit-content;
  max-width: 100%;
  border: 1px solid var(--s-border);
  border-radius: 12px;
  background: var(--s-bg-surface);
}
.monitor-tab {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 32px;
  padding: 0 12px;
  border-radius: 8px;
  color: var(--s-text-secondary);
  font-size: 12px;
  font-weight: 500;
  white-space: nowrap;
  transition: background 0.15s, color 0.15s;
}
.monitor-tab .mdi {
  font-size: 16px;
}
.monitor-tab:hover {
  background: var(--s-bg-hover);
  color: var(--s-text);
}
.monitor-tab.is-active {
  background: var(--s-accent-subtle);
  color: var(--s-accent);
}
</style>
