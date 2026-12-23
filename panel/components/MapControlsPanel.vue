<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
// Controls overlay of Monitoring → Map: visualization mode, live toggles, filters, the summary
// of what is drawn and the busiest addresses. Shared by the desktop panel and the phone drawer.
type Option = { label: string; value: string };
type TopIpRow = { ip: string; requests: number; errors: number; locationId: string };
type Summary = { events: number; countries: number; cities: number; locations: number; lan: number };

const props = withDefaults(
  defineProps<{
    layer: "markers" | "heatmap";
    live: boolean;
    routeEffects: boolean;
    serverMarkers: boolean;
    liveRail: boolean;
    serverAvailable: boolean;
    summary: Summary;
    topIps: TopIpRow[];
    countryOptions: Option[];
    cityOptions: Option[];
    country: string;
    city: string;
    host: string;
    hostOptions: Option[];
    compact?: boolean;
  }>(),
  { compact: false },
);
const emit = defineEmits<{
  close: [];
  fit: [];
  goServer: [];
  clearFilters: [];
  inspect: [ip: string];
  fly: [locationId: string];
  "update:layer": [value: "markers" | "heatmap"];
  "update:live": [value: boolean];
  "update:routeEffects": [value: boolean];
  "update:serverMarkers": [value: boolean];
  "update:liveRail": [value: boolean];
  "update:country": [value: string];
  "update:city": [value: string];
  "update:host": [value: string];
}>();

const { t } = useI18n();

const layerValue = computed({
  get: () => props.layer,
  set: (value: string) => emit("update:layer", value === "heatmap" ? "heatmap" : "markers"),
});
const layerPanes = computed(() => [
  { name: "markers", label: t("map.layerMarkers") },
  { name: "heatmap", label: t("map.layerHeatmap") },
]);
const filtersActive = computed(() => Boolean(props.country || props.city || props.host));

function number(value: number): string {
  return value.toLocaleString();
}
</script>

<template>
  <div class="controls-content">
    <header class="controls-head">
      <h2>{{ $t("map.controlsTitle") }}</h2>
      <div class="head-actions">
        <SButton size="sm" icon="mdi-image-filter-center-focus" :label="$t('map.fit')" @click="emit('fit')" />
        <button type="button" class="close-btn" :title="$t('common.close')" @click="emit('close')">
          <span class="mdi mdi-close" />
        </button>
      </div>
    </header>

    <section class="section">
      <div class="section-title">
        <span>{{ $t("map.visualization") }}</span>
        <span v-if="layer === 'markers'" class="legend">
          <i class="dot" style="background: var(--s-success)" />
          <i class="dot" style="background: var(--s-warning)" />
          <i class="dot" style="background: var(--s-danger)" />
        </span>
      </div>
      <STabs v-model="layerValue" :panes="layerPanes" />
    </section>

    <section class="section">
      <div class="section-title">{{ $t("map.live") }}</div>
      <label class="switch-row">
        <span class="mdi mdi-access-point-network" />
        <span class="switch-label-text">{{ $t("map.live") }}</span>
        <SSwitch :model-value="live" @update:model-value="emit('update:live', $event)" />
      </label>
      <label class="switch-row" :class="{ disabled: !serverAvailable }" :title="!serverAvailable ? $t('map.noServerLocation') : undefined">
        <span class="mdi mdi-vector-polyline" />
        <span class="switch-label-text">{{ $t("map.routeEffects") }}</span>
        <small v-if="!serverAvailable">{{ $t("map.noServerLocation") }}</small>
        <SSwitch :model-value="routeEffects" :disabled="!serverAvailable" @update:model-value="emit('update:routeEffects', $event)" />
      </label>
      <label class="switch-row" :class="{ disabled: !serverAvailable }" :title="!serverAvailable ? $t('map.noServerLocation') : undefined">
        <span class="mdi mdi-server-network" />
        <span class="switch-label-text">{{ $t("map.serverMarkers") }}</span>
        <SSwitch :model-value="serverMarkers" :disabled="!serverAvailable" @update:model-value="emit('update:serverMarkers', $event)" />
      </label>
      <label v-if="!compact" class="switch-row">
        <span class="mdi mdi-view-split-vertical" />
        <span class="switch-label-text">{{ $t("map.liveRail") }}</span>
        <SSwitch :model-value="liveRail" @update:model-value="emit('update:liveRail', $event)" />
      </label>
    </section>

    <section class="section">
      <div class="section-title">{{ $t("map.filters") }}</div>
      <div class="filter-grid">
        <SSelect
          :model-value="host"
          :options="hostOptions"
          :placeholder="$t('map.allHosts')"
          @update:model-value="emit('update:host', String($event))"
        />
        <SSelect
          :model-value="country"
          :options="countryOptions"
          :placeholder="$t('map.allCountries')"
          @update:model-value="emit('update:country', String($event))"
        />
        <SSelect
          :model-value="city"
          :options="cityOptions"
          :placeholder="$t('map.allCities')"
          :disabled="!cityOptions.length"
          @update:model-value="emit('update:city', String($event))"
        />
      </div>
      <SButton v-if="filtersActive" size="sm" variant="text" icon="mdi-filter-remove-outline" :label="$t('map.clearFilters')" @click="emit('clearFilters')" />
    </section>

    <section class="section">
      <div class="section-title">{{ $t("map.summary") }}</div>
      <div class="summary-grid">
        <div><span>{{ $t("map.events") }}</span><strong>{{ number(summary.events) }}</strong></div>
        <div><span>{{ $t("map.countries") }}</span><strong>{{ number(summary.countries) }}</strong></div>
        <div><span>{{ $t("map.cities") }}</span><strong>{{ number(summary.cities) }}</strong></div>
        <div><span>{{ $t("map.locations") }}</span><strong>{{ number(summary.locations) }}</strong></div>
      </div>
      <p v-if="summary.lan" class="lan-note">{{ $t("map.lanNote", { n: number(summary.lan) }) }}</p>
    </section>

    <section class="section">
      <div class="section-title">{{ $t("map.topIps") }}</div>
      <ul v-if="topIps.length" class="top-ips">
        <li v-for="item in topIps" :key="item.ip" class="top-ip">
          <button type="button" class="ip-fly" :title="$t('map.flyTo')" @click="emit('fly', item.locationId)">
            <IpDetails :ip="item.ip" />
          </button>
          <span class="ip-count" :class="{ bad: item.errors > 0 }">{{ number(item.requests) }}</span>
          <SButton size="sm" icon="mdi-radar" :title="$t('map.inspectIp')" @click="emit('inspect', item.ip)" />
        </li>
      </ul>
      <p v-else class="muted small">{{ $t("monitor.noData") }}</p>
    </section>
  </div>
</template>

<style scoped>
.controls-content { display: grid; gap: 14px; padding: 12px 14px 16px; font-size: 12px; }
.controls-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.controls-head h2 { margin: 0; font-size: 13px; font-weight: 650; }
.head-actions { display: flex; align-items: center; gap: 4px; }
.close-btn {
  display: grid; place-items: center; width: 28px; height: 28px; border: 0; border-radius: 8px;
  background: transparent; color: var(--s-text-secondary); cursor: pointer; font-size: 16px;
}
.close-btn:hover { background: var(--s-bg-hover); color: var(--s-text); }
.section { display: grid; gap: 8px; padding-top: 12px; border-top: 1px solid var(--s-border-light); }
.section-title {
  display: flex; align-items: center; justify-content: space-between; gap: 8px;
  font-size: 10px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.06em;
  color: var(--s-text-muted);
}
.legend { display: inline-flex; gap: 3px; }
.legend .dot { display: inline-block; width: 6px; height: 6px; border-radius: 50%; }
.switch-row {
  display: flex; align-items: center; gap: 8px; min-height: 28px; cursor: pointer;
  color: var(--s-text-secondary);
}
.switch-row.disabled { opacity: 0.55; cursor: default; }
.switch-row .mdi { font-size: 15px; width: 16px; text-align: center; }
.switch-label-text { flex: 1 1 auto; color: var(--s-text); }
.switch-row small { font-size: 10px; color: var(--s-text-muted); }
.filter-grid { display: grid; gap: 6px; }
.filter-grid :deep(.s-select) { width: 100%; }
.filter-grid :deep(select) { width: 100%; }
.summary-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 6px; }
.summary-grid div {
  display: grid; gap: 1px; padding: 7px 9px; border: 1px solid var(--s-border);
  border-radius: 8px; background: var(--s-bg-surface-alt);
}
.summary-grid span { font-size: 10px; color: var(--s-text-secondary); }
.summary-grid strong { font-size: 14px; font-variant-numeric: tabular-nums; }
.lan-note { margin: 0; font-size: 11px; color: var(--s-text-secondary); }
.top-ips { list-style: none; margin: 0; padding: 0; display: grid; gap: 4px; }
.top-ip { display: grid; grid-template-columns: minmax(0, 1fr) auto auto; align-items: center; gap: 4px; }
.ip-fly {
  border: 0; background: transparent; padding: 2px 0; text-align: left; color: var(--s-text);
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px; cursor: pointer; min-width: 0;
}
.ip-count { font-size: 11px; color: var(--s-text-secondary); font-variant-numeric: tabular-nums; }
.ip-count.bad { color: var(--s-danger); }
.muted { color: var(--s-text-secondary); }
.small { font-size: 12px; }
</style>
