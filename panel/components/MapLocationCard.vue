<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
// Details of one location on Monitoring → Map: counts, share, latest hit, OpenStreetMap link
// and the busiest addresses there with their hover card and the inspect action.
import type { MapLocation } from "~/types/map";
import { countryName, dateTime, shareLabel } from "~/utils/monitoring";

const props = withDefaults(
  defineProps<{ location: MapLocation; totalEvents: number; compact?: boolean }>(),
  { compact: false },
);
const emit = defineEmits<{ close: []; inspect: [ip: string] }>();
const { t, locale } = useI18n();

const title = computed(
  () => props.location.city || props.location.region || props.location.country || t("map.unknownLocation"),
);
const country = computed(() =>
  props.location.code
    ? countryName(props.location.code, props.location.country, locale.value)
    : props.location.country,
);
const where = computed(() =>
  [
    props.location.city && props.location.region && props.location.region !== props.location.city
      ? props.location.region
      : "",
    title.value === country.value ? "" : country.value,
  ]
    .filter(Boolean)
    .join(", "),
);
const osMapUrl = computed(() => {
  const lat = props.location.lat.toFixed(4);
  const lon = props.location.lon.toFixed(4);
  return `https://www.openstreetmap.org/?mlat=${lat}&mlon=${lon}#map=12/${lat}/${lon}`;
});
const topIps = computed(() => [...props.location.ips].sort((a, b) => b.requests - a.requests).slice(0, 8));
</script>

<template>
  <div class="location-card" :class="{ compact }">
    <header class="card-head">
      <span class="pin mdi mdi-map-marker" />
      <div class="titles">
        <strong>{{ title }}</strong>
        <span v-if="where">{{ where }}</span>
      </div>
      <button type="button" class="close" :title="$t('common.close')" @click="emit('close')">
        <span class="mdi mdi-close" />
      </button>
    </header>

    <div class="metrics">
      <div>
        <span class="mdi mdi-activity" />
        <span class="metric-label">{{ $t("map.events") }}</span>
        <strong>{{ location.requests.toLocaleString(locale) }}</strong>
      </div>
      <div>
        <span class="mdi mdi-account-multiple-outline" />
        <span class="metric-label">{{ $t("map.uniqueIps") }}</span>
        <strong>{{ location.uniqueIps.toLocaleString(locale) }}</strong>
      </div>
      <div>
        <span class="mdi mdi-percent-outline" />
        <span class="metric-label">{{ $t("map.ofAllEvents") }}</span>
        <strong>{{ totalEvents ? shareLabel(location.requests, totalEvents) : "—" }}</strong>
      </div>
      <div>
        <span class="mdi mdi-clock-outline" />
        <span class="metric-label">{{ $t("map.lastHit") }}</span>
        <strong class="stamp">{{ location.lastTs ? dateTime(location.lastTs) : "—" }}</strong>
      </div>
    </div>

    <div class="card-links">
      <a class="card-link" :href="osMapUrl" target="_blank" rel="noopener noreferrer">
        <span class="mdi mdi-open-in-new" /> {{ $t("map.openStreetMap") }}
      </a>
      <span v-if="location.errors" class="errors">{{ location.errors.toLocaleString(locale) }} {{ $t("map.errors") }}</span>
    </div>

    <section class="ips">
      <h3>{{ $t("map.topIps") }}</h3>
      <ul>
        <li v-for="ip in topIps" :key="ip.ip">
          <div class="ip-main">
            <IpDetails :ip="ip.ip" />
            <span class="ip-net">{{ ip.geo?.asn ? `AS${ip.geo.asn} ${ip.geo.org ?? ""}` : ip.geo?.org ?? "" }}</span>
          </div>
          <span class="ip-events">{{ ip.requests.toLocaleString(locale) }}</span>
          <SButton size="sm" icon="mdi-radar" :title="$t('map.inspectIp')" @click="emit('inspect', ip.ip)" />
        </li>
      </ul>
    </section>

    <p v-if="location.last" class="last-request">
      <span class="mdi mdi-history" />
      <span class="mono">{{ location.last.method }} {{ location.last.uri }}{{ location.last.query ? `?${location.last.query}` : "" }}</span>
      <span>{{ location.last.status }}</span>
    </p>
  </div>
</template>

<style scoped>
.location-card { display: grid; gap: 10px; font-size: 12px; width: 100%; }
.card-head { display: flex; align-items: flex-start; gap: 8px; }
.pin { font-size: 17px; color: var(--s-accent); margin-top: 1px; }
.titles { display: grid; gap: 1px; flex: 1 1 auto; min-width: 0; }
.titles strong { font-size: 13px; font-weight: 650; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.titles span { font-size: 11px; color: var(--s-text-secondary); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.close {
  display: grid; place-items: center; width: 24px; height: 24px; border: 0; border-radius: 7px;
  background: transparent; color: var(--s-text-secondary); cursor: pointer; font-size: 15px;
}
.close:hover { background: var(--s-bg-hover); color: var(--s-text); }
.metrics { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 6px; }
.metrics div {
  display: grid; grid-template-columns: auto 1fr; align-items: center; column-gap: 5px; gap: 1px;
  padding: 6px 8px; border: 1px solid var(--s-border); border-radius: 8px; background: var(--s-bg-surface-alt);
}
.metrics .mdi { font-size: 13px; color: var(--s-text-muted); grid-row: span 2; }
.metrics .metric-label { font-size: 10px; color: var(--s-text-secondary); }
.metrics strong { font-size: 13px; font-variant-numeric: tabular-nums; }
.metrics strong.stamp { font-size: 10px; font-weight: 550; }
.card-links { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.card-link { display: inline-flex; align-items: center; gap: 4px; font-size: 11px; color: var(--s-accent); }
.errors { color: var(--s-danger); font-size: 11px; }
.ips h3 { margin: 0 0 5px; font-size: 10px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.06em; color: var(--s-text-muted); }
.ips ul { list-style: none; margin: 0; padding: 0; display: grid; gap: 4px; }
.ips li { display: grid; grid-template-columns: minmax(0, 1fr) auto auto; align-items: center; gap: 5px; }
.ip-main { display: grid; gap: 0; min-width: 0; }
.ip-net { font-size: 10px; color: var(--s-text-muted); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.ip-events { font-size: 11px; color: var(--s-text-secondary); font-variant-numeric: tabular-nums; }
.last-request {
  display: flex; align-items: center; gap: 5px; margin: 0; padding-top: 7px;
  border-top: 1px solid var(--s-border-light); font-size: 10px; color: var(--s-text-secondary);
}
.last-request .mono { flex: 1 1 auto; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
.compact .metrics strong { font-size: 15px; }
.compact .titles strong { font-size: 15px; }
</style>
