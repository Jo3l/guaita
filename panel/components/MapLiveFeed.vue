<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
// Live surface of Monitoring → Map: rate and trend, response mix, top origins and the newest
// requests (All / Threats). The desktop live rail and the phone sheet share this component.
import type { TrafficRequest } from "~/types/monitoring";
import { useGeo } from "~/composables/useGeo";
import { classColor, clockTime } from "~/utils/monitoring";

type LiveSummary = {
  total: number;
  rate: number;
  threats: number;
  mix: { status: "2xx" | "3xx" | "4xx" | "5xx" | "other"; hits: number }[];
  origins: { code: string; name: string; flag: string; hits: number }[];
  sparkline: number[];
};

const props = withDefaults(
  defineProps<{ rows: TrafficRequest[]; summary: LiveSummary; lane: "all" | "threats"; compact?: boolean }>(),
  { compact: false },
);
const emit = defineEmits<{ "update:lane": [value: "all" | "threats"]; select: [row: TrafficRequest] }>();

const { t, locale } = useI18n();
const { info } = useGeo();

const maxSpark = computed(() => Math.max(1, ...props.summary.sparkline));
const originMax = computed(() => Math.max(1, ...props.summary.origins.map((item) => item.hits)));
const totalMix = computed(() => props.summary.mix.reduce((sum, item) => sum + item.hits, 0));

function place(row: TrafficRequest): string {
  const geo = info(row.ip);
  const city = geo?.city || row.city;
  const country = geo?.country || row.country;
  return [city, country].filter(Boolean).join(", ");
}

function fullPath(row: TrafficRequest): string {
  return row.query ? `${row.uri}?${row.query}` : row.uri;
}
</script>

<template>
  <div class="live-feed">
    <div class="vitals">
      <div class="rate">
        <strong>{{ summary.rate.toFixed(summary.rate >= 10 ? 0 : 2) }}</strong>
        <span>{{ $t("map.requestsPerSecond") }}</span>
      </div>
      <div class="spark" aria-hidden="true">
        <span
          v-for="(value, index) in summary.sparkline"
          :key="index"
          :style="{ height: `${Math.max(2, (value / maxSpark) * 100)}%` }"
        />
      </div>
    </div>
    <div class="live-meta">
      <span>{{ summary.total }} {{ $t("map.inWindow") }}</span>
      <span :class="{ bad: summary.threats > 0 }">{{ summary.threats }} {{ $t("map.threats") }}</span>
    </div>

    <div class="mix-bar" :title="summary.mix.map((part) => `${part.status} ${part.hits}`).join(', ')">
      <span
        v-for="part in summary.mix.filter((part) => part.hits)"
        :key="part.status"
        :style="{ width: `${(part.hits / Math.max(1, totalMix)) * 100}%`, background: classColor(part.status) }"
      />
    </div>
    <div class="mix-legend">
      <span v-for="part in summary.mix" :key="part.status">
        <i :style="{ background: classColor(part.status) }" /> {{ part.status === "other" ? $t("map.otherStatuses") : part.status }}
      </span>
    </div>

    <ul v-if="summary.origins.length" class="origins">
      <li v-for="origin in summary.origins" :key="origin.code">
        <span class="origin-name"><span class="flag">{{ origin.flag }}</span>{{ origin.name }}</span>
        <span class="origin-bar"><span :style="{ width: `${Math.round((origin.hits / originMax) * 100)}%` }" /></span>
        <span class="origin-count">{{ origin.hits.toLocaleString(locale) }}</span>
      </li>
    </ul>

    <div class="feed-head">
      <div class="lanes" role="tablist">
        <button
          type="button"
          role="tab"
          class="lane"
          :class="{ active: lane === 'all' }"
          :aria-selected="lane === 'all'"
          @click="emit('update:lane', 'all')"
        >
          {{ $t("map.allTraffic") }} <span>{{ summary.total }}</span>
        </button>
        <button
          type="button"
          role="tab"
          class="lane"
          :class="{ active: lane === 'threats' }"
          :aria-selected="lane === 'threats'"
          @click="emit('update:lane', 'threats')"
        >
          {{ $t("map.threatsTab") }} <span>{{ summary.threats }}</span>
        </button>
      </div>
    </div>

    <ul v-if="rows.length" class="feed-list">
      <li v-for="row in rows" :key="row.id">
        <button type="button" class="feed-row" @click="emit('select', row)">
          <span class="status-dot" :style="{ background: classColor(row.status) }" />
          <span class="feed-main">
            <span class="feed-top">
              <span class="mono">{{ row.method }} {{ fullPath(row) }}</span>
              <span class="mono status">{{ row.status }}</span>
            </span>
            <span class="feed-sub">
              <IpDetails :ip="row.ip" />
              <span v-if="place(row)" class="place">{{ place(row) }}</span>
              <span class="host">{{ row.host }}</span>
            </span>
          </span>
          <span class="mono time">{{ clockTime(row.ts_ms) }}</span>
        </button>
      </li>
    </ul>
    <p v-else class="empty">{{ lane === "threats" ? $t("map.noThreats") : $t("map.noLiveRequests") }}</p>
  </div>
</template>

<style scoped>
.live-feed { display: grid; gap: 10px; min-height: 0; font-size: 12px; }
.vitals { display: flex; align-items: flex-end; justify-content: space-between; gap: 10px; }
.rate { display: grid; gap: 1px; }
.rate strong { font-size: 22px; font-weight: 700; line-height: 1; font-variant-numeric: tabular-nums; }
.rate span { font-size: 10px; color: var(--s-text-secondary); }
.spark { display: flex; align-items: flex-end; gap: 2px; height: 30px; width: 100px; }
.spark span { flex: 1 1 0; min-width: 2px; border-radius: 1px; background: var(--s-accent); opacity: 0.75; }
.live-meta { display: flex; justify-content: space-between; gap: 8px; color: var(--s-text-secondary); font-size: 11px; }
.live-meta .bad { color: var(--s-danger); }
.mix-bar { display: flex; height: 7px; overflow: hidden; border-radius: 999px; background: var(--s-bg-hover); }
.mix-bar span { display: block; height: 100%; }
.mix-legend { display: flex; flex-wrap: wrap; gap: 8px; font-size: 10px; color: var(--s-text-secondary); }
.mix-legend span { display: inline-flex; align-items: center; gap: 3px; }
.mix-legend i { width: 6px; height: 6px; border-radius: 50%; }
.origins { list-style: none; margin: 0; padding: 0; display: grid; gap: 4px; }
.origins li { display: grid; grid-template-columns: minmax(0, 1fr) 60px auto; align-items: center; gap: 6px; font-size: 11px; }
.origin-name { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.flag { margin-right: 4px; }
.origin-bar { height: 4px; border-radius: 999px; background: var(--s-bg-hover); overflow: hidden; }
.origin-bar span { display: block; height: 100%; border-radius: 999px; background: var(--s-accent); }
.origin-count { color: var(--s-text-secondary); font-variant-numeric: tabular-nums; }
.feed-head { display: flex; align-items: center; justify-content: space-between; border-top: 1px solid var(--s-border-light); padding-top: 8px; }
.lanes { display: flex; gap: 4px; }
.lane {
  display: inline-flex; align-items: center; gap: 4px; height: 26px; padding: 0 8px;
  border: 1px solid transparent; border-radius: 7px; background: transparent;
  color: var(--s-text-secondary); font: inherit; font-size: 11px; cursor: pointer;
}
.lane span { color: var(--s-text-muted); font-size: 10px; }
.lane.active { background: var(--s-bg-hover); color: var(--s-text); border-color: var(--s-border); }
.feed-list { list-style: none; margin: 0; padding: 0; display: grid; gap: 2px; overflow-y: auto; min-height: 0; }
.feed-row {
  display: grid; grid-template-columns: 6px minmax(0, 1fr) auto; align-items: center; gap: 7px;
  width: 100%; padding: 5px 4px; border: 0; border-radius: 6px; background: transparent;
  color: var(--s-text); font: inherit; text-align: left; cursor: pointer;
}
.feed-row:hover { background: var(--s-bg-hover); }
.status-dot { width: 6px; height: 6px; border-radius: 50%; }
.feed-main { display: grid; gap: 1px; min-width: 0; }
.feed-top { display: flex; gap: 6px; justify-content: space-between; min-width: 0; font-size: 11px; }
.feed-top .mono:first-child { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.feed-top .status { color: var(--s-text-secondary); flex: 0 0 auto; }
.feed-sub { display: flex; align-items: center; gap: 5px; min-width: 0; font-size: 10px; color: var(--s-text-secondary); }
.feed-sub .place, .feed-sub .host { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.feed-sub .host { color: var(--s-text-muted); }
.time { color: var(--s-text-muted); font-size: 10px; }
.empty { margin: 6px 0; color: var(--s-text-secondary); text-align: center; padding: 12px 0; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
</style>
