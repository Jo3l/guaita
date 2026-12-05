<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
// Origins of the traffic on a world map: one marker per country, at the mean position of
// its IPs and sized by its share. SVG so it follows the theme tokens and needs no canvas
// loop; the country list lives beside it in the page.
import { WORLD_PATH, WORLD_VIEW } from "~/utils/world";
import type { Origin } from "~/types/origins";

const props = withDefaults(defineProps<{ origins: Origin[]; lan?: number }>(), { lan: 0 });

// Breathing room so islands at the edge (New Zealand, the Aleutians) are not cut.
const PAD = 6;
const view = {
  x: -PAD,
  y: -PAD / 2,
  w: WORLD_VIEW.width + PAD * 2,
  h: WORLD_VIEW.height + PAD,
};

type Marker = { origin: Origin; x: number; y: number; left: number; top: number; r: number };

const total = computed(() => props.origins.reduce((sum, item) => sum + item.requests, 0));

const markers = computed<Marker[]>(() =>
  props.origins.map((origin) => {
    const x = origin.lon + 180;
    const y = 90 - origin.lat;
    const share = total.value ? origin.requests / total.value : 0;
    return {
      origin,
      x,
      y,
      left: ((x - view.x) / view.w) * 100,
      top: ((y - view.y) / view.h) * 100,
      r: 2.6 + 6.2 * Math.sqrt(share),
    };
  }),
);

const hovered = ref<Marker | null>(null);

const tip = computed(() => {
  const marker = hovered.value;
  if (!marker) return null;
  const share = total.value ? Math.round((marker.origin.requests / total.value) * 100) : 0;
  const anchor = marker.left < 14 ? "0" : marker.left > 86 ? "-100%" : "-50%";
  // High latitudes (and the top of the card) have no room above: flip the tooltip below.
  const displace = marker.top < 18 ? "10px" : "calc(-100% - 10px)";
  return {
    text: marker.origin,
    share,
    style: {
      left: `${marker.left}%`,
      top: `${marker.top}%`,
      transform: `translate(${anchor}, ${displace})`,
    },
  };
});
</script>

<template>
  <div class="origin-map">
    <div class="frame">
      <svg
        :viewBox="`${view.x} ${view.y} ${view.w} ${view.h}`"
        role="img"
        :aria-label="$t('monitor.originsAria', { n: origins.length })"
      >
        <path class="land" :d="WORLD_PATH" fill-rule="evenodd" />

        <g
          v-for="marker in markers"
          :key="marker.origin.code"
          class="pin"
          @mouseenter="hovered = marker"
          @mouseleave="hovered = null"
        >
          <circle class="halo" :cx="marker.x" :cy="marker.y" :r="marker.r + 1.4" />
          <circle class="dot" :cx="marker.x" :cy="marker.y" :r="marker.r" />
          <circle class="hit" :cx="marker.x" :cy="marker.y" :r="marker.r + 4" />
        </g>
      </svg>

      <p v-if="!origins.length" class="empty">{{ $t("monitor.originsEmpty") }}</p>

      <div v-if="tip" class="tip" :style="tip.style">
        <span class="tip-flag">{{ tip.text.flag }}</span>
        <span class="tip-name">{{ tip.text.name }}</span>
        <strong>{{ tip.text.requests.toLocaleString() }}</strong>
        <span class="tip-share">{{ tip.share }}%</span>
      </div>
    </div>

    <p v-if="lan" class="lan">{{ $t("monitor.originsLan", { n: lan.toLocaleString() }) }}</p>
  </div>
</template>

<style scoped>
.origin-map { display: grid; gap: 6px; min-width: 0; }
.frame { position: relative; }
svg { display: block; width: 100%; height: auto; overflow: visible; }
.land {
  fill: color-mix(in srgb, var(--s-text) 15%, transparent);
  stroke: color-mix(in srgb, var(--s-text) 22%, transparent);
  stroke-width: 0.4;
}
.pin { cursor: default; }
.pin .halo { fill: var(--s-bg-surface); }
.pin .dot { fill: var(--s-accent); }
.pin .hit { fill: transparent; }
.pin:hover .dot { fill: var(--s-accent-hover); }
.empty {
  position: absolute;
  inset: 0;
  margin: 0;
  display: grid;
  place-items: center;
  text-align: center;
  font-size: 12px;
  color: var(--s-text-secondary);
}
.tip {
  position: absolute;
  z-index: 2;
  display: inline-flex;
  align-items: baseline;
  gap: 6px;
  max-width: 220px;
  padding: 5px 9px;
  border: 1px solid var(--s-border);
  border-radius: 8px;
  background: var(--s-bg-surface-alt);
  box-shadow: var(--s-shadow);
  font-size: 12px;
  white-space: nowrap;
  pointer-events: none;
}
.tip-name { color: var(--s-text); overflow: hidden; text-overflow: ellipsis; }
.tip strong { color: var(--s-text); font-variant-numeric: tabular-nums; }
.tip-share { color: var(--s-text-secondary); font-variant-numeric: tabular-nums; }
.lan { margin: 0; font-size: 11px; color: var(--s-text-muted); }
</style>
