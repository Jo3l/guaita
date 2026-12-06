<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
// Origins of the traffic on a world map: one pin per country, at the mean position of its IPs,
// with the count inside. The pin has a fixed size on screen — a marker that grew with its share
// ended up covering the map it was drawn on — so the count is what carries the volume. The map is
// laid out like a `background-size: cover` image — scaled until it fills the frame and cropped
// where it does not fit, never letterboxed — but the window always slides (and, if it has to,
// zooms out) until every pin is visible: the outline is decoration, a pin is data. The card may
// slot content on top of it (the ranking), and the window keeps the pins clear of that panel.
import { WORLD_PATH, WORLD_VIEW } from "~/utils/world";
import type { Origin } from "~/types/origins";

const props = withDefaults(defineProps<{ origins: Origin[]; lan?: number }>(), { lan: 0 });
const { locale } = useI18n();

// Breathing room around the silhouette so islands at the edge are not cut.
const PAD = 6;
// World units kept between the outermost pin and the border of the visible area.
const EDGE = 6;
// Pixels kept between the pins and the panel the card slots over the map.
const GAP = 24;

// The marker shape (`viewBox` 0 0 100 120): the tip sits at y = 115, the drawn box is 90 × 110.
const PIN = { w: 100, h: 120, boxW: 90, boxH: 110, tip: 115 };
// Height of the pin on screen, in pixels. Fixed: it is a marker, not a chart.
const PIN_HEIGHT = 36;

const WORLD = { x: -PAD, y: -PAD / 2, w: WORLD_VIEW.width + PAD * 2, h: WORLD_VIEW.height + PAD };

type Point = { origin: Origin; x: number; y: number; label: string };
type Marker = Point & { left: number; top: number; transform: string; font: number };

const total = computed(() => props.origins.reduce((sum, item) => sum + item.requests, 0));

/// The count as it fits inside the pin: hundreds stay as they are, thousands go to `1.2k` so the
/// number never has to shrink into illegibility (the tooltip and the ranking carry the exact one).
function count(requests: number): string {
  if (requests < 1000) return requests.toLocaleString(locale.value);
  const thousands = requests / 1000;
  const digits = thousands < 10 ? thousands.toFixed(1).replace(".0", "") : String(Math.round(thousands));
  return `${digits}k`;
}

const points = computed<Point[]>(() =>
  props.origins.map((origin) => ({
    origin,
    x: origin.lon + 180,
    y: 90 - origin.lat,
    label: count(origin.requests),
  })),
);

// The frame and the slotted panel are measured: the viewBox takes the frame's proportions
// (that is what makes the map cover it) and the markers stay in the area the panel leaves
// free.
const frame = ref<HTMLElement | null>(null);
const overlay = ref<HTMLElement | null>(null);
const box = ref({ width: 0, height: 0, free: 0 });

function measure() {
  const el = frame.value;
  if (!el) return;
  const rect = el.getBoundingClientRect();
  const panel = overlay.value;
  // A panel that is not floating (narrow screens put it under the map) reserves nothing.
  const floating = panel ? getComputedStyle(panel).position === "absolute" : false;
  const reserved = floating && panel ? rect.right - panel.getBoundingClientRect().left + GAP : 0;
  box.value = { width: rect.width, height: rect.height, free: Math.max(0, rect.width - reserved) };
}

let observer: ResizeObserver | null = null;
const watched = new Set<Element>();

function observe(element: Element | null) {
  if (!element || !observer || watched.has(element)) return;
  watched.add(element);
  observer.observe(element);
}

onMounted(() => {
  observer = new ResizeObserver(measure);
  observe(frame.value);
  measure();
});

// The panel appears with the first origin and leaves with the last one: the free area
// changes without the frame resizing, so it is the slot that has to be watched.
watch(
  [() => overlay.value, () => props.origins.length],
  () => {
    observe(overlay.value);
    measure();
  },
  { flush: "post" },
);

onBeforeUnmount(() => {
  observer?.disconnect();
  observer = null;
  watched.clear();
});

/// The pin's footprint in world units at a given zoom: the tip is the anchor, so it only grows
/// upwards and to the sides.
function footprint(scale: number) {
  const unit = PIN_HEIGHT / PIN.boxH / scale;
  return { w: PIN.boxW * unit, h: PIN.boxH * unit };
}

function bounds(list: Point[], size: { w: number; h: number }) {
  let minX = Infinity;
  let maxX = -Infinity;
  let minY = Infinity;
  let maxY = -Infinity;
  for (const point of list) {
    minX = Math.min(minX, point.x - size.w / 2 - EDGE);
    maxX = Math.max(maxX, point.x + size.w / 2 + EDGE);
    minY = Math.min(minY, point.y - size.h - EDGE);
    maxY = Math.max(maxY, point.y + EDGE);
  }
  return { minX, maxX, minY, maxY };
}

/// Slides one axis inside the silhouette, or centres the whole world when it fits.
function axis(start: number, from: number, to: number, span: number): number {
  if (span >= to - from) return from + (to - from - span) / 2;
  return Math.min(Math.max(start, from), to - span);
}

const view = computed(() => {
  const { width, height, free } = box.value;
  if (width < 1 || height < 1) return { x: WORLD.x, y: WORLD.y, w: WORLD.w, h: WORLD.h };

  // The area the map has to itself: the frame minus the panel the card slotted over it.
  const visible = free || width;
  // Cover: the scale that fills that area without leaving a gap, then the largest one
  // (zoom out) that still keeps every marker inside it.
  let scale = Math.max(visible / WORLD.w, height / WORLD.h);
  const list = points.value;
  // The pin is a fixed size in pixels, so its footprint in world units depends on the zoom the
  // search ends at: two passes settle it (zooming out only makes the pin smaller in world units).
  if (list.length) {
    for (let pass = 0; pass < 2; pass++) {
      const area = bounds(list, footprint(scale));
      scale = Math.min(scale, visible / Math.max(1, area.maxX - area.minX));
      scale = Math.min(scale, height / Math.max(1, area.maxY - area.minY));
    }
  }
  const area = list.length ? bounds(list, footprint(scale)) : null;

  // The window keeps the frame's proportions: what the panel covers is extra world.
  const w = width / scale;
  const h = height / scale;
  const spanX = visible / scale;
  const anchorX = area ? (area.minX + area.maxX) / 2 : WORLD.x + WORLD.w / 2;
  const anchorY = area ? (area.minY + area.maxY) / 2 : WORLD.y + WORLD.h / 2;

  return {
    x: axis(anchorX - spanX / 2, WORLD.x, WORLD.x + WORLD.w, spanX),
    y: axis(anchorY - h / 2, WORLD.y, WORLD.y + WORLD.h, h),
    w,
    h,
  };
});

/// Shape units → world units, so the pin ends up PIN_HEIGHT pixels tall whatever the zoom.
const unit = computed(() => {
  const { width } = box.value;
  if (width < 1) return 1;
  const scale = width / view.value.w;
  return PIN_HEIGHT / PIN.boxH / scale;
});

const markers = computed<Marker[]>(() => {
  const u = unit.value;
  // Painted in ascending order so the busiest country ends on top where two pins collide.
  const list = [...points.value].sort((a, b) => a.origin.requests - b.origin.requests);
  return list.map((point) => ({
    ...point,
    left: ((point.x - view.value.x) / view.value.w) * 100,
    top: ((point.y - view.value.y) / view.value.h) * 100,
    transform: `translate(${point.x - (PIN.w / 2) * u} ${point.y - PIN.tip * u}) scale(${u})`,
    // Two digits fill the hole, three need a step down, four (`1.2k`) another one.
    font: point.label.length <= 2 ? 38 : point.label.length === 3 ? 32 : 26,
  }));
});

const hovered = ref<Marker | null>(null);

const tip = computed(() => {
  const marker = hovered.value;
  if (!marker) return null;
  const share = total.value ? Math.round((marker.origin.requests / total.value) * 100) : 0;
  const anchor = marker.left < 14 ? "0" : marker.left > 86 ? "-100%" : "-50%";
  // The tooltip clears the pin's head, and flips below the tip when there is no room above it.
  const room = (marker.top / 100) * Math.max(1, box.value.height);
  const displace =
    room > PIN_HEIGHT + 44
      ? `translate(${anchor}, calc(-100% - ${PIN_HEIGHT + 8}px))`
      : `translate(${anchor}, 8px)`;
  return {
    text: marker.origin,
    share,
    style: {
      left: `${marker.left}%`,
      top: `${marker.top}%`,
      transform: displace,
    },
  };
});
</script>

<template>
  <div class="origin-map">
    <div ref="frame" class="frame" :style="{ '--reserve': `${box.width - box.free}px` }">
      <svg
        :viewBox="`${view.x} ${view.y} ${view.w} ${view.h}`"
        preserveAspectRatio="xMidYMid slice"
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
          <g :transform="marker.transform">
            <!-- The count rides inside so the marker does not have to grow with it. -->
            <path
              class="pin-body"
              d="M 50 5 C 75 5, 95 25, 95 50 C 95 75, 75 95, 50 115 C 25 95, 5 75, 5 50 C 5 25, 25 5, 50 5 Z"
            />
            <circle class="pin-hole" cx="50" cy="50" r="30" />
            <text class="pin-count" x="50" y="50" :font-size="marker.font">{{ marker.label }}</text>
          </g>
        </g>
      </svg>

      <p v-if="!origins.length" class="empty">{{ $t("monitor.originsEmpty") }}</p>

      <p v-if="lan" class="lan">{{ $t("monitor.originsLan", { n: lan.toLocaleString() }) }}</p>

      <div v-if="tip" class="tip" :style="tip.style">
        <span class="tip-flag">{{ tip.text.flag }}</span>
        <span class="tip-name">{{ tip.text.name }}</span>
        <strong>{{ tip.text.requests.toLocaleString() }}</strong>
        <span class="tip-share">{{ tip.share }}%</span>
      </div>
    </div>

    <div v-if="$slots.default && origins.length" ref="overlay" class="overlay">
      <slot />
    </div>
  </div>
</template>

<style scoped>
/* Container queries, not media: the card is what decides whether the ranking still fits
   beside the map or has to go under it. */
.origin-map { position: relative; container-type: inline-size; }
/* The height follows the card's width (`cqw`), never the other way round: an aspect-ratio
   with a max-height would shrink the width and leave the card half empty. */
.frame {
  position: relative;
  width: 100%;
  height: clamp(280px, 36cqw, 480px);
  overflow: hidden;
}
svg { display: block; width: 100%; height: 100%; }
.land {
  fill: color-mix(in srgb, var(--s-text) 15%, transparent);
  stroke: color-mix(in srgb, var(--s-text) 22%, transparent);
  stroke-width: 0.4;
}
.pin { cursor: default; }
/* The rim is the card's own surface: it separates the pin from the coastline without a halo. */
.pin .pin-body {
  fill: var(--s-accent);
  stroke: var(--s-bg-surface);
  stroke-width: 4;
  stroke-linejoin: round;
}
.pin .pin-hole { fill: var(--s-bg-surface); }
.pin .pin-count {
  fill: var(--s-danger);
  font-family: inherit;
  font-weight: 900;
  text-anchor: middle;
  dominant-baseline: central;
  letter-spacing: -0.02em;
  pointer-events: none;
}
.pin:hover .pin-body { fill: var(--s-accent-hover); }
.empty {
  position: absolute;
  inset: 0 var(--reserve, 0px) 0 0;
  margin: 0;
  display: grid;
  place-items: center;
  text-align: center;
  font-size: 12px;
  color: var(--s-text-secondary);
}
.lan {
  position: absolute;
  left: 14px;
  bottom: 12px;
  margin: 0;
  padding: 3px 9px;
  border: 1px solid var(--s-border);
  border-radius: 999px;
  background: var(--s-bg-surface);
  font-size: 11px;
  color: var(--s-text-muted);
}
.tip {
  position: absolute;
  z-index: 3;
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

.overlay {
  position: absolute;
  z-index: 2;
  top: 14px;
  right: 14px;
  width: min(320px, 44%);
  max-height: calc(100% - 28px);
  overflow-y: auto;
  padding: 12px 14px;
  border: 1px solid var(--s-border);
  border-radius: 12px;
  background: var(--s-bg-surface);
  box-shadow: var(--s-shadow);
}
@container (max-width: 640px) {
  .overlay {
    position: static;
    width: auto;
    max-height: none;
    margin: 12px 14px 0;
    overflow: visible;
  }
}
</style>
