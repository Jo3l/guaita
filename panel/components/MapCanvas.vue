<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
// Interactive world silhouette for Monitoring → Map: pan, wheel zoom, pinch, screen-space
// clustering, heatmap and live route pulses. It ships no map library: the land outline is the
// same Natural Earth path the origins map used and every layer is SVG.
import type { MapLocation, MapPulse, MapView } from "~/types/map";
import { WORLD_PATH } from "~/utils/world";
import { classColor } from "~/utils/monitoring";

const props = defineProps<{
  locations: MapLocation[];
  layer: "markers" | "heatmap";
  pulses: MapPulse[];
  now: number;
  server: { lat: number; lon: number } | null;
  showServer: boolean;
  selectedId: string | null;
}>();
const emit = defineEmits<{
  "select-location": [id: string];
  "clear-selection": [];
  "select-request": [id: number];
  "update:view": [view: MapView];
}>();

const wrap = ref<HTMLElement | null>(null);
const box = ref({ width: 0, height: 0 });
const center = ref({ x: 180, y: 90 });
const k = ref(1);
let didFitData = false;
let observer: ResizeObserver | null = null;

/// Cover scale fills the frame (no empty ocean outside the world); the zoom floor is the
/// contain scale so "fit to data bounds" can pull back on a tall phone screen.
const kCover = computed(() => {
  if (box.value.width < 1 || box.value.height < 1) return 1;
  return Math.max(box.value.width / 360, box.value.height / 180);
});
const kMin = computed(() => {
  if (box.value.width < 1 || box.value.height < 1) return 1;
  return Math.min(box.value.width / 360, box.value.height / 180);
});
const kMax = computed(() => Math.max(kCover.value * 44, 60));

const view = computed(() => {
  const width = box.value.width || 1;
  const height = box.value.height || 1;
  const scale = Math.max(k.value, kMin.value);
  const w = width / scale;
  const h = height / scale;
  return {
    minX: center.value.x - w / 2,
    minY: center.value.y - h / 2,
    w,
    h,
    width,
    height,
  };
});

function emitView() {
  emit("update:view", view.value);
}

function clampCenter() {
  const width = box.value.width || 1;
  const height = box.value.height || 1;
  const scale = Math.max(k.value, kMin.value);
  k.value = Math.min(scale, kMax.value);
  const w = width / k.value;
  const h = height / k.value;
  if (w >= 360) center.value.x = 180;
  else center.value.x = Math.min(Math.max(center.value.x, w / 2), 360 - w / 2);
  if (h >= 180) center.value.y = 90;
  else center.value.y = Math.min(Math.max(center.value.y, h / 2), 180 - h / 2);
  emitView();
}

function fitWorld() {
  if (box.value.width < 1 || box.value.height < 1) return;
  k.value = kCover.value;
  center.value = { x: 180, y: 90 };
  emitView();
}

function fitBounds(lats: number[], lons: number[]) {
  if (!lats.length || box.value.width < 1 || box.value.height < 1) {
    fitWorld();
    return;
  }
  const minLon = Math.min(...lons);
  const maxLon = Math.max(...lons);
  const minLat = Math.min(...lats);
  const maxLat = Math.max(...lats);
  const cx = (minLon + maxLon) / 2 + 180;
  const cy = 90 - (minLat + maxLat) / 2;
  const spanX = Math.max(maxLon - minLon, 4);
  const spanY = Math.max(maxLat - minLat, 4);
  const scale = Math.min(box.value.width / (spanX * 1.35), box.value.height / (spanY * 1.45));
  k.value = Math.min(Math.max(scale, kMin.value), kMax.value);
  center.value = { x: cx, y: cy };
  clampCenter();
  didFitData = true;
}

function fitAll() {
  if (!props.locations.length) {
    fitWorld();
    return;
  }
  fitBounds(
    props.locations.map((location) => location.lat),
    props.locations.map((location) => location.lon),
  );
}

function focusPoint(lat: number, lon: number, zoom?: number) {
  center.value = { x: lon + 180, y: 90 - lat };
  if (zoom !== undefined) k.value = zoom;
  k.value = Math.max(k.value, Math.min(10, kMax.value / 3));
  clampCenter();
}

// Keep the world covering the frame when the container resizes.
function measure() {
  const el = wrap.value;
  if (!el) return;
  const rect = el.getBoundingClientRect();
  box.value = { width: rect.width, height: rect.height };
  if (!didFitData) fitWorld();
  else clampCenter();
}

onMounted(() => {
  observer = new ResizeObserver(measure);
  if (wrap.value) observer.observe(wrap.value);
  measure();
  nextTick(emitView);
});

onBeforeUnmount(() => {
  observer?.disconnect();
  observer = null;
  if (wrap.value) wrap.value.removeEventListener("wheel", onWheel);
});

watch(
  () => [props.server?.lat, props.server?.lon, props.showServer] as const,
  () => {
    if (!didFitData && props.server && props.showServer) focusPoint(props.server.lat, props.server.lon);
  },
);

// ── Chart geometry ──────────────────────────────────────────────────────────
const maxRequests = computed(() =>
  Math.max(1, ...props.locations.map((location) => location.requests)),
);

function tone(requests: number): string {
  const share = requests / maxRequests.value;
  if (share >= 0.66) return "var(--s-danger)";
  if (share >= 0.33) return "var(--s-warning)";
  return "var(--s-success)";
}

type Marker = {
  id: string;
  x: number;
  y: number;
  requests: number;
  color: string;
  label: string;
  locations: MapLocation[];
};

const scale = computed(() => Math.max(k.value, kMin.value));

const clusters = computed<Marker[]>(() => {
  const list = [...props.locations].sort((left, right) => right.requests - left.requests);
  const threshold = 36 / scale.value;
  const out: (Marker & { wx: number; wy: number; weight: number })[] = [];
  for (const location of list) {
    const wx = location.lon + 180;
    const wy = 90 - location.lat;
    const near = out.find((cluster) => Math.hypot(cluster.wx - wx, cluster.wy - wy) <= threshold);
    if (near) {
      const weight = near.weight + location.requests;
      near.wx = (near.wx * near.weight + wx * location.requests) / weight;
      near.wy = (near.wy * near.weight + wy * location.requests) / weight;
      near.weight = weight;
      near.requests += location.requests;
      near.locations.push(location);
      near.color = tone(near.requests);
      near.label = markerLabel(near.requests);
    } else {
      out.push({
        id: location.id,
        wx,
        wy,
        x: wx,
        y: wy,
        requests: location.requests,
        weight: location.requests,
        color: tone(location.requests),
        label: markerLabel(location.requests),
        locations: [location],
      });
    }
  }
  return out.map((cluster) => ({
    id: cluster.locations.length === 1 ? cluster.locations[0].id : `cluster:${cluster.locations.map((l) => l.id).join(",")}`,
    x: cluster.wx,
    y: cluster.wy,
    requests: cluster.requests,
    color: cluster.color,
    label: cluster.label,
    locations: cluster.locations,
  }));
});

function markerLabel(requests: number): string {
  if (requests < 1000) return String(requests);
  const thousands = requests / 1000;
  return `${thousands >= 10 ? Math.round(thousands) : Number(thousands.toFixed(1))}k`;
}

function selectCluster(marker: Marker) {
  if (marker.locations.length === 1) {
    emit("select-location", marker.locations[0].id);
    return;
  }
  fitBounds(
    marker.locations.map((location) => location.lat),
    marker.locations.map((location) => location.lon),
  );
}

const heatPoints = computed(() =>
  props.locations.map((location) => {
    const ratio = Math.sqrt(location.requests / maxRequests.value);
    return {
      id: location.id,
      x: location.lon + 180,
      y: 90 - location.lat,
      r: (5 + ratio * 26) / scale.value,
      color: tone(location.requests),
      opacity: 0.35 + ratio * 0.5,
    };
  }),
);

function pulseGeometry(pulse: MapPulse) {
  const x0 = pulse.fromLon + 180;
  const y0 = 90 - pulse.fromLat;
  const x1 = pulse.toLon + 180;
  const y1 = 90 - pulse.toLat;
  const dx = x1 - x0;
  const dy = y1 - y0;
  const dist = Math.hypot(dx, dy);
  const bend = Math.min(26, dist * 0.14);
  const cx = (x0 + x1) / 2 - (dy / (dist || 1)) * bend;
  const cy = (y0 + y1) / 2 + (dx / (dist || 1)) * bend;
  const raw = Math.min(1, Math.max(0, (props.now - pulse.startedAt) / pulse.duration));
  const t = raw;
  const px = (1 - t) * (1 - t) * x0 + 2 * (1 - t) * t * cx + t * t * x1;
  const py = (1 - t) * (1 - t) * y0 + 2 * (1 - t) * t * cy + t * t * y1;
  return {
    path: `M${x0} ${y0} Q${cx} ${cy} ${x1} ${y1}`,
    px,
    py,
    progress: t,
    arrived: raw >= 1,
    color: classColor(pulse.status),
    opacity: raw >= 1 ? Math.max(0, 1 - (raw - 1) * 2) : 1,
  };
}

const pulseShapes = computed(() =>
  props.pulses.map((pulse) => ({ pulse, ...pulseGeometry(pulse) })),
);

const dash = computed(() => (3 / scale.value).toFixed(2));

// ── Gestures ────────────────────────────────────────────────────────────────
type Drag = { x: number; y: number; cx: number; cy: number; moved: boolean };
const pointers = new Map<number, { x: number; y: number }>();
let drag: Drag | null = null;
let pinch: { dist: number } | null = null;

function zoomAt(factor: number, px: number, py: number) {
  const width = box.value.width || 1;
  const height = box.value.height || 1;
  const wx = center.value.x + (px - width / 2) / k.value;
  const wy = center.value.y + (py - height / 2) / k.value;
  const next = Math.min(Math.max(k.value * factor, kMin.value), kMax.value);
  k.value = next;
  center.value.x = wx - (px - width / 2) / next;
  center.value.y = wy - (py - height / 2) / next;
  clampCenter();
  emitView();
}

function onPointerDown(event: PointerEvent) {
  if (event.pointerType === "mouse" && event.button !== 0) return;
  const el = wrap.value;
  if (!el) return;
  el.setPointerCapture(event.pointerId);
  pointers.set(event.pointerId, { x: event.clientX, y: event.clientY });
  if (pointers.size === 1) {
    drag = { x: event.clientX, y: event.clientY, cx: center.value.x, cy: center.value.y, moved: false };
  } else if (pointers.size === 2) {
    const [a, b] = Array.from(pointers.values());
    pinch = { dist: Math.hypot(a.x - b.x, a.y - b.y) };
    drag = null;
  }
}

function onPointerMove(event: PointerEvent) {
  if (!pointers.has(event.pointerId)) return;
  pointers.set(event.pointerId, { x: event.clientX, y: event.clientY });
  const rect = wrap.value?.getBoundingClientRect();
  if (!rect) return;
  if (pointers.size >= 2 && pinch) {
    const [a, b] = Array.from(pointers.values());
    const dist = Math.hypot(a.x - b.x, a.y - b.y);
    if (pinch.dist > 0 && dist > 0) {
      const midX = (a.x + b.x) / 2 - rect.left;
      const midY = (a.y + b.y) / 2 - rect.top;
      zoomAt(dist / pinch.dist, midX, midY);
    }
    pinch.dist = dist;
    return;
  }
  if (!drag) return;
  const dx = event.clientX - drag.x;
  const dy = event.clientY - drag.y;
  if (!drag.moved && Math.hypot(dx, dy) > 4) {
    drag.moved = true;
  }
  if (!drag.moved) return;
  center.value.x = drag.cx - dx / k.value;
  center.value.y = drag.cy - dy / k.value;
  clampCenter();
  emitView();
}

function onPointerUp(event: PointerEvent) {
  const wasDrag = drag;
  pointers.delete(event.pointerId);
  if (pointers.size < 2) pinch = null;
  if (wasDrag && !wasDrag.moved) emit("clear-selection");
  if (pointers.size === 0) drag = null;
}

function onWheel(event: WheelEvent) {
  event.preventDefault();
  const rect = wrap.value?.getBoundingClientRect();
  if (!rect) return;
  zoomAt(Math.exp(-event.deltaY * 0.0015), event.clientX - rect.left, event.clientY - rect.top);
}

function onDblClick(event: MouseEvent) {
  const rect = wrap.value?.getBoundingClientRect();
  if (!rect) return;
  zoomAt(1.8, event.clientX - rect.left, event.clientY - rect.top);
}

onMounted(() => {
  wrap.value?.addEventListener("wheel", onWheel, { passive: false });
});

const ringR = computed(() => 13 / scale.value);
const clusterR = computed(() => 15 / scale.value);
const fontSmall = computed(() => 9 / scale.value);
const fontCount = computed(() => 11 / scale.value);
const strokePulse = computed(() => 1.6 / scale.value);
const graticule = computed(() => {
  const lines: { x1: number; y1: number; x2: number; y2: number }[] = [];
  for (let lon = -150; lon <= 150; lon += 30) lines.push({ x1: lon + 180, y1: 0, x2: lon + 180, y2: 180 });
  for (let lat = -60; lat <= 60; lat += 30) lines.push({ x1: 0, y1: 90 - lat, x2: 360, y2: 90 - lat });
  return lines;
});

defineExpose({ fitAll, focusPoint, fitWorld, zoomBy: (factor: number) => zoomAt(factor, (box.value.width || 1) / 2, (box.value.height || 1) / 2) });
</script>

<template>
  <div
    ref="wrap"
    class="map-canvas"
    :class="`layer-${layer}`"
    @pointerdown="onPointerDown"
    @pointermove="onPointerMove"
    @pointerup="onPointerUp"
    @pointercancel="onPointerUp"
    @dblclick="onDblClick"
  >
    <svg
      class="world"
      :viewBox="`${view.minX} ${view.minY} ${view.w} ${view.h}`"
      preserveAspectRatio="none"
      role="img"
      aria-label="Traffic map"
    >
      <defs>
        <filter id="heat-blur" x="-50%" y="-50%" width="200%" height="200%">
          <feGaussianBlur :stdDeviation="10 / scale" />
        </filter>
        <radialGradient id="ocean-glow" cx="50%" cy="40%" r="70%">
          <stop offset="0%" stop-color="var(--s-info)" stop-opacity=".14" />
          <stop offset="100%" stop-color="var(--s-info)" stop-opacity="0" />
        </radialGradient>
      </defs>

      <rect x="-360" y="-180" width="1080" height="540" class="ocean" />
      <rect x="0" y="0" width="360" height="180" fill="url(#ocean-glow)" />
      <g class="graticule" :stroke-width="0.5 / scale" :opacity="0.35">
        <line
          v-for="(line, index) in graticule"
          :key="index"
          :x1="line.x1"
          :y1="line.y1"
          :x2="line.x2"
          :y2="line.y2"
        />
      </g>
      <path :d="WORLD_PATH" class="land" :stroke-width="0.5 / scale" />

      <!-- Heatmap -->
      <g v-if="layer === 'heatmap'" filter="url(#heat-blur)" class="heat">
        <circle
          v-for="point in heatPoints"
          :key="point.id"
          :cx="point.x"
          :cy="point.y"
          :r="point.r"
          :fill="point.color"
          :fill-opacity="point.opacity"
        />
      </g>

      <!-- Live route pulses -->
      <g v-if="pulses.length" class="pulses" pointer-events="none">
        <g
          v-for="shape in pulseShapes"
          :key="shape.pulse.id"
          :opacity="shape.opacity"
        >
          <path
            :d="shape.path"
            class="pulse-ahead"
            :stroke-width="strokePulse"
            :stroke-dasharray="`${dash} ${dash}`"
            :stroke="shape.color"
          />
          <path
            :d="shape.path"
            pathLength="1"
            class="pulse-travel"
            :stroke-width="strokePulse"
            :stroke-dasharray="`${shape.progress} 1`"
            :stroke="shape.color"
          />
          <circle
            v-if="!shape.arrived"
            :cx="shape.px"
            :cy="shape.py"
            :r="3.4 / scale"
            :fill="shape.color"
            class="pulse-dot"
            pointer-events="auto"
            @pointerdown.stop
            @click.stop="emit('select-request', shape.pulse.requestId)"
          />
          <circle
            v-else
            :cx="shape.px"
            :cy="shape.py"
            :r="6 / scale"
            fill="none"
            :stroke="shape.color"
            :stroke-width="strokePulse"
          />
        </g>
      </g>

      <!-- Server beacon -->
      <g
        v-if="showServer && server"
        class="server"
        :transform="`translate(${server.lon + 180} ${90 - server.lat})`"
        @pointerdown.stop
        @click.stop
      >
        <circle :r="16 / scale" class="server-ring" :stroke-width="1.2 / scale" />
        <circle :r="6 / scale" class="server-dot" />
        <circle :r="2.4 / scale" class="server-core" />
      </g>

      <!-- Markers / clusters -->
      <g v-if="layer === 'markers'">
        <g
          v-for="marker in clusters"
          :key="marker.id"
          class="marker"
          :transform="`translate(${marker.x} ${marker.y})`"
          @pointerdown.stop
          @click.stop="selectCluster(marker)"
        >
          <circle
            :r="marker.locations.length > 1 ? clusterR : ringR"
            :fill="marker.color"
            :stroke="marker.locations.length === 1 && marker.id === selectedId ? 'var(--s-text)' : 'var(--s-bg-surface)'"
            :stroke-width="(marker.locations.length === 1 && marker.id === selectedId ? 2.2 : 1.4) / scale"
            class="marker-circle"
          />
          <text class="marker-count" :font-size="fontCount" text-anchor="middle" dominant-baseline="central">
            {{ marker.label }}
          </text>
          <circle
            v-if="marker.locations.length > 1"
            :r="clusterR"
            fill="none"
            stroke="rgba(255,255,255,.35)"
            :stroke-width="1 / scale"
            :stroke-dasharray="`${2 / scale} ${2 / scale}`"
          />
        </g>
      </g>
    </svg>
  </div>
</template>

<style scoped>
.map-canvas {
  position: absolute;
  inset: 0;
  overflow: hidden;
  touch-action: none;
  cursor: grab;
  user-select: none;
  background: var(--s-bg-surface);
}
.map-canvas:active { cursor: grabbing; }
.world { display: block; width: 100%; height: 100%; }
.ocean { fill: var(--s-bg-surface); }
.land {
  fill: color-mix(in srgb, var(--s-text) 16%, var(--s-bg-surface));
  stroke: color-mix(in srgb, var(--s-text) 25%, var(--s-border));
  vector-effect: non-scaling-stroke;
}
.graticule line { stroke: var(--s-border); }
.marker { cursor: pointer; }
.marker-circle { filter: drop-shadow(0 2px 4px rgba(0, 0, 0, 0.3)); }
.marker-count {
  fill: var(--s-text-inverse);
  font-weight: 650;
  font-variant-numeric: tabular-nums;
  pointer-events: none;
}
.heat { mix-blend-mode: screen; }
.pulse-ahead { fill: none; opacity: 0.42; }
.pulse-travel { fill: none; }
.pulse-dot { cursor: pointer; filter: drop-shadow(0 0 3px rgba(0, 0, 0, 0.5)); }
.server { cursor: pointer; }
.server-ring { fill: color-mix(in srgb, var(--s-accent) 15%, transparent); stroke: var(--s-accent); }
.server-dot { fill: color-mix(in srgb, var(--s-accent) 35%, transparent); stroke: var(--s-accent); }
.server-core { fill: var(--s-accent); }
.layer-heatmap .marker { display: none; }
</style>
