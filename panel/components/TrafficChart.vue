<!-- SPDX-License-Identifier: GPL-3.0-only -->
<template>
  <div class="chart">
    <svg v-if="points.length" viewBox="0 0 1000 180" preserveAspectRatio="none" role="img">
      <defs>
        <linearGradient id="traffic-fill" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="var(--s-accent)" stop-opacity="0.28" />
          <stop offset="100%" stop-color="var(--s-accent)" stop-opacity="0.02" />
        </linearGradient>
      </defs>
      <g class="grid">
        <line v-for="line in 4" :key="line" :x1="10" :x2="990" :y1="line * 36" :y2="line * 36" />
      </g>
      <path :d="area" fill="url(#traffic-fill)" />
      <path :d="path" class="line" />
    </svg>
    <p v-else class="empty">{{ $t("dashboard.historyEmpty") }}</p>

    <div class="axis">
      <span>{{ dayClock(start) }}</span>
      <span class="peak">{{ $t("dashboard.historyPeak", { n: max }) }}</span>
      <span>{{ clock(end) }}</span>
    </div>
  </div>
</template>

<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
const props = withDefaults(defineProps<{ points: { t: number; requests: number }[]; hours?: number }>(), {
  hours: 24,
});

const width = 1000;
const height = 180;
const pad = 10;

// The right edge is the current minute, so a quiet half hour does not stretch the line.
const end = computed(() => Math.ceil(Date.now() / 60_000) * 60);
// If the snapshot holds less than the requested window (fresh install), start at the
// oldest sample instead of squeezing the line into the right edge.
const start = computed(() => {
  const window = end.value - props.hours * 3600;
  if (!props.points.length) return window;
  const oldest = Math.min(...props.points.map((point) => point.t));
  return Math.max(window, oldest);
});
const max = computed(() => Math.max(1, ...props.points.map((point) => point.requests)));

function x(t: number) {
  const span = Math.max(1, end.value - start.value);
  return pad + ((t - start.value) / span) * (width - pad * 2);
}

function y(requests: number) {
  return height - pad - (requests / max.value) * (height - pad * 2);
}

const path = computed(() =>
  props.points
    .map((point, index) => `${index === 0 ? "M" : "L"}${x(point.t).toFixed(1)},${y(point.requests).toFixed(1)}`)
    .join(" "),
);

const area = computed(() =>
  path.value ? `${path.value} L${width - pad},${height - pad} L${pad},${height - pad} Z` : "",
);

function clock(seconds: number) {
  return new Date(seconds * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

function dayClock(seconds: number) {
  return new Date(seconds * 1000).toLocaleString([], {
    day: "2-digit",
    month: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}
</script>

<style scoped>
.chart { display: grid; gap: 8px; }
svg { width: 100%; height: 180px; display: block; }
.grid line { stroke: var(--s-border); stroke-dasharray: 4 6; stroke-width: 1; vector-effect: non-scaling-stroke; }
.line {
  fill: none;
  stroke: var(--s-accent);
  stroke-width: 2;
  stroke-linejoin: round;
  vector-effect: non-scaling-stroke;
}
.axis {
  display: flex;
  justify-content: space-between;
  gap: 8px;
  font-size: 12px;
  color: var(--s-text-secondary);
}
.peak { color: var(--s-text-secondary); }
.empty {
  margin: 0;
  padding: 40px 0;
  text-align: center;
  font-size: 13px;
  color: var(--s-text-secondary);
}
</style>
