<!-- SPDX-License-Identifier: GPL-3.0-only -->
<template>
  <div class="chart">
    <svg v-if="hasData" :viewBox="`0 0 ${width} ${height}`" :style="{ height: `${height}px` }" preserveAspectRatio="none" role="img">
      <g class="grid">
        <line v-for="line in 4" :key="line" :x1="pad" :x2="width - pad" :y1="line * step" :y2="line * step" />
      </g>
      <template v-if="mode === 'stack'">
        <path v-for="area in areas" :key="area.name" :d="area.d" :fill="area.color" fill-opacity="0.35" />
      </template>
      <template v-else>
        <path v-for="line in lines" :key="line.name" :d="line.d" class="line" :stroke="line.color" />
        <circle v-for="dot in dots" :key="dot.key" :cx="dot.cx" :cy="dot.cy" r="2.5" :fill="dot.color" />
      </template>
    </svg>
    <p v-else class="empty">{{ empty || $t("monitor.noData") }}</p>

    <div class="axis">
      <span>{{ startClock }}</span>
      <span>{{ $t("monitor.peak", { value: label(peak) }) }}</span>
      <span>{{ endClock }}</span>
    </div>

    <ul v-if="hasData" class="legend">
      <li v-for="item in legend" :key="item.name">
        <span class="dot" :style="{ background: item.color }" />
        <span class="name">{{ item.name }}</span>
        <span class="value">{{ item.value }}</span>
      </li>
    </ul>
  </div>
</template>

<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
// Time series for the monitoring page: one path per series, or stacked areas when the parts
// add up (status classes). A null breaks the line instead of drawing a zero the minute did
// not have.
import type { ChartSeries } from "~/utils/chart";
import { formatBytes } from "~/utils/bytes";

const props = withDefaults(
  defineProps<{
    labels: number[];
    series: ChartSeries[];
    mode?: "line" | "stack";
    unit?: "count" | "bytes" | "ms";
    height?: number;
    empty?: string;
  }>(),
  { mode: "line", unit: "count", height: 160, empty: "" },
);

const width = 1000;
const pad = 6;

const step = computed(() => (props.height - pad * 2) / 4);

function value(item: number | null | undefined): number {
  return typeof item === "number" && Number.isFinite(item) ? item : 0;
}

const totals = computed(() =>
  props.labels.map((_, index) => props.series.reduce((sum, serie) => sum + value(serie.values[index]), 0)),
);

const peak = computed(() => {
  const values = props.mode === "stack" ? totals.value : props.series.flatMap((serie) => serie.values.map(value));
  return Math.max(0, ...values);
});

const hasData = computed(() => props.labels.length > 1 && peak.value > 0);

/// The minutes that actually hold a sample. A window that starts before the first
/// record — or ends after the last one — is not "traffic 0": drawing it as zero paints a
/// flat run into a vertical cliff at the first (and last) real minute, which reads as a
/// cut across the chart. Everything is drawn only between these two indexes.
const sampleSpan = computed(() => {
  let from = -1;
  let to = -1;
  props.labels.forEach((_, index) => {
    const has = props.series.some((serie) => typeof serie.values[index] === "number" && Number.isFinite(serie.values[index]));
    if (!has) return;
    if (from < 0) from = index;
    to = index;
  });
  return from < 0 ? null : { from, to };
});

function x(index: number): number {
  const span = Math.max(1, props.labels.length - 1);
  return pad + (index / span) * (width - pad * 2);
}

function y(value_: number): number {
  return props.height - pad - (value_ / Math.max(1, peak.value)) * (props.height - pad * 2);
}

const lines = computed(() => {
  const range = sampleSpan.value;
  if (!range) return [];
  return props.series.map((serie) => {
    const parts: string[] = [];
    let open = false;
    for (let index = range.from; index <= range.to; index++) {
      const item = serie.values[index];
      if (typeof item !== "number" || !Number.isFinite(item)) {
        open = false;
        continue;
      }
      parts.push(`${open ? "L" : "M"}${x(index).toFixed(1)},${y(item).toFixed(1)}`);
      open = true;
    }
    return { name: serie.name, color: serie.color, d: parts.join(" ") };
  });
});

/// A minute that stands alone (before or after a gap) has no line to draw: a dot keeps it
/// visible instead of leaving the panel empty on a quiet proxy.
const dots = computed(() => {
  if (props.mode === "stack") return [];
  const alone = (item: number | null | undefined) => typeof item !== "number" || !Number.isFinite(item);
  return props.series.flatMap((serie) =>
    serie.values.flatMap((item, index) => {
      if (typeof item !== "number" || !Number.isFinite(item)) return [];
      if (!alone(serie.values[index - 1]) && !alone(serie.values[index + 1])) return [];
      return [{ key: `${serie.name}-${index}`, color: serie.color, cx: x(index), cy: y(item) }];
    }),
  );
});

const areas = computed(() => {
  const range = sampleSpan.value;
  if (!range) return [];
  const indexes: number[] = [];
  for (let index = range.from; index <= range.to; index++) indexes.push(index);

  let previous = props.labels.map(() => 0);
  // A class that never appeared would draw its stroke along the top of the stack, which
  // reads as traffic that did not happen. It stays in the legend and out of the chart.
  return props.series.map((serie) => {
    const top = props.labels.map((_, index) => previous[index] + value(serie.values[index]));
    const bottom = previous;
    previous = top;
    // Up along the top of this band, then back along the one below it, then closed: the
    // left and right edges are vertical, so the fill never runs a diagonal to a corner.
    const up = indexes
      .map((index, position) => `${position === 0 ? "M" : "L"}${x(index).toFixed(1)},${y(top[index]).toFixed(1)}`)
      .join(" ");
    const down = [...indexes]
      .reverse()
      .map((index) => `L${x(index).toFixed(1)},${y(bottom[index]).toFixed(1)}`)
      .join(" ");
    return { name: serie.name, color: serie.color, d: `${up} ${down} Z` };
  }).filter((area) => {
    const serie = props.series.find((item) => item.name === area.name);
    return Boolean(serie?.values.some((item) => value(item) > 0));
  });
});

const legend = computed(() =>
  props.series.map((serie) => {
    const last = [...serie.values].reverse().find((item) => typeof item === "number");
    return { name: serie.name, color: serie.color, value: last === undefined ? "—" : label(last) };
  }),
);

function label(item: number): string {
  if (props.unit === "ms") return `${Math.round(item)} ms`;
  if (props.unit === "bytes") return `${formatBytes(item)}/s`;
  if (item >= 100) return String(Math.round(item));
  return item.toFixed(1).replace(/\.0$/, "");
}

function clock(seconds: number | undefined): string {
  if (!seconds) return "";
  const wide = props.labels.length > 360;
  return new Date(seconds * 1000).toLocaleString([], {
    ...(wide ? { day: "2-digit", month: "2-digit" } : {}),
    hour: "2-digit",
    minute: "2-digit",
  });
}

const startClock = computed(() => clock(props.labels[0]));
const endClock = computed(() => clock(props.labels[props.labels.length - 1]));
</script>

<style scoped>
.chart { display: grid; gap: 8px; }
svg { width: 100%; height: 160px; display: block; }
.grid line { stroke: var(--s-border); stroke-dasharray: 4 6; stroke-width: 1; vector-effect: non-scaling-stroke; }
.line {
  fill: none;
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
  font-variant-numeric: tabular-nums;
}
.legend {
  display: flex;
  flex-wrap: wrap;
  gap: 6px 16px;
  margin: 0;
  padding: 0;
  list-style: none;
  font-size: 12px;
}
.legend li { display: inline-flex; align-items: center; gap: 6px; color: var(--s-text-secondary); }
.legend .dot { width: 8px; height: 8px; border-radius: 2px; }
.legend .value { color: var(--s-text); font-variant-numeric: tabular-nums; }
.empty {
  margin: 0;
  padding: 40px 0;
  text-align: center;
  font-size: 13px;
  color: var(--s-text-secondary);
}
</style>
