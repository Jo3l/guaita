<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
// Three-column ribbon diagram of the Traffic flow view: wider bands mean more requests.
// Select a label or a band to narrow the flow; the other labels show how many requests they
// would match with the remaining pins kept.
import type { Dimension, FlowCell, FlowKey, Pins } from "~/utils/trafficFlow";
import { columnGroups, type StatusClass } from "~/utils/trafficFlow";
import { classColor, compactCount, countryName, shareLabel } from "~/utils/monitoring";
import { flagFromCode } from "~/composables/useGeo";

const props = withDefaults(
  defineProps<{
    axes: Dimension[];
    cells: FlowCell[];
    rows: FlowCell[];
    total: number;
    pins: Pins;
    compact?: boolean;
    waves?: boolean;
    orgs?: Record<number, string>;
  }>(),
  { compact: false, waves: false, orgs: () => ({}) },
);
const emit = defineEmits<{ pick: [patch: Pins] }>();

const { t, locale } = useI18n();
const active = ref<string | null>(null);

const palette = [
  "var(--s-accent)",
  "var(--s-info)",
  "var(--s-success)",
  "var(--s-warning)",
  "var(--s-coral, var(--s-danger))",
  "var(--s-text-muted)",
];

function statusLabel(key: FlowKey, short = false): string {
  if (key === null || key === undefined) return t("flow.other");
  if (key === "other") return short ? t("flow.other") : t("flow.otherStatuses");
  const label = String(key);
  return short ? label : t(`flow.status${label}` as "flow.status2xx");
}

function displayName(axis: Dimension, key: FlowKey, short = false): string {
  if (key === null || key === undefined) return t("flow.other");
  if (axis === "country") {
    const code = String(key).toUpperCase();
    return short ? code : countryName(code, code, locale.value);
  }
  if (axis === "asn") return `AS${key}`;
  if (axis === "status") return statusLabel(key, short);
  return String(key) || t("flow.empty");
}

function glyph(axis: Dimension, key: FlowKey): string {
  if (key === null || key === undefined) return "·";
  if (axis === "country") return flagFromCode(String(key).toUpperCase()) || "🌐";
  return "";
}

function countLabel(value: number): string {
  return props.compact ? compactCount(value, locale.value) : value.toLocaleString(locale.value);
}

type Node = {
  axis: Dimension;
  key: FlowKey;
  id: string;
  name: string;
  title: string;
  org: string;
  cells: FlowCell[];
  matching: FlowCell[];
  hits: number;
  count: number;
  color: string;
  earlyBlend: boolean;
};

type TrackNode = Node & { center: number; y: number };

function buildColumn(axis: Dimension, cells: FlowCell[], selected: Set<FlowCell>, pins: Pins): Node[] {
  const list = columnGroups(cells, selected, axis, pins);
  let colorIndex = 0;
  return list.map((entry) => {
    const isOther = entry.key === null || entry.key === undefined;
    let color: string;
    if (axis === "status") {
      color = isOther ? "var(--s-text-muted)" : classColor(entry.key as StatusClass);
    } else if (isOther) {
      color = "var(--s-text-muted)";
    } else {
      color = palette[colorIndex % palette.length] ?? "var(--s-accent)";
      colorIndex += 1;
    }
    const name = displayName(axis, entry.key);
    const org = axis === "asn" && typeof entry.key === "number" ? (props.orgs[entry.key] ?? "") : "";
    const title = `${axis} ${name}${org ? `, ${org}` : ""}, ${entry.count.toLocaleString(locale.value)} ${t("flow.requests")}`;
    return {
      ...entry,
      axis,
      id: JSON.stringify([axis, entry.key]),
      name,
      title,
      org,
      color,
      earlyBlend: isOther && axis === "host",
    };
  });
}

function arrange(nodes: Node[], scale: number, height: number, min: number): TrackNode[] {
  const room = nodes.map((node) => Math.max(min, node.hits * scale + 11));
  const sum = room.reduce((total, value) => total + value, 0);
  const extra = (height - 4 - sum) / Math.max(1, nodes.length);
  let offset = 2;
  return nodes.map((node, index) => {
    const center = offset + (room[index] + extra) / 2;
    offset += room[index] + extra;
    const size = node.hits * scale;
    return { ...node, center, y: center - size / 2 };
  });
}

type Band = {
  id: string;
  from: TrackNode;
  to: TrackNode;
  hits: number;
  start: number;
  end: number;
  thickness: number;
  path: string;
  gradient: string;
  description: string;
};

function bands(left: TrackNode[], right: TrackNode[], scale: number, linkIndex: number): Band[] {
  const offsets = right.map((node) => node.y);
  return left.flatMap((from, fromIndex) => {
    let start = from.y;
    return right.flatMap((to, toIndex) => {
      if (!from.cells.some((cell) => cell[to.axis] === to.key)) return [];
      const hits = from.matching
        .filter((cell) => cell[to.axis] === to.key)
        .reduce((total, cell) => total + cell.hits, 0);
      const end = offsets[toIndex];
      const thickness = hits * scale;
      const band: Band = {
        id: `${from.id}${to.id}`,
        from,
        to,
        hits,
        start,
        end,
        thickness,
        path: "",
        gradient: `flow-grad-${linkIndex}-${fromIndex}-${toIndex}`,
        description: `${from.name} → ${to.name}, ${hits.toLocaleString(locale.value)} ${t("flow.requests")}`,
      };
      const pad = thickness > 0 && thickness < 1 ? (1 - thickness) * 0.375 : 0;
      const startY = start - pad;
      const endY = end - pad;
      const width = thickness + 2 * pad;
      band.path = `M-1 ${startY} C47 ${startY} 53 ${endY} 101 ${endY} v${width} C53 ${endY + width} 47 ${startY + width} -1 ${startY + width} Z`;
      start += thickness;
      offsets[toIndex] += thickness;
      return [band];
    });
  });
}

const layout = computed(() => {
  const selected = new Set(props.rows);
  const columns = props.axes.map((axis) => buildColumn(axis, props.cells, selected, props.pins));
  const count = Math.max(1, ...columns.map((nodes) => nodes.length));
  const height = count >= 5 ? (props.compact ? 344 : 391) : count >= 3 ? 288 : 198;
  const min = props.compact ? 48 : props.axes.includes("asn") ? 56 : 49;
  let space = Math.min(height * 0.62, 236);
  const total = Math.max(1, props.total);
  while (
    space > 1 &&
    columns.some(
      (nodes) =>
        nodes.reduce((used, node) => used + Math.max(min, (node.hits * space) / total + 11), 0) >
        height - 4,
    )
  ) {
    space -= 1;
  }
  const scale = space / total;
  const tracks = columns.map((nodes) => arrange(nodes, scale, height, min));
  const links = tracks
    .slice(1)
    .map((right, index) => bands(tracks[index], right, scale, index));
  return { tracks, links, height };
});

const gridColumns = computed(() => {
  const columns = props.axes.length;
  if (props.compact) return columns <= 2 ? "min(34%, 135px) 1fr min(34%, 135px)" : "min(26%, 108px) 1fr min(26%, 108px) 1fr min(26%, 108px)";
  return "min(21%, 171px) 1fr min(25%, 204px) 1fr min(21%, 171px)";
});

function pick(patch: Pins) {
  emit("pick", patch);
}

function focusBand(band: Band): string | null {
  const current = active.value;
  if (!current) return null;
  if (current === band.id || current === band.from.id || current === band.to.id) return "is-active";
  if (current.startsWith("[")) return "is-dimmed";
  return null;
}

function bandClass(band: Band): Record<string, boolean> {
  const current = active.value;
  const touches = current === band.id || current === band.from.id || current === band.to.id;
  return {
    "is-active": touches,
    "is-dimmed": Boolean(current) && !touches,
    waves: props.waves && band.hits > 0,
  };
}

function isPinned(axis: Dimension, key: FlowKey): boolean {
  return props.pins[axis] !== undefined && props.pins[axis] === key;
}
</script>

<template>
  <div
    class="flow-chart"
    :style="{ gridTemplateColumns: gridColumns, height: `${layout.height}px` }"
    role="group"
    :aria-label="t('flow.diagramAria')"
  >
    <template v-for="(track, index) in layout.tracks" :key="axes[index]">
      <div class="flow-col" :style="{ height: `${layout.height}px` }">
        <button
          v-for="node in track"
          :key="node.id"
          type="button"
          class="flow-node"
          :class="{
            'is-pinned': isPinned(node.axis, node.key),
            'is-dim': !node.hits,
            'is-active': active === node.id,
          }"
          :style="{ top: `${node.center}px`, '--tone': node.color }"
          :disabled="!node.count"
          :aria-pressed="isPinned(node.axis, node.key)"
          :title="node.title"
          @mouseenter="active = node.id"
          @mouseleave="active = null"
          @focus="active = node.id"
          @blur="active = null"
          @click="pick({ [node.axis]: props.pins[node.axis] === node.key ? undefined : node.key })"
        >
          <span
            v-if="!compact && node.axis !== 'status'"
            class="flow-glyph"
            :style="{ background: `color-mix(in srgb, ${node.color} 16%, transparent)` }"
          >
            <template v-if="node.axis === 'country'">{{ glyph(node.axis, node.key) }}</template>
            <span v-else class="mdi" :class="node.axis === 'asn' ? 'mdi-ip-network-outline' : 'mdi-server-outline'" />
          </span>
          <span class="flow-text">
            <span
              class="flow-name"
              :style="node.axis === 'status' && !['other', null].includes(node.key as string | null) ? { color: classColor(node.key as StatusClass) } : undefined"
            >
              {{ compact ? displayName(node.axis, node.key, true) : node.name }}
            </span>
            <span v-if="!compact && node.org" class="flow-org">{{ node.org }}</span>
            <span class="flow-meta">
              <span class="flow-count">{{ countLabel(node.count) }}</span>
              <span v-if="!compact && node.hits > 0" class="flow-share">{{ shareLabel(node.hits, total) }}</span>
            </span>
          </span>
        </button>
      </div>

      <div v-if="index < layout.tracks.length - 1" class="flow-bands" :style="{ height: `${layout.height}px` }">
        <svg
          class="bands"
          :viewBox="`0 0 100 ${layout.height}`"
          preserveAspectRatio="none"
          aria-hidden="true"
        >
          <defs>
            <linearGradient v-for="band in layout.links[index]" :id="band.gradient" :key="`def-${band.gradient}`">
              <stop :offset="band.from.earlyBlend ? '.18' : '.46'" :stop-color="band.from.color" stop-opacity=".96" />
              <stop offset="1" :stop-color="band.to.color" stop-opacity=".96" />
            </linearGradient>
          </defs>
          <path
            v-for="band in layout.links[index]"
            :key="band.id"
            :d="band.path"
            :fill="`url(#${band.gradient})`"
            class="flow-band"
            :class="bandClass(band)"
            :style="{ pointerEvents: band.hits ? 'auto' : 'none' }"
            @click="band.hits && pick({ [band.from.axis]: band.from.key, [band.to.axis]: band.to.key })"
            @mouseenter="active = band.from.id"
            @mouseleave="active = null"
          >
            <title v-if="band.hits">{{ band.description }}</title>
          </path>
        </svg>
        <span v-if="active && layout.links[index].some((band) => focusBand(band) === 'is-active')" class="sr-only">
          {{ layout.links[index].find((band) => focusBand(band) === "is-active")?.description }}
        </span>
      </div>
    </template>
  </div>
</template>

<style scoped>
.flow-chart {
  display: grid;
  align-items: stretch;
  width: 100%;
  position: relative;
  font-variant-numeric: tabular-nums;
}
.flow-col { position: relative; min-width: 0; }
.flow-node {
  position: absolute;
  left: 0;
  right: 0;
  transform: translateY(-50%);
  display: flex;
  align-items: center;
  gap: 8px;
  height: 44px;
  padding: 0 8px;
  border: 0;
  border-radius: 8px;
  background: transparent;
  color: var(--s-text);
  font: inherit;
  font-size: 13px;
  text-align: left;
  cursor: pointer;
  transition: background 0.16s, opacity 0.16s;
}
.flow-node:hover,
.flow-node.is-active {
  background: color-mix(in srgb, var(--tone) 16%, var(--s-bg-surface));
}
.flow-node.is-pinned {
  background: color-mix(in srgb, var(--tone) 13%, var(--s-bg-surface));
  color: color-mix(in srgb, var(--tone) 55%, var(--s-text));
}
.flow-node.is-dim { opacity: 0.69; }
.flow-node:disabled { opacity: 0.32; cursor: default; }
.flow-node:focus-visible { outline: 2px solid var(--s-accent); outline-offset: -2px; }
.flow-glyph {
  display: grid;
  place-items: center;
  width: 26px;
  height: 26px;
  flex: 0 0 auto;
  border-radius: 7px;
  font-size: 14px;
}
.flow-glyph .mdi { font-size: 15px; }
.flow-text { display: grid; min-width: 0; flex: 1 1 auto; line-height: 1.32; }
.flow-name { display: block; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-weight: 550; letter-spacing: -0.01em; }
.flow-org { display: block; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: 11px; color: var(--s-text-secondary); }
.flow-meta { display: flex; width: fit-content; max-width: 100%; align-items: baseline; justify-content: space-between; gap: 6px; color: var(--s-text-secondary); font-size: 12px; }
.flow-count { color: color-mix(in srgb, var(--s-text-secondary) 64%, var(--s-text)); }
.flow-share { font-size: 11px; }
.flow-bands { position: relative; min-width: 0; overflow: clip; }
.bands { position: absolute; inset: 0; width: 100%; height: 100%; overflow: visible; }
.flow-band {
  fill-opacity: 0.79;
  cursor: pointer;
  transition: opacity 0.16s;
  outline: none;
}
.flow-band.is-active { opacity: 1; filter: brightness(1.12); }
.flow-band.is-dimmed { opacity: 0.16; }
.flow-band.waves { animation: flow-wave 2.8s ease-in-out infinite alternate; }
.flow-band.waves:nth-child(odd) { animation-delay: -1.1s; }
.flow-band.waves:nth-child(3n) { animation-delay: -1.9s; }
@keyframes flow-wave {
  from { fill-opacity: 0.62; }
  to { fill-opacity: 0.96; }
}
@media (prefers-reduced-motion: reduce) {
  .flow-band.waves { animation: none; }
}
.sr-only { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; }
</style>
