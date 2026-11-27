<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
withDefaults(
  defineProps<{
    label: string;
    value: string | number;
    icon?: string;
    tone?: "accent" | "success" | "warning" | "danger" | "info" | "muted";
    hint?: string;
  }>(),
  { icon: "mdi-chart-line", tone: "accent", hint: "" },
);
</script>

<template>
  <article class="stat" :class="`tone-${tone}`">
    <div class="stat-top">
      <span class="stat-label">{{ label }}</span>
      <span class="stat-icon mdi" :class="icon" />
    </div>
    <div class="stat-value">{{ value }}</div>
    <div class="stat-foot">
      <slot>
        <span v-if="hint" class="stat-hint">{{ hint }}</span>
      </slot>
    </div>
    <span class="stat-bar" />
  </article>
</template>

<style scoped>
.stat {
  position: relative;
  display: grid;
  gap: 8px;
  padding: 16px 18px 14px;
  background: var(--s-bg-surface);
  border: 1px solid var(--s-border);
  border-radius: 14px;
  box-shadow: var(--s-shadow);
  overflow: hidden;
}
.stat-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}
.stat-label {
  font-size: 12px;
  font-weight: 500;
  color: var(--s-text-secondary);
}
.stat-icon {
  display: grid;
  place-items: center;
  width: 34px;
  height: 34px;
  border-radius: 10px;
  font-size: 18px;
  color: var(--sc, var(--s-accent));
  background: color-mix(in srgb, var(--sc, var(--s-accent)) 14%, transparent);
}
.stat-value {
  font-size: 26px;
  font-weight: 700;
  letter-spacing: -0.02em;
  line-height: 1.1;
  font-variant-numeric: tabular-nums;
}
.stat-foot {
  min-height: 16px;
  font-size: 12px;
  color: var(--s-text-secondary);
}
.stat-bar {
  position: absolute;
  left: 0;
  right: 0;
  bottom: 0;
  height: 2px;
  background: var(--sc, var(--s-accent));
  opacity: 0.75;
}
.tone-accent { --sc: var(--s-accent); }
.tone-success { --sc: var(--s-success); }
.tone-warning { --sc: var(--s-warning); }
.tone-danger { --sc: var(--s-danger); }
.tone-info { --sc: var(--s-info); }
.tone-muted { --sc: var(--s-text-muted); }
</style>
