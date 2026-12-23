<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
// Free space on the partition that holds the logs, mirrored from TransMule's topbar widget.
import { formatBytes } from "~/utils/bytes";

type DiskInfo = {
  path: string;
  total_bytes: number;
  used_bytes: number;
  avail_bytes: number;
  used_percent: number;
  alert_percent: number;
  level: "ok" | "warning" | "critical";
};

const { t } = useI18n();
const disk = ref<DiskInfo | null>(null);

async function refresh() {
  try {
    const data = await apiJson<{ disk: DiskInfo | null }>("/admin/api/system/storage");
    disk.value = data.disk;
  } catch {
    // The core chip in the same topbar already reports an offline core.
  }
}

let timer: ReturnType<typeof setInterval> | null = null;

onMounted(() => {
  void refresh();
  timer = setInterval(() => void refresh(), 60_000);
});

onBeforeUnmount(() => {
  if (timer) clearInterval(timer);
});
</script>

<template>
  <NuxtLink
    v-if="disk"
    to="/settings?tab=storage"
    class="disk-chip"
    :class="disk.level"
    :title="t('app.diskTitle', {
      free: formatBytes(disk.avail_bytes),
      total: formatBytes(disk.total_bytes),
      path: disk.path,
    })"
  >
    <span class="mdi mdi-harddisk disk-icon" />
    <span class="disk-free">{{ formatBytes(disk.avail_bytes) }}</span>
    <span class="disk-bar">
      <span class="disk-fill" :style="{ width: `${disk.used_percent}%` }" />
    </span>
    <span class="disk-pct">{{ disk.used_percent }}%</span>
  </NuxtLink>
</template>

<style scoped>
.disk-chip {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 4px 9px;
  border-radius: 999px;
  border: 1px solid var(--s-border);
  background: var(--s-bg-surface);
  color: var(--s-text-secondary);
  font-size: 11px;
  white-space: nowrap;
  transition: color 0.15s, border-color 0.15s;
}
.disk-chip:hover { color: var(--s-accent); border-color: var(--s-border-focus); }
.disk-icon { font-size: 14px; }
.disk-free,
.disk-pct { font-variant-numeric: tabular-nums; }
.disk-pct { min-width: 26px; text-align: right; }
.disk-bar {
  width: 34px;
  height: 5px;
  border-radius: 3px;
  background: var(--s-border);
  overflow: hidden;
}
.disk-fill {
  display: block;
  height: 100%;
  border-radius: 3px;
  background: var(--s-accent);
  transition: width 0.4s ease;
}
.disk-chip.warning { color: var(--s-warning); border-color: color-mix(in srgb, var(--s-warning) 40%, var(--s-border)); }
.disk-chip.warning .disk-fill { background: var(--s-warning); }
.disk-chip.critical { color: var(--s-danger); border-color: color-mix(in srgb, var(--s-danger) 45%, var(--s-border)); }
.disk-chip.critical .disk-fill { background: var(--s-danger); }

@media (max-width: 900px) {
  .disk-bar, .disk-pct { display: none; }
}
</style>
