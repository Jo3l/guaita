<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
// Shared pagination footer for the traffic and error tables. The parent owns the page number.
const props = defineProps<{ page: number; pageSize: number; total: number }>();
const emit = defineEmits<{ "update:page": [page: number] }>();

const pages = computed(() => Math.max(1, Math.ceil(props.total / Math.max(1, props.pageSize))));
const from = computed(() => (props.total === 0 ? 0 : (props.page - 1) * props.pageSize + 1));
const to = computed(() => Math.min(props.total, props.page * props.pageSize));

function go(next: number) {
  const clamped = Math.min(pages.value, Math.max(1, next));
  if (clamped !== props.page) emit("update:page", clamped);
}
</script>

<template>
  <div class="pager">
    <span class="pager-range">{{ $t("pager.range", { from: from.toLocaleString(), to: to.toLocaleString(), total: total.toLocaleString() }) }}</span>
    <span class="pager-page">{{ $t("pager.page", { page, pages }) }}</span>
    <SButton size="sm" icon="mdi-chevron-left" :label="$t('pager.prev')" :disabled="page <= 1" @click="go(page - 1)" />
    <SButton size="sm" icon="mdi-chevron-right" :label="$t('pager.next')" :disabled="page >= pages" @click="go(page + 1)" />
  </div>
</template>

<style scoped>
.pager { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; padding: 10px 12px; border-top: 1px solid var(--s-border); }
.pager-range { font-size: 12px; color: var(--s-text-secondary); font-variant-numeric: tabular-nums; }
.pager-page { margin-left: auto; font-size: 12px; color: var(--s-text-muted); }
</style>
