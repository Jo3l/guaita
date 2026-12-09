<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
withDefaults(
  defineProps<{
    title?: string;
    subtitle?: string;
    /** No internal padding: for tables that already bring their own. */
    flush?: boolean;
  }>(),
  { title: "", subtitle: "", flush: false },
);
</script>

<template>
  <section class="panel">
    <header v-if="title || subtitle || $slots.subtitle || $slots.actions" class="panel-head">
      <div class="panel-titles">
        <h2 v-if="title">{{ title }}</h2>
        <p v-if="$slots.subtitle" class="panel-sub"><slot name="subtitle" /></p>
        <p v-else-if="subtitle" class="panel-sub">{{ subtitle }}</p>
      </div>
      <div v-if="$slots.actions" class="panel-actions">
        <slot name="actions" />
      </div>
    </header>
    <div class="panel-body" :class="{ 'is-flush': flush }">
      <slot />
    </div>
  </section>
</template>

<style scoped>
.panel {
  background: var(--s-bg-surface);
  border: 1px solid var(--s-border);
  border-radius: 14px;
  box-shadow: var(--s-shadow);
  overflow: hidden;
}
.panel-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 14px;
  flex-wrap: wrap;
  padding: 16px 18px 0;
}
.panel-titles h2 {
  margin: 0;
  font-size: 15px;
  font-weight: 650;
  letter-spacing: -0.01em;
}
.panel-sub {
  margin: 3px 0 0;
  font-size: 12px;
  color: var(--s-text-secondary);
}
.panel-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.panel-body {
  padding: 14px 18px 18px;
  min-width: 0;
}
.panel-body.is-flush {
  padding: 0;
}
.panel-body.is-flush > :deep(.s-table-wrap) {
  border: 0;
  border-radius: 0;
}
</style>
