<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
defineProps<{ title: string; subtitle?: string }>();
</script>

<template>
  <header class="page-head">
    <div class="page-head-text">
      <h1>{{ title }}</h1>
      <p v-if="subtitle" class="page-head-sub">{{ subtitle }}</p>
    </div>
    <div v-if="$slots.default" class="page-head-actions">
      <slot />
    </div>
  </header>
</template>

<style scoped>
.page-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 16px;
  flex-wrap: wrap;
  margin-bottom: 20px;
}
.page-head h1 {
  margin: 0;
  font-size: 22px;
  font-weight: 650;
  letter-spacing: -0.01em;
  line-height: 1.2;
}
.page-head-sub {
  margin: 4px 0 0;
  font-size: 13px;
  color: var(--s-text-secondary);
  max-width: 72ch;
}
.page-head-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
</style>
