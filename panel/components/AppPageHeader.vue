<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
defineProps<{ title: string; subtitle?: string }>();

const route = useRoute();
const docsUrl = computed(() => docsUrlForPath(route.path));
</script>

<template>
  <header class="page-head">
    <div class="page-head-text">
      <h1>{{ title }}</h1>
      <p v-if="subtitle" class="page-head-sub">{{ subtitle }}</p>
    </div>
    <div v-if="docsUrl || $slots.default" class="page-head-actions">
      <a
        v-if="docsUrl"
        class="docs-link"
        :href="docsUrl"
        target="_blank"
        rel="noopener noreferrer"
        :title="$t('app.openDocs')"
      >
        <span class="mdi mdi-book-open-variant-outline" />
        <span>{{ $t("app.docs") }}</span>
      </a>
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
.docs-link {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 30px;
  padding: 0 10px;
  border: 1px solid var(--s-border);
  border-radius: 999px;
  background: var(--s-bg-surface);
  color: var(--s-text-secondary);
  font-size: 12px;
  text-decoration: none;
  transition: color 0.15s, border-color 0.15s, background 0.15s;
}
.docs-link:hover {
  color: var(--s-text);
  border-color: color-mix(in srgb, var(--s-accent) 45%, var(--s-border));
  background: var(--s-bg-hover);
}
.docs-link .mdi {
  font-size: 15px;
}
</style>
