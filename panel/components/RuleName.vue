<script setup lang="ts">
import type { Rule } from "~/types/rules";

defineProps<{ rule: Rule }>();
</script>

<template>
  <div class="rule-name" :title="rule.description">
    <div class="head">
      <span class="name">{{ rule.name }}</span>
      <STag v-if="rule.builtin" size="sm">{{ $t("actions.builtin") }}</STag>
      <STag v-if="rule.dry_run" size="sm" variant="warning">{{ $t("actions.dryRun") }}</STag>
      <STag v-if="rule.host_id" size="sm" variant="info">{{ rule.host_id }}</STag>
    </div>
    <p v-if="rule.description" class="desc">{{ rule.description }}</p>
  </div>
</template>

<style scoped>
.rule-name { display: grid; gap: 3px; min-width: 0; }
.head { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; min-width: 0; }
.name { font-weight: 600; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.desc {
  margin: 0;
  color: var(--s-text-secondary);
  font-size: 12px;
  line-height: 1.35;
  white-space: normal;
  display: -webkit-box;
  -webkit-line-clamp: 2;
  -webkit-box-orient: vertical;
  overflow: hidden;
}
</style>
