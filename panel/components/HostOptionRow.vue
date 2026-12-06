<!-- SPDX-License-Identifier: GPL-3.0-only -->
<template>
  <div class="option" :class="{ 'is-disabled': disabled }">
    <div class="option-text">
      <div class="option-title">
        <span>{{ label }}</span>
        <span v-if="note" class="option-note">{{ note }}</span>
        <span v-if="locked" class="option-lock">
          <span class="mdi mdi-lock-outline" />
          {{ locked }}
        </span>
      </div>
      <p class="option-desc">{{ description }}</p>
    </div>
    <SSwitch
      :model-value="modelValue"
      :disabled="disabled"
      @update:model-value="emit('update:modelValue', $event)"
    />
  </div>
</template>

<script setup lang="ts">
withDefaults(
  defineProps<{
    label: string;
    /** Plain-language explanation of what the switch does, for non-technical users. */
    description: string;
    /** Small muted value beside the title, e.g. the size of a file. */
    note?: string;
    modelValue: boolean;
    disabled?: boolean;
    /** Why it cannot be changed right now, e.g. "Requires HTTPS". */
    locked?: string;
  }>(),
  { disabled: false, locked: "", note: "" },
);

const emit = defineEmits<{ "update:modelValue": [val: boolean] }>();
</script>

<style scoped>
.option {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 14px;
  padding: 11px 0;
  border-top: 1px solid var(--s-border);
}
.option:first-of-type {
  border-top: 0;
}
.option-text {
  min-width: 0;
}
.option-title {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
  font-size: 13.5px;
  font-weight: 600;
  color: var(--s-text);
}
.option-desc {
  margin: 3px 0 0;
  font-size: 12px;
  line-height: 1.45;
  color: var(--s-text-secondary);
}
.option-note {
  font-size: 11.5px;
  font-weight: 500;
  color: var(--s-text-muted);
  font-variant-numeric: tabular-nums;
}
.option-lock {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 1px 7px;
  border-radius: 999px;
  border: 1px solid var(--s-border);
  background: var(--s-bg-input);
  font-size: 10.5px;
  font-weight: 600;
  letter-spacing: 0.02em;
  color: var(--s-text-muted);
  white-space: nowrap;
}
.option-lock .mdi {
  font-size: 12px;
}
.option.is-disabled .option-title {
  color: var(--s-text-secondary);
}
.option > :deep(.s-switch) {
  margin-top: 2px;
  flex: none;
}
</style>
