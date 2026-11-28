<!-- SPDX-License-Identifier: GPL-3.0-only -->
<template>
  <div class="target-row">
    <SInput :model-value="fila.url" placeholder="http://10.0.0.5:3000" :title="$t('hosts.upstreamUrlHelp')" @update:model-value="patch({ url: String($event) })" />
    <SInput type="number" :model-value="fila.weight" :title="$t('hosts.upstreamWeightHelp')" @update:model-value="patch({ weight: Math.min(100, Math.max(1, Number($event) || 1)) })" />
    <SCheckbox :model-value="fila.backup" :label="$t('hosts.backup')" :title="$t('hosts.upstreamBackupHelp')" @update:model-value="patch({ backup: Boolean($event) })" />
    <button class="target-del mdi mdi-trash-can-outline" type="button" :title="$t('hosts.removeServer')" :disabled="disabled" @click="emit('remove')"></button>
  </div>
</template>

<script setup lang="ts">
import type { UpstreamTarget } from "~/types/hosts";

const props = defineProps<{ fila: UpstreamTarget; disabled: boolean }>();

const emit = defineEmits<{
  update: [UpstreamTarget];
  remove: [];
}>();

function patch(cambio: Partial<UpstreamTarget>) {
  emit("update", { ...props.fila, ...cambio });
}
</script>

<style scoped>
.target-row {
  display: grid;
  grid-template-columns: 1fr 92px auto 32px;
  gap: 8px;
  align-items: center;
}
.target-row :deep(.s-checkbox) {
  white-space: nowrap;
}
.target-del {
  background: none;
  border: 0;
  color: var(--s-text-muted, #888);
  cursor: pointer;
  font-size: 16px;
  padding: 4px;
}
.target-del:hover:not(:disabled) {
  color: var(--s-danger, #e05353);
}
.target-del:disabled {
  opacity: 0.3;
  cursor: default;
}
</style>
