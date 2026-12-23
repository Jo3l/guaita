<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
// Modal wrapper around the shared IP inspector body: pages that open it from a row (access
// logs, error logs, firewall) keep the dialog, while the main menu section at /ip-inspector
// renders the same content on its own page.
const props = defineProps<{ modelValue: boolean; ip: string }>();
const emit = defineEmits<{ "update:modelValue": [value: boolean]; changed: [] }>();

const visible = computed({
  get: () => props.modelValue,
  set: (value: boolean) => emit("update:modelValue", value),
});
</script>

<template>
  <SDialog v-model="visible" :title="$t('ipInspector.title')" size="lg">
    <IpInspectorContent v-if="ip" :ip="ip" @changed="emit('changed')" />
  </SDialog>
</template>
