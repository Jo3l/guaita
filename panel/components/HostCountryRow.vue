<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
// One country policy: the mode, the codes and what the visitor gets. The codes are typed as text,
// because rewriting the field while somebody types "e", "es" is worse than parsing once, on save.
import type { CountryAction, CountryMode } from "~/types/hosts";

export type CountryDraft = { mode: CountryMode; action: CountryAction; text: string };

const props = defineProps<{ modelValue: CountryDraft; removable: boolean }>();
const emit = defineEmits<{ "update:modelValue": [CountryDraft]; remove: [] }>();
const { t } = useI18n();

const modes = computed(() => [
  { label: t("hosts.countryOff"), value: "off" },
  { label: t("hosts.countryAllow"), value: "allow" },
  { label: t("hosts.countryBlock"), value: "block" },
]);

const actions = computed(() => [
  { label: t("hosts.countryActionBlock"), value: "block" },
  { label: t("hosts.countryActionChallenge"), value: "challenge" },
  { label: t("hosts.countryActionDrop"), value: "drop" },
]);

function patch(part: Partial<CountryDraft>) {
  emit("update:modelValue", { ...props.modelValue, ...part });
}
</script>

<template>
  <div class="country-row">
    <SSelect
      :model-value="modelValue.mode"
      :options="modes"
      @update:model-value="patch({ mode: $event as CountryMode })"
    />
    <SInput
      :model-value="modelValue.text"
      :placeholder="t('hosts.countryListPlaceholder')"
      @update:model-value="patch({ text: String($event) })"
    />
    <SSelect
      :model-value="modelValue.action"
      :options="actions"
      :disabled="modelValue.mode === 'off'"
      @update:model-value="patch({ action: $event as CountryAction })"
    />
    <SButton
      icon="mdi-close"
      variant="danger"
      :title="t('hosts.countryRemove')"
      :disabled="!removable"
      @click="emit('remove')"
    />
  </div>
</template>

<style scoped>
.country-row {
  display: grid;
  grid-template-columns: minmax(120px, 0.9fr) minmax(140px, 1.4fr) minmax(120px, 0.9fr) auto;
  gap: 8px;
  align-items: center;
  margin-bottom: 8px;
}
</style>
