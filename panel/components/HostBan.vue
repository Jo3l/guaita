<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
// Host Ban tab: the three-step ladder a ban follows on this host (saved with the host form).
import type { BanStep } from "~/types/hosts";
import { banStepLabelKey, normalizeSteps } from "~/utils/ban";

const props = defineProps<{
  modelValue: BanStep[];
  canChallenge: boolean;
  inspect: boolean;
}>();
const emit = defineEmits<{ "update:modelValue": [BanStep[]] }>();
const { t } = useI18n();

const stepOptions = computed(() => [
  { label: t("hosts.banStepChallenge"), value: "challenge" },
  { label: t("hosts.banStepProfile"), value: "profile" },
  { label: t("hosts.banStepIp"), value: "ip" },
]);

const steps = computed(() => normalizeSteps(props.modelValue));
const labels = computed(() => [
  t("hosts.banStep1"),
  t("hosts.banStep2"),
  t("hosts.banStep3"),
]);

function setStep(index: number, value: BanStep) {
  const next = [...steps.value];
  next[index] = value;
  emit("update:modelValue", next);
}

function preset(value: BanStep[]) {
  emit("update:modelValue", [...value]);
}
</script>

<template>
  <AppPanel :title="$t('hosts.banTitle')" :subtitle="$t('hosts.banSubtitle')">
    <div class="ban">
      <p class="muted small">{{ $t("hosts.banHelp") }}</p>

      <div class="presets">
        <SButton size="sm" :label="$t('hosts.banPresetLadder')" @click="preset(['challenge', 'profile', 'ip'])" />
        <SButton size="sm" :label="$t('hosts.banPresetIp')" @click="preset(['ip', 'ip', 'ip'])" />
        <SButton size="sm" :label="$t('hosts.banPresetChallenge')" @click="preset(['challenge', 'challenge', 'challenge'])" />
      </div>

      <div class="steps">
        <div v-for="(label, index) in labels" :key="index" class="step-row">
          <span class="step-label">{{ label }}</span>
          <SSelect
            :model-value="steps[index]"
            :options="stepOptions"
            @update:model-value="setStep(index, $event as BanStep)"
          />
        </div>
      </div>

      <ul class="legend muted small">
        <li>{{ $t("hosts.banStepChallengeHelp") }}</li>
        <li>{{ $t("hosts.banStepProfileHelp") }}</li>
        <li>{{ $t("hosts.banStepIpHelp") }}</li>
      </ul>

      <SAlert v-if="steps.includes('challenge') && !canChallenge" variant="warning">
        {{ $t("hosts.banChallengeNeedsProxy") }}
      </SAlert>
      <SAlert v-if="steps.includes('profile') && !inspect" variant="warning">
        {{ $t("hosts.banProfileNeedsInspect") }}
      </SAlert>
      <p class="muted small">{{ $t("hosts.banRuleNote") }}</p>
    </div>
  </AppPanel>
</template>

<style scoped>
.ban { display: grid; gap: 12px; }
.presets { display: flex; flex-wrap: wrap; gap: 8px; }
.steps { display: grid; gap: 10px; max-width: 520px; }
.step-row { display: grid; grid-template-columns: minmax(150px, 1fr) minmax(220px, 1.4fr); gap: 12px; align-items: center; }
.step-label { font-size: 13px; color: var(--s-text); }
.legend { margin: 0; padding-left: 18px; display: grid; gap: 4px; }
.muted { color: var(--s-text-secondary); }
.small { font-size: 12px; }
@media (max-width: 640px) {
  .step-row { grid-template-columns: 1fr; gap: 4px; }
}
</style>
