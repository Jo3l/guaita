<!-- SPDX-License-Identifier: GPL-3.0-only -->
<template>
  <div class="targets">
    <div class="target-head">
      <span>{{ $t("hosts.upstreamUrl") }}</span>
      <span>{{ $t("hosts.upstreamWeight") }}</span>
      <span>{{ $t("hosts.upstreamBackup") }}</span>
      <span />
    </div>
    <UpstreamRow
      v-for="(fila, idx) in modelValue"
      :key="idx"
      :fila="fila"
      :disabled="modelValue.length <= 1"
      @update="update(idx, $event)"
      @remove="remove(idx)"
    />
    <div class="target-actions">
      <SButton :label="$t('hosts.addServer')" size="sm" @click="add" />
      <SSelect
        v-if="modelValue.length > 1"
        :model-value="balance"
        :options="balanceOptions"
        class="balance"
        @update:model-value="emit('update:balance', $event as Balance)"
      />
    </div>
    <p class="help">{{ $t("hosts.upstreamsHelp") }}</p>
  </div>
</template>

<script setup lang="ts">
import type { Balance, UpstreamTarget } from "~/types/hosts";

const { t } = useI18n();

const props = defineProps<{
  modelValue: UpstreamTarget[];
  balance: Balance;
}>();

const emit = defineEmits<{
  "update:modelValue": [UpstreamTarget[]];
  "update:balance": [Balance];
}>();

const balanceOptions = computed(() => [
  { label: t("hosts.balanceRoundRobin"), value: "round_robin" },
  { label: t("hosts.balanceLeastConn"), value: "least_conn" },
  { label: t("hosts.balanceIpHash"), value: "ip_hash" },
]);

function update(index: number, fila: UpstreamTarget) {
  emit(
    "update:modelValue",
    props.modelValue.map((item, i) => (i === index ? fila : item)),
  );
}

function add() {
  emit("update:modelValue", [...props.modelValue, { url: "", weight: 1, backup: false }]);
}

function remove(index: number) {
  if (props.modelValue.length <= 1) return;
  emit(
    "update:modelValue",
    props.modelValue.filter((_, i) => i !== index),
  );
}
</script>

<style scoped>
.targets {
  display: grid;
  gap: 8px;
}
.target-head {
  display: grid;
  grid-template-columns: 1fr 92px auto 32px;
  gap: 8px;
  padding: 0 2px;
  font-size: 11px;
  font-weight: 600;
  letter-spacing: 0.04em;
  text-transform: uppercase;
  color: var(--s-text-muted);
}
.target-actions {
  display: flex;
  align-items: center;
  gap: 10px;
}
.help {
  margin: 0;
  font-size: 12px;
  line-height: 1.45;
  color: var(--s-text-secondary);
}
.target-actions .balance {
  max-width: 220px;
}
</style>
