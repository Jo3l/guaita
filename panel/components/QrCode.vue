<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
// Generated in the browser from the otpauth URL, so the core does not need a QR crate.
const props = withDefaults(defineProps<{ value: string; label?: string }>(), {
  label: "QR code",
});

const svg = ref("");
let generation = 0;

async function render(value: string) {
  const current = ++generation;
  if (!value) {
    svg.value = "";
    return;
  }
  try {
    const QRCode = (await import("qrcode")).default;
    const output = await QRCode.toString(value, {
      type: "svg",
      margin: 2,
      width: 240,
      errorCorrectionLevel: "M",
      color: { dark: "#000000", light: "#ffffff" },
    });
    if (current === generation) svg.value = output;
  } catch {
    if (current === generation) svg.value = "";
  }
}

watch(() => props.value, render, { immediate: true });
</script>

<template>
  <div v-if="svg" class="qr" role="img" :aria-label="label" v-html="svg" />
</template>

<style scoped>
.qr {
  width: min(240px, 100%);
  margin: 2px auto 4px;
  padding: 10px;
  border-radius: 10px;
  background: #fff;
  box-shadow: 0 1px 0 rgb(0 0 0 / 8%);
}
.qr :deep(svg) {
  display: block;
  width: 100%;
  height: auto;
}
</style>
