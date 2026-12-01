<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
// The core renders the TOTP enrollment as a self-contained SVG; this only frames it.
withDefaults(defineProps<{ svg: string; label?: string }>(), { label: "QR code" });
</script>

<template>
  <div class="qr" role="img" :aria-label="label" v-html="svg" />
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
