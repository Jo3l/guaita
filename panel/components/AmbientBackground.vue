<!-- SPDX-License-Identifier: GPL-3.0-only -->
<script setup lang="ts">
// Ambient background: two large colour fields blurred out of existence, plus one grain layer
// over the whole page. The tints are mixed from the active theme, so the five palettes need no
// per-theme values; nothing here animates, so the blur is rasterised once.
</script>

<template>
  <div class="ambient" aria-hidden="true">
    <span class="blob blob--low" />
    <span class="blob blob--high" />
    <span class="grain" />
  </div>
</template>

<style scoped>
.ambient {
  position: fixed;
  inset: 0;
  z-index: 0;
  overflow: hidden;
  pointer-events: none;
}

/* Colour: a mid tone between the accent and the background. Because it is a mix, it is bright
   over dark themes and deep over light ones without a single hard-coded tone. */
.blob {
  position: absolute;
  aspect-ratio: 1 / 1;
  border-radius: 50%;
  background-color: color-mix(in srgb, var(--s-accent) 55%, var(--s-bg));
  filter: blur(26vmin) opacity(0.42);
  transform: translateZ(0);
}

.blob--low {
  bottom: -6vmin;
  left: 8vmin;
  width: 48vmin;
}

/* The cold one, so the gradient has two temperatures instead of one wash. */
.blob--high {
  top: -46vmin;
  right: -38vmin;
  width: 68vmin;
  background-color: color-mix(in srgb, var(--s-info) 45%, var(--s-bg));
  filter: blur(32vmin) opacity(0.34);
}

/* One crushed noise layer for the page: fractal turbulence, desaturated so it never tints,
   and blended over the colour so the grain survives both light and dark themes. */
.grain {
  position: absolute;
  inset: 0;
  background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='500' height='500'%3E%3Cfilter id='n' x='0' y='0'%3E%3CfeTurbulence type='fractalNoise' baseFrequency='0.65' numOctaves='3' stitchTiles='stitch'/%3E%3CfeColorMatrix type='saturate' values='0'/%3E%3C/filter%3E%3Crect width='500' height='500' filter='url(%23n)' opacity='0.5'/%3E%3C/svg%3E");
  background-size: 500px 500px;
  background-repeat: repeat;
  opacity: var(--s-grain-opacity, 0.26);
  mix-blend-mode: overlay;
}
</style>
