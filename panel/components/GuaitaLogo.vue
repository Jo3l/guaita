<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
// Animated Guaita wordmark. `compact` renders only the eye of the "g" for the
// collapsed sidebar; the ink follows the current theme text colour, unless the theme
// brings its own artwork (`--s-logo-*`, see Vervet in `_themes.scss`).
import { useId } from "vue";

withDefaults(defineProps<{ compact?: boolean }>(), { compact: false });

const uid = useId().replace(/[^a-zA-Z0-9_-]/g, "");
const clipId = `guaita-eye-clip-${uid}`;
const depthId = `guaita-eye-depth-${uid}`;
const titleId = `guaita-logo-title-${uid}`;
</script>

<template>
  <svg
    class="guaita-logo"
    xmlns="http://www.w3.org/2000/svg"
    :viewBox="compact ? '40 50 88 88' : '33 17 546 178'"
    :width="compact ? 88 : 546"
    :height="compact ? 88 : 178"
    role="img"
    :aria-labelledby="titleId"
  >
    <title :id="titleId">Guaita</title>

    <!-- Clip to the inner edge of the ring: the eye lives inside it. -->
    <defs>

      <clipPath :id="clipId">
        <circle cx="84" cy="94" r="29" />
      </clipPath>

      <radialGradient :id="depthId" cx="50%" cy="45%" r="55%">
        <stop offset="72%" stop-color="#ffffff" stop-opacity="0" />
        <stop offset="100%" stop-color="#09090b" stop-opacity="0.12" />
      </radialGradient>
    </defs>

    <!-- g: static ring + animated eye. -->
    <g id="letter-g">

      <!-- Eye: sclera, iris, pupil, glints and the two internal eyelids. -->
      <g :clip-path="`url(#${clipId})`">

        <circle
          class="gl-sclera"
          cx="84"
          cy="94"
          r="29.5"
        />

        <g class="gl-gaze">

          <circle
            class="gl-iris-outer"
            cx="84"
            cy="94"
            r="15"
          />

          <circle
            class="gl-iris-inner"
            cx="84"
            cy="94"
            r="12.2"
          />

          <circle
            class="gl-pupil"
            cx="84"
            cy="94"
            r="7.4"
          />

          <circle
            class="gl-glint"
            cx="78.8"
            cy="88.8"
            r="3.1"
          />

          <circle
            class="gl-glint"
            cx="88.8"
            cy="98.8"
            r="1.3"
            opacity="0.9"
          />
        </g>

        <circle
          cx="84"
          cy="94"
          r="29"
          :fill="`url(#${depthId})`"
          pointer-events="none"
        />

        <g class="gl-lid-up">
          <path
            class="gl-lid"
            d="M 48 58 L 120 58 L 120 112 Q 84 123 48 112 Z"
          />

          <path
            class="gl-lash"
            d="M 48 112 Q 84 123 120 112"
            fill="none"
            stroke-width="3.5"
            stroke-linecap="round"
          />
        </g>

        <g class="gl-lid-down">
          <path
            class="gl-lid"
            d="M 48 68 Q 84 61 120 68 L 120 132 L 48 132 Z"
          />
          <path
            class="gl-lash"
            d="M 48 68 Q 84 61 120 68"
            fill="none"
            stroke-width="2.5"
            stroke-linecap="round"
          />
        </g>
      </g>

      <path
        v-if="!compact"
        class="gl-ink"
        d="M 120 62 L 120 144 C 120 168, 103 180, 82 180 C 66 180, 54 173, 49 162"
        fill="none"
        stroke-width="15"
        stroke-linecap="round"
        stroke-linejoin="round"
      />

      <circle
        class="gl-ink"
        cx="84"
        cy="94"
        r="36"
        fill="none"
        stroke-width="15"
      />
    </g>

    <!-- Rest of the wordmark: hidden when the compact eye is used. -->
    <g v-if="!compact" id="letter-u">
      <path
        class="gl-ink"
        d="M 156 62 L 156 104 C 156 121, 167 130, 183 130 C 199 130, 210 121, 210 104 L 210 62"
        fill="none"
        stroke-width="15"
        stroke-linecap="round"
        stroke-linejoin="round"
      />
      <path
        class="gl-ink"
        d="M 210 104 L 210 128"
        fill="none"
        stroke-width="15"
        stroke-linecap="round"
      />
    </g>

    <g v-if="!compact" id="letter-a-1">
      <circle
        class="gl-ink"
        cx="278"
        cy="94"
        r="36"
        fill="none"
        stroke-width="15"
      />
      <path
        class="gl-ink"
        d="M 314 62 L 314 128"
        fill="none"
        stroke-width="15"
        stroke-linecap="round"
      />
    </g>

    <g v-if="!compact" id="letter-i">
      <circle
        class="gl-ink-fill"
        cx="352"
        cy="34"
        r="9"
      />
      <path
        class="gl-ink"
        d="M 352 62 L 352 128"
        fill="none"
        stroke-width="15"
        stroke-linecap="round"
      />
    </g>

    <g v-if="!compact" id="letter-t">
      <path
        class="gl-ink"
        d="M 402 36 L 402 112 C 402 124, 409 130, 421 130 L 427 130"
        fill="none"
        stroke-width="15"
        stroke-linecap="round"
        stroke-linejoin="round"
      />
      <path
        class="gl-ink"
        d="M 384 62 L 426 62"
        fill="none"
        stroke-width="14.5"
        stroke-linecap="round"
      />
    </g>

    <g v-if="!compact" id="letter-a-2">
      <circle
        class="gl-ink"
        cx="492"
        cy="94"
        r="36"
        fill="none"
        stroke-width="15"
      />
      <path
        class="gl-ink"
        d="M 528 62 L 528 128"
        fill="none"
        stroke-width="15"
        stroke-linecap="round"
      />
    </g>
  </svg>
</template>

<style scoped>
.guaita-logo {
  display: block;
  overflow: hidden; /* the compact viewBox crops the descender of the g */
  color: inherit;
}
/* The ink follows the theme text colour; a theme that carries its own artwork (Vervet)
   sets `--s-logo-*` and the wordmark takes its palette. */
.gl-ink { stroke: var(--s-logo-ink, currentColor); transition: stroke 0.3s ease; }
.gl-ink-fill { fill: var(--s-logo-dot, var(--s-logo-ink, currentColor)); transition: fill 0.3s ease; }
/* The sclera stays white in every theme: it is an eye, and the ink is what follows the theme. */
.gl-sclera { fill: var(--s-logo-sclera, #fafafa); }
.gl-iris-outer { fill: var(--s-logo-iris, #1e3a8a); }
.gl-iris-inner { fill: var(--s-logo-iris-inner, #4f46e5); }
.gl-pupil { fill: var(--s-logo-pupil, #09090b); }
.gl-glint { fill: #ffffff; }
/* A lid between the ink and black reads on the white sclera in both modes. */
.gl-lid { fill: var(--s-logo-lid, color-mix(in srgb, currentColor 35%, #000)); transition: fill 0.3s ease; }
.gl-lash { stroke: var(--s-logo-lash, currentColor); transition: stroke 0.3s ease; }

.gl-gaze {
  animation: guaita-look 11s ease-in-out infinite;
  will-change: transform;
}
.gl-lid-up {
  transform: translateY(-64px);
  animation: guaita-blink-up 8s ease-in-out infinite;
  will-change: transform;
}
.gl-lid-down {
  transform: translateY(64px);
  animation: guaita-blink-down 8s ease-in-out infinite;
  will-change: transform;
}

@keyframes guaita-look {
  0%, 27% { transform: translate(0, 0); }
  32%, 47% { transform: translate(-11px, -1px); }
  52%, 66% { transform: translate(0, 0); }
  71%, 86% { transform: translate(11px, -1px); }
  91%, 100% { transform: translate(0, 0); }
}
@keyframes guaita-blink-up {
  0%, 42%, 49%, 88%, 95%, 100% { transform: translateY(-64px); }
  45.5%, 91.5% { transform: translateY(0); }
}
@keyframes guaita-blink-down {
  0%, 42%, 49%, 88%, 95%, 100% { transform: translateY(64px); }
  45.5%, 91.5% { transform: translateY(44px); }
}

@media (prefers-reduced-motion: reduce) {
  .gl-gaze, .gl-lid-up, .gl-lid-down { animation: none; }
}
</style>
