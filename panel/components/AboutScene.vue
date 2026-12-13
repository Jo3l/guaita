<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
/**
 * The intro at the top of About: TransMule's scene, with its assets and its soundtrack.
 *
 * The scene below is carried over whole (`assets/scenes/scene-about.js` plus the three images and
 * the music in `public/`) because it is its author's signature: the bitmap font sheet, the orb,
 * the CRT overlay and the music are the same files, and the code is the same code. This file only
 * does what a Vue wrapper has to do — mount it with the text to scroll, start it when the tab is
 * open and destroy it when it is not (`STabPane` keeps panes mounted with `v-show`, and a canvas
 * left running in a hidden tab burns frames for nothing) — and hand the music to a button, since
 * a browser will not play it without a gesture and a panel must not make noise on arrival.
 */
import { init as initSceneAbout } from "~/assets/scenes/scene-about.js";

const props = withDefaults(
  defineProps<{
    /** Inactive panes stay mounted, so the scene follows this instead of its own `onMounted`. */
    active?: boolean;
    /** What the marquee says; it is also the canvas' accessible name. */
    text?: string;
  }>(),
  { active: true, text: "" },
);

const { t } = useI18n();
const config = useRuntimeConfig();
/** The panel's base (`/admin/`), where its own files are served from. */
const assetBase = computed(() => {
  const base = (config.app as { baseURL?: string } | undefined)?.baseURL || "/";
  return base.endsWith("/") ? base : `${base}/`;
});

type SceneControl = { destroy: () => void; toggleMusic: () => void; isMusicPlaying: () => boolean };

const canvasRef = ref<HTMLCanvasElement | null>(null);
const muted = ref(true);
/** Set by the button: coming back to the tab restores what the visitor asked for. */
let wantsMusic = false;
let scene: SceneControl | null = null;

function start() {
  stop();
  const canvas = canvasRef.value;
  if (!canvas) return;
  canvas.dataset.scrollText = props.text;
  canvas.dataset.assetBase = assetBase.value;
  scene = initSceneAbout(canvas) as SceneControl | null;
  if (!scene) return;
  // The scene starts playing by itself; it is silenced at once unless it was asked for before.
  if (wantsMusic) {
    muted.value = false;
  } else {
    scene.toggleMusic();
    muted.value = !scene.isMusicPlaying();
  }
}

function stop() {
  wantsMusic = !muted.value;
  scene?.destroy();
  scene = null;
}

function toggleMute() {
  scene?.toggleMusic();
  muted.value = !scene?.isMusicPlaying();
  wantsMusic = !muted.value;
}

onMounted(() => {
  if (props.active) start();
});

onBeforeUnmount(stop);

watch(
  () => props.active,
  (active) => {
    if (active) start();
    else stop();
  },
);
</script>

<template>
  <div class="about-scene-wrap">
    <canvas ref="canvasRef" class="about-scene" role="img" :aria-label="text" />
    <button
      type="button"
      class="about-mute"
      :title="muted ? t('settings.aboutUnmute') : t('settings.aboutMute')"
      :aria-label="muted ? t('settings.aboutUnmute') : t('settings.aboutMute')"
      @click="toggleMute"
    >
      <span class="mdi" :class="muted ? 'mdi-volume-off' : 'mdi-volume-high'" aria-hidden="true" />
    </button>
  </div>
</template>

<style scoped>
.about-scene-wrap {
  position: relative;
  min-width: 0;
}

/* The scene is 300 × 200 and TransMule shows it at 4:3 with the pixels left alone: that stretch
   and that sharpness are part of how it looks. */
.about-scene {
  display: block;
  width: 100%;
  aspect-ratio: 4 / 3;
  border-radius: 6px;
  border: 1px solid var(--s-border);
  background: #000000;
  image-rendering: pixelated;
}

.about-mute {
  position: absolute;
  right: 6px;
  bottom: 6px;
  display: grid;
  place-items: center;
  width: 26px;
  height: 26px;
  padding: 0;
  border: 0;
  border-radius: 5px;
  background: rgba(0, 0, 0, 0.55);
  color: rgba(255, 255, 255, 0.78);
  font-size: 15px;
  line-height: 1;
  cursor: pointer;
  transition:
    background 0.15s,
    color 0.15s;
}

.about-mute:hover {
  background: rgba(0, 0, 0, 0.78);
  color: #ffffff;
}

.about-mute:focus-visible {
  outline: 2px solid var(--s-accent);
  outline-offset: 2px;
}
</style>
