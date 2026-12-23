<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
/**
 * The intro at the top of About: TransMule's scene, with its assets and its soundtrack.
 *
 * The scene below is carried over whole (`assets/scenes/scene-about.js` plus the three images and
 * the music) because it is its author's signature: the bitmap font sheet, the orb, the CRT overlay
 * and the music are the same files, and the code is the same code. The **media is not in the image**
 * any more — a Guaita installation has to fit on a router — so it is fetched from this repository at
 * runtime through jsDelivr (`ABOUT_MEDIA_BASE`, pinned to the release tag). This file only does what
 * a Vue wrapper has to do — hand the scene its media bases, mount it with the text to scroll, start
 * it when the tab is open and destroy it when it is not (`STabPane` keeps panes mounted with
 * `v-show`, and a canvas left running in a hidden tab burns frames for nothing) — and hand the music
 * to a button, since a browser will not play it without a gesture and a panel must not make noise on
 * arrival. With no route out the scene still runs without text, orb or CRT; nothing else breaks.
 */
import { init as initSceneAbout } from "~/assets/scenes/scene-about.js";
import { ABOUT_MEDIA_BASE, ABOUT_MEDIA_FALLBACK } from "~/utils/constants";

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

type SceneControl = {
  destroy: () => void;
  /** The visitor's choice; the scene applies it when the track exists, or remembers it. */
  setMusic: (on: boolean) => void;
};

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
  // The tag first, the branch as the fallback: the scene retries a file there when the tag does not
  // have it yet (a build that runs ahead of its release).
  canvas.dataset.assetBase = ABOUT_MEDIA_BASE;
  canvas.dataset.assetFallbackBase = ABOUT_MEDIA_FALLBACK;
  // The intent travels with the canvas: the scene builds the track after the artwork has loaded,
  // and only plays it when this says so (silent on arrival).
  canvas.dataset.music = wantsMusic ? "on" : "off";
  scene = initSceneAbout(canvas) as SceneControl | null;
  if (!scene) return;
  // The button follows the visitor's choice, not the element: the track is created after the
  // artwork loads, so asking it whether it is playing would answer "no" for the first second.
  muted.value = !wantsMusic;
}

function stop() {
  wantsMusic = !muted.value;
  scene?.destroy();
  scene = null;
}

function toggleMute() {
  const turnOn = muted.value;
  scene?.setMusic(turnOn);
  muted.value = !turnOn;
  wantsMusic = turnOn;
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
