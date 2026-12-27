<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
// Inline IP with its flag and a card that opens on hover: country, region, city, the
// network that announces it (ASN, organisation) and the coordinates of the country centre, plus a
// copy button. The card is teleported to the body and positioned fixed because the panel
// clips its own overflow. The lookup is lazy: it starts when the card is opened, so a
// table of hundreds of IPs does not ask for anything until one is looked at.
import type { GeoInfo } from "~/composables/useGeo";
import { useGeo } from "~/composables/useGeo";

const props = defineProps<{ ip: string }>();

const { t } = useI18n();
const { info, resolve } = useGeo();
const geo = computed<GeoInfo | undefined>(() => info(props.ip));

const anchor = ref<HTMLElement | null>(null);
const card = ref<HTMLElement | null>(null);
const open = ref(false);
const placed = ref(false);
const pos = ref({ top: "-9999px", left: "-9999px" });
let timer: ReturnType<typeof setTimeout> | undefined;

const GAP = 8;
const EDGE = 8;

async function place() {
  await nextTick();
  const box = anchor.value?.getBoundingClientRect();
  if (!box || !card.value) return;
  const width = card.value.offsetWidth;
  const height = card.value.offsetHeight;
  // To the right of the IP; flipped to its left when it would leave the viewport.
  let left = box.right + GAP;
  if (left + width > window.innerWidth - EDGE) left = box.left - width - GAP;
  left = Math.max(EDGE, Math.min(left, window.innerWidth - width - EDGE));
  let top = box.top + box.height / 2 - height / 2;
  top = Math.max(EDGE, Math.min(top, window.innerHeight - height - EDGE));
  pos.value = { top: `${Math.round(top)}px`, left: `${Math.round(left)}px` };
  placed.value = true;
}

function show() {
  keep();
  if (!open.value) {
    open.value = true;
    placed.value = false;
    void place();
  }
  // Lazy: the lookup only happens when somebody asks for it, so a table of hundreds of
  // banned IPs costs nothing until one is opened. It is cached per IP afterwards.
  void resolve(props.ip);
}

function keep() {
  if (timer) clearTimeout(timer);
}

// A short grace period: crossing the gap between the IP and the card must not close it.
function hide() {
  keep();
  timer = setTimeout(() => (open.value = false), 140);
}

function onScroll() {
  open.value = false;
}

function onResize() {
  void place();
}

function onKeydown(event: KeyboardEvent) {
  if (event.key === "Escape") open.value = false;
}

watch(open, (isOpen) => {
  if (!import.meta.client) return;
  if (isOpen) {
    window.addEventListener("scroll", onScroll, true);
    window.addEventListener("resize", onResize);
    window.addEventListener("keydown", onKeydown);
  } else {
    window.removeEventListener("scroll", onScroll, true);
    window.removeEventListener("resize", onResize);
    window.removeEventListener("keydown", onKeydown);
  }
});

onUnmounted(() => {
  keep();
  if (!import.meta.client) return;
  window.removeEventListener("scroll", onScroll, true);
  window.removeEventListener("resize", onResize);
  window.removeEventListener("keydown", onKeydown);
});

const rows = computed(() => {
  const g = geo.value;
  if (!g || g.lan) return [];
  return [
    { key: "region", label: t("ip.region"), value: g.region },
    { key: "city", label: t("ip.city"), value: g.city },
    { key: "continent", label: t("ip.continent"), value: g.continent },
    { key: "asn", label: t("ip.asn"), value: g.asn ? `AS${g.asn}` : "" },
    { key: "asnClass", label: t("ip.network"), value: g.asnClass === "hosting" ? t("ip.hosting") : "" },
    { key: "org", label: t("ip.org"), value: g.org },
    { key: "isp", label: t("ip.isp"), value: g.isp },
    { key: "domain", label: t("ip.domain"), value: g.domain },
    { key: "tz", label: t("ip.timezone"), value: g.tz },
    { key: "utc", label: t("ip.utc"), value: g.utc },
  ].filter((row) => row.value);
});

/// An entry the endpoint answered with nothing is final; one that was never answered is
/// still waiting for the lookup.
const settled = computed(() => Boolean(geo.value?.detail || geo.value?.at));

const copied = ref(false);

async function copy() {
  try {
    await navigator.clipboard.writeText(props.ip);
    copied.value = true;
    setTimeout(() => (copied.value = false), 1500);
  } catch {
    // clipboard denied: nothing to say, the IP is still on screen
  }
}
</script>

<template>
  <span
    ref="anchor"
    class="ip"
    :class="{ 'is-open': open }"
    tabindex="0"
    @mouseenter="show"
    @mouseleave="hide"
    @focusin="show"
    @focusout="hide"
  >
    <span v-if="geo?.flag" class="ip-flag">{{ geo.flag }}</span>
    <slot>{{ ip }}</slot>

    <Teleport to="body">
      <div
        v-if="open"
        ref="card"
        class="ip-card"
        :class="{ placed }"
        role="tooltip"
        :style="pos"
        @mouseenter="keep"
        @mouseleave="hide"
        @focusin="keep"
        @focusout="hide"
      >
        <div class="ip-card__head">
          <span class="ip-card__flag">{{ geo?.flag ?? "🌐" }}</span>
          <span class="ip-card__ip">{{ ip }}</span>
          <SButton
            class="ip-card__copy"
            size="sm"
            :icon="copied ? 'mdi-check' : 'mdi-content-copy'"
            :title="copied ? t('ip.copied') : t('ip.copy')"
            :aria-label="copied ? t('ip.copied') : t('ip.copy')"
            @click="copy"
          />
        </div>

        <template v-if="geo && !geo.lan">
          <p v-if="geo.country" class="ip-card__country">
            {{ geo.country }}
            <span v-if="geo.code" class="ip-card__code">{{ geo.code }}</span>
          </p>
          <dl v-if="rows.length" class="ip-card__rows">
            <div v-for="row in rows" :key="row.key" class="ip-card__row">
              <dt>{{ row.label }}</dt>
              <dd>{{ row.value }}</dd>
            </div>
          </dl>
          <p v-if="!rows.length" class="ip-card__note">
            {{ settled ? t("ip.unknown") : t("ip.loading") }}
          </p>
        </template>
        <p v-else-if="geo?.lan" class="ip-card__note">{{ t("ip.lan") }}</p>
        <p v-else class="ip-card__note">{{ t("ip.loading") }}</p>

        <div class="ip-card__foot">
          <NuxtLink
            class="ip-card__inspect"
            :to="{ path: '/ip-inspector', query: { ip } }"
            @click="open = false"
          >
            <span class="mdi mdi-radar" />
            <span>{{ t("ip.inspect") }}</span>
          </NuxtLink>
        </div>
      </div>
    </Teleport>
  </span>
</template>

<style scoped>
.ip {
  min-width: 0;
  /* A grid item is blockified and fills its track: the hover would work across the whole column.
     `justify-self: start` sizes it to the address, and `max-width` keeps the ellipsis when the
     address is longer than the track. */
  max-width: 100%;
  justify-self: start;
  border-radius: 4px;
  cursor: help;
  transition:
    background-color 120ms ease,
    color 120ms ease;
}
/* The address under the pointer (or the one the open card belongs to) is the highlighted one. */
.ip:hover,
.ip:focus-visible,
.ip.is-open {
  background: var(--s-bg-hover);
  box-shadow: 0 0 0 3px var(--s-bg-hover);
  color: var(--s-text);
  text-decoration: underline dotted;
  text-decoration-color: var(--s-accent);
  text-underline-offset: 3px;
}
.ip-flag {
  margin-right: 5px;
}
.ip-card {
  position: fixed;
  z-index: 9999;
  width: 290px;
  padding: 12px 14px;
  border: 1px solid var(--s-border);
  border-radius: 12px;
  background: var(--s-bg-surface);
  box-shadow: 0 12px 32px rgba(0, 0, 0, 0.28);
  font-size: 12px;
  visibility: hidden;
}
.ip-card.placed {
  visibility: visible;
}
.ip-card__head {
  display: flex;
  align-items: center;
  gap: 8px;
}
.ip-card__flag {
  font-size: 18px;
  line-height: 1;
}
.ip-card__ip {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 13px;
  font-weight: 600;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.ip-card__copy {
  margin-left: auto;
}
.ip-card__country {
  margin: 6px 0 0;
  font-size: 13px;
  font-weight: 600;
}
.ip-card__code {
  margin-left: 6px;
  font-size: 10px;
  font-weight: 500;
  letter-spacing: 0.06em;
  color: var(--s-text-muted);
}
.ip-card__rows {
  display: grid;
  grid-template-columns: auto minmax(0, 1fr);
  gap: 5px 12px;
  margin: 10px 0 0;
}
.ip-card__row {
  display: contents;
}
.ip-card__rows dt {
  color: var(--s-text-muted);
  white-space: nowrap;
}
.ip-card__rows dd {
  margin: 0;
  text-align: right;
  overflow-wrap: anywhere;
}
.ip-card__note {
  margin: 8px 0 0;
  color: var(--s-text-secondary);
}
.ip-card__foot {
  display: flex;
  justify-content: flex-end;
  margin-top: 10px;
  padding-top: 8px;
  border-top: 1px solid var(--s-border-light);
}
.ip-card__inspect {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  font-size: 11px;
  font-weight: 500;
  color: var(--s-accent);
  text-decoration: none;
}
.ip-card__inspect:hover {
  color: var(--s-accent-hover);
  text-decoration: underline;
}
.ip-card__inspect .mdi {
  font-size: 14px;
}
</style>
