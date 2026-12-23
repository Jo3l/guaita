<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
// Shared panel shell: navigation sidebar, topbar and content area.
import { APP_VERSION } from "~/utils/constants";
import { buildGlass } from "~/utils/hyalite";

const route = useRoute();
const { state, logout } = useAuth();
// One question per session: does the registry publish a newer image than this build?
useVersionCheck();

const collapsed = ref(false);
const contentEl = ref<HTMLElement | null>(null);
const mobileOpen = ref(false);
const coreUp = ref<boolean | null>(null);
const topbarEl = ref<HTMLElement | null>(null);
const glassHost = ref<SVGSVGElement | null>(null);

// The refraction is built from the bar's own size, so it is rebuilt when the layout changes
// (sidebar collapse, viewport). Debounced: the map has to be recomputed per pixel size.
const glass = { bevel: 48, thickness: 36, blur: 3, dispersion: 0.16, smooth: 0, light: -145 };
let glassTimer: ReturnType<typeof setTimeout> | undefined;
let glassObserver: ResizeObserver | undefined;

onMounted(() => {
  const el = topbarEl.value;
  const host = glassHost.value;
  if (!el || !host) return;
  buildGlass(el, host, glass);
  glassObserver = new ResizeObserver(() => {
    if (glassTimer) clearTimeout(glassTimer);
    glassTimer = setTimeout(() => buildGlass(el, host, glass), 120);
  });
  glassObserver.observe(el);
});

onBeforeUnmount(() => {
  glassObserver?.disconnect();
  if (glassTimer) clearTimeout(glassTimer);
});

type NavChild = { to: string; key: string; icon: string };
type NavItem = {
  to: string;
  key: string;
  icon: string;
  adminOnly?: boolean;
  devOnly?: boolean;
  children?: NavChild[];
};

const baseGroups: { key: string; items: NavItem[] }[] = [
  {
    key: "nav.groupPanel",
    items: [
      { to: "/", key: "nav.dashboard", icon: "mdi-view-dashboard-outline" },
      { to: "/networking", key: "nav.networking", icon: "mdi-lan" },
      { to: "/hosts", key: "nav.hosts", icon: "mdi-server-network" },
      { to: "/access", key: "nav.access", icon: "mdi-shield-account-outline" },
      { to: "/inspect", key: "nav.inspect", icon: "mdi-file-search-outline" },
      { to: "/ip-inspector", key: "nav.ipInspector", icon: "mdi-radar" },
      { to: "/streams", key: "nav.streams", icon: "mdi-transit-connection-variant" },
      { to: "/actions", key: "nav.actions", icon: "mdi-shield-bug-outline" },
      { to: "/firewall", key: "nav.firewall", icon: "mdi-wall-fire" },
    ],
  },
  {
    key: "nav.groupSystem",
    items: [
      { to: "/certificates", key: "nav.certificates", icon: "mdi-certificate-outline" },
      { to: "/activity", key: "nav.activity", icon: "mdi-history" },
      {
        to: "/monitoring",
        key: "nav.monitoring",
        icon: "mdi-chart-timeline-variant",
        children: [
          { to: "/monitoring/map", key: "nav.monitorMap", icon: "mdi-map-outline" },
          { to: "/monitoring/analytics", key: "nav.monitorAnalytics", icon: "mdi-chart-areaspline" },
          {
            to: "/monitoring/traffic-flow",
            key: "nav.monitorTrafficFlow",
            icon: "mdi-transit-connection-variant",
          },
        ],
      },
      { to: "/access-logs", key: "nav.accessLogs", icon: "mdi-format-list-text" },
      { to: "/error-logs", key: "nav.errorLogs", icon: "mdi-alert-octagon-outline" },
      { to: "/users", key: "nav.users", icon: "mdi-account-multiple-outline", adminOnly: true },
      { to: "/settings", key: "nav.settings", icon: "mdi-cog-outline" },
      // Development aid: the route only exists while `nuxt dev` runs.
      { to: "/components", key: "nav.components", icon: "mdi-palette-outline", devOnly: true },
    ],
  },
];

// Viewers do not see account management (the API rejects it anyway) and the UI kit only
// exists in development, where the route is registered.
const groups = computed(() =>
  baseGroups.map((group) => ({
    ...group,
    items: group.items.filter(
      (item) => (!item.adminOnly || state.value.role === "admin") && (!item.devOnly || import.meta.dev),
    ),
  })),
);

// The content area is the only scroller, so the router's window scroll restore never fires
// inside it: without this a new page would open at the previous page's offset.
watch(
  () => route.fullPath,
  () => contentEl.value?.scrollTo({ top: 0 }),
);

function isChildActive(item: NavItem) {
  return item.children?.some((child) => isActive(child.to)) ?? false;
}

const currentGroup = computed(
  () =>
    groups.value.find(
      (g) => g.items.some((item) => isChildActive(item) || isActive(item.to)),
    ) ?? groups.value[0],
);
const current = computed(() => {
  for (const group of groups.value) {
    for (const item of group.items) {
      const child = item.children?.find((entry) => isActive(entry.to));
      if (child) return child;
      if (isActive(item.to)) return item;
    }
  }
  return currentGroup.value?.items[0];
});

const initials = computed(() => {
  const email = state.value.email ?? "";
  return email ? email.slice(0, 2).toUpperCase() : "G";
});

function isActive(path: string) {
  if (path === "/") return route.path === "/" || route.path === "";
  if (path === "/monitoring/analytics")
    return route.path === "/monitoring" || route.path === "/monitoring/analytics";
  return route.path === path || route.path.startsWith(`${path}/`);
}

function toggleSidebar() {
  if (window.matchMedia("(max-width: 900px)").matches) {
    mobileOpen.value = !mobileOpen.value;
    return;
  }
  collapsed.value = !collapsed.value;
  localStorage.setItem("guaita-sidebar", collapsed.value ? "1" : "0");
}

function closeMobile() {
  mobileOpen.value = false;
}

async function signOut() {
  await logout();
  await navigateTo("/");
}

async function pingCore() {
  try {
    const res = await apiFetch("/admin/api/health", { headers: { accept: "application/json" } });
    coreUp.value = res.ok;
  } catch {
    coreUp.value = false;
  }
}

let timer: ReturnType<typeof setInterval> | null = null;

onMounted(() => {
  collapsed.value = localStorage.getItem("guaita-sidebar") === "1";
  void pingCore();
  timer = setInterval(() => void pingCore(), 30_000);
  window.addEventListener("keydown", onKey);
});

onBeforeUnmount(() => {
  if (timer) clearInterval(timer);
  window.removeEventListener("keydown", onKey);
});

function onKey(event: KeyboardEvent) {
  if (event.key === "Escape") closeMobile();
}

watch(() => route.path, closeMobile);
</script>

<template>
  <div class="app" :class="{ 'is-collapsed': collapsed, 'is-mobile-open': mobileOpen }">
    <div class="scrim" @click="closeMobile" />

    <aside class="sidebar">
      <div class="brand">
        <GuaitaLogo class="brand-logo" />
        <span class="brand-version">v{{ APP_VERSION }}</span>
        <GuaitaLogo compact class="brand-mark" />
        <button type="button" class="brand-close" :title="$t('common.close')" @click="closeMobile">
          <span class="mdi mdi-close" />
        </button>
      </div>

      <nav class="nav">
        <div v-for="group in groups" :key="group.key" class="nav-group">
          <p class="nav-label">{{ $t(group.key) }}</p>
          <template v-for="item in group.items" :key="item.to">
            <NuxtLink
              :to="item.to"
              class="nav-item"
              :class="{ 'is-active': isActive(item.to) && !isChildActive(item) }"
              :title="$t(item.key)"
            >
              <span class="nav-icon mdi" :class="item.icon" />
              <span class="nav-text">{{ $t(item.key) }}</span>
            </NuxtLink>
            <NuxtLink
              v-for="child in item.children ?? []"
              :key="child.to"
              :to="child.to"
              class="nav-item nav-item--child"
              :class="{ 'is-active': isActive(child.to) }"
              :title="$t(child.key)"
            >
              <span class="nav-icon mdi" :class="child.icon" />
              <span class="nav-text">{{ $t(child.key) }}</span>
            </NuxtLink>
          </template>
        </div>
      </nav>

      <div class="sidebar-foot">
        <button
          type="button"
          class="account"
          :disabled="state.dev"
          :title="state.dev ? undefined : $t('app.signOut')"
          @click="signOut"
        >
          <span class="avatar">{{ initials }}</span>
          <span class="account-text">
            <strong>{{ state.email ?? "—" }}</strong>
            <small>{{
              state.role === "viewer"
                ? $t("app.viewer")
                : state.role === "operator"
                  ? $t("app.operator")
                  : $t("app.admin")
            }}</small>
          </span>
          <span v-if="!state.dev" class="account-out mdi mdi-logout" />
        </button>
      </div>
    </aside>

    <div class="main">
      <!-- The refraction filter is built at mount from the bar's exact size (utils/hyalite.ts). -->
      <svg ref="glassHost" class="glass-defs" width="0" height="0" aria-hidden="true" focusable="false" />

      <header ref="topbarEl" class="topbar">
        <button type="button" class="icon-btn" :title="collapsed ? $t('app.expand') : $t('app.collapse')" @click="toggleSidebar">
          <span class="mdi mdi-dock-left" />
        </button>
        <div class="crumb">
          <span class="crumb-root">{{ currentGroup ? $t(currentGroup.key) : "" }}</span>
          <span class="mdi mdi-chevron-right crumb-sep" />
          <strong>{{ current ? $t(current.key) : "" }}</strong>
        </div>
        <div class="topbar-actions">
          <DiskUsageChip />
          <span class="core-chip" :class="{ up: coreUp === true, down: coreUp === false }">
            <span class="dot" />
            {{ coreUp === false ? $t("app.coreDown") : $t("app.coreOk") }}
          </span>
          <NuxtLink to="/settings" class="icon-btn" :title="$t('app.openSettings')">
            <span class="mdi mdi-cog-outline" />
          </NuxtLink>
        </div>
      </header>

      <main ref="contentEl" class="content">
        <div class="page-content">
          <slot />
        </div>
      </main>
    </div>
  </div>
</template>

<style scoped>
/* Shell adapted from RustGrid: floating rounded sidebar, 52px topbar,
   13px Inter, content capped at 1280px. Existing themes keep working
   through the --s-* tokens. */
.app {
  --sidebar-w: 268px;
  --sidebar-w-collapsed: 72px;
  min-height: 100vh;
  /* No background here: the ambient layer in app.vue paints the theme colour, its gradient
     and the grain; an opaque block on top of it would hide all three. */
  background: transparent;
}

/* ── Sidebar ───────────────────────────────────────────── */
.sidebar {
  position: fixed;
  inset: 8px auto 8px 8px;
  z-index: 40;
  width: 252px;
  display: flex;
  flex-direction: column;
  background: var(--s-bg-sidebar);
  border: 1px solid color-mix(in srgb, var(--s-border) 55%, transparent);
  border-radius: 12px;
  padding: 10px 8px 8px;
  overflow: hidden;
  transition:
    width 0.2s cubic-bezier(0.23, 1, 0.32, 1),
    transform 0.2s cubic-bezier(0.23, 1, 0.32, 1);
}
.brand {
  display: flex;
  align-items: center;
  gap: 8px;
  height: 44px;
  padding: 0 6px;
  flex: 0 0 auto;
  overflow: hidden;
}
.brand-logo {
  display: block;
  height: 34px;
  width: auto;
}
.brand-version {
  padding: 1px 5px;
  border: 1px solid var(--s-border);
  border-radius: 999px;
  color: var(--s-text-muted);
  font-size: 10px;
  font-weight: 500;
  font-variant-numeric: tabular-nums;
  line-height: 1.5;
  white-space: nowrap;
}
.brand-mark {
  display: none;
  width: 34px;
  height: 34px;
  flex: 0 0 auto;
  color: var(--s-text);
}
.brand-close {
  display: none;
  margin-left: auto;
  width: 28px;
  height: 28px;
  border: 0;
  border-radius: 8px;
  background: transparent;
  color: var(--s-text-secondary);
  cursor: pointer;
  font-size: 16px;
}

.nav { flex: 1 1 auto; overflow-y: auto; padding: 8px 0 0; scrollbar-width: thin; }
.nav-group + .nav-group { margin-top: 14px; }
.nav-label {
  margin: 0 0 3px;
  padding: 0 10px;
  font-size: 10px;
  font-weight: 500;
  letter-spacing: 0.1em;
  text-transform: uppercase;
  color: var(--s-sidebar-section-text, var(--s-text-muted));
  white-space: nowrap;
}
.nav-item {
  position: relative;
  display: flex;
  align-items: center;
  gap: 9px;
  height: 28px;
  padding: 0 10px;
  margin-bottom: 2px;
  border-radius: 999px;
  color: var(--s-sidebar-text, var(--s-text-secondary));
  font-size: 13px;
  white-space: nowrap;
  transition: background 0.15s, color 0.15s;
}
.nav-item:hover { background: var(--s-bg-hover); color: var(--s-sidebar-text-hover, var(--s-text)); }
.nav-item.is-active {
  background: var(--s-sidebar-active-bg, var(--s-accent-subtle));
  color: var(--s-sidebar-active-text, var(--s-accent));
  font-weight: 500;
}
.nav-item.is-active::before { display: none; }
.nav-icon { font-size: 16px; width: 18px; text-align: center; flex: 0 0 auto; }
.nav-text { overflow: hidden; text-overflow: ellipsis; }
.nav-item--child { height: 25px; padding-left: 28px; font-size: 12px; }
.nav-item--child .nav-icon { font-size: 14px; width: 16px; }

.sidebar-foot {
  flex: 0 0 auto;
  padding: 8px 0 0;
}
.account {
  display: flex;
  align-items: center;
  gap: 8px;
  width: 100%;
  padding: 6px;
  border: 0;
  border-radius: 10px;
  background: var(--s-bg-hover);
  color: inherit;
  font: inherit;
  text-align: left;
  overflow: hidden;
  cursor: pointer;
  transition: color 0.15s;
}
.account:disabled { cursor: default; }
.account:not(:disabled):hover { color: var(--s-text); }
.account:focus-visible { outline: 2px solid var(--s-accent); outline-offset: 1px; }
.account-out { flex: 0 0 auto; font-size: 15px; color: var(--s-text-muted); transition: color 0.15s; }
.account:not(:disabled):hover .account-out { color: var(--s-text); }
.avatar {
  display: grid;
  place-items: center;
  width: 26px;
  height: 26px;
  flex: 0 0 auto;
  border-radius: 999px;
  background: var(--s-bg-surface-alt);
  color: var(--s-text);
  font-size: 10px;
  font-weight: 600;
}
.account-text { display: grid; gap: 0; min-width: 0; flex: 1 1 auto; }
.account-text strong { font-size: 11px; font-weight: 500; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.account-text small { font-size: 9.5px; color: var(--s-text-muted); text-transform: uppercase; letter-spacing: 0.06em; }

/* ── Main ──────────────────────────────────────────────── */
.main {
  margin-left: var(--sidebar-w);
  /* The shell is exactly one viewport tall and the content area is the only scroller: laid
     out this way the topbar is painted once and never moves. With `min-height` the whole
     page scrolled and the sticky bar slid 8 px up to reach its offset. The bar floats over
     the scroller (absolute) so the content passes underneath and the glass has a backdrop;
     `.content` carries the height as padding so nothing is hidden at rest. */
  position: relative;
  height: 100dvh;
  /* `hidden` is a clip at the box edge, and the bar's 16 px shadow fell exactly on it: a
     straight cut in the 8 px gap. `clip` with a margin keeps the shell closed while the
     shadow paints into the gap. */
  overflow: clip;
  overflow-clip-margin: 24px;
  display: flex;
  flex-direction: column;
  transition: margin-left 0.2s cubic-bezier(0.23, 1, 0.32, 1);
}
.topbar {
  /* Floating glass: the content scrolls under it (see `.main`), so the bar is translucent
     and blurs what passes behind it. Browsers without `backdrop-filter` keep the old
     opaque surface; the media query below is the fallback, not a second design. */
  position: absolute;
  top: 8px;
  left: 0;
  right: 8px;
  z-index: 30;
  display: flex;
  align-items: center;
  gap: 8px;
  height: 52px;
  margin: 0;
  padding: 0 14px;
  border: 1px solid transparent;
  border-radius: 12px;
  /* The pen's recipe: a nearly clear pane, the blur and the displacement do the glass, and
     the stack of inset highlights draws the rim (white above, shade below). The reflex
     tokens are per theme: on the dark ones the white edge drops to 0.3 and the shade rises
     to 2, or the rim glares. */
  background: color-mix(in srgb, var(--s-text) 18%, transparent);
  -webkit-backdrop-filter: blur(3px);
  backdrop-filter: blur(3px);
  /* The filter is built at mount with the bar's own size (utils/hyalite.ts): the frost is its
     feGaussianBlur, so it survives the displacement — a `blur()` in this chain would be dropped.
     Engines without SVG backdrop filters keep the plain blur of the two lines above. */
  backdrop-filter: var(--guaita-glass, blur(3px));
  box-shadow:
    inset 0 0 0 1px color-mix(in srgb, #fff calc(var(--s-glass-reflex-light) * 10%), transparent),
    inset 1.8px 3px 0 -2px color-mix(in srgb, #fff calc(var(--s-glass-reflex-light) * 90%), transparent),
    inset -2px -2px 0 -2px color-mix(in srgb, #fff calc(var(--s-glass-reflex-light) * 80%), transparent),
    inset -3px -8px 1px -6px color-mix(in srgb, #fff calc(var(--s-glass-reflex-light) * 60%), transparent),
    inset -0.3px -1px 4px 0 color-mix(in srgb, #000 calc(var(--s-glass-reflex-dark) * 12%), transparent),
    inset -1.5px 2.5px 0 -2px color-mix(in srgb, #000 calc(var(--s-glass-reflex-dark) * 20%), transparent),
    inset 0 3px 4px -2px color-mix(in srgb, #000 calc(var(--s-glass-reflex-dark) * 20%), transparent),
    inset 2px -6.5px 1px -4px color-mix(in srgb, #000 calc(var(--s-glass-reflex-dark) * 10%), transparent),
    0 1px 5px 0 color-mix(in srgb, #000 calc(var(--s-glass-reflex-dark) * 10%), transparent),
    0 6px 16px 0 color-mix(in srgb, #000 calc(var(--s-glass-reflex-dark) * 8%), transparent);
}
.glass-defs {
  position: absolute;
  width: 0;
  height: 0;
  overflow: hidden;
}
@supports not ((backdrop-filter: blur(1px)) or (-webkit-backdrop-filter: blur(1px))) {
  .topbar { background: var(--s-bg-topbar); }
}
.crumb {
  display: flex;
  align-items: center;
  gap: 4px;
  font-size: 12px;
  color: var(--s-text-muted);
  min-width: 0;
}
.crumb-root { color: var(--s-text-muted); }
.crumb-sep { font-size: 13px; color: var(--s-text-muted); }
.crumb strong { color: var(--s-text); font-weight: 500; }
.topbar-actions { margin-left: auto; display: flex; align-items: center; gap: 6px; }

.icon-btn {
  display: grid;
  place-items: center;
  width: 30px;
  height: 30px;
  border: 0;
  border-radius: 8px;
  background: transparent;
  color: var(--s-text-secondary);
  cursor: pointer;
  font-size: 17px;
  transition: color 0.15s, background 0.15s;
}
.icon-btn:hover { color: var(--s-text); background: var(--s-bg-hover); }
.icon-btn.ghost { width: 26px; height: 26px; }

.core-chip {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 26px;
  padding: 0 9px;
  border-radius: 999px;
  border: 1px solid var(--s-border);
  background: var(--s-bg-surface);
  font-size: 11px;
  color: var(--s-text-secondary);
  white-space: nowrap;
}
.core-chip .dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--s-text-muted);
}
.core-chip.up { color: var(--s-text-secondary); }
.core-chip.up .dot { background: var(--s-success); }
.core-chip.down { color: var(--s-danger); border-color: color-mix(in srgb, var(--s-danger) 35%, var(--s-border)); }
.core-chip.down .dot { background: var(--s-danger); }

.content {
  flex: 1 1 auto;
  /* Without `min-height: 0` a flex child refuses to shrink below its content and the
     scrollbar would appear on the window instead. */
  min-height: 0;
  overflow-y: auto;
  overscroll-behavior: contain;
  /* The floating topbar's band (8 top + 52 + 8): at rest the page starts below it, and
     scrolled content slides under the glass. */
  padding-top: 68px;
  /* The 8 px gap above the bar would show the content scrolling through it; the mask cuts
     it at the bar's top edge, without painting a fake strip over the ambient. */
  -webkit-mask-image: linear-gradient(to bottom, transparent 0 7px, #000 9px);
  mask-image: linear-gradient(to bottom, transparent 0 7px, #000 9px);
}
.page-content {
  width: 100%;
  padding: 20px 8px 40px;
}

/* ── Collapsed (desktop only) ──────────────────────────── */
@media (min-width: 901px) {
  .is-collapsed .sidebar { width: 56px; padding: 10px 0 8px; }
  .is-collapsed .main { margin-left: var(--sidebar-w-collapsed); }
  .is-collapsed .brand { justify-content: center; padding: 0; }
  .is-collapsed .brand-logo,
  .is-collapsed .brand-version { display: none; }
  .is-collapsed .brand-mark { display: block; }
  .is-collapsed .nav { padding-top: 12px; }
  .is-collapsed .nav-label,
  .is-collapsed .nav-text,
  .is-collapsed .account-text,
  .is-collapsed .nav-item--child { display: none; }
  .is-collapsed .nav-item {
    width: 36px;
    height: 36px;
    margin: 0 auto 2px;
    padding: 0;
    justify-content: center;
    border-radius: 8px;
  }
  .is-collapsed .nav-item.is-active::before { display: none; }
  .is-collapsed .account {
    width: 36px;
    height: 36px;
    margin: 0 auto;
    padding: 0;
    justify-content: center;
    background: transparent;
  }
  .is-collapsed .account .avatar { display: none; }
  .is-collapsed .account .account-out { font-size: 17px; }
}

/* ── Mobile ────────────────────────────────────────────── */
.scrim { display: none; }
@media (max-width: 900px) {
  .sidebar { transform: translateX(calc(-100% - 12px)); width: 252px; }
  .main { margin-left: 0; }
  .is-mobile-open .sidebar { transform: translateX(0); }
  .scrim {
    display: block;
    position: fixed;
    inset: 0;
    z-index: 35;
    background: var(--s-bg-overlay);
    opacity: 0;
    pointer-events: none;
    transition: opacity 0.18s;
  }
  .is-mobile-open .scrim { opacity: 1; pointer-events: auto; }
  .brand-close { display: grid; place-items: center; }
  .topbar { left: 8px; }
  .page-content { padding: 16px 8px 32px; }
  .crumb-root, .crumb-sep { display: none; }
  .core-chip { display: none; }
}
</style>
