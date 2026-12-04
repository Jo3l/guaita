<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
// Shared panel shell: navigation sidebar, topbar and content area.
import { APP_VERSION } from "~/utils/constants";

const route = useRoute();
const { state, logout } = useAuth();

const collapsed = ref(false);
const contentEl = ref<HTMLElement | null>(null);
const mobileOpen = ref(false);
const coreUp = ref<boolean | null>(null);

const baseGroups = [
  {
    key: "nav.groupPanel",
    items: [
      { to: "/", key: "nav.dashboard", icon: "mdi-view-dashboard-outline" },
      { to: "/networking", key: "nav.networking", icon: "mdi-lan" },
      { to: "/hosts", key: "nav.hosts", icon: "mdi-server-network" },
      { to: "/access", key: "nav.access", icon: "mdi-shield-account-outline" },
      { to: "/flows", key: "nav.flows", icon: "mdi-swap-horizontal" },
      { to: "/streams", key: "nav.streams", icon: "mdi-transit-connection-variant" },
      { to: "/actions", key: "nav.actions", icon: "mdi-shield-bug-outline" },
      { to: "/blocked", key: "nav.blocked", icon: "mdi-account-cancel-outline" },
    ],
  },
  {
    key: "nav.groupSystem",
    items: [
      { to: "/certificates", key: "nav.certificates", icon: "mdi-certificate-outline" },
      { to: "/activity", key: "nav.activity", icon: "mdi-history" },
      { to: "/logs", key: "nav.logs", icon: "mdi-text-box-search-outline" },
      { to: "/monitoring", key: "nav.monitoring", icon: "mdi-chart-timeline-variant" },
      { to: "/users", key: "nav.users", icon: "mdi-account-multiple-outline", adminOnly: true },
      { to: "/settings", key: "nav.settings", icon: "mdi-cog-outline" },
      { to: "/components", key: "nav.components", icon: "mdi-palette-outline" },
    ],
  },
];

// Viewers do not see account management; the API rejects it anyway.
const groups = computed(() =>
  baseGroups.map((group) => ({
    ...group,
    items: group.items.filter((item) => !item.adminOnly || state.value.role === "admin"),
  })),
);

// The content area is the only scroller, so the router's window scroll restore never fires
// inside it: without this a new page would open at the previous page's offset.
watch(
  () => route.fullPath,
  () => contentEl.value?.scrollTo({ top: 0 }),
);

const currentGroup = computed(
  () => groups.value.find((g) => g.items.some((item) => isActive(item.to))) ?? groups.value[0],
);
const current = computed(
  () => currentGroup.value?.items.find((item) => isActive(item.to)) ?? currentGroup.value?.items[0],
);

const initials = computed(() => {
  const email = state.value.email ?? "";
  return email ? email.slice(0, 2).toUpperCase() : "G";
});

function isActive(path: string) {
  if (path === "/") return route.path === "/" || route.path === "";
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
          <NuxtLink
            v-for="item in group.items"
            :key="item.to"
            :to="item.to"
            class="nav-item"
            :class="{ 'is-active': isActive(item.to) }"
            :title="$t(item.key)"
          >
            <span class="nav-icon mdi" :class="item.icon" />
            <span class="nav-text">{{ $t(item.key) }}</span>
          </NuxtLink>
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
            <small>{{ state.role === "viewer" ? $t("app.viewer") : $t("app.admin") }}</small>
          </span>
          <span v-if="!state.dev" class="account-out mdi mdi-logout" />
        </button>
      </div>
    </aside>

    <div class="main">
      <header class="topbar">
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
     page scrolled and the sticky bar slid 8 px up to reach its offset. */
  height: 100dvh;
  overflow: hidden;
  display: flex;
  flex-direction: column;
  transition: margin-left 0.2s cubic-bezier(0.23, 1, 0.32, 1);
}
.topbar {
  position: relative;
  flex: 0 0 auto;
  z-index: 30;
  display: flex;
  align-items: center;
  gap: 8px;
  height: 52px;
  /* Same inset and radius as the sidebar; the body keeps painting the ambient behind it. */
  margin: 8px 8px 0 0;
  padding: 0 14px;
  border: 1px solid color-mix(in srgb, var(--s-border) 55%, transparent);
  border-radius: 12px;
  background: var(--s-bg-topbar);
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
  .is-collapsed .account-text { display: none; }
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
  .topbar { margin: 8px 8px 0; }
  .page-content { padding: 16px 8px 32px; }
  .crumb-root, .crumb-sep { display: none; }
  .core-chip { display: none; }
}
</style>
