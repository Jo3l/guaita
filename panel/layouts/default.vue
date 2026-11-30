<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
// Shared panel shell: navigation sidebar, topbar and content area.
import logo from "~/assets/guaita-logo.png";
import { APP_VERSION } from "~/utils/constants";

const route = useRoute();
const { state, logout } = useAuth();

const collapsed = ref(false);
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
        <img class="brand-logo" :src="logo" alt="Guaita" />
        <span class="brand-version">v{{ APP_VERSION }}</span>
        <span class="brand-mark">G</span>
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
        <div class="account">
          <span class="avatar">{{ initials }}</span>
          <span class="account-text">
            <strong>{{ state.email ?? "—" }}</strong>
            <small>{{ state.role === "viewer" ? $t("app.viewer") : $t("app.admin") }}</small>
          </span>
          <button type="button" class="icon-btn ghost" :title="$t('app.signOut')" @click="signOut">
            <span class="mdi mdi-logout" />
          </button>
        </div>
      </div>
    </aside>

    <div class="main">
      <header class="topbar">
        <button type="button" class="icon-btn" :title="collapsed ? $t('app.expand') : $t('app.collapse')" @click="toggleSidebar">
          <span class="mdi mdi-menu" />
        </button>
        <div class="crumb">
          <span class="crumb-root">{{ currentGroup ? $t(currentGroup.key) : "" }}</span>
          <span class="mdi mdi-chevron-right crumb-sep" />
          <strong>{{ current ? $t(current.key) : "" }}</strong>
        </div>
        <div class="topbar-actions">
          <span class="core-chip" :class="{ up: coreUp === true, down: coreUp === false }">
            <span class="dot" />
            {{ coreUp === false ? $t("app.coreDown") : $t("app.coreOk") }}
          </span>
          <NuxtLink to="/settings" class="icon-btn" :title="$t('app.openSettings')">
            <span class="mdi mdi-cog-outline" />
          </NuxtLink>
          <span class="avatar small">{{ initials }}</span>
        </div>
      </header>

      <main class="content">
        <div class="page-content">
          <slot />
        </div>
      </main>
    </div>
  </div>
</template>

<style scoped>
.app {
  --sidebar-w: 248px;
  --sidebar-w-collapsed: 76px;
  min-height: 100vh;
  background: var(--s-bg);
}

/* ── Sidebar ───────────────────────────────────────────── */
.sidebar {
  position: fixed;
  inset: 0 auto 0 0;
  z-index: 40;
  width: var(--sidebar-w);
  display: flex;
  flex-direction: column;
  background: var(--s-bg-sidebar, var(--s-bg-surface));
  border-right: 1px solid var(--s-sidebar-border, var(--s-border));
  transition: width 0.18s ease, transform 0.18s ease;
}
.brand {
  display: flex;
  align-items: center;
  gap: 10px;
  height: 64px;
  padding: 0 16px;
  border-bottom: 1px solid var(--s-sidebar-border, var(--s-border));
  flex: 0 0 auto;
  overflow: hidden;
}
.brand-logo {
  display: block;
  height: 36px;
  width: auto;
  border-radius: 7px;
  filter: var(--logo-filter, none);
  transition: filter 0.3s;
}
.brand-version {
  padding: 2px 6px;
  border: 1px solid var(--s-sidebar-border, var(--s-border));
  border-radius: 999px;
  color: var(--s-text-muted);
  font-size: 11px;
  font-weight: 600;
  font-variant-numeric: tabular-nums;
  line-height: 1.2;
  white-space: nowrap;
}
.brand-mark {
  display: none;
  place-items: center;
  width: 34px;
  height: 34px;
  flex: 0 0 auto;
  border-radius: 10px;
  background: linear-gradient(135deg, var(--s-accent), var(--s-accent-hover));
  color: var(--s-text-inverse);
  font-weight: 800;
  font-size: 16px;
  box-shadow: var(--s-glow);
}

.nav { flex: 1 1 auto; overflow-y: auto; padding: 14px 12px; }
.nav-group + .nav-group { margin-top: 18px; }
.nav-label {
  margin: 0 0 6px;
  padding: 0 10px;
  font-size: 10px;
  font-weight: 700;
  letter-spacing: 0.12em;
  text-transform: uppercase;
  color: var(--s-sidebar-section-text, var(--s-text-muted));
  white-space: nowrap;
}
.nav-item {
  position: relative;
  display: flex;
  align-items: center;
  gap: 10px;
  height: 38px;
  padding: 0 10px;
  margin-bottom: 2px;
  border-radius: 8px;
  color: var(--s-sidebar-text, var(--s-text-secondary));
  font-size: 13.5px;
  white-space: nowrap;
  transition: background 0.15s, color 0.15s;
}
.nav-item:hover { background: var(--s-bg-hover); color: var(--s-text); }
.nav-item.is-active {
  background: var(--s-accent-subtle);
  color: var(--s-accent);
  font-weight: 600;
}
.nav-item.is-active::before {
  content: "";
  position: absolute;
  left: -12px;
  top: 9px;
  bottom: 9px;
  width: 3px;
  border-radius: 0 3px 3px 0;
  background: var(--s-accent);
  box-shadow: var(--s-glow);
}
.nav-icon { font-size: 18px; width: 20px; text-align: center; flex: 0 0 auto; }
.nav-text { overflow: hidden; text-overflow: ellipsis; }

.sidebar-foot {
  flex: 0 0 auto;
  padding: 12px;
  border-top: 1px solid var(--s-sidebar-border, var(--s-border));
}
.account {
  display: flex;
  align-items: center;
  gap: 9px;
  padding: 7px 8px;
  border-radius: 10px;
  background: var(--s-bg-surface-alt);
  overflow: hidden;
}
.avatar {
  display: grid;
  place-items: center;
  width: 32px;
  height: 32px;
  flex: 0 0 auto;
  border-radius: 999px;
  background: var(--s-accent-subtle);
  color: var(--s-accent);
  font-size: 11px;
  font-weight: 700;
}
.avatar.small { width: 30px; height: 30px; }
.account-text { display: grid; gap: 1px; min-width: 0; flex: 1 1 auto; }
.account-text strong { font-size: 12px; font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.account-text small { font-size: 10px; color: var(--s-text-muted); text-transform: uppercase; letter-spacing: 0.08em; }

/* ── Main ──────────────────────────────────────────────── */
.main {
  margin-left: var(--sidebar-w);
  min-height: 100vh;
  display: flex;
  flex-direction: column;
  transition: margin-left 0.18s ease;
}
.topbar {
  position: sticky;
  top: 0;
  z-index: 30;
  display: flex;
  align-items: center;
  gap: 12px;
  height: 60px;
  padding: 0 20px;
  background: color-mix(in srgb, var(--s-bg) 88%, transparent);
  backdrop-filter: blur(10px);
  border-bottom: 1px solid var(--s-border);
}
.crumb {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 13px;
  color: var(--s-text-secondary);
  min-width: 0;
}
.crumb-root { color: var(--s-text-muted); }
.crumb-sep { font-size: 14px; color: var(--s-text-muted); }
.crumb strong { color: var(--s-text); font-weight: 600; }
.topbar-actions { margin-left: auto; display: flex; align-items: center; gap: 8px; }

.icon-btn {
  display: grid;
  place-items: center;
  width: 34px;
  height: 34px;
  border: 1px solid var(--s-border);
  border-radius: 9px;
  background: var(--s-bg-surface);
  color: var(--s-text-secondary);
  cursor: pointer;
  font-size: 17px;
  transition: color 0.15s, border-color 0.15s, background 0.15s;
}
.icon-btn:hover { color: var(--s-accent); border-color: var(--s-border-focus); }
.icon-btn.ghost { border-color: transparent; background: transparent; width: 30px; height: 30px; }

.core-chip {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 4px 10px;
  border-radius: 999px;
  border: 1px solid var(--s-border);
  background: var(--s-bg-surface);
  font-size: 11px;
  color: var(--s-text-secondary);
  white-space: nowrap;
}
.core-chip .dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--s-text-muted);
}
.core-chip.up { color: var(--s-success); border-color: color-mix(in srgb, var(--s-success) 35%, var(--s-border)); }
.core-chip.up .dot { background: var(--s-success); box-shadow: 0 0 8px var(--s-success); }
.core-chip.down { color: var(--s-danger); border-color: color-mix(in srgb, var(--s-danger) 35%, var(--s-border)); }
.core-chip.down .dot { background: var(--s-danger); box-shadow: 0 0 8px var(--s-danger); }

.content { flex: 1 1 auto; }
/* Fluid like Zenith: the content fills the whole width of the main area,
   with no centred container leaving gaps on large monitors. */
.page-content {
  width: 100%;
  max-width: none;
  margin: 0;
  padding: 24px;
}

/* ── Collapsed (desktop only) ──────────────────────────── */
@media (min-width: 901px) {
  .is-collapsed .sidebar { width: var(--sidebar-w-collapsed); }
  .is-collapsed .main { margin-left: var(--sidebar-w-collapsed); }
  .is-collapsed .brand { justify-content: center; padding: 0 10px; }
  .is-collapsed .brand-logo,
  .is-collapsed .brand-version { display: none; }
  .is-collapsed .brand-mark { display: grid; }
  .is-collapsed .nav-label,
  .is-collapsed .nav-text,
  .is-collapsed .account-text { display: none; }
  .is-collapsed .nav-item { justify-content: center; padding: 0; }
  .is-collapsed .nav-item.is-active::before { left: -12px; }
  .is-collapsed .account { justify-content: center; background: transparent; padding: 0; gap: 4px; }
}

/* ── Mobile ────────────────────────────────────────────── */
.scrim { display: none; }
@media (max-width: 900px) {
  .sidebar { transform: translateX(-100%); width: var(--sidebar-w); }
  .main { margin-left: 0; }
  .is-mobile-open .sidebar { transform: translateX(0); }
  .scrim {
    display: block;
    position: fixed;
    inset: 0;
    z-index: 35;
    background: rgb(0 0 0 / 55%);
    opacity: 0;
    pointer-events: none;
    transition: opacity 0.18s;
  }
  .is-mobile-open .scrim { opacity: 1; pointer-events: auto; }
  .page-content { padding: 18px 16px 48px; }
  .crumb-root, .crumb-sep { display: none; }
  .core-chip { display: none; }
}
</style>
