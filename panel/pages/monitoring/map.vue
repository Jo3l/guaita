<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
// Monitoring → Map: interactive world view of located traffic over a range, with markers or a
// heatmap, filters, location details, top IPs and an optional live mode (feed, the server
// beacon and animated routes). On a phone it fills the screen with edge actions, a bottom
// detail sheet and drawers for the controls and the live feed.
import type { MapResponse, RequestsPage, TrafficRequest } from "~/types/monitoring";
import type { MapLocation, MapLocationIp, MapPulse, MapView } from "~/types/map";
import { useGeo, isPrivateIp, flagFromCode } from "~/composables/useGeo";
import { useNetwork } from "~/composables/useNetwork";
import { countryName, isIpAddress } from "~/utils/monitoring";

definePageMeta({ alias: ["/monitoring/map"] });

const { t, locale } = useI18n();
const { info, resolve } = useGeo();
const { state: network, load: loadNetwork } = useNetwork();

type PrefKey = "layer" | "live" | "routeEffects" | "serverMarkers" | "liveRail" | "controls";
const PREF_KEYS: Record<PrefKey, string> = {
  layer: "guaita-map-layer",
  live: "guaita-map-live",
  routeEffects: "guaita-map-route-effects",
  serverMarkers: "guaita-map-server-markers",
  liveRail: "guaita-map-live-rail",
  controls: "guaita-map-controls",
};

function readPrefBoolean(key: PrefKey, fallback: boolean): boolean {
  if (!import.meta.client) return fallback;
  try {
    const raw = localStorage.getItem(PREF_KEYS[key]);
    if (raw === null) return fallback;
    return raw === "1" || raw === "true";
  } catch {
    return fallback;
  }
}

const layer = ref<"markers" | "heatmap">(
  (import.meta.client && localStorage.getItem(PREF_KEYS.layer) === "heatmap"
    ? "heatmap"
    : "markers") as "markers" | "heatmap",
);
const live = ref(readPrefBoolean("live", false));
const routeEffects = ref(readPrefBoolean("routeEffects", true));
const serverMarkers = ref(readPrefBoolean("serverMarkers", true));
const liveRail = ref(readPrefBoolean("liveRail", true));
const controlsOpen = ref(readPrefBoolean("controls", true));

function savePref(key: PrefKey, value: boolean | string) {
  if (!import.meta.client) return;
  try {
    localStorage.setItem(PREF_KEYS[key], typeof value === "boolean" ? (value ? "1" : "0") : value);
  } catch {
    // storage unavailable: the preference lasts the session
  }
}

watch(layer, (value) => savePref("layer", value));
watch(live, (value) => savePref("live", value));
watch(routeEffects, (value) => savePref("routeEffects", value));
watch(serverMarkers, (value) => savePref("serverMarkers", value));
watch(liveRail, (value) => savePref("liveRail", value));
watch(controlsOpen, (value) => savePref("controls", value));

const hours = ref(1);
const host = ref("");
const country = ref("");
const city = ref("");
const loading = ref(true);
const error = ref<string | null>(null);
const data = ref<MapResponse | null>(null);
const updatedAt = ref<number | null>(null);

const narrow = ref(false);
const drawerOpen = ref(false);
const mobileLiveOpen = ref(false);
const feedLane = ref<"all" | "threats">("all");
const selectedLocationId = ref<string | null>(null);
const selectedRequest = ref<TrafficRequest | null>(null);
const mapView = ref<MapView | null>(null);
const canvasRef = ref<{
  fitAll: () => void;
  focusPoint: (lat: number, lon: number, zoom?: number) => void;
  zoomBy: (factor: number) => void;
} | null>(null);
const reducedMotion = ref(false);

const rangeOptions = computed(() => [
  { hours: 1, label: t("monitor.range1h") },
  { hours: 6, label: t("monitor.range6h") },
  { hours: 24, label: t("monitor.range24h") },
]);

// ── Geolocation queue: the map can hold hundreds of addresses, so lookups run in batches ──
let activeRequests = 0;
const resolveQueue: string[] = [];
const resolving = new Set<string>();
const pendingGeo = ref(0);

function enqueueResolve(ips: string[]) {
  for (const ip of ips) {
    if (!ip || resolving.has(ip) || info(ip)?.detail) continue;
    resolving.add(ip);
    resolveQueue.push(ip);
    pendingGeo.value += 1;
  }
  drainResolve();
}

function drainResolve() {
  while (activeRequests < 5 && resolveQueue.length) {
    const ip = resolveQueue.shift();
    if (!ip) break;
    activeRequests += 1;
    void resolve(ip).finally(() => {
      activeRequests -= 1;
      resolving.delete(ip);
      pendingGeo.value = Math.max(0, pendingGeo.value - 1);
      drainResolve();
    });
  }
}

// ── Range data ───────────────────────────────────────────────────────────────
async function loadMap() {
  try {
    const query = new URLSearchParams({ hours: String(hours.value) });
    if (host.value) query.set("host", host.value);
    const res = await apiJson<MapResponse>(`/admin/api/stats/map?${query}`);
    data.value = res;
    updatedAt.value = Date.now();
    error.value = null;
    enqueueResolve(res.ips.slice(0, 300).map((entry) => entry.ip));
  } catch (err) {
    error.value = err instanceof Error ? err.message : String(err);
  } finally {
    loading.value = false;
  }
}

const hostOptions = computed(() => [
  { label: t("map.allHosts"), value: "" },
  ...Array.from(
    new Set((data.value?.ips ?? []).flatMap((entry) => entry.hosts.map((row) => row.name))),
  )
    .filter((name) => name && name !== "*")
    .sort()
    .map((name) => ({ label: name, value: name })),
]);

// ── Locations folded from the address entries ────────────────────────────────
const lanRequests = computed(
  () =>
    (data.value?.ips ?? []).reduce(
      (sum, entry) => (isPrivateIp(entry.ip) || info(entry.ip)?.lan ? sum + entry.requests : sum),
      0,
    ),
);

const allLocations = computed<MapLocation[]>(() => {
  const rad = Math.PI / 180;
  type Group = {
    code: string;
    country: string;
    region: string;
    city: string;
    flag: string;
    x: number;
    y: number;
    z: number;
    requests: number;
    uniqueIps: number;
    errors: number;
    lastTs: number | null;
    last: MapLocation["last"];
    ips: MapLocationIp[];
  };
  const groups = new Map<string, Group>();
  for (const entry of data.value?.ips ?? []) {
    const geo = info(entry.ip);
    if (!geo || !geo.located || geo.lat === null || geo.lon === null) continue;
    if (geo.lan) continue;
    const code = (geo.code || "??").toUpperCase();
    const cityName = geo.city || "";
    const id = cityName ? `${code}|${cityName}` : code;
    let group = groups.get(id);
    if (!group) {
      group = {
        code,
        country: geo.country || code,
        region: geo.region || "",
        city: cityName,
        flag: geo.flag || flagFromCode(code),
        x: 0,
        y: 0,
        z: 0,
        requests: 0,
        uniqueIps: 0,
        errors: 0,
        lastTs: null,
        last: null,
        ips: [],
      };
      groups.set(id, group);
    }
    const lat = geo.lat * rad;
    const lon = geo.lon * rad;
    group.x += entry.requests * Math.cos(lat) * Math.cos(lon);
    group.y += entry.requests * Math.cos(lat) * Math.sin(lon);
    group.z += entry.requests * Math.sin(lat);
    group.requests += entry.requests;
    group.uniqueIps += 1;
    group.errors += entry.errors;
    if (entry.last && (!group.last || entry.last.ts_ms > group.last.ts_ms)) {
      group.last = entry.last;
      group.lastTs = entry.last.ts_ms;
    }
    group.ips.push({
      ip: entry.ip,
      requests: entry.requests,
      bytes: entry.bytes,
      errors: entry.errors,
      statuses: entry.statuses,
      hosts: entry.hosts,
      last: entry.last,
      geo,
    });
  }
  return Array.from(groups.entries())
    .map(([id, group]) => ({
      id,
      code: group.code,
      country: group.country,
      city: group.city,
      region: group.region,
      flag: group.flag,
      lat: Math.atan2(group.z, Math.hypot(group.x, group.y)) / rad,
      lon: Math.atan2(group.y, group.x) / rad,
      requests: group.requests,
      uniqueIps: group.uniqueIps,
      errors: group.errors,
      lastTs: group.lastTs,
      last: group.last,
      ips: group.ips.sort((left, right) => right.requests - left.requests),
    }))
    .sort((left, right) => right.requests - left.requests);
});

const countryOptions = computed(() => {
  const seen = new Map<string, { code: string; name: string; flag: string }>();
  for (const location of allLocations.value) {
    if (!seen.has(location.code))
      seen.set(location.code, {
        code: location.code,
        name: countryName(location.code, location.country, locale.value),
        flag: location.flag,
      });
  }
  return [
    { label: t("map.allCountries"), value: "" },
    ...Array.from(seen.values())
      .sort((left, right) => left.name.localeCompare(right.name))
      .map((entry) => ({ label: `${entry.flag} ${entry.name}`, value: entry.code })),
  ];
});

const byCountry = computed(() =>
  country.value ? allLocations.value.filter((location) => location.code === country.value) : allLocations.value,
);

const cityOptions = computed(() => {
  const names = Array.from(new Set(byCountry.value.map((location) => location.city).filter(Boolean))).sort();
  return [
    { label: t("map.allCities"), value: "" },
    ...names.map((name) => ({ label: name, value: name })),
  ];
});

const filteredLocations = computed(() =>
  city.value ? byCountry.value.filter((location) => location.city === city.value) : byCountry.value,
);

const summary = computed(() => ({
  events: filteredLocations.value.reduce((sum, location) => sum + location.requests, 0),
  countries: new Set(filteredLocations.value.map((location) => location.code)).size,
  cities: new Set(filteredLocations.value.map((location) => location.city).filter(Boolean)).size,
  locations: filteredLocations.value.length,
  lan: lanRequests.value,
}));

let didInitialFit = false;

watch(
  () => [allLocations.value.length, pendingGeo.value, loading.value] as const,
  () => {
    if (didInitialFit || loading.value || !data.value) return;
    if (pendingGeo.value > 0) return;
    didInitialFit = true;
    nextTick(() => {
      if (narrow.value) {
        // A phone opens on the server location (or the busiest place) at a readable zoom;
        // "All traffic" still fits every location when asked.
        const target =
          serverCoord.value ??
          (allLocations.value[0]
            ? { lat: allLocations.value[0].lat, lon: allLocations.value[0].lon }
            : null);
        if (target) canvasRef.value?.focusPoint(target.lat, target.lon);
      } else if (allLocations.value.length) {
        canvasRef.value?.fitAll();
      }
    });
  },
  { immediate: true },
);

const topIps = computed(() =>
  filteredLocations.value
    .flatMap((location) =>
      location.ips.map((ip) => ({
        ip: ip.ip,
        requests: ip.requests,
        errors: ip.errors,
        locationId: location.id,
      })),
    )
    .sort((left, right) => right.requests - left.requests)
    .slice(0, 10),
);

watch(country, () => {
  if (city.value && !cityOptions.value.some((option) => option.value === city.value)) city.value = "";
});
watch([country, city], () => {
  selectedLocationId.value = null;
  selectedRequest.value = null;
});
watch(host, () => {
  selectedLocationId.value = null;
  selectedRequest.value = null;
  loading.value = true;
  void loadMap();
  if (live.value) void seedLive();
});
watch(hours, () => {
  loading.value = true;
  void loadMap();
});

// ── Server location: the public address of the installation, resolved like any visitor ──
const serverIp = computed(() => {
  const address = network.value?.public_ip?.address ?? "";
  return isIpAddress(address) ? address : "";
});
const serverCoord = computed(() => {
  const geo = serverIp.value ? info(serverIp.value) : undefined;
  if (!geo?.located || geo.lat === null || geo.lon === null) return null;
  return { lat: geo.lat, lon: geo.lon };
});
const serverAvailable = computed(() => Boolean(serverCoord.value));

watch(
  serverIp,
  (ip) => {
    if (ip) void resolve(ip);
  },
  { immediate: true },
);

// ── Live mode: poll the recent ring, follow requests and animate the routes ──
const liveEntries = ref<TrafficRequest[]>([]);
const latestId = ref(0);
const clock = ref(Date.now());
const animNow = ref(Date.now());
const pulses = ref<MapPulse[]>([]);
let liveTimer: ReturnType<typeof setInterval> | null = null;
let liveClockTimer: ReturnType<typeof setInterval> | null = null;
let frame = 0;
let livePolling = false;
let pulseSeq = 0;

const THREAT_STATUSES = new Set([401, 403, 418, 429, 444]);

function isThreat(row: TrafficRequest): boolean {
  return THREAT_STATUSES.has(row.status);
}

async function seedLive() {
  try {
    const query = new URLSearchParams({
      page: "1",
      page_size: "100",
      sort: "ts",
      order: "desc",
    });
    if (host.value) query.set("host", host.value);
    const res = await apiJson<RequestsPage>(`/admin/api/stats/requests?${query}`);
    liveEntries.value = res.entries;
    latestId.value = res.latest_id;
    enqueueResolve(res.entries.slice(0, 100).map((row) => row.ip));
  } catch {
    // The live feed is optional; the map keeps working without it.
  }
}

async function pollLive() {
  if (!live.value || livePolling || document.visibilityState !== "visible") return;
  livePolling = true;
  try {
    const query = new URLSearchParams({
      after: String(latestId.value),
      page_size: "200",
    });
    if (host.value) query.set("host", host.value);
    const res = await apiJson<RequestsPage>(`/admin/api/stats/requests?${query}`);
    if (res.latest_id < latestId.value) {
      await seedLive();
    } else {
      if (res.entries.length) {
        const newest = res.entries.slice().reverse();
        liveEntries.value = newest.concat(liveEntries.value).slice(0, 200);
        enqueueResolve(newest.map((row) => row.ip));
        for (const row of newest) void launchPulse(row);
      }
      latestId.value = res.latest_id;
    }
  } catch {
    // Keep the last feed; the next tick retries.
  } finally {
    livePolling = false;
  }
}

async function launchPulse(row: TrafficRequest) {
  if (!live.value || !routeEffects.value || reducedMotion.value || !serverCoord.value) return;
  await resolve(row.ip);
  const geo = info(row.ip);
  const server = serverCoord.value;
  if (!geo?.located || geo.lat === null || geo.lon === null || !server) return;
  if (!live.value || !routeEffects.value) return;
  pulseSeq += 1;
  pulses.value.push({
    id: pulseSeq,
    fromLat: geo.lat,
    fromLon: geo.lon,
    toLat: server.lat,
    toLon: server.lon,
    startedAt: Date.now(),
    duration: 1900 + Math.random() * 900,
    status: row.status,
    requestId: row.id,
    ip: row.ip,
  });
  if (pulses.value.length > 40) pulses.value.splice(0, pulses.value.length - 40);
}

function animate() {
  animNow.value = Date.now();
  const cutoff = animNow.value;
  pulses.value = pulses.value.filter(
    (pulse) => cutoff < pulse.startedAt + pulse.duration * 1.75,
  );
  if (live.value || pulses.value.length) frame = requestAnimationFrame(animate);
  else frame = 0;
}

function startLiveTimers() {
  if (!liveTimer) liveTimer = setInterval(() => void pollLive(), 2000);
  if (!liveClockTimer) liveClockTimer = setInterval(() => (clock.value = Date.now()), 1000);
  clock.value = Date.now();
  animNow.value = Date.now();
  if (!frame) frame = requestAnimationFrame(animate);
}

function stopLiveTimers() {
  if (liveTimer) clearInterval(liveTimer);
  liveTimer = null;
  if (liveClockTimer) clearInterval(liveClockTimer);
  liveClockTimer = null;
  if (frame) cancelAnimationFrame(frame);
  frame = 0;
  pulses.value = [];
  liveEntries.value = [];
  mobileLiveOpen.value = false;
}

watch(live, (on) => {
  if (on) {
    void seedLive();
    startLiveTimers();
  } else {
    stopLiveTimers();
  }
});

const feedRows = computed(() => {
  const rows = feedLane.value === "threats" ? liveEntries.value.filter(isThreat) : liveEntries.value;
  return rows.slice(0, 120);
});

const liveSummary = computed(() => {
  const now = clock.value;
  const windowRows = liveEntries.value.filter((row) => row.ts_ms >= now - 60_000 && row.ts_ms <= now + 2000);
  const mix = (["2xx", "3xx", "4xx", "5xx", "other"] as const).map((status) => ({
    status,
    hits: windowRows.filter((row) => statusOf(row.status) === status).length,
  }));
  const originMap = new Map<string, { code: string; name: string; flag: string; hits: number }>();
  for (const row of windowRows) {
    const geo = info(row.ip);
    const code = (geo?.code || row.country_code || "??").toUpperCase();
    const slot = originMap.get(code) ?? {
      code,
      name: code === "??" ? t("map.unknownLocation") : countryName(code, geo?.country || row.country || code, locale.value),
      flag: geo?.flag || flagFromCode(code) || "🌐",
      hits: 0,
    };
    slot.hits += 1;
    originMap.set(code, slot);
  }
  const sparkline = new Array(12).fill(0) as number[];
  for (const row of windowRows) {
    const age = now - row.ts_ms;
    const index = 11 - Math.min(11, Math.max(0, Math.floor(age / 5000)));
    sparkline[index] = (sparkline[index] ?? 0) + 1;
  }
  return {
    total: windowRows.length,
    rate: windowRows.length / 60,
    threats: windowRows.filter(isThreat).length,
    mix,
    origins: Array.from(originMap.values())
      .sort((left, right) => right.hits - left.hits)
      .slice(0, 5),
    sparkline,
  };
});

function statusOf(status: number): "2xx" | "3xx" | "4xx" | "5xx" | "other" {
  if (status >= 200 && status < 300) return "2xx";
  if (status >= 300 && status < 400) return "3xx";
  if (status >= 400 && status < 500) return "4xx";
  if (status >= 500 && status < 600) return "5xx";
  return "other";
}

// ── Selection, popups and navigation ────────────────────────────────────────
const selectedLocation = computed<MapLocation | null>(() => {
  if (!selectedLocationId.value) return null;
  return filteredLocations.value.find((location) => location.id === selectedLocationId.value) ?? null;
});

function selectLocation(id: string) {
  selectedRequest.value = null;
  selectedLocationId.value = id;
}

function clearSelection() {
  selectedLocationId.value = null;
  selectedRequest.value = null;
}

function selectRequest(row: TrafficRequest) {
  selectedLocationId.value = null;
  selectedRequest.value = row;
}

function selectRequestById(id: number) {
  const row = liveEntries.value.find((entry) => entry.id === id);
  if (row) selectRequest(row);
}

function flyToLocation(id: string) {
  const location = allLocations.value.find((entry) => entry.id === id);
  if (!location) return;
  selectedLocationId.value = id;
  selectedRequest.value = null;
  canvasRef.value?.focusPoint(location.lat, location.lon);
  drawerOpen.value = false;
  mobileLiveOpen.value = false;
}

function fitAll() {
  canvasRef.value?.fitAll();
  mobileLiveOpen.value = false;
}

function goToServer() {
  const server = serverCoord.value;
  if (!server) return;
  canvasRef.value?.focusPoint(server.lat, server.lon);
}

function inspectIp(ip: string) {
  void navigateTo({ path: "/ip-inspector", query: { ip } });
}

function clearFilters() {
  host.value = "";
  country.value = "";
  city.value = "";
}

function anchoredStyle(coord: { lat: number; lon: number } | null): Record<string, string> {
  const v = mapView.value;
  if (!v || v.width < 1) return {};
  if (!coord) return { left: "50%", top: "50%", transform: "translate(-50%, -50%)", width: "300px" };
  const x = ((coord.lon + 180 - v.minX) / v.w) * v.width;
  const y = ((90 - coord.lat - v.minY) / v.h) * v.height;
  const width = Math.min(310, Math.max(240, v.width - 24));
  const left = Math.min(Math.max(10, x - width / 2), Math.max(10, v.width - width - 10));
  const top = Math.min(Math.max(10, y - 20), Math.max(10, v.height - 270));
  return { left: `${Math.round(left)}px`, top: `${Math.round(top)}px`, width: `${Math.round(width)}px` };
}

const selectedPopupStyle = computed(() =>
  selectedLocation.value
    ? anchoredStyle({ lat: selectedLocation.value.lat, lon: selectedLocation.value.lon })
    : {},
);
const requestCoord = computed(() => {
  const row = selectedRequest.value;
  if (!row) return null;
  const geo = info(row.ip);
  return geo?.located && geo.lat !== null && geo.lon !== null ? { lat: geo.lat, lon: geo.lon } : null;
});
const requestPopupStyle = computed(() => anchoredStyle(requestCoord.value));

// ── Lifecycle ───────────────────────────────────────────────────────────────
let refreshTimer: ReturnType<typeof setInterval> | null = null;

function onVisible() {
  if (document.visibilityState === "visible") {
    void loadMap();
    if (live.value) void pollLive();
  }
}

function onResize() {
  narrow.value = window.matchMedia("(max-width: 760px)").matches;
}

onMounted(() => {
  narrow.value = window.matchMedia("(max-width: 760px)").matches;
  reducedMotion.value = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  window.addEventListener("resize", onResize);
  document.addEventListener("visibilitychange", onVisible);
  if (!network.value) void loadNetwork();
  void loadMap();
  refreshTimer = setInterval(() => {
    if (document.visibilityState === "visible") void loadMap();
  }, 5000);
  if (live.value) {
    void seedLive();
    startLiveTimers();
  }
});

onBeforeUnmount(() => {
  if (refreshTimer) clearInterval(refreshTimer);
  stopLiveTimers();
  window.removeEventListener("resize", onResize);
  document.removeEventListener("visibilitychange", onVisible);
});
</script>

<template>
  <div class="map-page" :class="{ 'is-narrow': narrow }">
    <template v-if="!narrow">
      <AppPageHeader :title="$t('map.title')" :subtitle="$t('map.subtitle')">
        <div class="controls">
          <div class="ranges">
            <SButton
              v-for="option in rangeOptions"
              :key="option.hours"
              size="sm"
              :variant="hours === option.hours ? 'primary' : 'default'"
              :label="option.label"
              @click="hours = option.hours"
            />
          </div>
          <span class="stamp">
            {{ updatedAt ? $t("map.refreshedAt", { time: new Date(updatedAt).toLocaleTimeString() }) : $t("monitor.loading") }}
          </span>
        </div>
      </AppPageHeader>
      <MonitorTabs />
    </template>

    <SAlert v-if="error" variant="error">{{ error }}</SAlert>

    <div class="map-stage">
      <MapCanvas
        ref="canvasRef"
        :locations="filteredLocations"
        :layer="layer"
        :pulses="pulses"
        :now="animNow"
        :server="serverCoord"
        :show-server="serverMarkers && serverAvailable"
        :selected-id="selectedLocationId"
        @select-location="selectLocation"
        @clear-selection="clearSelection"
        @select-request="selectRequestById"
        @update:view="mapView = $event"
      />

      <div v-if="loading && !data" class="map-message">{{ $t("monitor.loading") }}</div>
      <div v-else-if="data && !data.ips.length" class="map-message">
        <strong>{{ $t("map.noTraffic") }}</strong>
        <span>{{ $t("map.noTrafficHint") }}</span>
      </div>
      <div v-else-if="data && !allLocations.length && pendingGeo > 0" class="map-message">
        <strong>{{ $t("map.locating") }}</strong>
        <span>{{ $t("map.locatingHint") }}</span>
      </div>
      <div v-else-if="data && !allLocations.length && lanRequests > 0" class="map-message">
        <strong>{{ $t("map.onlyLan") }}</strong>
        <span>{{ $t("map.onlyLanHint") }}</span>
      </div>

      <!-- Desktop: live rail, controls and popups -->
      <aside v-if="!narrow && live && liveRail" class="live-rail">
        <button type="button" class="rail-close" :title="$t('map.hideLiveRail')" @click="liveRail = false">
          <span class="mdi mdi-close" />
        </button>
        <MapLiveFeed
          :rows="feedRows"
          :summary="liveSummary"
          :lane="feedLane"
          @update:lane="feedLane = $event"
          @select="selectRequest"
        />
      </aside>

      <div v-if="!narrow" class="controls-wrap">
        <SButton
          v-if="!controlsOpen"
          class="controls-reopen"
          size="sm"
          icon="mdi-tune-variant"
          :label="$t('map.controlsTitle')"
          @click="controlsOpen = true"
        />
        <div v-else class="controls-panel">
          <MapControlsPanel
            :layer="layer"
            :live="live"
            :route-effects="routeEffects"
            :server-markers="serverMarkers"
            :live-rail="liveRail"
            :server-available="serverAvailable"
            :summary="summary"
            :top-ips="topIps"
            :country-options="countryOptions"
            :city-options="cityOptions"
            :country="country"
            :city="city"
            :host="host"
            :host-options="hostOptions"
            @update:layer="layer = $event"
            @update:live="live = $event"
            @update:route-effects="routeEffects = $event"
            @update:server-markers="serverMarkers = $event"
            @update:live-rail="liveRail = $event"
            @update:country="country = $event"
            @update:city="city = $event"
            @update:host="host = $event"
            @fit="fitAll"
            @go-server="goToServer"
            @clear-filters="clearFilters"
            @inspect="inspectIp"
            @fly="flyToLocation"
            @close="controlsOpen = false"
          />
        </div>
      </div>

      <div v-if="!narrow && selectedLocation" class="map-popup" :style="selectedPopupStyle">
        <MapLocationCard
          :location="selectedLocation"
          :total-events="summary.events"
          @close="selectedLocationId = null"
          @inspect="inspectIp"
        />
      </div>
      <div v-if="!narrow && selectedRequest" class="map-popup" :style="requestPopupStyle">
        <MapRequestCard :request="selectedRequest" @close="selectedRequest = null" @inspect="inspectIp" />
      </div>

      <!-- Phone: live pill, range chip, edge actions, drawers and bottom sheet -->
      <template v-if="narrow">
        <button v-if="live" type="button" class="live-pill" @click="mobileLiveOpen = true">
          <span class="pulse-dot" />
          <strong>{{ liveSummary.rate.toFixed(liveSummary.rate >= 10 ? 0 : 2) }}</strong>
          <span>{{ $t("map.reqShort") }}</span>
          <span v-if="liveSummary.threats" class="pill-threats">{{ liveSummary.threats }}</span>
        </button>
        <div class="range-chip">
          <button
            v-for="option in rangeOptions"
            :key="option.hours"
            type="button"
            :class="{ active: hours === option.hours }"
            @click="hours = option.hours"
          >
            {{ option.label }}
          </button>
        </div>
        <div class="mobile-pills">
          <button type="button" :title="$t('map.controlsTitle')" :aria-label="$t('map.controlsTitle')" @click="drawerOpen = true">
            <span class="mdi mdi-tune-variant" />
          </button>
          <button type="button" :title="$t('map.fit')" :aria-label="$t('map.fit')" @click="fitAll">
            <span class="mdi mdi-image-filter-center-focus" />
          </button>
          <button
            v-if="serverAvailable"
            type="button"
            :title="$t('map.goToServer')"
            :aria-label="$t('map.goToServer')"
            @click="goToServer"
          >
            <span class="mdi mdi-server-network" />
          </button>
          <button
            type="button"
            class="live-button"
            :class="{ active: live }"
            :title="$t('map.live')"
            :aria-label="$t('map.live')"
            @click="live = !live"
          >
            <span class="mdi mdi-access-point-network" />
          </button>
        </div>

        <div v-if="selectedLocation || selectedRequest" class="bottom-sheet">
          <MapLocationCard
            v-if="selectedLocation"
            :location="selectedLocation"
            :total-events="summary.events"
            compact
            @close="selectedLocationId = null"
            @inspect="inspectIp"
          />
          <MapRequestCard v-else-if="selectedRequest" :request="selectedRequest" @close="selectedRequest = null" @inspect="inspectIp" />
        </div>

        <div v-if="drawerOpen || mobileLiveOpen" class="sheet-scrim" @click="drawerOpen = false; mobileLiveOpen = false" />
        <aside v-if="drawerOpen" class="drawer">
          <MapControlsPanel
            compact
            :layer="layer"
            :live="live"
            :route-effects="routeEffects"
            :server-markers="serverMarkers"
            :live-rail="liveRail"
            :server-available="serverAvailable"
            :summary="summary"
            :top-ips="topIps"
            :country-options="countryOptions"
            :city-options="cityOptions"
            :country="country"
            :city="city"
            :host="host"
            :host-options="hostOptions"
            @update:layer="layer = $event"
            @update:live="live = $event"
            @update:route-effects="routeEffects = $event"
            @update:server-markers="serverMarkers = $event"
            @update:live-rail="liveRail = $event"
            @update:country="country = $event"
            @update:city="city = $event"
            @update:host="host = $event"
            @fit="fitAll"
            @go-server="goToServer"
            @clear-filters="clearFilters"
            @inspect="inspectIp"
            @fly="flyToLocation"
            @close="drawerOpen = false"
          />
        </aside>
        <aside v-if="mobileLiveOpen" class="drawer live-drawer">
          <header class="drawer-head">
            <h2>{{ $t("map.live") }}</h2>
            <button type="button" class="rail-close" :title="$t('common.close')" @click="mobileLiveOpen = false">
              <span class="mdi mdi-close" />
            </button>
          </header>
          <MapLiveFeed
            :rows="feedRows"
            :summary="liveSummary"
            :lane="feedLane"
            compact
            @update:lane="feedLane = $event"
            @select="selectRequest"
          />
        </aside>
      </template>
    </div>
  </div>
</template>

<style scoped>
.map-page { display: grid; gap: 12px; grid-template-columns: minmax(0, 1fr); }
.controls { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.ranges { display: flex; gap: 6px; }
.stamp { font-size: 12px; color: var(--s-text-secondary); font-variant-numeric: tabular-nums; }
.map-stage {
  position: relative;
  height: calc(100dvh - 240px);
  min-height: 540px;
  border: 1px solid var(--s-border);
  border-radius: 14px;
  overflow: hidden;
  background: var(--s-bg-surface);
  box-shadow: var(--s-shadow);
}
.map-page.is-narrow { margin-top: -16px; }
.map-page.is-narrow .map-stage {
  height: calc(100dvh - 118px);
  min-height: 420px;
  border-radius: 0;
  border-left: 0;
  border-right: 0;
}
.map-message {
  position: absolute;
  left: 50%;
  top: 50%;
  transform: translate(-50%, -50%);
  z-index: 5;
  display: grid;
  gap: 4px;
  max-width: 320px;
  padding: 14px 16px;
  border: 1px solid var(--s-border);
  border-radius: 12px;
  background: var(--s-bg-surface);
  text-align: center;
  font-size: 12px;
  color: var(--s-text-secondary);
  box-shadow: var(--s-shadow);
}
.map-message strong { color: var(--s-text); font-size: 13px; }
.live-rail {
  position: absolute;
  top: 12px;
  left: 12px;
  bottom: 12px;
  z-index: 10;
  display: flex;
  flex-direction: column;
  width: 286px;
  max-height: calc(100% - 24px);
  padding: 10px 10px 8px;
  border: 1px solid var(--s-border);
  border-radius: 12px;
  background: color-mix(in srgb, var(--s-bg-surface) 90%, transparent);
  -webkit-backdrop-filter: blur(10px);
  backdrop-filter: blur(10px);
  box-shadow: var(--s-shadow-lg);
  overflow: hidden;
}
.live-rail :deep(.live-feed) { min-height: 0; height: 100%; }
.live-rail :deep(.feed-list) { flex: 1 1 auto; }
.rail-close {
  position: absolute;
  top: 4px;
  right: 4px;
  z-index: 2;
  display: grid;
  place-items: center;
  width: 24px;
  height: 24px;
  border: 0;
  border-radius: 7px;
  background: transparent;
  color: var(--s-text-secondary);
  cursor: pointer;
  font-size: 15px;
}
.rail-close:hover { background: var(--s-bg-hover); color: var(--s-text); }
.controls-wrap { position: absolute; top: 12px; right: 12px; z-index: 11; max-height: calc(100% - 24px); display: flex; flex-direction: column; align-items: flex-end; }
.controls-panel {
  width: 304px;
  max-height: calc(100dvh - 280px);
  overflow-y: auto;
  border: 1px solid var(--s-border);
  border-radius: 12px;
  background: color-mix(in srgb, var(--s-bg-surface) 92%, transparent);
  -webkit-backdrop-filter: blur(10px);
  backdrop-filter: blur(10px);
  box-shadow: var(--s-shadow-lg);
}
.map-popup {
  position: absolute;
  z-index: 12;
  padding: 12px 13px;
  border: 1px solid var(--s-border);
  border-radius: 12px;
  background: var(--s-bg-surface);
  box-shadow: var(--s-shadow-lg);
  font-size: 12px;
}
.live-pill {
  position: absolute;
  top: 10px;
  left: 10px;
  z-index: 14;
  display: inline-flex;
  align-items: center;
  gap: 5px;
  height: 32px;
  padding: 0 10px;
  border: 1px solid var(--s-border);
  border-radius: 999px;
  background: color-mix(in srgb, var(--s-bg-surface) 90%, transparent);
  -webkit-backdrop-filter: blur(8px);
  backdrop-filter: blur(8px);
  color: var(--s-text);
  font: inherit;
  font-size: 11px;
  cursor: pointer;
}
.live-pill .pulse-dot { width: 7px; height: 7px; border-radius: 50%; background: var(--s-success); box-shadow: 0 0 0 3px color-mix(in srgb, var(--s-success) 25%, transparent); }
.live-pill strong { font-variant-numeric: tabular-nums; }
.live-pill span { color: var(--s-text-secondary); }
.live-pill .pill-threats { color: var(--s-danger); font-weight: 600; }
.range-chip {
  position: absolute;
  top: 10px;
  right: 10px;
  z-index: 14;
  display: inline-flex;
  gap: 2px;
  padding: 3px;
  border: 1px solid var(--s-border);
  border-radius: 999px;
  background: color-mix(in srgb, var(--s-bg-surface) 90%, transparent);
  -webkit-backdrop-filter: blur(8px);
  backdrop-filter: blur(8px);
}
.range-chip button {
  height: 26px;
  padding: 0 8px;
  border: 0;
  border-radius: 999px;
  background: transparent;
  color: var(--s-text-secondary);
  font: inherit;
  font-size: 11px;
  cursor: pointer;
}
.range-chip button.active { background: var(--s-accent); color: var(--s-text-inverse); font-weight: 600; }
.mobile-pills {
  position: absolute;
  right: 10px;
  top: 50%;
  transform: translateY(-50%);
  z-index: 14;
  display: grid;
  gap: 8px;
}
.mobile-pills button {
  display: grid;
  place-items: center;
  width: 40px;
  height: 40px;
  border: 1px solid var(--s-border);
  border-radius: 50%;
  background: color-mix(in srgb, var(--s-bg-surface) 90%, transparent);
  -webkit-backdrop-filter: blur(8px);
  backdrop-filter: blur(8px);
  color: var(--s-text);
  font-size: 19px;
  cursor: pointer;
  box-shadow: var(--s-shadow);
}
.mobile-pills button.live-button.active { background: var(--s-accent); color: var(--s-text-inverse); border-color: var(--s-accent); }
.bottom-sheet {
  position: absolute;
  left: 8px;
  right: 8px;
  bottom: 8px;
  z-index: 20;
  max-height: 54%;
  overflow-y: auto;
  padding: 12px 13px;
  border: 1px solid var(--s-border);
  border-radius: 16px;
  background: var(--s-bg-surface);
  box-shadow: var(--s-shadow-lg);
}
.sheet-scrim { position: absolute; inset: 0; z-index: 15; background: var(--s-bg-overlay); }
.drawer {
  position: absolute;
  left: 0;
  right: 0;
  bottom: 0;
  z-index: 16;
  max-height: 76%;
  overflow-y: auto;
  border: 1px solid var(--s-border);
  border-bottom: 0;
  border-radius: 16px 16px 0 0;
  background: var(--s-bg-surface);
  box-shadow: var(--s-shadow-lg);
}
.drawer.live-drawer { padding: 10px 12px 14px; display: flex; flex-direction: column; gap: 8px; }
.drawer-head { display: flex; align-items: center; justify-content: space-between; }
.drawer-head h2 { margin: 0; font-size: 14px; font-weight: 650; }
.drawer-head .rail-close { position: static; }
</style>
