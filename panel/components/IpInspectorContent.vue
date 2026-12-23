<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
// Body of the IP inspector, shared by the dialog and the /ip-inspector page: what the recent
// request ring knows about one address, its location from the browser lookup, optional Shodan
// InternetDB details and the two actions that belong to it (mute or ban).
import type { GeoInfo } from "~/composables/useGeo";
import type {
  IpInspectorResponse,
  MutedEntry,
  MutedList,
  NamedCount,
} from "~/types/monitoring";
import { formatBytes } from "~/utils/bytes";
import { useGeo, isPrivateIp } from "~/composables/useGeo";
import { classColor, dateTime, shareLabel, statusClass } from "~/utils/monitoring";
import { WORLD_PATH } from "~/utils/world";

const props = withDefaults(defineProps<{ ip: string; hours?: number | null }>(), { hours: null });
const emit = defineEmits<{ changed: [] }>();

const { t } = useI18n();
const { state } = useAuth();
const { info, resolve } = useGeo();

const response = ref<IpInspectorResponse | null>(null);
const mutedEntries = ref<MutedEntry[]>([]);
const loading = ref(false);
const error = ref<string | null>(null);
const busy = ref(false);
const pending = ref<"ban" | "unban" | null>(null);
const copied = ref(false);

const canWrite = computed(() => state.value.role === "admin" || state.value.role === "operator");
const profile = computed(() => response.value?.profile ?? null);
const serverGeo = computed(() => response.value?.profile.geo ?? null);

/// The browser lookup answers with detail; the core's own record is a good fallback while the
/// lookup is still pending, so the card is never empty with GeoLite2 configured.
const geo = computed<GeoInfo | undefined>(() => {
  const known = info(props.ip);
  if (known) return known;
  const g = serverGeo.value;
  if (!g) return undefined;
  return {
    flag: g.flag || "🌐",
    country: g.country,
    code: g.country_code,
    region: g.region,
    continent: g.continent,
    city: g.city,
    org: g.asn_org,
    isp: "",
    domain: "",
    asn: g.asn,
    asnClass: g.asn_class,
    tz: g.timezone,
    utc: "",
    lat: g.lat,
    lon: g.lon,
    lan: false,
    located: g.lat !== null && g.lon !== null,
    detail: true,
    at: 0,
  };
});
const privateAddress = computed(() => isPrivateIp(props.ip));

const exactMuted = computed(() =>
  mutedEntries.value.find(
    (entry) => entry.network === `${props.ip}/32` || entry.network === `${props.ip}/128`,
  ),
);
const statusMax = computed(() =>
  topMax((profile.value?.statuses ?? []).map((item) => ({ name: String(item.code), count: item.count }))),
);

const locationRows = computed(() => {
  const data = geo.value;
  if (!data || data.lan) return [];
  return [
    { key: "region", label: t("ip.region"), value: data.region },
    { key: "city", label: t("ip.city"), value: data.city },
    { key: "continent", label: t("ip.continent"), value: data.continent },
    { key: "asn", label: t("ip.asn"), value: data.asn ? `AS${data.asn}` : "" },
    { key: "asnClass", label: t("ip.network"), value: data.asnClass === "hosting" ? t("ip.hosting") : "" },
    { key: "org", label: t("ip.org"), value: data.org },
    { key: "isp", label: t("ip.isp"), value: data.isp },
    { key: "domain", label: t("ip.domain"), value: data.domain },
    { key: "tz", label: t("ip.timezone"), value: data.tz },
    { key: "utc", label: t("ip.utc"), value: data.utc },
  ].filter((row) => row.value);
});

const signals = computed(() => {
  const list: { key: string; label: string; tone: "warning" | "danger" | "info" }[] = [];
  const p = profile.value;
  if (!p) return list;
  const fourXx = p.statuses
    .filter((item) => item.code >= 400 && item.code < 500)
    .reduce((sum, item) => sum + item.count, 0);
  if (p.requests >= 20 && fourXx / p.requests >= 0.5) {
    list.push({
      key: "4xx",
      label: t("ipInspector.signal4xx", { share: shareLabel(fourXx, p.requests) }),
      tone: fourXx / p.requests >= 0.7 ? "danger" : "warning",
    });
  }
  if (geo.value?.asnClass === "hosting") {
    list.push({ key: "hosting", label: t("ipInspector.signalHosting"), tone: "warning" });
  }
  if (p.top_paths.length >= 50) {
    list.push({ key: "paths", label: t("ipInspector.signalPaths", { n: p.top_paths.length }), tone: "warning" });
  }
  if (p.errors > 0 && p.errors === p.requests) {
    list.push({ key: "errors", label: t("ipInspector.signalErrors"), tone: "danger" });
  }
  return list;
});

const mapUrl = computed(() => {
  const g = geo.value;
  if (!g || g.lat === null || g.lon === null) return null;
  const lat = g.lat.toFixed(4);
  const lon = g.lon.toFixed(4);
  return `https://www.openstreetmap.org/?mlat=${lat}&mlon=${lon}#map=12/${lat}/${lon}`;
});

const shodanOpenUrl = computed(() => `https://www.shodan.io/host/${encodeURIComponent(props.ip)}`);
const bgpUrl = computed(() =>
  geo.value?.asn ? `https://bgp.he.net/AS${geo.value.asn}` : null,
);

type ShodanResult = {
  ports?: number[];
  hostnames?: string[];
  tags?: string[];
  cpes?: string[];
  vulns?: string[];
};
const shodan = ref<ShodanResult | null>(null);
const shodanLoading = ref(false);
const shodanError = ref<string | null>(null);
const shodanTried = ref(false);

async function lookupShodan() {
  if (shodanLoading.value || privateAddress.value) return;
  shodanLoading.value = true;
  shodanError.value = null;
  try {
    const res = await fetch(`https://internetdb.shodan.io/${encodeURIComponent(props.ip)}`);
    if (res.status === 404) {
      shodan.value = {};
      shodanTried.value = true;
      return;
    }
    if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
    shodan.value = (await res.json()) as ShodanResult;
    shodanTried.value = true;
  } catch (err) {
    shodanError.value = err instanceof Error ? err.message : String(err);
  } finally {
    shodanLoading.value = false;
  }
}

async function load(ip: string) {
  if (!ip) return;
  loading.value = true;
  error.value = null;
  pending.value = null;
  shodan.value = null;
  shodanTried.value = false;
  shodanError.value = null;
  void resolve(ip);
  try {
    const query = props.hours ? `?hours=${props.hours}` : "";
    const [inspected, muted] = await Promise.all([
      apiJson<IpInspectorResponse>(`/admin/api/stats/ip/${encodeURIComponent(ip)}${query}`),
      apiJson<MutedList>("/admin/api/muted"),
    ]);
    response.value = inspected;
    mutedEntries.value = muted.entries ?? [];
  } catch (err) {
    error.value = err instanceof Error ? err.message : String(err);
  } finally {
    loading.value = false;
  }
}

watch(
  () => [props.ip, props.hours] as const,
  ([ip]) => {
    if (ip) void load(ip);
  },
  { immediate: true },
);

async function toggleMute() {
  if (!props.ip || busy.value) return;
  busy.value = true;
  error.value = null;
  try {
    const entry = exactMuted.value;
    if (entry) {
      await apiJson(`/admin/api/muted/${entry.id}`, { method: "DELETE" });
    } else {
      await apiJson("/admin/api/muted", {
        method: "POST",
        body: JSON.stringify({ network: props.ip, note: "" }),
      });
    }
    emit("changed");
    await load(props.ip);
  } catch (err) {
    error.value = err instanceof Error ? err.message : String(err);
  } finally {
    busy.value = false;
  }
}

async function toggleBan() {
  if (!props.ip || busy.value) return;
  busy.value = true;
  error.value = null;
  try {
    if (response.value?.banned) {
      await apiJson(`/admin/api/bans/${encodeURIComponent(props.ip)}`, { method: "DELETE" });
    } else {
      await apiJson("/admin/api/bans", {
        method: "POST",
        body: JSON.stringify({
          ip: props.ip,
          ttl_s: 3600,
          reason: "manual ban from ip inspector",
        }),
      });
    }
    pending.value = null;
    emit("changed");
    await load(props.ip);
  } catch (err) {
    error.value = err instanceof Error ? err.message : String(err);
  } finally {
    busy.value = false;
  }
}

async function copyIp() {
  try {
    await navigator.clipboard.writeText(props.ip);
    copied.value = true;
    setTimeout(() => (copied.value = false), 1500);
  } catch {
    // clipboard denied: the address is still on screen
  }
}

function millis(value: number | null | undefined): string {
  if (value === null || value === undefined) return "—";
  return `${Math.round(value)} ms`;
}

function fullPath(request: { uri: string; query: string }): string {
  return request.query ? `${request.uri}?${request.query}` : request.uri;
}

function statusTone(status: number): "success" | "info" | "warning" | "danger" | "default" {
  if (status >= 500) return "danger";
  if (status >= 400) return "warning";
  if (status >= 300) return "info";
  if (status >= 200) return "success";
  return "default";
}

function topMax(list: NamedCount[]): number {
  return Math.max(1, ...list.map((item) => item.count));
}
</script>

<template>
  <div class="inspector">
    <div class="inspector-head">
      <span class="flag">{{ geo?.flag ?? "🌐" }}</span>
      <span class="mono ip-text">{{ ip }}</span>
      <SButton size="sm" :icon="copied ? 'mdi-check' : 'mdi-content-copy'" :label="copied ? $t('ipInspector.copied') : $t('ipInspector.copy')" @click="copyIp" />
      <STag v-if="geo?.lan || privateAddress" size="sm">{{ $t("ipInspector.lan") }}</STag>
      <STag v-if="profile?.muted" size="sm" variant="warning">{{ $t("ipInspector.muted") }}</STag>
      <STag v-if="response?.banned" size="sm" variant="danger">{{ $t("ipInspector.banned") }}</STag>
      <div class="head-links">
        <a v-if="bgpUrl && geo?.asn" class="ext-link" :href="bgpUrl" target="_blank" rel="noopener noreferrer">
          <span class="mdi mdi-web" /> AS{{ geo.asn }}
        </a>
        <a v-if="!privateAddress" class="ext-link" :href="shodanOpenUrl" target="_blank" rel="noopener noreferrer">
          <span class="mdi mdi-radar" /> {{ $t("ipInspector.viewOnShodan") }}
        </a>
      </div>
    </div>

    <SAlert v-if="error" variant="error" closable>{{ error }}</SAlert>
    <p v-if="loading && !profile" class="muted small">{{ $t("ipInspector.loading") }}</p>

    <template v-if="profile">
      <div v-if="signals.length" class="signals">
        <STag v-for="signal in signals" :key="signal.key" size="sm" :variant="signal.tone">{{ signal.label }}</STag>
      </div>

      <div class="stats">
        <div class="stat"><span>{{ $t("ipInspector.requests") }}</span><strong>{{ profile.requests.toLocaleString() }}</strong></div>
        <div class="stat"><span>{{ $t("ipInspector.bytes") }}</span><strong>{{ formatBytes(profile.bytes) }}</strong></div>
        <div class="stat"><span>{{ $t("ipInspector.errors") }}</span><strong :class="{ bad: profile.errors > 0 }">{{ profile.errors.toLocaleString() }}</strong></div>
        <div class="stat"><span>{{ $t("ipInspector.firstSeen") }}</span><strong class="stamp">{{ dateTime(profile.first_ts) }}</strong></div>
        <div class="stat"><span>{{ $t("ipInspector.lastSeen") }}</span><strong class="stamp">{{ dateTime(profile.last_ts) }}</strong></div>
      </div>

      <div class="top-grid">
        <section v-if="!geo?.lan && (locationRows.length || geo?.country)" class="block">
          <h3>{{ $t("ipInspector.location") }}</h3>
          <div class="location">
            <strong v-if="geo?.country">{{ geo.country }} <span class="muted">{{ geo.code }}</span></strong>
            <dl>
              <div v-for="row in locationRows" :key="row.key"><dt>{{ row.label }}</dt><dd>{{ row.value }}</dd></div>
            </dl>
            <div class="location-foot">
              <NuxtLink v-if="mapUrl" class="map-link" :to="mapUrl" target="_blank" rel="noopener noreferrer">
                <span class="mdi mdi-map-marker-outline" /> {{ $t("ipInspector.openOsMap") }}
              </NuxtLink>
            </div>
            <div v-if="geo?.located && geo.lat !== null && geo.lon !== null" class="mini-map" aria-hidden="true">
              <svg viewBox="0 0 360 180" preserveAspectRatio="xMidYMid meet">
                <path class="land" :d="WORLD_PATH" />
                <circle
                  :cx="geo.lon + 180"
                  :cy="90 - geo.lat"
                  r="4"
                  class="pin-ring"
                />
                <circle :cx="geo.lon + 180" :cy="90 - geo.lat" r="2" class="pin-dot" />
              </svg>
            </div>
          </div>
        </section>

        <section v-if="!privateAddress && !geo?.lan" class="block shodan">
          <h3>{{ $t("ipInspector.shodanTitle") }}</h3>
          <p class="muted small">{{ $t("ipInspector.shodanHint") }}</p>
          <SButton
            size="sm"
            icon="mdi-radar"
            :loading="shodanLoading"
            :label="$t('ipInspector.lookupShodan')"
            @click="lookupShodan"
          />
          <SAlert v-if="shodanError" variant="warning">{{ $t("ipInspector.shodanError", { error: shodanError }) }}</SAlert>
          <template v-if="shodan">
            <p v-if="!shodan.ports?.length && !shodan.hostnames?.length && !shodan.tags?.length && !shodan.vulns?.length" class="muted small">
              {{ $t("ipInspector.shodanNone") }}
            </p>
            <dl v-else class="shodan-rows">
              <div v-if="shodan.ports?.length"><dt>{{ $t("ipInspector.shodanPorts") }}</dt><dd class="mono">{{ shodan.ports.join(", ") }}</dd></div>
              <div v-if="shodan.hostnames?.length"><dt>{{ $t("ipInspector.shodanHostnames") }}</dt><dd>{{ shodan.hostnames.join(", ") }}</dd></div>
              <div v-if="shodan.tags?.length"><dt>{{ $t("ipInspector.shodanTags") }}</dt><dd>{{ shodan.tags.join(", ") }}</dd></div>
              <div v-if="shodan.cpes?.length"><dt>{{ $t("ipInspector.shodanCpes") }}</dt><dd class="mono">{{ shodan.cpes.join(", ") }}</dd></div>
              <div v-if="shodan.vulns?.length"><dt>{{ $t("ipInspector.shodanVulns") }}</dt><dd class="mono vulns">{{ shodan.vulns.join(", ") }}</dd></div>
            </dl>
          </template>
        </section>
      </div>

      <section class="block">
        <h3>{{ $t("ipInspector.responseMix") }}</h3>
        <div class="mix-bar" role="img" :aria-label="$t('ipInspector.responseMix')">
          <span
            v-for="item in profile.statuses"
            :key="item.code"
            :style="{ width: `${(item.count / Math.max(1, profile.requests)) * 100}%`, background: classColor(statusClass(item.code)) }"
            :title="`${item.code}: ${item.count}`"
          />
        </div>
        <ul v-if="profile.statuses.length" class="rank tight">
          <li v-for="item in profile.statuses" :key="item.code">
            <span class="mono"><span class="dot" :style="{ background: classColor(item.code) }" />{{ item.code }}</span>
            <span class="bar"><span :style="{ width: `${Math.round((item.count / statusMax) * 100)}%`, background: classColor(item.code) }" /></span>
            <span class="count">{{ item.count }}</span>
          </li>
        </ul>
      </section>

      <div class="grid">
        <section class="block">
          <h3>{{ $t("ipInspector.methods") }}</h3>
          <ul v-if="profile.methods.length" class="rank tight">
            <li v-for="item in profile.methods" :key="item.name">
              <span class="mono">{{ item.name }}</span>
              <span class="bar"><span :style="{ width: `${Math.round((item.count / topMax(profile.methods)) * 100)}%` }" /></span>
              <span class="count">{{ item.count }}</span>
            </li>
          </ul>
        </section>
        <section class="block">
          <h3>{{ $t("ipInspector.protocols") }}</h3>
          <ul v-if="profile.protocols.length" class="rank tight">
            <li v-for="item in profile.protocols" :key="item.name">
              <span class="mono">{{ item.name }}</span>
              <span class="count">{{ item.count }}</span>
            </li>
          </ul>
        </section>
        <section class="block">
          <h3>{{ $t("ipInspector.hosts") }}</h3>
          <ul v-if="profile.hosts.length" class="rank tight">
            <li v-for="item in profile.hosts" :key="item.name">
              <span class="ellipsis" :title="item.name">{{ item.name }}</span>
              <span class="count">{{ item.count }}</span>
            </li>
          </ul>
        </section>
        <section class="block">
          <h3>{{ $t("ipInspector.topPaths") }}</h3>
          <ul v-if="profile.top_paths.length" class="rank tight">
            <li v-for="item in profile.top_paths" :key="item.name">
              <span class="mono ellipsis" :title="item.name">{{ item.name }}</span>
              <span class="count">{{ item.count }}</span>
            </li>
          </ul>
        </section>
        <section class="block">
          <h3>{{ $t("ipInspector.topAgents") }}</h3>
          <ul v-if="profile.top_agents.length" class="rank tight">
            <li v-for="item in profile.top_agents" :key="item.name">
              <span class="ellipsis" :title="item.name">{{ item.name }}</span>
              <span class="count">{{ item.count }}</span>
            </li>
          </ul>
        </section>
        <section class="block">
          <h3>{{ $t("ipInspector.topReferers") }}</h3>
          <ul v-if="profile.top_referers.length" class="rank tight">
            <li v-for="item in profile.top_referers" :key="item.name">
              <span class="ellipsis" :title="item.name">{{ item.name }}</span>
              <span class="count">{{ item.count }}</span>
            </li>
          </ul>
        </section>
      </div>

      <section class="block">
        <h3>{{ $t("ipInspector.recent") }}</h3>
        <div v-if="profile.recent.length" class="recent-wrap">
          <table class="mini">
            <thead>
              <tr>
                <th>{{ $t("accessLogs.colTime") }}</th>
                <th>{{ $t("accessLogs.colHost") }}</th>
                <th>{{ $t("accessLogs.colRequest") }}</th>
                <th>{{ $t("accessLogs.colStatus") }}</th>
                <th>{{ $t("accessLogs.colTimeTaken") }}</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="item in profile.recent" :key="item.id">
                <td class="mono">{{ dateTime(item.ts_ms) }}</td>
                <td class="ellipsis" :title="item.host">{{ item.host }}</td>
                <td class="mono ellipsis" :title="`${item.method} ${fullPath(item)}`">{{ item.method }} {{ fullPath(item) }}</td>
                <td><STag size="sm" :variant="statusTone(item.status)">{{ item.status }}</STag></td>
                <td class="mono">{{ millis(item.rt_ms) }}</td>
              </tr>
            </tbody>
          </table>
        </div>
        <p v-else class="muted small">{{ $t("ipInspector.noRecent") }}</p>
      </section>

      <section v-if="profile.muted && profile.muted_by.length" class="block">
        <p class="muted small">{{ $t("ipInspector.mutedBy", { networks: profile.muted_by.join(", ") }) }}</p>
      </section>

      <div class="footer-links">
        <NuxtLink class="ext-link" :to="{ path: '/access-logs', query: { ip } }">
          <span class="mdi mdi-format-list-text" /> {{ $t("ipInspector.openAccessLogs") }}
        </NuxtLink>
        <NuxtLink class="ext-link" to="/monitoring/analytics">
          <span class="mdi mdi-chart-areaspline" /> {{ $t("ipInspector.openAnalytics") }}
        </NuxtLink>
      </div>

      <template v-if="canWrite">
        <div v-if="pending" class="confirm">
          <p>{{ pending === "ban" ? $t("ipInspector.confirmBan", { ip }) : $t("ipInspector.confirmUnban", { ip }) }}</p>
          <div class="actions">
            <SButton size="sm" variant="primary" :label="$t('ipInspector.confirm')" :disabled="busy" @click="toggleBan" />
            <SButton size="sm" :label="$t('ipInspector.cancel')" :disabled="busy" @click="pending = null" />
          </div>
        </div>
        <div v-else class="actions">
          <SButton size="sm" :icon="exactMuted ? 'mdi-eye' : 'mdi-eye-off'" :label="exactMuted ? $t('ipInspector.unmute') : $t('ipInspector.mute')" :disabled="busy || Boolean(geo?.lan || privateAddress)" @click="toggleMute" />
          <SButton size="sm" :variant="response?.banned ? 'default' : 'danger'" :icon="response?.banned ? 'mdi-shield-off-outline' : 'mdi-shield-remove-outline'" :label="response?.banned ? $t('ipInspector.unban') : $t('ipInspector.ban')" :disabled="busy || Boolean(geo?.lan || privateAddress)" @click="pending = response?.banned ? 'unban' : 'ban'" />
        </div>
      </template>
    </template>

    <p v-else-if="!loading" class="muted small">{{ $t("ipInspector.noRecent") }}</p>
  </div>
</template>

<style scoped>
.inspector { display: grid; gap: 14px; min-width: 0; }
.inspector-head { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.head-links { display: flex; gap: 6px; flex-wrap: wrap; margin-left: auto; }
.flag { font-size: 22px; line-height: 1; }
.ip-text { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 16px; font-weight: 600; overflow-wrap: anywhere; }
.ext-link {
  display: inline-flex; align-items: center; gap: 5px; height: 26px; padding: 0 9px;
  border: 1px solid var(--s-border); border-radius: 999px; background: var(--s-bg-surface);
  color: var(--s-text-secondary); font-size: 11px; text-decoration: none;
}
.ext-link:hover { color: var(--s-text); border-color: var(--s-border-focus); background: var(--s-bg-hover); }
.ext-link .mdi { font-size: 14px; }
.signals { display: flex; gap: 6px; flex-wrap: wrap; }
.stats { display: grid; gap: 10px; grid-template-columns: repeat(auto-fit, minmax(120px, 1fr)); }
.stat { display: grid; gap: 2px; padding: 9px 11px; border: 1px solid var(--s-border); border-radius: 10px; background: var(--s-bg-surface-alt); }
.stat span { font-size: 11px; color: var(--s-text-secondary); }
.stat strong { font-size: 16px; font-variant-numeric: tabular-nums; }
.stat strong.bad { color: var(--s-danger); }
.stat strong.stamp { font-size: 12px; font-weight: 550; }
.block { display: grid; gap: 8px; align-content: start; }
.block h3 { margin: 0; font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.06em; color: var(--s-text-muted); }
.top-grid { display: grid; gap: 16px; grid-template-columns: repeat(auto-fit, minmax(min(240px, 100%), 1fr)); }
.grid { display: grid; gap: 16px; grid-template-columns: repeat(auto-fit, minmax(min(210px, 100%), 1fr)); }
.location { display: grid; gap: 8px; font-size: 12px; align-content: start; }
.location dl { display: grid; grid-template-columns: auto minmax(0, 1fr); gap: 4px 12px; margin: 0; }
.location dl div { display: contents; }
.location dt { color: var(--s-text-muted); }
.location dd { margin: 0; text-align: right; overflow-wrap: anywhere; }
.location-foot { display: flex; gap: 8px; }
.map-link { display: inline-flex; align-items: center; gap: 5px; font-size: 12px; color: var(--s-accent); }
.mini-map { border: 1px solid var(--s-border); border-radius: 10px; overflow: hidden; background: var(--s-bg-surface-alt); }
.mini-map svg { display: block; width: 100%; height: auto; }
.mini-map .land { fill: var(--s-border); opacity: 0.75; }
.mini-map .pin-ring { fill: color-mix(in srgb, var(--s-accent) 22%, transparent); stroke: var(--s-accent); stroke-width: 1; }
.mini-map .pin-dot { fill: var(--s-accent); }
.shodan .shodan-rows { display: grid; grid-template-columns: auto minmax(0, 1fr); gap: 4px 10px; margin: 0; font-size: 12px; }
.shodan-rows div { display: contents; }
.shodan-rows dt { color: var(--s-text-muted); white-space: nowrap; }
.shodan-rows dd { margin: 0; overflow-wrap: anywhere; }
.vulns { color: var(--s-danger); }
.mix-bar { display: flex; height: 8px; border-radius: 999px; overflow: hidden; background: var(--s-bg-hover); }
.mix-bar span { display: block; height: 100%; }
.dot { display: inline-block; width: 7px; height: 7px; border-radius: 50%; margin-right: 5px; }
.rank { display: grid; gap: 6px; margin: 0; padding: 0; list-style: none; }
.rank li { display: grid; grid-template-columns: minmax(0, 1fr) 70px 46px; align-items: center; gap: 8px; font-size: 12px; }
.rank li:has(.count:last-child) { grid-template-columns: minmax(0, 1fr) 46px; }
.bar { height: 5px; border-radius: 999px; background: var(--s-bg-hover); overflow: hidden; }
.bar span { display: block; height: 100%; border-radius: 999px; background: var(--s-accent); }
.count { text-align: right; color: var(--s-text-secondary); font-variant-numeric: tabular-nums; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
.ellipsis { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.muted { color: var(--s-text-secondary); }
.small { font-size: 12px; }
.recent-wrap { overflow-x: auto; border: 1px solid var(--s-border); border-radius: 10px; }
.mini { width: 100%; border-collapse: collapse; font-size: 12px; }
.mini th { text-align: left; padding: 7px 9px; font-size: 10px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--s-text-muted); border-bottom: 1px solid var(--s-border); white-space: nowrap; }
.mini td { padding: 6px 9px; border-bottom: 1px solid var(--s-border-light); white-space: nowrap; max-width: 260px; }
.mini tr:last-child td { border-bottom: 0; }
.footer-links { display: flex; gap: 8px; flex-wrap: wrap; }
.actions { display: flex; gap: 8px; flex-wrap: wrap; }
.confirm { display: grid; gap: 8px; padding: 10px 12px; border: 1px solid var(--s-border); border-radius: 10px; background: var(--s-bg-surface-alt); font-size: 13px; }
.confirm p { margin: 0; }
</style>
