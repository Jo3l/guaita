<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
// Details of one live request selected from the map feed or a route pulse.
import type { TrafficRequest } from "~/types/monitoring";
import { useGeo } from "~/composables/useGeo";
import { classColor, dateTime } from "~/utils/monitoring";
import { formatBytes } from "~/utils/bytes";

const props = defineProps<{ request: TrafficRequest }>();
const emit = defineEmits<{ close: []; inspect: [ip: string] }>();
const { t } = useI18n();
const { info } = useGeo();

const geo = computed(() => info(props.request.ip));
const place = computed(() =>
  [
    geo.value?.city || props.request.city,
    geo.value?.country || props.request.country,
  ]
    .filter(Boolean)
    .join(", "),
);
const path = computed(() =>
  props.request.query ? `${props.request.uri}?${props.request.query}` : props.request.uri,
);
const asn = computed(() => {
  const number = geo.value?.asn;
  if (!number) return "";
  return [`AS${number}`, geo.value?.org].filter(Boolean).join(" ");
});
</script>

<template>
  <div class="request-card">
    <header class="card-head">
      <span class="status" :style="{ background: classColor(request.status) }">{{ request.status }}</span>
      <strong class="mono title">{{ request.method }} {{ path }}</strong>
      <button type="button" class="close" :title="$t('common.close')" @click="emit('close')">
        <span class="mdi mdi-close" />
      </button>
    </header>
    <dl>
      <div><dt>{{ $t("map.requestTime") }}</dt><dd class="mono">{{ dateTime(request.ts_ms) }}</dd></div>
      <div><dt>{{ $t("accessLogs.colHost") }}</dt><dd class="mono">{{ request.host }}</dd></div>
      <div><dt>{{ $t("accessLogs.colIp") }}</dt><dd><IpDetails :ip="request.ip" /></dd></div>
      <div v-if="place"><dt>{{ $t("map.location") }}</dt><dd>{{ place }}</dd></div>
      <div v-if="asn"><dt>{{ $t("ip.asn") }}</dt><dd>{{ asn }}</dd></div>
      <div><dt>{{ $t("accessLogs.colBytes") }}</dt><dd>{{ formatBytes(request.bytes) }}</dd></div>
      <div><dt>{{ $t("accessLogs.colTimeTaken") }}</dt><dd class="mono">{{ request.rt_ms !== null ? `${Math.round(request.rt_ms)} ms` : "—" }}</dd></div>
      <div><dt>{{ $t("accessLogs.colGeo") }}</dt><dd>{{ geo?.flag ?? "" }} {{ geo?.code || request.country_code || "—" }}</dd></div>
    </dl>
    <footer>
      <SButton size="sm" icon="mdi-radar" :label="$t('map.inspectIp')" @click="emit('inspect', request.ip)" />
    </footer>
  </div>
</template>


<style scoped>
.request-card { display: grid; gap: 8px; font-size: 12px; }
.card-head { display: flex; align-items: center; gap: 7px; min-width: 0; }
.status {
  display: grid; place-items: center; min-width: 34px; height: 20px; padding: 0 6px;
  border-radius: 6px; color: var(--s-text-inverse); font-size: 10px; font-weight: 650;
}
.title { flex: 1 1 auto; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: 12px; font-weight: 600; }
.close {
  display: grid; place-items: center; width: 24px; height: 24px; border: 0; border-radius: 7px;
  background: transparent; color: var(--s-text-secondary); cursor: pointer; font-size: 15px;
}
.close:hover { background: var(--s-bg-hover); color: var(--s-text); }
dl { display: grid; gap: 4px; margin: 0; }
dl div { display: grid; grid-template-columns: 90px minmax(0, 1fr); gap: 8px; align-items: center; }
dt { color: var(--s-text-muted); font-size: 10px; text-transform: uppercase; letter-spacing: 0.04em; }
dd { margin: 0; overflow-wrap: anywhere; text-align: right; }
footer { display: flex; justify-content: flex-end; padding-top: 4px; border-top: 1px solid var(--s-border-light); }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
</style>
