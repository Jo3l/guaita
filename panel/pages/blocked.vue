<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
// IPs bloqueadas: bans automáticos de las reglas y bloqueos manuales, en un solo sitio.
import type { Ban, RulesOverview } from "~/types/rules";
import { actionLabelKey, formatDuration } from "~/utils/rules";

const { t, locale } = useI18n();

const overview = ref<RulesOverview | null>(null);
const hosts = ref<{ id: string; hostname: string }[]>([]);
const loading = ref(true);
const error = ref<string | null>(null);

const manualIp = ref("");
const manualReason = ref("");
const manualTtl = ref(3600);
const manualBusy = ref(false);

const bans = computed(() => overview.value?.bans ?? []);
const recent = computed(() => overview.value?.recent ?? []);

const ttls = computed(() =>
  [3600, 21_600, 86_400, 604_800].map((value) => ({ label: formatDuration(value), value })),
);

const ttlOptions = computed(() => ttls.value);

const banColumns = computed(() => [
  { key: "ip", label: t("actions.colIp"), width: 138 },
  { key: "host", label: t("actions.colHost"), width: 150 },
  { key: "rule_name", label: t("actions.colRule"), width: "26%" },
  { key: "created_at_ms", label: t("actions.colSince"), width: 118 },
  { key: "until_ms", label: t("actions.colUntil"), width: 118 },
  { key: "evidence", label: t("actions.colEvidence"), width: 74 },
  { key: "row-actions", label: "", width: 82, align: "right" as const },
]);

const hitColumns = computed(() => [
  { key: "ts_ms", label: t("actions.colTime"), width: 96 },
  { key: "rule_name", label: t("actions.colRule"), minWidth: 180 },
  { key: "host_id", label: t("actions.colHost"), width: 120 },
  { key: "ip", label: t("actions.colIp"), width: 140 },
  { key: "request", label: t("actions.colRequest"), minWidth: 220 },
  { key: "status", label: t("actions.colStatus"), width: 70 },
  { key: "action", label: t("actions.colEffect"), width: 100 },
]);

function message(err: unknown) {
  return err instanceof Error ? err.message : String(err);
}

function hostLabel(id: string) {
  if (!id) return t("actions.allHosts");
  return hosts.value.find((host) => host.id === id)?.hostname ?? id;
}

async function load(quiet = false) {
  if (!quiet) loading.value = true;
  try {
    const [data, hostData] = await Promise.all([
      apiJson<RulesOverview>("/admin/api/rules"),
      apiJson<{ hosts: { id: string; hostname: string }[] }>("/admin/api/hosts"),
    ]);
    overview.value = data;
    hosts.value = hostData.hosts;
    error.value = null;
  } catch (err) {
    error.value = message(err);
  } finally {
    loading.value = false;
  }
}

function formatDateTime(ms: number) {
  if (!ms) return "—";
  return new Date(ms).toLocaleString(locale.value, { dateStyle: "short", timeStyle: "short" });
}

function formatTime(ms: number) {
  if (!ms) return "—";
  return new Date(ms).toLocaleTimeString(locale.value, {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

async function unban(ban: Ban) {
  try {
    await apiJson(`/admin/api/bans/${encodeURIComponent(ban.ip)}`, { method: "DELETE" });
    await load();
  } catch (err) {
    error.value = message(err);
  }
}

async function banManual() {
  const ip = manualIp.value.trim();
  if (!ip) return;
  manualBusy.value = true;
  try {
    await apiJson("/admin/api/bans", {
      method: "POST",
      body: JSON.stringify({
        ip,
        ttl_s: Number(manualTtl.value) || 3600,
        reason: manualReason.value.trim() || t("actions.manualReasonDefault"),
      }),
    });
    manualIp.value = "";
    manualReason.value = "";
    await load();
  } catch (err) {
    error.value = message(err);
  } finally {
    manualBusy.value = false;
  }
}

let timer: ReturnType<typeof setInterval> | null = null;

onMounted(() => {
  void load();
  timer = setInterval(() => {
    if (document.visibilityState === "visible") void load(true);
  }, 20_000);
});

onBeforeUnmount(() => {
  if (timer) clearInterval(timer);
});
</script>

<template>
  <div class="page">
    <AppPageHeader :title="$t('blocked.title')" :subtitle="$t('blocked.subtitle')" />

    <SAlert v-if="error" variant="error" closable class="block-alert">{{ error }}</SAlert>

    <section class="stats">
      <AppStat
        :label="$t('actions.statBans')"
        :value="overview?.stats.bans ?? '—'"
        :hint="$t('actions.statBansHint', { n: overview?.stats.nginx_bans ?? 0 })"
        icon="mdi-account-off-outline"
        tone="warning"
      />
      <AppStat
        :label="$t('actions.statBlocked')"
        :value="overview?.stats.blocked_24h ?? '—'"
        icon="mdi-cancel"
        tone="danger"
      />
    </section>

    <AppPanel :title="$t('actions.bansTitle')" :subtitle="$t('actions.bansSub')">
      <div class="manual">
        <SInput v-model="manualIp" :placeholder="$t('actions.manualIp')" />
        <SSelect :model-value="manualTtl" :options="ttlOptions" @update:model-value="manualTtl = Number($event)" />
        <SInput v-model="manualReason" :placeholder="$t('actions.manualReason')" />
        <SButton
          size="sm"
          variant="danger"
          icon="mdi-cancel"
          :label="$t('actions.manualBan')"
          :loading="manualBusy"
          :disabled="!manualIp.trim()"
          @click="banManual"
        />
      </div>

      <STable :data="bans" :columns="banColumns" row-key="ip" :max-height="380" :loading="loading">
        <template #cell-ip="{ row }"><span class="mono">{{ row.ip }}</span><STag v-if="row.manual" size="sm" variant="danger">{{ $t("actions.manual") }}</STag></template>
        <template #cell-host="{ row }"><span class="mono">{{ hostLabel(row.host_id) }}</span></template>
        <template #cell-rule_name="{ row }"><span>{{ row.rule_name }}</span><span class="muted block small">{{ row.reason }}</span></template>
        <template #cell-created_at_ms="{ row }"><span class="mono muted">{{ formatDateTime(row.created_at_ms) }}</span></template>
        <template #cell-until_ms="{ row }"><span class="mono">{{ formatDateTime(row.until_ms) }}</span></template>
        <template #cell-evidence="{ row }"><span class="mono">{{ row.evidence.length }}</span></template>
        <template #cell-row-actions="{ row }"><SButton size="mini" :label="$t('actions.unban')" @click="unban(row)" /></template>
        <template #empty>{{ $t("actions.emptyBans") }}</template>
      </STable>
    </AppPanel>

    <AppPanel :title="$t('actions.activityTitle')" :subtitle="$t('actions.activitySub')" flush>
      <STable :data="recent" :columns="hitColumns" :max-height="380" :loading="loading && !recent.length">
        <template #cell-ts_ms="{ row }"><span class="mono muted">{{ formatTime(row.ts_ms) }}</span></template>
        <template #cell-rule_name="{ row }"><span class="hit-rule">{{ row.rule_name }}</span><STag v-if="row.simulated" size="sm" variant="warning">{{ $t("actions.dryRun") }}</STag></template>
        <template #cell-host_id="{ row }"><span class="mono">{{ hostLabel(row.host_id) }}</span></template>
        <template #cell-ip="{ row }"><span class="mono">{{ row.ip || "—" }}</span></template>
        <template #cell-request="{ row }"><span class="mono ellipsis">{{ row.method }} {{ row.path }}</span></template>
        <template #cell-status="{ row }"><span class="mono">{{ row.status ?? "—" }}</span></template>
        <template #cell-action="{ row }"><STag size="sm" :variant="row.simulated ? 'warning' : 'default'">{{ $t(actionLabelKey(row.action)) }}</STag></template>
        <template #empty>{{ $t("actions.emptyActivity") }}</template>
      </STable>
    </AppPanel>
  </div>
</template>

<style scoped>
.page { display: grid; gap: 16px; }
.block-alert { margin: 0; }
.stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 14px; }
.muted { color: var(--s-text-secondary); }
.small { font-size: 12px; }
.block { display: block; }
.mono { font-family: var(--s-font-mono, ui-monospace, monospace); }
.hit-rule { margin-right: 6px; }
.ellipsis { display: inline-block; max-width: 100%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.manual { display: grid; grid-template-columns: minmax(160px, 1fr) 110px minmax(160px, 1.4fr) auto; gap: 8px; margin-bottom: 12px; align-items: center; }
@media (max-width: 900px) {
  .manual { grid-template-columns: 1fr 1fr; }
}
</style>
