<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
// Firewall: automatic bans from the rules, manual blocks and the feed other firewalls pull.
import type { Ban, BanHistory, BanRecord, Challenge, ProfileBan, RulesOverview } from "~/types/rules";
import type { ListMode, ListPayload, ListSource } from "~/composables/useLists";
import { actionLabelKey, formatDuration } from "~/utils/rules";

// The old name stays as an alias so bookmarks and links keep working.
definePageMeta({ alias: ["/blocked"] });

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
/** Bans that name the visitor's cookie instead of the address. */
const profiles = computed(() => overview.value?.profiles ?? []);

/** Addresses solving a proof of work instead of being banned (a shared NAT is innocent). */
const challenges = ref<Challenge[]>([]);
const challengeColumns = computed(() => [
  { key: "ip", label: t("actions.colIp"), width: 150 },
  { key: "rule_name", label: t("actions.colRule"), width: "30%" },
  { key: "created_at_ms", label: t("actions.colSince"), width: 118 },
  { key: "until_ms", label: t("actions.colUntil"), width: 118 },
  { key: "row-actions", label: "", width: 82, align: "right" as const },
]);
const recent = computed(() => overview.value?.recent ?? []);

const ttls = computed(() =>
  [3600, 21_600, 86_400, 604_800].map((value) => ({ label: formatDuration(value), value })),
);

const ttlOptions = computed(() => ttls.value);

const banColumns = computed(() => [
  { key: "ip", label: t("actions.colIp"), width: 150 },
  { key: "host", label: t("actions.colHost"), width: 150 },
  { key: "rule_name", label: t("actions.colRule"), width: "26%" },
  { key: "created_at_ms", label: t("actions.colSince"), width: 118 },
  { key: "until_ms", label: t("actions.colUntil"), width: 118 },
  { key: "evidence", label: t("actions.colEvidence"), width: 74 },
  { key: "row-actions", label: "", width: 124, align: "right" as const },
]);

const profileColumns = computed(() => [
  { key: "id", label: t("actions.colVisitor"), width: 116 },
  { key: "host", label: t("actions.colHost"), width: 130 },
  { key: "rule_name", label: t("actions.colRule"), width: "24%" },
  { key: "ips", label: t("actions.colSeenFrom"), width: 150 },
  { key: "created_at_ms", label: t("actions.colSince"), width: 118 },
  { key: "until_ms", label: t("actions.colUntil"), width: 118 },
  { key: "strikes", label: t("actions.colStrikes"), width: 84 },
  { key: "row-actions", label: "", width: 124, align: "right" as const },
]);

const hitColumns = computed(() => [
  { key: "ts_ms", label: t("actions.colTime"), width: 96 },
  { key: "rule_name", label: t("actions.colRule"), minWidth: 180 },
  { key: "host_id", label: t("actions.colHost"), width: 120 },
  { key: "ip", label: t("actions.colIp"), width: 150 },
  { key: "request", label: t("actions.colRequest"), minWidth: 220 },
  { key: "status", label: t("actions.colStatus"), width: 70 },
  { key: "action", label: t("actions.colEffect"), width: 100 },
]);

// The bans that already happened: a ban expiring (or being lifted) does not erase the answer
// to "what blocked that address?".
const banHistory = ref<BanRecord[]>([]);
const historyOnDisk = ref(true);

const historyColumns = computed(() => [
  { key: "ip", label: t("actions.colIp"), width: 150 },
  { key: "host_id", label: t("actions.colHost"), width: 130 },
  { key: "rule_name", label: t("actions.colRule"), width: "26%" },
  { key: "created_at_ms", label: t("actions.colTime"), width: 118 },
  { key: "duration", label: t("actions.colDuration"), width: 96 },
  { key: "strikes", label: t("actions.colStrikes"), width: 84 },
]);

const historyRows = computed(() =>
  banHistory.value.map((row, index) => ({
    ...row,
    key: `${row.ip}-${row.created_at_ms}-${index}`,
    duration: formatDuration(Math.max(1, Math.round((row.until_ms - row.created_at_ms) / 1000))),
  })),
);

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
    const [data, hostData, history, pending] = await Promise.all([
      apiJson<RulesOverview>("/admin/api/rules"),
      apiJson<{ hosts: { id: string; hostname: string }[] }>("/admin/api/hosts"),
      apiJson<BanHistory>("/admin/api/bans/history"),
      apiJson<{ challenges: Challenge[] }>("/admin/api/challenges"),
    ]);
    overview.value = data;
    hosts.value = hostData.hosts;
    banHistory.value = history.entries;
    historyOnDisk.value = history.on_disk;
    challenges.value = pending.challenges;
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

function visitor(id: string) {
  // The full id is in the title: it is 32 hex characters and would break every column.
  return id ? `…${id.slice(-8)}` : "—";
}

async function liftChallenge(entry: Challenge) {
  try {
    await apiJson(`/admin/api/challenges/${encodeURIComponent(entry.ip)}`, { method: "DELETE" });
    await load();
  } catch (err) {
    error.value = message(err);
  }
}

async function unbanProfile(ban: ProfileBan) {
  try {
    await apiJson(`/admin/api/profiles/${encodeURIComponent(ban.id)}`, { method: "DELETE" });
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

// --- Kernel enforcement (nftables) -----------------------------------------------------------
const {
  state: firewall,
  load: loadFirewall,
  setEnabled: setFirewall,
  flush: flushFirewall,
} = useFirewall();
const firewallBusy = ref(false);
const firewallError = ref<string | null>(null);
const firewallNotice = ref<string | null>(null);

async function toggleFirewall(enabled: boolean) {
  firewallBusy.value = true;
  firewallError.value = null;
  firewallNotice.value = null;
  try {
    await setFirewall(enabled);
    firewallNotice.value = enabled ? t("firewall.kernelOn") : t("firewall.kernelOff");
  } catch (err) {
    firewallError.value = message(err);
  } finally {
    firewallBusy.value = false;
    await loadFirewall().catch(() => undefined);
  }
}

async function emptyKernelSet() {
  firewallBusy.value = true;
  firewallError.value = null;
  firewallNotice.value = null;
  try {
    await flushFirewall();
    firewallNotice.value = t("firewall.kernelFlushed");
  } catch (err) {
    firewallError.value = message(err);
  } finally {
    firewallBusy.value = false;
  }
}

// --- Kernel bans: why the switch is off, in the operator's terms -------------------------------
// `missing`, `permission` and `kernel` are different evenings of work: name the one that applies.
// The message follows what was measured, not a guess about the platform: "no capability" and
// "capability present and the kernel still refuses" send the operator to different places.
const kernelUnavailableText = computed(() => {
  const why = firewall.value?.unavailable;
  if (!why) return t("firewall.kernelUnavailable");
  if (why.kind === "missing") return t("firewall.kernelMissing");
  if (!why.net_admin) {
    return why.kind === "permission" ? t("firewall.kernelPermission") : t("firewall.kernelNeedsCap");
  }
  if (why.kind === "kernel") return t("firewall.kernelRefused");
  return t("firewall.kernelUnavailable");
});

// --- Community lists: addresses other people already know are bad, dry run by default ----------
const {
  sources: listSources,
  presets: listPresets,
  load: loadLists,
  save: saveLists,
  refresh: refreshList,
  refreshAll: refreshLists,
  clear: clearListBans,
} = useLists();
const listBusy = ref(false);
const listError = ref<string | null>(null);
const listNotice = ref<string | null>(null);
const listDraft = reactive({ name: "", url: "", threshold: 0 });

function listPayload(source: ListSource, patch: Partial<ListPayload> = {}): ListPayload {
  return {
    id: source.id,
    name: source.name,
    url: source.url,
    kind: source.kind,
    mode: source.mode,
    enabled: source.enabled,
    ttl_hours: source.ttl_hours,
    threshold: source.threshold,
    key: "",
    ...patch,
  };
}

async function runLists(work: () => Promise<void>) {
  listBusy.value = true;
  listError.value = null;
  listNotice.value = null;
  try {
    await work();
  } catch (err) {
    listError.value = message(err);
  } finally {
    listBusy.value = false;
  }
}

function addPreset(id: string) {
  const preset = listPresets.value.find((item) => item.id === id);
  if (!preset) return;
  void runLists(async () => {
    await saveLists([
      ...listSources.value.map((source) => listPayload(source)),
      {
        id: preset.id,
        name: preset.name,
        url: preset.url,
        kind: preset.kind,
        mode: "dry_run",
        enabled: false,
        ttl_hours: 24,
        threshold: preset.threshold,
        key: "",
      },
    ]);
    listNotice.value = t("firewall.listsAdded", { name: preset.name });
  });
}

function addCustomList() {
  void runLists(async () => {
    await saveLists([
      ...listSources.value.map((source) => listPayload(source)),
      {
        id: "",
        name: listDraft.name.trim(),
        url: listDraft.url.trim(),
        kind: "text",
        mode: "dry_run",
        enabled: false,
        ttl_hours: 24,
        threshold: 0,
        key: "",
      },
    ]);
    listDraft.name = "";
    listDraft.url = "";
  });
}

function setListMode(source: ListSource, mode: string) {
  void runLists(async () => {
    await saveLists(
      listSources.value.map((item) =>
        item.id === source.id ? listPayload(item, { mode: mode as ListMode }) : listPayload(item),
      ),
    );
  });
}

function toggleList(source: ListSource, enabled: boolean) {
  void runLists(async () => {
    await saveLists(
      listSources.value.map((item) =>
        item.id === source.id ? listPayload(item, { enabled }) : listPayload(item),
      ),
    );
  });
}

function setListThreshold(source: ListSource, threshold: number) {
  void runLists(async () => {
    await saveLists(
      listSources.value.map((item) =>
        item.id === source.id ? listPayload(item, { threshold }) : listPayload(item),
      ),
    );
  });
}

function removeList(source: ListSource) {
  void runLists(async () => {
    await saveLists(
      listSources.value
        .filter((item) => item.id !== source.id)
        .map((item) => listPayload(item)),
    );
  });
}

function refreshOneList(source: ListSource) {
  void runLists(async () => {
    await refreshList(source.id);
    const report = listSources.value.find((item) => item.id === source.id)?.last;
    listNotice.value = report
      ? t("firewall.listsReport", {
          found: report.found,
          banned: report.banned,
          skipped: report.skipped_private,
        })
      : t("firewall.listsRefreshed");
  });
}

function refreshAllLists() {
  void runLists(async () => {
    await refreshLists();
    listNotice.value = t("firewall.listsRefreshed");
  });
}

function clearCommunityBans() {
  void runLists(async () => {
    const removed = await clearListBans();
    listNotice.value = t("firewall.listsCleared", { count: removed });
  });
}

// --- Cloudflare Lists: the block happens at the edge when the site sits behind Cloudflare ------
const {
  state: cloudflare,
  load: loadCloudflare,
  save: saveCloudflare,
  sync: syncCloudflare,
} = useCloudflare();
const cfDraft = reactive({ account_id: "", list_id: "", token: "" });
const cfBusy = ref(false);
const cfError = ref<string | null>(null);
const cfNotice = ref<string | null>(null);

async function persistCloudflare(patch: Parameters<typeof saveCloudflare>[0], notice?: string) {
  cfBusy.value = true;
  cfError.value = null;
  cfNotice.value = null;
  try {
    await saveCloudflare(patch);
    if (notice) cfNotice.value = notice;
    cfDraft.token = "";
    return true;
  } catch (err) {
    cfError.value = message(err);
    return false;
  } finally {
    cfBusy.value = false;
  }
}

function saveCloudflareForm() {
  return persistCloudflare(
    {
      account_id: cfDraft.account_id,
      list_id: cfDraft.list_id,
      token: cfDraft.token,
      enabled: cloudflare.value?.enabled ?? false,
    },
    t("firewall.cfSaved"),
  );
}

function toggleCloudflare(enabled: boolean) {
  return persistCloudflare({ enabled }, enabled ? t("firewall.cfOn") : t("firewall.cfOff"));
}

async function syncCloudflareNow() {
  cfBusy.value = true;
  cfError.value = null;
  cfNotice.value = null;
  try {
    const count = await syncCloudflare();
    cfNotice.value = t("firewall.cfSynced", { count });
  } catch (err) {
    cfError.value = message(err);
  } finally {
    cfBusy.value = false;
  }
}

async function forgetCloudflare() {
  if (!(await persistCloudflare({ forget: true }, t("firewall.cfForgotten")))) return;
  cfDraft.account_id = "";
  cfDraft.list_id = "";
}

// --- Ban feed: the read-only token a router or a firewall uses to pull this list -------------
const {
  state: feed,
  issued: feedToken,
  load: loadFeed,
  issue: issueFeedToken,
  revoke: revokeFeedToken,
} = useFeed();
const feedBusy = ref(false);
const feedError = ref<string | null>(null);
const feedCopied = ref(false);

/** The URL a router would carry, with the token it was just given. */
const feedUrl = computed(() => {
  if (!feedToken.value || typeof window === "undefined") return "";
  return `${window.location.origin}/admin/api/bans/feed?token=${feedToken.value}`;
});

async function issueFeed() {
  feedBusy.value = true;
  feedError.value = null;
  feedCopied.value = false;
  try {
    await issueFeedToken();
  } catch (err) {
    feedError.value = message(err);
  } finally {
    feedBusy.value = false;
  }
}

async function revokeFeed() {
  feedBusy.value = true;
  feedError.value = null;
  try {
    await revokeFeedToken();
  } catch (err) {
    feedError.value = message(err);
  } finally {
    feedBusy.value = false;
  }
}

// --- Ready-to-run script: address and token already in it, generated on demand -----------------
const scriptKind = ref("routeros");
const scriptBusy = ref(false);
const scriptOptions = computed(() => [
  { value: "routeros", label: t("firewall.scriptRouteros") },
  { value: "shell", label: t("firewall.scriptShell") },
]);

async function downloadScript() {
  if (typeof window === "undefined") return;
  scriptBusy.value = true;
  feedError.value = "";
  try {
    const query = new URLSearchParams({
      kind: scriptKind.value,
      set: "guaita_banned",
      base: window.location.origin,
    });
    const res = await fetch(`/admin/api/feed/script?${query.toString()}`, {
      credentials: "same-origin",
    });
    if (!res.ok) {
      const why = await res.json().catch(() => ({}));
      throw new Error(why.error || `HTTP ${res.status}`);
    }
    const blob = await res.blob();
    const name = scriptKind.value === "routeros" ? "guaita-routeros.rsc" : "guaita-feed.sh";
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = name;
    link.click();
    URL.revokeObjectURL(link.href);
  } catch (err) {
    feedError.value = message(err);
  } finally {
    scriptBusy.value = false;
  }
}

async function copyFeedUrl() {
  try {
    await navigator.clipboard.writeText(feedUrl.value);
    feedCopied.value = true;
    setTimeout(() => (feedCopied.value = false), 2000);
  } catch (err) {
    feedError.value = message(err);
  }
}

let timer: ReturnType<typeof setInterval> | null = null;

onMounted(() => {
  void load();
  void loadFeed().catch((err) => (feedError.value = message(err)));
  void loadFirewall().catch((err) => (firewallError.value = message(err)));
  void loadLists().catch((err) => (listError.value = message(err)));
  void loadCloudflare()
    .then(() => {
      cfDraft.account_id = cloudflare.value?.account_id ?? "";
      cfDraft.list_id = cloudflare.value?.list_id ?? "";
    })
    .catch((err) => (cfError.value = message(err)));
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
    <AppPageHeader :title="$t('firewall.title')" :subtitle="$t('firewall.subtitle')" />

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

    <AppPanel :title="$t('firewall.kernelTitle')" :subtitle="$t('firewall.kernelSub')">
      <SAlert v-if="firewallError" variant="error" closable class="block-alert">{{ firewallError }}</SAlert>
      <SAlert v-if="firewallNotice" variant="success" closable class="block-alert">{{ firewallNotice }}</SAlert>
      <SAlert v-if="firewall?.guard.blocked" variant="warning" class="block-alert">
        {{ firewall.guard.reason }}
      </SAlert>
      <SAlert v-else-if="firewall && !firewall.available" variant="warning" class="block-alert">
        {{ kernelUnavailableText }}
      </SAlert>
      <SAlert v-if="firewall?.last_error" variant="error" closable class="block-alert mono small">
        {{ firewall.last_error }}
      </SAlert>

      <div class="kernel">
        <SSwitch
          :model-value="firewall?.enabled ?? false"
          :disabled="firewallBusy || !firewall?.available || firewall?.guard.blocked"
          @update:model-value="toggleFirewall(Boolean($event))"
        />
        <span>{{ $t("firewall.kernelEnable") }}</span>
        <span class="grow" />
        <STag v-if="firewall?.enabled" size="sm" variant="success">
          {{ $t("firewall.kernelPorts", { ports: (firewall?.ports ?? []).join(", ") }) }}
        </STag>
        <SButton
          v-if="firewall?.enabled"
          size="sm"
          variant="danger"
          :label="$t('firewall.kernelFlush')"
          :loading="firewallBusy"
          @click="emptyKernelSet"
        />
      </div>
      <p class="muted small">{{ $t("firewall.kernelHint") }}</p>
    </AppPanel>

    <AppPanel :title="$t('firewall.listsTitle')" :subtitle="$t('firewall.listsSub')">
      <SAlert v-if="listError" variant="error" closable class="block-alert">{{ listError }}</SAlert>
      <SAlert v-if="listNotice" variant="success" closable class="block-alert">{{ listNotice }}</SAlert>

      <div v-if="listSources.length" class="rows">
        <div v-for="source in listSources" :key="source.id" class="list-row">
          <STag size="sm">{{ source.kind }}</STag>
          <span class="name">
            <strong>{{ source.name }}</strong>
            <span class="muted small mono block">{{ source.url }}</span>
            <span v-if="source.last" class="muted small block">
              <template v-if="source.last.error">{{ source.last.error }}</template>
              <template v-else>
                {{ $t("firewall.listsLast", {
                  found: source.last.found,
                  banned: source.last.banned,
                  skipped: source.last.skipped_private,
                  when: new Date(source.last.at_ms).toLocaleString(),
                }) }}
              </template>
            </span>
          </span>
          <SSelect
            :model-value="source.mode"
            :options="[
              { label: $t('firewall.listsDryRun'), value: 'dry_run' },
              { label: $t('firewall.listsEnforce'), value: 'enforce' },
            ]"
            @update:model-value="setListMode(source, String($event))"
          />
          <SInput
            v-if="source.kind !== 'text'"
            :model-value="String(source.threshold)"
            class="threshold"
            @update:model-value="setListThreshold(source, Number($event) || 0)"
          />
          <span v-else class="threshold muted small">{{ $t("firewall.listsNoScore") }}</span>
          <SSwitch
            :model-value="source.enabled"
            :disabled="listBusy"
            @update:model-value="toggleList(source, Boolean($event))"
          />
          <SButton
            size="mini"
            :label="$t('firewall.listsRefresh')"
            :loading="listBusy"
            @click="refreshOneList(source)"
          />
          <SButton
            size="mini"
            variant="text"
            :label="$t('firewall.listsRemove')"
            :disabled="listBusy"
            @click="removeList(source)"
          />
        </div>
      </div>
      <p v-else class="muted small">{{ $t("firewall.listsEmpty") }}</p>

      <div class="list-add">
        <SSelect
          :model-value="''"
          :options="listPresets.map((p) => ({ label: p.name, value: p.id }))"
          :placeholder="$t('firewall.listsPreset')"
          @update:model-value="addPreset(String($event))"
        />
        <SInput v-model="listDraft.name" :placeholder="$t('firewall.listsName')" />
        <SInput v-model="listDraft.url" :placeholder="$t('firewall.listsUrl')" />
        <SButton
          size="sm"
          icon="mdi-plus"
          :label="$t('firewall.listsAddCustom')"
          :disabled="!listDraft.url.trim() || !listDraft.name.trim() || listBusy"
          @click="addCustomList"
        />
      </div>
      <div class="kernel">
        <SButton
          size="mini"
          :label="$t('firewall.listsRefreshAll')"
          :loading="listBusy"
          @click="refreshAllLists"
        />
        <SButton
          size="mini"
          variant="danger"
          :label="$t('firewall.listsClear')"
          :loading="listBusy"
          @click="clearCommunityBans"
        />
        <span class="muted small">{{ $t("firewall.listsHint") }}</span>
      </div>
    </AppPanel>

    <AppPanel :title="$t('firewall.cfTitle')" :subtitle="$t('firewall.cfSub')">
      <SAlert v-if="cfError" variant="error" closable class="block-alert">{{ cfError }}</SAlert>
      <SAlert v-if="cfNotice" variant="success" closable class="block-alert">{{ cfNotice }}</SAlert>
      <SAlert v-if="cloudflare?.last_error" variant="error" closable class="block-alert mono small">
        {{ cloudflare.last_error }}
      </SAlert>

      <div class="cf-form">
        <SInput v-model="cfDraft.account_id" :placeholder="$t('firewall.cfAccount')" />
        <SInput v-model="cfDraft.list_id" :placeholder="$t('firewall.cfList')" />
        <SInput
          v-model="cfDraft.token"
          type="password"
          :placeholder="
            cloudflare?.configured ? $t('firewall.cfTokenKept', { hint: cloudflare?.token_hint }) : $t('firewall.cfToken')
          "
        />
        <SButton size="sm" :label="$t('firewall.cfSave')" :loading="cfBusy" @click="saveCloudflareForm" />
        <SButton
          v-if="cloudflare?.configured"
          size="sm"
          variant="text"
          :label="$t('firewall.cfForget')"
          :disabled="cfBusy"
          @click="forgetCloudflare"
        />
      </div>

      <template v-if="cloudflare?.configured">
        <div class="kernel">
          <SSwitch
            :model-value="cloudflare.enabled"
            :disabled="cfBusy"
            @update:model-value="toggleCloudflare(Boolean($event))"
          />
          <span>{{ $t("firewall.cfEnable") }}</span>
          <span class="grow" />
          <SButton
            size="sm"
            :label="$t('firewall.cfSync')"
            :loading="cfBusy"
            @click="syncCloudflareNow"
          />
        </div>
        <p class="muted small">
          {{ $t("firewall.cfState", { list: cloudflare.list_name || cloudflare.list_id, count: cloudflare.count }) }}
        </p>
        <p v-if="cloudflare.list_name" class="mono small expr">ip.src in ${{ cloudflare.list_name }}</p>
      </template>
      <p class="muted small">{{ $t("firewall.cfHint") }}</p>
    </AppPanel>

    <AppPanel :title="$t('firewall.feedTitle')" :subtitle="$t('firewall.feedSub')">
      <SAlert v-if="feedError" variant="error" closable class="block-alert">{{ feedError }}</SAlert>

      <div class="feed">
        <div class="feed-head">
          <STag size="sm" :variant="feed?.configured ? 'success' : 'default'">
            {{ feed?.configured ? $t("firewall.feedOn") : $t("firewall.feedOff") }}
          </STag>
          <span v-if="feed?.configured" class="mono muted small">…{{ feed.token_hint }}</span>
          <span class="grow" />
          <SButton
            size="sm"
            :label="feed?.configured ? $t('firewall.feedReissue') : $t('firewall.feedIssue')"
            :loading="feedBusy"
            @click="issueFeed"
          />
          <SButton
            v-if="feed?.configured"
            size="sm"
            variant="text"
            :label="$t('firewall.feedRevoke')"
            :disabled="feedBusy"
            @click="revokeFeed"
          />
        </div>

        <div v-if="feedUrl" class="feed-url">
          <SInput :model-value="feedUrl" readonly />
          <SButton size="sm" icon="mdi-content-copy" :label="$t('firewall.feedCopy')" @click="copyFeedUrl" />
          <span v-if="feedCopied" class="ok small">{{ $t("firewall.feedCopied") }}</span>
        </div>
        <p v-if="feedUrl" class="muted small">{{ $t("firewall.feedOnce") }}</p>
        <p v-else class="muted small">{{ $t("firewall.feedFormats") }}</p>

        <div class="feed-script">
          <SSelect
            :model-value="scriptKind"
            :options="scriptOptions"
            @update:model-value="scriptKind = String($event)"
          />
          <SButton
            size="sm"
            icon="mdi-download"
            :label="$t('firewall.scriptDownload')"
            :loading="scriptBusy"
            :disabled="!feed?.configured"
            @click="downloadScript"
          />
        </div>
        <p class="muted small">{{ $t("firewall.scriptHint") }}</p>

        <details class="feed-recipes">
          <summary>{{ $t("firewall.feedRecipes") }}</summary>
          <h4>{{ $t("firewall.feedRecipeRouter") }}</h4>
          <pre>/tool fetch url="{{ feedUrl || "https://guaita.example/admin/api/bans/feed?token=…" }}&amp;format=routeros" \
  dst-path=guaita.rsc mode=https
/import file-name=guaita.rsc

# una vez por minuto:
# /system scheduler add name=guaita-feed interval=1m \
#   on-event="/tool fetch url=\"…&amp;format=routeros\" dst-path=guaita.rsc mode=https; /import file-name=guaita.rsc"</pre>
          <p class="muted small">{{ $t("firewall.feedRecipeRouterHint") }}</p>
          <h4>{{ $t("firewall.feedRecipeLinux") }}</h4>
          <pre>curl -s "{{ feedUrl || "https://guaita.example/admin/api/bans/feed?token=…" }}&amp;format=ipset" | ipset restore -exist
curl -s "{{ feedUrl || "https://guaita.example/admin/api/bans/feed?token=…" }}&amp;format=nft"   | nft -f -</pre>
          <h4>{{ $t("firewall.feedRecipeAlias") }}</h4>
          <p class="muted small">{{ $t("firewall.feedRecipeAliasText") }}</p>
        </details>
      </div>
    </AppPanel>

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

      <STable :data="bans" class="bans-table" :columns="banColumns" row-key="ip" :max-height="380" :loading="loading">
        <template #cell-ip="{ row }"><IpDetails class="mono" :ip="row.ip" /><STag v-if="row.manual" size="sm" variant="danger">{{ $t("actions.manual") }}</STag></template>
        <template #cell-host="{ row }"><span class="mono">{{ hostLabel(row.host_id) }}</span></template>
        <template #cell-rule_name="{ row }"><span>{{ row.rule_name }}</span><span class="muted block small">{{ row.reason }}</span></template>
        <template #cell-created_at_ms="{ row }"><span class="mono muted">{{ formatDateTime(row.created_at_ms) }}</span></template>
        <template #cell-until_ms="{ row }"><span class="mono">{{ formatDateTime(row.until_ms) }}</span></template>
        <template #cell-evidence="{ row }"><span class="mono">{{ row.evidence.length }}</span></template>
        <template #cell-row-actions="{ row }">
          <SButton
            size="sm"
            variant="warning"
            class="unban-btn"
            icon="mdi-lock-open-variant-outline"
            :label="$t('actions.unban')"
            :title="$t('actions.unban')"
            @click="unban(row)"
          />
        </template>
        <template #empty>{{ $t("actions.emptyBans") }}</template>
      </STable>
    </AppPanel>

    <AppPanel :title="$t('actions.profilesTitle')" :subtitle="$t('actions.profilesSub')">
      <STable
        :data="profiles"
        :columns="profileColumns"
        row-key="id"
        :max-height="380"
        :loading="loading"
      >
        <template #cell-id="{ row }">
          <span class="mono" :title="row.id">{{ visitor(row.id) }}</span>
        </template>
        <template #cell-host="{ row }">
          <span class="mono">{{ hostLabel(row.host_id) }}</span>
        </template>
        <template #cell-rule_name="{ row }">
          <span>{{ row.rule_name }}</span>
          <span class="muted block small">{{ row.reason }}</span>
        </template>
        <template #cell-ips="{ row }">
          <span class="mono">{{ row.ips.join(", ") }}</span>
        </template>
        <template #cell-created_at_ms="{ row }">
          <span class="mono muted">{{ formatDateTime(row.created_at_ms) }}</span>
        </template>
        <template #cell-until_ms="{ row }">
          <span class="mono">{{ formatDateTime(row.until_ms) }}</span>
        </template>
        <template #cell-strikes="{ row }"><span class="mono">{{ row.strikes }}</span></template>
        <template #cell-row-actions="{ row }">
          <SButton
            size="sm"
            variant="warning"
            class="unban-btn"
            icon="mdi-lock-open-variant-outline"
            :label="$t('actions.unban')"
            :title="$t('actions.unban')"
            @click="unbanProfile(row)"
          />
        </template>
        <template #empty>{{ $t("actions.emptyProfiles") }}</template>
      </STable>
    </AppPanel>

    <AppPanel :title="$t('actions.challengesTitle')" :subtitle="$t('actions.challengesSub')">
      <STable
        :data="challenges"
        :columns="challengeColumns"
        row-key="ip"
        :max-height="260"
        :loading="loading"
      >
        <template #cell-ip="{ row }"><IpDetails class="mono" :ip="row.ip" /></template>
        <template #cell-rule_name="{ row }"><span>{{ row.rule_name }}</span></template>
        <template #cell-created_at_ms="{ row }">
          <span class="mono muted">{{ formatDateTime(row.created_at_ms) }}</span>
        </template>
        <template #cell-until_ms="{ row }">
          <span class="mono">{{ formatDateTime(row.until_ms) }}</span>
        </template>
        <template #cell-row-actions="{ row }">
          <SButton size="mini" :label="$t('actions.liftChallenge')" @click="liftChallenge(row)" />
        </template>
        <template #empty>{{ $t("actions.emptyChallenges") }}</template>
      </STable>
    </AppPanel>

    <AppPanel :title="$t('actions.historyTitle')" :subtitle="$t('actions.historySub')">
      <p v-if="!historyOnDisk" class="muted small block history-note">
        {{ $t("actions.historyOff") }}
      </p>
      <STable
        :data="historyRows"
        :columns="historyColumns"
        row-key="key"
        :max-height="380"
        :loading="loading && !historyRows.length"
      >
        <template #cell-ip="{ row }"><IpDetails class="mono" :ip="row.ip" /><STag v-if="row.profile" size="sm" variant="warning" :title="row.profile">{{ $t("actions.visitorBan") }}</STag><STag v-else-if="row.manual" size="sm" variant="danger">{{ $t("actions.manual") }}</STag></template>
        <template #cell-host_id="{ row }"><span class="mono">{{ hostLabel(row.host_id) }}</span></template>
        <template #cell-rule_name="{ row }"><span>{{ row.rule_name }}</span><span class="muted block small">{{ row.reason }}</span></template>
        <template #cell-created_at_ms="{ row }"><span class="mono muted">{{ formatDateTime(row.created_at_ms) }}</span></template>
        <template #cell-duration="{ row }"><span class="mono">{{ row.duration }}</span></template>
        <template #cell-strikes="{ row }"><span class="mono">{{ row.strikes }}</span></template>
        <template #empty>{{ $t("actions.emptyHistory") }}</template>
      </STable>
    </AppPanel>

    <AppPanel :title="$t('actions.activityTitle')" :subtitle="$t('actions.activitySub')" flush>
      <STable :data="recent" :columns="hitColumns" :max-height="380" :loading="loading && !recent.length">
        <template #cell-ts_ms="{ row }"><span class="mono muted">{{ formatTime(row.ts_ms) }}</span></template>
        <template #cell-rule_name="{ row }"><span class="hit-rule">{{ row.rule_name }}</span><STag v-if="row.simulated" size="sm" variant="warning">{{ $t("actions.dryRun") }}</STag></template>
        <template #cell-host_id="{ row }"><span class="mono">{{ hostLabel(row.host_id) }}</span></template>
        <template #cell-ip="{ row }"><IpDetails v-if="row.ip" class="mono" :ip="row.ip" /><span v-else class="mono">—</span></template>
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
.history-note { margin-bottom: 8px; }
.ellipsis { display: inline-block; max-width: 100%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.manual { display: grid; grid-template-columns: minmax(160px, 1fr) 110px minmax(160px, 1.4fr) auto; gap: 8px; margin-bottom: 12px; align-items: center; }
.feed { display: grid; gap: 10px; }
.kernel { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; margin-bottom: 8px; }
.list-row {
  display: grid;
  grid-template-columns: auto minmax(180px, 1fr) 130px 78px auto auto auto;
  gap: 8px;
  align-items: center;
}
.list-add { display: grid; grid-template-columns: 190px 1fr 1.4fr auto; gap: 8px; align-items: center; margin-top: 10px; }
.threshold { max-width: 78px; }
.cf-form { display: grid; grid-template-columns: 1fr 1fr 1.2fr auto auto; gap: 8px; align-items: center; }
.expr { padding: 6px 8px; background: var(--s-bg-raised, rgba(127, 127, 127, 0.12)); border-radius: 6px; }
.kernel .grow { flex: 1; }
.feed-head { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.feed-head .grow { flex: 1; }
.feed-url { display: grid; grid-template-columns: minmax(0, 1fr) auto auto; gap: 8px; align-items: center; }
.feed-script { display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: 8px; align-items: center; margin-top: 8px; }
.feed-recipes { border-top: 1px solid var(--s-border); padding-top: 8px; margin-top: 8px; }
.feed-recipes summary { cursor: pointer; color: var(--s-text-secondary); font-size: 13px; }
.feed-recipes pre {
  overflow-x: auto;
  padding: 10px;
  border-radius: 8px;
  /* Themed, not hardcoded: a dark `pre` inherits dark text on the light themes and disappears. */
  background: var(--s-bg);
  color: var(--s-text);
  border: 1px solid var(--s-border-light);
  font-family: var(--s-font-mono);
  font-size: 12px;
  line-height: 1.5;
}
.feed-recipes h4 { margin: 10px 0 4px; font-size: 13px; }
@media (max-width: 900px) {
  .manual { grid-template-columns: 1fr 1fr; }
}

/* Flat themes turn row actions into ghost text; unban is an action that removes a block, so
   it keeps the filled warning button shape instead of reading as a plain label. */
:deep(.s-table tbody .s-btn.unban-btn .button-inside) {
  border-color: transparent;
  background: var(--s-warning);
  color: var(--s-text-inverse);
}
:deep(.s-table tbody .s-btn.unban-btn:hover:not(:disabled) .button-inside),
:deep(.s-table tbody .s-btn.unban-btn:focus-visible .button-inside) {
  border-color: transparent;
  background: color-mix(in srgb, var(--s-warning) 84%, black);
  color: var(--s-text-inverse);
}

/* On a narrow panel the table scrolls sideways; keep the unban button in view instead of
   hiding it off the right edge. */
@media (max-width: 720px) {
  .bans-table :deep(th:last-child),
  .bans-table :deep(td:last-child) {
    position: sticky;
    right: 0;
  }
  .bans-table :deep(th:last-child) {
    background: var(--s-table-header-bg);
    z-index: 2;
  }
  .bans-table :deep(td:last-child) {
    background: var(--s-bg-surface);
    box-shadow: -6px 0 8px -6px color-mix(in srgb, var(--s-text) 18%, transparent);
  }
  .bans-table :deep(tbody tr:hover td:last-child) {
    background: var(--s-table-hover-bg);
  }
}
</style>
