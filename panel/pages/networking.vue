<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
import type { NetworkAddress, NetworkInterface } from "~/types/network";

const { t } = useI18n();
const { state, loading, load, save } = useNetwork();
const {
  state: tunnel,
  load: loadTunnel,
  save: saveTunnelSettings,
  restart: restartTunnelProcess,
} = useTunnel();

const tunnelForm = ref({ enabled: false, token: "", source: "127.0.0.1" });
const tunnelSaving = ref(false);
const tunnelRestarting = ref(false);
const tunnelSaved = ref(false);
const tunnelError = ref<string | null>(null);

watch(
  () => tunnel.value,
  (status) => {
    if (!status) return;
    tunnelForm.value.enabled = status.enabled;
    tunnelForm.value.source = status.source;
    // The token is write-only: the field starts empty and only a typed value is sent.
    tunnelForm.value.token = "";
  },
  { immediate: true },
);

const tunnelState = computed(() => {
  const status = tunnel.value;
  if (!status) {
    return { variant: "default" as const, label: t("networking.tunnelUnknown") };
  }
  if (!status.configured) {
    return { variant: "default" as const, label: t("networking.tunnelNotConfigured") };
  }
  // The switch off is not "stopped": nothing is supposed to run.
  if (!status.enabled) {
    return { variant: "default" as const, label: t("networking.tunnelOff") };
  }
  // A token cloudflared rejects is not "stopped": it will not come back on its own.
  if (status.fatal) {
    return { variant: "danger" as const, label: t("networking.tunnelFailed") };
  }
  if (!status.binary_found) {
    return {
      variant: "danger" as const,
      label: t("networking.tunnelMissing", { binary: status.binary }),
    };
  }
  if (status.running && status.restarts > 0) {
    return { variant: "warning" as const, label: t("networking.tunnelRetrying") };
  }
  if (status.running) {
    return { variant: "success" as const, label: t("networking.tunnelRunning") };
  }
  // Enabled but not up yet and with nothing to report: the child is on its way, not dead.
  if (!status.last_error) {
    return { variant: "warning" as const, label: t("networking.tunnelStarting") };
  }
  return { variant: "warning" as const, label: t("networking.tunnelStopped") };
});

const error = ref<string | null>(null);
const saving = ref(false);
const ipInput = ref("");

const portsSaving = ref(false);
const portsSaved = ref(false);
const portsError = ref<string | null>(null);
const portForm = ref({ http: 80, https: 443 });

watch(
  () => state.value,
  (snapshot) => {
    if (!snapshot) return;
    portForm.value.http = snapshot.hosts_port;
    portForm.value.https = snapshot.https_port;
  },
  { immediate: true },
);

const interfaces = computed(() => state.value?.interfaces ?? []);
const enabledCount = computed(() => interfaces.value.filter((i) => !i.disabled).length);

const columns = computed(() => [
  { key: "visible", label: t("networking.colVisible"), width: 92 },
  { key: "name", label: t("networking.colName") },
  { key: "kind", label: t("networking.colKind"), width: 116 },
  { key: "state", label: t("networking.colState"), width: 96 },
  { key: "addresses", label: t("networking.colAddresses") },
  { key: "mac", label: t("networking.colMac"), width: 168 },
]);

function kindKey(kind: string) {
  return `kind${kind.charAt(0).toUpperCase()}${kind.slice(1)}`;
}

function kindIcon(kind: string) {
  if (kind === "tailscale") return "mdi-vpn";
  if (kind === "virtual") return "mdi-lan-connect";
  return "mdi-ethernet";
}

function scopeKey(scope: string) {
  if (scope === "loopback") return "scopeLoopback";
  if (scope === "link-local") return "scopeLink";
  if (scope === "private") return "scopePrivate";
  return "scopeGlobal";
}

function isManual(ip: string) {
  return state.value?.prefs.tailscale.includes(ip) ?? false;
}

async function persist(patch: Partial<{ disabled: string[]; tailscale: string[] }>) {
  saving.value = true;
  error.value = null;
  try {
    await save(patch);
  } catch (err) {
    error.value = t("networking.saveError", {
      error: err instanceof Error ? err.message : String(err),
    });
  } finally {
    saving.value = false;
  }
}

async function toggle(iface: NetworkInterface) {
  const disabled = new Set(state.value?.prefs.disabled ?? []);
  if (disabled.has(iface.name)) disabled.delete(iface.name);
  else disabled.add(iface.name);
  await persist({ disabled: [...disabled] });
}

async function addIp() {
  const ip = ipInput.value.trim();
  if (!ip) return;
  const current = state.value?.prefs.tailscale ?? [];
  if (current.includes(ip)) {
    ipInput.value = "";
    return;
  }
  await persist({ tailscale: [...current, ip] });
  if (!error.value) ipInput.value = "";
}

async function removeIp(ip: string) {
  const current = state.value?.prefs.tailscale ?? [];
  await persist({ tailscale: current.filter((value) => value !== ip) });
}

function addressLabel(addr: NetworkAddress) {
  return `${addr.address}/${addr.prefix}`;
}

async function forgetToken() {
  tunnelError.value = null;
  tunnelSaved.value = false;
  tunnelSaving.value = true;
  try {
    // Disabling first: the API refuses an enabled tunnel without a token.
    await saveTunnelSettings({ enabled: false, token: "" });
    tunnelForm.value.enabled = false;
    tunnelForm.value.token = "";
    await loadTunnel();
  } catch (err) {
    tunnelError.value = t("networking.saveError", {
      error: err instanceof Error ? err.message : String(err),
    });
  } finally {
    tunnelSaving.value = false;
  }
}

/**
 * The switch is stop/resume: it saves on change, like every other preference switch, so pausing the
 * tunnel is one click and not "toggle, then find the Save button".
 */
async function toggleTunnel(value: boolean) {
  if (tunnelSaving.value) return;
  tunnelError.value = null;
  tunnelSaved.value = false;
  tunnelForm.value.enabled = value;
  tunnelSaving.value = true;
  try {
    await saveTunnelSettings({ enabled: value });
    tunnelSaved.value = true;
    await loadTunnel();
  } catch (err) {
    // A failed write puts the switch back where the server has it.
    tunnelForm.value.enabled = tunnel.value?.enabled ?? !value;
    tunnelError.value = t("networking.saveError", {
      error: err instanceof Error ? err.message : String(err),
    });
  } finally {
    tunnelSaving.value = false;
  }
}

async function restartChild() {
  tunnelError.value = null;
  tunnelSaved.value = false;
  tunnelRestarting.value = true;
  try {
    await restartTunnelProcess();
  } catch (err) {
    tunnelError.value = t("networking.saveError", {
      error: err instanceof Error ? err.message : String(err),
    });
  } finally {
    tunnelRestarting.value = false;
    await loadTunnel();
  }
}

async function saveTunnel() {
  tunnelError.value = null;
  tunnelSaved.value = false;
  tunnelSaving.value = true;
  try {
    const patch: { enabled: boolean; source: string; token?: string } = {
      enabled: tunnelForm.value.enabled,
      source: tunnelForm.value.source.trim() || "127.0.0.1",
    };
    const token = tunnelForm.value.token.trim();
    if (token) patch.token = token;
    await saveTunnelSettings(patch);
    tunnelForm.value.token = "";
    tunnelSaved.value = true;
    await loadTunnel();
  } catch (err) {
    tunnelError.value = t("networking.saveError", {
      error: err instanceof Error ? err.message : String(err),
    });
  } finally {
    tunnelSaving.value = false;
  }
}

async function savePorts() {
  const http = Number(portForm.value.http);
  const https = Number(portForm.value.https);
  portsError.value = null;
  portsSaved.value = false;
  if (
    !Number.isInteger(http) ||
    !Number.isInteger(https) ||
    http < 1 ||
    http > 65535 ||
    https < 1 ||
    https > 65535 ||
    http === https
  ) {
    portsError.value = t("networking.portsInvalid");
    return;
  }
  portsSaving.value = true;
  try {
    await save({ hosts_port: http, https_port: https });
    portsSaved.value = true;
  } catch (err) {
    portsError.value = t("networking.saveError", {
      error: err instanceof Error ? err.message : String(err),
    });
  } finally {
    portsSaving.value = false;
  }
}

onMounted(() => {
  void load();
  void loadTunnel();
});
</script>

<template>
  <div class="page">
    <AppPageHeader :title="$t('networking.title')" :subtitle="$t('networking.subtitle')" />

    <SAlert v-if="error" variant="error" closable class="block-alert">{{ error }}</SAlert>

    <section class="stats">
      <AppStat
        :label="$t('networking.statInterfaces')"
        :value="interfaces.length"
        icon="mdi-lan"
        tone="accent"
      />
      <AppStat
        :label="$t('networking.statEnabled')"
        :value="enabledCount"
        icon="mdi-eye-outline"
        tone="success"
      />
      <AppStat
        :label="$t('networking.statTailscale')"
        :value="state?.has_tailscale ? state.tailscale.length : '—'"
        icon="mdi-vpn"
        :tone="state?.has_tailscale ? 'info' : 'muted'"
      />
      <AppStat
        :label="$t('networking.statAdmin')"
        :value="state?.admin_port ?? '—'"
        icon="mdi-console-network"
        tone="muted"
      />
    </section>

    <AppPanel
      :title="$t('networking.interfacesTitle')"
      :subtitle="$t('networking.interfacesSub')"
      flush
    >
      <STable
        :data="interfaces"
        :columns="columns"
        row-key="name"
        :loading="loading && !interfaces.length"
      >
        <template #cell-visible="{ row }">
          <SSwitch
            :model-value="!row.disabled"
            :disabled="saving"
            @update:model-value="toggle(row)"
          />
        </template>
        <template #cell-name="{ row }">
          <span class="iface">
            <span class="mdi iface-icon" :class="kindIcon(row.kind)" />
            <span class="mono">{{ row.name }}</span>
            <STag v-if="row.virtual" size="sm">{{ $t("environment.virtual") }}</STag>
          </span>
        </template>
        <template #cell-kind="{ row }">
          <STag size="sm" :variant="row.kind === 'tailscale' ? 'info' : 'default'">
            {{ $t(`networking.${kindKey(row.kind)}`) }}
          </STag>
        </template>
        <template #cell-state="{ row }">
          <span :class="row.state === 'up' ? 'ok' : 'muted'">{{ row.state ?? "—" }}</span>
        </template>
        <template #cell-addresses="{ row }">
          <span v-for="addr in row.addresses" :key="addr.address" class="addr">
            <span class="mono">{{ addressLabel(addr) }}</span>
            <STag size="sm">{{ $t(`networking.${scopeKey(addr.scope)}`) }}</STag>
          </span>
          <span v-if="!row.addresses.length" class="muted">—</span>
        </template>
        <template #cell-mac="{ row }">
          <span class="mono muted">{{ row.mac ?? "—" }}</span>
        </template>
        <template #empty>{{ $t("networking.emptyInterfaces") }}</template>
      </STable>
    </AppPanel>

    <AppPanel :title="$t('networking.portsTitle')" :subtitle="$t('networking.portsSub')">
      <div class="ports">
        <div class="port">
          <span class="muted small">{{ $t("networking.portHttp") }}</span>
          <SInputNumber v-model="portForm.http" :min="1" :max="65535" />
        </div>
        <div class="port">
          <span class="muted small">{{ $t("networking.portHttps") }}</span>
          <SInputNumber v-model="portForm.https" :min="1" :max="65535" />
        </div>
        <div class="port">
          <span class="muted small">{{ $t("networking.portAdmin") }}</span>
          <span class="mono port-value">{{ state?.admin_port ?? "—" }}</span>
        </div>
      </div>
      <div class="ports-actions">
        <SButton
          size="sm"
          variant="primary"
          :label="$t('networking.portsSave')"
          :loading="portsSaving"
          @click="savePorts"
        />
        <span v-if="portsSaved" class="ok small">{{ $t("networking.portsSaved") }}</span>
        <span v-if="portsError" class="err small">{{ portsError }}</span>
      </div>
      <p class="muted small">{{ $t("networking.portsHelp") }}</p>
      <p class="muted small">{{ $t("networking.portsDocker") }}</p>
    </AppPanel>

    <AppPanel :title="$t('networking.tunnelTitle')" :subtitle="$t('networking.tunnelSub')">
      <div class="tn-head">
        <STag :variant="tunnelState.variant">{{ tunnelState.label }}</STag>
        <span v-if="tunnel?.token_hint" class="mono muted small">{{ tunnel.token_hint }}</span>
        <span v-if="tunnel?.restarts" class="muted small">
          {{ $t("networking.tunnelRestarts", { n: tunnel.restarts }) }}
        </span>
      </div>

      <div class="tn-row">
        <div class="tn-text">
          <strong>{{ $t("networking.tunnelEnabled") }}</strong>
          <p class="muted small">{{ $t("networking.tunnelEnabledHelp") }}</p>
        </div>
        <SSwitch
          :model-value="tunnelForm.enabled"
          :disabled="tunnelSaving"
          @update:model-value="toggleTunnel"
        />
      </div>

      <SFormItem :label="$t('networking.tunnelToken')">
        <SInput
          v-model="tunnelForm.token"
          type="password"
          autocomplete="off"
          :placeholder="tunnel?.configured ? $t('networking.tunnelTokenKeep') : $t('networking.tunnelTokenPlaceholder')"
        />
      </SFormItem>
      <p class="muted small">{{ $t("networking.tunnelTokenHelp") }}</p>

      <details class="tn-advanced">
        <summary>{{ $t("networking.tunnelAdvanced") }}</summary>
        <SFormItem :label="$t('networking.tunnelSource')">
          <SInput v-model="tunnelForm.source" />
        </SFormItem>
        <p class="muted small">{{ $t("networking.tunnelSourceHelp") }}</p>
      </details>

      <div class="ports-actions">
        <SButton
          size="sm"
          variant="primary"
          :label="$t('networking.tunnelSave')"
          :loading="tunnelSaving"
          @click="saveTunnel"
        />
        <SButton
          v-if="tunnel?.configured"
          size="sm"
          :label="$t('networking.tunnelRestart')"
          :loading="tunnelRestarting"
          :disabled="tunnelSaving"
          @click="restartChild"
        />
        <SButton
          v-if="tunnel?.configured"
          size="sm"
          variant="text"
          :label="$t('networking.tunnelForget')"
          :disabled="tunnelSaving"
          @click="forgetToken"
        />
        <span v-if="tunnelSaved" class="ok small">{{ $t("networking.tunnelSaved") }}</span>
        <span v-if="tunnelError" class="err small">{{ tunnelError }}</span>
      </div>

      <p v-if="tunnel?.last_error" class="tn-error mono">{{ tunnel.last_error }}</p>
      <details v-if="tunnel?.log.length" class="tn-advanced">
        <summary>{{ $t("networking.tunnelLog") }}</summary>
        <pre class="tn-log">{{ tunnel.log.join("\n") }}</pre>
      </details>

      <p class="muted small">{{ $t("networking.tunnelRouteHelp", { port: state?.hosts_port ?? 80 }) }}</p>
      <p class="muted small">{{ $t("networking.tunnelCertNote") }}</p>
    </AppPanel>

    <AppPanel :title="$t('networking.tailscaleTitle')" :subtitle="$t('networking.tailscaleSub')">
      <div class="ts-head">
        <STag :variant="state?.has_tailscale ? 'success' : 'default'">
          {{ state?.has_tailscale ? $t("networking.tailscaleDetected") : $t("networking.tailscaleNone") }}
        </STag>
      </div>

      <div v-if="state?.tailscale.length" class="ts-list">
        <span v-for="ip in state.tailscale" :key="ip" class="ts-ip">
          <span class="mono">{{ ip }}</span>
          <button
            v-if="isManual(ip)"
            type="button"
            class="ts-remove mdi mdi-close"
            :title="$t('networking.remove')"
            @click="removeIp(ip)"
          />
        </span>
      </div>

      <div class="ts-add">
        <SInput v-model="ipInput" :placeholder="$t('networking.ipPlaceholder')" />
        <SButton
          size="sm"
          variant="primary"
          :label="$t('networking.addIp')"
          :loading="saving"
          @click="addIp"
        />
      </div>

      <p v-if="state?.suggested" class="muted small">
        {{ $t("networking.adminHint", { url: state.suggested.url }) }}
      </p>
    </AppPanel>
  </div>
</template>

<style scoped>
.page { display: grid; gap: 16px; }
.block-alert { margin: 0; }
.stats {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
  gap: 14px;
}
.muted { color: var(--s-text-secondary); }
.small { font-size: 12px; }
.mono { font-family: var(--s-font-mono, ui-monospace, monospace); }
.ok { color: var(--s-success); }
.iface { display: inline-flex; align-items: center; gap: 8px; min-width: 0; }
.iface-icon { color: var(--s-text-muted); font-size: 16px; }
.addr { display: inline-flex; align-items: center; gap: 8px; margin-right: 12px; }
.ts-head { margin-bottom: 10px; }
.ts-list { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 12px; }
.ts-ip {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 5px 8px 5px 10px;
  border: 1px solid var(--s-border);
  border-radius: 999px;
  background: var(--s-bg-surface-alt);
  font-size: 12px;
}
.ts-remove {
  display: grid;
  place-items: center;
  width: 18px;
  height: 18px;
  border: 0;
  border-radius: 50%;
  background: transparent;
  color: var(--s-text-muted);
  cursor: pointer;
  font-size: 13px;
}
.ts-remove:hover { background: var(--s-bg-hover); color: var(--s-danger); }
.ts-add { display: flex; align-items: center; gap: 8px; max-width: 360px; margin-bottom: 10px; }
.ports { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 10px; margin-bottom: 12px; }
.ports-actions { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; margin-bottom: 8px; }
.err { color: var(--s-danger); }
.port {
  display: grid;
  gap: 2px;
  padding: 10px 12px;
  border: 1px solid var(--s-border);
  border-radius: 10px;
  background: var(--s-bg-surface-alt);
}
.port-value { font-size: 18px; font-weight: 600; }
.tn-head { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; margin-bottom: 12px; }
.tn-row {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 14px;
  padding: 10px 0;
  border-top: 1px solid var(--s-border);
  margin-bottom: 6px;
}
.tn-text { min-width: 0; }
.tn-text p { margin: 2px 0 0; }
.tn-advanced { margin: 10px 0; }
.tn-advanced summary { cursor: pointer; font-size: 12px; color: var(--s-text-secondary); }
.tn-log {
  max-height: 220px;
  overflow: auto;
  margin: 8px 0 0;
  padding: 10px;
  background: var(--s-bg);
  border: 1px solid var(--s-border);
  border-radius: 8px;
  font-size: 11.5px;
  line-height: 1.5;
  white-space: pre-wrap;
  word-break: break-word;
}
.tn-error { margin: 6px 0 0; color: var(--s-danger); font-size: 12px; }
</style>
