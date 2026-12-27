<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
import type { NetworkAddress, NetworkInterface } from "~/types/network";

const { t } = useI18n();
const { state, loading, load, save } = useNetwork();
const {
  state: tunnel,
  load: loadTunnel,
  save: saveTunnelSettings,
  startLogin: startTunnelLogin,
  create: createTunnel,
  forget: forgetTunnel,
  restart: restartTunnelProcess,
} = useTunnel();

const tunnelForm = ref({ enabled: false, source: "127.0.0.1", name: "guaita" });
const tunnelSaving = ref(false);
const tunnelRestarting = ref(false);
const tunnelLoggingIn = ref(false);
const tunnelCreating = ref(false);
const tunnelForgetting = ref(false);
const tunnelSaved = ref(false);
const tunnelError = ref<string | null>(null);

watch(
  () => tunnel.value,
  (status) => {
    if (!status) return;
    tunnelForm.value.enabled = status.enabled;
    tunnelForm.value.source = status.source;
    if (status.tunnel_name) tunnelForm.value.name = status.tunnel_name;
  },
  { immediate: true },
);

const tunnelState = computed(() => {
  const status = tunnel.value;
  if (!status) {
    return { variant: "default" as const, label: t("networking.tunnelUnknown") };
  }
  if (!status.binary_found) {
    return {
      variant: "danger" as const,
      label: t("networking.tunnelMissing", { binary: status.binary }),
    };
  }
  if (!status.logged_in) {
    return { variant: "default" as const, label: t("networking.tunnelNotLogged") };
  }
  if (!status.configured) {
    return { variant: "default" as const, label: t("networking.tunnelNotConfigured") };
  }
  // The switch off is not "stopped": nothing is supposed to run.
  if (!status.enabled) {
    return { variant: "default" as const, label: t("networking.tunnelOff") };
  }
  // Credentials cloudflared rejects are not "stopped": it will not come back on its own.
  if (status.fatal) {
    return { variant: "danger" as const, label: t("networking.tunnelFailed") };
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

/** While `cloudflared tunnel login` waits for the browser, poll the status until cert.pem lands. */
let loginPoll: ReturnType<typeof setInterval> | null = null;

function stopLoginPoll() {
  if (loginPoll) {
    clearInterval(loginPoll);
    loginPoll = null;
  }
}

function ensureLoginPoll() {
  if (loginPoll) return;
  loginPoll = setInterval(async () => {
    try {
      await loadTunnel();
    } catch {
      // The next tick tries again; the panel keeps the last known state.
    }
    if (!tunnel.value?.login.active) stopLoginPoll();
  }, 1200);
}

watch(
  () => tunnel.value?.login.active,
  (active) => {
    if (active) ensureLoginPoll();
    else stopLoginPoll();
  },
  { immediate: true },
);

onBeforeUnmount(stopLoginPoll);

const error = ref<string | null>(null);
const saving = ref(false);
const ipInput = ref("");

const portsSaving = ref(false);
const portsSaved = ref(false);
const portsError = ref<string | null>(null);
const portForm = ref({ http: 80, https: 443 });

const guardsSaving = ref(false);
const guardsError = ref<string | null>(null);
const guardForm = reactive({
  never_block: [] as string[],
  trusted_proxies: [] as string[],
  hidden_addresses: [] as string[],
  gateway_as_lan: false,
});

watch(
  () => state.value,
  (snapshot) => {
    if (!snapshot) return;
    portForm.value.http = snapshot.hosts_port;
    portForm.value.https = snapshot.https_port;
    guardForm.never_block = [...(snapshot.prefs.never_block ?? [])];
    guardForm.trusted_proxies = [...(snapshot.prefs.trusted_proxies ?? [])];
    guardForm.hidden_addresses = [...(snapshot.prefs.hidden_addresses ?? [])];
    guardForm.gateway_as_lan = snapshot.prefs.gateway_as_lan ?? false;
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

async function beginTunnelLogin() {
  tunnelError.value = null;
  tunnelSaved.value = false;
  tunnelLoggingIn.value = true;
  try {
    await startTunnelLogin();
    await loadTunnel();
  } catch (err) {
    tunnelError.value = t("networking.saveError", {
      error: err instanceof Error ? err.message : String(err),
    });
  } finally {
    tunnelLoggingIn.value = false;
  }
}

async function createTunnelRequest() {
  tunnelError.value = null;
  tunnelSaved.value = false;
  tunnelCreating.value = true;
  try {
    await createTunnel(tunnelForm.value.name.trim() || "guaita");
    await loadTunnel();
    tunnelSaved.value = true;
  } catch (err) {
    tunnelError.value = t("networking.saveError", {
      error: err instanceof Error ? err.message : String(err),
    });
  } finally {
    tunnelCreating.value = false;
  }
}

async function forgetTunnelRequest() {
  tunnelError.value = null;
  tunnelSaved.value = false;
  tunnelForgetting.value = true;
  try {
    await forgetTunnel();
    tunnelForm.value.enabled = false;
    await loadTunnel();
  } catch (err) {
    tunnelError.value = t("networking.saveError", {
      error: err instanceof Error ? err.message : String(err),
    });
  } finally {
    tunnelForgetting.value = false;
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
    await saveTunnelSettings({
      enabled: tunnelForm.value.enabled,
      source: tunnelForm.value.source.trim() || "127.0.0.1",
    });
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

async function saveGuards() {
  guardsError.value = null;
  guardsSaving.value = true;
  try {
    await save({
      never_block: [...guardForm.never_block],
      trusted_proxies: [...guardForm.trusted_proxies],
      hidden_addresses: [...guardForm.hidden_addresses],
      gateway_as_lan: guardForm.gateway_as_lan,
    });
  } catch (err) {
    guardsError.value = t("networking.saveError", {
      error: err instanceof Error ? err.message : String(err),
    });
  } finally {
    guardsSaving.value = false;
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
        <span v-if="tunnel?.tunnel_name" class="muted small">{{ tunnel.tunnel_name }}</span>
        <span v-if="tunnel?.tunnel_id" class="mono muted small">{{ tunnel.tunnel_id }}</span>
        <span v-if="tunnel?.restarts" class="muted small">
          {{ $t("networking.tunnelRestarts", { n: tunnel.restarts }) }}
        </span>
      </div>

      <section class="tn-step">
        <h3 class="tn-step-title">{{ $t("networking.tunnelLoginTitle") }}</h3>
        <template v-if="tunnel?.logged_in">
          <p class="ok small">{{ $t("networking.tunnelLoginDone") }}</p>
          <p v-if="tunnel.cert_path" class="muted small mono tn-path">{{ tunnel.cert_path }}</p>
        </template>
        <template v-else>
          <p class="muted small">{{ $t("networking.tunnelLoginHelp") }}</p>
          <SButton
            size="sm"
            variant="primary"
            icon="mdi-login"
            :label="$t('networking.tunnelLoginButton')"
            :loading="tunnelLoggingIn"
            :disabled="tunnel?.login.active || !tunnel?.binary_found"
            @click="beginTunnelLogin"
          />
          <div v-if="tunnel?.login.active" class="tn-login">
            <p class="small">{{ $t("networking.tunnelLoginWaiting") }}</p>
            <a
              v-if="tunnel.login.url"
              class="tn-url mono"
              :href="tunnel.login.url"
              target="_blank"
              rel="noopener"
            >
              {{ tunnel.login.url }}
            </a>
            <p v-else class="muted small">{{ $t("networking.tunnelLoginUrlPending") }}</p>
            <details v-if="tunnel.login.log.length" class="tn-advanced">
              <summary>{{ $t("networking.tunnelLog") }}</summary>
              <pre class="tn-log">{{ tunnel.login.log.join("\n") }}</pre>
            </details>
          </div>
          <p v-if="tunnel?.login.error" class="tn-error mono">{{ tunnel.login.error }}</p>
        </template>
      </section>

      <section v-if="tunnel?.logged_in && !tunnel.configured" class="tn-step">
        <h3 class="tn-step-title">{{ $t("networking.tunnelCreateTitle") }}</h3>
        <p class="muted small">{{ $t("networking.tunnelCreateHelp") }}</p>
        <div class="tn-create">
          <SInput
            v-model="tunnelForm.name"
            :placeholder="$t('networking.tunnelNamePlaceholder')"
            :disabled="tunnelCreating"
          />
          <SButton
            size="sm"
            variant="primary"
            icon="mdi-plus"
            :label="$t('networking.tunnelCreateButton')"
            :loading="tunnelCreating"
            @click="createTunnelRequest"
          />
        </div>
      </section>

      <section v-if="tunnel?.configured" class="tn-step">
        <p class="small">
          {{ $t("networking.tunnelCreated", { name: tunnel.tunnel_name, id: tunnel.tunnel_id }) }}
        </p>
        <p v-if="tunnel.credentials_file" class="muted small mono tn-path">
          {{ tunnel.credentials_file }}
        </p>
      </section>

      <template v-if="tunnel?.configured">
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
            size="sm"
            :label="$t('networking.tunnelRestart')"
            :loading="tunnelRestarting"
            :disabled="tunnelSaving"
            @click="restartChild"
          />
          <SButton
            size="sm"
            variant="text"
            :label="$t('networking.tunnelForget')"
            :loading="tunnelForgetting"
            :disabled="tunnelSaving || tunnelForgetting"
            @click="forgetTunnelRequest"
          />
          <span v-if="tunnelSaved" class="ok small">{{ $t("networking.tunnelSaved") }}</span>
          <span v-if="tunnelError" class="err small">{{ tunnelError }}</span>
        </div>
      </template>
      <p v-else-if="tunnelError" class="err small">{{ tunnelError }}</p>

      <p v-if="tunnel?.last_error" class="tn-error mono">{{ tunnel.last_error }}</p>
      <details v-if="tunnel?.log.length" class="tn-advanced">
        <summary>{{ $t("networking.tunnelLog") }}</summary>
        <pre class="tn-log">{{ tunnel.log.join("\n") }}</pre>
      </details>

      <p class="muted small">{{ $t("networking.tunnelRouteHelp", { port: state?.hosts_port ?? 80 }) }}</p>
      <p class="muted small">{{ $t("networking.tunnelCertNote") }}</p>
    </AppPanel>

    <AppPanel :title="$t('networking.guardsTitle')" :subtitle="$t('networking.guardsSub')">
      <SAlert v-if="guardsError" variant="error" closable class="block-alert">{{ guardsError }}</SAlert>
      <SAlert v-if="state?.hidden_traffic" variant="warning" class="block-alert">
        {{ $t("networking.hiddenTraffic", { ip: state.hidden_traffic.ip, requests: state.hidden_traffic.requests }) }}
      </SAlert>
      <p v-if="state?.gateways?.length" class="muted small">
        {{ $t("networking.gatewaysDetected", { list: state.gateways.join(", ") }) }}
      </p>

      <SFormItem :label="$t('networking.neverBlock')">
        <STagsInput v-model="guardForm.never_block" placeholder="203.0.113.7" />
      </SFormItem>
      <p class="muted small">{{ $t("networking.neverBlockHelp") }}</p>

      <SFormItem :label="$t('networking.trustedProxies')">
        <STagsInput v-model="guardForm.trusted_proxies" placeholder="172.18.0.2" />
      </SFormItem>
      <p class="muted small">{{ $t("networking.trustedProxiesHelp") }}</p>

      <SFormItem :label="$t('networking.hiddenAddresses')">
        <STagsInput v-model="guardForm.hidden_addresses" placeholder="192.168.1.1" />
      </SFormItem>
      <p class="muted small">{{ $t("networking.hiddenAddressesHelp") }}</p>

      <SFormItem :label="$t('networking.gatewayAsLan')">
        <SSwitch v-model="guardForm.gateway_as_lan" />
      </SFormItem>
      <p class="muted small">{{ $t("networking.gatewayAsLanHelp") }}</p>

      <SButton
        size="sm"
        variant="primary"
        icon="mdi-content-save"
        :label="$t('common.save')"
        :loading="guardsSaving"
        @click="saveGuards"
      />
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
.tn-step {
  padding: 12px 0;
  border-top: 1px solid var(--s-border);
}
.tn-step-title { margin: 0 0 6px; font-size: 13px; font-weight: 600; color: var(--s-text); }
.tn-step p { margin: 4px 0; }
.tn-path { word-break: break-all; }
.tn-login { display: grid; gap: 6px; margin-top: 10px; }
.tn-url {
  display: block;
  padding: 8px 10px;
  border: 1px solid var(--s-border);
  border-radius: 8px;
  background: var(--s-bg-input);
  color: var(--s-accent);
  font-size: 11.5px;
  word-break: break-all;
}
.tn-create { display: flex; align-items: center; gap: 8px; max-width: 460px; margin-top: 8px; }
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
