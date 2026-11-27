<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
import type { NetworkAddress, NetworkInterface } from "~/types/network";

const { t } = useI18n();
const { state, loading, load, save } = useNetwork();

const error = ref<string | null>(null);
const saving = ref(false);
const ipInput = ref("");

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

onMounted(load);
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
</style>
