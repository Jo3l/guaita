<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
// Layer 4 proxies: TCP/UDP without looking at HTTP (databases, SSH, DNS, mail…).
import type { StreamBalance, StreamOverview, StreamProtocol, StreamProxy } from "~/types/streams";
import type { CountryAction, CountryMode } from "~/types/hosts";
import type { CountryDraft } from "~/components/HostCountryRow.vue";

const { t } = useI18n();

const overview = ref<StreamOverview | null>(null);
const loading = ref(true);
const error = ref<string | null>(null);

const streams = computed(() => overview.value?.streams ?? []);

const editorOpen = ref(false);
const editing = ref<StreamProxy | null>(null);
const draft = ref({
  name: "",
  listen_port: 5432,
  protocol: "tcp" as StreamProtocol,
  targets: [] as string[],
  balance: "round_robin" as StreamBalance,
  proxy_protocol: false,
  allow: [] as string[],
  deny: [] as string[],
  limit_conn: 0,
  countries: [] as CountryDraft[],
  enabled: true,
});
const saving = ref(false);

function parseCountryCodes(value: string): string[] {
  return [...new Set(value.split(/[\s,;]+/).map((code) => code.trim().toUpperCase()).filter((code) => code.length === 2))];
}

function addCountry() {
  if (draft.value.countries.length >= 8) return;
  draft.value.countries.push({ mode: "block", action: "block", text: "" });
}

function removeCountry(index: number) {
  draft.value.countries.splice(index, 1);
}

const toRemove = ref<StreamProxy | null>(null);
const removing = ref(false);
const removeOpen = computed({
  get: () => toRemove.value !== null,
  set: (value: boolean) => {
    if (!value) toRemove.value = null;
  },
});

const columns = computed(() => [
  { key: "enabled", label: "", width: 56 },
  { key: "name", label: t("streams.colName"), width: "26%" },
  { key: "listen", label: t("streams.colListen"), width: 120 },
  { key: "targets", label: t("streams.colTargets"), width: "32%" },
  { key: "balance", label: t("streams.colBalance"), width: 110 },
  { key: "row-actions", label: "", width: 96, align: "right" as const },
]);

const protocolOptions = computed(() => [
  { label: "TCP", value: "tcp" },
  { label: "UDP", value: "udp" },
]);

const balanceOptions = computed(() => [
  { label: t("streams.balanceRoundRobin"), value: "round_robin" },
  { label: t("streams.balanceLeastConn"), value: "least_conn" },
]);

function message(err: unknown) {
  return err instanceof Error ? err.message : String(err);
}

async function load() {
  try {
    overview.value = await apiJson<StreamOverview>("/admin/api/streams");
    error.value = null;
  } catch (err) {
    error.value = message(err);
  } finally {
    loading.value = false;
  }
}

function open(item: StreamProxy | null) {
  editing.value = item;
  draft.value = {
    name: item?.name ?? "",
    listen_port: item?.listen_port ?? 5432,
    protocol: item?.protocol ?? "tcp",
    targets: [...(item?.targets ?? [])],
    balance: item?.balance ?? "round_robin",
    proxy_protocol: item?.proxy_protocol ?? false,
    allow: [...(item?.allow ?? [])],
    deny: [...(item?.deny ?? [])],
    limit_conn: item?.limit_conn ?? 0,
    countries: (item?.countries ?? []).map((policy) => ({
      mode: policy.mode as CountryMode,
      action: policy.action as CountryAction,
      text: policy.list.join(", "),
    })),
    enabled: item?.enabled ?? true,
  };
  error.value = null;
  editorOpen.value = true;
}

async function save() {
  if (!draft.value.name.trim()) {
    error.value = t("streams.errName");
    return;
  }
  if (!draft.value.targets.length) {
    error.value = t("streams.errTargets");
    return;
  }
  saving.value = true;
  try {
    const body = JSON.stringify({
      name: draft.value.name.trim(),
      listen_port: Number(draft.value.listen_port),
      protocol: draft.value.protocol,
      targets: draft.value.targets,
      balance: draft.value.balance,
      proxy_protocol: draft.value.proxy_protocol,
      allow: [...draft.value.allow],
      deny: [...draft.value.deny],
      limit_conn: Number(draft.value.limit_conn) || 0,
      countries: draft.value.countries.map((policy) => ({
        mode: policy.mode,
        list: parseCountryCodes(policy.text),
        action: policy.action,
      })),
      enabled: draft.value.enabled,
    });
    if (editing.value) {
      await apiJson(`/admin/api/streams/${editing.value.id}`, { method: "PATCH", body });
    } else {
      await apiJson("/admin/api/streams", { method: "POST", body });
    }
    editorOpen.value = false;
    await load();
  } catch (err) {
    error.value = message(err);
  } finally {
    saving.value = false;
  }
}

async function toggle(item: StreamProxy) {
  const enabled = !item.enabled;
  item.enabled = enabled;
  try {
    await apiJson(`/admin/api/streams/${item.id}`, {
      method: "PATCH",
      body: JSON.stringify({ enabled }),
    });
  } catch (err) {
    item.enabled = !enabled;
    error.value = message(err);
  }
}

async function remove() {
  const item = toRemove.value;
  if (!item) return;
  removing.value = true;
  try {
    await apiJson(`/admin/api/streams/${item.id}`, { method: "DELETE" });
    toRemove.value = null;
    await load();
  } catch (err) {
    error.value = message(err);
  } finally {
    removing.value = false;
  }
}

onMounted(() => void load());
</script>

<template>
  <div class="page">
    <AppPageHeader :title="$t('streams.title')" :subtitle="$t('streams.subtitle')">
      <NuxtLink to="/logs?file=stream" class="log-link">
        <SButton
          size="sm"
          icon="mdi-text-box-search-outline"
          :label="$t('streams.openLog')"
        />
      </NuxtLink>
      <SButton
        size="sm"
        variant="primary"
        icon="mdi-plus"
        :label="$t('streams.newProxy')"
        @click="open(null)"
      />
    </AppPageHeader>

    <SAlert v-if="error" variant="error" closable class="block-alert">{{ error }}</SAlert>

    <AppPanel :title="$t('streams.listTitle')" :subtitle="$t('streams.listSub')" flush>
      <STable :data="streams" :columns="columns" row-key="id" :loading="loading && !streams.length">
        <template #cell-enabled="{ row }">
          <SSwitch :model-value="row.enabled" @update:model-value="toggle(row)" />
        </template>
        <template #cell-name="{ row }">
          <span class="mdi mdi-transit-connection-variant lead" />
          <strong>{{ row.name }}</strong>
          <STag
            v-if="row.probe && !row.probe.ok"
            variant="danger"
            class="ml"
            :title="row.probe.last_error ?? ''"
          >{{ $t("streams.probeDown") }}</STag>
        </template>
        <template #cell-listen="{ row }">
          <span class="mono">{{ row.listen_port }}</span>
          <STag class="ml" variant="info">{{ row.protocol.toUpperCase() }}</STag>
        </template>
        <template #cell-targets="{ row }">
          <span class="mono small">{{ row.targets.join(", ") }}</span>
        </template>
        <template #cell-balance="{ row }">
          <span class="muted small">{{ $t(`streams.balance${row.balance === "least_conn" ? "LeastConn" : "RoundRobin"}`) }}</span>
        </template>
        <template #cell-row-actions="{ row }">
          <span class="row-actions">
            <SButton size="mini" icon="mdi-pencil" :title="$t('common.edit')" @click="open(row)" />
            <SButton
              size="mini"
              icon="mdi-delete-outline"
              variant="danger"
              :title="$t('common.delete')"
              @click="toRemove = row"
            />
          </span>
        </template>
        <template #empty>{{ $t("streams.empty") }}</template>
      </STable>
    </AppPanel>

    <SDialog
      v-model="editorOpen"
      :title="editing ? $t('streams.editTitle') : $t('streams.newTitle')"
      size="lg"
    >
      <form class="form" @submit.prevent="save">
        <SAlert v-if="error" variant="error">{{ error }}</SAlert>

        <div class="two">
          <SFormItem :label="$t('streams.fName')">
            <SInput v-model="draft.name" :placeholder="$t('streams.fNamePlaceholder')" />
          </SFormItem>
          <SFormItem :label="$t('streams.fPort')">
            <SInputNumber v-model="draft.listen_port" :min="1024" :max="65535" />
          </SFormItem>
        </div>

        <div class="two">
          <SFormItem :label="$t('streams.fProtocol')">
            <SSelect
              :model-value="draft.protocol"
              :options="protocolOptions"
              @update:model-value="draft.protocol = $event as StreamProtocol"
            />
          </SFormItem>
          <SFormItem :label="$t('streams.fBalance')">
            <SSelect
              :model-value="draft.balance"
              :options="balanceOptions"
              @update:model-value="draft.balance = $event as StreamBalance"
            />
          </SFormItem>
        </div>

        <SFormItem :label="$t('streams.fTargets')">
          <STagsInput v-model="draft.targets" placeholder="10.0.0.5:5432" />
        </SFormItem>
        <p class="muted small">{{ $t("streams.fTargetsHelp") }}</p>

        <div class="two">
          <SFormItem :label="$t('streams.fProxyProtocol')">
            <SSwitch v-model="draft.proxy_protocol" />
          </SFormItem>
          <SFormItem :label="$t('streams.fEnabled')">
            <SSwitch v-model="draft.enabled" />
          </SFormItem>
        </div>
        <p class="muted small">{{ $t("streams.fProxyProtocolHelp") }}</p>

        <SFormItem :label="$t('streams.fAllow')">
          <STagsInput v-model="draft.allow" placeholder="10.0.0.0/8" />
        </SFormItem>
        <p class="muted small">{{ $t("streams.fAllowHelp") }}</p>

        <SFormItem :label="$t('streams.fDeny')">
          <STagsInput v-model="draft.deny" placeholder="203.0.113.7" />
        </SFormItem>
        <p class="muted small">{{ $t("streams.fDenyHelp") }}</p>

        <SFormItem :label="$t('streams.fLimitConn')">
          <SInputNumber v-model="draft.limit_conn" :min="0" :max="100000" />
        </SFormItem>
        <p class="muted small">{{ $t("streams.fLimitConnHelp") }}</p>

        <div class="form-item">
          <span class="form-label">{{ $t("streams.fCountries") }}</span>
          <div v-for="(policy, index) in draft.countries" :key="index" class="country-line">
            <HostCountryRow
              :model-value="policy"
              :removable="draft.countries.length > 1"
              @update:model-value="draft.countries[index] = $event"
              @remove="removeCountry(index)"
            />
          </div>
          <SButton
            size="sm"
            icon="mdi-plus"
            :label="$t('streams.fAddCountry')"
            :disabled="draft.countries.length >= 8"
            @click="addCountry"
          />
        </div>
        <p class="muted small">{{ $t("streams.fCountriesHelp") }}</p>

        <div class="footer">
          <SButton :label="$t('common.cancel')" @click="editorOpen = false" />
          <SButton
            :label="editing ? $t('common.save') : $t('streams.create')"
            variant="primary"
            native-type="submit"
            :loading="saving"
          />
        </div>
      </form>
    </SDialog>

    <SDialog v-model="removeOpen" :title="$t('streams.deleteTitle')">
      <p>{{ $t("streams.deleteConfirm", { name: toRemove?.name ?? "" }) }}</p>
      <template #footer>
        <SButton :label="$t('common.cancel')" @click="toRemove = null" />
        <SButton :label="$t('common.delete')" variant="danger" :loading="removing" @click="remove" />
      </template>
    </SDialog>
  </div>
</template>

<style scoped>
.page { display: grid; gap: 16px; }
.block-alert { margin: 0; }
.muted { color: var(--s-text-secondary); }
.small { font-size: 12px; }
.mono { font-family: var(--s-font-mono, ui-monospace, monospace); }
.lead { margin-right: 6px; color: var(--s-accent); }
.ml { margin-left: 6px; }
.row-actions { display: inline-flex; gap: 4px; justify-content: flex-end; }
.form { display: grid; gap: 10px; }
.two { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 10px; }
.footer { display: flex; justify-content: flex-end; gap: 8px; margin-top: 4px; }
.country-line { margin-bottom: 6px; }
</style>
