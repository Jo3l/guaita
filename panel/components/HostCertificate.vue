<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
import type { CertState } from "~/types/hosts";

const props = defineProps<{ hostId: string; hostname: string }>();
const emit = defineEmits<{ changed: [] }>();

const { t, locale } = useI18n();

const state = ref<CertState | null>(null);
const loading = ref(true);
const error = ref<string | null>(null);
const notice = ref<string | null>(null);
const certPem = ref("");
const keyPem = ref("");
const saving = ref(false);
const dnsRecords = ref<{ name: string; value: string; domain: string }[]>([]);
const dnsBusy = ref(false);

const isDefault = computed(() => props.hostId === "default");
const renewal = computed(() => state.value?.renewal ?? null);
const acmeHint = computed(() => {
  const text = error.value ?? (renewal.value && !renewal.value.ok ? renewal.value.message : "");
  const key = acmeHintKey(text);
  return key ? t(key) : "";
});
const renewalText = computed(() => {
  const info = renewal.value;
  if (!info) return "";
  const when = new Date(info.at_ms).toLocaleString(locale.value, {
    dateStyle: "short",
    timeStyle: "short",
  });
  return t(info.ok ? "hosts.certRenewalOk" : "hosts.certRenewalFailed", {
    message: info.message,
    when,
  });
});

const days = computed(() => {
  const end = state.value?.info?.not_after;
  if (!end) return null;
  return Math.ceil((end * 1000 - Date.now()) / 86_400_000);
});

function message(err: unknown) {
  return err instanceof Error ? err.message : String(err);
}

function when(ms: number) {
  return new Date(ms).toLocaleString(locale.value, { dateStyle: "short", timeStyle: "short" });
}

async function load() {
  loading.value = true;
  error.value = null;
  try {
    state.value = await apiJson<CertState>(`/admin/api/hosts/${props.hostId}/certificate`);
    dnsRecords.value = state.value.dns_records ?? [];
  } catch (err) {
    error.value = message(err);
  } finally {
    loading.value = false;
  }
}

async function checkDns() {
  dnsBusy.value = true;
  error.value = null;
  notice.value = null;
  try {
    const result = await apiJson<{ acme?: string }>(
      `/admin/api/hosts/${props.hostId}/acme/dns/check`,
      { method: "POST" },
    );
    dnsRecords.value = [];
    notice.value = result.acme ?? t("hosts.certIssued");
    state.value = await apiJson<CertState>(`/admin/api/hosts/${props.hostId}/certificate`);
    emit("changed");
  } catch (err) {
    error.value = message(err);
  } finally {
    dnsBusy.value = false;
  }
}

async function issueAcme() {
  saving.value = true;
  error.value = null;
  notice.value = null;
  try {
    const result = await apiJson<{
      acme?: string;
      pending?: boolean;
      dns?: { name: string; value: string; domain: string }[];
    }>(`/admin/api/hosts/${props.hostId}/acme`, { method: "POST" });
    state.value = await apiJson<CertState>(`/admin/api/hosts/${props.hostId}/certificate`);
    if (result.pending) {
      dnsRecords.value = result.dns ?? [];
      notice.value = t("hosts.certDnsPrepared");
    } else {
      dnsRecords.value = [];
      notice.value = result.acme ?? t("hosts.certIssued");
    }
    emit("changed");
  } catch (err) {
    error.value = message(err);
  } finally {
    saving.value = false;
  }
}

async function saveCert() {
  saving.value = true;
  error.value = null;
  notice.value = null;
  try {
    await apiJson(`/admin/api/hosts/${props.hostId}/certificate`, {
      method: "PUT",
      body: JSON.stringify({ cert: certPem.value, key: keyPem.value }),
    });
    state.value = await apiJson<CertState>(`/admin/api/hosts/${props.hostId}/certificate`);
    certPem.value = "";
    keyPem.value = "";
    notice.value = t("hosts.certSaved");
    emit("changed");
  } catch (err) {
    error.value = message(err);
  } finally {
    saving.value = false;
  }
}

onMounted(load);
watch(
  () => props.hostId,
  () => void load(),
);
</script>

<template>
  <AppPanel :title="$t('hosts.certTitle', { name: hostname })" :subtitle="$t('hosts.certSubtitle')">
    <p v-if="loading" class="muted small">{{ $t("common.loading") }}</p>
    <template v-else>
      <SAlert v-if="error" variant="error">{{ error }}</SAlert>
      <SAlert v-if="acmeHint" variant="info">{{ acmeHint }}</SAlert>
      <SAlert v-if="notice" variant="success">{{ notice }}</SAlert>

      <section v-if="state?.present && state.info" class="cert">
        <div class="cert-grid">
          <span><b>{{ $t("hosts.certCn") }}</b> {{ state.info.subject || "—" }}</span>
          <span><b>{{ $t("hosts.certIssuer") }}</b> {{ state.info.issuer || "—" }}</span>
          <span>
            <b>{{ $t("hosts.certExpires") }}</b> {{ when(state.info.not_after * 1000) }}
            <STag v-if="days !== null && days < 30" variant="danger" class="ml">
              {{ $t("hosts.certDays", { days }) }}
            </STag>
            <span v-else-if="days !== null" class="muted small"> · {{ $t("hosts.certDays", { days }) }}</span>
          </span>
          <span><b>{{ $t("hosts.certType") }}</b> {{ state.info.self_signed ? $t("hosts.selfSigned") : $t("hosts.caIssued") }}</span>
        </div>
        <p class="muted small">{{ $t("hosts.certSan", { san: state.info.san.join(", ") || "—" }) }}</p>
        <p class="muted small"><code>{{ state.cert_path }}</code></p>
      </section>
      <SAlert v-else variant="warning">{{ $t("hosts.certMissing") }}</SAlert>

      <SAlert v-if="renewal" :variant="renewal.ok ? 'info' : 'error'" class="renewal">
        {{ renewalText }}
      </SAlert>
      <SAlert v-if="renewal && !renewal.ok && acmeHint" variant="info" class="renewal">
        {{ acmeHint }}
      </SAlert>

      <div class="acme">
        <SButton
          :label="$t('hosts.issueAcme')"
          variant="primary"
          :loading="saving"
          :disabled="isDefault"
          @click="issueAcme"
        />
        <span class="muted small">
          {{ isDefault ? $t("hosts.certDefaultHelp") : $t("hosts.acmeHelp") }}
        </span>
      </div>

      <div v-if="dnsRecords.length" class="dns-records">
        <p class="muted small">{{ $t("hosts.certDnsInstructions") }}</p>
        <div v-for="(record, index) in dnsRecords" :key="index" class="dns-record">
          <code>{{ record.name }}</code>
          <code>{{ record.value }}</code>
        </div>
        <SButton
          :label="$t('hosts.certDnsCheck')"
          variant="primary"
          :loading="dnsBusy"
          @click="checkDns"
        />
      </div>

      <div class="form">
        <SFormItem :label="$t('hosts.certPemLabel')">
          <textarea v-model="certPem" class="snippet" spellcheck="false" placeholder="-----BEGIN CERTIFICATE-----" />
        </SFormItem>
        <SFormItem :label="$t('hosts.keyPemLabel')">
          <textarea v-model="keyPem" class="snippet" spellcheck="false" placeholder="-----BEGIN PRIVATE KEY-----" />
        </SFormItem>
        <p class="muted small">{{ $t("hosts.certPemHelp") }}</p>
        <div>
          <SButton
            :label="$t('hosts.savePair')"
            variant="primary"
            :loading="saving"
            :disabled="!certPem.trim() || !keyPem.trim()"
            @click="saveCert"
          />
        </div>
      </div>
    </template>
  </AppPanel>
</template>

<style scoped>
.form { display: grid; gap: 12px; }
.acme { display: flex; align-items: center; gap: 12px; margin: 14px 0 16px; flex-wrap: wrap; }
.renewal { margin: 6px 0 10px; }
.dns-records { display: grid; gap: 8px; margin: 10px 0 14px; padding: 10px; border: 1px solid var(--s-border); border-radius: 8px; }
.dns-record { display: grid; gap: 4px; font-size: 12px; word-break: break-all; }
.cert { margin-bottom: 6px; padding: 12px; border: 1px solid var(--s-border); border-radius: 8px; background: var(--s-bg-input, var(--s-bg)); }
.cert-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 6px 16px; font-size: 12px; }
.cert-grid b { font-weight: 600; margin-right: 4px; }
.muted { color: var(--s-text-secondary); }
.small { font-size: 12px; }
.ml { margin-left: 6px; }
.snippet {
  width: 100%;
  min-height: 110px;
  resize: vertical;
  padding: 8px 10px;
  border-radius: 6px;
  border: 1px solid var(--s-border);
  background: var(--s-bg-input, var(--s-bg));
  color: var(--s-text);
  font-family: var(--s-font-mono, ui-monospace, monospace);
  font-size: 12px;
  line-height: 1.45;
}
.snippet:focus { outline: none; border-color: var(--s-accent); }
</style>
