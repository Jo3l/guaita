<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
import type { CertInfo } from "~/types/hosts";

type AcmeStatus = { ok: boolean; message: string; at_ms: number };

type CertificateRow = {
  id: string;
  hostname: string;
  tls: boolean;
  acme: boolean;
  enabled: boolean;
  default: boolean;
  present: boolean;
  info: CertInfo | null;
  days_left: number | null;
  renewal?: AcmeStatus | null;
};

const { t } = useI18n();
const rows = ref<CertificateRow[]>([]);
const loading = ref(true);
const error = ref<string | null>(null);

const columns = computed(() => [
  { key: "host", label: t("certificates.colHost"), width: "34%" },
  { key: "type", label: t("certificates.colType"), width: 130 },
  { key: "expires", label: t("certificates.colExpires"), width: 150 },
  { key: "status", label: t("certificates.colStatus"), width: 130 },
  { key: "row-actions", label: "", width: 54, align: "right" as const },
]);

const visible = computed(() => rows.value.filter((row) => !row.default && (row.tls || row.present)));

function day(seconds: number | null | undefined) {
  if (!seconds) return "—";
  return new Date(seconds * 1000).toLocaleDateString();
}

function typeOf(row: CertificateRow) {
  if (!row.present) return row.tls ? t("certificates.missing") : t("certificates.off");
  return row.info?.self_signed ? t("certificates.selfSigned") : row.acme ? "ACME" : t("certificates.manual");
}

function status(row: CertificateRow) {
  if (!row.present) return { variant: "warning" as const, label: t("certificates.missing") };
  const days = row.days_left ?? 0;
  if (days < 0) return { variant: "danger" as const, label: t("certificates.expired") };
  if (days <= 30) return { variant: "warning" as const, label: t("certificates.days", { n: days }) };
  // The self-signed one is valid until 4096: a six-digit countdown is not a status.
  if (days > 3650) return { variant: "success" as const, label: t("certificates.longLived") };
  return { variant: "success" as const, label: t("certificates.days", { n: days }) };
}

async function load() {
  loading.value = true;
  error.value = null;
  try {
    const data = await apiJson<{ certificates: CertificateRow[] }>("/admin/api/certificates");
    rows.value = data.certificates ?? [];
  } catch (err) {
    error.value = err instanceof Error ? err.message : String(err);
  } finally {
    loading.value = false;
  }
}

onMounted(load);
</script>

<template>
  <div class="page">
    <AppPageHeader :title="$t('certificates.title')" :subtitle="$t('certificates.subtitle')" />

    <SAlert v-if="error" variant="error" closable class="block-alert">
      {{ $t("certificates.loadError", { error }) }}
    </SAlert>

    <AppPanel flush>
      <STable :data="visible" :columns="columns" row-key="id" :loading="loading">
        <template #cell-host="{ row }">
          <span class="host">{{ row.hostname }}</span>
          <STag v-if="!row.enabled" size="sm" variant="danger" class="tag">{{ $t("certificates.disabled") }}</STag>
        </template>
        <template #cell-type="{ row }">
          <span :class="{ muted: !row.present }">{{ typeOf(row) }}</span>
        </template>
        <template #cell-expires="{ row }">
          <span :class="{ muted: !row.present }">{{ day(row.info?.not_after) }}</span>
        </template>
        <template #cell-status="{ row }">
          <STag :variant="status(row).variant" size="sm">{{ status(row).label }}</STag>
        </template>
        <template #cell-row-actions="{ row }">
          <SButton
            size="mini"
            icon="mdi-pencil"
            :title="$t('certificates.open')"
            @click="navigateTo(`/hosts/${row.id}?tab=certificate`)"
          />
        </template>
        <template #empty>
          <span class="muted">{{ $t("certificates.empty") }}</span>
        </template>
      </STable>
    </AppPanel>
  </div>
</template>

<style scoped>
.page { display: grid; gap: 16px; }
.block-alert { margin: 0; }
.host { font-weight: 600; }
.tag { margin-left: 8px; }
.muted { color: var(--s-text-secondary); }
</style>
