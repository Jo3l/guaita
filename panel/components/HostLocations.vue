<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
// Host-specific locations: paths with their own target, before `location /`.
import type { HostLocation, LocationAccess, UpstreamOptions } from "~/types/hosts";

const { t } = useI18n();
const props = defineProps<{ modelValue: HostLocation[] }>();
const emit = defineEmits<{ "update:modelValue": [HostLocation[]] }>();

const dialogOpen = ref(false);
const editing = ref<number | null>(null);
const draft = ref<HostLocation>({ path: "", upstream: "", access: "proxy", strip_prefix: false, options: emptyOptions() });
const error = ref<string | null>(null);

function emptyOptions(): UpstreamOptions {
  return {
    connect_timeout_ms: 0,
    read_timeout_ms: 0,
    send_timeout_ms: 0,
    max_body_kib: 0,
    verify_tls: true,
    sni: "",
    retry_next: false,
  };
}

const locations = computed(() => props.modelValue ?? []);

const columns = computed(() => [
  { key: "path", label: "Path", width: "30%" },
  { key: "upstream", label: t("hosts.locationAccess"), width: "46%" },
  { key: "strip", label: "Prefix", width: 80 },
  { key: "row-actions", label: "", width: 54, align: "right" as const },
]);

const accessOptions = computed(() => [
  { value: "proxy", label: t("hosts.locationAccessProxy") },
  { value: "lan_only", label: t("hosts.locationAccessLan") },
  { value: "deny", label: t("hosts.locationAccessDeny") },
]);

function open(index: number | null) {
  editing.value = index;
  const current = index === null ? undefined : (locations.value[index] as HostLocation | undefined);
  draft.value =
    index === null
      ? { path: "", upstream: "http://127.0.0.1:8080", access: "proxy", strip_prefix: false, options: emptyOptions() }
      : {
          ...current!,
          access: current?.access ?? "proxy",
          strip_prefix: Boolean(current?.strip_prefix),
          options: { ...emptyOptions(), ...(current?.options ?? {}) },
        };
  error.value = null;
  dialogOpen.value = true;
}

function apply() {
  const path = draft.value.path.trim();
  const access = draft.value.access;
  const upstream = access === "proxy" ? draft.value.upstream.trim() : "";
  if (!path.startsWith("/") && !path.startsWith("= /")) {
    error.value = t("hosts.locationErrPath");
    return;
  }
  if (access === "proxy" && !/^(https?:\/\/|unix:)/.test(upstream)) {
    error.value = t("hosts.locationErrUpstream");
    return;
  }
  const next = [...locations.value];
  const entry: HostLocation = {
    path,
    upstream,
    access,
    strip_prefix: access === "proxy" && draft.value.strip_prefix,
    options: access === "proxy" ? draft.value.options : emptyOptions(),
  };
  if (editing.value === null) next.push(entry);
  else next[editing.value] = entry;
  emit("update:modelValue", next);
  dialogOpen.value = false;
}

function remove(index: number) {
  emit(
    "update:modelValue",
    locations.value.filter((_, current) => current !== index),
  );
}

</script>

<template>
  <div class="locations">
    <div class="head">
      <div>
        <h3>{{ $t("hosts.locationsTitle") }}</h3>
        <p class="muted small">{{ $t("hosts.locationsSubtitle") }}</p>
      </div>
      <SButton size="sm" icon="mdi-plus" :label="$t('hosts.locationAdd')" @click="open(null)" />
    </div>

    <STable :data="locations" :columns="columns">
      <template #cell-path="{ row }"><span class="mono">{{ row.path }}</span></template>
      <template #cell-upstream="{ row }">
        <span v-if="row.access === 'proxy'" class="mono">{{ row.upstream }}</span>
        <STag v-else size="sm" variant="warning">
          {{ row.access === "lan_only" ? $t("hosts.locationAccessLan") : $t("hosts.locationAccessDeny") }}
        </STag>
      </template>
      <template #cell-strip="{ row }">
        <STag v-if="row.strip_prefix" size="sm" variant="warning">{{ $t("hosts.locationStripShort") }}</STag>
        <span v-else class="muted">—</span>
      </template>
      <template #cell-row-actions="{ row, index }">
        <span class="row-actions">
          <SButton size="mini" icon="mdi-pencil" :title="$t('common.edit')" @click="open(index)" />
          <SButton
            size="mini"
            icon="mdi-delete-outline"
            variant="danger"
            :title="$t('common.delete')"
            @click="remove(index)"
          />
        </span>
      </template>
      <template #empty>{{ $t("hosts.locationsEmpty") }}</template>
    </STable>

    <SDialog v-model="dialogOpen" :title="editing === null ? $t('hosts.locationAdd') : $t('common.edit')">
      <form class="form" @submit.prevent="apply">
        <SFormItem label="Path">
          <SInput v-model="draft.path" placeholder="/api" />
        </SFormItem>
        <p class="muted small">{{ $t("hosts.locationPathHelp") }}</p>
        <SFormItem :label="$t('hosts.locationAccess')">
          <SSelect v-model="draft.access" :options="accessOptions" />
        </SFormItem>
        <p class="muted small">{{ $t("hosts.locationAccessHelp") }}</p>
        <template v-if="draft.access === 'proxy'">
          <SFormItem label="Upstream">
            <SInput v-model="draft.upstream" placeholder="http://10.0.0.5:8080" />
          </SFormItem>
          <p class="muted small">{{ $t("hosts.locationUpstreamHelp") }}</p>
          <SFormItem :label="$t('hosts.locationStrip')">
            <SSwitch v-model="draft.strip_prefix" />
          </SFormItem>
          <p class="muted small">{{ $t("hosts.locationStripHelp") }}</p>
          <div class="advanced">
            <span class="advanced-title">{{ $t("hosts.locationAdvanced") }}</span>
            <UpstreamOptionsForm v-model="draft.options" compact inherit-body />
          </div>
        </template>
        <SAlert v-if="error" variant="error">{{ error }}</SAlert>
        <div class="footer">
          <SButton :label="$t('common.cancel')" @click="dialogOpen = false" />
          <SButton :label="$t('common.save')" variant="primary" native-type="submit" />
        </div>
      </form>
    </SDialog>
  </div>
</template>

<style scoped>
.locations {
  display: grid;
  gap: 10px;
  padding: 16px;
  border: 1px solid var(--s-border);
  border-radius: var(--s-radius);
  background: var(--s-bg-surface);
}
.head { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; }
h3 { margin: 0; font-size: 14px; }
.muted { color: var(--s-text-secondary); }
.small { font-size: 12px; margin: 2px 0 0; }
.mono { font-family: var(--s-font-mono, ui-monospace, monospace); font-size: 12px; }
.row-actions { display: inline-flex; gap: 4px; justify-content: flex-end; }
.form { display: grid; gap: 10px; }
.footer { display: flex; justify-content: flex-end; gap: 8px; margin-top: 4px; }
.advanced {
  display: grid;
  gap: 6px;
  padding-top: 8px;
  border-top: 1px solid var(--s-border);
}
.advanced-title {
  font-size: 12px;
  font-weight: 650;
  color: var(--s-text);
}
</style>
