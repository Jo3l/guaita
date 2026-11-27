<script setup lang="ts">
const { t } = useI18n();

const text = ref("guaita.local");
const password = ref("secreto");
const notes = ref("");
const num = ref(4);
const choice = ref("staging");
const enabled = ref(true);
const checked = ref(true);
const tab = ref("general");

const panes = computed(() => [
  { name: "general", label: t("components.general") },
  { name: "headers", label: t("components.headers") },
  { name: "logs", label: t("components.logs") },
]);
const dialog = ref(false);
const progress = ref(42);
const menu = reactive({ visible: false, x: 0, y: 0 });

const options = [
  { label: "Producción", value: "prod" },
  { label: "Staging", value: "staging" },
  { label: "Local", value: "local" },
];

const columns = [
  { prop: "host", label: "Host", sortable: true },
  { prop: "upstream", label: "Upstream" },
  { prop: "status", label: "Estado", width: 120 },
  { prop: "traffic", label: "Tráfico", align: "right" as const },
];

const rows = [
  { host: "web.guaita.local", upstream: "10.0.0.5:3000", status: "active", traffic: "1.2 MB" },
  { host: "api.guaita.local", upstream: "unix:/run/api.sock", status: "active", traffic: "864 KB" },
  { host: "old.guaita.local", upstream: "10.0.0.9:8080", status: "no-cert", traffic: "—" },
];

function openMenu(event: MouseEvent) {
  menu.visible = true;
  menu.x = event.clientX;
  menu.y = event.clientY;
}

function closeMenu() {
  menu.visible = false;
}

onMounted(() => window.addEventListener("click", closeMenu));
onUnmounted(() => window.removeEventListener("click", closeMenu));
</script>

<template>
  <div class="page">
    <AppPageHeader :title="$t('components.title')" :subtitle="$t('components.subtitle')" />

    <section class="card">
      <h2>{{ $t("components.buttons") }}</h2>
      <div class="row">
        <SButton label="Default" />
        <SButton label="Primary" variant="primary" />
        <SButton label="Success" variant="success" />
        <SButton label="Warning" variant="warning" />
        <SButton label="Danger" variant="danger" />
        <SButton label="Info" variant="info" />
        <SButton label="Secondary" variant="secondary" />
        <SButton label="Texto" variant="text" />
      </div>
      <SDivider />
      <div class="row">
        <SButton size="mini" label="mini" />
        <SButton size="sm" label="sm" />
        <SButton size="md" label="md" />
        <SButton size="lg" label="lg" />
        <SButton :label="$t('components.loadingBtn')" loading />
        <SButton :label="$t('components.disabledBtn')" disabled />
        <SButton icon="mdi-refresh" :label="$t('components.withIcon')" />
      </div>
      <div class="row narrow">
        <SButton label="Block" block variant="primary" />
      </div>
    </section>

    <section class="card">
      <h2>{{ $t("components.form") }}</h2>
      <div class="form-grid">
        <SFormItem :label="$t('components.host')">
          <SInput v-model="text" placeholder="ejemplo.local" />
        </SFormItem>
        <SFormItem :label="$t('components.password')">
          <SInput v-model="password" type="password" />
        </SFormItem>
        <SFormItem :label="$t('components.port')">
          <SInputNumber v-model="num" :min="1" :max="65535" />
        </SFormItem>
        <SFormItem :label="$t('components.environment')">
          <SSelect v-model="choice" :options="options" />
        </SFormItem>
        <SFormItem :label="$t('components.notes')">
          <SInput v-model="notes" type="textarea" :rows="3" :placeholder="$t('components.notesPlaceholder')" />
        </SFormItem>
        <SFormItem :label="$t('components.switches')">
          <div class="row">
            <SSwitch v-model="enabled" />
            <SCheckbox v-model="checked" :label="$t('components.inspectActive')" />
            <SCheckbox :model-value="false" disabled :label="$t('components.readonly')" />
          </div>
        </SFormItem>
      </div>
    </section>

    <section class="card">
      <h2>{{ $t("components.alerts") }}</h2>
      <div class="stack">
        <SAlert variant="info">{{ $t("components.panelTalks") }}</SAlert>
        <SAlert variant="success">{{ $t("components.configApplied") }}</SAlert>
        <SAlert variant="warning">{{ $t("components.certExpires") }}</SAlert>
        <SAlert variant="error" closable>{{ $t("components.snippetRejected") }}</SAlert>
      </div>
      <SDivider />
      <div class="row">
        <STag variant="success">{{ $t("components.active") }}</STag>
        <STag variant="warning">{{ $t("components.pending") }}</STag>
        <STag variant="danger">{{ $t("components.down") }}</STag>
        <STag variant="info">{{ $t("components.draft") }}</STag>
        <STag size="sm">{{ $t("components.small") }}</STag>
        <STag size="lg" variant="primary">{{ $t("components.large") }}</STag>
      </div>
      <SDivider />
      <div class="row split">
        <div class="progress">
          <SProgress :percentage="progress" />
        </div>
        <SInputNumber v-model="progress" :min="0" :max="100" />
      </div>
      <SDivider />
      <div class="loading-box">
        <SLoading :loading="true">
          <p>{{ $t("components.loadingBox") }}</p>
        </SLoading>
      </div>
    </section>

    <section class="card">
      <h2>{{ $t("components.tabs") }}</h2>
      <STabs v-model="tab" :panes="panes" />
      <STabPane name="general" :active="tab === 'general'">
        <div @contextmenu.prevent="openMenu">
          <STable :data="rows" :columns="columns" row-key="host">
            <template #cell-status="{ row }">
              <STag :variant="row.status === 'active' ? 'success' : 'warning'">{{ row.status === 'active' ? $t("components.active") : $t("components.noCert") }}</STag>
            </template>
          </STable>
          <p class="muted hint">{{ $t("components.contextHint") }}</p>
        </div>
      </STabPane>
      <STabPane name="headers" :active="tab === 'headers'">
        <p class="muted">{{ $t("components.whereHeaders") }}</p>
      </STabPane>
      <STabPane name="logs" :active="tab === 'logs'">
        <p class="muted">{{ $t("components.whereLogs") }}</p>
      </STabPane>
    </section>

    <section class="card">
      <h2>{{ $t("components.dialog") }}</h2>
      <SButton :label="$t('components.openDialog')" variant="primary" @click="dialog = true" />
      <SDialog v-model="dialog" :title="$t('components.newHost')">
        <SFormItem :label="$t('components.domain')">
          <SInput placeholder="app.ejemplo.com" />
        </SFormItem>
        <template #footer>
          <SButton :label="$t('common.cancel')" @click="dialog = false" />
          <SButton :label="$t('common.save')" variant="primary" @click="dialog = false" />
        </template>
      </SDialog>
    </section>

    <SContextMenu :visible="menu.visible" :x="menu.x" :y="menu.y">
      <div class="menu-item"><span class="mdi mdi-pencil" /> {{ $t("components.edit") }}</div>
      <div class="menu-item"><span class="mdi mdi-content-copy" /> {{ $t("components.duplicate") }}</div>
      <div class="menu-item danger"><span class="mdi mdi-delete" /> {{ $t("components.delete") }}</div>
    </SContextMenu>
  </div>
</template>

<style scoped>
.page { display: grid; gap: 14px; }
.head { display: flex; flex-wrap: wrap; gap: 12px; align-items: flex-start; justify-content: space-between; margin-bottom: 20px; }
.head h1 { margin: 0 0 4px; font-size: 20px; }

.card {
  background: var(--s-bg-surface);
  border: 1px solid var(--s-border);
  border-radius: 14px;
  box-shadow: var(--s-shadow);
  padding: 18px 20px;
}
.card h2 {
  margin: 0 0 14px;
  font-size: 12px;
  text-transform: uppercase;
  letter-spacing: 0.08em;
  color: var(--s-text-secondary);
}
.row { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; }
.row.narrow { max-width: 320px; margin-top: 12px; }
.row.split { justify-content: space-between; }
.stack { display: grid; gap: 10px; }
.form-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 14px 18px; }
.progress { flex: 1 1 260px; }
.loading-box { border: 1px solid var(--s-border); border-radius: 6px; padding: 18px; }
.loading-box p { margin: 0; color: var(--s-text-secondary); }
.muted { color: var(--s-text-secondary); font-size: 13px; }
.hint { margin: 10px 0 0; }
.menu-item { display: flex; align-items: center; gap: 8px; padding: 8px 14px; cursor: pointer; font-size: 13px; }
.menu-item:hover { background: var(--s-bg-hover); }
.menu-item.danger { color: var(--s-danger, #ef6b6b); }
</style>
