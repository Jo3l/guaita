<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
// Action rules: they watch the traffic of inspected hosts and act on their own.
import type {
  Rule,
  RuleImportReport,
  RulesOverview,
  SimulateResult,
} from "~/types/rules";
import { formatDuration, whenText } from "~/utils/rules";

const { t, locale } = useI18n();

const overview = ref<RulesOverview | null>(null);
const loading = ref(true);
const error = ref<string | null>(null);

const editorOpen = ref(false);
const editing = ref<Rule | null>(null);

const simulateOpen = ref(false);
const simulateRule = ref<Rule | null>(null);
const simulation = ref<SimulateResult | null>(null);
const simulating = ref(false);

const toRemove = ref<Rule | null>(null);
const removing = ref(false);
const removeOpen = computed({
  get: () => toRemove.value !== null,
  set: (value: boolean) => {
    if (!value) toRemove.value = null;
  },
});

const rules = computed(() => overview.value?.rules ?? []);

// ─── Rule packs: the library as a file, and back ───
const exporting = ref(false);
const importing = ref(false);
const fileInput = ref<HTMLInputElement | null>(null);
const importNotice = ref<string | null>(null);
const importSkipped = ref<string[]>([]);
// The last file read, kept to offer the "update the ones that already exist" pass.
const lastPack = ref<string | null>(null);
const canReplace = ref(false);

async function exportRules() {
  exporting.value = true;
  try {
    const res = await fetch("/admin/api/rules/export", {
      headers: { accept: "application/json" },
    });
    if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `guaita-rules-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  } catch (err) {
    error.value = message(err);
  } finally {
    exporting.value = false;
  }
}

function pickPack() {
  fileInput.value?.click();
}

async function onPackPicked(event: Event) {
  const input = event.target as HTMLInputElement;
  const file = input.files?.[0];
  // Cleared so picking the same file again fires `change`.
  input.value = "";
  if (!file) return;
  await importPack(await file.text(), false);
}

async function importPack(text: string, replace: boolean) {
  importNotice.value = null;
  importSkipped.value = [];
  lastPack.value = text;
  importing.value = true;
  try {
    let pack: unknown;
    try {
      pack = JSON.parse(text);
    } catch {
      error.value = t("actions.importInvalid");
      return;
    }
    const res = await fetch(`/admin/api/rules/import${replace ? "?replace=1" : ""}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(pack),
    });
    const data = (await res.json().catch(() => ({}))) as {
      report?: RuleImportReport;
      error?: string;
    };
    if (!res.ok || !data.report) {
      error.value = data.error ?? `${res.status} ${res.statusText}`;
      return;
    }
    const report = data.report;
    const total = report.imported.length + report.updated.length;
    importNotice.value = total
      ? t("actions.importDone", {
          imported: report.imported.length,
          updated: report.updated.length,
        })
      : t("actions.importNothing");
    importSkipped.value = report.skipped.map((skip) =>
      skip.name ? `${skip.name} — ${skip.reason}` : skip.reason,
    );
    canReplace.value = report.skipped.some(
      (skip) => skip.reason === "a rule with that name already exists",
    );
    await load();
  } catch (err) {
    error.value = message(err);
  } finally {
    importing.value = false;
  }
}

function replaceExisting() {
  if (lastPack.value) void importPack(lastPack.value, true);
}

const ruleColumns = computed(() => [
  { key: "enabled", label: "", width: 56 },
  { key: "rule", label: t("actions.colRule"), width: "36%" },
  { key: "when", label: t("actions.colWhen"), width: "26%" },
  { key: "action", label: t("actions.colAction"), width: 164 },
  { key: "hits", label: t("actions.colHits"), width: 80 },
  { key: "row-actions", label: "", width: 118, align: "right" as const },
]);

const offenderColumns = computed(() => [
  { key: "ip", label: t("actions.colIp") },
  { key: "hits", label: t("actions.colHits"), width: 90 },
  { key: "first_ms", label: t("actions.colFirst"), width: 150 },
  { key: "last_ms", label: t("actions.colLast"), width: 150 },
]);

function message(err: unknown) {
  return err instanceof Error ? err.message : String(err);
}

async function load() {
  try {
    overview.value = await apiJson<RulesOverview>("/admin/api/rules");
    error.value = null;
  } catch (err) {
    error.value = message(err);
  } finally {
    loading.value = false;
  }
}

function formatTime(ms: number) {
  if (!ms) return "—";
  return new Date(ms).toLocaleTimeString(locale.value, {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function hitsOf(rule: Rule) {
  return overview.value?.activity[rule.id]?.hits ?? 0;
}

function lastOf(rule: Rule) {
  const ms = overview.value?.activity[rule.id]?.last_ms ?? 0;
  return ms ? formatTime(ms) : t("actions.never");
}

function openEditor(rule: Rule | null) {
  editing.value = rule;
  editorOpen.value = true;
}

async function onSaved() {
  editorOpen.value = false;
  await load();
}

async function toggleRule(rule: Rule) {
  const enabled = !rule.enabled;
  rule.enabled = enabled;
  try {
    await apiJson(`/admin/api/rules/${rule.id}`, {
      method: "PATCH",
      body: JSON.stringify({ enabled }),
    });
  } catch (err) {
    rule.enabled = !enabled;
    error.value = message(err);
  }
}

async function removeRule() {
  const rule = toRemove.value;
  if (!rule) return;
  removing.value = true;
  try {
    await apiJson(`/admin/api/rules/${rule.id}`, { method: "DELETE" });
    toRemove.value = null;
    await load();
  } catch (err) {
    error.value = message(err);
  } finally {
    removing.value = false;
  }
}

async function simulate(rule: Rule) {
  simulateRule.value = rule;
  simulation.value = null;
  simulateOpen.value = true;
  simulating.value = true;
  try {
    simulation.value = await apiJson<SimulateResult>(`/admin/api/rules/${rule.id}/simulate`, {
      method: "POST",
      body: JSON.stringify({}),
    });
  } catch (err) {
    error.value = message(err);
  } finally {
    simulating.value = false;
  }
}

let timer: ReturnType<typeof setInterval> | null = null;

onMounted(() => {
  void load();
  timer = setInterval(() => {
    if (document.visibilityState === "visible") void load();
  }, 20_000);
});

onBeforeUnmount(() => {
  if (timer) clearInterval(timer);
});
</script>

<template>
  <div class="page">
    <AppPageHeader :title="$t('actions.title')" :subtitle="$t('actions.subtitle')">
      <SButton
        size="sm"
        icon="mdi-download-outline"
        :label="$t('actions.export')"
        :title="$t('actions.exportHint')"
        :loading="exporting"
        @click="exportRules"
      />
      <SButton
        size="sm"
        icon="mdi-upload-outline"
        :label="$t('actions.import')"
        :title="$t('actions.importHint')"
        :loading="importing"
        @click="pickPack"
      />
      <SButton
        size="sm"
        variant="primary"
        icon="mdi-shield-plus-outline"
        :label="$t('actions.newRule')"
        @click="openEditor(null)"
      />
    </AppPageHeader>

    <input
      ref="fileInput"
      type="file"
      accept="application/json,.json"
      class="hidden-file"
      @change="onPackPicked"
    />

    <SAlert v-if="error" variant="error" closable class="block-alert">{{ error }}</SAlert>

    <SAlert v-if="importNotice" variant="success" closable class="block-alert" @close="importNotice = null">
      {{ importNotice }}
      <template v-if="importSkipped.length">
        <p class="muted small">{{ $t("actions.importSkipped") }}</p>
        <ul class="import-list mono small">
          <li v-for="line in importSkipped" :key="line">{{ line }}</li>
        </ul>
      </template>
      <SButton
        v-if="canReplace"
        size="sm"
        :label="$t('actions.importReplace')"
        :loading="importing"
        @click="replaceExisting"
      />
    </SAlert>

    <section class="stats">
      <AppStat
        :label="$t('actions.statRules')"
        :value="overview?.stats.enabled ?? '—'"
        icon="mdi-shield-check-outline"
        tone="accent"
      />
      <AppStat
        :label="$t('actions.statHits')"
        :value="overview?.stats.hits_24h ?? '—'"
        icon="mdi-radar"
        tone="info"
      />
      <AppStat
        :label="$t('actions.statBlocked')"
        :value="overview?.stats.blocked_24h ?? '—'"
        icon="mdi-cancel"
        tone="danger"
      />
    </section>

    <AppPanel :title="$t('actions.rulesTitle')" :subtitle="$t('actions.rulesSub')" flush>
      <STable :data="rules" :columns="ruleColumns" row-key="id" :loading="loading && !rules.length">
        <template #cell-enabled="{ row }"><SSwitch :model-value="row.enabled" @update:model-value="toggleRule(row)" /></template>
        <template #cell-rule="{ row }"><RuleName :rule="row" /></template>
        <template #cell-when="{ row }"><span class="mono when" :title="whenText(row, t)">{{ whenText(row, t) }}</span></template>
        <template #cell-action="{ row }"><RuleAction :rule="row" /></template>
        <template #cell-hits="{ row }"><span class="mono">{{ hitsOf(row) }}</span><span class="muted block small">{{ lastOf(row) }}</span></template>
        <template #cell-row-actions="{ row }">
          <span class="row-actions">
            <SButton size="mini" icon="mdi-flask-outline" :title="$t('actions.simulate')" @click="simulate(row)" />
            <SButton size="mini" icon="mdi-pencil" :title="$t('actions.edit')" @click="openEditor(row)" />
            <SButton size="mini" icon="mdi-delete-outline" variant="danger" :disabled="row.builtin" :title="$t('actions.delete')" @click="toRemove = row" />
          </span>
        </template>
        <template #empty>{{ $t("actions.emptyRules") }}</template>
      </STable>
    </AppPanel>

    <SDialog
      :model-value="editorOpen"
      :title="editing ? $t('actions.editTitle') : $t('actions.newTitle')"
      size="lg"
      @update:model-value="editorOpen = $event"
    >
      <RuleEditor v-if="editorOpen" :rule="editing" @saved="onSaved" @close="editorOpen = false" />
    </SDialog>

    <SDialog v-model="simulateOpen" :title="$t('actions.simulateTitle', { name: simulateRule?.name ?? '' })" size="lg">
      <p v-if="simulating" class="muted">{{ $t("common.loading") }}</p>
      <template v-else-if="simulation">
        <p class="muted small">
          {{
            $t(
              simulation.source === "log"
                ? "actions.simulateSummaryLog"
                : "actions.simulateSummaryFlows",
              { lines: simulation.flows, matches: simulation.matches },
            )
          }}
        </p>
        <p v-if="simulation.threshold > 0" class="muted small">
          {{ $t("actions.simulateThreshold", { n: simulation.threshold, window: formatDuration(simulation.window_s) }) }}
        </p>
        <p class="muted small">
          {{ $t(simulation.source === "log" ? "actions.simulateFromLog" : "actions.simulateFromFlows") }}
        </p>
        <STable :data="simulation.offenders" :columns="offenderColumns" :max-height="320">
          <template #cell-ip="{ row }">
            <IpDetails class="mono" :ip="row.ip" />
            <span v-if="row.visitor" class="mono muted block small" :title="row.visitor">
              {{ row.visitor.slice(0, 8) }}…
            </span>
          </template>
          <template #cell-hits="{ row }"><span class="mono">{{ row.hits }}</span></template>
          <template #cell-first_ms="{ row }"><span class="mono muted">{{ formatTime(row.first_ms) }}</span></template>
          <template #cell-last_ms="{ row }"><span class="mono muted">{{ formatTime(row.last_ms) }}</span></template>
          <template #empty>{{ $t("actions.simulateNone") }}</template>
        </STable>
      </template>
    </SDialog>

    <SDialog v-model="removeOpen" :title="$t('actions.deleteTitle')">
      <p>{{ $t("actions.deleteConfirm", { name: toRemove?.name ?? "" }) }}</p>
      <template #footer>
        <SButton :label="$t('common.cancel')" @click="toRemove = null" />
        <SButton :label="$t('common.delete')" variant="danger" :loading="removing" @click="removeRule" />
      </template>
    </SDialog>
  </div>
</template>

<style scoped>
.page { display: grid; gap: 16px; }
.block-alert { margin: 0; }
.hidden-file { display: none; }
.import-list { margin: 6px 0 0; padding-left: 18px; max-height: 160px; overflow-y: auto; }
.import-list li { color: var(--s-text-secondary); }
.stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 14px; }
.muted { color: var(--s-text-secondary); }
.small { font-size: 12px; }
.block { display: block; }
.mono { font-family: var(--s-font-mono, ui-monospace, monospace); }
.when { font-size: 12px; color: var(--s-text-secondary); }
.row-actions { display: inline-flex; gap: 4px; justify-content: flex-end; }
</style>
