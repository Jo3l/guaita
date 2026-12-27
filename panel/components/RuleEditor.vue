<script setup lang="ts">
import type { ActionKind, Rule } from "~/types/rules";
import { actionKindKey, formatDuration, kindNeedsInspection, parseList } from "~/utils/rules";

const props = defineProps<{ rule: Rule | null }>();
const emit = defineEmits<{ saved: []; close: [] }>();
const { t } = useI18n();

const error = ref<string | null>(null);
const saving = ref(false);
const step = ref<1 | 2>(1);
const chosen = ref(false);

const draft = ref({
  name: "",
  description: "",
  enabled: true,
  dry_run: false,
  host_id: "",
  path: "",
  query: "",
  method: "",
  agent: "",
  statuses: "",
  accessAuth: false,
  threshold: 0,
  windowMin: 30,
  kind: "block" as ActionKind,
  status: 403,
  body: "",
  to: "",
  ttlMin: 60,
  escalate: "3600, 21600, 86400, 604800",
  maxPerDay: 3,
  find: "",
  replace: "",
});

/** What the rule does. It is independent of the conditions: they all combine with AND. */
const actions = [
  { kind: "block", icon: "mdi-cancel", desc: "actBlockDesc" },
  { kind: "status", icon: "mdi-message-text-outline", desc: "actRespondDesc" },
  { kind: "redirect", icon: "mdi-vector-polyline", desc: "actRedirectDesc" },
  { kind: "ban", icon: "mdi-shield-lock-outline", desc: "actBanDesc" },
  { kind: "log", icon: "mdi-clipboard-text-outline", desc: "actLogDesc" },
  { kind: "dom", icon: "mdi-code-tags", desc: "actDomDesc" },
] as const;

const current = computed(() => actions.find((action) => action.kind === draft.value.kind) ?? actions[0]);
const isDom = computed(() => draft.value.kind === "dom");
/**
 * The kind decides whether the core has to be in the path: blocking, answering, redirecting and
 * rewriting do; banning and logging work from the traffic log. What a ban does — challenge,
 * visitor or address — is the host's Ban tab, not a parameter of the rule.
 */
const needsInspection = computed(() => kindNeedsInspection(draft.value.kind));
const isBan = computed(() => draft.value.kind === "ban");
const countsResponses = computed(
  () =>
    (draft.value.kind === "ban" || draft.value.kind === "log") &&
    parseList(draft.value.statuses).length > 0,
);
/** Status codes only count where the engine reads them: ban/log (response phase) and dom (filter). */
const showStatuses = computed(
  () => draft.value.kind === "ban" || draft.value.kind === "log" || isDom.value,
);
const phaseHint = computed(() => {
  if (isDom.value) return t("actions.condDom");
  return countsResponses.value ? t("actions.condResponse") : t("actions.condRequest");
});
const statusesHelp = computed(() =>
  isDom.value ? t("actions.fDomStatusesHelp") : t("actions.fStatusesHelp"),
);

function resetDraft() {
  draft.value.name = "";
  draft.value.description = "";
  draft.value.enabled = true;
  draft.value.dry_run = false;
  draft.value.host_id = "";
  draft.value.path = "";
  draft.value.query = "";
  draft.value.method = "";
  draft.value.agent = "";
  draft.value.statuses = "";
  draft.value.accessAuth = false;
  draft.value.threshold = 0;
  draft.value.windowMin = 30;
  draft.value.kind = "block";
  draft.value.status = 403;
  draft.value.body = "";
  draft.value.to = "";
  draft.value.ttlMin = 60;
  draft.value.escalate = "3600, 21600, 86400, 604800";
  draft.value.maxPerDay = 3;
  draft.value.find = "";
  draft.value.replace = "";
}

function fill(rule: Rule | null) {
  error.value = null;
  if (!rule) {
    resetDraft();
    chosen.value = false;
    step.value = 1;
    return;
  }
  draft.value.name = rule.name;
  draft.value.description = rule.description;
  draft.value.enabled = rule.enabled;
  draft.value.dry_run = rule.dry_run;
  draft.value.host_id = rule.host_id;
  draft.value.path = rule.when.path;
  draft.value.query = rule.when.query;
  draft.value.method = rule.when.method;
  draft.value.agent = rule.when.agent;
  draft.value.statuses = rule.when.status.join(", ");
  draft.value.accessAuth = Boolean(rule.when.access_auth);
  draft.value.threshold = rule.threshold;
  draft.value.windowMin = Math.max(1, Math.round(rule.window_s / 60)) || 30;
  draft.value.kind = rule.action.kind;
  // The engine does not accept an inherited rule with status codes and a request action:
  // it is shown as a log, the only legal reading of those status codes.
  if (rule.when.status.length > 0 && !showStatuses.value) draft.value.kind = "log";
  draft.value.status = rule.action.status || (rule.action.kind === "redirect" ? 302 : 404);
  draft.value.body = rule.action.body;
  draft.value.to = rule.action.to;
  draft.value.ttlMin = Math.max(1, Math.round(rule.action.ttl_s / 60));
  draft.value.escalate = rule.action.escalate.join(", ");
  draft.value.maxPerDay = rule.action.max_per_day;
  draft.value.find = rule.action.find;
  draft.value.replace = rule.action.replace;
  chosen.value = true;
  step.value = 2;
}

watch(() => props.rule, fill, { immediate: true });

function choose(kind: ActionKind) {
  draft.value.kind = kind;
  chosen.value = true;
  error.value = null;
  // The status codes of a response action do not apply to block, respond or redirect.
  if (kind !== "ban" && kind !== "log" && kind !== "dom") draft.value.statuses = "";
  if (kind === "status") draft.value.status = 404;
  if (kind === "redirect" && (draft.value.status < 300 || draft.value.status > 399)) {
    draft.value.status = 302;
  }
  if (kind === "ban" && draft.value.threshold <= 0) {
    draft.value.threshold = 3;
    draft.value.windowMin = 30;
  }
  if (kind === "dom") {
    draft.value.threshold = 0;
    draft.value.windowMin = 0;
    if (!draft.value.path.trim() && !draft.value.query.trim()) draft.value.path = ".*";
  }
  step.value = 2;
}

const asnClassOptions = computed(() => [
  { label: t("actions.anyAsnClass"), value: "" },
  { label: t("actions.asnHosting"), value: "hosting" },
  { label: t("actions.asnOther"), value: "other" },
]);

const methodOptions = computed(() => {
  const options = [
    { label: t("actions.anyMethod"), value: "" },
    ...["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].map((method) => ({
      label: method,
      value: method,
    })),
  ];
  // A stored value the list does not offer still has to be shown: a builtin can carry a
  // combination (`TRACE|TRACK|DEBUG|CONNECT`, refused by one rule), and a rule that came from a
  // pack can carry anything. Without this the select would print an empty field over a rule that
  // does have a method.
  const stored = draft.value.method;
  if (stored && !options.some((option) => option.value === stored)) {
    options.push({ label: stored, value: stored });
  }
  return options;
});

const thresholdHelp = computed(() =>
  t("actions.fThresholdHelp", {
    sample: formatDuration(Math.max(1, Number(draft.value.windowMin) || 30) * 60),
  }),
);

async function submit() {
  error.value = null;
  const name = draft.value.name.trim();
  if (!name) {
    error.value = t("actions.errName");
    return;
  }

  const path = draft.value.path.trim();
  const query = draft.value.query.trim();
  const agent = draft.value.agent.trim();
  const statuses = showStatuses.value ? parseList(draft.value.statuses) : [];
  if (statuses.some((status) => status < 100 || status > 599)) {
    error.value = t("actions.errStatusRange");
    return;
  }
  if (isDom.value && !path && !query) {
    error.value = t("actions.errDomTarget");
    return;
  }
  if (
    !path &&
    !query &&
    !agent &&
    !draft.value.method &&
    !draft.value.accessAuth &&
    statuses.length === 0
  ) {
    error.value = t("actions.errConditions");
    return;
  }
  if (draft.value.kind === "redirect" && !draft.value.to.trim()) {
    error.value = t("actions.errTo");
    return;
  }
  if (isDom.value && !draft.value.find.trim()) {
    error.value = t("actions.errFind");
    return;
  }

  const threshold = isDom.value ? 0 : Math.max(0, Number(draft.value.threshold) || 0);
  const window_s =
    threshold > 0 ? Math.max(5, Math.round((Number(draft.value.windowMin) || 30) * 60)) : 0;
  const statusCode =
    draft.value.kind === "status" || draft.value.kind === "redirect"
      ? Number(draft.value.status) || (draft.value.kind === "redirect" ? 302 : 404)
      : 0;

  const payload = {
    name,
    description: draft.value.description.trim(),
    enabled: draft.value.enabled,
    dry_run: draft.value.dry_run,
    host_id: draft.value.host_id,
    when: {
      path,
      query,
      method: draft.value.method,
      agent,
      status: statuses,
      access_auth: draft.value.accessAuth,
    },
    threshold,
    window_s,
    action: {
      kind: draft.value.kind,
      status: statusCode,
      body: draft.value.kind === "status" ? draft.value.body : "",
      to: draft.value.kind === "redirect" ? draft.value.to.trim() : "",
      ttl_s: Math.max(60, Math.round((Number(draft.value.ttlMin) || 60) * 60)),
      escalate: parseList(draft.value.escalate),
      max_per_day: Math.max(0, Number(draft.value.maxPerDay) || 0),
      find: isDom.value ? draft.value.find.trim() : "",
      replace: isDom.value ? draft.value.replace : "",
      max_bytes: 0,
    },
  };

  saving.value = true;
  try {
    if (props.rule) {
      await apiJson(`/admin/api/rules/${props.rule.id}`, {
        method: "PATCH",
        body: JSON.stringify(payload),
      });
    } else {
      await apiJson("/admin/api/rules", { method: "POST", body: JSON.stringify(payload) });
    }
    emit("saved");
  } catch (err) {
    error.value = err instanceof Error ? err.message : String(err);
  } finally {
    saving.value = false;
  }
}
</script>

<template>
  <form class="editor" @submit.prevent="submit">
    <SAlert v-if="error" variant="error" closable class="block-alert">{{ error }}</SAlert>

    <template v-if="step === 1">
      <div class="step-head">
        <h3>{{ $t("actions.actTitle") }}</h3>
        <p class="muted small">{{ $t("actions.actSubtitle") }}</p>
      </div>

      <div class="types">
        <button
          v-for="option in actions"
          :key="option.kind"
          type="button"
          class="type-card"
          :class="{ active: chosen && draft.kind === option.kind }"
          @click="choose(option.kind)"
        >
          <span class="mdi" :class="option.icon" />
          <strong>{{ $t(actionKindKey(option.kind)) }}</strong>
          <small>{{ $t(`actions.${option.desc}`) }}</small>
          <em
            class="mode-hint"
            :class="{ advanced: kindNeedsInspection(option.kind) }"
            :title="$t(kindNeedsInspection(option.kind) ? 'actions.modeAdvancedHelp' : 'actions.modeFastHelp')"
          >
            {{ $t(kindNeedsInspection(option.kind) ? "actions.modeAdvanced" : "actions.modeFast") }}
          </em>
        </button>
      </div>

      <div class="footer">
        <SButton :label="$t('common.cancel')" @click="emit('close')" />
      </div>
    </template>

    <template v-else>
      <div class="type-bar">
        <span class="type-chip">
          <span class="mdi" :class="current.icon" />
          {{ $t(actionKindKey(current.kind)) }}
        </span>
        <button type="button" class="link-btn" @click="step = 1">
          <span class="mdi mdi-swap-horizontal" />
          {{ $t("actions.changeAction") }}
        </button>
      </div>

      <div class="two">
        <SFormItem :label="$t('actions.fName')">
          <SInput v-model="draft.name" :placeholder="$t('actions.fNamePlaceholder')" />
        </SFormItem>
        <SFormItem :label="$t('actions.fDescription')">
          <SInput v-model="draft.description" :placeholder="$t('actions.fDescriptionPlaceholder')" />
        </SFormItem>
      </div>

      <section class="section">
        <h3>{{ $t("actions.condTitle") }}</h3>
        <p class="muted small">{{ $t("actions.condSub") }}</p>

        <div class="two">
          <SFormItem :label="$t('actions.fPath')">
            <SInput v-model="draft.path" placeholder="^/wp-login\.php$" />
          </SFormItem>
          <SFormItem :label="$t('actions.fQuery')">
            <SInput v-model="draft.query" placeholder="(?i)union.*select.*\(" />
          </SFormItem>
          <SFormItem :label="$t('actions.fAgent')">
            <SInput v-model="draft.agent" placeholder="(?i)(nikto|sqlmap)" />
          </SFormItem>
          <SFormItem :label="$t('actions.fMethod')">
            <SSelect v-model="draft.method" :options="methodOptions" />
          </SFormItem>
        </div>

        <SFormItem :label="$t('actions.fAccessAuth')">
          <SSwitch v-model="draft.accessAuth" />
        </SFormItem>
        <p class="muted small">{{ $t("actions.fAccessAuthHelp") }}</p>

        <SFormItem
          v-if="showStatuses"
          :label="$t(isDom ? 'actions.fStatusesFilter' : 'actions.fStatuses')"
        >
          <SInput v-model="draft.statuses" placeholder="200, 401, 403, 429" />
        </SFormItem>
        <p v-if="showStatuses" class="muted small">{{ statusesHelp }}</p>

        <p v-if="isDom" class="muted small">{{ $t("actions.fContentPathHelp") }}</p>
        <p v-else class="muted small">{{ $t("actions.fRegexHelp") }}</p>
        <p class="muted small"><span class="mdi mdi-clock-outline" /> {{ phaseHint }}</p>
        <p v-if="needsInspection" class="muted small">
          <span class="mdi mdi-eye-outline" /> {{ $t("actions.needsInspectionHelp") }}
        </p>
      </section>

      <section class="section">
        <h3>{{ $t(actionKindKey(current.kind)) }}</h3>

        <div v-if="draft.kind === 'status' || draft.kind === 'redirect'" class="two">
          <SFormItem :label="$t('actions.fStatusCode')">
            <SInputNumber v-model="draft.status" :min="100" :max="599" />
          </SFormItem>
          <SFormItem v-if="draft.kind === 'redirect'" :label="$t('actions.fTo')">
            <SInput v-model="draft.to" placeholder="https://ejemplo.com/nuevo" />
          </SFormItem>
        </div>

        <SFormItem v-if="draft.kind === 'status'" :label="$t('actions.fBody')">
          <SInput v-model="draft.body" placeholder="not found" />
        </SFormItem>

        <template v-if="isDom">
          <SFormItem :label="$t('actions.fFind')">
            <SInput v-model="draft.find" placeholder="</body>" />
          </SFormItem>
          <SFormItem :label="$t('actions.fReplace')">
            <SInput
              v-model="draft.replace"
              placeholder='<script src="/guaita.js"></script></body>'
            />
          </SFormItem>
          <p class="muted small">{{ $t("actions.fFindHelp") }}</p>
        </template>

        <template v-else>
          <div class="two">
            <SFormItem :label="$t('actions.fThreshold')">
              <SInputNumber v-model="draft.threshold" :min="0" :max="100000" />
            </SFormItem>
            <SFormItem :label="$t('actions.fWindow')">
              <SInputNumber
                v-model="draft.windowMin"
                :min="1"
                :max="10080"
                :disabled="!draft.threshold"
              />
            </SFormItem>
          </div>
          <p class="muted small">{{ thresholdHelp }}</p>
        </template>

        <template v-if="isBan">
          <div class="two">
            <SFormItem :label="$t('actions.fTtl')">
              <SInputNumber v-model="draft.ttlMin" :min="1" :max="525600" />
            </SFormItem>
            <SFormItem :label="$t('actions.fMaxPerDay')">
              <SInputNumber v-model="draft.maxPerDay" :min="0" :max="100" />
            </SFormItem>
          </div>
          <SFormItem :label="$t('actions.fEscalate')">
            <SInput v-model="draft.escalate" placeholder="3600, 21600, 86400, 604800" />
          </SFormItem>
          <p class="muted small">
            {{ $t("actions.fBanHelp", { ttl: formatDuration(Math.max(1, draft.ttlMin) * 60) }) }}
          </p>
          <p class="muted small">{{ $t("actions.fBanHostNote") }}</p>
        </template>
      </section>

      <section class="section">
        <h3>{{ $t("actions.fDetails") }}</h3>
        <div class="two">
          <SFormItem :label="$t('actions.fEnabled')"><SSwitch v-model="draft.enabled" /></SFormItem>
          <SFormItem :label="$t('actions.fDryRun')"><SSwitch v-model="draft.dry_run" /></SFormItem>
        </div>
        <p class="muted small">{{ $t("actions.fDryRunHelp") }}</p>
      </section>

      <div class="footer">
        <SButton :label="$t('common.cancel')" @click="emit('close')" />
        <SButton
          :label="props.rule ? $t('common.save') : $t('actions.create')"
          variant="primary"
          native-type="submit"
          :loading="saving"
        />
      </div>
    </template>
  </form>
</template>

<style scoped>
.editor { display: grid; gap: 14px; }
.block-alert { margin: 0; }
.step-head h3 { margin: 0 0 2px; font-size: 15px; }
.types { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 10px; }
.type-card {
  display: grid;
  gap: 6px;
  padding: 14px;
  text-align: left;
  border: 1px solid var(--s-border);
  border-radius: var(--s-radius);
  background: var(--s-bg-surface-alt);
  color: var(--s-text);
  cursor: pointer;
  transition: border-color 0.15s, background 0.15s;
}
.type-card:hover { border-color: var(--s-border-focus); background: var(--s-bg-hover); }
.mode-hint {
  font-style: normal;
  font-size: 11px;
  color: var(--s-text-secondary);
}
.mode-hint.advanced {
  color: var(--s-warning, var(--s-text-secondary));
}

.type-card.active { border-color: var(--s-accent); background: var(--s-accent-subtle); }
.type-card:focus-visible { outline: 2px solid var(--s-border-focus); outline-offset: 2px; }
.type-card .mdi { font-size: 20px; color: var(--s-accent); }
.type-card strong { font-size: 13.5px; }
.type-card small { color: var(--s-text-secondary); font-size: 12px; line-height: 1.35; }
.link-btn {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 0;
  border: 0;
  background: none;
  color: var(--s-accent);
  font: inherit;
  cursor: pointer;
}
.link-btn:hover { color: var(--s-accent-hover); text-decoration: underline; }
.type-bar { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }
.type-chip {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 4px 10px;
  border: 1px solid var(--s-border);
  border-radius: 999px;
  background: var(--s-bg-surface-alt);
  font-size: 12px;
  font-weight: 600;
}
.type-chip .mdi { color: var(--s-accent); font-size: 16px; }
.section { display: grid; gap: 10px; padding-top: 12px; border-top: 1px solid var(--s-border); }
.section h3 {
  margin: 0;
  color: var(--s-text-muted);
  font-size: 11px;
  font-weight: 600;
  letter-spacing: 0.08em;
  text-transform: uppercase;
}
.two { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 10px; }
.muted { color: var(--s-text-secondary); }
.small { font-size: 12px; margin: -4px 0 4px; }
.footer { display: flex; justify-content: flex-end; gap: 8px; margin-top: 6px; }
@media (max-width: 640px) {
  .types { grid-template-columns: 1fr; }
}
</style>
