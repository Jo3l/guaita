<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
// What a request meets on this host, in the order nginx applies it. Read-only on purpose: every
// layer has its own editor and its own save semantics, so a second form here would drift. The
// answer to "why did this client get a 403" was reading the generated nginx.conf.
import type { HostConfig } from "~/types/hosts";
import type { Binding, HostActions, Rule, RuleAction } from "~/types/rules";

const props = defineProps<{ hostId: string; host: HostConfig }>();
const emit = defineEmits<{ go: [tab: string] }>();
const { t } = useI18n();

const data = ref<HostActions | null>(null);
const loading = ref(true);
const error = ref<string | null>(null);

onMounted(async () => {
  try {
    data.value = await apiJson<HostActions>(`/admin/api/hosts/${props.hostId}/actions`);
  } catch (err) {
    error.value = err instanceof Error ? err.message : String(err);
  } finally {
    loading.value = false;
  }
});

/** The bindings that are on, with the parameters this host overrides already applied. */
const active = computed<{ rule: Rule; action: RuleAction }[]>(() => {
  const rules = data.value?.rules ?? [];
  return (data.value?.bindings ?? []).flatMap((binding: Binding) => {
    if (!binding.enabled) return [];
    const rule = rules.find((item) => item.id === binding.rule_id);
    return rule ? [{ rule, action: binding.action ?? rule.action }] : [];
  });
});

const count = (match: (action: RuleAction) => boolean) =>
  active.value.filter((entry) => match(entry.action)).length;

const policies = computed(() => (props.host.countries ?? []).filter((p) => p.mode !== "off" && p.list.length));
const limits = computed(() => props.host.limits);
const mtls = computed(() => props.host.client_tls);
const sso = computed(() => props.host.forward_auth);

type Layer = {
  key: string;
  code: string;
  what: string;
  detail: string;
  /** Panel tab that owns this layer, and its label key. */
  tab: string;
  tabLabel: string;
  on: boolean;
};

const layers = computed<Layer[]>(() => {
  const banIp = count((a) => a.kind === "ban" && a.ban_scope !== "profile");
  const banVisitor = count((a) => a.kind === "ban" && a.ban_scope === "profile");
  const challenge = policies.value.filter((p) => p.action === "challenge").length;
  const users = (props.host.access_users ?? []).length;
  const lists = (props.host.access_lists ?? []).length;
  const rps = limits.value?.rps ?? 0;
  const connections = limits.value?.connections ?? 0;
  const coreRules = count((a) => a.kind === "block" || a.kind === "status" || a.kind === "redirect" || a.kind === "dom");
  const mtlsOn = Boolean(mtls.value && mtls.value.mode !== "off" && mtls.value.ca_pem?.trim());
  const ssoOn = Boolean(sso.value?.url);

  return [
    {
      key: "mtls",
      code: "TLS",
      what: t("hosts.respMtls"),
      detail: mtlsOn
        ? `${mtls.value?.mode}${mtls.value?.headers ? " · X-Client-*" : ""}`
        : t("hosts.respOff"),
      tab: "certificate",
      tabLabel: "hosts.tabCertificate",
      on: mtlsOn,
    },
    {
      key: "ban-ip",
      code: "403",
      what: t("hosts.respBanIp"),
      detail: banIp ? t("hosts.respRulesOn", { n: banIp }) : t("hosts.respOff"),
      tab: "actions",
      tabLabel: "hosts.tabActions",
      on: banIp > 0,
    },
    {
      key: "ban-visitor",
      code: "403",
      what: t("hosts.respBanVisitor"),
      detail: banVisitor ? t("hosts.respRulesOn", { n: banVisitor }) : t("hosts.respOff"),
      tab: "actions",
      tabLabel: "hosts.tabActions",
      on: banVisitor > 0,
    },
    {
      key: "challenge",
      code: "418",
      what: t("hosts.respChallenge"),
      detail:
        challenge || banVisitor
          ? t("hosts.respChallengeDetail", { n: challenge + (banVisitor ? 1 : 0) })
          : t("hosts.respOff"),
      tab: challenge ? "general" : "actions",
      tabLabel: challenge ? "hosts.tabGeneral" : "hosts.tabActions",
      on: challenge > 0 || banVisitor > 0,
    },
    {
      key: "country",
      code: policies.value.some((p) => p.action === "challenge") ? "418" : "403",
      what: t("hosts.respCountry"),
      detail: policies.value.length
        ? policies.value
            .map((policy) => `${policy.mode === "allow" ? "=" : "!"}${policy.list.join("/")}`)
            .join(" · ")
        : t("hosts.respOff"),
      tab: "general",
      tabLabel: "hosts.tabGeneral",
      on: policies.value.length > 0,
    },
    {
      key: "access",
      code: "401",
      what: t("hosts.respAccess"),
      detail: users || lists ? t("hosts.respClients", { users, lists }) : t("hosts.respOff"),
      tab: "access",
      tabLabel: "hosts.tabAccess",
      on: users > 0 || lists > 0,
    },
    {
      key: "limits",
      code: "429",
      what: t("hosts.respLimits"),
      detail:
        rps || connections
          ? `${rps ? `${rps} rps` : ""}${rps && connections ? " · " : ""}${connections ? `${connections} conn` : ""}`
          : t("hosts.respOff"),
      tab: "limits",
      tabLabel: "hosts.tabLimits",
      on: rps > 0 || connections > 0,
    },
    {
      key: "rules",
      code: "core",
      what: t("hosts.respRules"),
      detail: data.value && !data.value.inspect
        ? t("hosts.respInert")
        : coreRules
          ? t("hosts.respRulesOn", { n: coreRules })
          : t("hosts.respOff"),
      tab: "actions",
      tabLabel: "hosts.tabActions",
      on: coreRules > 0 && Boolean(data.value?.inspect),
    },
    {
      key: "sso",
      code: "401",
      what: t("hosts.respSso"),
      detail: ssoOn ? String(sso.value?.url) : t("hosts.respOff"),
      tab: "access",
      tabLabel: "hosts.tabAccess",
      on: ssoOn,
    },
  ];
});
</script>

<template>
  <div class="responses">
    <SAlert v-if="error" variant="error" closable>{{ error }}</SAlert>
    <AppPanel :title="$t('hosts.responsesTitle')" :subtitle="$t('hosts.responsesSubtitle')" flush>
      <div class="resp-list">
        <div v-for="row in layers" :key="row.key" class="resp-row" :class="{ off: !row.on }">
          <span class="resp-code mono">{{ row.code }}</span>
          <div class="resp-text">
            <span class="resp-what">{{ row.what }}</span>
            <span class="resp-detail mono">{{ row.detail }}</span>
          </div>
          <SButton
            size="mini"
            variant="text"
            :label="$t(row.tabLabel)"
            @click="emit('go', row.tab)"
          />
        </div>
      </div>
    </AppPanel>
    <p v-if="!loading" class="muted small">{{ $t("hosts.responsesHint") }}</p>
  </div>
</template>

<style scoped>
.responses { display: grid; gap: 10px; }
.resp-list { display: grid; }
.resp-row {
  display: grid;
  grid-template-columns: 64px minmax(0, 1fr) auto;
  gap: 12px;
  align-items: center;
  padding: 10px 14px;
  border-bottom: 1px solid var(--s-border);
}
.resp-row:last-child { border-bottom: 0; }
.resp-row.off { opacity: 0.55; }
.resp-code {
  font-size: 12px;
  font-weight: 600;
  color: var(--s-accent);
  text-align: center;
}
.resp-row.off .resp-code { color: var(--s-text-secondary); }
.resp-text { display: grid; gap: 2px; min-width: 0; }
.resp-what { font-size: 13px; }
.resp-detail {
  font-size: 12px;
  color: var(--s-text-secondary);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.muted { color: var(--s-text-secondary); }
.small { font-size: 12px; margin: 0; }
</style>
