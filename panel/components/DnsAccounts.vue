<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
type Account = {
  id: string;
  name: string;
  provider: string;
  zone: string;
  token_set?: boolean;
  secret_set?: boolean;
  last_error?: string | null;
};
const { t } = useI18n();
const accounts = ref<Account[]>([]);
const providers = ref<string[]>([]);
const error = ref<string | null>(null);
const saving = ref(false);
const open = ref(false);
const draft = ref({ id: "", name: "", provider: "cloudflare", zone: "", token: "", secret: "" });
const editing = computed(() => Boolean(draft.value.id));

async function load() {
  try {
    const data = await apiJson<{ accounts: Account[]; providers: string[] }>("/admin/api/dns");
    accounts.value = data.accounts ?? [];
    providers.value = data.providers ?? [];
    error.value = null;
  } catch (err) {
    error.value = err instanceof Error ? err.message : String(err);
  }
}

function startEdit(account: Account | null) {
  draft.value = account
    ? { id: account.id, name: account.name, provider: account.provider, zone: account.zone, token: "", secret: "" }
    : { id: "", name: "", provider: "cloudflare", zone: "", token: "", secret: "" };
  error.value = null;
  open.value = true;
}

async function save() {
  saving.value = true;
  error.value = null;
  try {
    const list = accounts.value.map((a) => ({
      id: a.id,
      name: a.name,
      provider: a.provider,
      zone: a.zone,
      token: "",
      secret: "",
    }));
    const entry = {
      id: draft.value.id,
      name: draft.value.name.trim(),
      provider: draft.value.provider,
      zone: draft.value.zone.trim(),
      token: draft.value.token.trim(),
      secret: draft.value.secret.trim(),
    };
    const index = list.findIndex((item) => item.id === entry.id);
    if (index >= 0) list[index] = entry;
    else list.push(entry);
    const data = await apiJson<{ accounts: Account[] }>("/admin/api/dns", {
      method: "PUT",
      body: JSON.stringify({ accounts: list }),
    });
    accounts.value = data.accounts;
    open.value = false;
  } catch (err) {
    error.value = err instanceof Error ? err.message : String(err);
  } finally {
    saving.value = false;
  }
}

async function remove(account: Account) {
  saving.value = true;
  error.value = null;
  try {
    const list = accounts.value
      .filter((item) => item.id !== account.id)
      .map((a) => ({ id: a.id, name: a.name, provider: a.provider, zone: a.zone, token: "", secret: "" }));
    const data = await apiJson<{ accounts: Account[] }>("/admin/api/dns", {
      method: "PUT",
      body: JSON.stringify({ accounts: list }),
    });
    accounts.value = data.accounts;
  } catch (err) {
    error.value = err instanceof Error ? err.message : String(err);
  } finally {
    saving.value = false;
  }
}

onMounted(load);
</script>

<template>
  <div class="dns-wrap">
    <SAlert v-if="error" variant="error" closable>{{ error }}</SAlert>
    <p class="muted small">{{ $t("settings.dnsHelp") }}</p>
    <div v-for="account in accounts" :key="account.id" class="dns-row">
      <div>
        <strong>{{ account.name }}</strong>
        <span class="muted small"> · {{ account.provider }} · {{ account.zone }}</span>
        <span v-if="account.token_set" class="muted small"> · {{ $t("settings.dnsTokenSet") }}</span>
        <p v-if="account.last_error" class="dns-error small">{{ account.last_error }}</p>
      </div>
      <span class="dns-actions">
        <SButton size="mini" icon="mdi-pencil" @click="startEdit(account)" />
        <SButton size="mini" icon="mdi-delete-outline" variant="danger" :disabled="saving" @click="remove(account)" />
      </span>
    </div>
    <SButton size="sm" icon="mdi-plus" :label="$t('settings.dnsAdd')" @click="startEdit(null)" />
    <SDialog v-model="open" :title="editing ? $t('settings.dnsEdit') : $t('settings.dnsAdd')">
      <form class="dns-form" @submit.prevent="save">
        <SFormItem :label="$t('settings.dnsName')">
          <SInput v-model="draft.name" />
        </SFormItem>
        <SFormItem :label="$t('settings.dnsProvider')">
          <SSelect v-model="draft.provider" :options="providers.map((p) => ({ label: p, value: p }))" />
        </SFormItem>
        <SFormItem :label="$t('settings.dnsZone')">
          <SInput v-model="draft.zone" placeholder="example.com" />
        </SFormItem>
        <SFormItem :label="$t('settings.dnsToken')">
          <input v-model="draft.token" class="dns-secret" type="password" autocomplete="off" :placeholder="editing ? '••••••' : ''" />
        </SFormItem>
        <SFormItem v-if="draft.provider === 'porkbun'" :label="$t('settings.dnsSecret')">
          <input v-model="draft.secret" class="dns-secret" type="password" autocomplete="off" :placeholder="editing ? '••••••' : ''" />
        </SFormItem>
        <div class="dns-footer">
          <SButton :label="$t('common.cancel')" @click="open = false" />
          <SButton :label="$t('common.save')" variant="primary" native-type="submit" :loading="saving" />
        </div>
      </form>
    </SDialog>
  </div>
</template>

<style scoped>
.dns-wrap { display: grid; gap: 10px; }
.dns-row { display: flex; justify-content: space-between; align-items: start; gap: 12px; padding: 8px 0; border-bottom: 1px solid var(--s-border); }
.dns-actions { display: inline-flex; gap: 4px; }
.dns-error { color: var(--s-danger); margin: 4px 0 0; }
.dns-form { display: grid; gap: 10px; }
.dns-footer { display: flex; justify-content: flex-end; gap: 8px; }
.dns-secret { width: 100%; padding: 6px 8px; border: 1px solid var(--s-border); border-radius: 6px; background: var(--s-bg-input, var(--s-bg)); color: var(--s-text); }
</style>
