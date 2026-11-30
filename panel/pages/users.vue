<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
type UserRow = {
  email: string;
  role: "admin" | "viewer" | string;
  totp: boolean;
  disabled: boolean;
  created_ms: number;
  current: boolean;
};

const { t } = useI18n();
const { state } = useAuth();

const users = ref<UserRow[]>([]);
const loading = ref(true);
const error = ref<string | null>(null);
const dialogOpen = ref(false);
const editing = ref<UserRow | null>(null);
const draft = ref({ email: "", password: "", role: "viewer", disabled: false });
const saving = ref(false);
const formError = ref<string | null>(null);
const removing = ref<UserRow | null>(null);

const columns = computed(() => [
  { key: "email", label: t("users.colEmail"), width: "34%" },
  { key: "role", label: t("users.colRole"), width: 120 },
  { key: "totp", label: t("users.colTotp"), width: 110 },
  { key: "status", label: t("users.colStatus"), width: 120 },
  { key: "row-actions", label: "", width: 86, align: "right" as const },
]);

const roleOptions = computed(() => [
  { label: t("users.roleAdmin"), value: "admin" },
  { label: t("users.roleViewer"), value: "viewer" },
]);

function when(ms: number) {
  return ms ? new Date(ms).toLocaleDateString() : "—";
}

async function load() {
  if (state.value.role !== "admin") {
    await navigateTo("/");
    return;
  }
  loading.value = true;
  error.value = null;
  try {
    const data = await apiJson<{ users: UserRow[] }>("/admin/api/users");
    users.value = data.users ?? [];
  } catch (err) {
    error.value = err instanceof Error ? err.message : String(err);
  } finally {
    loading.value = false;
  }
}

function openNew() {
  editing.value = null;
  draft.value = { email: "", password: "", role: "viewer", disabled: false };
  formError.value = null;
  dialogOpen.value = true;
}

function openEdit(user: UserRow) {
  editing.value = user;
  draft.value = { email: user.email, password: "", role: user.role, disabled: user.disabled };
  formError.value = null;
  dialogOpen.value = true;
}

async function save() {
  formError.value = null;
  if (!editing.value && (!draft.value.email.trim() || draft.value.password.length < 10)) {
    formError.value = t("users.errNew");
    return;
  }
  if (editing.value && draft.value.password && draft.value.password.length < 10) {
    formError.value = t("users.errPassword");
    return;
  }
  saving.value = true;
  try {
    if (editing.value) {
      const body: Record<string, unknown> = {
        role: draft.value.role,
        disabled: draft.value.disabled,
      };
      if (draft.value.password) body.password = draft.value.password;
      const data = await apiJson<{ users: UserRow[] }>(
        `/admin/api/users/${encodeURIComponent(editing.value.email)}`,
        { method: "PATCH", body: JSON.stringify(body) },
      );
      users.value = data.users ?? users.value;
    } else {
      const data = await apiJson<{ users: UserRow[] }>("/admin/api/users", {
        method: "POST",
        body: JSON.stringify({
          email: draft.value.email.trim(),
          password: draft.value.password,
          role: draft.value.role,
        }),
      });
      users.value = data.users ?? users.value;
    }
    dialogOpen.value = false;
  } catch (err) {
    formError.value = err instanceof Error ? err.message : String(err);
  } finally {
    saving.value = false;
  }
}

async function remove() {
  const target = removing.value;
  if (!target) return;
  try {
    const data = await apiJson<{ users: UserRow[] }>(
      `/admin/api/users/${encodeURIComponent(target.email)}`,
      { method: "DELETE" },
    );
    users.value = data.users ?? users.value;
    removing.value = null;
  } catch (err) {
    error.value = err instanceof Error ? err.message : String(err);
    removing.value = null;
  }
}

onMounted(load);
</script>

<template>
  <div class="page">
    <AppPageHeader :title="$t('users.title')" :subtitle="$t('users.subtitle')">
      <SButton :label="$t('users.add')" icon="mdi-plus" variant="primary" @click="openNew" />
    </AppPageHeader>

    <SAlert v-if="error" variant="error" closable class="block-alert">{{ error }}</SAlert>

    <AppPanel flush>
      <STable :data="users" :columns="columns" row-key="email" :loading="loading">
        <template #cell-email="{ row }">
          <span class="mono">{{ row.email }}</span>
          <STag v-if="row.current" size="sm" variant="info" class="tag">{{ $t("users.you") }}</STag>
        </template>
        <template #cell-role="{ row }">
          <STag size="sm" :variant="row.role === 'admin' ? 'success' : 'default'">
            {{ row.role === "admin" ? $t("users.roleAdmin") : $t("users.roleViewer") }}
          </STag>
        </template>
        <template #cell-totp="{ row }">
          <span :class="{ muted: !row.totp }">{{ row.totp ? $t("users.on") : "—" }}</span>
        </template>
        <template #cell-status="{ row }">
          <STag v-if="row.disabled" size="sm" variant="danger">{{ $t("users.disabled") }}</STag>
          <span v-else class="muted">{{ when(row.created_ms) }}</span>
        </template>
        <template #cell-row-actions="{ row }">
          <span class="row-actions">
            <SButton size="mini" icon="mdi-pencil" :title="$t('common.edit')" @click="openEdit(row)" />
            <SButton
              size="mini"
              icon="mdi-delete-outline"
              variant="danger"
              :title="$t('common.delete')"
              :disabled="row.current"
              @click="removing = row"
            />
          </span>
        </template>
        <template #empty><span class="muted">{{ $t("users.empty") }}</span></template>
      </STable>
    </AppPanel>

    <SDialog v-model="dialogOpen" :title="editing ? $t('users.edit') : $t('users.add')">
      <form class="form" @submit.prevent="save">
        <SFormItem :label="$t('users.email')">
          <SInput v-model="draft.email" :disabled="Boolean(editing)" placeholder="persona@ejemplo.com" />
        </SFormItem>
        <SFormItem :label="editing ? $t('users.newPassword') : $t('users.password')">
          <SInput v-model="draft.password" type="password" :placeholder="$t('users.passwordHint')" />
        </SFormItem>
        <SFormItem :label="$t('users.role')">
          <SSelect
            :model-value="draft.role"
            :options="roleOptions"
            @update:model-value="draft.role = String($event)"
          />
        </SFormItem>
        <p class="muted small">{{ $t("users.roleHelp") }}</p>
        <SFormItem v-if="editing" :label="$t('users.blocked')">
          <SSwitch v-model="draft.disabled" />
        </SFormItem>
        <SAlert v-if="formError" variant="error">{{ formError }}</SAlert>
        <div class="footer">
          <SButton :label="$t('common.cancel')" @click="dialogOpen = false" />
          <SButton
            :label="$t('common.save')"
            variant="primary"
            native-type="submit"
            :loading="saving"
          />
        </div>
      </form>
    </SDialog>

    <SDialog :model-value="Boolean(removing)" :title="$t('users.deleteTitle')" @update:model-value="removing = null">
      <p class="muted">{{ $t("users.deleteText", { email: removing?.email ?? "" }) }}</p>
      <div class="footer">
        <SButton :label="$t('common.cancel')" @click="removing = null" />
        <SButton :label="$t('common.delete')" variant="danger" @click="remove" />
      </div>
    </SDialog>
  </div>
</template>

<style scoped>
.page { display: grid; gap: 16px; }
.block-alert { margin: 0; }
.mono { font-family: var(--s-font-mono, ui-monospace, monospace); font-size: 12px; }
.muted { color: var(--s-text-secondary); }
.tag { margin-left: 8px; }
.row-actions { display: inline-flex; gap: 4px; justify-content: flex-end; }
.form { display: grid; gap: 10px; }
.footer { display: flex; justify-content: flex-end; gap: 8px; margin-top: 4px; }
</style>
