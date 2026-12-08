<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
type UserRow = {
  email: string;
  role: "admin" | "operator" | "viewer" | string;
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
  { key: "email", label: t("users.colEmail"), width: "38%" },
  { key: "role", label: t("users.colRole"), width: 150 },
  { key: "totp", label: t("users.colTotp"), width: 110 },
  { key: "status", label: t("users.colStatus"), width: 130 },
  { key: "row-actions", label: "", width: 90, align: "right" as const },
]);

const roleOptions = computed(() => [
  { label: t("users.roleAdmin"), value: "admin" },
  { label: t("users.roleOperator"), value: "operator" },
  { label: t("users.roleViewer"), value: "viewer" },
]);

function roleLabel(role: string) {
  if (role === "admin") return t("users.roleAdmin");
  if (role === "operator") return t("users.roleOperator");
  return t("users.roleViewer");
}

const query = ref("");
const filtered = computed(() => {
  const needle = query.value.trim().toLowerCase();
  if (!needle) return users.value;
  return users.value.filter((user) =>
    `${user.email} ${user.role}`.toLowerCase().includes(needle),
  );
});

function initials(email: string) {
  const parts = email.split(/[\s@._-]+/).filter(Boolean);
  const value = parts.length > 1 ? `${parts[0][0]}${parts[1][0]}` : email.slice(0, 2);
  return value.toUpperCase();
}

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
      <SButton
        :label="$t('users.add')"
        icon="mdi-account-plus-outline"
        variant="primary"
        @click="openNew"
      />
    </AppPageHeader>

    <SAlert v-if="error" variant="error" closable class="block-alert">{{ error }}</SAlert>

    <section class="members">
      <div class="members-bar">
        <div class="list-tabs" role="tablist" :aria-label="$t('users.title')">
          <button type="button" class="list-tab is-active" role="tab" aria-selected="true">
            {{ $t("users.tabMembers") }}
            <span class="count">{{ users.length }}</span>
          </button>
        </div>
        <SInput v-model="query" class="search" :placeholder="$t('users.search')">
          <template #prefix><span class="mdi mdi-magnify" /></template>
        </SInput>
      </div>

      <STable :data="filtered" :columns="columns" row-key="email" :loading="loading">
        <template #cell-email="{ row }">
          <div class="member-cell">
            <span class="member-avatar">{{ initials(row.email) }}</span>
            <span class="member-email">
              <span class="member-text">{{ row.email }}</span>
              <STag v-if="row.current" size="sm" variant="info">{{ $t("users.you") }}</STag>
            </span>
          </div>
        </template>
        <template #cell-role="{ row }">
          <STag size="sm" :variant="row.role === 'admin' ? 'success' : 'default'">
            {{ roleLabel(row.role) }}
          </STag>
        </template>
        <template #cell-totp="{ row }">
          <STag size="sm" :variant="row.totp ? 'success' : 'default'">
            {{ row.totp ? $t("users.on") : $t("users.off") }}
          </STag>
        </template>
        <template #cell-status="{ row }">
          <STag v-if="row.disabled" size="sm" variant="danger">{{ $t("users.disabled") }}</STag>
          <span v-else class="muted">{{ when(row.created_ms) }}</span>
        </template>
        <template #cell-row-actions="{ row }">
          <span class="row-actions">
            <SButton size="mini" icon="mdi-pencil-outline" :title="$t('common.edit')" @click="openEdit(row)" />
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
        <template #empty>
          <span class="muted">
            {{ query.trim() ? $t("users.noResults") : $t("users.empty") }}
          </span>
        </template>
      </STable>
    </section>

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
.page { display: grid; gap: 14px; }
.block-alert { margin: 0; }
.members {
  background: var(--s-bg-surface);
  border: 1px solid var(--s-border);
  border-radius: 12px;
  box-shadow: var(--s-shadow);
  overflow: hidden;
}
.members-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  padding: 10px 12px;
  border-bottom: 1px solid var(--s-border);
}
.list-tabs {
  display: inline-flex;
  padding: 2px;
  border-radius: 999px;
  background: var(--s-bg-surface-alt);
}
.list-tab {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 26px;
  padding: 0 12px;
  border: 0;
  border-radius: 999px;
  background: var(--s-bg-surface);
  color: var(--s-text);
  box-shadow: var(--s-shadow);
  font: inherit;
  font-size: 12px;
  font-weight: 500;
}
.count { color: var(--s-text-muted); font-variant-numeric: tabular-nums; }
.search { width: 240px; max-width: 100%; }
.member-cell { display: flex; align-items: center; gap: 10px; min-width: 0; }
.member-avatar {
  display: grid;
  place-items: center;
  width: 28px;
  height: 28px;
  flex: 0 0 auto;
  border-radius: 999px;
  background: var(--s-bg-surface-alt);
  color: var(--s-text-secondary);
  font-size: 10px;
  font-weight: 600;
}
.member-email { display: flex; align-items: center; gap: 6px; min-width: 0; }
.member-text { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.muted { color: var(--s-text-secondary); }
.small { font-size: 12px; }
.row-actions { display: inline-flex; gap: 4px; justify-content: flex-end; }
.row-actions :deep(.s-btn .button-inside) {
  width: 26px;
  height: 26px;
  padding: 0;
  border-color: transparent;
  background: transparent;
  color: var(--s-text-secondary);
}
.row-actions :deep(.s-btn:hover .button-inside) {
  background: var(--s-bg-hover);
  color: var(--s-text);
}
.row-actions :deep(.s-btn--danger .button-inside) {
  background: transparent;
  color: var(--s-danger);
}
.row-actions :deep(.s-btn--danger:hover .button-inside) {
  background: var(--s-danger-subtle);
  color: var(--s-danger);
}
.form { display: grid; gap: 10px; }
.footer { display: flex; justify-content: flex-end; gap: 8px; margin-top: 4px; }
:deep(.s-table-wrap) { border: 0; border-radius: 0; }
</style>
