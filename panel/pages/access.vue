<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
// Usuarios y listas de acceso: basic auth de nginx y reglas de IP reutilizables por los hosts.
import type { AccessList, AccessOverview, AccessUser } from "~/types/access";

const { t } = useI18n();

const overview = ref<AccessOverview | null>(null);
const loading = ref(true);
const error = ref<string | null>(null);

const users = computed(() => overview.value?.users ?? []);
const lists = computed(() => overview.value?.lists ?? []);

const userOpen = ref(false);
const editingUser = ref<AccessUser | null>(null);
const userDraft = ref({ name: "", password: "" });
const savingUser = ref(false);

const listOpen = ref(false);
const editingList = ref<AccessList | null>(null);
const listDraft = ref({ name: "", users: [] as string[], allow: [] as string[], deny: [] as string[] });
const savingList = ref(false);

const toRemove = ref<{ kind: "user" | "list"; id: string; name: string } | null>(null);
const removing = ref(false);
const removeOpen = computed({
  get: () => toRemove.value !== null,
  set: (value: boolean) => {
    if (!value) toRemove.value = null;
  },
});

const userColumns = computed(() => [
  { key: "name", label: t("access.colName"), width: "34%" },
  { key: "inLists", label: t("access.colLists"), width: "44%" },
  { key: "row-actions", label: "", width: 96, align: "right" as const },
]);

const listColumns = computed(() => [
  { key: "name", label: t("access.colName"), width: "26%" },
  { key: "users", label: t("access.colUsers"), width: "30%" },
  { key: "allow", label: t("access.colAllow"), width: "18%" },
  { key: "deny", label: t("access.colDeny"), width: "14%" },
  { key: "row-actions", label: "", width: 96, align: "right" as const },
]);

function message(err: unknown) {
  return err instanceof Error ? err.message : String(err);
}

async function load() {
  try {
    overview.value = await apiJson<AccessOverview>("/admin/api/access");
    error.value = null;
  } catch (err) {
    error.value = message(err);
  } finally {
    loading.value = false;
  }
}

function listsOf(user: AccessUser) {
  return lists.value.filter((list) => list.users.includes(user.id)).map((list) => list.name);
}

function userNames(list: AccessList) {
  return list.users
    .map((id) => users.value.find((user) => user.id === id)?.name)
    .filter((name): name is string => Boolean(name));
}

function openUser(user: AccessUser | null) {
  editingUser.value = user;
  userDraft.value = { name: user?.name ?? "", password: "" };
  error.value = null;
  userOpen.value = true;
}

async function saveUser() {
  if (!userDraft.value.name.trim()) {
    error.value = t("access.errName");
    return;
  }
  if (!editingUser.value && userDraft.value.password.length < 4) {
    error.value = t("access.errPassword");
    return;
  }
  savingUser.value = true;
  try {
    const body = JSON.stringify({
      name: userDraft.value.name.trim(),
      password: userDraft.value.password,
    });
    if (editingUser.value) {
      await apiJson(`/admin/api/access/users/${editingUser.value.id}`, { method: "PATCH", body });
    } else {
      await apiJson("/admin/api/access/users", { method: "POST", body });
    }
    userOpen.value = false;
    await load();
  } catch (err) {
    error.value = message(err);
  } finally {
    savingUser.value = false;
  }
}

function openList(list: AccessList | null) {
  editingList.value = list;
  listDraft.value = {
    name: list?.name ?? "",
    users: [...(list?.users ?? [])],
    allow: [...(list?.allow ?? [])],
    deny: [...(list?.deny ?? [])],
  };
  error.value = null;
  listOpen.value = true;
}

async function saveList() {
  if (!listDraft.value.name.trim()) {
    error.value = t("access.errName");
    return;
  }
  savingList.value = true;
  try {
    const body = JSON.stringify({
      name: listDraft.value.name.trim(),
      users: listDraft.value.users,
      allow: listDraft.value.allow,
      deny: listDraft.value.deny,
    });
    if (editingList.value) {
      await apiJson(`/admin/api/access/lists/${editingList.value.id}`, { method: "PATCH", body });
    } else {
      await apiJson("/admin/api/access/lists", { method: "POST", body });
    }
    listOpen.value = false;
    await load();
  } catch (err) {
    error.value = message(err);
  } finally {
    savingList.value = false;
  }
}

function toggleMember(id: string) {
  const index = listDraft.value.users.indexOf(id);
  if (index >= 0) listDraft.value.users.splice(index, 1);
  else listDraft.value.users.push(id);
}

async function remove() {
  const target = toRemove.value;
  if (!target) return;
  removing.value = true;
  try {
    const path = target.kind === "user" ? "users" : "lists";
    await apiJson(`/admin/api/access/${path}/${target.id}`, { method: "DELETE" });
    toRemove.value = null;
    await load();
  } catch (err) {
    error.value = message(err);
  } finally {
    removing.value = false;
  }
}

onMounted(() => void load());
</script>

<template>
  <div class="page">
    <AppPageHeader :title="$t('access.title')" :subtitle="$t('access.subtitle')">
      <SButton
        size="sm"
        icon="mdi-account-plus-outline"
        :label="$t('access.newUser')"
        @click="openUser(null)"
      />
      <SButton
        size="sm"
        variant="primary"
        icon="mdi-shield-account-outline"
        :label="$t('access.newList')"
        @click="openList(null)"
      />
    </AppPageHeader>

    <SAlert v-if="error" variant="error" closable class="block-alert">{{ error }}</SAlert>

    <AppPanel :title="$t('access.usersTitle')" :subtitle="$t('access.usersSub')" flush>
      <STable :data="users" :columns="userColumns" row-key="id" :loading="loading && !users.length">
        <template #cell-name="{ row }">
          <span class="mdi mdi-account-outline lead" />
          <strong>{{ row.name }}</strong>
        </template>
        <template #cell-inLists="{ row }">
          <span v-if="listsOf(row).length" class="tags">
            <STag v-for="name in listsOf(row)" :key="name" variant="info">{{ name }}</STag>
          </span>
          <span v-else class="muted small">{{ $t("access.noList") }}</span>
        </template>
        <template #cell-row-actions="{ row }">
          <span class="row-actions">
            <SButton size="mini" icon="mdi-pencil" :title="$t('common.edit')" @click="openUser(row)" />
            <SButton
              size="mini"
              icon="mdi-delete-outline"
              variant="danger"
              :title="$t('common.delete')"
              @click="toRemove = { kind: 'user', id: row.id, name: row.name }"
            />
          </span>
        </template>
        <template #empty>{{ $t("access.emptyUsers") }}</template>
      </STable>
    </AppPanel>

    <AppPanel :title="$t('access.listsTitle')" :subtitle="$t('access.listsSub')" flush>
      <STable :data="lists" :columns="listColumns" row-key="id" :loading="loading && !lists.length">
        <template #cell-name="{ row }">
          <span class="mdi mdi-shield-account-outline lead" />
          <strong>{{ row.name }}</strong>
        </template>
        <template #cell-users="{ row }">
          <span v-if="userNames(row).length" class="mono small">{{ userNames(row).join(", ") }}</span>
          <span v-else class="muted small">{{ $t("access.noUsers") }}</span>
        </template>
        <template #cell-allow="{ row }">
          <span v-if="row.allow.length" class="nets">
            <span v-for="net in row.allow" :key="net" class="mono badge ok">{{ net }}</span>
          </span>
          <span v-else class="muted small">—</span>
        </template>
        <template #cell-deny="{ row }">
          <span v-if="row.deny.length" class="nets">
            <span v-for="net in row.deny" :key="net" class="mono badge bad">{{ net }}</span>
          </span>
          <span v-else class="muted small">—</span>
        </template>
        <template #cell-row-actions="{ row }">
          <span class="row-actions">
            <SButton size="mini" icon="mdi-pencil" :title="$t('common.edit')" @click="openList(row)" />
            <SButton
              size="mini"
              icon="mdi-delete-outline"
              variant="danger"
              :title="$t('common.delete')"
              @click="toRemove = { kind: 'list', id: row.id, name: row.name }"
            />
          </span>
        </template>
        <template #empty>{{ $t("access.emptyLists") }}</template>
      </STable>
    </AppPanel>

    <SDialog v-model="userOpen" :title="editingUser ? $t('access.editUser') : $t('access.newUser')">
      <form class="form" @submit.prevent="saveUser">
        <SFormItem :label="$t('access.fName')">
          <SInput v-model="userDraft.name" :placeholder="$t('access.fNamePlaceholder')" />
        </SFormItem>
        <SFormItem :label="$t('access.fPassword')">
          <SInput v-model="userDraft.password" type="password" autocomplete="new-password" />
        </SFormItem>
        <p class="muted small">
          {{ editingUser ? $t("access.fPasswordKeep") : $t("access.fPasswordHelp") }}
        </p>
        <p class="muted small">{{ $t("access.fPasswordStore") }}</p>
        <div class="footer">
          <SButton :label="$t('common.cancel')" @click="userOpen = false" />
          <SButton
            :label="editingUser ? $t('common.save') : $t('access.create')"
            variant="primary"
            native-type="submit"
            :loading="savingUser"
          />
        </div>
      </form>
    </SDialog>

    <SDialog v-model="listOpen" :title="editingList ? $t('access.editList') : $t('access.newList')" size="lg">
      <form class="form" @submit.prevent="saveList">
        <SFormItem :label="$t('access.fName')">
          <SInput v-model="listDraft.name" :placeholder="$t('access.fListPlaceholder')" />
        </SFormItem>

        <SFormItem :label="$t('access.fUsers')">
          <div v-if="users.length" class="checks">
            <label v-for="user in users" :key="user.id" class="check">
              <input
                type="checkbox"
                :checked="listDraft.users.includes(user.id)"
                @change="toggleMember(user.id)"
              />
              {{ user.name }}
            </label>
          </div>
          <p v-else class="muted small">{{ $t("access.emptyUsers") }}</p>
        </SFormItem>

        <SFormItem :label="$t('access.fAllow')">
          <STagsInput v-model="listDraft.allow" placeholder="10.0.0.0/8" />
        </SFormItem>
        <p class="muted small">{{ $t("access.fAllowHelp") }}</p>

        <SFormItem :label="$t('access.fDeny')">
          <STagsInput v-model="listDraft.deny" placeholder="203.0.113.7" />
        </SFormItem>
        <p class="muted small">{{ $t("access.fDenyHelp") }}</p>

        <div class="footer">
          <SButton :label="$t('common.cancel')" @click="listOpen = false" />
          <SButton
            :label="editingList ? $t('common.save') : $t('access.create')"
            variant="primary"
            native-type="submit"
            :loading="savingList"
          />
        </div>
      </form>
    </SDialog>

    <SDialog v-model="removeOpen" :title="$t('common.delete')">
      <p>
        {{
          toRemove?.kind === "user"
            ? $t("access.deleteUserConfirm", { name: toRemove?.name ?? "" })
            : $t("access.deleteListConfirm", { name: toRemove?.name ?? "" })
        }}
      </p>
      <template #footer>
        <SButton :label="$t('common.cancel')" @click="toRemove = null" />
        <SButton :label="$t('common.delete')" variant="danger" :loading="removing" @click="remove" />
      </template>
    </SDialog>
  </div>
</template>

<style scoped>
.page { display: grid; gap: 16px; }
.block-alert { margin: 0; }
.muted { color: var(--s-text-secondary); }
.small { font-size: 12px; }
.mono { font-family: var(--s-font-mono, ui-monospace, monospace); }
.lead { margin-right: 6px; color: var(--s-accent); }
.tags { display: inline-flex; gap: 4px; flex-wrap: wrap; }
.nets { display: inline-flex; flex-wrap: wrap; gap: 4px; }
.badge {
  display: inline-block;
  padding: 1px 6px;
  border-radius: 999px;
  font-size: 11px;
}
.badge.ok { background: var(--s-success-subtle); color: var(--s-success); }
.badge.bad { background: var(--s-danger-subtle); color: var(--s-danger); }
.row-actions { display: inline-flex; gap: 4px; justify-content: flex-end; }
.form { display: grid; gap: 10px; }
.checks { display: grid; gap: 6px; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); }
.check { display: inline-flex; align-items: center; gap: 6px; font-size: 13px; }
.footer { display: flex; justify-content: flex-end; gap: 8px; margin-top: 4px; }
</style>
