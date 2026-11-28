<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
// Pestaña Acceso del host: vincula listas y usuarios sueltos. Se guarda con el host.
import type { AccessOverview } from "~/types/access";

const props = defineProps<{ lists: string[]; users: string[] }>();
const emit = defineEmits<{ "update:lists": [string[]]; "update:users": [string[]] }>();

const overview = ref<AccessOverview | null>(null);
const error = ref<string | null>(null);

const allLists = computed(() => overview.value?.lists ?? []);
const allUsers = computed(() => overview.value?.users ?? []);

async function load() {
  try {
    overview.value = await apiJson<AccessOverview>("/admin/api/access");
  } catch (err) {
    error.value = err instanceof Error ? err.message : String(err);
  }
}

function toggle(current: string[], id: string): string[] {
  return current.includes(id) ? current.filter((item) => item !== id) : [...current, id];
}

onMounted(load);
</script>

<template>
  <AppPanel :title="$t('hosts.accessTitle')" :subtitle="$t('hosts.accessSubtitle')">
    <SAlert v-if="error" variant="error" class="block-alert">{{ error }}</SAlert>

    <p class="muted small">{{ $t("hosts.accessHelp") }}</p>

    <p v-if="!allLists.length && !allUsers.length" class="muted small">
      {{ $t("hosts.accessEmpty") }}
      <NuxtLink to="/access" class="link">{{ $t("hosts.accessGo") }}</NuxtLink>
    </p>

    <div v-else class="groups">
      <section v-if="allLists.length">
        <h4>{{ $t("hosts.accessLists") }}</h4>
        <label v-for="list in allLists" :key="list.id" class="check">
          <input
            type="checkbox"
            :checked="props.lists.includes(list.id)"
            @change="emit('update:lists', toggle(props.lists, list.id))"
          />
          <span>
            {{ list.name }}
            <span class="muted small">· {{ list.users.length }}</span>
          </span>
        </label>
      </section>

      <section v-if="allUsers.length">
        <h4>{{ $t("hosts.accessUsers") }}</h4>
        <label v-for="user in allUsers" :key="user.id" class="check">
          <input
            type="checkbox"
            :checked="props.users.includes(user.id)"
            @change="emit('update:users', toggle(props.users, user.id))"
          />
          {{ user.name }}
        </label>
      </section>
    </div>

    <p class="muted small">{{ $t("hosts.accessNote") }}</p>
  </AppPanel>
</template>

<style scoped>
.block-alert { margin: 0 0 8px; }
.muted { color: var(--s-text-secondary); }
.small { font-size: 12px; }
.groups { display: grid; gap: 16px; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); margin: 8px 0; }
h4 {
  margin: 0 0 6px;
  color: var(--s-text-muted);
  font-size: 11px;
  font-weight: 600;
  letter-spacing: 0.08em;
  text-transform: uppercase;
}
.check { display: flex; align-items: center; gap: 6px; padding: 3px 0; font-size: 13px; }
.link { color: var(--s-accent); }
</style>
