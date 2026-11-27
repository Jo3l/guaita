<script setup lang="ts">
const { state, ready, refresh } = useAuth();

onMounted(refresh);
</script>

<template>
  <AuthGate v-if="ready && !state.authenticated" />
  <NuxtLayout v-else-if="ready">
    <NuxtPage />
  </NuxtLayout>
  <div v-else class="boot">{{ $t("app.loading") }}</div>
</template>

<style>
.boot {
  min-height: 100vh;
  display: grid;
  place-items: center;
  color: var(--s-text-secondary);
  font-size: 13px;
}
</style>
