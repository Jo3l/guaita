<script setup lang="ts">
import AmbientBackground from "~/components/AmbientBackground.vue";

const { state, ready, refresh } = useAuth();

onMounted(refresh);
</script>

<template>
  <AmbientBackground />
  <div class="shell">
    <AuthGate v-if="ready && !state.authenticated" />
    <NuxtLayout v-else-if="ready">
      <NuxtPage />
    </NuxtLayout>
    <div v-else class="boot">{{ $t("app.loading") }}</div>
  </div>
  <SToastContainer />
</template>

<style>
/* The ambient layer paints at z-index 0, so the content sits on its own layer above it. */
.shell {
  position: relative;
  z-index: 1;
  min-height: 100vh;
}

.boot {
  min-height: 100vh;
  display: grid;
  place-items: center;
  color: var(--s-text-secondary);
  font-size: 13px;
}
</style>
