<script setup lang="ts">
import type { Toast } from "~/composables/useToast";

const { toasts, removeToast } = useToast();

function iconFor(type: string) {
  return (
    {
      success: "mdi-check-circle",
      error: "mdi-alert-circle",
      warning: "mdi-alert",
      info: "mdi-information",
    }[type] || "mdi-information"
  );
}

function onToastClick(toast: Toast) {
  toast.onClick?.(toast.id);
  if (!toast.persistent) {
    removeToast(toast.id);
  }
}
</script>

<template>
  <Teleport to="body">
    <div v-if="toasts.length" class="s-toast-container">
      <div
        v-for="toast in toasts"
        :key="toast.id"
        :class="['s-toast', `s-toast--${toast.type}`, { 's-toast--persistent': toast.persistent }]"
        @click="onToastClick(toast)"
      >
        <span class="mdi" :class="iconFor(toast.type)" />
        <span class="s-toast__body">{{ toast.message }}</span>
        <button
          v-if="toast.persistent"
          type="button"
          class="s-toast__close"
          :title="$t('app.dismiss')"
          @click.stop="removeToast(toast.id)"
        >
          <span class="mdi mdi-close" />
        </button>
      </div>
    </div>
  </Teleport>
</template>
