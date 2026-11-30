<template>
  <button
    :class="classes"
    :type="nativeType"
    :disabled="disabled || loading"
    @click="$emit('click', $event)"
  >
    <span class="button-outline">
      <span class="button-shadow">
        <span class="button-inside">
          <span v-if="loading" class="mdi mdi-loading mdi-spin s-btn__spinner" />
          <span v-else-if="icon" class="mdi s-btn__icon" :class="icon" />
          <span class="button-text">
            <template v-if="label">{{ label }}</template>
            <!-- slot → icons, formatted content, etc. -->
            <slot v-else />
          </span>
        </span>
      </span>
    </span>
  </button>
</template>

<script setup lang="ts">
const props = withDefaults(
  defineProps<{
    variant?: "default" | "primary" | "success" | "warning" | "danger" | "info" | "text" | "secondary";
    size?: "mini" | "sm" | "md" | "lg";
    /** Optional plain-text label. Kept for the common case; use the slot for rich content. */
    label?: string;
    /** Optional mdi icon class (e.g. "mdi-refresh"). Replaced by spinner during loading. */
    icon?: string;
    loading?: boolean;
    disabled?: boolean;
    block?: boolean;
    nativeType?: "button" | "submit" | "reset";
  }>(),
  {
    variant: "default",
    size: "md",
    nativeType: "button",
  },
);

defineEmits<{ click: [e: MouseEvent] }>();

const classes = computed(() => [
  "s-btn",
  // "default" is the accent fill; "secondary" is the neutral one (base tokens,
  // without a modifier class), which used to be achieved —by mistake— by passing a
  // nonexistent variant.
  props.variant === "secondary"
    ? ""
    : `s-btn--${props.variant === "default" ? "primary" : props.variant}`,
  props.size !== "md" && `s-btn--${props.size}`,
  props.block && "s-btn--block",
]);

</script>
