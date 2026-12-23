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

const slots = useSlots();
// An icon on its own is a glyph, not a button with a label: the bevel and the animated fill
// only add noise at 20 px, so it is drawn as the icon and nothing else.
const iconOnly = computed(() => Boolean(props.icon) && !props.label && !slots.default);

const classes = computed(() => [
  "s-btn",
  // "default" and "secondary" are the neutral button; "primary" is the accent CTA.
  // (RustGrid's shell uses a neutral secondary for Cancel/Refresh and the accent only
  // for the main action.) The class exists so a theme can give the neutral one its own
  // colour: in the neon themes the bevel is painted with it.
  props.variant === "default" || props.variant === "secondary"
    ? "s-btn--neutral"
    : `s-btn--${props.variant}`,
  props.size !== "md" && `s-btn--${props.size}`,
  props.block && "s-btn--block",
  iconOnly.value && "s-btn--icon",
]);

</script>
