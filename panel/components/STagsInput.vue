<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
// Lista de valores cortos: espacio, coma o Enter cierran un tag; Backspace en vacío borra el último.
const props = withDefaults(
  defineProps<{
    modelValue: string[];
    placeholder?: string;
    disabled?: boolean;
  }>(),
  { modelValue: () => [], placeholder: "" },
);

const emit = defineEmits<{ "update:modelValue": [value: string[]] }>();

const draft = ref("");
const input = ref<HTMLInputElement | null>(null);

function commit(raw = draft.value) {
  const parts = raw
    .split(/[\s,]+/)
    .map((part) => part.trim())
    .filter(Boolean);
  if (!parts.length) {
    draft.value = "";
    return;
  }
  const next = [...props.modelValue];
  for (const part of parts) {
    if (!next.includes(part)) next.push(part);
  }
  emit("update:modelValue", next);
  draft.value = "";
}

function onKeydown(event: KeyboardEvent) {
  if (event.key === " " || event.key === "," || event.key === "Enter") {
    event.preventDefault();
    commit();
    return;
  }
  if (event.key === "Backspace" && !draft.value && props.modelValue.length) {
    emit("update:modelValue", props.modelValue.slice(0, -1));
  }
}

function remove(tag: string) {
  emit(
    "update:modelValue",
    props.modelValue.filter((item) => item !== tag),
  );
}

function onBlur() {
  if (draft.value.trim()) commit();
}

defineExpose({ focus: () => input.value?.focus() });
</script>

<template>
  <div class="tags" :class="{ disabled }" @click="input?.focus()">
    <span v-for="tag in modelValue" :key="tag" class="tag">
      <span class="tag-text">{{ tag }}</span>
      <button v-if="!disabled" type="button" class="tag-del mdi mdi-close" :title="tag" @click.stop="remove(tag)" />
    </span>
    <input
      ref="input"
      v-model="draft"
      class="tags-input"
      :disabled="disabled"
      :placeholder="modelValue.length ? '' : placeholder"
      @keydown="onKeydown"
      @blur="onBlur"
    />
  </div>
</template>

<style scoped>
.tags {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  align-items: center;
  width: 100%;
  min-height: 36px;
  padding: 4px 6px;
  background: var(--s-bg-input);
  border: 1px solid var(--s-border);
  border-radius: var(--s-radius);
  cursor: text;
  transition: border-color 0.15s, box-shadow 0.15s;
}
.tags:focus-within {
  border-color: var(--s-border-focus, var(--s-accent));
  box-shadow: 0 0 0 2px color-mix(in srgb, var(--s-accent) 18%, transparent);
}
.tags.disabled {
  opacity: 0.6;
  cursor: default;
}
.tag {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 2px 4px 2px 8px;
  border-radius: 6px;
  background: var(--s-accent-subtle);
  color: var(--s-accent);
  font-size: 12px;
  font-weight: 600;
  line-height: 1.5;
  max-width: 100%;
}
.tag-text {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.tag-del {
  border: 0;
  background: none;
  color: inherit;
  cursor: pointer;
  font-size: 12px;
  line-height: 1;
  padding: 2px;
  border-radius: 4px;
  opacity: 0.7;
}
.tag-del:hover {
  opacity: 1;
  background: color-mix(in srgb, var(--s-accent) 20%, transparent);
}
.tags-input {
  flex: 1 1 120px;
  min-width: 90px;
  border: 0;
  outline: none;
  background: transparent;
  color: var(--s-text);
  font-family: inherit;
  font-size: 0.875rem;
  padding: 4px 2px;
}
.tags-input::placeholder {
  color: var(--s-text-muted);
}
</style>
