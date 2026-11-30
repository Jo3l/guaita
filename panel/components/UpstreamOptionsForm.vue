<!-- SPDX-License-Identifier: GPL-3.0-only -->
<template>
  <div class="upstream" :class="{ compact }">
    <div class="fields">
      <SFormItem :label="$t('hosts.connectTimeout')">
        <SInputNumber
          :model-value="seconds.connect"
          :min="0"
          :max="86400"
          @update:model-value="setSeconds('connect', $event)"
        />
      </SFormItem>
      <SFormItem :label="$t('hosts.readTimeout')">
        <SInputNumber
          :model-value="seconds.read"
          :min="0"
          :max="86400"
          @update:model-value="setSeconds('read', $event)"
        />
      </SFormItem>
      <SFormItem :label="$t('hosts.sendTimeout')">
        <SInputNumber
          :model-value="seconds.send"
          :min="0"
          :max="86400"
          @update:model-value="setSeconds('send', $event)"
        />
      </SFormItem>
    </div>
    <p class="hint">{{ $t("hosts.timeoutsHint") }}</p>

    <div class="fields">
      <SFormItem :label="$t('hosts.maxBody')">
        <SInputNumber
          :model-value="bodyMb"
          :min="0"
          :max="10240"
          @update:model-value="setBody"
        />
      </SFormItem>
    </div>
    <p class="hint">{{ $t("hosts.maxBodyHint") }}</p>

    <SFormItem :label="$t('hosts.verifyTls')">
      <SSwitch
        :model-value="modelValue.verify_tls"
        @update:model-value="patch({ verify_tls: $event })"
      />
    </SFormItem>
    <p class="hint">{{ $t("hosts.verifyTlsHint") }}</p>

    <SFormItem :label="$t('hosts.upstreamSni')">
      <SInput
        :model-value="modelValue.sni"
        placeholder="app.internal"
        @update:model-value="patch({ sni: String($event) })"
      />
    </SFormItem>
    <p class="hint">{{ $t("hosts.upstreamSniHint") }}</p>

    <SFormItem v-if="!compact" :label="$t('hosts.retryNext')">
      <SSwitch
        :model-value="modelValue.retry_next"
        @update:model-value="patch({ retry_next: $event })"
      />
    </SFormItem>
    <p v-if="!compact" class="hint">{{ $t("hosts.retryNextHint") }}</p>

    <p v-if="inspect" class="inspect-note">{{ $t("hosts.upstreamInspectNote") }}</p>
  </div>
</template>

<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
import type { UpstreamOptions } from "~/types/hosts";

const props = withDefaults(
  defineProps<{
    modelValue: UpstreamOptions;
    /** Inside the location dialog: fewer fields, tighter layout. */
    compact?: boolean;
    /** The host goes through the core: only some options reach the app. */
    inspect?: boolean;
  }>(),
  { compact: false, inspect: false },
);

const emit = defineEmits<{ "update:modelValue": [value: UpstreamOptions] }>();

function patch(part: Partial<UpstreamOptions>) {
  emit("update:modelValue", { ...props.modelValue, ...part });
}

const seconds = computed(() => ({
  connect: Math.round(props.modelValue.connect_timeout_ms / 1000),
  read: Math.round(props.modelValue.read_timeout_ms / 1000),
  send: Math.round(props.modelValue.send_timeout_ms / 1000),
}));

function setSeconds(field: "connect" | "read" | "send", value: number) {
  const ms = Math.max(0, Math.round(value)) * 1000;
  if (field === "connect") patch({ connect_timeout_ms: ms });
  else if (field === "read") patch({ read_timeout_ms: ms });
  else patch({ send_timeout_ms: ms });
}

const bodyMb = computed(() => Math.round(props.modelValue.max_body_kib / 1024));

function setBody(value: number) {
  patch({ max_body_kib: Math.max(0, Math.round(value)) * 1024 });
}
</script>

<style scoped>
.upstream { display: grid; gap: 2px; }
.fields {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(120px, 1fr));
  gap: 0 12px;
}
.hint {
  margin: -6px 0 8px;
  font-size: 12px;
  line-height: 1.4;
  color: var(--s-text-secondary);
}
.compact .hint { margin-top: -8px; }
.inspect-note {
  margin: 4px 0 0;
  padding: 8px 10px;
  border: 1px dashed var(--s-border);
  border-radius: 8px;
  font-size: 12px;
  line-height: 1.45;
  color: var(--s-text-secondary);
}
</style>
