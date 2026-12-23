<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
// Notification channels: a webhook, ntfy or Telegram. Each edit saves on the spot, like every other
// switch in the panel, and the "test" button waits for the answer so a wrong URL is seen at once.
import type { NotifyChannel, NotifyKind, NotifyPayload } from "~/composables/useNotify";

const { t } = useI18n();
const { channels, events, loading, load, save, test } = useNotify();

const busy = ref(false);
const error = ref<string | null>(null);
const notice = ref<string | null>(null);

const draft = reactive({
  kind: "webhook" as NotifyKind,
  name: "",
  url: "",
  secret: "",
  events: [] as string[],
});

const kindOptions = computed(() => [
  { label: "Webhook", value: "webhook" },
  { label: "ntfy", value: "ntfy" },
  { label: "Telegram", value: "telegram" },
]);

const eventOptions = computed(() => [
  { label: t("notify.allEvents"), value: "" },
  ...events.value.map((event) => ({ label: event, value: event })),
]);

function message(err: unknown) {
  return err instanceof Error ? err.message : String(err);
}

/** The whole list as the API wants it: existing channels send no URL, so the stored one stays. */
function payloadFor(channel: NotifyChannel, patch: Partial<NotifyPayload> = {}): NotifyPayload {
  return {
    id: channel.id,
    kind: channel.kind,
    name: channel.name,
    url: "",
    secret: "",
    enabled: channel.enabled,
    events: [...channel.events],
    ...patch,
  };
}

async function run(work: () => Promise<void>) {
  busy.value = true;
  error.value = null;
  notice.value = null;
  try {
    await work();
  } catch (err) {
    error.value = message(err);
  } finally {
    busy.value = false;
  }
}

function toggle(channel: NotifyChannel, enabled: boolean) {
  void run(async () => {
    await save(
      channels.value.map((item) =>
        item.id === channel.id ? payloadFor(item, { enabled }) : payloadFor(item),
      ),
    );
  });
}

function subscribe(channel: NotifyChannel, event: string) {
  void run(async () => {
    await save(
      channels.value.map((item) =>
        item.id === channel.id ? payloadFor(item, { events: event ? [event] : [] }) : payloadFor(item),
      ),
    );
  });
}

function remove(channel: NotifyChannel) {
  void run(async () => {
    await save(
      channels.value.filter((item) => item.id !== channel.id).map((item) => payloadFor(item)),
    );
  });
}

async function add() {
  await run(async () => {
    const next = [
      ...channels.value.map((item) => payloadFor(item)),
      {
        id: "",
        kind: draft.kind,
        name: draft.name.trim(),
        url: draft.url.trim(),
        secret: draft.secret.trim(),
        enabled: true,
        events: [...draft.events],
      },
    ];
    await save(next);
    draft.name = "";
    draft.url = "";
    draft.secret = "";
    draft.events = [];
  });
}

async function sendTest(channel: NotifyChannel) {
  await run(async () => {
    await test(channel.id);
    notice.value = t("notify.testSent");
  });
}

function hostOf(channel: NotifyChannel) {
  return channel.url_host || "—";
}

onMounted(() => {
  void run(load);
});
</script>

<template>
  <AppPanel :title="$t('notify.title')" :subtitle="$t('notify.subtitle')">
    <SAlert v-if="error" variant="error" closable class="block">{{ error }}</SAlert>
    <SAlert v-if="notice" variant="success" closable class="block">{{ notice }}</SAlert>

    <p class="muted small">{{ $t("notify.securityHint") }}</p>

    <div v-if="channels.length" class="rows">
      <div v-for="channel in channels" :key="channel.id" class="row">
        <STag size="sm">{{ channel.kind }}</STag>
        <span class="name">
          <strong>{{ channel.name || hostOf(channel) }}</strong>
          <span class="muted small mono block">{{ hostOf(channel) }} …{{ channel.url_hint }}</span>
        </span>
        <SSelect
          :model-value="channel.events[0] ?? ''"
          :options="eventOptions"
          class="events"
          @update:model-value="subscribe(channel, String($event))"
        />
        <SSwitch
          :model-value="channel.enabled"
          :disabled="busy"
          @update:model-value="toggle(channel, Boolean($event))"
        />
        <SButton size="mini" :label="$t('notify.test')" :disabled="busy" @click="sendTest(channel)" />
        <SButton
          size="mini"
          variant="text"
          :label="$t('notify.remove')"
          :disabled="busy"
          @click="remove(channel)"
        />
      </div>
    </div>
    <p v-else-if="!loading" class="muted small">{{ $t("notify.empty") }}</p>

    <div class="add">
      <SSelect v-model="draft.kind" :options="kindOptions" />
      <SInput v-model="draft.name" :placeholder="$t('notify.name')" />
      <SInput v-model="draft.url" :placeholder="$t('notify.url')" />
      <SInput
        v-model="draft.secret"
        type="password"
        :placeholder="draft.kind === 'telegram' ? $t('notify.chatId') : $t('notify.secret')"
      />
      <SSelect
        :model-value="draft.events[0] ?? ''"
        :options="eventOptions"
        @update:model-value="draft.events = $event ? [String($event)] : []"
      />
      <SButton
        size="sm"
        icon="mdi-plus"
        :label="$t('notify.add')"
        :loading="busy"
        :disabled="!draft.url.trim()"
        @click="add"
      />
    </div>
    <p class="muted small">{{ $t("notify.kindHint") }}</p>
  </AppPanel>
</template>

<style scoped>
.block { display: block; }
.rows { display: grid; gap: 8px; margin: 10px 0; }
.row {
  display: grid;
  grid-template-columns: auto minmax(140px, 1fr) 130px auto auto auto;
  gap: 8px;
  align-items: center;
}
.name { display: grid; min-width: 0; }
.mono { font-family: var(--s-font-mono, ui-monospace, monospace); }
.muted { color: var(--s-text-secondary); }
.small { font-size: 12px; }
.add {
  display: grid;
  grid-template-columns: 110px minmax(90px, 0.8fr) minmax(160px, 1.4fr) minmax(110px, 0.8fr) 130px auto;
  gap: 8px;
  align-items: center;
  margin-top: 10px;
}
@media (max-width: 900px) {
  .row { grid-template-columns: 1fr 1fr; }
  .add { grid-template-columns: 1fr 1fr; }
}
</style>
