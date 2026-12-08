// SPDX-License-Identifier: GPL-3.0-only
// Notifications: webhook, ntfy and Telegram channels. The API never returns a URL path or a secret,
// so an existing channel is edited by sending no URL (it keeps the stored one).
export type NotifyKind = "webhook" | "ntfy" | "telegram";

export type NotifyChannel = {
  id: string;
  kind: NotifyKind;
  name: string;
  enabled: boolean;
  events: string[];
  /** Scheme and host only. */
  url_host: string;
  url_hint: string;
  secret_set: boolean;
};

export type NotifyPayload = {
  id: string;
  kind: NotifyKind;
  name: string;
  url: string;
  secret: string;
  enabled: boolean;
  events: string[];
};

export function useNotify() {
  const channels = ref<NotifyChannel[]>([]);
  const events = ref<string[]>([]);
  const loading = ref(false);

  async function load() {
    loading.value = true;
    try {
      const data = await apiJson<{ channels: NotifyChannel[]; events: string[] }>(
        "/admin/api/notify",
      );
      channels.value = data.channels;
      events.value = data.events;
    } finally {
      loading.value = false;
    }
  }

  /** Saves the whole list, which is how the core stores it. */
  async function save(list: NotifyPayload[]) {
    const data = await apiJson<{ channels: NotifyChannel[] }>("/admin/api/notify", {
      method: "PUT",
      body: JSON.stringify({ channels: list }),
    });
    channels.value = data.channels;
    return data.channels;
  }

  /** Sends a test event and waits: a wrong URL is reported right there. */
  async function test(id: string) {
    await apiJson<{ ok: boolean }>("/admin/api/notify/test", {
      method: "POST",
      body: JSON.stringify({ id }),
    });
  }

  return { channels, events, loading, load, save, test };
}
