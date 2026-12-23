// SPDX-License-Identifier: GPL-3.0-only
// Ban feed: the read-only token another firewall uses to pull the blocked addresses. The token is
// only ever visible in the answer that creates it; afterwards the panel keeps a hint.
export type FeedStatus = {
  configured: boolean;
  /** Last characters of the token: enough to tell two of them apart. */
  token_hint: string;
  formats: string[];
};

export function useFeed() {
  const state = ref<FeedStatus | null>(null);
  const loading = ref(false);
  /** The token, while this page lives: shown once, after issuing it. */
  const issued = ref<string | null>(null);

  async function load() {
    loading.value = true;
    try {
      state.value = await apiJson<FeedStatus>("/admin/api/feed");
    } finally {
      loading.value = false;
    }
  }

  async function issue() {
    const data = await apiJson<{ token: string; token_hint: string }>("/admin/api/feed", {
      method: "POST",
      body: "{}",
    });
    issued.value = data.token;
    await load();
    return data.token;
  }

  async function revoke() {
    await apiJson<{ ok: boolean }>("/admin/api/feed", { method: "DELETE" });
    issued.value = null;
    await load();
  }

  return { state, loading, issued, load, issue, revoke };
}
