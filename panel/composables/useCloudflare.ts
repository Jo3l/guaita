// SPDX-License-Identifier: GPL-3.0-only
// Cloudflare Lists: when the site sits behind Cloudflare, the block belongs at the edge. The token
// is never returned, only its last four characters.
export type CloudflareStatus = {
  enabled: boolean;
  configured: boolean;
  account_id: string;
  list_id: string;
  list_name: string;
  token_hint: string;
  last_sync_ms: number;
  count: number;
  last_error: string | null;
  pending: boolean;
};

export type CloudflareSave = {
  enabled?: boolean;
  account_id?: string;
  list_id?: string;
  token?: string;
  forget?: boolean;
};

export function useCloudflare() {
  const state = ref<CloudflareStatus | null>(null);
  const loading = ref(false);

  async function load() {
    loading.value = true;
    try {
      const data = await apiJson<{ cloudflare: CloudflareStatus }>("/admin/api/cloudflare");
      state.value = data.cloudflare;
    } finally {
      loading.value = false;
    }
  }

  async function save(patch: CloudflareSave) {
    const data = await apiJson<{ cloudflare: CloudflareStatus }>("/admin/api/cloudflare", {
      method: "PUT",
      body: JSON.stringify(patch),
    });
    state.value = data.cloudflare;
    return data.cloudflare;
  }

  /** Pushes the current bans now; the answer says how many went. */
  async function sync() {
    const data = await apiJson<{ ok: boolean; count: number; cloudflare: CloudflareStatus }>(
      "/admin/api/cloudflare/sync",
      { method: "POST", body: "{}" },
    );
    state.value = data.cloudflare;
    return data.count;
  }

  return { state, loading, load, save, sync };
}
