// SPDX-License-Identifier: GPL-3.0-only
import type { TunnelStatus } from "~/types/tunnel";

export function useTunnel() {
  const state = useState<TunnelStatus | null>("guaita-tunnel", () => null);
  const loading = useState<boolean>("guaita-tunnel-loading", () => false);

  async function load() {
    loading.value = true;
    try {
      const res = await apiFetch("/admin/api/system/tunnel", {
        headers: { accept: "application/json" },
      });
      if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
      state.value = (await res.json()) as TunnelStatus;
    } finally {
      loading.value = false;
    }
  }

  async function save(patch: { enabled?: boolean; token?: string; source?: string }) {
    const res = await apiFetch("/admin/api/system/tunnel", {
      method: "PUT",
      headers: { "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify(patch),
    });
    const data = (await res.json().catch(() => ({}))) as {
      tunnel?: TunnelStatus;
      error?: string;
    };
    if (!res.ok) {
      throw new Error(data.error || `${res.status} ${res.statusText}`);
    }
    if (data.tunnel) state.value = data.tunnel;
    return state.value;
  }

  /** Kills the child and starts it again with the saved token (the way back after a fatal error). */
  async function restart() {
    const res = await apiFetch("/admin/api/system/tunnel/restart", {
      method: "POST",
      headers: { accept: "application/json" },
    });
    const data = (await res.json().catch(() => ({}))) as {
      tunnel?: TunnelStatus;
      error?: string;
    };
    if (!res.ok) {
      throw new Error(data.error || `${res.status} ${res.statusText}`);
    }
    if (data.tunnel) state.value = data.tunnel;
    return state.value;
  }

  return { state, loading, load, save, restart };
}
