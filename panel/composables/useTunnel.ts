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

  async function request(path: string, init: RequestInit) {
    const res = await apiFetch(path, {
      ...init,
      headers: {
        accept: "application/json",
        ...(init.body ? { "content-type": "application/json" } : {}),
        ...(init.headers ?? {}),
      },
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

  async function save(patch: { enabled?: boolean; source?: string }) {
    return request("/admin/api/system/tunnel", {
      method: "PUT",
      body: JSON.stringify(patch),
    });
  }

  /** Runs `cloudflared tunnel login`; the response may not carry the URL yet, poll status. */
  async function startLogin() {
    return request("/admin/api/system/tunnel/login", { method: "POST" });
  }

  /** Runs `cloudflared tunnel create <name>` and stores the returned UUID. */
  async function create(name: string) {
    return request("/admin/api/system/tunnel/create", {
      method: "POST",
      body: JSON.stringify({ name }),
    });
  }

  async function forget() {
    return request("/admin/api/system/tunnel/forget", { method: "POST" });
  }

  /** Kills the child and starts it again with the saved configuration. */
  async function restart() {
    return request("/admin/api/system/tunnel/restart", { method: "POST" });
  }

  return { state, loading, load, save, startLogin, create, forget, restart };
}
