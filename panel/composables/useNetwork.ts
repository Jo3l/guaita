// SPDX-License-Identifier: GPL-3.0-only
import type { NetworkSnapshot } from "~/types/network";

export function useNetwork() {
  const state = useState<NetworkSnapshot | null>("guaita-network", () => null);
  const loading = useState<boolean>("guaita-network-loading", () => false);

  async function load() {
    loading.value = true;
    try {
      const res = await apiFetch("/admin/api/system/network", {
        headers: { accept: "application/json" },
      });
      if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
      state.value = (await res.json()) as NetworkSnapshot;
    } finally {
      loading.value = false;
    }
  }

  async function save(patch: Partial<NetworkSnapshot["prefs"]>) {
    const current = state.value?.prefs;
    const body = {
      disabled: patch.disabled ?? current?.disabled ?? [],
      tailscale: patch.tailscale ?? current?.tailscale ?? [],
      hosts_port: patch.hosts_port ?? current?.hosts_port ?? 0,
      https_port: patch.https_port ?? current?.https_port ?? 0,
      never_block: patch.never_block ?? current?.never_block ?? [],
      trusted_proxies: patch.trusted_proxies ?? current?.trusted_proxies ?? [],
      hidden_addresses: patch.hidden_addresses ?? current?.hidden_addresses ?? [],
      gateway_as_lan: patch.gateway_as_lan ?? current?.gateway_as_lan ?? false,
    };
    const res = await apiFetch("/admin/api/system/network", {
      method: "PUT",
      headers: { "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify(body),
    });
    const data = (await res.json().catch(() => ({}))) as
      | NetworkSnapshot
      | { error?: string };
    if (!res.ok) {
      throw new Error(("error" in data && data.error) || `${res.status} ${res.statusText}`);
    }
    state.value = data as NetworkSnapshot;
    return state.value;
  }

  return { state, loading, load, save };
}
