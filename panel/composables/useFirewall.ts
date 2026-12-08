// SPDX-License-Identifier: GPL-3.0-only
// Kernel enforcement (nftables): opt-in, refused when a proxy is in front, never touches the
// administration port.
export type FirewallStatus = {
  enabled: boolean;
  /** `nft` is there and the kernel lets us write. */
  available: boolean;
  last_error: string | null;
  /** Addresses banned at the edge (the kernel set holds the public ones). */
  banned: number;
  ports: number[];
  guard: { blocked: boolean; reason: string };
};

export function useFirewall() {
  const state = ref<FirewallStatus | null>(null);
  const loading = ref(false);

  async function load() {
    loading.value = true;
    try {
      state.value = await apiJson<FirewallStatus>("/admin/api/firewall");
    } finally {
      loading.value = false;
    }
  }

  async function setEnabled(enabled: boolean) {
    await apiJson<{ ok: boolean }>("/admin/api/firewall", {
      method: "PUT",
      body: JSON.stringify({ enabled }),
    });
    await load();
  }

  /** The panic button: the kernel forgets every ban now. */
  async function flush() {
    await apiJson<{ ok: boolean }>("/admin/api/firewall/flush", { method: "POST", body: "{}" });
    await load();
  }

  return { state, loading, load, setEnabled, flush };
}
