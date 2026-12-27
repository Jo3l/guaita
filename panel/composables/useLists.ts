// SPDX-License-Identifier: GPL-3.0-only
// Community lists coming in: dry run by default, tagged `community:<source>` once enforced.
export type ListKind = "text" | "scored" | "abuseipdb" | "spamhaus";
export type ListMode = "dry_run" | "enforce";

export type ListReport = {
  at_ms: number;
  found: number;
  parsed: number;
  banned: number;
  skipped_private: number;
  skipped_existing: number;
  sample: string[];
  error: string | null;
};

export type ListSource = {
  id: string;
  name: string;
  url: string;
  kind: ListKind;
  mode: ListMode;
  enabled: boolean;
  ttl_hours: number;
  threshold: number;
  key_set: boolean;
  last: ListReport | null;
};

export type ListPreset = {
  id: string;
  name: string;
  url: string;
  kind: ListKind;
  threshold: number;
  note: string;
};

export type ListPayload = {
  id: string;
  name: string;
  url: string;
  kind: ListKind;
  mode: ListMode;
  enabled: boolean;
  ttl_hours: number;
  threshold: number;
  key: string;
};

export function useLists() {
  const sources = ref<ListSource[]>([]);
  const presets = ref<ListPreset[]>([]);
  const loading = ref(false);

  async function load() {
    loading.value = true;
    try {
      const data = await apiJson<{ sources: ListSource[]; presets: ListPreset[] }>(
        "/admin/api/lists",
      );
      sources.value = data.sources;
      presets.value = data.presets;
    } finally {
      loading.value = false;
    }
  }

  /** The whole set, which is how the core stores it. */
  async function save(list: ListPayload[]) {
    const data = await apiJson<{ sources: ListSource[] }>("/admin/api/lists", {
      method: "PUT",
      body: JSON.stringify({ sources: list }),
    });
    sources.value = data.sources;
    return data.sources;
  }

  async function refresh(id: string) {
    await apiJson<{ report: ListReport }>(`/admin/api/lists/${encodeURIComponent(id)}/refresh`, {
      method: "POST",
      body: "{}",
    });
    await load();
  }

  async function refreshAll() {
    await apiJson<{ refreshed: number }>("/admin/api/lists/refresh", {
      method: "POST",
      body: "{}",
    });
    await load();
  }

  /** Lifts every ban a community list brought in, and nothing else. */
  async function clear() {
    const data = await apiJson<{ removed: number }>("/admin/api/lists/clear", {
      method: "POST",
      body: "{}",
    });
    await load();
    return data.removed;
  }

  return { sources, presets, loading, load, save, refresh, refreshAll, clear };
}
