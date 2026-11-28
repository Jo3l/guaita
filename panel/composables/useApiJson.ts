// SPDX-License-Identifier: GPL-3.0-only
/** Fetch JSON contra la API del panel con errores ya convertidos en `Error`. */
export async function apiJson<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await apiFetch(path, {
    headers: { accept: "application/json", "content-type": "application/json" },
    ...init,
  });
  const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
  if (!res.ok) {
    throw new Error(String(data.error ?? `${res.status} ${res.statusText}`));
  }
  if (typeof data.error === "string" && data.error) {
    throw new Error(data.error);
  }
  return data as T;
}
