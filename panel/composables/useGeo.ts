// SPDX-License-Identifier: GPL-3.0-only
// Country flags for IP addresses. Resolved in the browser with ipwho.is
// (free and CORS-enabled), cached in memory/localStorage and private IPs are marked
// as LAN without going out to the Internet.
export type GeoInfo = { flag: string; country: string };

const STORAGE_KEY = "guaita-geo";
const PRIVATE =
  /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|169\.254\.|0\.|::1$|f[cd][0-9a-f]{2}:|fe80:)/i;

export function isPrivateIp(ip: string): boolean {
  return PRIVATE.test(ip);
}

export function useGeo() {
  const table = useState<Record<string, GeoInfo>>("guaita-geo", () => {
    if (!import.meta.client) return {};
    try {
      return JSON.parse(localStorage.getItem(STORAGE_KEY) ?? "{}") as Record<string, GeoInfo>;
    } catch {
      return {};
    }
  });
  const pending = new Set<string>();

  function save() {
    if (!import.meta.client) return;
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(table.value));
    } catch {
      // quota full: the cache is only a convenience
    }
  }

  async function resolve(ip: string) {
    if (!import.meta.client || !ip || !/^[0-9a-f:.]/i.test(ip)) return;
    if (table.value[ip] || pending.has(ip)) return;
    if (isPrivateIp(ip)) {
      table.value = { ...table.value, [ip]: { flag: "🏠", country: "LAN" } };
      return;
    }
    pending.add(ip);
    try {
      const res = await fetch(`https://ipwho.is/${encodeURIComponent(ip)}`);
      if (!res.ok) throw new Error(String(res.status));
      const data = (await res.json()) as {
        success?: boolean;
        country?: string;
        flag?: { emoji?: string };
      };
      table.value = {
        ...table.value,
        [ip]: {
          flag: data.success === false ? "🌐" : data.flag?.emoji ?? "🌐",
          country: data.country ?? "",
        },
      };
    } catch {
      table.value = { ...table.value, [ip]: { flag: "🌐", country: "" } };
    } finally {
      pending.delete(ip);
      save();
    }
  }

  function flag(ip: string): string {
    return table.value[ip]?.flag ?? "🌐";
  }

  function country(ip: string): string {
    return table.value[ip]?.country ?? "";
  }

  return { table, resolve, flag, country };
}
