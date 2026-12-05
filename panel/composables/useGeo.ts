// SPDX-License-Identifier: GPL-3.0-only
// Country flags and coordinates for IP addresses. Resolved in the browser with ipwho.is
// (free and CORS-enabled), cached in memory/localStorage and private IPs are marked
// as LAN without going out to the Internet.
export type GeoInfo = {
  flag: string;
  country: string;
  /// ISO 3166-1 alpha-2 code, so the name can be localised with `Intl.DisplayNames`.
  code: string;
  city: string;
  lat: number | null;
  lon: number | null;
  /// A private or loopback address: it has no public location.
  lan: boolean;
  /// The lookup answered with usable coordinates.
  located: boolean;
};

// v2: coordinates joined the cache. A v1 entry has no location and would keep the map
// empty forever, so the old table is simply abandoned.
const STORAGE_KEY = "guaita-geo-v2";
const PRIVATE =
  /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|169\.254\.|0\.|::1$|f[cd][0-9a-f]{2}:|fe80:)/i;

export function isPrivateIp(ip: string): boolean {
  return PRIVATE.test(ip);
}

function blank(flag: string, country: string): GeoInfo {
  return { flag, country, code: "", city: "", lat: null, lon: null, lan: false, located: false };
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
      table.value = { ...table.value, [ip]: { ...blank("🏠", "LAN"), lan: true } };
      return;
    }
    pending.add(ip);
    try {
      const res = await fetch(`https://ipwho.is/${encodeURIComponent(ip)}`);
      if (!res.ok) throw new Error(String(res.status));
      const data = (await res.json()) as {
        success?: boolean;
        country?: string;
        country_code?: string;
        city?: string;
        latitude?: number;
        longitude?: number;
        flag?: { emoji?: string };
      };
      const located =
        data.success !== false && Number.isFinite(data.latitude) && Number.isFinite(data.longitude);
      table.value = {
        ...table.value,
        [ip]: {
          flag: data.success === false ? "🌐" : (data.flag?.emoji ?? "🌐"),
          country: data.country ?? "",
          code: data.country_code ?? "",
          city: data.city ?? "",
          lat: located ? (data.latitude as number) : null,
          lon: located ? (data.longitude as number) : null,
          lan: false,
          located,
        },
      };
    } catch {
      table.value = { ...table.value, [ip]: blank("🌐", "") };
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

  function info(ip: string): GeoInfo | undefined {
    return table.value[ip];
  }

  return { table, resolve, flag, country, info };
}
