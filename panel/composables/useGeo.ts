// SPDX-License-Identifier: GPL-3.0-only
// Country flags and coordinates for IP addresses. When the operator has loaded the GeoLite2
// databases the core answers (`/admin/api/system/geoip/lookup`) and no visitor IP leaves the
// installation; without a database it falls back to ipwho.is in the browser (free and
// CORS-enabled). Either way the answer is cached in localStorage and private IPs are marked
// as LAN without going out to the Internet.
export type GeoInfo = {
  flag: string;
  country: string;
  /// ISO 3166-1 alpha-2 code, so the name can be localised with `Intl.DisplayNames`.
  code: string;
  /// "Comunidad de Madrid": the first-level division, when the endpoint knows it.
  region: string;
  /// "Europe", as the endpoint writes it (not translated).
  continent: string;
  city: string;
  /// connection.* of the answer: who announces the address.
  org: string;
  isp: string;
  domain: string;
  /// Autonomous system number, when the source knows it (GeoLite2-ASN or ipwho.is).
  asn: number | null;
  /// `hosting` or `other` from the embedded bad-asn-list; empty when the source has no list.
  asnClass: string;
  /// timezone.id ("Europe/Madrid") and timezone.utc ("+01:00").
  tz: string;
  utc: string;
  lat: number | null;
  lon: number | null;
  /// A private or loopback address: it has no public location.
  lan: boolean;
  /// The lookup answered with usable coordinates.
  located: boolean;
  /// The entry carries the whole answer. An entry written before these fields existed
  /// lacks the mark and is asked once more.
  detail: boolean;
  /// When the lookup was answered (epoch ms): a failed one is retried after a while
  /// instead of either hammering the endpoint or staying blank forever.
  at: number;
};

// v2: coordinates joined the cache. A v1 entry has no location and would keep the map
// empty forever, so the old table is simply abandoned. The `detail` mark does the same
// job for the connection and timezone fields without throwing away what is already
// cached: only the IPs shown again are asked once more.
const STORAGE_KEY = "guaita-geo-v4";
const RETRY_MS = 6 * 60 * 60 * 1000;
const PRIVATE =
  /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|169\.254\.|0\.|::1$|f[cd][0-9a-f]{2}:|fe80:)/i;

export function isPrivateIp(ip: string): boolean {
  return PRIVATE.test(ip);
}

/// ISO alpha-2 code -> regional indicator flag.
export function flagFromCode(code: string): string {
  let out = "";
  for (const letter of code.toUpperCase().slice(0, 2)) {
    if (letter >= "A" && letter <= "Z") out += String.fromCodePoint(0x1f1e6 + letter.charCodeAt(0) - 65);
  }
  return out;
}

// Shared across components: whether the core serves GeoLite2 lookups instead of ipwho.is.
let serverGeoMode: boolean | null = null;
let serverGeoPromise: Promise<boolean> | null = null;

/// Settings calls this after saving/downloading so the panel stops calling ipwho.is at once.
export function setServerGeoMode(enabled: boolean) {
  serverGeoMode = enabled;
}

async function serverGeoReady(): Promise<boolean> {
  if (serverGeoMode !== null) return serverGeoMode;
  if (!serverGeoPromise) {
    serverGeoPromise = fetch("/admin/api/system/geoip", { headers: { accept: "application/json" } })
      .then(async (res) => {
        if (!res.ok) return false;
        const data = (await res.json()) as { geoip?: { enabled?: boolean } };
        serverGeoMode = Boolean(data.geoip?.enabled);
        return serverGeoMode;
      })
      .catch(() => false)
      .finally(() => {
        serverGeoPromise = null;
      });
  }
  return serverGeoPromise;
}

function blank(flag: string, country: string, at = 0): GeoInfo {
  return {
    flag,
    country,
    code: "",
    region: "",
    continent: "",
    city: "",
    org: "",
    isp: "",
    domain: "",
    asn: null,
    asnClass: "",
    tz: "",
    utc: "",
    lat: null,
    lon: null,
    lan: false,
    located: false,
    detail: false,
    at,
  };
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
    if (pending.has(ip)) return;
    // A settled answer is final; one that failed is tried again after RETRY_MS.
    const known = table.value[ip];
    if (known && (known.detail || Date.now() - known.at < RETRY_MS)) return;
    if (isPrivateIp(ip)) {
      table.value = {
        ...table.value,
        [ip]: { ...blank("🏠", "LAN", Date.now()), lan: true, detail: true },
      };
      return;
    }
    pending.add(ip);
    const at = Date.now();
    try {
      const useServer = await serverGeoReady();
      let answer: GeoInfo | null = null;
      if (useServer) {
        // The core resolves against GeoLite2 locally: the visitor address never goes to a
        // third party. No record means no location, not a reason to call ipwho.is.
        const res = await fetch(`/admin/api/system/geoip/lookup?ip=${encodeURIComponent(ip)}`);
        if (res.ok) {
          const payload = (await res.json()) as {
            geo?: {
              flag?: string;
              country?: string;
              country_code?: string;
              region?: string;
              continent?: string;
              city?: string;
              timezone?: string;
              lat?: number | null;
              lon?: number | null;
              asn?: number | null;
              asn_org?: string;
              asn_class?: string;
            };
          };
          const g = payload.geo;
          if (g) {
            const located = Number.isFinite(g.lat) && Number.isFinite(g.lon);
            answer = {
              flag: g.flag || flagFromCode(g.country_code ?? "") || "🌐",
              country: g.country ?? "",
              code: g.country_code ?? "",
              region: g.region ?? "",
              continent: g.continent ?? "",
              city: g.city ?? "",
              org: g.asn_org ?? "",
              isp: "",
              domain: "",
              asn: g.asn ?? null,
              asnClass: g.asn_class ?? "",
              tz: g.timezone ?? "",
              utc: "",
              lat: located ? (g.lat as number) : null,
              lon: located ? (g.lon as number) : null,
              lan: false,
              located,
              detail: true,
              at,
            };
          }
        }
        if (!answer) answer = blank("🌐", "", at);
      } else {
        const res = await fetch(`https://ipwho.is/${encodeURIComponent(ip)}`);
        if (!res.ok) throw new Error(String(res.status));
        const data = (await res.json()) as {
          success?: boolean;
          country?: string;
          country_code?: string;
          region?: string;
          continent?: string;
          city?: string;
          latitude?: number;
          longitude?: number;
          flag?: { emoji?: string };
          connection?: { asn?: number; org?: string; isp?: string; domain?: string };
          timezone?: { id?: string; utc?: string };
        };
        const located =
          data.success !== false && Number.isFinite(data.latitude) && Number.isFinite(data.longitude);
        answer = {
          flag: data.success === false ? "🌐" : (data.flag?.emoji ?? "🌐"),
          country: data.country ?? "",
          code: data.country_code ?? "",
          region: data.region ?? "",
          continent: data.continent ?? "",
          city: data.city ?? "",
          org: data.connection?.org ?? "",
          isp: data.connection?.isp ?? "",
          domain: data.connection?.domain ?? "",
          asn: Number.isFinite(data.connection?.asn) ? (data.connection?.asn as number) : null,
          asnClass: "",
          tz: data.timezone?.id ?? "",
          utc: data.timezone?.utc ?? "",
          lat: located ? (data.latitude as number) : null,
          lon: located ? (data.longitude as number) : null,
          lan: false,
          located,
          detail: true,
          at,
        };
      }
      table.value = { ...table.value, [ip]: answer };
    } catch {
      // `detail` stays false: the next visit retries, but not before RETRY_MS.
      table.value = { ...table.value, [ip]: blank("🌐", "", at) };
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
