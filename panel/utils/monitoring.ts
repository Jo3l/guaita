// SPDX-License-Identifier: GPL-3.0-only
// Shared helpers for the monitoring subsections (map, analytics, traffic flow) and the
// IP inspector: response-class colours, share formatting, country names and IP validation.

type StatusClass = "2xx" | "3xx" | "4xx" | "5xx" | "other";

/// Response class of an HTTP status: `2xx` … `5xx`, or `other` outside the five classes.
export function statusClass(status: number): StatusClass {
  if (status >= 200 && status < 300) return "2xx";
  if (status >= 300 && status < 400) return "3xx";
  if (status >= 400 && status < 500) return "4xx";
  if (status >= 500 && status < 600) return "5xx";
  return "other";
}

/// CSS colour of a status class (or an exact status) from the theme tokens.
export function classColor(value: StatusClass | number): string {
  const key = typeof value === "number" ? statusClass(value) : value;
  switch (key) {
    case "2xx":
      return "var(--s-success)";
    case "3xx":
      return "var(--s-info)";
    case "4xx":
      return "var(--s-warning)";
    case "5xx":
      return "var(--s-danger)";
    default:
      return "var(--s-text-muted)";
  }
}

/// "12.3%" or "<0.1%" for a real share below a tenth of a percent.
export function shareLabel(hits: number, total: number): string {
  if (!hits || !total) return "0%";
  const percent = (hits * 100) / total;
  if (percent < 0.1) return "<0.1%";
  if (percent >= 10) return `${Math.round(percent)}%`;
  return `${Number(percent.toFixed(1))}%`;
}

/// Compact number for tight diagrams: hundreds stay exact, thousands become `1.2k`.
export function compactCount(value: number, locale = "en"): string {
  if (value < 10_000) return value.toLocaleString(locale);
  if (value < 1_000_000) {
    const thousands = value / 1000;
    return `${thousands >= 100 ? Math.round(thousands) : Number(thousands.toFixed(1))}k`;
  }
  return `${Number((value / 1_000_000).toFixed(1))}M`;
}

const nameCache = new Map<string, Intl.DisplayNames | null>();

/// Localised region name for an ISO alpha-2 code, falling back to the stored label.
export function countryName(code: string, fallback: string, locale: string): string {
  if (!code) return fallback;
  const key = locale || "en";
  if (!nameCache.has(key)) {
    try {
      nameCache.set(key, new Intl.DisplayNames([key], { type: "region" }));
    } catch {
      nameCache.set(key, null);
    }
  }
  try {
    return nameCache.get(key)?.of(code) ?? fallback;
  } catch {
    return fallback;
  }
}

/// Accepts an IPv4 or IPv6 address (including compressed and IPv4-mapped forms).
export function isIpAddress(raw: string): boolean {
  const value = raw.trim();
  if (!value || value.length > 64) return false;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(value)) {
    return value.split(".").every((part) => Number(part) >= 0 && Number(part) <= 255);
  }
  if (!value.includes(":")) return false;
  try {
    new URL(`http://[${value}]/`);
    return true;
  } catch {
    return false;
  }
}

/// Time as HH:MM:SS for compact tables and popups.
export function clockTime(ms: number): string {
  return new Date(ms).toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

/// Date and time as the browser's locale string.
export function dateTime(ms: number | null | undefined): string {
  if (!ms) return "—";
  return new Date(ms).toLocaleString();
}
