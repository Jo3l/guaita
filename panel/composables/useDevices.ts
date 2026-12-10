// SPDX-License-Identifier: GPL-3.0-only
// Remembered browsers: "this device for 30 days" replaces the TOTP code with a cookie. The
// cookie is HttpOnly and the core only keeps its hash, so the list is for the operator to see
// what still gets in without a code and revoke it.

export type TrustedDevice = {
  id: string;
  name: string;
  created_ms: number;
  last_used_ms: number;
  expires_ms: number;
  ip: string;
  /** The browser asking for the list. */
  current: boolean;
};

/** A readable label for the device list: browser and system, as the browser declares them. */
export function deviceLabel(): string {
  if (typeof navigator === "undefined") return "Browser";
  const agent = navigator.userAgent;
  const browser = /Edg\//.test(agent)
    ? "Edge"
    : /OPR\//.test(agent)
      ? "Opera"
      : /Firefox\//.test(agent)
        ? "Firefox"
        : /Chrome\//.test(agent)
          ? "Chrome"
          : /Safari\//.test(agent)
            ? "Safari"
            : "Browser";
  const system = /Android/i.test(agent)
    ? "Android"
    : /iPhone|iPad/i.test(agent)
      ? "iOS"
      : /Macintosh/i.test(agent)
        ? "macOS"
        : /Windows/i.test(agent)
          ? "Windows"
          : /Linux/i.test(agent)
            ? "Linux"
            : "";
  return system ? `${browser} · ${system}` : browser;
}

export function useDevices() {
  const { t } = useI18n();
  const keys = useState<TrustedDevice[]>("guaita-devices", () => []);
  const busy = useState<boolean>("guaita-devices-busy", () => false);

  async function reload(): Promise<void> {
    try {
      const res = await fetch("/admin/api/auth/devices", {
        headers: { accept: "application/json" },
      });
      if (!res.ok) return;
      const data = (await res.json()) as { devices?: TrustedDevice[] };
      keys.value = data.devices ?? [];
    } catch {
      // The core is down: the card shows what it already had.
    }
  }

  /// Forgets a browser. Returns an error to show, or null.
  async function revoke(id: string): Promise<string | null> {
    busy.value = true;
    try {
      const res = await fetch("/admin/api/auth/devices/revoke", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ id }),
      });
      const data = (await res.json().catch(() => ({}))) as { error?: string };
      if (!res.ok) return data.error ?? t("settings.deviceFailed");
      await reload();
      return null;
    } catch (err) {
      return err instanceof Error ? err.message : t("settings.deviceFailed");
    } finally {
      busy.value = false;
    }
  }

  return { keys, busy, reload, revoke };
}
