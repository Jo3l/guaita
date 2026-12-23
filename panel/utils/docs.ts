// SPDX-License-Identifier: GPL-3.0-only
/** Landing documentation links: every panel page points at its section in `docs/panel.html`. */
export const DOCS_BASE = "https://jo3l.github.io/guaita/docs";

const PANEL_SECTIONS: Record<string, string> = {
  "/": "dashboard",
  "/networking": "networking",
  "/hosts": "hosts",
  "/access": "access",
  "/inspect": "inspector",
  "/flows": "inspector",
  "/streams": "streams",
  "/actions": "actions",
  "/firewall": "firewall",
  "/blocked": "firewall",
  "/certificates": "certificates",
  "/activity": "activity",
  "/monitoring": "monitoring",
  "/monitoring/map": "monitoring-map",
  "/monitoring/analytics": "monitoring",
  "/monitoring/traffic-flow": "monitoring-traffic-flow",
  "/ip-inspector": "ip-inspector",
  "/access-logs": "access-logs",
  "/error-logs": "error-logs",
  "/users": "users",
  "/settings": "settings",
  "/logs": "logs",
};

/** Section id in `docs/panel.html` for a panel route, or null when the page has no docs entry. */
export function docsAnchorForPath(path: string): string | null {
  if (PANEL_SECTIONS[path]) return PANEL_SECTIONS[path];
  if (path.startsWith("/hosts/")) return "hosts";
  return null;
}

export function docsUrlForPath(path: string): string | null {
  const anchor = docsAnchorForPath(path);
  return anchor ? `${DOCS_BASE}/panel.html#${anchor}` : null;
}
