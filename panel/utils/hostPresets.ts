// SPDX-License-Identifier: GPL-3.0-only
/** Common self-hosted apps: fill scheme, port and login path of the upstream. */
export type HostPreset = {
  id: string;
  name: string;
  scheme: "http" | "https";
  port: number;
  loginPath: string;
};

export const HOST_PRESETS: HostPreset[] = [
  { id: "jellyfin", name: "Jellyfin", scheme: "http", port: 8096, loginPath: "/web" },
  { id: "emby", name: "Emby", scheme: "http", port: 8096, loginPath: "/web/index.html" },
  { id: "plex", name: "Plex", scheme: "http", port: 32400, loginPath: "/web" },
  { id: "nextcloud", name: "Nextcloud", scheme: "http", port: 8080, loginPath: "/login" },
  { id: "homeassistant", name: "Home Assistant", scheme: "http", port: 8123, loginPath: "/" },
  { id: "immich", name: "Immich", scheme: "http", port: 2283, loginPath: "/" },
  { id: "vaultwarden", name: "Vaultwarden", scheme: "http", port: 8222, loginPath: "/admin" },
  { id: "code-server", name: "code-server", scheme: "http", port: 8080, loginPath: "/" },
  { id: "paperless", name: "Paperless-ngx", scheme: "http", port: 8000, loginPath: "/" },
  { id: "grafana", name: "Grafana", scheme: "http", port: 3000, loginPath: "/login" },
  { id: "portainer", name: "Portainer", scheme: "http", port: 9000, loginPath: "/" },
  { id: "sonarr", name: "Sonarr", scheme: "http", port: 8989, loginPath: "/" },
  { id: "radarr", name: "Radarr", scheme: "http", port: 7878, loginPath: "/" },
];
