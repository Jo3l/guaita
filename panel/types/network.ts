// SPDX-License-Identifier: GPL-3.0-only
export type NetworkAddress = {
  family: "ipv4" | "ipv6";
  address: string;
  prefix: number;
  netmask: string | null;
  scope: "loopback" | "link-local" | "private" | "global";
};

export type NetworkInterface = {
  name: string;
  index: number | null;
  mac: string | null;
  state: string | null;
  virtual: boolean;
  disabled: boolean;
  kind: "physical" | "virtual" | "tailscale";
  addresses: NetworkAddress[];
};

export type NetworkPrefs = {
  disabled: string[];
  tailscale: string[];
  /** 0 = usar el valor inicial del entorno. */
  hosts_port: number;
  /** 0 = usar el valor inicial del entorno. */
  https_port: number;
};

export type NetworkSnapshot = {
  interfaces: NetworkInterface[];
  suggested: { name: string; address: string; url: string } | null;
  admin_port: number;
  /** Puerto público HTTP efectivo. */
  hosts_port: number;
  /** Puerto público HTTPS efectivo. */
  https_port: number;
  prefs: NetworkPrefs;
  tailscale: string[];
  has_tailscale: boolean;
};
