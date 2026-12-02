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
  /** 0 = use the environment initial value. */
  hosts_port: number;
  /** 0 = use the environment initial value. */
  https_port: number;
};

/** Public (egress) address of the installation, as seen from the internet. */
export type PublicIp = {
  address: string;
  /** `config` (GUAITA_PUBLIC_IP) or the host of the service that answered. */
  source: string;
  age_s: number;
};

export type NetworkSnapshot = {
  interfaces: NetworkInterface[];
  suggested: { name: string; address: string; url: string } | null;
  admin_port: number;
  /** Effective public HTTP port. */
  hosts_port: number;
  /** Effective public HTTPS port. */
  https_port: number;
  prefs: NetworkPrefs;
  tailscale: string[];
  has_tailscale: boolean;
  /** `null` until the first probe answers or when there is no egress. */
  public_ip: PublicIp | null;
};
