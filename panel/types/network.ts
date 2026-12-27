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
  /** Addresses and networks never banned, filtered or rate limited. */
  never_block: string[];
  /** Proxies in front of nginx whose X-Forwarded-For chain is trusted. */
  trusted_proxies: string[];
  /** Extra addresses that hide the real visitor (router NAT, another bridge). */
  hidden_addresses: string[];
  /** Treat the hidden gateways as the home network. */
  gateway_as_lan: boolean;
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
  /** Default-route gateways seen by the container (Docker's bridge or the LAN router). */
  gateways: string[];
  /** Busiest hidden gateway in the recent request ring, when traffic arrives through one. */
  hidden_traffic?: { ip: string; requests: number } | null;
};
