// SPDX-License-Identifier: GPL-3.0-only
//! Discovery of the host's network interfaces.
//!
//! The core runs inside the container (in development with `network_mode: host`) and needs to
//! know which address it will be reached on: it is the first thing the user sees when opening the panel.

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock, RwLock};

use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct Address {
    pub family: &'static str,
    pub address: String,
    pub prefix: u8,
    pub netmask: Option<String>,
    pub scope: &'static str,
}

#[derive(Debug, Serialize)]
pub struct InterfaceInfo {
    pub name: String,
    pub index: Option<u32>,
    pub mac: Option<String>,
    pub state: Option<String>,
    #[serde(rename = "virtual")]
    pub is_virtual: bool,
    /// Hidden in the panel selectors; nginx still listens on it.
    pub disabled: bool,
    /// `physical`, `virtual` or `tailscale`.
    pub kind: &'static str,
    pub addresses: Vec<Address>,
}

#[derive(Debug, Serialize)]
pub struct Suggestion {
    pub name: String,
    pub address: String,
    pub url: String,
}

#[derive(Debug, Serialize)]
pub struct NetworkSnapshot {
    pub interfaces: Vec<InterfaceInfo>,
    pub suggested: Option<Suggestion>,
    pub admin_port: u16,
    /// Effective public HTTP port (saved preference or environment variable).
    pub hosts_port: u16,
    /// Effective public HTTPS port.
    pub https_port: u16,
    pub prefs: NetworkPrefs,
    /// Active Tailscale IPs (detected interface + manual ones).
    pub tailscale: Vec<String>,
    pub has_tailscale: bool,
    /// Public (egress) address; `None` until the first probe answers. The router's port
    /// forwarding is not represented: the panel only needs to say which address clients hit.
    pub public_ip: Option<crate::publicip::PublicIp>,
    /// Default-route gateways seen by the container: Docker's bridge or the LAN router.
    pub gateways: Vec<String>,
}

/// Network preferences the user edits from the panel.
#[derive(Debug, Clone, Default, Serialize, serde::Deserialize)]
pub struct NetworkPrefs {
    /// Interfaces that must not appear in the selectors.
    #[serde(default)]
    pub disabled: Vec<String>,
    /// Tailscale IPs registered by hand (in case the interface is not on the host).
    #[serde(default)]
    pub tailscale: Vec<String>,
    /// Public HTTP port chosen in the panel. 0 = use the environment's initial value.
    #[serde(default)]
    pub hosts_port: u16,
    /// Public HTTPS port chosen in the panel. 0 = use the environment's initial value.
    #[serde(default)]
    pub https_port: u16,
    /// Addresses and networks that are never banned, filtered or rate limited. Access lists
    /// still apply to them.
    #[serde(default)]
    pub never_block: Vec<String>,
    /// Proxies in front of nginx whose `X-Forwarded-For` chain is trusted.
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    /// Extra addresses that hide the real visitor (router NAT, another bridge), treated as
    /// strangers like the detected gateways.
    #[serde(default)]
    pub hidden_addresses: Vec<String>,
    /// Treat the hidden gateways as the home network instead of strangers.
    #[serde(default)]
    pub gateway_as_lan: bool,
}

/// Preferences persisted in JSON alongside the rest of the core state.
pub struct NetworkStore {
    path: PathBuf,
    inner: Mutex<NetworkPrefs>,
}

impl NetworkStore {
    pub fn load(path: &Path) -> Self {
        let prefs = fs::read_to_string(path)
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default();
        Self {
            path: path.to_path_buf(),
            inner: Mutex::new(prefs),
        }
    }

    pub fn get(&self) -> NetworkPrefs {
        self.inner.lock().map(|p| p.clone()).unwrap_or_default()
    }

    pub fn set(&self, prefs: NetworkPrefs) -> Result<NetworkPrefs, String> {
        let normalize = |list: Vec<String>| {
            let mut out: Vec<String> = Vec::new();
            for item in list {
                let value = item.trim().to_string();
                if !value.is_empty() && !out.contains(&value) {
                    out.push(value);
                }
            }
            out
        };
        let prefs = NetworkPrefs {
            disabled: normalize(prefs.disabled),
            tailscale: normalize(prefs.tailscale),
            hosts_port: prefs.hosts_port,
            https_port: prefs.https_port,
            never_block: clean_networks("never-block", prefs.never_block)?,
            trusted_proxies: clean_networks("trusted-proxy", prefs.trusted_proxies)?,
            hidden_addresses: clean_networks("hidden-address", prefs.hidden_addresses)?,
            gateway_as_lan: prefs.gateway_as_lan,
        };
        apply_guards(&prefs);
        let raw = serde_json::to_vec_pretty(&prefs).map_err(|e| e.to_string())?;
        if let Some(dir) = self.path.parent() {
            let _ = fs::create_dir_all(dir);
        }
        let tmp = self.path.with_extension("json.tmp");
        fs::write(&tmp, raw).map_err(|e| e.to_string())?;
        fs::rename(&tmp, &self.path).map_err(|e| e.to_string())?;
        if let Ok(mut inner) = self.inner.lock() {
            *inner = prefs.clone();
        }
        apply_guards(&prefs);
        Ok(prefs)
    }
}

// ─── network guards: prefixes, gateways, never-block ────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct NetPrefix {
    addr: IpAddr,
    bits: u8,
}

fn mask_addr(addr: IpAddr, bits: u8) -> IpAddr {
    match addr {
        IpAddr::V4(v4) if bits >= 32 => IpAddr::V4(v4),
        IpAddr::V4(v4) => {
            let raw = u32::from(v4);
            let masked = if bits == 0 {
                0
            } else {
                raw & (u32::MAX << (32 - bits))
            };
            IpAddr::V4(Ipv4Addr::from(masked))
        }
        IpAddr::V6(v6) if bits >= 128 => IpAddr::V6(v6),
        IpAddr::V6(v6) => {
            let raw = u128::from(v6);
            let masked = if bits == 0 {
                0
            } else {
                raw & (u128::MAX << (128 - bits))
            };
            IpAddr::V6(Ipv6Addr::from(masked))
        }
    }
}

fn parse_net_prefix(raw: &str) -> Result<NetPrefix, String> {
    let text = raw.trim();
    let (addr_text, bits_text) = match text.split_once('/') {
        Some((addr, bits)) => (addr, Some(bits)),
        None => (text, None),
    };
    let addr: IpAddr = addr_text
        .trim()
        .parse()
        .map_err(|_| format!("\"{text}\" is not an IP address or network"))?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    let bits = match bits_text {
        Some(bits) => bits
            .trim()
            .parse::<u8>()
            .map_err(|_| format!("\"{text}\" has an invalid prefix length"))?,
        None => max,
    };
    if bits > max {
        return Err(format!("\"{text}\" has a prefix length above {max}"));
    }
    Ok(NetPrefix {
        addr: mask_addr(addr, bits),
        bits,
    })
}

fn prefix_contains(prefix: NetPrefix, addr: IpAddr) -> bool {
    match (prefix.addr, addr) {
        (IpAddr::V4(net), IpAddr::V4(ip)) => {
            let mask = if prefix.bits == 0 {
                0
            } else {
                u32::MAX << (32 - prefix.bits)
            };
            (u32::from(net) & mask) == (u32::from(ip) & mask)
        }
        (IpAddr::V6(net), IpAddr::V6(ip)) => {
            let mask = if prefix.bits == 0 {
                0
            } else {
                u128::MAX << (128 - prefix.bits)
            };
            (u128::from(net) & mask) == (u128::from(ip) & mask)
        }
        _ => false,
    }
}

fn canonical_net(prefix: NetPrefix) -> String {
    let max = if prefix.addr.is_ipv4() { 32 } else { 128 };
    if prefix.bits == max {
        prefix.addr.to_string()
    } else {
        format!("{}/{}", prefix.addr, prefix.bits)
    }
}

/// Validates a list of addresses/networks from the panel: canonical and without `/0`, which
/// would switch the protection off for the whole internet.
fn clean_networks(field: &str, list: Vec<String>) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for raw in list {
        let text = raw.trim();
        if text.is_empty() {
            continue;
        }
        let prefix = parse_net_prefix(text).map_err(|err| format!("{field}: {err}"))?;
        if prefix.bits == 0 {
            return Err(format!("{field}: \"{text}\" covers the whole internet"));
        }
        let value = canonical_net(prefix);
        if !out.contains(&value) {
            out.push(value);
        }
    }
    Ok(out)
}

#[derive(Default)]
struct RuntimeGuards {
    never_block: Vec<NetPrefix>,
    hidden: Vec<NetPrefix>,
    gateways: Vec<IpAddr>,
    gateway_as_lan: bool,
}

static RUNTIME: OnceLock<RwLock<RuntimeGuards>> = OnceLock::new();

fn runtime() -> &'static RwLock<RuntimeGuards> {
    RUNTIME.get_or_init(|| RwLock::new(RuntimeGuards::default()))
}

fn parse_prefixed_list(list: &[String]) -> Vec<NetPrefix> {
    list.iter()
        .filter_map(|item| parse_net_prefix(item).ok())
        .collect()
}

/// Refreshes the in-memory guards used by the core (rules, feeds, sinks) from the saved
/// preferences and the gateways of the container's routing table.
pub fn apply_guards(prefs: &NetworkPrefs) {
    let gateways = default_gateways();
    let hidden = parse_prefixed_list(&prefs.hidden_addresses);
    let never_block = parse_prefixed_list(&prefs.never_block);
    if let Ok(mut guard) = runtime().write() {
        guard.never_block = never_block;
        guard.hidden = hidden;
        guard.gateways = gateways;
        guard.gateway_as_lan = prefs.gateway_as_lan;
    }
}

/// True for an address on the operator's never-block list.
pub fn is_never_block(addr: IpAddr) -> bool {
    runtime().read().is_ok_and(|guard| {
        guard
            .never_block
            .iter()
            .any(|prefix| prefix_contains(*prefix, addr))
    })
}

/// True for a gateway or hidden address that stands in for visitors (Docker's bridge, the LAN
/// router, the operator's extra list) unless the operator chose to treat them as home.
pub fn is_hidden_gateway(addr: IpAddr) -> bool {
    let addr = addr.to_canonical();
    runtime().read().is_ok_and(|guard| {
        !guard.gateway_as_lan
            && (guard.gateways.contains(&addr)
                || guard
                    .hidden
                    .iter()
                    .any(|prefix| prefix_contains(*prefix, addr)))
    })
}

/// The pieces of the saved preferences the nginx render needs.
#[derive(Clone, Default)]
pub struct RenderGuards {
    pub never_block: Vec<String>,
    pub trusted_proxies: Vec<String>,
    pub hidden: Vec<String>,
    pub gateway_as_lan: bool,
}

pub fn render_guards(prefs: &NetworkPrefs) -> RenderGuards {
    let mut hidden: Vec<String> = Vec::new();
    if !prefs.gateway_as_lan {
        for gateway in default_gateways() {
            hidden.push(gateway.to_string());
        }
        for entry in &prefs.hidden_addresses {
            if !hidden.contains(entry) {
                hidden.push(entry.clone());
            }
        }
    }
    RenderGuards {
        never_block: prefs.never_block.clone(),
        trusted_proxies: prefs.trusted_proxies.clone(),
        hidden,
        gateway_as_lan: prefs.gateway_as_lan,
    }
}

/// Default-route gateways read from the kernel routing tables (`/proc/net/route` and
/// `/proc/net/ipv6_route`). Inside a container the default route points at Docker's bridge or,
/// with host networking, at the LAN router: both are addresses that can hide a visitor.
pub fn default_gateways() -> Vec<IpAddr> {
    let v4 = fs::read_to_string("/proc/net/route").unwrap_or_default();
    let v6 = fs::read_to_string("/proc/net/ipv6_route").unwrap_or_default();
    let mut out = gateways_from_route4(&v4);
    for addr in gateways_from_route6(&v6) {
        if !out.contains(&addr) {
            out.push(addr);
        }
    }
    out
}

fn gateways_from_route4(text: &str) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 8 || fields[1] != "00000000" || fields[7] != "00000000" {
            continue;
        }
        let Ok(bytes) = hex_bytes(fields[2]) else {
            continue;
        };
        if bytes.len() != 4 {
            continue;
        }
        let addr = Ipv4Addr::new(bytes[3], bytes[2], bytes[1], bytes[0]);
        if !addr.is_unspecified() && !out.contains(&IpAddr::V4(addr)) {
            out.push(IpAddr::V4(addr));
        }
    }
    out
}

fn gateways_from_route6(text: &str) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 5
            || fields[0].len() != 32
            || !fields[0].bytes().all(|byte| byte == b'0')
            || fields[1] != "00"
        {
            continue;
        }
        let Ok(bytes) = hex_bytes(fields[4]) else {
            continue;
        };
        if bytes.len() != 16 {
            continue;
        }
        let octets: [u8; 16] = match bytes.try_into() {
            Ok(value) => value,
            Err(_) => continue,
        };
        let addr = Ipv6Addr::from(octets);
        if !addr.is_unspecified() && !out.contains(&IpAddr::V6(addr)) {
            out.push(IpAddr::V6(addr));
        }
    }
    out
}

fn hex_bytes(text: &str) -> Result<Vec<u8>, ()> {
    if !text.len().is_multiple_of(2) {
        return Err(());
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    for pair in text.as_bytes().chunks(2) {
        let pair = std::str::from_utf8(pair).map_err(|_| ())?;
        out.push(u8::from_str_radix(pair, 16).map_err(|_| ())?);
    }
    Ok(out)
}

fn is_cgnat(ip: &str) -> bool {
    ip.parse::<Ipv4Addr>()
        .map(|v| {
            let o = v.octets();
            o[0] == 100 && (o[1] & 0b1100_0000) == 64
        })
        .unwrap_or(false)
}

fn kind_of(name: &str, virtual_iface: bool) -> &'static str {
    if name.starts_with("tailscale") {
        "tailscale"
    } else if virtual_iface {
        "virtual"
    } else {
        "physical"
    }
}

fn scope_of(ip: IpAddr) -> &'static str {
    match ip {
        IpAddr::V4(v4) if v4.is_loopback() => "loopback",
        IpAddr::V4(v4) if v4.is_link_local() => "link-local",
        IpAddr::V4(v4) if v4.is_private() => "private",
        IpAddr::V4(_) => "global",
        IpAddr::V6(v6) if v6.is_loopback() => "loopback",
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            if seg[0] & 0xffc0 == 0xfe80 {
                "link-local"
            } else if seg[0] & 0xfe00 == 0xfc00 {
                "private"
            } else {
                "global"
            }
        }
    }
}

fn is_virtual_name(name: &str) -> bool {
    const PREFIXES: [&str; 12] = [
        "docker",
        "br-",
        "veth",
        "virbr",
        "cni",
        "flannel",
        "tun",
        "tap",
        "tailscale",
        "wg",
        "zt",
        "vnet",
    ];
    PREFIXES.iter().any(|p| name.starts_with(p))
}

fn sysfs(name: &str, leaf: &str) -> Option<String> {
    let raw = fs::read_to_string(format!("/sys/class/net/{name}/{leaf}")).ok()?;
    let value = raw.trim().to_string();
    if value.is_empty() { None } else { Some(value) }
}

/// Enumerates the interfaces and suggests which one can be reached from the LAN.
pub fn snapshot(
    admin_port: u16,
    hosts_port: u16,
    https_port: u16,
    prefs: &NetworkPrefs,
    public_ip: Option<crate::publicip::PublicIp>,
) -> NetworkSnapshot {
    let mut interfaces: Vec<InterfaceInfo> = Vec::new();

    match if_addrs::get_if_addrs() {
        Ok(list) => {
            for iface in list {
                let idx = interfaces.iter().position(|i| i.name == iface.name);
                let pos = match idx {
                    Some(p) => p,
                    None => {
                        interfaces.push(InterfaceInfo {
                            name: iface.name.clone(),
                            index: iface.index,
                            mac: sysfs(&iface.name, "address"),
                            state: sysfs(&iface.name, "operstate"),
                            is_virtual: is_virtual_name(&iface.name),
                            disabled: false,
                            kind: kind_of(&iface.name, is_virtual_name(&iface.name)),
                            addresses: Vec::new(),
                        });
                        interfaces.len() - 1
                    }
                };

                let addr = match iface.addr {
                    if_addrs::IfAddr::V4(v4) => Address {
                        family: "ipv4",
                        address: v4.ip.to_string(),
                        prefix: v4.prefixlen,
                        netmask: Some(v4.netmask.to_string()),
                        scope: scope_of(IpAddr::V4(v4.ip)),
                    },
                    if_addrs::IfAddr::V6(v6) => Address {
                        family: "ipv6",
                        address: v6.ip.to_string(),
                        prefix: v6.prefixlen,
                        netmask: Some(v6.netmask.to_string()),
                        scope: scope_of(IpAddr::V6(v6.ip)),
                    },
                };

                if !interfaces[pos]
                    .addresses
                    .iter()
                    .any(|a| a.address == addr.address)
                {
                    interfaces[pos].addresses.push(addr);
                }
            }
        }
        Err(err) => {
            tracing::warn!(error = %err, "could not enumerate the interfaces");
        }
    }

    // Preferences: mark hidden interfaces and add the manual Tailscale IPs.
    for iface in &mut interfaces {
        // Tailscale uses the CGNAT range 100.64.0.0/10 even when the interface is not named tailscale.
        if iface.kind != "tailscale"
            && iface
                .addresses
                .iter()
                .any(|a| a.family == "ipv4" && is_cgnat(&a.address))
        {
            iface.kind = "tailscale";
        }
        iface.disabled = prefs.disabled.iter().any(|name| name == &iface.name);
    }

    let mut tailscale: Vec<String> = interfaces
        .iter()
        .filter(|i| i.kind == "tailscale" && !i.disabled)
        .flat_map(|i| {
            i.addresses
                .iter()
                .filter(|a| a.family == "ipv4")
                .map(|a| a.address.clone())
        })
        .collect();

    let known: Vec<String> = interfaces
        .iter()
        .flat_map(|i| i.addresses.iter().map(|a| a.address.clone()))
        .collect();
    let manual: Vec<String> = prefs
        .tailscale
        .iter()
        .filter(|ip| !known.contains(ip) && ip.parse::<IpAddr>().is_ok())
        .cloned()
        .collect();
    for ip in &manual {
        if !tailscale.contains(ip) {
            tailscale.push(ip.clone());
        }
    }
    if !manual.is_empty() {
        let addresses: Vec<Address> = manual
            .iter()
            .map(|ip| Address {
                family: "ipv4",
                address: ip.clone(),
                prefix: 32,
                netmask: None,
                scope: scope_of(
                    ip.parse::<IpAddr>()
                        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                ),
            })
            .collect();
        if let Some(existing) = interfaces.iter_mut().find(|i| i.name == "tailscale") {
            for addr in addresses {
                if !existing.addresses.iter().any(|a| a.address == addr.address) {
                    existing.addresses.push(addr);
                }
            }
        } else {
            interfaces.push(InterfaceInfo {
                name: "tailscale".to_string(),
                index: None,
                mac: None,
                state: Some("up".to_string()),
                is_virtual: true,
                disabled: false,
                kind: "tailscale",
                addresses,
            });
        }
    }

    interfaces.sort_by(|a, b| a.name.cmp(&b.name));

    // We prefer a private IPv4 on a physical interface: that is the one that reaches another LAN device.
    let mut best: Option<(u8, String, String)> = None;
    for iface in &interfaces {
        if iface.disabled {
            continue;
        }
        for addr in &iface.addresses {
            if addr.family != "ipv4" || addr.scope == "loopback" || addr.scope == "link-local" {
                continue;
            }
            let mut score: u8 = match addr.scope {
                "private" => 40,
                _ => 20,
            };
            if !iface.is_virtual {
                score += 10;
            }
            if iface.state.as_deref() == Some("up") {
                score += 5;
            }
            if addr.address.starts_with("192.168.") {
                score += 3;
            }
            if best.as_ref().map(|(s, _, _)| score > *s).unwrap_or(true) {
                best = Some((score, iface.name.clone(), addr.address.clone()));
            }
        }
    }

    let suggested = best.map(|(_, name, address)| Suggestion {
        url: format!("http://{address}:{admin_port}/admin/"),
        name,
        address,
    });

    NetworkSnapshot {
        interfaces,
        suggested,
        admin_port,
        hosts_port,
        https_port,
        prefs: prefs.clone(),
        has_tailscale: !tailscale.is_empty(),
        tailscale,
        public_ip,
        gateways: default_gateways()
            .into_iter()
            .map(|addr| addr.to_string())
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes_are_canonical_and_refuse_the_whole_internet() {
        assert_eq!(
            clean_networks("x", vec!["192.168.1.7/24".into(), "  ".into()]).expect("clean"),
            vec!["192.168.1.0/24".to_string()]
        );
        assert_eq!(
            clean_networks("x", vec!["203.0.113.7".into()]).expect("clean"),
            vec!["203.0.113.7".to_string()]
        );
        assert!(clean_networks("x", vec!["0.0.0.0/0".into()]).is_err());
        assert!(clean_networks("x", vec!["::/0".into()]).is_err());
        assert!(clean_networks("x", vec!["not-an-ip".into()]).is_err());
        let prefix = parse_net_prefix("10.0.0.0/8").expect("prefix");
        assert!(prefix_contains(prefix, "10.1.2.3".parse().unwrap()));
        assert!(!prefix_contains(prefix, "11.0.0.1".parse().unwrap()));
    }

    #[test]
    fn default_route_gateways_are_read_from_the_routing_table() {
        let v4 = "Iface\tDestination\tGateway\t\tFlags\tRefCnt\tUse\tMetric\tMask\neth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\n";
        assert_eq!(
            gateways_from_route4(v4),
            vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))]
        );
        let v6 = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000000 00000001     eth0\n";
        let v6_zero = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000100 00000000 00000001     eth0\n";
        assert_eq!(
            gateways_from_route6(v6_zero),
            vec![IpAddr::V6(Ipv6Addr::from(
                0xfe80_0000_0000_0000_0000_0000_0000_0001u128
            ))]
        );
        assert!(gateways_from_route6(v6).is_empty());
    }
}
