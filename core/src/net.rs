// SPDX-License-Identifier: GPL-3.0-only
//! Discovery of the host's network interfaces.
//!
//! The core runs inside the container (in development with `network_mode: host`) and needs to
//! know which address it will be reached on: it is the first thing the user sees when opening the panel.

use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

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
        };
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
        Ok(prefs)
    }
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
    }
}
