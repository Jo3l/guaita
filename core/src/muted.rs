// SPDX-License-Identifier: GPL-3.0-only
//! Muted IPs and networks.
//!
//! A small shared list (at most 20 entries) of addresses whose traffic is hidden from the recent
//! request view, the IP inspector and the busiest-IP ranking. The records stay in `/data/muted.json`;
//! requests are never deleted, so showing them again is one switch. Networks are stored in
//! canonical CIDR form, with IPv4-mapped IPv6 collapsed to IPv4.

use std::collections::BTreeSet;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// Hard cap, so the list cannot become a second access list.
pub const MAX_ENTRIES: usize = 20;
const MAX_NOTE_CHARS: usize = 100;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MutedEntry {
    pub id: u64,
    /// Canonical CIDR: a single address is stored with `/32` or `/128`.
    pub network: String,
    #[serde(default)]
    pub note: String,
    pub created_at: i64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct File {
    #[serde(default)]
    entries: Vec<MutedEntry>,
    #[serde(default)]
    next_id: u64,
}

/// Normalized network: an address with host bits already cleared, and its prefix length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Network {
    addr: IpAddr,
    prefix: u8,
}

fn now_second() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

/// The IPv4 address behind an IPv4-mapped IPv6 address (`::ffff:203.0.113.7`), if it is one.
fn mapped_ipv4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let octets = ip.octets();
    let mapped = octets[..10] == [0; 10] && octets[10] == 0xff && octets[11] == 0xff;
    mapped.then(|| Ipv4Addr::new(octets[12], octets[13], octets[14], octets[15]))
}

/// Collapses the IPv4-mapped form to the IPv4 address it names. Used both for storing and for
/// matching, so a dual-stack proxy logging `::ffff:203.0.113.7` matches `203.0.113.7`.
pub fn normalize_ip(raw: &str) -> Option<IpAddr> {
    let raw = raw.trim();
    let raw = raw.split('%').next().unwrap_or(raw);
    let ip = raw.parse::<IpAddr>().ok()?;
    Some(match ip {
        IpAddr::V6(v6) => mapped_ipv4(v6).map_or(IpAddr::V6(v6), IpAddr::V4),
        other => other,
    })
}

fn mask(ip: IpAddr, prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let bits = u32::from(v4);
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(prefix.min(32)))
            };
            IpAddr::V4(Ipv4Addr::from(bits & mask))
        }
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - u32::from(prefix.min(128)))
            };
            IpAddr::V6(Ipv6Addr::from(bits & mask))
        }
    }
}

fn full_prefix(ip: IpAddr) -> u8 {
    match ip {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    }
}

fn format_network(network: Network) -> String {
    format!("{}/{}", network.addr, network.prefix)
}

/// Parses one address or network into its canonical form.
///
/// Single addresses become `/32` (IPv4) or `/128` (IPv6). An IPv4-mapped IPv6 address or a
/// mapped network with a prefix of `/96` or longer becomes its IPv4 equivalent, as the docs
/// describe; a shorter prefix keeps its IPv6 meaning.
pub fn parse_network(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("enter an IP address or a CIDR network".to_string());
    }
    if trimmed.contains('%') {
        return Err(
            "an address with a zone id cannot be muted: remove the part after %".to_string(),
        );
    }
    let (address, prefix) = match trimmed.split_once('/') {
        Some((address, prefix)) => {
            if prefix.is_empty() || !prefix.chars().all(|c| c.is_ascii_digit()) {
                return Err("the prefix after / must be a number".to_string());
            }
            let prefix: u8 = prefix
                .parse()
                .map_err(|_| "the prefix after / is out of range".to_string())?;
            (address, Some(prefix))
        }
        None => (trimmed, None),
    };
    let mut ip: IpAddr = address
        .parse()
        .map_err(|_| "that is not a valid IPv4 or IPv6 address".to_string())?;
    let mut prefix = prefix;

    if let IpAddr::V6(v6) = ip {
        if let Some(value) = prefix
            && value > 128
        {
            return Err("the prefix of an IPv6 network is at most 128".to_string());
        }
        if let Some(v4) = mapped_ipv4(v6) {
            match prefix {
                Some(value) if value >= 96 => {
                    ip = IpAddr::V4(v4);
                    prefix = Some(value - 96);
                }
                None => {
                    ip = IpAddr::V4(v4);
                    prefix = Some(32);
                }
                _ => {}
            }
        }
    } else if let Some(value) = prefix
        && value > 32
    {
        return Err("the prefix of an IPv4 network is at most 32".to_string());
    }

    let prefix = prefix.unwrap_or_else(|| full_prefix(ip));
    let masked = mask(ip, prefix);
    if masked != ip {
        let single = format_network(Network {
            addr: ip,
            prefix: full_prefix(ip),
        });
        let network = format_network(Network {
            addr: masked,
            prefix,
        });
        return Err(format!(
            "host bits are set: use {network} for the network, or {single} for one address"
        ));
    }
    Ok(format_network(Network { addr: ip, prefix }))
}

fn parse_canonical(raw: &str) -> Option<Network> {
    let (address, prefix) = raw.trim().split_once('/')?;
    let ip: IpAddr = address.parse().ok()?;
    let prefix: u8 = prefix.parse().ok()?;
    if prefix > full_prefix(ip) {
        return None;
    }
    Some(Network { addr: ip, prefix })
}

fn network_matches(network: Network, ip: IpAddr) -> bool {
    match (network.addr, ip) {
        (IpAddr::V4(a), IpAddr::V4(b)) => mask(IpAddr::V4(b), network.prefix) == IpAddr::V4(a),
        (IpAddr::V6(a), IpAddr::V6(b)) => mask(IpAddr::V6(b), network.prefix) == IpAddr::V6(a),
        _ => false,
    }
}

pub struct MutedStore {
    path: PathBuf,
    inner: Mutex<File>,
}

impl MutedStore {
    pub fn load(path: &Path) -> Self {
        let mut file = fs::read_to_string(path)
            .ok()
            .and_then(|raw| serde_json::from_str::<File>(&raw).ok())
            .unwrap_or_default();
        let max_id = file.entries.iter().map(|entry| entry.id).max().unwrap_or(0);
        if file.next_id <= max_id {
            file.next_id = max_id;
        }
        Self {
            path: path.to_path_buf(),
            inner: Mutex::new(file),
        }
    }

    pub fn entries(&self) -> Vec<MutedEntry> {
        self.inner
            .lock()
            .map(|file| file.entries.clone())
            .unwrap_or_default()
    }

    pub fn count(&self) -> usize {
        self.inner
            .lock()
            .map(|file| file.entries.len())
            .unwrap_or(0)
    }

    /// True when an address is covered by any muted network.
    pub fn is_muted(&self, raw_ip: &str) -> bool {
        let Some(ip) = normalize_ip(raw_ip) else {
            return false;
        };
        let Ok(file) = self.inner.lock() else {
            return false;
        };
        file.entries.iter().any(|entry| {
            parse_canonical(&entry.network).is_some_and(|network| network_matches(network, ip))
        })
    }

    pub fn add(&self, network: &str, note: &str) -> Result<MutedEntry, String> {
        let canonical = parse_network(network)?;
        let note = note.trim();
        if note.chars().count() > MAX_NOTE_CHARS {
            return Err(format!(
                "the note can have at most {MAX_NOTE_CHARS} characters"
            ));
        }
        let mut next = {
            let file = self
                .inner
                .lock()
                .map_err(|_| "the muted list is unavailable".to_string())?;
            if file.entries.iter().any(|entry| entry.network == canonical) {
                return Err("that network is already muted".to_string());
            }
            if file.entries.len() >= MAX_ENTRIES {
                return Err(format!("the muted list is full ({MAX_ENTRIES} entries)"));
            }
            File {
                entries: file.entries.clone(),
                next_id: file.next_id,
            }
        };
        next.next_id += 1;
        let entry = MutedEntry {
            id: next.next_id,
            network: canonical,
            note: note.to_string(),
            created_at: now_second(),
        };
        next.entries.push(entry.clone());
        self.persist(&next)?;
        if let Ok(mut file) = self.inner.lock() {
            *file = next;
        }
        Ok(entry)
    }

    pub fn remove(&self, id: u64) -> Result<bool, String> {
        let mut next = {
            let file = self
                .inner
                .lock()
                .map_err(|_| "the muted list is unavailable".to_string())?;
            File {
                entries: file.entries.clone(),
                next_id: file.next_id,
            }
        };
        let before = next.entries.len();
        next.entries.retain(|entry| entry.id != id);
        if next.entries.len() == before {
            return Ok(false);
        }
        self.persist(&next)?;
        if let Ok(mut file) = self.inner.lock() {
            *file = next;
        }
        Ok(true)
    }

    fn persist(&self, file: &File) -> Result<(), String> {
        let raw = serde_json::to_vec_pretty(file).map_err(|e| e.to_string())?;
        if let Some(dir) = self.path.parent() {
            fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        let tmp = self.path.with_extension("json.tmp");
        fs::write(&tmp, raw).map_err(|e| e.to_string())?;
        fs::rename(&tmp, &self.path).map_err(|e| e.to_string())
    }

    /// The networks `ip` matches among the entries, for the panel's "muted by" note.
    pub fn matching_networks(&self, raw_ip: &str) -> Vec<String> {
        let Some(ip) = normalize_ip(raw_ip) else {
            return Vec::new();
        };
        let Ok(file) = self.inner.lock() else {
            return Vec::new();
        };
        file.entries
            .iter()
            .filter(|entry| {
                parse_canonical(&entry.network).is_some_and(|network| network_matches(network, ip))
            })
            .map(|entry| entry.network.clone())
            .collect()
    }

    pub fn distinct_networks(&self) -> BTreeSet<String> {
        self.entries()
            .into_iter()
            .map(|entry| entry.network)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("guaita-muted-{}-{name}.json", std::process::id()));
        let _ = fs::remove_file(&path);
        path
    }

    #[test]
    fn canonicalises_addresses_and_networks() {
        assert_eq!(parse_network("203.0.113.7").expect("ip"), "203.0.113.7/32");
        assert_eq!(parse_network(" 10.0.0.0/8 ").expect("net"), "10.0.0.0/8");
        assert_eq!(parse_network("2001:db8::1").expect("v6"), "2001:db8::1/128");
        assert_eq!(
            parse_network("2001:db8::/32").expect("v6 net"),
            "2001:db8::/32"
        );
        // IPv4-mapped IPv6 becomes IPv4.
        assert_eq!(
            parse_network("::ffff:192.0.2.10").expect("mapped"),
            "192.0.2.10/32"
        );
        assert_eq!(
            parse_network("::ffff:0:0/96").expect("mapped net"),
            "0.0.0.0/0"
        );
        assert_eq!(
            parse_network("::ffff:192.0.2.0/120").expect("mapped prefix"),
            "192.0.2.0/24"
        );
    }

    #[test]
    fn rejects_host_bits_zones_and_bad_prefixes() {
        let error = parse_network("10.0.0.5/8").expect_err("host bits");
        assert!(error.contains("10.0.0.0/8"), "{error}");
        assert!(error.contains("10.0.0.5/32"), "{error}");
        assert!(parse_network("fe80::1%eth0").is_err());
        assert!(parse_network("10.0.0.0/33").is_err());
        assert!(parse_network("2001:db8::/129").is_err());
        assert!(parse_network("not-an-ip").is_err());
        assert!(parse_network("").is_err());
    }

    #[test]
    fn matches_plain_and_mapped_addresses() {
        let path = temp("store");
        let store = MutedStore::load(&path);
        let entry = store.add("10.0.0.0/8", "LAN probes").expect("add");
        assert_eq!(entry.network, "10.0.0.0/8");
        assert!(store.is_muted("10.20.30.40"));
        assert!(store.is_muted("::ffff:10.20.30.40"));
        assert!(!store.is_muted("11.0.0.1"));
        // A single IPv6 address only matches itself.
        store.add("2001:db8::1", "").expect("v6");
        assert!(store.is_muted("2001:db8::1"));
        assert!(!store.is_muted("2001:db8::2"));
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn bounds_the_list_and_persists_changes() {
        let path = temp("bounds");
        let store = MutedStore::load(&path);
        let first = store.add("203.0.113.1", "one").expect("first");
        assert!(store.add("203.0.113.1", "again").is_err());
        assert!(store.add("203.0.113.2", &"x".repeat(101)).is_err());
        for index in 2..=MAX_ENTRIES {
            store
                .add(&format!("203.0.113.{index}"), "")
                .unwrap_or_else(|err| panic!("entry {index}: {err}"));
        }
        let error = store.add("198.51.100.1", "").expect_err("full");
        assert!(error.contains("full"), "{error}");

        let reloaded = MutedStore::load(&path);
        assert_eq!(reloaded.count(), MAX_ENTRIES);
        assert!(reloaded.remove(first.id).expect("remove"));
        assert!(!reloaded.remove(first.id).expect("missing"));
        let after = MutedStore::load(&path);
        assert_eq!(after.count(), MAX_ENTRIES - 1);
        assert!(!after.is_muted("203.0.113.1"));
        let _ = fs::remove_file(&path);
    }
}
