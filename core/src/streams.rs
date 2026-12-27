// SPDX-License-Identifier: GPL-3.0-only
//! Layer 4 proxies: TCP and UDP, without looking at HTTP.
//!
//! nginx serves them from the `stream{}` block of the same `nginx.conf` as the vhosts: they share
//! `nginx -t` and reload, so a broken change cannot leave the L4 and L7 planes in disagreement.
//! Only the model lives here; the text is written by `nginx.rs`.
//!
//! A proxy is a listening port and a list of `host:port` targets. No inspection is possible:
//! the core never sees these bytes, so rules, flows and bans do not apply.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

pub const MAX_STREAMS: usize = 100;
pub const MAX_TARGETS: usize = 16;
const MAX_NAME: usize = 64;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default()
}

/// Protocol of the listening port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamProtocol {
    #[default]
    Tcp,
    Udp,
}

impl StreamProtocol {
    pub fn label(self) -> &'static str {
        match self {
            StreamProtocol::Tcp => "TCP",
            StreamProtocol::Udp => "UDP",
        }
    }
}

/// Balancing between targets. HTTP's `ip_hash` makes no sense without headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamBalance {
    #[default]
    RoundRobin,
    LeastConn,
}

/// A layer 4 proxy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StreamProxy {
    #[serde(default)]
    pub id: String,
    pub name: String,
    /// Listening port; it must be unique within its protocol.
    pub listen_port: u16,
    #[serde(default)]
    pub protocol: StreamProtocol,
    /// `host:port`. A single one goes direct; several go through an `upstream`.
    #[serde(default)]
    pub targets: Vec<String>,
    #[serde(default)]
    pub balance: StreamBalance,
    /// Sends `PROXY protocol` to the backend (HAProxy and some SMTP servers expect it…).
    #[serde(default)]
    pub proxy_protocol: bool,
    /// Networks allowed to open the port. Empty = everyone (subject to `deny`).
    #[serde(default)]
    pub allow: Vec<String>,
    /// Networks refused on the port.
    #[serde(default)]
    pub deny: Vec<String>,
    /// Maximum simultaneous connections per address (IPv6 per /64); 0 = unlimited.
    #[serde(default)]
    pub limit_conn: u32,
    /// Country policies in layer 4: matching connections are closed without an HTTP answer.
    #[serde(default)]
    pub countries: Vec<crate::hosts::CountryPolicy>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub created_at_ms: u64,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Serialize, Deserialize)]
struct StreamFile {
    #[serde(default)]
    streams: Vec<StreamProxy>,
}

pub struct StreamStore {
    path: PathBuf,
    streams: Mutex<Vec<StreamProxy>>,
}

impl StreamStore {
    pub fn load(path: &Path) -> Self {
        let streams = std::fs::read_to_string(path)
            .ok()
            .and_then(|raw| serde_json::from_str::<StreamFile>(&raw).ok())
            .map(|file| file.streams)
            .unwrap_or_default();
        Self {
            path: path.to_path_buf(),
            streams: Mutex::new(streams),
        }
    }

    pub fn list(&self) -> Vec<StreamProxy> {
        let mut streams = self.streams.lock().unwrap().clone();
        streams.sort_by(|a, b| {
            a.protocol
                .label()
                .cmp(b.protocol.label())
                .then(a.listen_port.cmp(&b.listen_port))
        });
        streams
    }

    /// Only the enabled ones, which are the ones nginx serves.
    pub fn enabled(&self) -> Vec<StreamProxy> {
        self.list()
            .into_iter()
            .filter(|item| item.enabled)
            .collect()
    }

    pub fn get(&self, id: &str) -> Option<StreamProxy> {
        self.streams
            .lock()
            .unwrap()
            .iter()
            .find(|item| item.id == id)
            .cloned()
    }

    /// Creates or updates. `reserved` are the ports nginx already uses (panel, API, hosts, HTTPS).
    pub fn upsert(&self, mut item: StreamProxy, reserved: &[u16]) -> Result<StreamProxy, String> {
        item.name = item.name.trim().to_string();
        if item.name.is_empty() {
            return Err("the proxy needs a name".into());
        }
        if item.name.chars().count() > MAX_NAME {
            return Err(format!("the name cannot exceed {MAX_NAME} characters"));
        }
        item.targets = clean_targets(&item.targets)?;
        item.allow = clean_networks("allow", &item.allow)?;
        item.deny = clean_networks("deny", &item.deny)?;
        if item.limit_conn > 100_000 {
            return Err("the connection limit cannot exceed 100000".into());
        }
        if item.countries.len() > crate::hosts::MAX_COUNTRY_POLICIES {
            return Err(format!(
                "at most {} country policies",
                crate::hosts::MAX_COUNTRY_POLICIES
            ));
        }
        for policy in &mut item.countries {
            crate::hosts::normalize_countries(policy);
            if policy.active() && policy.list.len() > 64 {
                return Err("a country policy cannot list more than 64 codes".into());
            }
        }
        if item.targets.is_empty() {
            return Err("at least one target is required".into());
        }
        if item.targets.len() > MAX_TARGETS {
            return Err(format!("at most {MAX_TARGETS} targets"));
        }
        validate_port(item.listen_port, reserved)?;

        let mut streams = self.streams.lock().unwrap();
        let clash = streams.iter().any(|other| {
            other.id != item.id
                && other.listen_port == item.listen_port
                && other.protocol == item.protocol
        });
        if clash {
            return Err(format!(
                "port {} is already used by another {} proxy",
                item.listen_port,
                item.protocol.label()
            ));
        }
        if item.id.trim().is_empty() {
            if streams.len() >= MAX_STREAMS {
                return Err(format!("maximum of {MAX_STREAMS} proxies"));
            }
            item.id = unique_id(&streams, &item.name);
            item.created_at_ms = now_ms();
            streams.push(item.clone());
        } else {
            let Some(existing) = streams.iter_mut().find(|other| other.id == item.id) else {
                return Err("proxy not found".into());
            };
            item.created_at_ms = existing.created_at_ms;
            *existing = item.clone();
        }
        Self::save(&self.path, &streams)?;
        Ok(item)
    }

    pub fn delete(&self, id: &str) -> Result<bool, String> {
        let mut streams = self.streams.lock().unwrap();
        let before = streams.len();
        streams.retain(|item| item.id != id);
        if streams.len() == before {
            return Ok(false);
        }
        Self::save(&self.path, &streams)?;
        Ok(true)
    }

    fn save(path: &Path, streams: &[StreamProxy]) -> Result<(), String> {
        let raw = serde_json::to_string_pretty(&StreamFile {
            streams: streams.to_vec(),
        })
        .map_err(|err| err.to_string())?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|err| err.to_string())?;
        }
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, format!("{raw}\n")).map_err(|err| err.to_string())?;
        std::fs::rename(&tmp, path).map_err(|err| err.to_string())
    }
}

/// Valid port: neither privileged nor already taken by the panel or the vhosts.
fn validate_port(port: u16, reserved: &[u16]) -> Result<(), String> {
    if port < 1024 {
        return Err("ports below 1024 are privileged: use another one".into());
    }
    if reserved.contains(&port) {
        return Err(format!(
            "port {port} is already used by the panel or the HTTP/HTTPS hosts"
        ));
    }
    Ok(())
}

/// Networks (address or CIDR) for the layer 4 access rules. `/0` would switch the rule off.
fn clean_networks(field: &str, raw: &[String]) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for entry in raw {
        let text = entry.trim();
        if text.is_empty() {
            continue;
        }
        let parsed: Result<String, String> = if let Some((addr, bits)) = text.split_once('/') {
            match addr.parse::<std::net::IpAddr>() {
                Ok(ip) => {
                    let max = if ip.is_ipv4() { 32 } else { 128 };
                    bits.parse::<u8>()
                        .ok()
                        .filter(|bits| *bits > 0 && *bits <= max)
                        .map(|bits| format!("{addr}/{bits}"))
                        .ok_or_else(|| format!("{field}: \"{text}\" is not a valid network"))
                }
                Err(_) => Err(format!("{field}: \"{text}\" is not a valid network")),
            }
        } else if text.parse::<std::net::IpAddr>().is_ok() {
            Ok(text.to_string())
        } else {
            Err(format!("{field}: \"{text}\" is not an IP address"))
        };
        let value = parsed?;
        if !out.contains(&value) {
            out.push(value);
        }
    }
    Ok(out)
}

/// `host:port`, IPv6 in brackets and no spaces.
fn clean_targets(raw: &[String]) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for entry in raw {
        let text = entry.trim();
        if text.is_empty() {
            continue;
        }
        if !valid_target(text) {
            return Err(format!("{text} is not host:port"));
        }
        if !out.contains(&text.to_string()) {
            out.push(text.to_string());
        }
    }
    Ok(out)
}

fn valid_target(text: &str) -> bool {
    if text.starts_with("unix:") {
        return text.len() > 5;
    }
    if text
        .chars()
        .any(|c| c.is_whitespace() || "{};\\\"'".contains(c))
    {
        return false;
    }
    // IPv6: [::1]:5432
    let (host, port) = if let Some(rest) = text.strip_prefix('[') {
        let Some((addr, tail)) = rest.split_once(']') else {
            return false;
        };
        if addr.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        match tail.strip_prefix(':') {
            Some(port) => (addr, port),
            None => return false,
        }
    } else {
        match text.rsplit_once(':') {
            Some((host, port)) => (host, port),
            None => return false,
        }
    };
    !host.is_empty()
        && !port.is_empty()
        && port.parse::<u16>().map(|value| value > 0).unwrap_or(false)
}

/// Stable id derived from the name.
fn unique_id(streams: &[StreamProxy], name: &str) -> String {
    let base: String = name
        .trim()
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let base = base.trim_matches('-').to_string();
    let base = if base.is_empty() {
        "stream".to_string()
    } else {
        base
    };
    let taken = |candidate: &str| streams.iter().any(|item| item.id == candidate);
    if !taken(&base) {
        return base;
    }
    for n in 2.. {
        let candidate = format!("{base}-{n}");
        if !taken(&candidate) {
            return candidate;
        }
    }
    unreachable!()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proxy(port: u16, targets: &[&str]) -> StreamProxy {
        StreamProxy {
            id: String::new(),
            name: format!("p{port}"),
            listen_port: port,
            protocol: StreamProtocol::Tcp,
            targets: targets.iter().map(|t| t.to_string()).collect(),
            balance: StreamBalance::RoundRobin,
            proxy_protocol: false,
            allow: vec![],
            deny: vec![],
            limit_conn: 0,
            countries: vec![],
            enabled: true,
            created_at_ms: 0,
        }
    }

    #[test]
    fn stores_and_reloads_the_proxies() {
        let dir = tempfile::tempdir().unwrap();
        let store = StreamStore::load(&dir.path().join("streams.json"));
        let saved = store
            .upsert(proxy(5432, &["10.0.0.5:5432"]), &[8090, 3080, 8091, 8443])
            .expect("saved");
        assert_eq!(saved.id, "p5432");
        assert_eq!(store.enabled().len(), 1);

        let reloaded = StreamStore::load(&dir.path().join("streams.json"));
        assert_eq!(reloaded.list().len(), 1);
        assert_eq!(reloaded.list()[0].targets, vec!["10.0.0.5:5432"]);
    }

    #[test]
    fn the_port_cannot_be_privileged_or_clash_with_the_panel() {
        let dir = tempfile::tempdir().unwrap();
        let store = StreamStore::load(&dir.path().join("streams.json"));
        assert!(store.upsert(proxy(80, &["10.0.0.5:80"]), &[]).is_err());
        assert!(
            store
                .upsert(proxy(8090, &["10.0.0.5:80"]), &[8090])
                .is_err()
        );
        // The same port in TCP and UDP coexist: they are different spaces.
        store.upsert(proxy(5353, &["10.0.0.5:53"]), &[]).unwrap();
        let mut udp = proxy(5353, &["10.0.0.5:53"]);
        udp.protocol = StreamProtocol::Udp;
        store.upsert(udp, &[]).unwrap();
        assert_eq!(store.list().len(), 2);
    }

    #[test]
    fn targets_are_validated() {
        assert!(valid_target("10.0.0.5:5432"));
        assert!(valid_target("[::1]:5432"));
        assert!(valid_target("db.local:5432"));
        assert!(valid_target("unix:/run/x.sock"));
        assert!(!valid_target("10.0.0.5"));
        assert!(!valid_target("10.0.0.5:"));
        assert!(!valid_target("10.0.0.5:0"));
        assert!(!valid_target("10.0.0.5:5432; return 200"));
        assert!(!valid_target("[zzzz]:1"));
    }

    #[test]
    fn layer4_rules_are_validated_and_normalised() {
        let dir = tempfile::tempdir().unwrap();
        let store = StreamStore::load(&dir.path().join("streams.json"));
        let mut item = proxy(2222, &["10.0.0.5:22"]);
        item.allow = vec!["10.0.0.0/8".into(), "192.168.1.0/24".into()];
        item.deny = vec!["10.0.0.9".into()];
        item.limit_conn = 4;
        item.countries = vec![crate::hosts::CountryPolicy {
            mode: crate::hosts::CountryMode::Block,
            list: vec![" ru ".into()],
            action: crate::hosts::CountryAction::Block,
        }];
        let saved = store.upsert(item, &[]).expect("saved");
        assert_eq!(saved.allow, vec!["10.0.0.0/8", "192.168.1.0/24"]);
        assert_eq!(saved.countries[0].list, vec!["RU"]);

        let mut bad = proxy(2223, &["10.0.0.5:22"]);
        bad.deny = vec!["0.0.0.0/0".into()];
        assert!(store.upsert(bad.clone(), &[]).is_err());
        bad.deny = vec!["not-a-network".into()];
        assert!(store.upsert(bad.clone(), &[]).is_err());
        bad.deny = vec![];
        bad.limit_conn = 200_000;
        assert!(store.upsert(bad, &[]).is_err());
    }

    #[test]
    fn deleting_removes_the_proxy() {
        let dir = tempfile::tempdir().unwrap();
        let store = StreamStore::load(&dir.path().join("streams.json"));
        let saved = store.upsert(proxy(2222, &["10.0.0.5:22"]), &[]).unwrap();
        assert!(store.delete(&saved.id).unwrap());
        assert!(!store.delete(&saved.id).unwrap());
        assert!(store.list().is_empty());
    }
}
