// SPDX-License-Identifier: GPL-3.0-only
//! Ban feed: the addresses blocked right now, in the formats other firewalls consume.
//!
//! A router cannot log in, so the feed carries its own read-only credential (a token, in
//! `Authorization: Bearer` or `?token=`) that opens this path and nothing else. What it publishes is
//! the current list, with the expiry of every entry: a consumer can poll the plain list (the format
//! of Spamhaus DROP, AbuseIPDB and friends) or take the `timeout` each format carries, so the
//! blocking device expires the entry by itself.
//!
//! Formats: `text` (one address per line), `ipset` (`ipset restore`), `nft` (`nft -f`) and `json`.

use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::rules::Ban;

/// `gft_` plus 48 hex characters: recognisable in a log and long enough not to be guessed.
const PREFIX: &str = "gft_";
const RANDOM_BYTES: usize = 24;
/// Set name when the caller does not pick one.
pub const DEFAULT_SET: &str = "guaita_banned";
/// The v6 entries go to this same name plus `6`: an ipset, or an nft set, holds one family only.
pub const V6_SUFFIX: &str = "6";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Stored {
    #[serde(default)]
    token: String,
    #[serde(default)]
    created_at_ms: u64,
}

/// The token side of the feed. The list itself lives in the rules engine.
pub struct FeedStore {
    path: PathBuf,
    state: Mutex<Stored>,
}

impl FeedStore {
    pub fn load(path: &Path) -> Self {
        let state = fs::read(path)
            .ok()
            .and_then(|raw| serde_json::from_slice(&raw).ok())
            .unwrap_or_default();
        Self {
            path: path.to_path_buf(),
            state: Mutex::new(state),
        }
    }

    pub fn configured(&self) -> bool {
        self.state
            .lock()
            .map(|state| !state.token.is_empty())
            .unwrap_or(false)
    }

    /// Last characters of the token: enough to tell two of them apart in the panel.
    pub fn hint(&self) -> String {
        let Ok(state) = self.state.lock() else {
            return String::new();
        };
        let token = state.token.as_str();
        let tail: String = token.chars().rev().take(4).collect();
        tail.chars().rev().collect()
    }

    /// The token is only ever returned by the call that creates it, as with the tunnel's.
    pub fn issue(&self) -> Result<String, String> {
        let mut bytes = [0u8; RANDOM_BYTES];
        getrandom::fill(&mut bytes).map_err(|e| format!("no entropy: {e}"))?;
        let token = format!("{PREFIX}{}", hex(&bytes));
        self.persist(Stored {
            token: token.clone(),
            created_at_ms: now_ms(),
        })?;
        Ok(token)
    }

    pub fn revoke(&self) -> Result<(), String> {
        self.persist(Stored::default())
    }

    /// Constant-time: a token comparison must not leak how much of it was right.
    pub fn authorized(&self, provided: &str) -> bool {
        let Ok(state) = self.state.lock() else {
            return false;
        };
        let expected = state.token.as_bytes();
        let given = provided.as_bytes();
        !expected.is_empty() && expected.len() == given.len() && bool::from(expected.ct_eq(given))
    }

    fn persist(&self, stored: Stored) -> Result<(), String> {
        let raw = serde_json::to_vec_pretty(&stored).map_err(|e| e.to_string())?;
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let tmp = self.path.with_extension("json.tmp");
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| e.to_string())?;
        file.write_all(&raw).map_err(|e| e.to_string())?;
        drop(file);
        fs::rename(&tmp, &self.path).map_err(|e| e.to_string())?;
        fs::set_permissions(&self.path, fs::Permissions::from_mode(0o600)).ok();
        if let Ok(mut state) = self.state.lock() {
            *state = stored;
        }
        Ok(())
    }
}

/// The shape of the list, picked by the consumer: `?format=`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Text,
    Ipset,
    Nft,
    Json,
}

impl Format {
    pub fn parse(raw: Option<&str>) -> Result<Self, String> {
        match raw.unwrap_or("text").trim().to_ascii_lowercase().as_str() {
            "text" | "plain" | "list" => Ok(Self::Text),
            "ipset" => Ok(Self::Ipset),
            "nft" | "nftables" => Ok(Self::Nft),
            "json" => Ok(Self::Json),
            other => Err(format!(
                "unknown format '{other}': text, ipset, nft or json"
            )),
        }
    }

    pub fn content_type(&self) -> &'static str {
        match self {
            Self::Json => "application/json",
            _ => "text/plain; charset=utf-8",
        }
    }
}

/// A set name that nft and ipset accept: letters, digits and `_`, starting with a letter or `_`.
pub fn set_name(raw: Option<&str>) -> String {
    let candidate: String = raw
        .unwrap_or(DEFAULT_SET)
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .take(30)
        .collect();
    match candidate.chars().next() {
        Some(first) if first.is_ascii_alphabetic() || first == '_' => candidate,
        _ => DEFAULT_SET.to_string(),
    }
}

/// `W/`-less strong-ish validator: the same bans for the same second give the same tag, so a router
/// polling every minute gets a 304 unless something changed.
pub fn etag(bans: &[Ban]) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for ban in bans {
        for byte in ban
            .ip
            .as_bytes()
            .iter()
            .chain(ban.until_ms.to_le_bytes().iter())
        {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x100_0000_01b3);
        }
    }
    format!("\"{hash:016x}\"")
}

/// The list in the requested shape. Times are relative to `now_ms`, so a consumer never needs to
/// trust the clock it was generated with.
pub fn render(bans: &[Ban], format: Format, set: &str, now_ms: u64) -> String {
    let mut rows: Vec<(&str, i64)> = bans
        .iter()
        .map(|ban| (ban.ip.as_str(), seconds_left(ban, now_ms)))
        .collect();
    rows.sort_by(|a, b| a.0.cmp(b.0));
    rows.dedup_by(|a, b| a.0 == b.0);

    match format {
        Format::Text => {
            let mut out = String::with_capacity(rows.len() * 17);
            for (ip, _) in &rows {
                out.push_str(ip);
                out.push('\n');
            }
            out
        }
        Format::Ipset => {
            let mut out = String::with_capacity(rows.len() * 48);
            for (ip, ttl) in &rows {
                let target = if ip.contains(':') {
                    v6(set)
                } else {
                    set.to_string()
                };
                out.push_str(&format!("add {target} {ip} timeout {ttl}\n"));
            }
            out
        }
        Format::Nft => {
            let v4: Vec<&(&str, i64)> = rows.iter().filter(|(ip, _)| !ip.contains(':')).collect();
            let v6rows: Vec<&(&str, i64)> =
                rows.iter().filter(|(ip, _)| ip.contains(':')).collect();
            let mut out = String::new();
            out.push_str("# guaita ban feed — pipe into `nft -f -`\n");
            out.push_str("add table inet guaita_bans\n");
            out.push_str(&format!(
                "add set inet guaita_bans {set} {{ type ipv4_addr; flags timeout; }}\n"
            ));
            out.push_str(&format!("flush set inet guaita_bans {set}\n"));
            if !v4.is_empty() {
                out.push_str(&format!(
                    "add element inet guaita_bans {set} {{ {} }}\n",
                    elements(&v4)
                ));
            }
            if !v6rows.is_empty() {
                out.push_str(&format!(
                    "add set inet guaita_bans {} {{ type ipv6_addr; flags timeout; }}\n",
                    v6(set)
                ));
                out.push_str(&format!("flush set inet guaita_bans {}\n", v6(set)));
                out.push_str(&format!(
                    "add element inet guaita_bans {} {{ {} }}\n",
                    v6(set),
                    elements(&v6rows)
                ));
            }
            out
        }
        Format::Json => {
            let list: Vec<serde_json::Value> = bans
                .iter()
                .map(|ban| {
                    serde_json::json!({
                        "ip": ban.ip,
                        "reason": ban.reason,
                        "rule": ban.rule_id,
                        "rule_name": ban.rule_name,
                        "host": ban.host_id,
                        "manual": ban.manual,
                        "strikes": ban.strikes,
                        "until_ms": ban.until_ms,
                        "seconds_left": seconds_left(ban, now_ms),
                    })
                })
                .collect();
            serde_json::json!({
                "count": list.len(),
                "now_ms": now_ms,
                "bans": list,
            })
            .to_string()
        }
    }
}

fn elements(rows: &[&(&str, i64)]) -> String {
    rows.iter()
        .map(|(ip, ttl)| format!("{ip} timeout {ttl}s"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn v6(set: &str) -> String {
    format!("{set}{V6_SUFFIX}")
}

fn seconds_left(ban: &Ban, now_ms: u64) -> i64 {
    // A ban whose time ran out between the snapshot and the render is already gone for the consumer.
    (ban.until_ms.saturating_sub(now_ms) / 1000).max(1) as i64
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ban(ip: &str, until_ms: u64) -> Ban {
        Ban {
            ip: ip.to_string(),
            host_id: "web".to_string(),
            rule_id: "login-bruteforce".to_string(),
            rule_name: "Login brute force".to_string(),
            reason: "3 failures in 30 minutes".to_string(),
            manual: false,
            created_at_ms: 0,
            until_ms,
            strikes: 2,
            evidence: Vec::new(),
        }
    }

    #[test]
    fn a_new_token_is_recognisable_and_only_the_lexicon_matches_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = FeedStore::load(&dir.path().join("feed.json"));
        assert!(!store.configured());
        assert!(!store.authorized(""));

        let token = store.issue().expect("issue");
        assert!(token.starts_with(PREFIX));
        assert_eq!(token.len(), PREFIX.len() + RANDOM_BYTES * 2);
        assert!(store.configured());
        assert!(store.authorized(&token));
        assert!(!store.authorized(&token[..token.len() - 1]));
        assert!(!store.authorized("gft_0000"));
        // The hint is the tail, never the whole thing.
        assert_eq!(store.hint(), &token[token.len() - 4..]);

        // Reloaded from disk: the same token keeps working, mode 0600.
        let again = FeedStore::load(&dir.path().join("feed.json"));
        assert!(again.authorized(&token));
        let mode = fs::metadata(dir.path().join("feed.json"))
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);

        store.revoke().expect("revoke");
        assert!(!store.configured());
        assert!(!store.authorized(&token));
    }

    #[test]
    fn the_plain_list_is_one_address_per_line() {
        let bans = vec![ban("203.0.113.9", 3_600_000), ban("203.0.113.5", 1_800_000)];
        let out = render(&bans, Format::Text, DEFAULT_SET, 0);
        assert_eq!(out, "203.0.113.5\n203.0.113.9\n");
    }

    #[test]
    fn every_format_carries_the_expiry_the_consumer_needs() {
        let bans = vec![ban("203.0.113.5", 3_600_000)];
        let ipset = render(&bans, Format::Ipset, DEFAULT_SET, 600_000);
        assert_eq!(ipset, "add guaita_banned 203.0.113.5 timeout 3000\n");

        let nft = render(&bans, Format::Nft, "bans", 600_000);
        assert!(nft.contains("add set inet guaita_bans bans { type ipv4_addr; flags timeout; }"));
        assert!(nft.contains("flush set inet guaita_bans bans"));
        assert!(nft.contains("add element inet guaita_bans bans { 203.0.113.5 timeout 3000s }"));

        let json = render(&bans, Format::Json, DEFAULT_SET, 600_000);
        let value: serde_json::Value = serde_json::from_str(&json).expect("json");
        assert_eq!(value["count"], 1);
        assert_eq!(value["bans"][0]["ip"], "203.0.113.5");
        assert_eq!(value["bans"][0]["seconds_left"], 3000);
        assert_eq!(value["bans"][0]["rule"], "login-bruteforce");
    }

    #[test]
    fn a_ban_that_ran_out_still_gets_a_second_not_a_negative_timeout() {
        let bans = vec![ban("203.0.113.5", 1_000)];
        let ipset = render(&bans, Format::Ipset, DEFAULT_SET, 10_000);
        assert!(ipset.ends_with("timeout 1\n"), "{ipset}");
    }

    #[test]
    fn v6_goes_to_its_own_set_because_a_set_holds_one_family() {
        let bans = vec![ban("2001:db8::1", 60_000), ban("203.0.113.5", 60_000)];
        let ipset = render(&bans, Format::Ipset, DEFAULT_SET, 0);
        assert!(
            ipset.contains("add guaita_banned6 2001:db8::1 timeout 60"),
            "{ipset}"
        );
        assert!(
            ipset.contains("add guaita_banned 203.0.113.5 timeout 60"),
            "{ipset}"
        );
        let nft = render(&bans, Format::Nft, DEFAULT_SET, 0);
        assert!(nft.contains("type ipv6_addr"), "{nft}");
        assert!(nft.contains("guaita_banned6"), "{nft}");
    }

    #[test]
    fn a_set_name_that_nginx_or_nft_would_refuse_is_replaced() {
        assert_eq!(set_name(Some("my_bans")), "my_bans");
        assert_eq!(set_name(Some("  bad name! ")), "badname");
        assert_eq!(set_name(Some("9lives")), DEFAULT_SET);
        assert_eq!(set_name(None), DEFAULT_SET);
    }

    #[test]
    fn the_validator_only_changes_when_the_list_does() {
        let a = vec![ban("203.0.113.5", 3_600_000)];
        let same = vec![ban("203.0.113.5", 3_600_000)];
        let other = vec![ban("203.0.113.6", 3_600_000)];
        assert_eq!(etag(&a), etag(&same));
        assert_ne!(etag(&a), etag(&other));
        assert!(etag(&a).starts_with('"'));
    }

    #[test]
    fn an_unknown_format_says_what_is_accepted() {
        let err = Format::parse(Some("yaml")).expect_err("unknown");
        assert!(err.contains("text, ipset, nft or json"), "{err}");
        assert_eq!(Format::parse(None).expect("default"), Format::Text);
        assert_eq!(Format::parse(Some("NFT")).expect("case"), Format::Nft);
    }
}
