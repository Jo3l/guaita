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

    /// The token itself, for the generated script only: the panel never sends it anywhere else.
    pub fn token(&self) -> Option<String> {
        let state = self.state.lock().ok()?;
        (!state.token.is_empty()).then(|| state.token.clone())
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
    /// A RouterOS script (`/import` it after `/tool fetch`): `/ip firewall address-list` entries with
    /// the ban's own expiry, and the list cleared first so a lifted ban disappears on the next pull.
    RouterOs,
}

impl Format {
    pub fn parse(raw: Option<&str>) -> Result<Self, String> {
        match raw.unwrap_or("text").trim().to_ascii_lowercase().as_str() {
            "text" | "plain" | "list" => Ok(Self::Text),
            "ipset" => Ok(Self::Ipset),
            "nft" | "nftables" => Ok(Self::Nft),
            "json" => Ok(Self::Json),
            "routeros" | "rsc" | "ros" => Ok(Self::RouterOs),
            other => Err(format!(
                "unknown format '{other}': text, ipset, nft, json or routeros"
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

/// The two files the panel hands out. Both embed the base URL and the token, so they are a
/// credential: they are generated on demand and never written to `/data`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Script {
    RouterOs,
    Shell,
}

impl Script {
    pub fn parse(raw: Option<&str>) -> Result<Self, String> {
        match raw
            .unwrap_or("routeros")
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "routeros" | "rsc" | "ros" => Ok(Self::RouterOs),
            "shell" | "sh" | "linux" | "unix" => Ok(Self::Shell),
            other => Err(format!("unknown script '{other}': routeros or shell")),
        }
    }

    pub fn filename(&self) -> &'static str {
        match self {
            Self::RouterOs => "guaita-routeros.rsc",
            Self::Shell => "guaita-feed.sh",
        }
    }
}

/// The base is pasted into a quoted URL inside a script the other device executes: whitespace and
/// quotes would end the string, so they are refused instead of escaped.
fn safe_base(raw: &str) -> Result<String, String> {
    let base = raw.trim().trim_end_matches('/');
    if !(base.starts_with("http://") || base.starts_with("https://")) {
        return Err("the address must start with http:// or https://".to_string());
    }
    if base
        .chars()
        .any(|c| c.is_whitespace() || "'\"`\\".contains(c))
    {
        return Err("the address cannot contain spaces, quotes or backslashes".to_string());
    }
    Ok(base.to_string())
}

/// The file in the requested shape. `base` is the origin the other device reaches the panel on,
/// `token` the feed credential: both go inside verbatim, so both are validated here.
pub fn script(kind: Script, base: &str, token: &str, set: &str) -> Result<String, String> {
    if token.trim().is_empty() {
        return Err("issue a feed token first".to_string());
    }
    let base = safe_base(base)?;
    let url = format!("{base}/admin/api/bans/feed?token={token}");
    let https = base.starts_with("https://");
    let fetch_mode = if https {
        " mode=https check-certificate=no"
    } else {
        ""
    };
    Ok(match kind {
        Script::RouterOs => format!(
            "# Guaita ban feed for RouterOS — this file carries a credential, revoke it in the panel\n\
# Run it once by hand, then let the scheduler keep it current.\n\
/tool fetch url=\"{url}&format=routeros&set={set}\" dst-path=guaita.rsc{fetch_mode}\n\
/import file-name=guaita.rsc\n\
/system scheduler remove [find name=guaita-feed]\n\
/system scheduler add name=guaita-feed interval=1m policy=read,write,test on-event=\"/tool fetch url=\\\"{url}&format=routeros&set={set}\\\" dst-path=guaita.rsc{fetch_mode}; /import file-name=guaita.rsc\"\n"
        ),
        Script::Shell => format!(
            "#!/bin/sh\n\
# Guaita ban feed — cron: * * * * * {path}\n\
# This file carries a credential, revoke it in the panel.\n\
set -eu\n\
curl -fsS --max-time 15 -H 'Accept: text/plain' '{url}&format=nft' | nft -f -\n",
            path = "/usr/local/bin/guaita-feed.sh"
        ),
    })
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

/// `remove` with an empty `find` aborts a RouterOS import, and an aborted import leaves the previous
/// list in place: the clear is therefore guarded instead of unconditional.
fn guarded_clear(family: &str, set: &str) -> String {
    format!(
        ":if ([:len [/{family} firewall address-list find list={set}]] > 0) do={{ /{family} firewall address-list remove [/{family} firewall address-list find list={set}] }}\n"
    )
}

/// RouterOS time syntax: `9m57s`, or plain seconds when it does not reach a minute.
fn ros_time(seconds: i64) -> String {
    let seconds = seconds.max(1);
    let (minutes, rest) = (seconds / 60, seconds % 60);
    match (minutes, rest) {
        (0, rest) => format!("{rest}s"),
        (minutes, 0) => format!("{minutes}m"),
        (minutes, rest) => format!("{minutes}m{rest}s"),
    }
}

/// One line, no quotes, no backslashes, no control characters, short. The file is executed by the
/// router, and a rule name is written by whoever made the rule.
fn rsc_comment(rule_name: &str, reason: &str, manual: bool) -> String {
    let source = if manual {
        format!("manual: {reason}")
    } else if rule_name.trim().is_empty() {
        reason.to_string()
    } else {
        rule_name.to_string()
    };
    let flattened: String = source
        .chars()
        .map(|c| {
            if c == '"' || c == '\\' || c.is_control() {
                ' '
            } else {
                c
            }
        })
        .collect();
    let collapsed = flattened.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed
        .chars()
        .take(48)
        .collect::<String>()
        .trim()
        .to_string()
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
                "add set inet guaita_bans {set} {{ type ipv4_addr; flags interval, timeout; }}\n"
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
                    "add set inet guaita_bans {} {{ type ipv6_addr; flags interval, timeout; }}\n",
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
        Format::RouterOs => {
            // The router imports this file, so anything that came from a rule name is a way to
            // inject commands: the comment is flattened to one line of plain text.
            let mut out = String::with_capacity(rows.len() * 90);
            let count = rows.len();
            out.push_str(&format!(
                "# guaita ban feed — {count} address{} — /tool fetch, then /import this file\n",
                if count == 1 { "" } else { "es" }
            ));
            out.push_str(&guarded_clear("ip", set));
            let has_v6 = rows.iter().any(|(ip, _)| ip.contains(':'));
            if has_v6 {
                out.push_str(&guarded_clear("ipv6", set));
            }
            let mut seen: Vec<&str> = Vec::new();
            let mut sorted: Vec<&Ban> = bans.iter().collect();
            sorted.sort_by(|a, b| a.ip.cmp(&b.ip));
            for ban in sorted {
                if seen.contains(&ban.ip.as_str()) || seconds_left(ban, now_ms) <= 0 {
                    continue;
                }
                seen.push(&ban.ip);
                let menu = if ban.ip.contains(':') { "/ipv6" } else { "/ip" };
                out.push_str(&format!(
                    "{menu} firewall address-list add list={set} address={} timeout={} comment=\"guaita: {}\"\n",
                    ban.ip,
                    ros_time(seconds_left(ban, now_ms)),
                    rsc_comment(&ban.rule_name, &ban.reason, ban.manual)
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

    /// The instant the RouterOS tests render at, so the timeouts are exact.
    const NOW: u64 = 600_000;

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
        assert!(nft.contains(
            "add set inet guaita_bans bans { type ipv4_addr; flags interval, timeout; }"
        ));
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
    fn the_routeros_script_is_a_clear_and_a_set_of_timed_entries() {
        let bans = vec![
            ban("203.0.113.5", NOW + 3_000_000),
            ban("2001:db8::1", NOW + 65_000),
        ];
        let text = render(&bans, Format::RouterOs, "guaita", NOW);

        assert!(
            text.starts_with("# guaita ban feed — 2 addresses"),
            "{text}"
        );
        assert!(
            text.contains(
                "/ip firewall address-list remove [/ip firewall address-list find list=guaita]"
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "/ipv6 firewall address-list remove [/ipv6 firewall address-list find list=guaita]"
            ),
            "v6 entries need the other menu, so it has to be cleared too: {text}"
        );
        assert!(
            text.contains(
                "/ip firewall address-list add list=guaita address=203.0.113.5 timeout=50m comment=\"guaita: Login brute force\""
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "/ipv6 firewall address-list add list=guaita address=2001:db8::1 timeout=1m5s"
            ),
            "under a minute is plain seconds: {text}"
        );
    }

    #[test]
    fn a_v4_only_feed_does_not_touch_the_ipv6_menu() {
        let text = render(
            &[ban("203.0.113.5", NOW + 600_000)],
            Format::RouterOs,
            "guaita",
            NOW,
        );
        assert!(text.contains("/ip firewall address-list add"), "{text}");
        assert!(
            !text.contains("/ipv6"),
            "nothing to clear or add there: {text}"
        );
    }

    #[test]
    fn a_rule_name_cannot_smuggle_commands_into_the_script() {
        let mut hostile = ban("203.0.113.9", NOW + 300_000);
        hostile.rule_name = "x\"} ; /system reboot ; #\n/system reset-configuration".to_string();
        let text = render(&[hostile], Format::RouterOs, "guaita", NOW);
        let body: Vec<&str> = text
            .lines()
            .filter(|line| line.contains("address-list add"))
            .collect();
        assert_eq!(body.len(), 1);
        assert_eq!(
            body[0].matches('"').count(),
            2,
            "one quoted comment: {}",
            body[0]
        );
        assert!(
            !text.contains("reset-configuration"),
            "the payload is truncated: {text}"
        );
        assert!(!text.contains("\n/system"), "no new line survives: {text}");
    }

    #[test]
    fn an_empty_feed_clears_the_list_instead_of_leaving_it_stale() {
        let text = render(&[], Format::RouterOs, "guaita", NOW);
        assert!(
            text.contains("remove [/ip firewall address-list find list=guaita]"),
            "{text}"
        );
        assert!(!text.contains("address-list add"), "nothing to add: {text}");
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
    fn the_routeros_script_carries_the_address_the_token_and_a_scheduler() {
        let text = script(
            Script::RouterOs,
            "https://guaita.example/",
            "gft_abc123",
            "guaita_banned",
        )
        .expect("script");

        assert!(text.contains("carries a credential"), "{text}");
        assert!(
            text.contains(
                "/tool fetch url=\"https://guaita.example/admin/api/bans/feed?token=gft_abc123&format=routeros&set=guaita_banned\""
            ),
            "the token and the format travel with the file: {text}"
        );
        assert!(
            text.contains("dst-path=guaita.rsc mode=https check-certificate=no"),
            "{text}"
        );
        assert!(text.contains("/import file-name=guaita.rsc"), "{text}");
        assert!(
            text.contains("/system scheduler remove [find name=guaita-feed]"),
            "re-running it is safe"
        );
        assert!(text.contains("interval=1m"), "{text}");
        assert!(
            text.contains("policy=read,write,test"),
            "the scheduler needs to write the list"
        );
    }

    #[test]
    fn a_plain_http_panel_gets_no_tls_options() {
        let text =
            script(Script::RouterOs, "http://172.17.0.9:8090", "gft_x", "bans").expect("script");
        assert!(!text.contains("mode=https"), "{text}");
        assert!(!text.contains("check-certificate"), "{text}");
    }

    #[test]
    fn the_shell_script_feeds_nft_and_nothing_else() {
        let text =
            script(Script::Shell, "https://guaita.example", "gft_x", "bans").expect("script");
        assert!(text.starts_with("#!/bin/sh"), "{text}");
        assert!(text.contains("curl -fsS"), "{text}");
        assert!(text.contains("format=nft' | nft -f -"), "{text}");
        assert!(text.contains("token=gft_x"), "{text}");
    }

    #[test]
    fn a_base_that_would_break_out_of_the_quotes_is_refused() {
        for bad in [
            "guaita.example",                           // no scheme
            "https://guaita.example\"; /system reboot", // ends the string
            "https://guaita.example/a b",               // whitespace
            "https://guaita.example/`id`",              // command substitution
        ] {
            assert!(
                script(Script::RouterOs, bad, "gft_x", "bans").is_err(),
                "{bad}"
            );
        }
        assert!(
            script(Script::RouterOs, "https://ok.example", "", "bans").is_err(),
            "no token"
        );
        assert!(Script::parse(Some("pf")).is_err());
        assert_eq!(Script::parse(None).expect("default"), Script::RouterOs);
    }

    #[test]
    fn an_unknown_format_says_what_is_accepted() {
        let err = Format::parse(Some("yaml")).expect_err("unknown");
        assert!(err.contains("text, ipset, nft, json or routeros"), "{err}");
        assert_eq!(Format::parse(None).expect("default"), Format::Text);
        assert_eq!(Format::parse(Some("NFT")).expect("case"), Format::Nft);
    }
}
