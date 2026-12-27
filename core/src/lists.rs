// SPDX-License-Identifier: GPL-3.0-only
//! Community lists coming in: the addresses other people already know are bad.
//!
//! Off by default and **dry run by default**, because this is the one place where a stranger's
//! opinion turns into a ban on this server. A source is a URL plus a parser; a refresh reports what
//! it found and what it would do, and only a source switched to *enforce* creates bans. Everything
//! it brings in is tagged `community:<source>`, so it can be lifted as a group and never touches a
//! manual ban.
//!
//! Caps everywhere: 2 MB per response, 10 000 parsed entries, one refresh every six hours, and
//! private addresses are dropped before they can reach a ban.

use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::{Method, Request};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use serde::{Deserialize, Serialize};

use crate::rules::RuleStore;

type HttpsClient = Client<hyper_rustls::HttpsConnector<HttpConnector>, Full<Bytes>>;

const TIMEOUT: Duration = Duration::from_secs(25);
/// A whole scored list (IPsum is ~2.4 MB) has to fit; the entry cap below is what really bounds
/// the work.
const MAX_BYTES: usize = 8 * 1024 * 1024;
const MAX_ENTRIES: usize = 10_000;
/// How often enabled sources refresh, at most.
pub const REFRESH_INTERVAL: Duration = Duration::from_secs(6 * 3600);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// One address per line, `#` or `;` starts a comment.
    Text,
    /// `address<TAB>score` (IPsum): the score is how many lists agree.
    Scored,
    /// AbuseIPDB's blacklist endpoint, JSON, needs a key.
    #[serde(rename = "abuseipdb")]
    AbuseIpdB,
    /// Spamhaus DROP: plain CIDR lines or one JSON object per line with `"cidr"` (or `"ip"`).
    #[serde(rename = "spamhaus")]
    Spamhaus,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Fetch and report, create nothing.
    DryRun,
    /// Fetch and ban.
    Enforce,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Source {
    pub id: String,
    pub name: String,
    pub url: String,
    pub kind: Kind,
    #[serde(default = "default_mode")]
    pub mode: Mode,
    #[serde(default)]
    pub enabled: bool,
    /// How long an imported address stays banned.
    #[serde(default = "default_ttl")]
    pub ttl_hours: u64,
    /// Minimum score: the count for `scored`, the confidence for AbuseIPDB. Ignored for `text`.
    #[serde(default)]
    pub threshold: u32,
    /// AbuseIPDB key; never returned.
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub last: Option<Report>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Report {
    pub at_ms: u64,
    pub found: usize,
    pub parsed: usize,
    pub banned: usize,
    pub skipped_private: usize,
    pub skipped_existing: usize,
    /// A few addresses, so the operator sees what it is about before switching to enforce.
    pub sample: Vec<String>,
    pub error: Option<String>,
}

/// What the panel sees: the key is reduced to whether it is set.
#[derive(Clone, Debug, Serialize)]
pub struct SourceView {
    pub id: String,
    pub name: String,
    pub url: String,
    pub kind: Kind,
    pub mode: Mode,
    pub enabled: bool,
    pub ttl_hours: u64,
    pub threshold: u32,
    pub key_set: bool,
    pub last: Option<Report>,
}

/// A source worth adding without typing a URL. The panel offers these.
#[derive(Clone, Debug, Serialize)]
pub struct Preset {
    pub id: &'static str,
    pub name: &'static str,
    pub url: &'static str,
    pub kind: Kind,
    pub threshold: u32,
    pub note: &'static str,
}

pub const PRESETS: [Preset; 9] = [
    Preset {
        id: "ipsum",
        name: "IPsum",
        url: "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt",
        kind: Kind::Scored,
        threshold: 5,
        note: "addresses seen by at least N public lists (score in the second column)",
    },
    Preset {
        id: "cins",
        name: "CINS Army",
        url: "https://cinsscore.com/list/ci-badguys.txt",
        kind: Kind::Text,
        threshold: 0,
        note: "a plain list of addresses, refreshed by its authors every few hours",
    },
    Preset {
        id: "spamhaus-drop",
        name: "Spamhaus DROP v4",
        url: "https://www.spamhaus.org/drop/drop.txt",
        kind: Kind::Spamhaus,
        threshold: 0,
        note: "networks hijacked or leased by spammers (IPv4 prefixes, many of them /24)",
    },
    Preset {
        id: "spamhaus-drop-v6",
        name: "Spamhaus DROP v6",
        url: "https://www.spamhaus.org/drop/dropv6.txt",
        kind: Kind::Spamhaus,
        threshold: 0,
        note: "the IPv6 side of the same Spamhaus list",
    },
    Preset {
        id: "firehol1",
        name: "FireHOL level 1",
        url: "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
        kind: Kind::Text,
        threshold: 0,
        note: "a curated set of networks (CIDR) that should never reach a server",
    },
    Preset {
        id: "blocklistde",
        name: "blocklist.de",
        url: "https://lists.blocklist.de/lists/all.txt",
        kind: Kind::Text,
        threshold: 0,
        note: "addresses that attacked volunteers' servers in the last days",
    },
    Preset {
        id: "et-compromised",
        name: "Emerging Threats compromised",
        url: "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
        kind: Kind::Text,
        threshold: 0,
        note: "hosts known to be compromised and serving malicious content",
    },
    Preset {
        id: "tor",
        name: "Tor exit nodes",
        url: "https://check.torproject.org/torbulkexitlist",
        kind: Kind::Text,
        threshold: 0,
        note: "the public Tor exit list; blocking it has side effects",
    },
    Preset {
        id: "abuseipdb",
        name: "AbuseIPDB",
        url: "https://api.abuseipdb.com/api/v2/blacklist",
        kind: Kind::AbuseIpdB,
        threshold: 90,
        note: "needs an API key; the threshold is the minimum confidence",
    },
];

pub struct ListsStore {
    path: PathBuf,
    sources: Mutex<Vec<Source>>,
    client: HttpsClient,
}

impl ListsStore {
    pub fn load(path: &Path) -> Self {
        let sources: Vec<Source> = fs::read(path)
            .ok()
            .and_then(|raw| serde_json::from_slice(&raw).ok())
            .unwrap_or_default();
        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_native_roots()
            .expect("system TLS roots")
            .https_or_http()
            .enable_http1()
            .build();
        Self {
            path: path.to_path_buf(),
            sources: Mutex::new(sources),
            client: Client::builder(TokioExecutor::new())
                .pool_idle_timeout(Duration::from_secs(30))
                .build(connector),
        }
    }

    pub fn view(&self) -> Vec<SourceView> {
        self.sources
            .lock()
            .map(|sources| sources.iter().map(view_of).collect())
            .unwrap_or_default()
    }

    pub fn sources(&self) -> Vec<Source> {
        self.sources.lock().map(|s| s.clone()).unwrap_or_default()
    }

    /// Replaces the whole set, as the panel edits it. An empty key keeps the stored one, and a
    /// source whose id already exists keeps its last report.
    pub fn set(&self, incoming: Vec<Source>) -> Result<Vec<SourceView>, String> {
        let previous = self.sources();
        let mut next = Vec::with_capacity(incoming.len());
        for mut source in incoming {
            if source.id.trim().is_empty() {
                source.id = format!("src_{}", now_ms());
            }
            if let Some(old) = previous.iter().find(|old| old.id == source.id) {
                if source.key.is_empty() {
                    source.key = old.key.clone();
                }
                if source.last.is_none() {
                    source.last = old.last.clone();
                }
            }
            validate(&source)?;
            next.push(source);
        }
        self.persist(&next)?;
        Ok(self.view())
    }

    /// Fetches one source, writes the report and, when the source enforces, applies the bans.
    pub async fn refresh(&self, id: &str, rules: &RuleStore) -> Result<Report, String> {
        let source = self
            .sources()
            .into_iter()
            .find(|source| source.id == id)
            .ok_or_else(|| "that source does not exist".to_string())?;

        let mut report = Report {
            at_ms: now_ms(),
            ..Report::default()
        };
        let outcome = self.fetch(&source).await;
        match outcome {
            Ok(body) => {
                let entries = parse(&source, &body);
                report.found = entries.found;
                report.parsed = entries.addresses.len();
                let mut public: Vec<String> = Vec::new();
                for ip in entries.addresses {
                    // Locals, loopback, CGNAT and absurdly wide prefixes never become bans.
                    let Ok(target) = crate::rules::normalize_community_target(&ip) else {
                        report.skipped_private += 1;
                        continue;
                    };
                    if public.contains(&target) {
                        continue;
                    }
                    if report.sample.len() < 8 {
                        report.sample.push(target.clone());
                    }
                    public.push(target);
                }
                if public.is_empty() {
                    let err = if entries.found == 0 {
                        "the list had no entries".to_string()
                    } else {
                        "the list has no usable public addresses".to_string()
                    };
                    report.error = Some(err.clone());
                    self.remember(id, &report);
                    return Err(err);
                }
                if source.mode == Mode::Enforce && source.enabled {
                    // One lock and one write for the whole list: a feed can carry thousands.
                    let ttl = source.ttl_hours.saturating_mul(3600).max(60);
                    let (applied, skipped) = rules.ban_community_batch(
                        &public,
                        ttl,
                        &source.id,
                        &source.name,
                        &entries.reason,
                    );
                    report.banned = applied;
                    report.skipped_existing = skipped;
                }
            }
            Err(err) => {
                report.error = Some(err.clone());
                self.remember(id, &report);
                return Err(err);
            }
        }
        self.remember(id, &report);
        Ok(report)
    }

    /// Refreshes every enabled source, one after another. Errors are kept in each report, not
    /// thrown: one dead feed must not stop the others, and nothing is retried in a loop.
    pub async fn refresh_enabled(&self, rules: &RuleStore) -> usize {
        let ids: Vec<String> = self
            .sources()
            .into_iter()
            .filter(|source| source.enabled)
            .map(|source| source.id)
            .collect();
        let mut done = 0;
        for id in ids {
            if self.refresh(&id, rules).await.is_ok() {
                done += 1;
            }
        }
        done
    }

    fn remember(&self, id: &str, report: &Report) {
        if let Ok(mut sources) = self.sources.lock() {
            if let Some(source) = sources.iter_mut().find(|source| source.id == id) {
                source.last = Some(report.clone());
            }
            let snapshot = sources.clone();
            drop(sources);
            let _ = self.persist(&snapshot);
        }
    }

    async fn fetch(&self, source: &Source) -> Result<String, String> {
        // AbuseIPDB takes the confidence in the query; a URL that already carries it is respected.
        let mut url = source.url.trim().to_string();
        if source.kind == Kind::AbuseIpdB && !url.contains("confidenceMinimum") {
            let separator = if url.contains('?') { '&' } else { '?' };
            url = format!("{url}{separator}confidenceMinimum={}", source.threshold);
        }
        let mut builder = Request::builder()
            .method(Method::GET)
            .uri(&url)
            .header("user-agent", "guaita")
            .header("accept", "text/plain, application/json");
        if source.kind == Kind::AbuseIpdB && !source.key.is_empty() {
            builder = builder.header("key", source.key.trim());
        }
        let request = builder
            .body(Full::new(Bytes::new()))
            .map_err(|e| e.to_string())?;
        let response = tokio::time::timeout(TIMEOUT, self.client.request(request))
            .await
            .map_err(|_| "the source did not answer within 25 s".to_string())?
            .map_err(|e| e.to_string())?;
        let status = response.status();
        if !status.is_success() {
            return Err(format!("the source answered {status}"));
        }
        let body = response
            .into_body()
            .collect()
            .await
            .map_err(|e| e.to_string())?
            .to_bytes();
        if body.len() > MAX_BYTES {
            return Err(format!(
                "the source sent {} KB, more than the {} KB limit",
                body.len() / 1024,
                MAX_BYTES / 1024
            ));
        }
        Ok(String::from_utf8_lossy(&body).to_string())
    }

    fn persist(&self, sources: &[Source]) -> Result<(), String> {
        let raw = serde_json::to_vec_pretty(sources).map_err(|e| e.to_string())?;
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
        if let Ok(mut stored) = self.sources.lock() {
            *stored = sources.to_vec();
        }
        Ok(())
    }
}

struct Parsed {
    found: usize,
    addresses: Vec<String>,
    reason: String,
}

/// Turns a body into addresses. Never trusts it: anything that is not an address is dropped.
fn parse(source: &Source, body: &str) -> Parsed {
    let mut found = 0;
    let mut addresses: Vec<String> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let threshold = source.threshold;

    // Addresses and CIDR prefixes are both accepted; the guards (width, locals, CGNAT) run when
    // the list is refreshed. Anything that is not one of those is dropped here.
    let push =
        |raw: &str, addresses: &mut Vec<String>, seen: &mut std::collections::HashSet<String>| {
            let ip = raw.trim();
            if !valid_entry(ip) || !seen.insert(ip.to_string()) {
                return;
            }
            addresses.push(ip.to_string());
        };

    match source.kind {
        Kind::AbuseIpdB => {
            if let Ok(value) = serde_json::from_str::<serde_json::Value>(body)
                && let Some(rows) = value.get("data").and_then(|data| data.as_array())
            {
                for row in rows {
                    found += 1;
                    let score = row
                        .get("abuseConfidenceScore")
                        .and_then(|score| score.as_u64())
                        .unwrap_or(0) as u32;
                    if score < threshold {
                        continue;
                    }
                    if let Some(ip) = row.get("ipAddress").and_then(|ip| ip.as_str()) {
                        push(ip, &mut addresses, &mut seen);
                    }
                }
            }
        }
        Kind::Scored => {
            for line in body.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                    continue;
                }
                let mut parts = line.split_whitespace();
                let Some(ip) = parts.next() else { continue };
                found += 1;
                let score: u32 = parts
                    .next()
                    .and_then(|score| score.parse().ok())
                    .unwrap_or(0);
                if score < threshold {
                    continue;
                }
                push(ip, &mut addresses, &mut seen);
            }
        }
        Kind::Text => {
            for line in body.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                    continue;
                }
                found += 1;
                let token = line.split([';', '#', ' ', '\t']).next().unwrap_or(line);
                push(token, &mut addresses, &mut seen);
            }
        }
        Kind::Spamhaus => {
            for line in body.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                    continue;
                }
                let candidate = if line.starts_with('{') {
                    match serde_json::from_str::<serde_json::Value>(line) {
                        Ok(value) => value
                            .get("cidr")
                            .or_else(|| value.get("ip"))
                            .and_then(|value| value.as_str())
                            .map(str::to_string),
                        Err(_) => None,
                    }
                } else {
                    Some(
                        line.split([';', '#', ' ', '\t'])
                            .next()
                            .unwrap_or(line)
                            .to_string(),
                    )
                };
                let Some(candidate) = candidate else { continue };
                found += 1;
                push(&candidate, &mut addresses, &mut seen);
            }
        }
    }

    addresses.truncate(MAX_ENTRIES);
    Parsed {
        found,
        addresses,
        reason: format!("community list: {}", source.name),
    }
}

/// An address or a CIDR prefix with a prefix length inside its family's range.
fn valid_entry(raw: &str) -> bool {
    if let Some((addr, bits)) = raw.split_once('/') {
        return match addr.parse::<std::net::IpAddr>() {
            Ok(parsed) => {
                let max = if parsed.is_ipv4() { 32 } else { 128 };
                bits.parse::<u8>().is_ok_and(|bits| bits > 0 && bits <= max)
            }
            Err(_) => false,
        };
    }
    raw.parse::<std::net::IpAddr>().is_ok()
}

fn view_of(source: &Source) -> SourceView {
    SourceView {
        id: source.id.clone(),
        name: source.name.clone(),
        url: source.url.clone(),
        kind: source.kind,
        mode: source.mode,
        enabled: source.enabled,
        ttl_hours: source.ttl_hours,
        threshold: source.threshold,
        key_set: !source.key.is_empty(),
        last: source.last.clone(),
    }
}

fn validate(source: &Source) -> Result<(), String> {
    let url = source.url.trim();
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return Err("the URL must start with http:// or https://".to_string());
    }
    if url.contains(char::is_whitespace) {
        return Err("the URL cannot contain spaces".to_string());
    }
    if source.name.trim().is_empty() {
        return Err("a source needs a name".to_string());
    }
    if source.name.chars().count() > 60 {
        return Err("the name is too long (60 characters at most)".to_string());
    }
    if source.ttl_hours == 0 || source.ttl_hours > 8760 {
        return Err("the ban length must be between 1 and 8760 hours".to_string());
    }
    if source.kind == Kind::AbuseIpdB && source.key.trim().is_empty() {
        return Err("AbuseIPDB needs an API key".to_string());
    }
    Ok(())
}

fn default_mode() -> Mode {
    Mode::DryRun
}

fn default_ttl() -> u64 {
    24
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn source(kind: Kind, threshold: u32) -> Source {
        Source {
            id: "ipsum".to_string(),
            name: "IPsum".to_string(),
            url: "https://example.com/list.txt".to_string(),
            kind,
            mode: Mode::DryRun,
            enabled: false,
            ttl_hours: 24,
            threshold,
            key: String::new(),
            last: None,
        }
    }

    #[test]
    fn a_scored_list_keeps_only_what_is_above_the_threshold() {
        let body = "# IPsum\n203.0.113.5\t7\n203.0.113.6\t2\n198.51.100.7\t5\n";
        let parsed = parse(&source(Kind::Scored, 5), body);
        assert_eq!(parsed.found, 3);
        assert_eq!(parsed.addresses, vec!["203.0.113.5", "198.51.100.7"]);
    }

    #[test]
    fn a_plain_list_keeps_cidrs_and_drops_garbage() {
        let body = "; CINS\n1.2.3.4\n# comment\n198.51.100.0/24\n0.0.0.0/0\nnot-an-ip\n2001:db8::1\n1.2.3.4\n";
        let parsed = parse(&source(Kind::Text, 0), body);
        // Prefixes are kept; /0 is not a usable prefix, the duplicate is dropped and garbage is
        // never an address.
        assert_eq!(
            parsed.addresses,
            vec!["1.2.3.4", "198.51.100.0/24", "2001:db8::1"]
        );
    }

    #[test]
    fn spamhaus_json_lines_and_plain_text_are_both_read() {
        let json =
            "{\"cidr\":\"203.0.113.0/24\",\"sblid\":\"SBL1\"}\n{\"cidr\":\"198.51.100.7\"}\n";
        let parsed = parse(&source(Kind::Spamhaus, 0), json);
        assert_eq!(parsed.found, 2);
        assert_eq!(parsed.addresses, vec!["203.0.113.0/24", "198.51.100.7"]);
        let plain = "; DROP\n198.51.100.0/24 ; SBL1\n";
        let parsed = parse(&source(Kind::Spamhaus, 0), plain);
        assert_eq!(parsed.addresses, vec!["198.51.100.0/24"]);
    }

    #[test]
    fn community_targets_reject_locals_wide_prefixes_and_bad_values() {
        use crate::rules::normalize_community_target;
        assert_eq!(
            normalize_community_target("203.0.113.5").expect("exact"),
            "203.0.113.5"
        );
        assert_eq!(
            normalize_community_target("203.0.113.0/24").expect("prefix"),
            "203.0.113.0/24"
        );
        assert_eq!(
            normalize_community_target("2001:db8:1:2::5").expect("v6"),
            "2001:db8:1:2::/64"
        );
        assert!(normalize_community_target("10.0.0.0/8").is_err());
        assert!(normalize_community_target("192.168.1.0/24").is_err());
        assert!(normalize_community_target("100.64.0.0/10").is_err());
        assert!(normalize_community_target("0.0.0.0/0").is_err());
        assert!(normalize_community_target("1.0.0.0/7").is_err());
        assert!(normalize_community_target("2001:db8::/15").is_err());
        assert!(normalize_community_target("not-an-ip").is_err());
    }

    #[test]
    fn the_abuseipdb_blacklist_is_filtered_by_confidence() {
        let body = r#"{"data":[
            {"ipAddress":"203.0.113.9","abuseConfidenceScore":100},
            {"ipAddress":"203.0.113.10","abuseConfidenceScore":12}
        ]}"#;
        let parsed = parse(&source(Kind::AbuseIpdB, 90), body);
        assert_eq!(parsed.found, 2);
        assert_eq!(parsed.addresses, vec!["203.0.113.9"]);
    }

    #[test]
    fn garbage_from_a_source_is_not_a_ban() {
        let parsed = parse(&source(Kind::Text, 0), "\u{0}\u{1} nothing here <html>");
        assert!(parsed.addresses.is_empty());
    }

    #[test]
    fn a_source_is_validated_before_it_is_saved() {
        let mut bad = source(Kind::Text, 0);
        bad.url = "ftp://example.com/list".to_string();
        assert!(validate(&bad).is_err());
        bad.url = "https://example.com/list".to_string();
        bad.ttl_hours = 0;
        assert!(validate(&bad).is_err());
        bad.ttl_hours = 24;
        bad.kind = Kind::AbuseIpdB;
        assert!(validate(&bad).is_err());
        bad.key = "abc".to_string();
        assert!(validate(&bad).is_ok());
        bad.name = String::new();
        assert!(validate(&bad).is_err());
    }

    #[test]
    fn saving_keeps_the_key_out_of_the_view_and_the_file_private() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("lists.json");
        let store = ListsStore::load(&path);
        let mut abuse = source(Kind::AbuseIpdB, 90);
        abuse.key = "s3cr3t-key".to_string();
        let view = store.set(vec![abuse.clone()]).expect("save");
        assert!(view[0].key_set);
        let json = serde_json::to_string(&view).expect("json");
        assert!(!json.contains("s3cr3t-key"), "{json}");
        // Sending it back without a key keeps the stored one.
        abuse.key = String::new();
        let view = store.set(vec![abuse]).expect("save again");
        assert!(view[0].key_set);
        assert_eq!(store.sources()[0].key, "s3cr3t-key");
        let mode = fs::metadata(&path).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn a_new_source_is_a_dry_run_and_disabled_until_told_otherwise() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = ListsStore::load(&dir.path().join("lists.json"));
        // The defaults of the struct are what the panel omits.
        let bare: Source = serde_json::from_str(
            r#"{"id":"x","name":"n","url":"https://example.com/l.txt","kind":"text"}"#,
        )
        .expect("json");
        assert_eq!(bare.mode, Mode::DryRun);
        assert!(!bare.enabled);
        assert_eq!(bare.ttl_hours, 24);
        store.set(vec![bare]).expect("save");
        assert_eq!(store.view()[0].mode, Mode::DryRun);
    }
}
