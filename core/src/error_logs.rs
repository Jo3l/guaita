// SPDX-License-Identifier: GPL-3.0-only
//! Structured nginx error log: recent lines in a bounded ring, grouped into problems by a
//! masked message signature.
//!
//! Variable parts of each line are masked before grouping, so messages that differ only in
//! addresses, numbers or URLs land in the same problem. Guaita keeps no database: the last
//! lines live in memory (and are seeded from the tail of `nginx-error.log` on boot), so the raw
//! file stays the archive.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{Read, Seek, SeekFrom};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use regex::Regex;
use serde::Serialize;

use crate::muted::MutedStore;
use crate::stats::NamedCount;

/// Lines kept in memory; the page views the newest first and the file is never rewritten.
const MAX_ENTRIES: usize = 2000;
/// How much of the file is read per tick, so a burst does not block the core.
const MAX_READ: u64 = 1024 * 1024;
/// How much of the tail is loaded on boot to populate the view after a restart.
const INITIAL_TAIL: u64 = 1024 * 1024;
const MESSAGE_CHARS: usize = 1024;
const RAW_CHARS: usize = 2048;
const SIGNATURE_CHARS: usize = 512;

#[derive(Debug, Clone, Serialize)]
pub struct ErrorEntry {
    pub id: u64,
    /// Epoch seconds in the process time zone (nginx writes local time without an offset).
    pub ts: i64,
    pub level: String,
    pub message: String,
    pub signature: String,
    pub client_ip: Option<String>,
    pub server_name: Option<String>,
    pub method: Option<String>,
    pub url: Option<String>,
    pub http_version: Option<String>,
    pub upstream: Option<String>,
    pub host: Option<String>,
    pub referrer: Option<String>,
    pub connection: Option<u64>,
    pub raw: String,
}

#[derive(Debug, Clone, Default)]
pub struct ErrorFilter {
    pub level: Option<String>,
    pub host: Option<String>,
    pub client_ip: Option<String>,
    pub search: Option<String>,
    pub signature: Option<String>,
    pub include_muted: bool,
}

#[derive(Debug, Serialize)]
pub struct ErrorLines {
    pub entries: Vec<ErrorEntry>,
    pub total: usize,
    pub page: usize,
    pub page_size: usize,
    pub levels: Vec<NamedCount>,
    pub hosts: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct ErrorProblem {
    /// Stable within this installation for the same level and signature.
    pub key: String,
    pub level: String,
    pub signature: String,
    pub count: u64,
    pub first_ts: i64,
    pub last_ts: i64,
    pub hosts: Vec<NamedCount>,
    pub clients: Vec<NamedCount>,
    pub unique_clients: u64,
    pub sample: String,
    pub sample_url: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ErrorProblems {
    pub problems: Vec<ErrorProblem>,
    pub total: usize,
    pub page: usize,
    pub page_size: usize,
    pub levels: Vec<NamedCount>,
    pub hosts: Vec<String>,
}

#[derive(Debug, Default)]
struct Inner {
    entries: VecDeque<ErrorEntry>,
    next_id: u64,
}

pub struct ErrorLogStore {
    inner: Mutex<Inner>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Field {
    Client,
    Server,
    Request,
    Subrequest,
    Upstream,
    Host,
    Referrer,
    Context,
}

impl Field {
    fn index(self) -> i32 {
        match self {
            Field::Client => 0,
            Field::Server => 1,
            Field::Request => 2,
            Field::Subrequest => 3,
            Field::Upstream => 4,
            Field::Host => 5,
            Field::Referrer => 6,
            Field::Context => 7,
        }
    }

    fn quoted(self) -> bool {
        matches!(
            self,
            Field::Request | Field::Subrequest | Field::Upstream | Field::Host | Field::Referrer
        )
    }
}

const MARKERS: [(&str, Field); 8] = [
    (", client: ", Field::Client),
    (", server: ", Field::Server),
    (", request: ", Field::Request),
    (", subrequest: ", Field::Subrequest),
    (", upstream: ", Field::Upstream),
    (", host: ", Field::Host),
    (", referrer: ", Field::Referrer),
    (", context: ", Field::Context),
];

#[derive(Debug, Default)]
struct Fields {
    client_ip: Option<String>,
    server_name: Option<String>,
    request: Option<String>,
    upstream: Option<String>,
    host: Option<String>,
    referrer: Option<String>,
}

fn head_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^(\d{4})/(\d{2})/(\d{2}) (\d{2}):(\d{2}):(\d{2}) \[(emerg|alert|crit|error|warn|notice|info|debug)\] (?:\d+)#(?:\d+): (?:\*(\d+) )?(.*)$",
        )
        .expect("valid error log head regex")
    })
}

fn epoch_local(year: i32, month: i32, day: i32, hour: i32, minute: i32, second: i32) -> i64 {
    // SAFETY: `tm` is a valid zeroed libc::tm and mktime reads/writes only that struct.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    tm.tm_year = year - 1900;
    tm.tm_mon = month - 1;
    tm.tm_mday = day;
    tm.tm_hour = hour;
    tm.tm_min = minute;
    tm.tm_sec = second;
    tm.tm_isdst = -1;
    let epoch = unsafe { libc::mktime(&mut tm) };
    if epoch == -1 { 0 } else { epoch as i64 }
}

fn clip_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        text.to_string()
    } else {
        text.chars().take(max_chars).collect()
    }
}

fn clean_text(text: &str) -> String {
    text.replace('\u{0}', "")
}

fn valid_client(value: &str) -> bool {
    value == "unix:" || value.starts_with("unix:") || value.parse::<IpAddr>().is_ok()
}

fn marker_at(text: &str, pos: usize) -> Option<(Field, usize)> {
    let rest = text.get(pos..)?;
    for (marker, field) in MARKERS {
        if rest.starts_with(marker) {
            return Some((field, marker.len()));
        }
    }
    None
}

fn next_marker(text: &str, from: usize) -> Option<usize> {
    let rest = text.get(from..)?;
    MARKERS
        .iter()
        .filter_map(|(marker, _)| rest.find(marker).map(|rel| from + rel))
        .min()
}

fn normalize_host(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    let host = trimmed.to_ascii_lowercase();
    if host.starts_with('[') {
        let end = host.find(']')?;
        return (!host[1..end].is_empty()).then(|| host[1..end].to_string());
    }
    if host.matches(':').count() >= 2 {
        return Some(host);
    }
    let without_port = host.split(':').next().unwrap_or(&host);
    (!without_port.is_empty()).then(|| without_port.to_string())
}

fn split_request(request: &str) -> (Option<String>, Option<String>, Option<String>) {
    let (method, rest) = match request.split_once(' ') {
        Some((method, rest)) => (method, Some(rest)),
        None => (request, None),
    };
    let method = (!method.is_empty()).then(|| method.to_string());
    let Some(rest) = rest else {
        return (method, None, None);
    };
    if let Some((target, protocol)) = rest.rsplit_once(' ')
        && protocol.starts_with("HTTP/")
    {
        return (
            method,
            (!target.is_empty()).then(|| target.to_string()),
            Some(protocol.to_string()),
        );
    }
    (method, (!rest.is_empty()).then(|| rest.to_string()), None)
}

fn set_field(fields: &mut Fields, field: Field, value: Option<&str>) {
    let value = value.map(str::trim).filter(|value| !value.is_empty());
    match field {
        Field::Server => fields.server_name = value.map(str::to_string),
        Field::Request => fields.request = value.map(str::to_string),
        Field::Upstream => fields.upstream = value.map(str::to_string),
        Field::Host => fields.host = value.and_then(normalize_host),
        Field::Referrer => fields.referrer = value.map(str::to_string),
        Field::Client | Field::Subrequest | Field::Context => {}
    }
}

fn walk_fields(text: &str, start: usize) -> Option<Fields> {
    let mut fields = Fields::default();
    let mut pos = start;
    let mut last_index = -1i32;
    let mut context_seen = false;
    let mut any = false;
    while pos < text.len() {
        let (field, marker_len) = marker_at(text, pos)?;
        if field == Field::Context {
            if context_seen {
                return None;
            }
            context_seen = true;
        } else {
            let index = field.index();
            if index <= last_index {
                return None;
            }
            last_index = index;
        }
        let value_start = pos + marker_len;
        if field.quoted() {
            if !text[value_start..].starts_with('"') {
                return None;
            }
            let mut search = value_start + 1;
            let close = loop {
                let rel = text[search..].find('"')?;
                let at = search + rel;
                if at + 1 == text.len() || marker_at(text, at + 1).is_some() {
                    break at;
                }
                search = at + 1;
            };
            let value = &text[value_start + 1..close];
            set_field(&mut fields, field, Some(value));
            pos = close + 1;
        } else {
            let end = next_marker(text, value_start).unwrap_or(text.len());
            let value = &text[value_start..end];
            if field == Field::Client {
                let trimmed = value.trim();
                if !valid_client(trimmed) {
                    return None;
                }
                fields.client_ip = Some(trimmed.split('%').next().unwrap_or(trimmed).to_string());
            } else {
                set_field(&mut fields, field, Some(value));
            }
            pos = end;
        }
        any = true;
    }
    any.then_some(fields)
}

/// Splits the message from the trailing request context nginx appends. The trailing part is
/// returned only when it parses as a complete, ordered sequence of markers.
fn split_trailing(message: &str) -> (&str, Fields) {
    let mut starts: Vec<usize> = Vec::new();
    for (marker, _) in MARKERS {
        let mut from = 0;
        while let Some(rel) = message[from..].find(marker) {
            let at = from + rel;
            starts.push(at);
            from = at + marker.len();
        }
    }
    starts.sort_unstable();
    starts.dedup();
    for start in starts {
        if let Some(fields) = walk_fields(message, start) {
            return (&message[..start], fields);
        }
    }
    (message, Fields::default())
}

// ---------------------------------------------------------------------------------------------
// Signature masking
// ---------------------------------------------------------------------------------------------

const IP_MARK: char = '\u{E000}';
const URL_MARK: char = '\u{E001}';
const UUID_MARK: char = '\u{E002}';
const HEX_MARK: char = '\u{E003}';
const NUMBER_MARK: char = '\u{E004}';
const STRING_MARK: char = '\u{E005}';
const DURATION_MARK: char = '\u{E006}';
const PROTECT_BASE: u32 = 0xE100;
const PROTECT_LAST: u32 = 0xE8FF;

fn is_private_use(ch: char) -> bool {
    (0xE000..=0xF8FF).contains(&(ch as u32))
}

fn is_placeholder(ch: char) -> bool {
    let code = ch as u32;
    (0xE000..=0xE0FF).contains(&code) || (PROTECT_BASE..=PROTECT_LAST).contains(&code)
}

fn regex(cell: &'static OnceLock<Regex>, pattern: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pattern).expect("valid signature regex"))
}

fn named_rule(body: &str) -> Option<String> {
    static OPEN_FAILED: OnceLock<Regex> = OnceLock::new();
    let open_failed = regex(
        &OPEN_FAILED,
        r#"^open\(\) ".*" failed \((\d+): ([A-Za-z '/-]+)\)$"#,
    );
    if let Some(caps) = open_failed.captures(body) {
        return Some(format!(
            "open() \"<path>\" failed ({}: {})",
            &caps[1], &caps[2]
        ));
    }
    static LIMITING: OnceLock<Regex> = OnceLock::new();
    let limiting = regex(
        &LIMITING,
        r#"^limiting requests, excess: [0-9.]+ by zone "([A-Za-z0-9_-]+)"$"#,
    );
    if let Some(caps) = limiting.captures(body) {
        return Some(format!(
            "limiting requests, excess: <n> by zone \"{}\"",
            &caps[1]
        ));
    }
    if body.starts_with("an upstream response is buffered to a temporary file ")
        && body.ends_with(" while reading upstream")
    {
        return Some(
            "an upstream response is buffered to a temporary file <file> while reading upstream"
                .to_string(),
        );
    }
    None
}

fn mask_ips(text: &str, mark: char) -> String {
    static BRACKETED: OnceLock<Regex> = OnceLock::new();
    static RUN: OnceLock<Regex> = OnceLock::new();
    let bracketed = regex(
        &BRACKETED,
        r"\[([0-9A-Fa-f:.]+)(?:%[A-Za-z0-9_.-]+)?\](?::\d+)?",
    );
    let text = bracketed
        .replace_all(text, |caps: &regex::Captures| {
            let valid = caps
                .get(1)
                .and_then(|matched| matched.as_str().parse::<IpAddr>().ok())
                .is_some();
            if valid {
                mark.to_string()
            } else {
                caps.get(0)
                    .map(|matched| matched.as_str().to_string())
                    .unwrap_or_default()
            }
        })
        .into_owned();
    let run = regex(&RUN, r"[0-9A-Fa-f:.]+");
    run.replace_all(&text, |caps: &regex::Captures| {
        let candidate = caps.get(0).map(|matched| matched.as_str()).unwrap_or("");
        if candidate.parse::<IpAddr>().is_ok() {
            return mark.to_string();
        }
        if let Some((head, port)) = candidate.rsplit_once(':')
            && !head.is_empty()
            && port.chars().all(|ch| ch.is_ascii_digit())
            && head.parse::<IpAddr>().is_ok()
        {
            return mark.to_string();
        }
        candidate.to_string()
    })
    .into_owned()
}

fn mask_body(text: &str, protected: &mut Vec<String>) -> String {
    static PROTECTED: OnceLock<Regex> = OnceLock::new();
    static URL: OnceLock<Regex> = OnceLock::new();
    static QUOTED: OnceLock<Regex> = OnceLock::new();
    static UUID: OnceLock<Regex> = OnceLock::new();
    static HEX: OnceLock<Regex> = OnceLock::new();
    static DURATION: OnceLock<Regex> = OnceLock::new();
    static NUMBER: OnceLock<Regex> = OnceLock::new();

    let protected_re = regex(
        &PROTECTED,
        r"\(\d+: [A-Za-z][A-Za-z '/-]*\)|HTTP/\d(?:\.\d)?|TLSv\d(?:\.\d)?|\bHTTP [1-5]\d{2}\b",
    );
    let text = protected_re
        .replace_all(text, |caps: &regex::Captures| {
            let token = caps.get(0).map(|m| m.as_str()).unwrap_or("");
            let code = PROTECT_BASE + protected.len() as u32;
            if code <= PROTECT_LAST {
                protected.push(token.to_string());
                char::from_u32(code)
                    .map(|ch| ch.to_string())
                    .unwrap_or_else(|| token.to_string())
            } else {
                token.to_string()
            }
        })
        .into_owned();
    let url = regex(&URL, r#"[A-Za-z][A-Za-z0-9+.-]*://[^\s"',]*"#);
    let text = url.replace_all(&text, URL_MARK.to_string()).into_owned();
    let text = mask_ips(&text, IP_MARK);

    let quoted = regex(&QUOTED, r#""([^"]*)""#);
    let text = quoted
        .replace_all(&text, |caps: &regex::Captures| {
            let content = caps.get(1).map(|m| m.as_str()).unwrap_or("");
            if !content.is_empty() && content.chars().all(is_placeholder) {
                caps.get(0)
                    .map(|m| m.as_str().to_string())
                    .unwrap_or_default()
            } else if content.is_empty() {
                "\"\"".to_string()
            } else {
                format!("\"{STRING_MARK}\"")
            }
        })
        .into_owned();

    let uuid = regex(
        &UUID,
        r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}",
    );
    let text = uuid.replace_all(&text, UUID_MARK.to_string()).into_owned();
    let hex_re = regex(&HEX, r"0[xX][0-9A-Fa-f]+|\b[0-9A-Fa-f]{8,}\b");
    let text = hex_re.replace_all(&text, HEX_MARK.to_string()).into_owned();
    let duration = regex(&DURATION, r"(?:\d+(?:\.\d+)?(?:ms|us|µs|μs|ns|h|m|s)){2,}");
    let text = duration
        .replace_all(&text, DURATION_MARK.to_string())
        .into_owned();
    let number = regex(&NUMBER, r"\b\d+(?:\.\d+)?");
    number
        .replace_all(&text, NUMBER_MARK.to_string())
        .into_owned()
}

fn restore_placeholders(text: &str, protected: &[String]) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        let code = ch as u32;
        if (PROTECT_BASE..=PROTECT_LAST).contains(&code)
            && let Some(token) = protected.get((code - PROTECT_BASE) as usize)
        {
            out.push_str(token);
            continue;
        }
        match ch {
            IP_MARK => out.push_str("<ip>"),
            URL_MARK => out.push_str("<url>"),
            UUID_MARK => out.push_str("<uuid>"),
            HEX_MARK => out.push_str("<hex>"),
            NUMBER_MARK => out.push_str("<n>"),
            STRING_MARK => out.push_str("<s>"),
            DURATION_MARK => out.push_str("<duration>"),
            _ => out.push(ch),
        }
    }
    out
}

/// The message with addresses, numbers, quoted strings and ids masked, for grouping. The
/// output only depends on the stable shape of the message, not on the visitor or the URL.
pub fn error_signature(message: &str) -> String {
    let cleaned: String = message
        .chars()
        .map(|ch| if is_private_use(ch) { '\u{FFFD}' } else { ch })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Some(named) = named_rule(trimmed) {
        return clip_chars(&named, SIGNATURE_CHARS);
    }
    let mut protected = Vec::new();
    let masked = mask_body(trimmed, &mut protected);
    let restored = restore_placeholders(&masked, &protected);
    let collapsed = restored.split_whitespace().collect::<Vec<_>>().join(" ");
    clip_chars(&collapsed, SIGNATURE_CHARS)
}

// ---------------------------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------------------------

/// Parses one head line into an entry (with `id` zero until the store assigns it).
pub fn parse_line(line: &str) -> Option<ErrorEntry> {
    let cleaned = clean_text(line);
    let text = cleaned.trim_end_matches(['\r', '\n']);
    let head = head_regex().captures(text)?;
    let number = |index: usize| head[index].parse::<i32>().ok();
    let ts = epoch_local(
        number(1)?,
        number(2)?,
        number(3)?,
        number(4)?,
        number(5)?,
        number(6)?,
    );
    let level = head[7].to_string();
    let connection = head
        .get(8)
        .and_then(|value| value.as_str().parse::<u64>().ok());
    let rest = head.get(9).map(|value| value.as_str()).unwrap_or("");
    let (message, fields) = split_trailing(rest);
    let message = clip_chars(&clean_text(message.trim()), MESSAGE_CHARS);
    let signature = error_signature(&message);
    let (method, url, http_version) = fields
        .request
        .as_deref()
        .map(split_request)
        .unwrap_or((None, None, None));
    Some(ErrorEntry {
        id: 0,
        ts,
        level,
        message,
        signature,
        client_ip: fields.client_ip,
        server_name: fields.server_name,
        method,
        url,
        http_version,
        upstream: fields.upstream,
        host: fields.host,
        referrer: fields.referrer,
        connection,
        raw: clip_chars(text, RAW_CHARS),
    })
}

impl Default for ErrorLogStore {
    fn default() -> Self {
        Self::new()
    }
}

impl ErrorLogStore {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
        }
    }

    /// Adds one raw line: a head creates an entry, and a continuation is appended to the
    /// previous entry instead of becoming a problem of its own.
    pub fn push_line(&self, line: &str) {
        let text = line.trim_end_matches(['\r', '\n']);
        if text.trim().is_empty() {
            return;
        }
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        if let Some(mut entry) = parse_line(text) {
            inner.next_id += 1;
            entry.id = inner.next_id;
            inner.entries.push_back(entry);
            while inner.entries.len() > MAX_ENTRIES {
                inner.entries.pop_front();
            }
            return;
        }
        let starts_with_digit = text.chars().next().is_some_and(|ch| ch.is_ascii_digit());
        if starts_with_digit {
            return;
        }
        if let Some(last) = inner.entries.back_mut() {
            let extra = clean_text(text.trim());
            if extra.is_empty() {
                return;
            }
            last.message = clip_chars(&format!("{} {}", last.message, extra), MESSAGE_CHARS);
            last.raw = clip_chars(&format!("{} {}", last.raw, extra), RAW_CHARS);
            last.signature = error_signature(&last.message);
        }
    }

    /// Polls the error log every 2 s. The tail is loaded once so a restart keeps the view, and
    /// a rotated file starts over from the beginning.
    pub fn spawn_tailer(self: Arc<Self>, path: PathBuf) {
        tokio::spawn(async move {
            let len = std::fs::metadata(&path).map(|meta| meta.len()).unwrap_or(0);
            if len > 0 {
                let start = len.saturating_sub(INITIAL_TAIL);
                let initial_path = path.clone();
                let text =
                    tokio::task::spawn_blocking(move || read_range(&initial_path, start, len))
                        .await
                        .unwrap_or_default();
                for line in text.lines() {
                    self.push_line(line);
                }
            }
            let mut offset = len;
            loop {
                tokio::time::sleep(Duration::from_secs(2)).await;
                let Ok(meta) = std::fs::metadata(&path) else {
                    continue;
                };
                let len = meta.len();
                if len < offset {
                    offset = 0;
                }
                if len > offset {
                    let counter = Arc::clone(&self);
                    let file = path.clone();
                    let start = offset;
                    let read = tokio::task::spawn_blocking(move || {
                        read_chunk(&file, start).map(|(text, consumed)| {
                            for line in text.lines() {
                                counter.push_line(line);
                            }
                            consumed
                        })
                    })
                    .await
                    .unwrap_or(Ok(0));
                    if let Ok(consumed) = read
                        && consumed > 0
                    {
                        offset += consumed;
                    }
                }
            }
        });
    }

    fn filter(&self, filter: &ErrorFilter, muted: &MutedStore) -> Vec<ErrorEntry> {
        let Ok(inner) = self.inner.lock() else {
            return Vec::new();
        };
        inner
            .entries
            .iter()
            .filter(|entry| matches_filter(entry, filter, muted))
            .cloned()
            .collect()
    }

    fn levels(&self, filter: &ErrorFilter, muted: &MutedStore) -> Vec<NamedCount> {
        let mut without_level = filter.clone();
        without_level.level = None;
        let entries = self.filter(&without_level, muted);
        rank_counts(
            entries
                .into_iter()
                .fold(BTreeMap::<String, u64>::new(), |mut acc, entry| {
                    *acc.entry(entry.level).or_default() += 1;
                    acc
                }),
            usize::MAX,
        )
    }

    fn hosts(&self) -> Vec<String> {
        let Ok(inner) = self.inner.lock() else {
            return Vec::new();
        };
        let mut hosts = BTreeSet::new();
        for entry in &inner.entries {
            if let Some(host) = entry.server_name.as_deref().or(entry.host.as_deref()) {
                hosts.insert(host.to_string());
            }
        }
        hosts.into_iter().collect()
    }

    /// Newest first by default; `order == "asc"` reverses the series.
    pub fn lines(
        &self,
        filter: &ErrorFilter,
        muted: &MutedStore,
        page: usize,
        page_size: usize,
        order: &str,
    ) -> ErrorLines {
        let mut entries = self.filter(filter, muted);
        entries.sort_by(|left, right| {
            let ord = left.ts.cmp(&right.ts).then(left.id.cmp(&right.id));
            if order == "asc" { ord } else { ord.reverse() }
        });
        let total = entries.len();
        let page = page.max(1);
        let page_size = page_size.clamp(1, 500);
        let start = (page - 1).saturating_mul(page_size);
        let slice = entries
            .into_iter()
            .skip(start)
            .take(page_size)
            .collect::<Vec<_>>();
        ErrorLines {
            entries: slice,
            total,
            page,
            page_size,
            levels: self.levels(filter, muted),
            hosts: self.hosts(),
        }
    }

    /// Groups matching lines into problems. `sort` is `last` (default), `first` or `count`.
    #[allow(clippy::too_many_arguments)]
    pub fn problems(
        &self,
        filter: &ErrorFilter,
        muted: &MutedStore,
        sort: &str,
        order: &str,
        page: usize,
        page_size: usize,
    ) -> ErrorProblems {
        let entries = self.filter(filter, muted);
        let mut groups: BTreeMap<(String, String), Acc> = BTreeMap::new();
        for entry in entries {
            let key = (entry.level.clone(), entry.signature.clone());
            let acc = groups.entry(key).or_insert_with(|| Acc {
                level: entry.level.clone(),
                signature: entry.signature.clone(),
                first_ts: entry.ts,
                last_ts: entry.ts,
                ..Acc::default()
            });
            acc.count += 1;
            acc.first_ts = acc.first_ts.min(entry.ts);
            acc.last_ts = acc.last_ts.max(entry.ts);
            if let Some(host) = entry.server_name.as_deref().or(entry.host.as_deref()) {
                *acc.hosts.entry(host.to_string()).or_default() += 1;
            }
            if let Some(ip) = entry.client_ip.as_deref() {
                *acc.clients.entry(ip.to_string()).or_default() += 1;
            }
            if entry.ts > acc.sample_ts || (entry.ts == acc.sample_ts && entry.id >= acc.sample_id)
            {
                acc.sample_ts = entry.ts;
                acc.sample_id = entry.id;
                acc.sample = entry.message.clone();
                acc.sample_url = entry.url.clone();
            }
        }
        let mut problems: Vec<ErrorProblem> = groups
            .into_values()
            .map(|acc| ErrorProblem {
                key: format!("{}:{}", acc.level, acc.signature),
                level: acc.level,
                signature: acc.signature,
                count: acc.count,
                first_ts: acc.first_ts,
                last_ts: acc.last_ts,
                hosts: rank_counts(acc.hosts, 5),
                unique_clients: acc.clients.len() as u64,
                clients: rank_counts(acc.clients, 5),
                sample: acc.sample,
                sample_url: acc.sample_url,
            })
            .collect();
        problems.sort_by(|left, right| {
            let ord = match sort {
                "count" => left.count.cmp(&right.count),
                "first" => left.first_ts.cmp(&right.first_ts),
                _ => left.last_ts.cmp(&right.last_ts),
            };
            let ord = ord.then_with(|| left.key.cmp(&right.key));
            if order == "asc" { ord } else { ord.reverse() }
        });
        let total = problems.len();
        let page = page.max(1);
        let page_size = page_size.clamp(1, 500);
        let start = (page - 1).saturating_mul(page_size);
        let slice = problems
            .into_iter()
            .skip(start)
            .take(page_size)
            .collect::<Vec<_>>();
        ErrorProblems {
            problems: slice,
            total,
            page,
            page_size,
            levels: self.levels(filter, muted),
            hosts: self.hosts(),
        }
    }
}

#[derive(Default)]
struct Acc {
    level: String,
    signature: String,
    count: u64,
    first_ts: i64,
    last_ts: i64,
    hosts: BTreeMap<String, u64>,
    clients: BTreeMap<String, u64>,
    sample: String,
    sample_url: Option<String>,
    sample_ts: i64,
    sample_id: u64,
}

fn matches_filter(entry: &ErrorEntry, filter: &ErrorFilter, muted: &MutedStore) -> bool {
    if !filter.include_muted
        && filter.client_ip.is_none()
        && let Some(ip) = entry.client_ip.as_deref()
        && muted.is_muted(ip)
    {
        return false;
    }
    if let Some(level) = filter.level.as_deref().filter(|value| !value.is_empty())
        && !entry.level.eq_ignore_ascii_case(level)
    {
        return false;
    }
    if let Some(host) = filter.host.as_deref().filter(|value| !value.is_empty()) {
        let matches = entry
            .server_name
            .as_deref()
            .is_some_and(|value| value.eq_ignore_ascii_case(host))
            || entry
                .host
                .as_deref()
                .is_some_and(|value| value.eq_ignore_ascii_case(host));
        if !matches {
            return false;
        }
    }
    if let Some(ip) = filter
        .client_ip
        .as_deref()
        .filter(|value| !value.is_empty())
        && entry.client_ip.as_deref() != Some(ip)
    {
        return false;
    }
    if let Some(signature) = filter
        .signature
        .as_deref()
        .filter(|value| !value.is_empty())
        && entry.signature != signature
    {
        return false;
    }
    if let Some(search) = filter.search.as_deref().filter(|value| !value.is_empty()) {
        let needle = search.to_lowercase();
        let found = entry.message.to_lowercase().contains(&needle)
            || entry.raw.to_lowercase().contains(&needle)
            || entry
                .url
                .as_deref()
                .is_some_and(|url| url.to_lowercase().contains(&needle));
        if !found {
            return false;
        }
    }
    true
}

fn rank_counts(counts: BTreeMap<String, u64>, limit: usize) -> Vec<NamedCount> {
    let mut list: Vec<NamedCount> = counts
        .into_iter()
        .map(|(name, count)| NamedCount { name, count })
        .collect();
    list.sort_by(|left, right| {
        right
            .count
            .cmp(&left.count)
            .then_with(|| left.name.cmp(&right.name))
    });
    list.truncate(limit);
    list
}

fn read_range(path: &Path, start: u64, end: u64) -> String {
    let length = end.saturating_sub(start);
    if length == 0 {
        return String::new();
    }
    let Ok(mut file) = std::fs::File::open(path) else {
        return String::new();
    };
    if file.seek(SeekFrom::Start(start)).is_err() {
        return String::new();
    }
    let mut buffer = Vec::new();
    if file.take(length).read_to_end(&mut buffer).is_err() {
        return String::new();
    }
    let text = String::from_utf8_lossy(&buffer).to_string();
    if start == 0 {
        return text;
    }
    // The window can start in the middle of a line: that first fragment is not a whole entry.
    let mut lines = text.lines();
    lines.next();
    lines.collect::<Vec<_>>().join("\n")
}

fn read_chunk(path: &Path, offset: u64) -> std::io::Result<(String, u64)> {
    let mut file = std::fs::File::open(path)?;
    file.seek(SeekFrom::Start(offset))?;
    let mut buffer = Vec::new();
    file.take(MAX_READ).read_to_end(&mut buffer)?;
    let Some(last_newline) = buffer.iter().rposition(|byte| *byte == b'\n') else {
        return Ok((String::new(), 0));
    };
    let text = String::from_utf8_lossy(&buffer[..=last_newline]).to_string();
    Ok((text, (last_newline + 1) as u64))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_line_with_its_request_context() {
        let line = r#"2026/12/04 14:22:10 [error] 29#29: *1234 open() "/var/www/x" failed (2: No such file or directory), client: 203.0.113.7, server: app.example.com, request: "GET /x?y=1 HTTP/1.1", host: "app.example.com:443", referrer: "https://ref.example/""#;
        let entry = parse_line(line).expect("parsed");
        assert!(entry.ts > 0);
        assert_eq!(entry.level, "error");
        assert_eq!(entry.connection, Some(1234));
        assert_eq!(entry.client_ip.as_deref(), Some("203.0.113.7"));
        assert_eq!(entry.server_name.as_deref(), Some("app.example.com"));
        assert_eq!(entry.method.as_deref(), Some("GET"));
        assert_eq!(entry.url.as_deref(), Some("/x?y=1"));
        assert_eq!(entry.http_version.as_deref(), Some("HTTP/1.1"));
        assert_eq!(entry.host.as_deref(), Some("app.example.com"));
        assert_eq!(entry.referrer.as_deref(), Some("https://ref.example/"));
        assert_eq!(
            entry.signature,
            "open() \"<path>\" failed (2: No such file or directory)"
        );
        assert_eq!(
            entry.message,
            "open() \"/var/www/x\" failed (2: No such file or directory)"
        );
    }

    #[test]
    fn masks_the_variable_parts_of_a_signature() {
        let first = error_signature(
            "upstream timed out (110: Connection timed out) while connecting to upstream at http://10.0.0.5:8080/x?y=2",
        );
        let second = error_signature(
            "upstream timed out (110: Connection timed out) while connecting to upstream at http://192.0.2.9:9000/z",
        );
        assert_eq!(first, second, "{first} vs {second}");
        assert!(first.contains("<url>"), "{first}");
        assert!(first.contains("(110: Connection timed out)"), "{first}");
        assert_eq!(
            error_signature("client 203.0.113.7 sent \"bad thing\" after 1234 bytes"),
            "client <ip> sent \"<s>\" after <n> bytes"
        );
        let limiting =
            error_signature("limiting requests, excess: 3.500 by zone \"guaita_limit_web\"");
        assert_eq!(
            limiting,
            "limiting requests, excess: <n> by zone \"guaita_limit_web\""
        );
    }

    #[test]
    fn groups_lines_into_problems_and_filters_them() {
        let store = ErrorLogStore::new();
        let base = |client: &str, upstream: &str| {
            format!(
                r#"2026/12/04 14:22:10 [error] 29#29: *1 connect() failed (111: Connection refused) while connecting to upstream, client: {client}, server: app.example.com, request: "GET /{upstream} HTTP/1.1", upstream: "http://{upstream}:8080/", host: "app.example.com""#
            )
        };
        store.push_line(&base("203.0.113.7", "a"));
        store.push_line(&base("203.0.113.8", "b"));
        store.push_line(
            r#"2026/12/04 14:22:20 [warn] 29#29: *2 upstream server temporarily disabled while connecting to upstream, client: 203.0.113.7, server: app.example.com, request: "GET / HTTP/1.1", host: "app.example.com""#,
        );

        let muted_path =
            std::env::temp_dir().join(format!("guaita-errors-muted-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&muted_path);
        let muted = MutedStore::load(&muted_path);
        let filter = ErrorFilter::default();

        let lines = store.lines(&filter, &muted, 1, 50, "desc");
        assert_eq!(lines.total, 3);
        assert_eq!(lines.entries[0].level, "warn");
        assert_eq!(lines.levels.len(), 2);

        let problems = store.problems(&filter, &muted, "count", "desc", 1, 50);
        assert_eq!(problems.total, 2);
        assert_eq!(problems.problems[0].count, 2);
        assert_eq!(problems.problems[0].unique_clients, 2);
        assert!(problems.problems[0].signature.contains("connect() failed"));

        let errors = ErrorFilter {
            level: Some("error".to_string()),
            ..ErrorFilter::default()
        };
        let only_errors = store.lines(&errors, &muted, 1, 50, "desc");
        assert_eq!(only_errors.total, 2);
        let by_client = ErrorFilter {
            client_ip: Some("203.0.113.8".to_string()),
            ..ErrorFilter::default()
        };
        assert_eq!(store.lines(&by_client, &muted, 1, 50, "desc").total, 1);

        // Muting excludes lines unless the client IP filter names one explicitly.
        muted.add("203.0.113.8", "").expect("mute");
        assert_eq!(store.lines(&filter, &muted, 1, 50, "desc").total, 2);
        assert_eq!(store.lines(&by_client, &muted, 1, 50, "desc").total, 1);
        let shown = ErrorFilter {
            include_muted: true,
            ..ErrorFilter::default()
        };
        assert_eq!(store.lines(&shown, &muted, 1, 50, "desc").total, 3);
        let _ = std::fs::remove_file(&muted_path);
    }

    #[test]
    fn continuation_lines_stay_with_the_previous_entry() {
        let store = ErrorLogStore::new();
        store.push_line(
            r#"2026/12/04 14:22:10 [error] 29#29: *1 open() "/x" failed (2: No such file or directory), client: 203.0.113.7, server: app.example.com, request: "GET / HTTP/1.1""#,
        );
        store.push_line("stack trace: foo");
        let filter = ErrorFilter::default();
        let muted_path =
            std::env::temp_dir().join(format!("guaita-errors-cont-{}.json", std::process::id()));
        let muted = MutedStore::load(&muted_path);
        let lines = store.lines(&filter, &muted, 1, 50, "desc");
        assert_eq!(lines.total, 1);
        assert!(lines.entries[0].message.contains("stack trace: foo"));
        let _ = std::fs::remove_file(&muted_path);
    }
}
