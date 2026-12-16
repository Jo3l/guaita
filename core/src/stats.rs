// SPDX-License-Identifier: GPL-3.0-only
//! Traffic history: nginx writes one JSON line per request to `logs/nginx-traffic.log`
//! (`ts`, `host`, `status`, `bytes`, `in`, `rt`, `ut`, `method`, `uri`, `ip`, `proto`, `tls`,
//! `us`, `ua`, `qs`) and this module folds it into per-minute counters, per host. The snapshot
//! lives in `stats.json` so the panel survives restarts; no bodies, no per-request rows, and the
//! top talkers stay in memory.
//!
//! The same lines feed the rules that work without inspection (`server::rules_from_log`) and the
//! rule simulator, which reads [`log_entries`] instead of the core's own flows.

use std::collections::{BTreeMap, VecDeque};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use http_body_util::BodyExt;
use serde::{Deserialize, Serialize};

/// A day of minutes; the panel never asks for more.
const RETAIN_MINUTES: i64 = 24 * 60;
/// Snapshot cadence, in tailer ticks (2 s each).
const SNAPSHOT_TICKS: u32 = 15;
/// How much of the log is read per tick, so a huge backlog does not block the core.
const MAX_READ: u64 = 4 * 1024 * 1024;
/// The top talkers are a live view: sixty minutes, in memory, never written to disk.
const TOP_MINUTES: i64 = 60;
/// Distinct paths and addresses kept per minute and host, so a scan cannot grow the map.
const TOP_KEYS: usize = 20;
/// Hosts kept per minute. A scan that invents `Host:` headers lands in `OTHER_HOST`.
const MAX_HOSTS: usize = 64;
/// Name the overflow bucket gets, so the panel can label it instead of showing a fake host.
const OTHER_HOST: &str = "*";
/// Latency buckets in milliseconds: each count lands in the first bound it fits.
const BUCKETS_MS: [u64; 12] = [1, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10_000];
/// One more bucket than bounds: the last one is "10 s or more".
const BUCKETS: usize = BUCKETS_MS.len() + 1;
/// The snapshot shape changed; an older file is dropped and the tailer rebuilds from the log.
const SNAPSHOT_VERSION: u8 = 2;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Counters {
    #[serde(default)]
    pub requests: u64,
    /// Bytes sent to the clients (`$body_bytes_sent`).
    #[serde(default)]
    pub bytes: u64,
    /// Bytes read from the clients (`$request_length`).
    #[serde(default)]
    pub bytes_in: u64,
    #[serde(default)]
    pub s2xx: u64,
    #[serde(default)]
    pub s3xx: u64,
    #[serde(default)]
    pub s4xx: u64,
    #[serde(default)]
    pub s5xx: u64,
}

impl Counters {
    fn merge(&mut self, other: &Counters) {
        self.requests += other.requests;
        self.bytes += other.bytes;
        self.bytes_in += other.bytes_in;
        self.s2xx += other.s2xx;
        self.s3xx += other.s3xx;
        self.s4xx += other.s4xx;
        self.s5xx += other.s5xx;
    }
}

/// Everything one host did in one minute: traffic, latency, and the breakdowns the panel
/// draws (codes, protocol, TLS, methods, upstream outcome).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct HostMinute {
    #[serde(default)]
    requests: u64,
    #[serde(default)]
    bytes: u64,
    #[serde(default)]
    bytes_in: u64,
    #[serde(default)]
    s2xx: u64,
    #[serde(default)]
    s3xx: u64,
    #[serde(default)]
    s4xx: u64,
    #[serde(default)]
    s5xx: u64,
    /// Request time, bucketed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    rt: Vec<u64>,
    /// Upstream response time, bucketed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    ut: Vec<u64>,
    #[serde(default)]
    rt_sum: f64,
    #[serde(default)]
    ut_sum: f64,
    #[serde(default)]
    rt_max: f64,
    /// Exact status codes seen, not just their class.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    codes: BTreeMap<u16, u64>,
    /// `HTTP/1.1`, `HTTP/2.0`, `HTTP/3.0`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    proto: BTreeMap<String, u64>,
    /// `TLSv1.3`, `TLSv1.2`, `none` for clear text.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    tls: BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    methods: BTreeMap<String, u64>,
    /// Requests that reached an upstream.
    #[serde(default)]
    upstream: u64,
    /// Of those, the ones where the backend answered an error.
    #[serde(default)]
    upstream_bad: u64,
    /// 5xx where no upstream answered at all: the connection failed or timed out.
    #[serde(default)]
    gateway: u64,
}

impl HostMinute {
    /// Buckets from a snapshot written before latency existed are grown on first use.
    fn grow(&mut self) {
        if self.rt.len() != BUCKETS {
            self.rt.resize(BUCKETS, 0);
        }
        if self.ut.len() != BUCKETS {
            self.ut.resize(BUCKETS, 0);
        }
    }

    fn add(&mut self, sample: &Sample<'_>) {
        self.requests += 1;
        self.bytes += sample.bytes;
        self.bytes_in += sample.bytes_in;
        match sample.status {
            200..=299 => self.s2xx += 1,
            300..=399 => self.s3xx += 1,
            400..=499 => self.s4xx += 1,
            500..=599 => self.s5xx += 1,
            _ => {}
        }
        if let Some(ms) = sample.request_ms {
            self.grow();
            self.rt[bucket(ms)] += 1;
            self.rt_sum += ms;
            self.rt_max = self.rt_max.max(ms);
        }
        if let Some(ms) = sample.upstream_ms {
            self.grow();
            self.ut[bucket(ms)] += 1;
            self.ut_sum += ms;
        }
        *self.codes.entry(sample.status).or_default() += 1;
        if let Some(proto) = sample.proto {
            *self.proto.entry(proto.to_string()).or_default() += 1;
        }
        if let Some(tls) = sample.tls {
            let name = if tls.is_empty() { "none" } else { tls };
            *self.tls.entry(name.to_string()).or_default() += 1;
        }
        if let Some(method) = sample.method {
            *self.methods.entry(method.to_string()).or_default() += 1;
        }
        match upsteam_codes(sample.upstream_status) {
            Some(codes) => {
                self.upstream += 1;
                if codes.iter().any(|code| *code >= 400) {
                    self.upstream_bad += 1;
                }
            }
            None => {
                if sample.status >= 502 {
                    self.gateway += 1;
                }
            }
        }
    }

    fn counters(&self) -> Counters {
        Counters {
            requests: self.requests,
            bytes: self.bytes,
            bytes_in: self.bytes_in,
            s2xx: self.s2xx,
            s3xx: self.s3xx,
            s4xx: self.s4xx,
            s5xx: self.s5xx,
        }
    }

    fn merge(&mut self, other: &HostMinute) {
        self.requests += other.requests;
        self.bytes += other.bytes;
        self.bytes_in += other.bytes_in;
        self.s2xx += other.s2xx;
        self.s3xx += other.s3xx;
        self.s4xx += other.s4xx;
        self.s5xx += other.s5xx;
        self.grow();
        if other.rt.len() == BUCKETS {
            for (index, count) in other.rt.iter().enumerate() {
                self.rt[index] += count;
            }
        }
        if other.ut.len() == BUCKETS {
            for (index, count) in other.ut.iter().enumerate() {
                self.ut[index] += count;
            }
        }
        self.rt_sum += other.rt_sum;
        self.ut_sum += other.ut_sum;
        self.rt_max = self.rt_max.max(other.rt_max);
        for (code, count) in &other.codes {
            *self.codes.entry(*code).or_default() += count;
        }
        for (name, count) in &other.methods {
            *self.methods.entry(name.clone()).or_default() += count;
        }
        for (name, count) in &other.proto {
            *self.proto.entry(name.clone()).or_default() += count;
        }
        for (name, count) in &other.tls {
            *self.tls.entry(name.clone()).or_default() += count;
        }
        self.upstream += other.upstream;
        self.upstream_bad += other.upstream_bad;
        self.gateway += other.gateway;
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Minute {
    #[serde(default)]
    hosts: BTreeMap<String, HostMinute>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Tops {
    /// `"GET /panel"` → how many times.
    #[serde(default)]
    paths: BTreeMap<String, u32>,
    #[serde(default)]
    ips: BTreeMap<String, u32>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Snapshot {
    #[serde(default)]
    version: u8,
    #[serde(default)]
    minutes: BTreeMap<i64, Minute>,
    /// The live view of the busiest paths and addresses, per minute and host. It travels with
    /// the minutes so a restart does not leave the ranking (and the origins map) empty for an
    /// hour; it is still capped to `TOP_MINUTES`, so the file stays small.
    #[serde(default)]
    tops: BTreeMap<i64, BTreeMap<String, Tops>>,
}

#[derive(Debug, Serialize)]
pub struct MinutePoint {
    /// Start of the minute, in epoch seconds (what `new Date(t * 1000)` expects).
    pub t: i64,
    pub requests: u64,
    pub bytes: u64,
    pub s2xx: u64,
    pub s3xx: u64,
    pub s4xx: u64,
    pub s5xx: u64,
}

#[derive(Debug, Serialize)]
pub struct HostPoint {
    pub host: String,
    pub requests: u64,
    pub bytes: u64,
    pub bytes_in: u64,
    pub s2xx: u64,
    pub s3xx: u64,
    pub s4xx: u64,
    pub s5xx: u64,
}

#[derive(Debug, Serialize)]
pub struct History {
    pub minutes: Vec<MinutePoint>,
    pub hosts: Vec<HostPoint>,
    pub totals: Counters,
    pub retain_minutes: i64,
}

/// One minute of the monitoring series: traffic plus the latency it saw.
#[derive(Debug, Serialize)]
pub struct MonitorPoint {
    pub t: i64,
    pub requests: u64,
    pub bytes: u64,
    pub bytes_in: u64,
    pub s2xx: u64,
    pub s3xx: u64,
    pub s4xx: u64,
    pub s5xx: u64,
    /// Approximate: the upper bound of the bucket the percentile falls in.
    pub p50_ms: Option<u64>,
    pub p95_ms: Option<u64>,
    /// Worst request of the minute, as measured.
    pub max_ms: Option<u64>,
    /// Mean time spent waiting for the upstream, when there was one.
    pub upstream_ms: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct NamedCount {
    pub name: String,
    pub count: u64,
}

/// A path in the busiest ranking: `name` is `"METHOD URI"` and `host` says which vhost it
/// belongs to — the same path on two hosts is two rows, not one merged number.
#[derive(Debug, Serialize)]
pub struct TopPath {
    pub host: String,
    pub name: String,
    pub count: u64,
}

#[derive(Debug, Serialize)]
pub struct CodeCount {
    pub code: u16,
    pub count: u64,
}

/// Upstream outcome over the window, so "the backend is down" and "the backend answers 500"
/// are not the same number.
#[derive(Debug, Default, Serialize)]
pub struct Upstream {
    pub requests: u64,
    pub errors: u64,
    pub gateways: u64,
}

/// nginx's own counters, read from `stub_status` over its Unix socket.
#[derive(Debug, Default, Clone, Serialize)]
pub struct Connections {
    pub active: u64,
    pub reading: u64,
    pub writing: u64,
    pub waiting: u64,
    pub accepts: u64,
    pub handled: u64,
    pub requests: u64,
    /// When the sample was taken (epoch seconds); 0 means "never".
    pub at: i64,
}

#[derive(Debug, Serialize)]
pub struct Monitor {
    pub minutes: Vec<MonitorPoint>,
    pub hosts: Vec<HostPoint>,
    /// Over the window, for the host the caller filtered by (all of them when unset).
    pub totals: Counters,
    pub codes: Vec<CodeCount>,
    pub protocols: Vec<NamedCount>,
    pub tls: Vec<NamedCount>,
    pub methods: Vec<NamedCount>,
    pub upstream: Upstream,
    /// Last hour only: the map is a live view, not history.
    pub top_paths: Vec<TopPath>,
    pub top_ips: Vec<NamedCount>,
    pub connections: Connections,
    pub retain_minutes: i64,
    pub top_minutes: i64,
    /// The host the series belong to; `None` means every host.
    pub host: Option<String>,
}

/// What `dense` produces: the series, the per-host totals and the window aggregate.
struct Dense {
    minutes: Vec<MonitorPoint>,
    hosts: BTreeMap<String, Counters>,
    totals: Counters,
    window: HostMinute,
}

pub struct TrafficStats {
    path: PathBuf,
    inner: Mutex<Snapshot>,
    connections: Mutex<Connections>,
    dirty: AtomicBool,
    /// `false` when the operator turned the on-disk history off: nothing is written and the
    /// file is removed, so a small disk is not filled by traffic nobody asked to keep.
    persist: AtomicBool,
}

fn now_second() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

/// Index of the first bucket whose bound the value fits, or the overflow bucket.
fn bucket(ms: f64) -> usize {
    match BUCKETS_MS.iter().position(|bound| ms <= *bound as f64) {
        Some(index) => index,
        None => BUCKETS_MS.len(),
    }
}

/// The bucket bound the percentile falls in; the overflow bucket reports the cap.
fn percentile(counts: &[u64], target: f64) -> Option<u64> {
    let total: u64 = counts.iter().sum();
    if total == 0 {
        return None;
    }
    let rank = ((total as f64 * target).ceil() as u64).max(1);
    let mut seen = 0;
    for (index, count) in counts.iter().enumerate() {
        seen += count;
        if seen >= rank {
            return Some(BUCKETS_MS.get(index).copied().unwrap_or(10_000));
        }
    }
    Some(10_000)
}

/// One request, as the log describes it. `None` when the line is unusable.
pub struct Sample<'a> {
    pub host: &'a str,
    pub status: u16,
    pub bytes: u64,
    pub bytes_in: u64,
    pub request_ms: Option<f64>,
    pub upstream_ms: Option<f64>,
    pub method: Option<&'a str>,
    pub uri: Option<&'a str>,
    pub ip: Option<&'a str>,
    pub proto: Option<&'a str>,
    pub tls: Option<&'a str>,
    pub upstream_status: Option<&'a str>,
    /// `$msec` in milliseconds: when nginx finished the request.
    pub ts_ms: Option<u64>,
    /// `$http_user_agent`: the rules that run from the log match on it.
    pub agent: Option<&'a str>,
    /// `$args`: the query string without the `?`, for the query conditions.
    pub query: Option<&'a str>,
    /// `$cookie_guaita_vid` as it arrived. The rules verify it before believing it: an id that
    /// this installation did not sign names nobody.
    pub vid: Option<&'a str>,
}

/// Called for every line the tailer reads, after the counters have taken it. The rules engine
/// hangs here: nginx's log is the record of what actually happened, and the only place where the
/// traffic of hosts without inspection (and nginx's own `401`) shows up.
pub type LogObserver = Arc<dyn Fn(&Sample<'_>) + Send + Sync>;

/// The JSON shape nginx writes. Every field after the first three is optional, so a line
/// from before this format existed still counts for the totals.
#[derive(Deserialize)]
struct Line<'a> {
    host: &'a str,
    status: u16,
    #[serde(default)]
    bytes: u64,
    #[serde(default, rename = "in")]
    bytes_in: u64,
    #[serde(default)]
    rt: Option<f64>,
    #[serde(default)]
    ut: Option<&'a str>,
    #[serde(default)]
    method: Option<&'a str>,
    #[serde(default)]
    uri: Option<&'a str>,
    #[serde(default)]
    ip: Option<&'a str>,
    #[serde(default)]
    proto: Option<&'a str>,
    #[serde(default)]
    tls: Option<&'a str>,
    #[serde(default)]
    us: Option<&'a str>,
    #[serde(default)]
    ua: Option<&'a str>,
    #[serde(default)]
    qs: Option<&'a str>,
    #[serde(default)]
    vid: Option<&'a str>,
    /// `$msec`: seconds since the epoch with milliseconds. Required to place a line in time.
    #[serde(default)]
    ts: Option<f64>,
}

/// `$upstream_response_time` is `-` without an upstream and `a, b` when nginx retried.
fn upstream_ms(raw: &str) -> Option<f64> {
    if raw.contains('-') {
        return None;
    }
    let mut total = 0.0;
    let mut seen = false;
    for part in raw.split(',') {
        if let Ok(value) = part.trim().parse::<f64>() {
            total += value;
            seen = true;
        }
    }
    seen.then_some(total * 1000.0)
}

/// `$upstream_status` is empty without an upstream, `-` when the peer gave no answer, and
/// `a, b` when nginx retried.
fn upsteam_codes(raw: Option<&str>) -> Option<Vec<u16>> {
    let raw = raw?.trim();
    if raw.is_empty() || raw == "-" {
        return None;
    }
    let mut codes = Vec::new();
    for part in raw.split(',') {
        let part = part.trim();
        if part == "-" {
            continue;
        }
        if let Ok(code) = part.parse::<u16>() {
            codes.push(code);
        }
    }
    (!codes.is_empty()).then_some(codes)
}

/// JSON line, or the old `host status bytes` one while the log still has both.
fn parse_line(line: &str) -> Option<Sample<'_>> {
    let line = line.trim();
    if line.starts_with('{') {
        let parsed: Line = serde_json::from_str(line).ok()?;
        if parsed.host.is_empty() || !(100..=599).contains(&parsed.status) {
            return None;
        }
        return Some(Sample {
            host: parsed.host,
            status: parsed.status,
            bytes: parsed.bytes,
            bytes_in: parsed.bytes_in,
            request_ms: parsed.rt.filter(|ms| *ms >= 0.0).map(|ms| ms * 1000.0),
            upstream_ms: parsed.ut.and_then(upstream_ms),
            method: parsed.method,
            uri: parsed.uri,
            ip: parsed.ip,
            proto: parsed.proto,
            tls: parsed.tls,
            upstream_status: parsed.us,
            ts_ms: parsed
                .ts
                .filter(|seconds| *seconds > 0.0)
                .map(|seconds| (seconds * 1000.0) as u64),
            agent: parsed.ua,
            query: parsed.qs,
            vid: parsed.vid.filter(|value| !value.is_empty()),
        });
    }
    let mut parts = line.split_whitespace();
    let host = parts.next()?;
    let status: u16 = parts.next()?.parse().ok()?;
    let bytes: u64 = parts.next().unwrap_or("0").parse().unwrap_or(0);
    if host.is_empty() || !(100..=599).contains(&status) {
        return None;
    }
    Some(Sample {
        host,
        status,
        bytes,
        bytes_in: 0,
        request_ms: None,
        upstream_ms: None,
        method: None,
        uri: None,
        ip: None,
        proto: None,
        tls: None,
        upstream_status: None,
        // The old format carries no address, no time and no agent: nothing to attribute.
        ts_ms: None,
        agent: None,
        query: None,
        vid: None,
    })
}

/// One line of the traffic log, owned, for the rule simulator: it needs every field a rule reads
/// plus the time, because a threshold is a window.
#[derive(Debug, Clone)]
pub struct LogEntry {
    pub ts_ms: u64,
    pub host: String,
    pub status: u16,
    pub method: String,
    pub path: String,
    pub query: String,
    pub ip: String,
    pub agent: String,
    /// The visitor cookie, unsigned: the caller verifies it before trusting it.
    pub vid: String,
}

/// The last `limit` lines of the traffic log that carry a timestamp, oldest first. This is what the
/// rule simulator reads: it covers every host (inspected or not) and nginx's own responses, which
/// the core's flow store cannot.
pub fn log_entries(path: &Path, limit: usize) -> Vec<LogEntry> {
    /// How much of the end of the log a simulation looks at; parsing it takes milliseconds.
    const WINDOW: u64 = 2 * 1024 * 1024;
    let Ok(meta) = std::fs::metadata(path) else {
        return Vec::new();
    };
    let start = meta.len().saturating_sub(WINDOW);
    let Ok(mut file) = std::fs::File::open(path) else {
        return Vec::new();
    };
    if file.seek(SeekFrom::Start(start)).is_err() {
        return Vec::new();
    }
    let mut buffer = Vec::new();
    if file.take(WINDOW).read_to_end(&mut buffer).is_err() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&buffer);
    let mut lines = text.lines();
    // The window can start in the middle of a line: that first one is not a whole entry.
    if start > 0 {
        lines.next();
    }
    let mut entries: VecDeque<LogEntry> = VecDeque::new();
    for line in lines {
        let Some(sample) = parse_line(line) else {
            continue;
        };
        // Without a time it cannot be placed in a window, and without an address it cannot be
        // counted: a line from the old format is of no use here.
        let (Some(ts_ms), Some(ip), Some(method), Some(uri)) =
            (sample.ts_ms, sample.ip, sample.method, sample.uri)
        else {
            continue;
        };
        entries.push_back(LogEntry {
            ts_ms,
            host: sample.host.to_string(),
            status: sample.status,
            method: method.to_string(),
            path: uri.to_string(),
            query: sample.query.unwrap_or("").to_string(),
            ip: ip.to_string(),
            agent: sample.agent.unwrap_or("").to_string(),
            vid: sample.vid.unwrap_or("").to_string(),
        });
        while entries.len() > limit {
            entries.pop_front();
        }
    }
    entries.into()
}

/// Keeps a map bounded: new keys replace the least requested entry once it is full.
fn bump(map: &mut BTreeMap<String, u32>, key: &str) {
    if let Some(count) = map.get_mut(key) {
        *count += 1;
        return;
    }
    if map.len() >= TOP_KEYS
        && let Some(smallest) = map
            .iter()
            .min_by_key(|(_, count)| **count)
            .map(|(key, _)| key.clone())
    {
        map.remove(&smallest);
    }
    map.insert(key.to_string(), 1);
}

impl TrafficStats {
    /// Restores the snapshot. With `persist` off nothing is read (and the file is not touched
    /// here: the caller removes it), so the panel starts from an empty series on purpose.
    pub fn load(path: &Path, persist: bool) -> Self {
        let mut snapshot = if persist {
            std::fs::read_to_string(path)
                .ok()
                .and_then(|raw| serde_json::from_str::<Snapshot>(&raw).ok())
                .filter(|snapshot| snapshot.version == SNAPSHOT_VERSION)
                .unwrap_or_default()
        } else {
            Snapshot::default()
        };
        snapshot.version = SNAPSHOT_VERSION;
        for minute in snapshot.minutes.values_mut() {
            for host in minute.hosts.values_mut() {
                host.grow();
            }
        }
        // The ranking is a live window: after a long downtime it is older than the window itself.
        let oldest = now_second() / 60 - TOP_MINUTES;
        snapshot.tops.retain(|minute, _| *minute >= oldest);
        Self {
            path: path.to_path_buf(),
            inner: Mutex::new(snapshot),
            connections: Mutex::new(Connections::default()),
            dirty: AtomicBool::new(false),
            persist: AtomicBool::new(persist),
        }
    }

    /// Turns the on-disk history on or off. Off also deletes what was already written: the
    /// preference is about disk space, so leaving the old file behind would defeat it.
    pub fn set_persist(&self, on: bool) {
        self.persist.store(on, Ordering::Relaxed);
        if !on {
            self.forget_disk();
        }
    }

    pub fn persists(&self) -> bool {
        self.persist.load(Ordering::Relaxed)
    }

    /// Removes the snapshot from disk. The series in memory stays: it is RAM, and the panel
    /// keeps showing the current window until the next restart.
    pub fn forget_disk(&self) {
        let _ = std::fs::remove_file(&self.path);
        let _ = std::fs::remove_file(self.path.with_extension("json.tmp"));
    }

    /// Bytes the snapshot takes on disk, for the storage panel.
    pub fn disk_bytes(&self) -> u64 {
        std::fs::metadata(&self.path)
            .map(|meta| meta.len())
            .unwrap_or(0)
    }

    fn prune(minutes: &mut BTreeMap<i64, Minute>, current: i64) {
        let oldest = current - RETAIN_MINUTES;
        minutes.retain(|minute, _| *minute >= oldest);
    }

    fn record(&self, sample: &Sample<'_>, second: i64) {
        let minute = second / 60;
        let Ok(mut data) = self.inner.lock() else {
            return;
        };
        Self::prune(&mut data.minutes, minute);
        let entry = data.minutes.entry(minute).or_default();
        // A scan that invents host names would otherwise fill the snapshot; everything
        // past the cap shares the overflow bucket instead of being dropped.
        let key = if entry.hosts.contains_key(sample.host) || entry.hosts.len() < MAX_HOSTS {
            sample.host.to_string()
        } else {
            OTHER_HOST.to_string()
        };
        entry.hosts.entry(key).or_default().add(sample);
        if let (Some(method), Some(uri)) = (sample.method, sample.uri) {
            let tops = &mut data.tops;
            tops.retain(|minute_key, _| *minute_key > minute - TOP_MINUTES);
            let by_host = tops.entry(minute).or_default();
            if by_host.contains_key(sample.host) || by_host.len() < MAX_HOSTS {
                let entry = by_host.entry(sample.host.to_string()).or_default();
                bump(&mut entry.paths, &format!("{method} {uri}"));
                if let Some(ip) = sample.ip {
                    bump(&mut entry.ips, ip);
                }
            }
        }
        self.dirty.store(true, Ordering::Relaxed);
    }

    fn snapshot(&self) {
        if !self.persists() {
            return;
        }
        if !self.dirty.swap(false, Ordering::Relaxed) {
            return;
        }
        let payload = {
            let Ok(data) = self.inner.lock() else { return };
            match serde_json::to_vec(&*data) {
                Ok(bytes) => bytes,
                Err(_) => return,
            }
        };
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent).ok();
        }
        let tmp = self.path.with_extension("json.tmp");
        if std::fs::write(&tmp, payload).is_ok() {
            std::fs::rename(&tmp, &self.path).ok();
        }
    }

    /// Polls the traffic log every 2 s. Starts at the end when there is a snapshot
    /// (no double counting) and backfills at most the last 4 MiB otherwise.
    pub fn spawn_tailer(self: Arc<Self>, log: PathBuf, observer: Option<LogObserver>) {
        tokio::spawn(async move {
            let has_history = self
                .inner
                .lock()
                .map(|data| !data.minutes.is_empty())
                .unwrap_or(false);
            let mut offset = match std::fs::metadata(&log) {
                Ok(meta) if has_history => meta.len(),
                Ok(meta) => meta.len().saturating_sub(MAX_READ),
                Err(_) => 0,
            };
            let mut ticks = 0u32;
            loop {
                tokio::time::sleep(Duration::from_secs(2)).await;
                let Ok(meta) = std::fs::metadata(&log) else {
                    continue;
                };
                let len = meta.len();
                if len < offset {
                    // Rotated or truncated: start over.
                    offset = 0;
                }
                if len > offset {
                    let counter = Arc::clone(&self);
                    let path = log.clone();
                    let start = offset;
                    let observer = observer.clone();
                    let read = tokio::task::spawn_blocking(move || {
                        read_chunk(&path, start).map(|(text, consumed)| {
                            for line in text.lines() {
                                if let Some(sample) = parse_line(line) {
                                    counter.record(&sample, now_second());
                                    if let Some(observe) = &observer {
                                        observe(&sample);
                                    }
                                }
                            }
                            consumed
                        })
                    })
                    .await
                    .unwrap_or(Ok(0));
                    match read {
                        Ok(consumed) if consumed > 0 => offset += consumed,
                        _ => {}
                    }
                }
                ticks += 1;
                if ticks.is_multiple_of(SNAPSHOT_TICKS) {
                    self.snapshot();
                }
            }
        });
    }

    /// Reads `stub_status` every five seconds. A failure leaves the previous sample in
    /// place: the panel decides whether it is old enough to hide.
    pub fn spawn_nginx_status(self: Arc<Self>, socket: PathBuf) {
        tokio::spawn(async move {
            loop {
                if let Some(connections) = fetch_status(&socket).await
                    && let Ok(mut slot) = self.connections.lock()
                {
                    *slot = connections;
                }
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });
    }

    /// One point per minute from the first sample kept to the current minute: a minute
    /// with no traffic is a zero, never a straight line drawn from the sample before it.
    /// `host` narrows the series, the window totals and the breakdowns to one vhost.
    fn dense(&self, hours: i64, host: Option<&str>) -> Dense {
        let hours = hours.clamp(1, 24);
        let now = now_second();
        let from = (now / 60) - hours * 60;
        let current = now / 60;
        let mut dense = Dense {
            minutes: Vec::new(),
            hosts: BTreeMap::new(),
            totals: Counters::default(),
            window: HostMinute::default(),
        };
        let Ok(data) = self.inner.lock() else {
            return dense;
        };
        let first = data.minutes.range(from..).next().map(|(minute, _)| *minute);
        let last = data
            .minutes
            .keys()
            .next_back()
            .copied()
            .unwrap_or(current)
            .max(current);
        let Some(first) = first else {
            return dense;
        };
        dense.minutes.reserve((last - first + 1) as usize);
        for minute in first..=last {
            let entry = data.minutes.get(&minute);
            // The host list always covers every host, so the selector does not collapse to
            // the one being looked at.
            if let Some(entry) = entry {
                for (name, counters) in &entry.hosts {
                    dense
                        .hosts
                        .entry(name.clone())
                        .or_default()
                        .merge(&counters.counters());
                }
            }
            let mut acc = HostMinute::default();
            match (entry, host) {
                (Some(entry), None) => {
                    for counters in entry.hosts.values() {
                        acc.merge(counters);
                    }
                }
                (Some(entry), Some(name)) => {
                    if let Some(counters) = entry.hosts.get(name) {
                        acc = counters.clone();
                    }
                }
                (None, _) => {}
            }
            dense.minutes.push(point(minute, &acc));
            dense.totals.merge(&acc.counters());
            dense.window.merge(&acc);
        }
        dense
    }

    pub fn history(&self, hours: i64) -> History {
        let dense = self.dense(hours, None);
        History {
            minutes: dense
                .minutes
                .iter()
                .map(|point| MinutePoint {
                    t: point.t,
                    requests: point.requests,
                    bytes: point.bytes,
                    s2xx: point.s2xx,
                    s3xx: point.s3xx,
                    s4xx: point.s4xx,
                    s5xx: point.s5xx,
                })
                .collect(),
            hosts: host_list(dense.hosts),
            totals: dense.totals,
            retain_minutes: RETAIN_MINUTES,
        }
    }

    pub fn monitor(&self, hours: i64, host: Option<&str>) -> Monitor {
        let dense = self.dense(hours, host);
        let (top_paths, top_ips) = self.tops(host);
        Monitor {
            minutes: dense.minutes,
            hosts: host_list(dense.hosts),
            totals: dense.totals,
            codes: codes(&dense.window.codes),
            protocols: rank(&dense.window.proto),
            tls: rank(&dense.window.tls),
            methods: rank(&dense.window.methods),
            upstream: Upstream {
                requests: dense.window.upstream,
                errors: dense.window.upstream_bad,
                gateways: dense.window.gateway,
            },
            top_paths,
            top_ips,
            connections: self
                .connections
                .lock()
                .map(|sample| sample.clone())
                .unwrap_or_default(),
            retain_minutes: RETAIN_MINUTES,
            top_minutes: TOP_MINUTES,
            host: host.map(|name| name.to_string()),
        }
    }

    fn tops(&self, host: Option<&str>) -> (Vec<TopPath>, Vec<NamedCount>) {
        let Ok(data) = self.inner.lock() else {
            return (Vec::new(), Vec::new());
        };
        let mut paths: BTreeMap<(String, String), u64> = BTreeMap::new();
        let mut ips: BTreeMap<String, u64> = BTreeMap::new();
        for by_host in data.tops.values() {
            for (name, entry) in by_host {
                if host.is_some_and(|wanted| wanted != name) {
                    continue;
                }
                for (path, count) in &entry.paths {
                    *paths.entry((name.clone(), path.clone())).or_default() += u64::from(*count);
                }
                for (ip, count) in &entry.ips {
                    *ips.entry(ip.clone()).or_default() += u64::from(*count);
                }
            }
        }
        (rank_paths(&paths), rank(&ips))
    }
}

fn point(minute: i64, counters: &HostMinute) -> MonitorPoint {
    let upstream: u64 = counters.ut.iter().sum();
    MonitorPoint {
        t: minute * 60,
        requests: counters.requests,
        bytes: counters.bytes,
        bytes_in: counters.bytes_in,
        s2xx: counters.s2xx,
        s3xx: counters.s3xx,
        s4xx: counters.s4xx,
        s5xx: counters.s5xx,
        p50_ms: percentile(&counters.rt, 0.50),
        p95_ms: percentile(&counters.rt, 0.95),
        max_ms: (counters.rt_max > 0.0).then(|| counters.rt_max.round() as u64),
        upstream_ms: (upstream > 0).then(|| (counters.ut_sum / upstream as f64).round() as u64),
    }
}

fn codes(counts: &BTreeMap<u16, u64>) -> Vec<CodeCount> {
    let mut list: Vec<CodeCount> = counts
        .iter()
        .map(|(code, count)| CodeCount {
            code: *code,
            count: *count,
        })
        .collect();
    list.sort_by(|left, right| {
        right
            .count
            .cmp(&left.count)
            .then(left.code.cmp(&right.code))
    });
    list
}

fn rank_paths(counts: &BTreeMap<(String, String), u64>) -> Vec<TopPath> {
    let mut list: Vec<TopPath> = counts
        .iter()
        .map(|((host, name), count)| TopPath {
            host: host.clone(),
            name: name.clone(),
            count: *count,
        })
        .collect();
    list.sort_by(|left, right| {
        right
            .count
            .cmp(&left.count)
            .then(left.host.cmp(&right.host))
            .then(left.name.cmp(&right.name))
    });
    list.truncate(TOP_KEYS);
    list
}

fn rank(counts: &BTreeMap<String, u64>) -> Vec<NamedCount> {
    let mut list: Vec<NamedCount> = counts
        .iter()
        .map(|(name, count)| NamedCount {
            name: name.clone(),
            count: *count,
        })
        .collect();
    list.sort_by(|left, right| {
        right
            .count
            .cmp(&left.count)
            .then(left.name.cmp(&right.name))
    });
    list.truncate(TOP_KEYS);
    list
}

fn host_list(hosts: BTreeMap<String, Counters>) -> Vec<HostPoint> {
    let mut list: Vec<HostPoint> = hosts
        .into_iter()
        .map(|(host, counters)| HostPoint {
            host,
            requests: counters.requests,
            bytes: counters.bytes,
            bytes_in: counters.bytes_in,
            s2xx: counters.s2xx,
            s3xx: counters.s3xx,
            s4xx: counters.s4xx,
            s5xx: counters.s5xx,
        })
        .collect();
    list.sort_by_key(|point| std::cmp::Reverse(point.requests));
    list
}

/// GET `/status` over nginx's Unix socket. The socket is inside the data root, so this is
/// the only client nginx has to trust.
async fn fetch_status(path: &Path) -> Option<Connections> {
    let stream = tokio::net::UnixStream::connect(path).await.ok()?;
    let io = hyper_util::rt::TokioIo::new(stream);
    let (mut sender, connection) = hyper::client::conn::http1::handshake(io).await.ok()?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = hyper::Request::builder()
        .method(hyper::Method::GET)
        .uri("/status")
        .header(hyper::header::HOST, "guaita")
        .body(http_body_util::Empty::<hyper::body::Bytes>::new())
        .ok()?;
    let response = sender.send_request(request).await.ok()?;
    let body = response.into_body().collect().await.ok()?.to_bytes();
    parse_status(&String::from_utf8_lossy(&body))
}

/// The three lines `stub_status` writes.
fn parse_status(text: &str) -> Option<Connections> {
    let mut out = Connections {
        at: now_second(),
        ..Default::default()
    };
    let mut seen = false;
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("Active connections:") {
            out.active = rest.trim().parse().ok()?;
            seen = true;
        } else if let Some(rest) = line.strip_prefix("Reading:") {
            // Reading: 1 Writing: 2 Waiting: 3
            let mut parts = rest.split_whitespace();
            out.reading = parts.next()?.parse().ok()?;
            out.writing = parts.nth(1)?.parse().ok()?;
            out.waiting = parts.nth(1)?.parse().ok()?;
            seen = true;
        } else if line.starts_with(|c: char| c.is_ascii_digit()) {
            // 16630948 16630948 31070465
            let mut parts = line.split_whitespace();
            out.accepts = parts.next()?.parse().ok()?;
            out.handled = parts.next()?.parse().ok()?;
            out.requests = parts.next()?.parse().ok()?;
            seen = true;
        }
    }
    seen.then_some(out)
}

/// Reads from `offset` up to the last complete line; returns the text and bytes consumed.
fn read_chunk(path: &Path, offset: u64) -> std::io::Result<(String, u64)> {
    let mut file = std::fs::File::open(path)?;
    file.seek(SeekFrom::Start(offset))?;
    let mut buffer = Vec::new();
    file.take(MAX_READ).read_to_end(&mut buffer)?;
    let last_newline = match buffer.iter().rposition(|byte| *byte == b'\n') {
        Some(index) => index,
        None => return Ok((String::new(), 0)),
    };
    let text = String::from_utf8_lossy(&buffer[..=last_newline]).to_string();
    Ok((text, (last_newline + 1) as u64))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(host: &str, status: u16, bytes: u64) -> Sample<'_> {
        Sample {
            host,
            status,
            bytes,
            bytes_in: 0,
            request_ms: None,
            upstream_ms: None,
            method: None,
            uri: None,
            ip: None,
            proto: None,
            tls: None,
            upstream_status: None,
            ts_ms: None,
            agent: None,
            query: None,
            vid: None,
        }
    }

    fn temp(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("guaita-stats-{}-{name}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        path
    }

    #[test]
    fn parses_the_old_line() {
        let parsed = parse_line("app.local 200 1234").expect("legacy");
        assert_eq!(
            (parsed.host, parsed.status, parsed.bytes),
            ("app.local", 200, 1234)
        );
        assert!(parsed.request_ms.is_none());
        assert_eq!(parse_line("app.local 301 0").map(|s| s.status), Some(301));
        assert!(parse_line("basura").is_none());
        assert!(parse_line("app.local nope 12").is_none());
    }

    #[test]
    fn parses_the_json_line() {
        let raw = r#"{"host":"web.local","status":502,"bytes":0,"rt":0.812,"ut":"0.500, 0.312","method":"GET","uri":"/a b","ip":"192.0.2.7","ua":"nikto/2.5","qs":"id=1"}"#;
        let parsed = parse_line(raw).expect("json");
        assert_eq!(parsed.host, "web.local");
        assert_eq!(parsed.agent, Some("nikto/2.5"));
        assert_eq!(parsed.query, Some("id=1"));
        assert_eq!(parsed.ts_ms, None, "a line without $msec has no time");
        assert_eq!(parsed.status, 502);
        assert_eq!(parsed.method, Some("GET"));
        assert_eq!(parsed.uri, Some("/a b"));
        assert_eq!(parsed.ip, Some("192.0.2.7"));
        assert!((parsed.request_ms.expect("rt") - 812.0).abs() < 0.001);
        assert!((parsed.upstream_ms.expect("ut") - 812.0).abs() < 0.001);
        // No upstream: nginx writes a dash and the sample carries no upstream time.
        let raw = r#"{"host":"web.local","status":200,"bytes":1,"rt":0.001,"ut":"-","method":"GET","uri":"/","ip":"::1"}"#;
        assert!(parse_line(raw).expect("json").upstream_ms.is_none());
        assert!(parse_line(r#"{"host":"","status":200}"#).is_none());
    }

    #[test]
    fn the_log_entries_carry_the_time_of_the_line() {
        let path = temp("entries");
        let text = concat!(
            r#"{"ts":1765026582.123,"host":"a.local","status":404,"method":"GET","uri":"/x","ip":"203.0.113.9","ua":"nikto/2.5","qs":"a=1"}"#,
            "\n",
            // Without a time it cannot be placed in a window.
            r#"{"host":"a.local","status":404,"method":"GET","uri":"/y","ip":"203.0.113.9"}"#,
            "\n",
            "a.local 404 0\n",
        );
        std::fs::write(&path, text).expect("write");
        let entries = log_entries(&path, 100);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].ts_ms, 1_765_026_582_123);
        assert_eq!(entries[0].host, "a.local");
        assert_eq!(entries[0].path, "/x");
        assert_eq!(entries[0].query, "a=1");
        assert_eq!(entries[0].agent, "nikto/2.5");
        // The limit keeps the newest lines.
        assert_eq!(log_entries(&path, 0).len(), 0);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn percentiles_come_from_the_buckets() {
        let mut counts = vec![0u64; BUCKETS];
        for _ in 0..90 {
            counts[bucket(8.0)] += 1;
        }
        for _ in 0..10 {
            counts[bucket(400.0)] += 1;
        }
        assert_eq!(percentile(&counts, 0.50), Some(10));
        assert_eq!(percentile(&counts, 0.95), Some(500));
        assert_eq!(percentile(&[0u64; BUCKETS], 0.95), None);
        assert_eq!(bucket(20_000.0), BUCKETS_MS.len());
    }

    #[test]
    fn aggregates_per_minute_and_builds_history() {
        let stats = TrafficStats::load(&temp("hist"), true);
        // Align to a minute boundary so the three samples fall in known minutes.
        let second = now_second() - (now_second() % 60);
        stats.record(&line("app.local", 200, 100), second);
        stats.record(&line("app.local", 404, 20), second + 5);
        stats.record(&line("otro.local", 500, 50), second + 70);

        let history = stats.history(24);
        assert_eq!(history.totals.requests, 3);
        assert_eq!(history.totals.s2xx, 1);
        assert_eq!(history.totals.s4xx, 1);
        assert_eq!(history.totals.s5xx, 1);
        assert_eq!(history.minutes.len(), 2);
        assert_eq!(history.hosts[0].host, "app.local");
        assert_eq!(history.hosts[0].requests, 2);
    }

    #[test]
    fn minutes_without_traffic_are_zero() {
        let stats = TrafficStats::load(&temp("gaps"), true);
        let second = now_second() - (now_second() % 60);
        stats.record(&line("app.local", 200, 10), second);
        stats.record(&line("app.local", 200, 30), second + 180);

        let history = stats.history(1);
        assert_eq!(history.totals.requests, 2, "the gaps add nothing");
        assert_eq!(history.minutes.len(), 4);
        assert_eq!(history.minutes[0].requests, 1);
        assert_eq!(history.minutes[1].requests, 0);
        assert_eq!(history.minutes[2].requests, 0);
        assert_eq!(history.minutes[3].requests, 1);
    }

    #[test]
    fn the_monitor_reports_latencies_and_top_requests() {
        let stats = TrafficStats::load(&temp("monitor"), true);
        let second = now_second() - (now_second() % 60);
        for _ in 0..4 {
            let sample = Sample {
                host: "web.local",
                status: 200,
                bytes: 100,
                bytes_in: 42,
                request_ms: Some(12.0),
                upstream_ms: Some(8.0),
                method: Some("GET"),
                uri: Some("/panel"),
                ip: Some("192.0.2.7"),
                proto: Some("HTTP/2.0"),
                tls: Some("TLSv1.3"),
                upstream_status: Some("200"),
                ts_ms: None,
                agent: None,
                query: None,
                vid: None,
            };
            stats.record(&sample, second);
        }
        let sample = Sample {
            host: "web.local",
            status: 500,
            bytes: 1,
            bytes_in: 7,
            request_ms: Some(900.0),
            upstream_ms: None,
            method: Some("POST"),
            uri: Some("/api"),
            ip: Some("192.0.2.9"),
            proto: Some("HTTP/1.1"),
            tls: Some(""),
            upstream_status: Some("-"),
            ts_ms: None,
            agent: None,
            query: None,
            vid: None,
        };
        stats.record(&sample, second);

        let monitor = stats.monitor(1, None);
        let point = monitor.minutes.last().expect("a point");
        assert_eq!(point.requests, 5);
        assert_eq!(point.p50_ms, Some(25));
        assert_eq!(point.p95_ms, Some(1000));
        assert_eq!(point.max_ms, Some(900));
        assert_eq!(point.upstream_ms, Some(8));
        assert_eq!(monitor.top_paths[0].name, "GET /panel");
        assert_eq!(monitor.top_paths[0].count, 4);
        assert_eq!(monitor.top_ips.len(), 2);
    }

    #[test]
    fn tops_do_not_grow_without_a_limit() {
        let stats = TrafficStats::load(&temp("tops"), true);
        let second = now_second() - (now_second() % 60);
        for index in 0..(TOP_KEYS + 30) {
            let sample = Sample {
                host: "web.local",
                status: 200,
                bytes: 1,
                bytes_in: 0,
                request_ms: None,
                upstream_ms: None,
                method: Some("GET"),
                uri: Some(&format!("/p{index}")),
                ip: Some("192.0.2.7"),
                proto: None,
                tls: None,
                upstream_status: None,
                ts_ms: None,
                agent: None,
                query: None,
                vid: None,
            };
            stats.record(&sample, second);
        }
        let monitor = stats.monitor(1, None);
        assert!(monitor.top_paths.len() <= TOP_KEYS);
        assert!(monitor.top_ips.len() <= TOP_KEYS);
    }

    #[test]
    fn discards_anything_older_than_a_day() {
        let stats = TrafficStats::load(&temp("prune"), true);
        let now = now_second();
        stats.record(&line("app.local", 200, 1), now - 25 * 3600);
        stats.record(&line("app.local", 200, 1), now);
        let data = stats.inner.lock().unwrap();
        assert_eq!(data.minutes.len(), 1, "the 25 h old minute must be gone");
    }

    #[test]
    fn reads_the_stub_status() {
        let text = "Active connections: 291 \nserver accepts handled requests\n 16630948 16630948 31070465 \nReading: 6 Writing: 179 Waiting: 106 \n";
        let connections = parse_status(text).expect("status");
        assert_eq!(connections.active, 291);
        assert_eq!(connections.accepts, 16_630_948);
        assert_eq!(connections.requests, 31_070_465);
        assert_eq!(connections.reading, 6);
        assert_eq!(connections.writing, 179);
        assert_eq!(connections.waiting, 106);
        assert!(parse_status("nada").is_none());
    }

    /// A sample with every field the JSON line can carry.
    #[allow(clippy::too_many_arguments)]
    fn full<'a>(
        host: &'a str,
        status: u16,
        method: &'a str,
        uri: &'a str,
        ip: &'a str,
        proto: &'a str,
        tls: &'a str,
        upstream_status: &'a str,
    ) -> Sample<'a> {
        Sample {
            host,
            status,
            bytes: 100,
            bytes_in: 40,
            request_ms: Some(5.0),
            upstream_ms: (upstream_status.trim() != "-" && !upstream_status.trim().is_empty())
                .then_some(4.0),
            method: Some(method),
            uri: Some(uri),
            ip: Some(ip),
            proto: Some(proto),
            tls: Some(tls),
            upstream_status: Some(upstream_status),
            ts_ms: None,
            agent: None,
            query: None,
            vid: None,
        }
    }

    #[test]
    fn the_exact_split_of_codes_protocol_and_tls() {
        let stats = TrafficStats::load(&temp("breakdown"), true);
        let second = now_second() - (now_second() % 60);
        stats.record(
            &full(
                "web.local",
                200,
                "GET",
                "/",
                "192.0.2.1",
                "HTTP/2.0",
                "TLSv1.3",
                "200",
            ),
            second,
        );
        stats.record(
            &full(
                "web.local",
                200,
                "GET",
                "/a",
                "192.0.2.1",
                "HTTP/2.0",
                "TLSv1.3",
                "200",
            ),
            second,
        );
        stats.record(
            &full(
                "web.local",
                404,
                "GET",
                "/nada",
                "192.0.2.2",
                "HTTP/1.1",
                "",
                "-",
            ),
            second,
        );

        let monitor = stats.monitor(1, None);
        assert_eq!(monitor.codes[0].code, 200);
        assert_eq!(monitor.codes[0].count, 2);
        assert_eq!(monitor.codes[1].code, 404);
        assert_eq!(monitor.protocols[0].name, "HTTP/2.0");
        assert_eq!(monitor.protocols[0].count, 2);
        // Clear text is its own line, not a missing protocol.
        assert!(
            monitor
                .tls
                .iter()
                .any(|item| item.name == "none" && item.count == 1)
        );
        assert_eq!(monitor.methods[0].name, "GET");
        assert_eq!(monitor.methods[0].count, 3);
        assert_eq!(monitor.totals.bytes_in, 120);
        assert_eq!(monitor.minutes.last().expect("point").bytes_in, 120);
    }

    #[test]
    fn a_502_without_a_response_is_not_a_backend_500() {
        let stats = TrafficStats::load(&temp("upstream"), true);
        let second = now_second() - (now_second() % 60);
        stats.record(
            &full(
                "web.local",
                502,
                "GET",
                "/",
                "192.0.2.1",
                "HTTP/1.1",
                "",
                "-",
            ),
            second,
        );
        stats.record(
            &full(
                "web.local",
                500,
                "GET",
                "/",
                "192.0.2.1",
                "HTTP/1.1",
                "",
                "500",
            ),
            second,
        );
        stats.record(
            &full(
                "web.local",
                200,
                "GET",
                "/",
                "192.0.2.1",
                "HTTP/1.1",
                "",
                "200",
            ),
            second,
        );

        let monitor = stats.monitor(1, None);
        assert_eq!(monitor.upstream.requests, 2, "two lines saw an upstream");
        assert_eq!(monitor.upstream.errors, 1, "the backend answered 500");
        assert_eq!(monitor.upstream.gateways, 1, "the backend gave no answer");
    }

    #[test]
    fn the_host_filter_isolates_the_series_and_tops() {
        let stats = TrafficStats::load(&temp("filter"), true);
        let second = now_second() - (now_second() % 60);
        stats.record(
            &full(
                "a.local",
                200,
                "GET",
                "/a",
                "192.0.2.1",
                "HTTP/1.1",
                "",
                "-",
            ),
            second,
        );
        stats.record(
            &full(
                "a.local",
                200,
                "GET",
                "/a",
                "192.0.2.1",
                "HTTP/1.1",
                "",
                "-",
            ),
            second,
        );
        stats.record(
            &full(
                "b.local",
                500,
                "POST",
                "/b",
                "192.0.2.2",
                "HTTP/1.1",
                "",
                "-",
            ),
            second,
        );

        let all = stats.monitor(1, None);
        assert_eq!(all.totals.requests, 3);
        assert_eq!(all.hosts.len(), 2);

        let only = stats.monitor(1, Some("a.local"));
        assert_eq!(only.host.as_deref(), Some("a.local"));
        assert_eq!(only.totals.requests, 2);
        assert_eq!(only.totals.s5xx, 0);
        assert_eq!(only.minutes.last().expect("point").requests, 2);
        // The selector still has every host, so it does not collapse to the chosen one.
        assert_eq!(only.hosts.len(), 2);
        assert_eq!(only.top_paths[0].name, "GET /a");
        assert_eq!(only.top_ips[0].name, "192.0.2.1");
    }

    #[test]
    fn a_host_scan_does_not_inflate_the_snapshot() {
        let stats = TrafficStats::load(&temp("hosts-cap"), true);
        let second = now_second() - (now_second() % 60);
        for index in 0..(MAX_HOSTS + 5) {
            let host = format!("scan-{index}.local");
            stats.record(&line(&host, 404, 1), second);
        }
        let monitor = stats.monitor(1, None);
        assert_eq!(monitor.totals.requests, (MAX_HOSTS + 5) as u64);
        // The overflow shares one bucket instead of growing the map without limit.
        assert!(monitor.hosts.len() <= MAX_HOSTS + 1);
        assert!(monitor.hosts.iter().any(|row| row.host == OTHER_HOST));
    }

    #[test]
    fn the_busiest_paths_and_addresses_survive_a_restart() {
        let path = temp("tops-restart");
        let stats = TrafficStats::load(&path, true);
        let mut sample = line("web.local", 200, 10);
        sample.method = Some("GET");
        sample.uri = Some("/panel");
        sample.ip = Some("198.51.100.4");
        stats.record(&sample, now_second());
        stats.snapshot();
        assert!(path.exists(), "the snapshot reached the disk");

        // The ranking used to be live only: after a restart the panel had an empty list for an
        // hour even though the minutes came back.
        let restarted = TrafficStats::load(&path, true);
        let monitor = restarted.monitor(1, None);
        assert_eq!(monitor.top_paths[0].name, "GET /panel");
        assert_eq!(monitor.top_ips[0].name, "198.51.100.4");
        assert!(!restarted.history(1).minutes.is_empty());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_snapshot_written_before_the_ranking_existed_still_loads() {
        let path = temp("old-snapshot");
        std::fs::write(&path, r#"{"version":2,"minutes":{}}"#).expect("write");
        let stats = TrafficStats::load(&path, true);
        assert_eq!(stats.monitor(1, None).totals.requests, 0);
        assert!(stats.monitor(1, None).top_ips.is_empty());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn with_the_history_off_nothing_is_written_and_the_file_goes() {
        let path = temp("history-off");
        let stats = TrafficStats::load(&path, true);
        stats.record(&line("web.local", 200, 5), now_second());
        stats.snapshot();
        assert!(path.exists());

        stats.set_persist(false);
        assert!(!stats.persists());
        assert!(!path.exists(), "turning it off removes what was written");

        // Counting keeps working in memory; the disk stays empty.
        stats.record(&line("web.local", 200, 5), now_second());
        stats.snapshot();
        assert!(!path.exists());
        assert!(stats.monitor(1, None).totals.requests > 0);

        // And a boot with the preference off does not restore what is already there.
        std::fs::write(&path, r#"{"version":2,"minutes":{}}"#).expect("write");
        let off = TrafficStats::load(&path, false);
        assert_eq!(off.monitor(1, None).totals.requests, 0);
        assert!(!off.persists());
        let _ = std::fs::remove_file(&path);
    }
}
