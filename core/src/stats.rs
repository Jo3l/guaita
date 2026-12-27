// SPDX-License-Identifier: GPL-3.0-only
//! Traffic history: nginx writes one JSON line per request to `logs/nginx-traffic.log`
//! (`ts`, `host`, `status`, `bytes`, `in`, `rt`, `ut`, `method`, `uri`, `ip`, `proto`, `tls`,
//! `us`, `ua`, `qs`) and this module folds it into per-minute counters, per host. The snapshot
//! lives in `stats.json` so the panel survives restarts; no bodies, no per-request rows, and the
//! top talkers stay in memory.
//!
//! The same lines feed the rules that work without inspection (`server::rules_from_log`) and the
//! rule simulator, which reads [`log_entries`] instead of the core's own flows.

use std::cmp::Ordering as CmpOrdering;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use http_body_util::BodyExt;
use serde::{Deserialize, Serialize};

use crate::muted::{MutedStore, normalize_ip};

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
/// Complete recent requests kept in memory for the Access Logs page, the live tail and the IP
/// inspector. The traffic log on disk remains the archive; this is the live view.
const RECENT_MAX: usize = 5000;
/// Approximate byte ceiling for those entries, so long URLs and user agents cannot grow memory.
const RECENT_BYTES: usize = 4 * 1024 * 1024;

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
    /// GeoLite2 breakdowns when a City/ASN database is loaded; bounded like the other maps.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    countries: BTreeMap<String, u32>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    cities: BTreeMap<String, u32>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    asns: BTreeMap<String, u32>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    asn_classes: BTreeMap<String, u32>,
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

    /// Snapshots written before `asn_classes` existed still carry the asns map: rebuild the class
    /// totals from it so Traffic origin and Top ASNs agree until those minutes age out.
    fn backfill_asn_classes(&mut self) {
        if !self.asn_classes.is_empty() || self.asns.is_empty() {
            return;
        }
        for (key, count) in &self.asns {
            let asn = key
                .strip_prefix("AS")
                .and_then(|rest| rest.split('|').next())
                .and_then(|number| number.parse::<u32>().ok());
            let label = crate::asn::classify_label(asn);
            if !label.is_empty() {
                let slot = self.asn_classes.entry(label).or_default();
                *slot = slot.saturating_add(*count);
            }
        }
    }

    fn add_geo(&mut self, geo: &crate::geoip::GeoData) {
        let code = geo.country_code.trim();
        let city = geo.city.trim();
        if !code.is_empty() && code.len() <= 80 {
            bump(&mut self.countries, &code.to_ascii_uppercase());
            if !city.is_empty() && city.len() <= 80 {
                bump(
                    &mut self.cities,
                    &format!("{}|{}", code.to_ascii_uppercase(), city),
                );
            }
        }
        if let Some(asn) = geo.asn {
            let org = geo.asn_org.trim();
            let key = if org.is_empty() {
                format!("AS{asn}")
            } else {
                format!("AS{asn}|{}", clip_text(org, 60))
            };
            bump(&mut self.asns, &key);
            if !geo.asn_class.is_empty() {
                bump(&mut self.asn_classes, &geo.asn_class);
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
        for (map, other_map) in [
            (&mut self.countries, &other.countries),
            (&mut self.cities, &other.cities),
            (&mut self.asns, &other.asns),
            (&mut self.asn_classes, &other.asn_classes),
        ] {
            for (key, count) in other_map {
                let slot = map.entry(key.clone()).or_default();
                *slot = slot.saturating_add(*count);
            }
        }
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
    /// User agents and referrers of the live window. Not persisted: they are cheap to rebuild
    /// from the log and doubling every minute's map on disk is not worth the restart.
    #[serde(skip)]
    agents: BTreeMap<String, u32>,
    #[serde(skip)]
    referers: BTreeMap<String, u32>,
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

#[derive(Debug, Clone, Serialize)]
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

/// An ASN in the busiest ranking, with its hosting/datacenter classification.
#[derive(Debug, Serialize)]
pub struct TopAsn {
    pub name: String,
    pub count: u64,
    /// `hosting`, `other`, or empty when the key had no parseable ASN.
    pub class: String,
}

/// Network origin over the window: requests that carried an ASN, split into hosting/datacenter
/// networks (the embedded bad-asn-list) and everything else. Coverage is the difference against
/// the totals, not a hidden percentage.
#[derive(Debug, Default, Serialize)]
pub struct TrafficOrigin {
    pub requests: u64,
    pub hosting: u64,
    pub other: u64,
}

#[derive(Debug, Clone, Serialize)]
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
    pub top_agents: Vec<NamedCount>,
    pub top_referers: Vec<NamedCount>,
    /// Over the window when GeoLite2 is configured; empty without a database.
    pub top_countries: Vec<NamedCount>,
    pub top_cities: Vec<NamedCount>,
    pub top_asns: Vec<TopAsn>,
    pub traffic_origin: TrafficOrigin,
    pub geo_enabled: bool,
    pub connections: Connections,
    pub retain_minutes: i64,
    pub top_minutes: i64,
    /// The host the series belong to; `None` means every host.
    pub host: Option<String>,
}

/// One complete request from the traffic log, kept in memory for the Access Logs page and the
/// IP inspector. Every string is clipped when stored, so a hostile URL cannot fill memory.
#[derive(Debug, Clone, Serialize)]
pub struct RequestEntry {
    pub id: u64,
    pub ts_ms: u64,
    pub host: String,
    pub status: u16,
    pub bytes: u64,
    pub bytes_in: u64,
    pub rt_ms: Option<f64>,
    pub ut_ms: Option<f64>,
    pub method: String,
    pub uri: String,
    pub query: String,
    pub ip: String,
    pub proto: String,
    pub tls: String,
    pub upstream_status: String,
    pub agent: String,
    pub referer: String,
    pub user: String,
    pub vid: String,
    pub connection: Option<u64>,
    pub country_code: String,
    pub country: String,
    pub city: String,
    pub asn: Option<u32>,
    pub asn_org: String,
    pub asn_class: String,
}

/// Filters of the Access Logs page. Empty options are ignored; `ip` accepts a full address or
/// a fragment, and an explicit `ip` also shows muted addresses, as the reference product does.
#[derive(Debug, Clone, Default)]
pub struct RequestQuery {
    pub host: Option<String>,
    pub ip: Option<String>,
    pub status: Option<String>,
    pub method: Option<String>,
    pub path: Option<String>,
    pub search: Option<String>,
    pub agent: Option<String>,
    pub proto: Option<String>,
    pub tls: Option<String>,
    /// `ok`, `bad` or `none` (what the upstream answered).
    pub upstream: Option<String>,
    pub min_ms: Option<f64>,
    pub max_ms: Option<f64>,
    pub country: Option<String>,
    pub city: Option<String>,
    pub asn: Option<String>,
    pub asn_org: Option<String>,
    /// `hosting` or `other` from the embedded bad-asn-list.
    pub asn_class: Option<String>,
    /// Live tail: only entries newer than this id, oldest first.
    pub after: Option<u64>,
    pub sort: Option<String>,
    pub order: Option<String>,
    pub page: Option<usize>,
    pub page_size: Option<usize>,
    pub include_muted: bool,
}

#[derive(Debug, Serialize)]
pub struct RequestsPage {
    pub entries: Vec<RequestEntry>,
    pub total: usize,
    pub page: usize,
    pub page_size: usize,
    /// Highest id in the ring, so a live tail knows where to continue.
    pub latest_id: u64,
    /// Hosts that appear in the ring, for the host selector.
    pub hosts: Vec<String>,
    /// Country codes seen in the ring (GeoLite2), for the country selector.
    pub countries: Vec<String>,
    pub max_entries: usize,
}

/// What the IP inspector shows about one address, built from the recent request ring.
#[derive(Debug, Serialize)]
pub struct IpProfile {
    pub ip: String,
    pub requests: u64,
    pub bytes: u64,
    pub bytes_in: u64,
    pub errors: u64,
    pub first_ts: Option<u64>,
    pub last_ts: Option<u64>,
    pub statuses: Vec<CodeCount>,
    pub methods: Vec<NamedCount>,
    pub protocols: Vec<NamedCount>,
    pub tls: Vec<NamedCount>,
    pub hosts: Vec<NamedCount>,
    pub top_paths: Vec<NamedCount>,
    pub top_agents: Vec<NamedCount>,
    pub top_referers: Vec<NamedCount>,
    pub recent: Vec<RequestEntry>,
    pub muted: bool,
    pub muted_by: Vec<String>,
    pub geo: Option<crate::geoip::GeoData>,
}

/// Last request of an IP in the map view, enough for the location card.
#[derive(Debug, Clone, Serialize)]
pub struct MapLastRequest {
    pub ts_ms: u64,
    pub host: String,
    pub method: String,
    pub uri: String,
    pub query: String,
    pub status: u16,
}

/// One address on the map: everything the recent ring knows about it, so the panel can locate
/// it (server GeoLite2 or the browser lookup) and group addresses into places.
#[derive(Debug, Clone, Serialize)]
pub struct MapIpEntry {
    pub ip: String,
    pub requests: u64,
    pub bytes: u64,
    pub bytes_in: u64,
    pub errors: u64,
    pub statuses: Vec<CodeCount>,
    pub hosts: Vec<NamedCount>,
    pub top_paths: Vec<NamedCount>,
    pub first_ts: Option<u64>,
    pub last_ts: Option<u64>,
    pub last: Option<MapLastRequest>,
    /// Filled when the core has the location data; the panel resolves through
    /// `/api/system/geoip/lookup`.
    pub geo: Option<crate::geoip::GeoData>,
}

/// Payload of `GET /api/stats/map`.
#[derive(Debug, Serialize)]
pub struct MapResponse {
    pub ips: Vec<MapIpEntry>,
    pub totals: Counters,
    /// Distinct addresses in the window before the cap on `ips`.
    pub unique_ips: usize,
    pub from_ms: u64,
    pub to_ms: u64,
    pub geo_enabled: bool,
}

/// One request combination for the Traffic flow diagram. The panel resolves the address to a
/// country and ASN through the core's location data and ranks the top five per dimension.
#[derive(Debug, Clone, Serialize)]
pub struct TrafficFlowCell {
    pub ip: String,
    pub host: String,
    /// `2xx`, `3xx`, `4xx`, `5xx` or `other`.
    pub status: String,
    pub hits: u64,
    /// Stored GeoLite2 country code when the request carried one; empty otherwise.
    pub country_code: String,
    pub asn: Option<u32>,
}

/// Payload of `GET /api/stats/traffic-flow`.
#[derive(Debug, Serialize)]
pub struct TrafficFlowResponse {
    pub cells: Vec<TrafficFlowCell>,
    pub total: u64,
    pub from_ms: u64,
    pub to_ms: u64,
    pub geo_enabled: bool,
    pub truncated: bool,
}

#[derive(Default)]
struct Recent {
    entries: VecDeque<RequestEntry>,
    bytes: usize,
    next_id: u64,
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
    recent: Mutex<Recent>,
    connections: Mutex<Connections>,
    /// Optional server-side GeoLite2 lookups; attached once at boot when the store exists.
    geo: RwLock<Option<Arc<crate::geoip::GeoIpStore>>>,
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
    /// `$http_referer`.
    pub referer: Option<&'a str>,
    /// `$remote_user`.
    pub user: Option<&'a str>,
    /// `$connection`: matches an error log line to its request.
    pub connection: Option<u64>,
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
    /// `$http_referer`.
    #[serde(default, rename = "ref")]
    referer: Option<&'a str>,
    /// `$remote_user`.
    #[serde(default)]
    user: Option<&'a str>,
    /// `$connection`, quoted in the JSON line.
    #[serde(default)]
    conn: Option<&'a str>,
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
            referer: parsed.referer,
            user: parsed.user,
            connection: parsed.conn.and_then(|raw| raw.trim().parse::<u64>().ok()),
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
        referer: None,
        user: None,
        connection: None,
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
                host.backfill_asn_classes();
            }
        }
        // The ranking is a live window: after a long downtime it is older than the window itself.
        let oldest = now_second() / 60 - TOP_MINUTES;
        snapshot.tops.retain(|minute, _| *minute >= oldest);
        Self {
            path: path.to_path_buf(),
            inner: Mutex::new(snapshot),
            recent: Mutex::new(Recent::default()),
            connections: Mutex::new(Connections::default()),
            geo: RwLock::new(None),
            dirty: AtomicBool::new(false),
            persist: AtomicBool::new(persist),
        }
    }

    /// Attaches the optional GeoLite2 store; all lookups go through it from then on.
    pub fn attach_geo(&self, geo: Arc<crate::geoip::GeoIpStore>) {
        if let Ok(mut slot) = self.geo.write() {
            *slot = Some(geo);
        }
    }

    fn geo_enabled(&self) -> bool {
        self.geo
            .read()
            .ok()
            .and_then(|slot| slot.clone())
            .is_some_and(|store| store.enabled())
    }

    fn lookup_geo(&self, ip: Option<&str>) -> Option<crate::geoip::GeoData> {
        let ip = ip?;
        let store = self.geo.read().ok()?.clone()?;
        store.lookup(ip)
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
        let geo = self.lookup_geo(sample.ip);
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
        let host_minute = entry.hosts.entry(key).or_default();
        host_minute.add(sample);
        if let Some(geo) = &geo {
            host_minute.add_geo(geo);
        }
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
                if let Some(agent) = sample.agent.filter(|value| !value.is_empty()) {
                    let clipped = clip_text(agent, 120);
                    bump(&mut entry.agents, &clipped);
                }
                if let Some(referer) = sample.referer.filter(|value| !value.is_empty()) {
                    let clipped = clip_text(referer, 200);
                    bump(&mut entry.referers, &clipped);
                }
            }
        }
        self.dirty.store(true, Ordering::Relaxed);
        drop(data);
        self.push_recent(sample, geo.as_ref());
    }

    /// Adds one request to the bounded recent ring. Lines from the old format (no time or no
    /// address) cannot be placed or attributed, so they are skipped here and still counted.
    fn push_recent(&self, sample: &Sample<'_>, geo: Option<&crate::geoip::GeoData>) {
        let (Some(ts_ms), Some(ip), Some(method), Some(uri)) =
            (sample.ts_ms, sample.ip, sample.method, sample.uri)
        else {
            return;
        };
        if ip.is_empty() || method.is_empty() || uri.is_empty() {
            return;
        }
        let mut entry = RequestEntry {
            id: 0,
            ts_ms,
            host: clip_text(sample.host, 255),
            status: sample.status,
            bytes: sample.bytes,
            bytes_in: sample.bytes_in,
            rt_ms: sample.request_ms,
            ut_ms: sample.upstream_ms,
            method: clip_text(method, 32),
            uri: clip_text(uri, 1024),
            query: clip_text(sample.query.unwrap_or(""), 1024),
            ip: clip_text(ip, 64),
            proto: clip_text(sample.proto.unwrap_or(""), 16),
            tls: clip_text(sample.tls.unwrap_or(""), 16),
            upstream_status: clip_text(sample.upstream_status.unwrap_or(""), 64),
            agent: clip_text(sample.agent.unwrap_or(""), 256),
            referer: clip_text(sample.referer.unwrap_or(""), 512),
            user: clip_text(sample.user.unwrap_or(""), 128),
            vid: clip_text(sample.vid.unwrap_or(""), 160),
            connection: sample.connection,
            country_code: clip_text(geo.map(|g| g.country_code.as_str()).unwrap_or(""), 2),
            country: clip_text(geo.map(|g| g.country.as_str()).unwrap_or(""), 80),
            city: clip_text(geo.map(|g| g.city.as_str()).unwrap_or(""), 80),
            asn: geo.and_then(|g| g.asn),
            asn_org: clip_text(geo.map(|g| g.asn_org.as_str()).unwrap_or(""), 120),
            asn_class: clip_text(geo.map(|g| g.asn_class.as_str()).unwrap_or(""), 16),
        };
        let Ok(mut recent) = self.recent.lock() else {
            return;
        };
        recent.next_id += 1;
        entry.id = recent.next_id;
        recent.bytes += entry_size(&entry);
        recent.entries.push_back(entry);
        while recent.entries.len() > RECENT_MAX || recent.bytes > RECENT_BYTES {
            let Some(old) = recent.entries.pop_front() else {
                break;
            };
            recent.bytes = recent.bytes.saturating_sub(entry_size(&old));
        }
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
            let len = std::fs::metadata(&log).map(|meta| meta.len()).unwrap_or(0);
            let mut offset = if has_history {
                if len > 0 {
                    let start = len.saturating_sub(2 * 1024 * 1024);
                    let path = log.clone();
                    let text =
                        tokio::task::spawn_blocking(move || read_tail_range(&path, start, len))
                            .await
                            .unwrap_or_default();
                    for line in text.lines() {
                        if let Some(sample) = parse_line(line) {
                            let geo = self.lookup_geo(sample.ip);
                            self.push_recent(&sample, geo.as_ref());
                        }
                    }
                }
                len
            } else {
                len.saturating_sub(MAX_READ)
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
        self.monitor_with(hours, host, None)
    }

    /// Same as [`monitor`] but hiding the addresses on the muted list from the busiest-IP
    /// ranking. The series and the path ranking are aggregates with no per-IP contribution, so
    /// muting is a view filter on the list that can honour it.
    pub fn monitor_with(
        &self,
        hours: i64,
        host: Option<&str>,
        muted: Option<&MutedStore>,
    ) -> Monitor {
        let dense = self.dense(hours, host);
        let (top_paths, top_ips, top_agents, top_referers) = self.tops(host, muted);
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
            top_agents,
            top_referers,
            top_countries: rank_u32(&dense.window.countries),
            top_cities: rank_u32(&dense.window.cities),
            top_asns: rank_asns(&dense.window.asns),
            traffic_origin: TrafficOrigin {
                requests: dense
                    .window
                    .asn_classes
                    .values()
                    .map(|count| u64::from(*count))
                    .sum(),
                hosting: dense
                    .window
                    .asn_classes
                    .get("hosting")
                    .map(|count| u64::from(*count))
                    .unwrap_or(0),
                other: dense
                    .window
                    .asn_classes
                    .get("other")
                    .map(|count| u64::from(*count))
                    .unwrap_or(0),
            },
            geo_enabled: self.geo_enabled(),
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

    fn tops(
        &self,
        host: Option<&str>,
        muted: Option<&MutedStore>,
    ) -> (
        Vec<TopPath>,
        Vec<NamedCount>,
        Vec<NamedCount>,
        Vec<NamedCount>,
    ) {
        let Ok(data) = self.inner.lock() else {
            return (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        };
        let mut paths: BTreeMap<(String, String), u64> = BTreeMap::new();
        let mut ips: BTreeMap<String, u64> = BTreeMap::new();
        let mut agents: BTreeMap<String, u64> = BTreeMap::new();
        let mut referers: BTreeMap<String, u64> = BTreeMap::new();
        for by_host in data.tops.values() {
            for (name, entry) in by_host {
                if host.is_some_and(|wanted| wanted != name) {
                    continue;
                }
                for (path, count) in &entry.paths {
                    *paths.entry((name.clone(), path.clone())).or_default() += u64::from(*count);
                }
                for (ip, count) in &entry.ips {
                    if muted.is_some_and(|store| store.is_muted(ip)) {
                        continue;
                    }
                    *ips.entry(ip.clone()).or_default() += u64::from(*count);
                }
                for (agent, count) in &entry.agents {
                    *agents.entry(agent.clone()).or_default() += u64::from(*count);
                }
                for (referer, count) in &entry.referers {
                    *referers.entry(referer.clone()).or_default() += u64::from(*count);
                }
            }
        }
        (
            rank_paths(&paths),
            rank(&ips),
            rank(&agents),
            rank(&referers),
        )
    }
}

/// Cap of addresses in the map payload: the map lives from the recent ring, and the busiest
/// five hundred already cover what a map can draw legibly.
const MAP_MAX_IPS: usize = 500;
/// Cap of request combinations in the traffic flow payload.
const FLOW_MAX_CELLS: usize = 6000;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0)
}

/// `2xx`, `3xx`, `4xx`, `5xx`, or `other` for codes outside the five HTTP classes.
fn status_class(status: u16) -> &'static str {
    match status {
        200..=299 => "2xx",
        300..=399 => "3xx",
        400..=499 => "4xx",
        500..=599 => "5xx",
        _ => "other",
    }
}

impl TrafficStats {
    /// How many requests in the recent ring came from a hidden gateway (Docker's bridge or the
    /// router). Returns the busiest one, or `None` when traffic arrives with real addresses.
    pub fn hidden_traffic(&self) -> Option<(String, u64)> {
        let recent = self.recent.lock().ok()?;
        let mut counts: std::collections::HashMap<&str, u64> = std::collections::HashMap::new();
        for entry in &recent.entries {
            if let Ok(addr) = entry.ip.parse::<std::net::IpAddr>()
                && crate::net::is_hidden_gateway(addr)
            {
                *counts.entry(entry.ip.as_str()).or_default() += 1;
            }
        }
        counts
            .into_iter()
            .max_by_key(|(_, count)| *count)
            .map(|(ip, count)| (ip.to_string(), count))
    }

    /// Everything the map needs from the recent request ring, grouped by address. The panel
    /// locates each address through the core's location data and folds them into locations; muted
    /// addresses are hidden like in the busiest-IP ranking.
    pub fn traffic_map(&self, hours: i64, host: Option<&str>, muted: &MutedStore) -> MapResponse {
        let hours = hours.clamp(1, 24);
        let to_ms = now_ms();
        let from_ms = to_ms.saturating_sub(hours as u64 * 3_600_000);
        let entries: Vec<RequestEntry> = self
            .recent
            .lock()
            .map(|recent| {
                recent
                    .entries
                    .iter()
                    .filter(|entry| {
                        entry.ts_ms >= from_ms
                            && host.is_none_or(|wanted| wanted == entry.host)
                            && !muted.is_muted(&entry.ip)
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();

        struct Agg {
            requests: u64,
            bytes: u64,
            bytes_in: u64,
            errors: u64,
            statuses: BTreeMap<u16, u64>,
            hosts: BTreeMap<String, u64>,
            paths: BTreeMap<String, u64>,
            first_ts: Option<u64>,
            last_ts: Option<u64>,
            last: Option<(u64, u64, MapLastRequest)>,
        }

        let mut totals = Counters::default();
        let mut map: BTreeMap<String, Agg> = BTreeMap::new();
        for entry in &entries {
            totals.requests += 1;
            totals.bytes += entry.bytes;
            totals.bytes_in += entry.bytes_in;
            match entry.status {
                200..=299 => totals.s2xx += 1,
                300..=399 => totals.s3xx += 1,
                400..=499 => totals.s4xx += 1,
                500..=599 => totals.s5xx += 1,
                _ => {}
            }
            let agg = map.entry(entry.ip.clone()).or_insert_with(|| Agg {
                requests: 0,
                bytes: 0,
                bytes_in: 0,
                errors: 0,
                statuses: BTreeMap::new(),
                hosts: BTreeMap::new(),
                paths: BTreeMap::new(),
                first_ts: None,
                last_ts: None,
                last: None,
            });
            agg.requests += 1;
            agg.bytes += entry.bytes;
            agg.bytes_in += entry.bytes_in;
            if entry.status >= 400 {
                agg.errors += 1;
            }
            *agg.statuses.entry(entry.status).or_default() += 1;
            *agg.hosts.entry(entry.host.clone()).or_default() += 1;
            *agg.paths
                .entry(format!("{} {}", entry.method, entry.uri))
                .or_default() += 1;
            agg.first_ts = Some(agg.first_ts.map_or(entry.ts_ms, |ts| ts.min(entry.ts_ms)));
            agg.last_ts = Some(agg.last_ts.map_or(entry.ts_ms, |ts| ts.max(entry.ts_ms)));
            let newer = agg
                .last
                .as_ref()
                .is_none_or(|(ts, id, _)| (entry.ts_ms, entry.id) > (*ts, *id));
            if newer {
                agg.last = Some((
                    entry.ts_ms,
                    entry.id,
                    MapLastRequest {
                        ts_ms: entry.ts_ms,
                        host: entry.host.clone(),
                        method: entry.method.clone(),
                        uri: entry.uri.clone(),
                        query: entry.query.clone(),
                        status: entry.status,
                    },
                ));
            }
        }

        let unique_ips = map.len();
        let mut ips: Vec<MapIpEntry> = map
            .into_iter()
            .map(|(ip, agg)| MapIpEntry {
                ip,
                requests: agg.requests,
                bytes: agg.bytes,
                bytes_in: agg.bytes_in,
                errors: agg.errors,
                statuses: codes(&agg.statuses),
                hosts: rank(&agg.hosts),
                top_paths: rank(&agg.paths),
                first_ts: agg.first_ts,
                last_ts: agg.last_ts,
                last: agg.last.map(|(_, _, last)| last),
                geo: None,
            })
            .collect();
        ips.sort_by(|left, right| {
            right
                .requests
                .cmp(&left.requests)
                .then(left.ip.cmp(&right.ip))
        });
        ips.truncate(MAP_MAX_IPS);
        for entry in &mut ips {
            entry.geo = self.lookup_geo(Some(entry.ip.as_str()));
        }
        MapResponse {
            ips,
            totals,
            unique_ips,
            from_ms,
            to_ms,
            geo_enabled: self.geo_enabled(),
        }
    }

    /// Aggregated combinations of address, host and response class for the traffic flow
    /// diagram. Addresses keep their stored GeoLite2 fields when present; the panel resolves
    /// the rest in the browser, so the flow works with and without a database.
    pub fn traffic_flow(
        &self,
        hours: i64,
        host: Option<&str>,
        muted: &MutedStore,
    ) -> TrafficFlowResponse {
        let hours = hours.clamp(1, 24);
        let to_ms = now_ms();
        let from_ms = to_ms.saturating_sub(hours as u64 * 3_600_000);
        let entries: Vec<RequestEntry> = self
            .recent
            .lock()
            .map(|recent| {
                recent
                    .entries
                    .iter()
                    .filter(|entry| {
                        entry.ts_ms >= from_ms
                            && host.is_none_or(|wanted| wanted == entry.host)
                            && !muted.is_muted(&entry.ip)
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();

        type Key = (String, String, String);
        let mut buckets: BTreeMap<Key, (u64, String, Option<u32>)> = BTreeMap::new();
        let mut total = 0u64;
        for entry in &entries {
            total += 1;
            let key = (
                entry.ip.clone(),
                entry.host.clone(),
                status_class(entry.status).to_string(),
            );
            let slot = buckets
                .entry(key)
                .or_insert_with(|| (0, entry.country_code.clone(), entry.asn));
            slot.0 += 1;
            if slot.1.is_empty() && !entry.country_code.is_empty() {
                slot.1 = entry.country_code.clone();
            }
            if slot.2.is_none() {
                slot.2 = entry.asn;
            }
        }
        let mut cells: Vec<TrafficFlowCell> = buckets
            .into_iter()
            .map(
                |((ip, host, status), (hits, country_code, asn))| TrafficFlowCell {
                    ip,
                    host,
                    status,
                    hits,
                    country_code,
                    asn,
                },
            )
            .collect();
        cells.sort_by(|left, right| {
            right
                .hits
                .cmp(&left.hits)
                .then(left.ip.cmp(&right.ip))
                .then(left.host.cmp(&right.host))
                .then(left.status.cmp(&right.status))
        });
        let truncated = cells.len() > FLOW_MAX_CELLS;
        cells.truncate(FLOW_MAX_CELLS);
        TrafficFlowResponse {
            cells,
            total,
            from_ms,
            to_ms,
            geo_enabled: self.geo_enabled(),
            truncated,
        }
    }
}

impl TrafficStats {
    /// Filters, sorts and pages the recent request ring for the Access Logs page.
    pub fn requests(&self, query: &RequestQuery, muted: &MutedStore) -> RequestsPage {
        let page_size = query.page_size.unwrap_or(50).clamp(1, 500);
        let page = query.page.unwrap_or(1).max(1);
        let Ok(recent) = self.recent.lock() else {
            return RequestsPage {
                entries: Vec::new(),
                total: 0,
                page,
                page_size,
                latest_id: 0,
                hosts: Vec::new(),
                countries: Vec::new(),
                max_entries: RECENT_MAX,
            };
        };
        let latest_id = recent.entries.back().map(|entry| entry.id).unwrap_or(0);
        let hosts: Vec<String> = recent
            .entries
            .iter()
            .map(|entry| entry.host.as_str())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(str::to_string)
            .collect();
        let countries: Vec<String> = recent
            .entries
            .iter()
            .filter(|entry| !entry.country_code.is_empty())
            .map(|entry| entry.country_code.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let after = query.after;
        let mut matching: Vec<&RequestEntry> = recent
            .entries
            .iter()
            .filter(|entry| after.is_none_or(|id| entry.id > id))
            .filter(|entry| matches_request(entry, query, muted))
            .collect();
        let total = matching.len();
        let entries: Vec<RequestEntry> = if after.is_some() {
            matching.sort_by_key(|entry| entry.id);
            matching.into_iter().take(page_size).cloned().collect()
        } else {
            let sort = query.sort.as_deref().unwrap_or("ts");
            let desc = query.order.as_deref() != Some("asc");
            matching.sort_by(|left, right| {
                let ord = compare_requests(left, right, sort);
                if desc { ord.reverse() } else { ord }
            });
            let start = (page - 1).saturating_mul(page_size);
            matching
                .into_iter()
                .skip(start)
                .take(page_size)
                .cloned()
                .collect()
        };
        RequestsPage {
            entries,
            total,
            page,
            page_size,
            latest_id,
            hosts,
            countries,
            max_entries: RECENT_MAX,
        }
    }

    /// Everything the IP inspector shows for one address, from the recent request ring.
    pub fn ip_profile(&self, ip: &str, muted: &MutedStore) -> IpProfile {
        self.ip_profile_with_hours(ip, None, muted)
    }

    /// Same as [`ip_profile`], narrowed to the last `hours` when provided so the inspector
    /// page's range picker works over the retained requests.
    pub fn ip_profile_with_hours(
        &self,
        ip: &str,
        hours: Option<i64>,
        muted: &MutedStore,
    ) -> IpProfile {
        let from_ms = hours.map(|value| {
            let hours = value.clamp(1, 24);
            now_ms().saturating_sub(hours as u64 * 3_600_000)
        });
        let matching: Vec<RequestEntry> = self
            .recent
            .lock()
            .map(|recent| {
                recent
                    .entries
                    .iter()
                    .filter(|entry| same_address(ip, &entry.ip))
                    .filter(|entry| from_ms.is_none_or(|from| entry.ts_ms >= from))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        let mut statuses: BTreeMap<u16, u64> = BTreeMap::new();
        let mut methods: BTreeMap<String, u64> = BTreeMap::new();
        let mut protocols: BTreeMap<String, u64> = BTreeMap::new();
        let mut tls: BTreeMap<String, u64> = BTreeMap::new();
        let mut hosts: BTreeMap<String, u64> = BTreeMap::new();
        let mut paths: BTreeMap<String, u64> = BTreeMap::new();
        let mut agents: BTreeMap<String, u64> = BTreeMap::new();
        let mut referers: BTreeMap<String, u64> = BTreeMap::new();
        let mut total_bytes = 0u64;
        let mut total_bytes_in = 0u64;
        let mut errors = 0u64;
        let mut first_ts: Option<u64> = None;
        let mut last_ts: Option<u64> = None;
        for entry in &matching {
            *statuses.entry(entry.status).or_default() += 1;
            *methods.entry(entry.method.clone()).or_default() += 1;
            if !entry.proto.is_empty() {
                *protocols.entry(entry.proto.clone()).or_default() += 1;
            }
            let tls_name = if entry.tls.is_empty() {
                "none"
            } else {
                entry.tls.as_str()
            };
            *tls.entry(tls_name.to_string()).or_default() += 1;
            *hosts.entry(entry.host.clone()).or_default() += 1;
            *paths
                .entry(format!("{} {}", entry.method, entry.uri))
                .or_default() += 1;
            if !entry.agent.is_empty() {
                *agents.entry(entry.agent.clone()).or_default() += 1;
            }
            if !entry.referer.is_empty() {
                *referers.entry(entry.referer.clone()).or_default() += 1;
            }
            total_bytes += entry.bytes;
            total_bytes_in += entry.bytes_in;
            if entry.status >= 400 {
                errors += 1;
            }
            first_ts = Some(first_ts.map_or(entry.ts_ms, |value| value.min(entry.ts_ms)));
            last_ts = Some(last_ts.map_or(entry.ts_ms, |value| value.max(entry.ts_ms)));
        }
        let mut recent = matching;
        recent.sort_by(|left, right| right.ts_ms.cmp(&left.ts_ms).then(right.id.cmp(&left.id)));
        recent.truncate(20);
        let muted_by = muted.matching_networks(ip);
        let geo = self.lookup_geo(Some(ip));
        IpProfile {
            ip: ip.to_string(),
            requests: statuses.values().sum(),
            bytes: total_bytes,
            bytes_in: total_bytes_in,
            errors,
            first_ts,
            last_ts,
            statuses: codes(&statuses),
            methods: rank(&methods),
            protocols: rank(&protocols),
            tls: rank(&tls),
            hosts: rank(&hosts),
            top_paths: rank(&paths),
            top_agents: rank(&agents),
            top_referers: rank(&referers),
            recent,
            muted: !muted_by.is_empty(),
            muted_by,
            geo,
        }
    }
}

fn clip_text(value: &str, max_chars: usize) -> String {
    if value.chars().count() <= max_chars {
        value.to_string()
    } else {
        value.chars().take(max_chars).collect()
    }
}

fn entry_size(entry: &RequestEntry) -> usize {
    entry.host.len()
        + entry.method.len()
        + entry.uri.len()
        + entry.query.len()
        + entry.ip.len()
        + entry.proto.len()
        + entry.tls.len()
        + entry.upstream_status.len()
        + entry.agent.len()
        + entry.referer.len()
        + entry.user.len()
        + entry.vid.len()
        + entry.country_code.len()
        + entry.country.len()
        + entry.city.len()
        + entry.asn_org.len()
        + entry.asn_class.len()
        + 200
}

fn same_address(left: &str, right: &str) -> bool {
    match (normalize_ip(left), normalize_ip(right)) {
        (Some(a), Some(b)) => a == b,
        _ => left == right,
    }
}

fn upstream_state(raw: &str) -> &'static str {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "-" {
        return "none";
    }
    match upsteam_codes(Some(trimmed)) {
        Some(codes) if codes.iter().any(|code| *code >= 400) => "bad",
        Some(_) => "ok",
        None => "none",
    }
}

fn matches_request(entry: &RequestEntry, query: &RequestQuery, muted: &MutedStore) -> bool {
    if query.ip.is_none() && !query.include_muted && muted.is_muted(&entry.ip) {
        return false;
    }
    if let Some(host) = query.host.as_deref().filter(|value| !value.is_empty())
        && entry.host != host
    {
        return false;
    }
    if let Some(ip) = query.ip.as_deref().filter(|value| !value.is_empty()) {
        let matched = if normalize_ip(ip).is_some() {
            same_address(ip, &entry.ip)
        } else {
            entry
                .ip
                .to_ascii_lowercase()
                .contains(&ip.to_ascii_lowercase())
        };
        if !matched {
            return false;
        }
    }
    if let Some(status) = query.status.as_deref().filter(|value| !value.is_empty()) {
        let lower = status.to_ascii_lowercase();
        let matched = if let Some(class) = lower.strip_suffix("xx") {
            class
                .parse::<u16>()
                .ok()
                .is_some_and(|digit| entry.status / 100 == digit)
        } else {
            lower
                .parse::<u16>()
                .ok()
                .is_some_and(|code| entry.status == code)
        };
        if !matched {
            return false;
        }
    }
    if let Some(method) = query.method.as_deref().filter(|value| !value.is_empty())
        && !entry.method.eq_ignore_ascii_case(method)
    {
        return false;
    }
    if let Some(path) = query.path.as_deref().filter(|value| !value.is_empty())
        && !entry.uri.contains(path)
    {
        return false;
    }
    if let Some(agent) = query.agent.as_deref().filter(|value| !value.is_empty())
        && !entry
            .agent
            .to_ascii_lowercase()
            .contains(&agent.to_ascii_lowercase())
    {
        return false;
    }
    if let Some(proto) = query.proto.as_deref().filter(|value| !value.is_empty())
        && !entry.proto.eq_ignore_ascii_case(proto)
    {
        return false;
    }
    if let Some(tls) = query.tls.as_deref().filter(|value| !value.is_empty())
        && !entry.tls.eq_ignore_ascii_case(tls)
    {
        return false;
    }
    if let Some(upstream) = query.upstream.as_deref().filter(|value| !value.is_empty())
        && upstream_state(&entry.upstream_status) != upstream
    {
        return false;
    }
    if let Some(country) = query
        .country
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        && !entry.country_code.eq_ignore_ascii_case(country)
    {
        return false;
    }
    if let Some(city) = query
        .city
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        && !entry
            .city
            .to_ascii_lowercase()
            .contains(&city.to_ascii_lowercase())
    {
        return false;
    }
    if let Some(asn) = query
        .asn
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        let wanted = asn
            .strip_prefix("AS")
            .or_else(|| asn.strip_prefix("as"))
            .unwrap_or(asn)
            .parse::<u32>()
            .ok();
        if wanted.is_none() || wanted != entry.asn {
            return false;
        }
    }
    if let Some(org) = query
        .asn_org
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        && !entry
            .asn_org
            .to_ascii_lowercase()
            .contains(&org.to_ascii_lowercase())
    {
        return false;
    }
    if let Some(class) = query
        .asn_class
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        && !entry.asn_class.eq_ignore_ascii_case(class)
    {
        return false;
    }
    if let Some(min) = query.min_ms
        && entry.rt_ms.is_none_or(|rt| rt < min)
    {
        return false;
    }
    if let Some(max) = query.max_ms
        && entry.rt_ms.is_none_or(|rt| rt > max)
    {
        return false;
    }
    if let Some(search) = query.search.as_deref().filter(|value| !value.is_empty()) {
        let haystack = format!(
            "{} {} {} {} {} {} {} {} {} {} {} {} {}",
            entry.host,
            entry.method,
            entry.uri,
            entry.query,
            entry.ip,
            entry.agent,
            entry.referer,
            entry.status,
            entry.upstream_status,
            entry.country,
            entry.city,
            entry.asn_org,
            entry.asn_class
        )
        .to_ascii_lowercase();
        if !haystack.contains(&search.to_ascii_lowercase()) {
            return false;
        }
    }
    true
}

fn compare_requests(left: &RequestEntry, right: &RequestEntry, sort: &str) -> CmpOrdering {
    match sort {
        "status" => left.status.cmp(&right.status).then(left.id.cmp(&right.id)),
        "rt" => {
            let a = left.rt_ms.unwrap_or(-1.0);
            let b = right.rt_ms.unwrap_or(-1.0);
            a.partial_cmp(&b)
                .unwrap_or(CmpOrdering::Equal)
                .then(left.id.cmp(&right.id))
        }
        "bytes" => left.bytes.cmp(&right.bytes).then(left.id.cmp(&right.id)),
        "id" => left.id.cmp(&right.id),
        _ => left.ts_ms.cmp(&right.ts_ms).then(left.id.cmp(&right.id)),
    }
}

/// Reads `[start, end)` of the traffic log and returns whole lines, dropping the partial first
/// line when the window starts mid-file.
fn read_tail_range(path: &Path, start: u64, end: u64) -> String {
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
    let mut lines = text.lines();
    lines.next();
    lines.collect::<Vec<_>>().join("\n")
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

fn rank_u32(counts: &BTreeMap<String, u32>) -> Vec<NamedCount> {
    let owned: BTreeMap<String, u64> = counts
        .iter()
        .map(|(name, count)| (name.clone(), u64::from(*count)))
        .collect();
    rank(&owned)
}

fn rank_asns(counts: &BTreeMap<String, u32>) -> Vec<TopAsn> {
    let mut list: Vec<TopAsn> = counts
        .iter()
        .map(|(name, count)| {
            let asn = name
                .strip_prefix("AS")
                .and_then(|rest| rest.split('|').next())
                .and_then(|number| number.parse::<u32>().ok());
            TopAsn {
                name: name.clone(),
                count: u64::from(*count),
                class: crate::asn::classify_label(asn),
            }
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
            referer: None,
            user: None,
            connection: None,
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
                referer: None,
                user: None,
                connection: None,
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
            referer: None,
            user: None,
            connection: None,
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
                referer: None,
                user: None,
                connection: None,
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
            referer: None,
            user: None,
            connection: None,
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

    #[test]
    fn the_json_line_carries_the_referer_user_and_connection() {
        let raw = r#"{"ts":1765026582.5,"host":"web.local","status":200,"rt":0.05,"ut":"0.03","method":"GET","uri":"/x","ip":"203.0.113.7","proto":"HTTP/1.1","tls":"TLSv1.3","us":"200","ua":"curl","qs":"a=1","vid":"v1.abc.def","ref":"https://example.org/","user":"alice","conn":"42"}"#;
        let parsed = parse_line(raw).expect("json");
        assert_eq!(parsed.referer, Some("https://example.org/"));
        assert_eq!(parsed.user, Some("alice"));
        assert_eq!(parsed.connection, Some(42));
        assert_eq!(parsed.ts_ms, Some(1_765_026_582_500));
    }

    #[allow(clippy::too_many_arguments)]
    fn request(
        host: &'static str,
        status: u16,
        method: &'static str,
        uri: &'static str,
        ip: &'static str,
        ts_ms: u64,
        agent: &'static str,
        referer: &'static str,
    ) -> Sample<'static> {
        Sample {
            host,
            status,
            bytes: 100,
            bytes_in: 40,
            request_ms: Some(25.0),
            upstream_ms: Some(20.0),
            method: Some(method),
            uri: Some(uri),
            ip: Some(ip),
            proto: Some("HTTP/1.1"),
            tls: Some("TLSv1.3"),
            upstream_status: Some("200"),
            ts_ms: Some(ts_ms),
            agent: Some(agent),
            query: Some("q=1"),
            vid: None,
            referer: Some(referer),
            user: None,
            connection: Some(7),
        }
    }

    #[test]
    fn recent_requests_are_filtered_paged_sorted_and_muted() {
        let stats = TrafficStats::load(&temp("requests"), true);
        let muted_path = temp("requests-muted");
        let muted = MutedStore::load(&muted_path);
        muted.add("10.0.0.0/8", "").expect("mute");
        let second = now_second() - (now_second() % 60);
        let mut first = request(
            "web.local",
            200,
            "GET",
            "/a",
            "192.0.2.1",
            1_000,
            "Mozilla/5.0",
            "https://ref.example/",
        );
        first.request_ms = Some(5.0);
        first.bytes = 50;
        stats.record(&first, second);
        let mut second_sample = request(
            "web.local",
            500,
            "POST",
            "/b",
            "192.0.2.2",
            2_000,
            "curl/8.0",
            "https://other.example/",
        );
        second_sample.request_ms = Some(900.0);
        second_sample.bytes = 1_000;
        stats.record(&second_sample, second);
        let muted_sample = request(
            "other.local",
            200,
            "GET",
            "/c",
            "10.0.0.5",
            3_000,
            "Mozilla/5.0",
            "https://ref.example/",
        );
        stats.record(&muted_sample, second);

        let all = stats.requests(&RequestQuery::default(), &muted);
        assert_eq!(all.total, 2, "the muted address is hidden by default");
        assert_eq!(all.entries[0].uri, "/b", "newest first");
        assert_eq!(all.latest_id, 3);
        assert_eq!(all.hosts, vec!["other.local", "web.local"]);

        let plus_muted = RequestQuery {
            include_muted: true,
            ..RequestQuery::default()
        };
        assert_eq!(stats.requests(&plus_muted, &muted).total, 3);

        let by_status = RequestQuery {
            status: Some("5xx".to_string()),
            ..RequestQuery::default()
        };
        assert_eq!(stats.requests(&by_status, &muted).total, 1);

        let by_search = RequestQuery {
            search: Some("mozilla".to_string()),
            ..RequestQuery::default()
        };
        assert_eq!(stats.requests(&by_search, &muted).total, 1);

        // An explicit IP filter overrides muting, as the reference product does.
        let by_ip = RequestQuery {
            ip: Some("10.0.0.5".to_string()),
            ..RequestQuery::default()
        };
        assert_eq!(stats.requests(&by_ip, &muted).total, 1);

        let slowest = RequestQuery {
            sort: Some("rt".to_string()),
            order: Some("desc".to_string()),
            ..RequestQuery::default()
        };
        assert_eq!(stats.requests(&slowest, &muted).entries[0].uri, "/b");

        let paged = RequestQuery {
            page: Some(2),
            page_size: Some(1),
            include_muted: true,
            ..RequestQuery::default()
        };
        let page = stats.requests(&paged, &muted);
        assert_eq!(page.total, 3);
        assert_eq!(page.entries.len(), 1);
        assert_eq!(page.entries[0].uri, "/b");
        let oldest = RequestQuery {
            page: Some(3),
            page_size: Some(1),
            include_muted: true,
            ..RequestQuery::default()
        };
        assert_eq!(stats.requests(&oldest, &muted).entries[0].uri, "/a");

        // Live tail: only ids newer than the cursor, oldest first.
        let mut tail = RequestQuery {
            after: Some(1),
            include_muted: true,
            ..RequestQuery::default()
        };
        let live = stats.requests(&tail, &muted);
        assert_eq!(
            live.entries
                .iter()
                .map(|entry| entry.id)
                .collect::<Vec<_>>(),
            vec![2, 3]
        );
        tail.after = Some(3);
        assert!(stats.requests(&tail, &muted).entries.is_empty());

        let profile = stats.ip_profile("192.0.2.2", &muted);
        assert_eq!(profile.requests, 1);
        assert_eq!(profile.errors, 1);
        assert_eq!(profile.top_paths[0].name, "POST /b");
        assert_eq!(profile.recent.len(), 1);
        assert!(!profile.muted);

        let muted_profile = stats.ip_profile("10.0.0.5", &muted);
        assert!(muted_profile.muted);
        assert!(muted_profile.muted_by.contains(&"10.0.0.0/8".to_string()));
        let _ = std::fs::remove_file(&muted_path);
    }

    #[test]
    fn the_monitor_lists_agents_and_referers_and_hides_muted_ips() {
        let stats = TrafficStats::load(&temp("agents"), true);
        let muted_path = temp("agents-muted");
        let muted = MutedStore::load(&muted_path);
        muted.add("10.0.0.0/8", "").expect("mute");
        let second = now_second() - (now_second() % 60);
        stats.record(
            &request(
                "web.local",
                200,
                "GET",
                "/",
                "192.0.2.1",
                1_000,
                "Mozilla/5.0",
                "https://ref.example/",
            ),
            second,
        );
        stats.record(
            &request(
                "web.local",
                200,
                "GET",
                "/a",
                "192.0.2.1",
                1_001,
                "Mozilla/5.0",
                "https://ref.example/",
            ),
            second,
        );
        stats.record(
            &request(
                "web.local",
                200,
                "GET",
                "/b",
                "10.0.0.5",
                1_002,
                "curl/8.0",
                "https://other.example/",
            ),
            second,
        );

        let monitor = stats.monitor_with(1, None, Some(&muted));
        assert_eq!(monitor.top_agents[0].name, "Mozilla/5.0");
        assert_eq!(monitor.top_agents[0].count, 2);
        assert_eq!(monitor.top_referers[0].name, "https://ref.example/");
        assert_eq!(monitor.top_referers[0].count, 2);
        assert_eq!(monitor.top_ips.len(), 1);
        assert_eq!(monitor.top_ips[0].name, "192.0.2.1");
        // The aggregates still count every request: muting hides the IP list only.
        assert_eq!(monitor.totals.requests, 3);
        let _ = std::fs::remove_file(&muted_path);
    }
    fn geo_store(
        city: Option<&[u8]>,
        asn: Option<&[u8]>,
    ) -> (tempfile::TempDir, Arc<crate::geoip::GeoIpStore>) {
        let dir = tempfile::tempdir().expect("tempdir");
        let geo_dir = dir.path().join("geoip");
        std::fs::create_dir_all(&geo_dir).expect("geo dir");
        if let Some(bytes) = city {
            std::fs::write(geo_dir.join("dbip-country-lite.mmdb"), bytes).expect("country");
        }
        if let Some(bytes) = asn {
            std::fs::write(geo_dir.join("dbip-asn-lite.mmdb"), bytes).expect("asn");
        }
        let store =
            crate::geoip::GeoIpStore::load(&geo_dir, Some("http://127.0.0.1:1/test".into()));
        (dir, Arc::new(store))
    }

    #[test]
    fn location_data_enriches_requests_and_the_geolocation_ranking() {
        let city = include_bytes!("../tests/fixtures/GeoIP2-City-Test.mmdb");
        let asn = include_bytes!("../tests/fixtures/GeoLite2-ASN-Test.mmdb");
        let (_guard, geo) = geo_store(Some(city), Some(asn));
        let stats = TrafficStats::load(&temp("geo"), true);
        stats.attach_geo(geo);
        let muted = MutedStore::load(&temp("geo-muted"));
        let second = now_second() - (now_second() % 60);
        let sample = request(
            "web.local",
            200,
            "GET",
            "/geo",
            "216.160.83.56",
            1_000,
            "curl/8.0",
            "",
        );
        stats.record(&sample, second);

        let monitor = stats.monitor(1, None);
        assert!(monitor.geo_enabled);
        assert_eq!(monitor.top_countries[0].name, "US");
        assert_eq!(monitor.top_countries[0].count, 1);
        assert!(
            monitor.top_cities.is_empty(),
            "country-level data carries no city"
        );
        assert!(
            !monitor.top_asns.is_empty(),
            "the ASN fixture resolves that address too"
        );

        let page = stats.requests(
            &RequestQuery {
                country: Some("us".into()),
                ..RequestQuery::default()
            },
            &muted,
        );
        assert_eq!(page.total, 1);
        assert_eq!(page.entries[0].country_code, "US");
        assert_eq!(page.entries[0].country, "United States");
        assert_eq!(page.countries, vec!["US".to_string()]);

        let wrong = stats.requests(
            &RequestQuery {
                country: Some("DE".into()),
                ..RequestQuery::default()
            },
            &muted,
        );
        assert_eq!(wrong.total, 0);
    }

    #[test]
    fn location_data_asn_only_enriches_the_asn_ranking_and_filter() {
        let asn = include_bytes!("../tests/fixtures/GeoLite2-ASN-Test.mmdb");
        let (_guard, geo) = geo_store(None, Some(asn));
        let stats = TrafficStats::load(&temp("geo-asn"), true);
        stats.attach_geo(geo);
        let muted = MutedStore::load(&temp("geo-asn-muted"));
        let second = now_second() - (now_second() % 60);
        let sample = request(
            "web.local",
            200,
            "GET",
            "/asn",
            "1.128.0.1",
            1_000,
            "curl/8.0",
            "",
        );
        stats.record(&sample, second);
        let hosting_sample = request(
            "web.local",
            200,
            "GET",
            "/asn-hosting",
            "1.0.0.1",
            1_001,
            "curl/8.0",
            "",
        );
        stats.record(&hosting_sample, second);
        let monitor = stats.monitor(1, None);
        assert!(
            !monitor.geo_enabled,
            "no country database loaded: geo_enabled is false"
        );
        assert_eq!(monitor.top_asns.len(), 2);
        assert_eq!(monitor.top_asns[0].name, "AS1221|Telstra Pty Ltd");
        assert_eq!(monitor.top_asns[0].class, "other");
        let google = monitor
            .top_asns
            .iter()
            .find(|item| item.name.starts_with("AS15169"))
            .expect("Google ASN");
        assert_eq!(google.class, "hosting");
        assert_eq!(monitor.traffic_origin.requests, 2);
        assert_eq!(monitor.traffic_origin.hosting, 1);
        assert_eq!(monitor.traffic_origin.other, 1);
        let page = stats.requests(
            &RequestQuery {
                asn: Some("as1221".into()),
                ..RequestQuery::default()
            },
            &muted,
        );
        assert_eq!(page.total, 1);
        assert_eq!(page.entries[0].asn, Some(1221));
        assert_eq!(page.entries[0].asn_class, "other");
        let hosting_only = stats.requests(
            &RequestQuery {
                asn_class: Some("hosting".into()),
                ..RequestQuery::default()
            },
            &muted,
        );
        assert_eq!(hosting_only.total, 1);
        assert_eq!(hosting_only.entries[0].asn, Some(15169));
        let wrong = stats.requests(
            &RequestQuery {
                asn: Some("9999".into()),
                ..RequestQuery::default()
            },
            &muted,
        );
        assert_eq!(wrong.total, 0);
    }
    #[test]
    fn old_snapshots_rebuild_the_asn_class_totals_from_the_asns_map() {
        let path = temp("asn-classes-backfill");
        let minute = now_second() / 60;
        let raw = format!(
            r#"{{"version":2,"minutes":{{"{minute}":{{"hosts":{{"web.local":{{"requests":4,"asns":{{"AS15169|Google Inc.":3,"AS1221|Telstra Pty Ltd":1}}}}}}}}}}}}"#
        );
        std::fs::write(&path, raw).expect("write");
        let stats = TrafficStats::load(&path, true);
        let monitor = stats.monitor(1, None);
        assert_eq!(monitor.traffic_origin.requests, 4);
        assert_eq!(monitor.traffic_origin.hosting, 3);
        assert_eq!(monitor.traffic_origin.other, 1);
        assert_eq!(monitor.top_asns[0].class, "hosting");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn the_map_and_traffic_flow_aggregate_the_recent_ring() {
        let stats = TrafficStats::load(&temp("map-flow"), true);
        let muted = MutedStore::load(&temp("map-flow-muted"));
        muted.add("10.0.0.0/8", "").expect("mute");
        let now = now_second() as u64 * 1000;
        stats.record(
            &request(
                "web.local",
                200,
                "GET",
                "/a",
                "192.0.2.1",
                now - 2_000,
                "curl/8",
                "",
            ),
            now_second(),
        );
        stats.record(
            &request(
                "web.local",
                200,
                "GET",
                "/a",
                "192.0.2.1",
                now - 1_000,
                "curl/8",
                "",
            ),
            now_second(),
        );
        stats.record(
            &request(
                "web.local",
                500,
                "POST",
                "/b",
                "192.0.2.1",
                now - 500,
                "curl/8",
                "",
            ),
            now_second(),
        );
        stats.record(
            &request(
                "web.local",
                404,
                "GET",
                "/hidden",
                "10.0.0.5",
                now - 250,
                "curl/8",
                "",
            ),
            now_second(),
        );
        // Two hours old: outside the one-hour window of the map and flow.
        stats.record(
            &request(
                "web.local",
                200,
                "GET",
                "/old",
                "198.51.100.9",
                now - 7_200_000,
                "curl/8",
                "",
            ),
            now_second(),
        );

        let map = stats.traffic_map(1, None, &muted);
        assert_eq!(map.totals.requests, 3);
        assert_eq!(
            map.unique_ips, 1,
            "the muted network and the old line stay out"
        );
        assert!(!map.geo_enabled);
        assert_eq!(map.ips[0].ip, "192.0.2.1");
        assert_eq!(map.ips[0].requests, 3);
        assert_eq!(map.ips[0].errors, 1);
        assert_eq!(map.ips[0].statuses[0].count, 2);
        assert_eq!(map.ips[0].last.as_ref().expect("last").uri, "/b");

        let only_web = stats.traffic_map(1, Some("web.local"), &muted);
        assert_eq!(only_web.totals.requests, 3);
        assert_eq!(
            stats
                .traffic_map(1, Some("other.local"), &muted)
                .totals
                .requests,
            0
        );

        let flow = stats.traffic_flow(1, None, &muted);
        assert_eq!(flow.total, 3);
        assert!(!flow.truncated);
        let two_xx = flow
            .cells
            .iter()
            .find(|cell| cell.status == "2xx")
            .expect("2xx");
        assert_eq!(two_xx.ip, "192.0.2.1");
        assert_eq!(two_xx.host, "web.local");
        assert_eq!(two_xx.hits, 2);
        let five_xx = flow
            .cells
            .iter()
            .find(|cell| cell.status == "5xx")
            .expect("5xx");
        assert_eq!(five_xx.hits, 1);

        // The inspector's range picker filters the profile by timestamp.
        let one_hour = stats.ip_profile_with_hours("198.51.100.9", Some(1), &muted);
        assert_eq!(one_hour.requests, 0);
        let all = stats.ip_profile("198.51.100.9", &muted);
        assert_eq!(all.requests, 1);
    }
}
