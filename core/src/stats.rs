// SPDX-License-Identifier: GPL-3.0-only
//! Traffic history: nginx writes one line per request to `logs/nginx-traffic.log`
//! (`$host $status $body_bytes_sent`) and this module folds it into per-minute counters.
//! The snapshot lives in `stats.json` so the dashboard survives restarts; no bodies,
//! no per-request rows.

use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// A day of minutes; the panel never asks for more.
const RETAIN_MINUTES: i64 = 24 * 60;
/// Snapshot cadence, in tailer ticks (2 s each).
const SNAPSHOT_TICKS: u32 = 15;
/// How much of the log is read per tick, so a huge backlog does not block the core.
const MAX_READ: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Counters {
    #[serde(default)]
    pub requests: u64,
    #[serde(default)]
    pub bytes: u64,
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
    fn add(&mut self, status: u16, bytes: u64) {
        self.requests += 1;
        self.bytes += bytes;
        match status {
            200..=299 => self.s2xx += 1,
            300..=399 => self.s3xx += 1,
            400..=499 => self.s4xx += 1,
            500..=599 => self.s5xx += 1,
            _ => {}
        }
    }

    fn merge(&mut self, other: &Counters) {
        self.requests += other.requests;
        self.bytes += other.bytes;
        self.s2xx += other.s2xx;
        self.s3xx += other.s3xx;
        self.s4xx += other.s4xx;
        self.s5xx += other.s5xx;
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Minute {
    #[serde(default)]
    total: Counters,
    #[serde(default)]
    hosts: BTreeMap<String, Counters>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Snapshot {
    #[serde(default)]
    minutes: BTreeMap<i64, Minute>,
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

pub struct TrafficStats {
    path: PathBuf,
    inner: Mutex<Snapshot>,
    dirty: AtomicBool,
}

fn now_second() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

/// `app.local 200 1234` → host, status, bytes. Anything else is ignored.
fn parse_line(line: &str) -> Option<(&str, u16, u64)> {
    let mut parts = line.split_whitespace();
    let host = parts.next()?;
    let status: u16 = parts.next()?.parse().ok()?;
    let bytes: u64 = parts.next().unwrap_or("0").parse().unwrap_or(0);
    if host.is_empty() || !(100..=599).contains(&status) {
        return None;
    }
    Some((host, status, bytes))
}

impl TrafficStats {
    pub fn load(path: &Path) -> Self {
        let snapshot = std::fs::read_to_string(path)
            .ok()
            .and_then(|raw| serde_json::from_str::<Snapshot>(&raw).ok())
            .unwrap_or_default();
        Self {
            path: path.to_path_buf(),
            inner: Mutex::new(snapshot),
            dirty: AtomicBool::new(false),
        }
    }

    fn prune(minutes: &mut BTreeMap<i64, Minute>, current: i64) {
        let oldest = current - RETAIN_MINUTES;
        minutes.retain(|minute, _| *minute >= oldest);
    }

    fn record(&self, host: &str, status: u16, bytes: u64, second: i64) {
        let minute = second / 60;
        if let Ok(mut data) = self.inner.lock() {
            Self::prune(&mut data.minutes, minute);
            let entry = data.minutes.entry(minute).or_default();
            entry.total.add(status, bytes);
            entry
                .hosts
                .entry(host.to_string())
                .or_default()
                .add(status, bytes);
            self.dirty.store(true, Ordering::Relaxed);
        }
    }

    fn snapshot(&self) {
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
    pub fn spawn_tailer(self: Arc<Self>, log: PathBuf) {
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
                    let read = tokio::task::spawn_blocking(move || {
                        read_chunk(&path, start).map(|(text, consumed)| {
                            for line in text.lines() {
                                if let Some((host, status, bytes)) = parse_line(line) {
                                    counter.record(host, status, bytes, now_second());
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

    pub fn history(&self, hours: i64) -> History {
        let hours = hours.clamp(1, 24);
        let now = now_second();
        let from = (now / 60) - hours * 60;
        let mut hosts: BTreeMap<String, Counters> = BTreeMap::new();
        let mut totals = Counters::default();
        let mut minutes = Vec::new();
        if let Ok(data) = self.inner.lock() {
            for (minute, entry) in data.minutes.iter().filter(|(minute, _)| **minute >= from) {
                minutes.push(MinutePoint {
                    t: minute * 60,
                    requests: entry.total.requests,
                    bytes: entry.total.bytes,
                    s2xx: entry.total.s2xx,
                    s3xx: entry.total.s3xx,
                    s4xx: entry.total.s4xx,
                    s5xx: entry.total.s5xx,
                });
                totals.merge(&entry.total);
                for (host, counters) in &entry.hosts {
                    hosts.entry(host.clone()).or_default().merge(counters);
                }
            }
        }
        let mut host_list: Vec<HostPoint> = hosts
            .into_iter()
            .map(|(host, counters)| HostPoint {
                host,
                requests: counters.requests,
                bytes: counters.bytes,
                s2xx: counters.s2xx,
                s3xx: counters.s3xx,
                s4xx: counters.s4xx,
                s5xx: counters.s5xx,
            })
            .collect();
        host_list.sort_by_key(|point| std::cmp::Reverse(point.requests));
        History {
            minutes,
            hosts: host_list,
            totals,
            retain_minutes: RETAIN_MINUTES,
        }
    }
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

    #[test]
    fn parsea_la_linea_del_log() {
        assert_eq!(
            parse_line("app.local 200 1234"),
            Some(("app.local", 200, 1234))
        );
        assert_eq!(parse_line("app.local 301 0"), Some(("app.local", 301, 0)));
        assert_eq!(parse_line("basura"), None);
        assert_eq!(parse_line("app.local nope 12"), None);
    }

    #[test]
    fn agrega_por_minuto_y_hace_historial() {
        let path = std::env::temp_dir().join(format!("guaita-stats-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let stats = TrafficStats::load(&path);
        // Align to a minute boundary so the three samples fall in known minutes.
        let second = now_second() - (now_second() % 60);
        stats.record("app.local", 200, 100, second);
        stats.record("app.local", 404, 20, second + 5);
        stats.record("otro.local", 500, 50, second + 70);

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
    fn descarta_lo_mas_viejo_que_un_dia() {
        let path = std::env::temp_dir().join(format!("guaita-stats-prune-{}", std::process::id()));
        let stats = TrafficStats::load(&path);
        let now = now_second();
        stats.record("app.local", 200, 1, now - 25 * 3600);
        stats.record("app.local", 200, 1, now);
        let data = stats.inner.lock().unwrap();
        assert_eq!(data.minutes.len(), 1, "the 25 h old minute must be gone");
    }
}
