// SPDX-License-Identifier: GPL-3.0-only
//! Active upstream checks: a TCP connect (or unix socket) every 30 seconds to every enabled
//! host's first target and every enabled layer 4 stream's first target. Two failures out of the
//! last three mark the target down; a single good check brings it back.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use tokio::task::JoinSet;

pub const INTERVAL: Duration = Duration::from_secs(30);
const TIMEOUT: Duration = Duration::from_secs(3);
const WINDOW: usize = 3;

#[derive(Clone, Debug)]
pub struct Target {
    pub kind: &'static str,
    pub id: String,
    pub label: String,
    pub target: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct ProbeState {
    pub kind: &'static str,
    pub id: String,
    pub label: String,
    pub target: String,
    pub ok: bool,
    pub checked_ms: u64,
    pub latency_ms: Option<u64>,
    pub last_error: Option<String>,
    #[serde(skip)]
    pub recent: Vec<bool>,
}

#[derive(Default)]
pub struct ProbeStore {
    states: Mutex<HashMap<String, ProbeState>>,
}

fn key(kind: &str, id: &str) -> String {
    format!("{kind}:{id}")
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default()
}

impl ProbeStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, kind: &str, id: &str) -> Option<ProbeState> {
        self.states
            .lock()
            .ok()
            .and_then(|states| states.get(&key(kind, id)).cloned())
    }

    pub fn all(&self) -> Vec<ProbeState> {
        let mut list: Vec<ProbeState> = self
            .states
            .lock()
            .map(|states| states.values().cloned().collect())
            .unwrap_or_default();
        list.sort_by(|a, b| (a.kind, &a.label).cmp(&(b.kind, &b.label)));
        list
    }

    /// Probes every target at once and folds the results into the last-three window.
    pub async fn check_all(&self, targets: Vec<Target>) {
        let mut set = JoinSet::new();
        for target in targets {
            set.spawn(async move {
                let started = Instant::now();
                let result = probe_target(&target.target).await;
                (target, result, started.elapsed().as_millis() as u64)
            });
        }
        let mut results = Vec::new();
        while let Some(joined) = set.join_next().await {
            if let Ok(result) = joined {
                results.push(result);
            }
        }
        if results.is_empty() {
            return;
        }
        let Ok(mut states) = self.states.lock() else {
            return;
        };
        let checked = now_ms();
        // Forget hosts and streams that disappeared from the configuration.
        let live: std::collections::HashSet<String> = results
            .iter()
            .map(|(target, _, _)| key(target.kind, &target.id))
            .collect();
        states.retain(|key, _| live.contains(key));
        for (target, result, latency_ms) in results {
            let entry = key(target.kind, &target.id);
            let previous = states.get(&entry).cloned();
            let mut recent = previous
                .as_ref()
                .map(|state| state.recent.clone())
                .unwrap_or_default();
            recent.push(result.is_ok());
            while recent.len() > WINDOW {
                recent.remove(0);
            }
            let failures = recent.iter().filter(|ok| !**ok).count();
            let was_ok = previous.as_ref().map(|state| state.ok).unwrap_or(true);
            let ok = if failures >= 2 {
                false
            } else {
                was_ok || result.is_ok()
            };
            states.insert(
                entry,
                ProbeState {
                    kind: target.kind,
                    id: target.id,
                    label: target.label,
                    target: target.target,
                    ok,
                    checked_ms: checked,
                    latency_ms: result.is_ok().then_some(latency_ms),
                    last_error: result.err(),
                    recent,
                },
            );
        }
    }

    /// Notifications for every target that is currently down; the watchdog announces them once
    /// and forgets them when they recover.
    pub fn down_events(&self) -> Vec<crate::notify::Event> {
        self.all()
            .into_iter()
            .filter(|state| !state.ok)
            .map(|state| {
                crate::notify::Event::new(
                    &format!("service_down:{}:{}", state.kind, state.id),
                    "error",
                    format!("{} is not answering", state.label),
                    format!(
                        "{} failed the last checks ({})",
                        state.target,
                        state
                            .last_error
                            .unwrap_or_else(|| "no response".to_string())
                    ),
                )
            })
            .collect()
    }
}

/// Targets to probe right now: enabled hosts with a proxy upstream and enabled streams.
pub fn collect_targets(
    hosts: &[crate::hosts::Host],
    streams: &[crate::streams::StreamProxy],
) -> Vec<Target> {
    let mut out = Vec::new();
    for host in hosts.iter().filter(|host| host.enabled) {
        if host.response != crate::hosts::ResponseMode::Proxy {
            continue;
        }
        if let Some(target) = host.targets().first() {
            out.push(Target {
                kind: "host",
                id: host.id.clone(),
                label: host.hostname.clone(),
                target: target.url.clone(),
            });
        }
    }
    for stream in streams.iter().filter(|stream| stream.enabled) {
        if let Some(target) = stream.targets.first() {
            out.push(Target {
                kind: "stream",
                id: stream.id.clone(),
                label: stream.name.clone(),
                target: target.clone(),
            });
        }
    }
    out
}

async fn probe_target(raw: &str) -> Result<(), String> {
    if let Some(path) = raw.trim().strip_prefix("unix:") {
        let path = path.trim().to_string();
        if path.is_empty() {
            return Err("the unix target has no path".to_string());
        }
        return match tokio::time::timeout(TIMEOUT, tokio::net::UnixStream::connect(path)).await {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(err)) => Err(err.to_string()),
            Err(_) => Err("timed out".to_string()),
        };
    }
    let (host, port) = parse_addr(raw)?;
    let connect = async move {
        let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
            .await
            .map_err(|err| err.to_string())?
            .collect();
        if addrs.is_empty() {
            return Err("the name did not resolve".to_string());
        }
        let mut last = String::new();
        for addr in addrs {
            match tokio::net::TcpStream::connect(addr).await {
                Ok(_) => return Ok(()),
                Err(err) => last = err.to_string(),
            }
        }
        Err(last)
    };
    match tokio::time::timeout(TIMEOUT, connect).await {
        Ok(result) => result,
        Err(_) => Err("timed out".to_string()),
    }
}

/// `host:port` or a URL (`http://host:port/path`) with the family's default port.
fn parse_addr(raw: &str) -> Result<(String, u16), String> {
    let text = raw.trim();
    let (default_port, rest) = if let Some(rest) = text.strip_prefix("https://") {
        (443, rest)
    } else if let Some(rest) = text.strip_prefix("http://") {
        (80, rest)
    } else {
        (0, text)
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("").trim();
    if authority.is_empty() || authority.contains('@') {
        return Err("the target has no valid host".to_string());
    }
    if let Some(stripped) = authority.strip_prefix('[') {
        let Some((v6, tail)) = stripped.split_once(']') else {
            return Err("the IPv6 target is malformed".to_string());
        };
        let port = tail
            .strip_prefix(':')
            .map(|port| port.parse::<u16>().map_err(|_| "invalid port".to_string()))
            .transpose()?
            .unwrap_or(default_port);
        if port == 0 {
            return Err("invalid port".to_string());
        }
        return Ok((v6.to_string(), port));
    }
    if let Some((host, port)) = authority.rsplit_once(':') {
        let port: u16 = port.parse().map_err(|_| "invalid port".to_string())?;
        if host.is_empty() || port == 0 {
            return Err("the target has no valid host".to_string());
        }
        return Ok((host.to_string(), port));
    }
    if default_port == 0 {
        return Err("the target needs host:port".to_string());
    }
    Ok((authority.to_string(), default_port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets_are_parsed_with_default_ports_and_ipv6() {
        assert_eq!(
            parse_addr("http://127.0.0.1:3000/x").unwrap(),
            ("127.0.0.1".into(), 3000)
        );
        assert_eq!(
            parse_addr("http://app.local").unwrap(),
            ("app.local".into(), 80)
        );
        assert_eq!(
            parse_addr("https://app.local/").unwrap(),
            ("app.local".into(), 443)
        );
        assert_eq!(parse_addr("[::1]:5432").unwrap(), ("::1".into(), 5432));
        assert_eq!(
            parse_addr("10.0.0.5:5432").unwrap(),
            ("10.0.0.5".into(), 5432)
        );
        assert!(parse_addr("10.0.0.5").is_err());
        assert!(parse_addr("http://x:0").is_err());
    }

    #[tokio::test]
    async fn two_failures_out_of_three_mark_down_and_one_success_recovers() {
        let store = ProbeStore::new();
        let target = Target {
            kind: "host",
            id: "web".into(),
            label: "web.local".into(),
            target: "127.0.0.1:1".into(),
        };
        store.check_all(vec![target.clone()]).await;
        assert!(
            store.get("host", "web").unwrap().ok,
            "one failure is not down yet"
        );
        store.check_all(vec![target.clone()]).await;
        assert!(!store.get("host", "web").unwrap().ok, "two of three failed");
        assert_eq!(store.down_events().len(), 1);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let up = Target {
            target: format!("127.0.0.1:{port}"),
            ..target
        };
        let accept = tokio::spawn(async move {
            let _ = listener.accept().await;
            let _ = listener.accept().await;
        });
        // Two good checks roll the failures out of the three-check window.
        store.check_all(vec![up.clone()]).await;
        store.check_all(vec![up]).await;
        let _ = accept.await;
        assert!(store.get("host", "web").unwrap().ok);
        assert!(store.down_events().is_empty());
    }
}
