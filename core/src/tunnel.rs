// SPDX-License-Identifier: GPL-3.0-only
//! Cloudflare Tunnel (`cloudflared`): outbound-only exposure when the router is behind CGNAT.
//!
//! The core owns the token (`/data/tunnel.json`, mode 0600, write-only for the API) and supervises
//! the child process. Certificates live at Cloudflare's edge: the origin speaks plain HTTP by
//! default, so `real_ip` is what keeps rules, bans and the panel's IPs honest.

use std::collections::VecDeque;
use std::fs;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::Write;
use std::net::IpAddr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::process::Child;

/// cloudflared connects from loopback when it shares the container's network namespace.
pub const DEFAULT_SOURCE: &str = "127.0.0.1";

const RESTART_MIN: Duration = Duration::from_secs(5);
const RESTART_MAX: Duration = Duration::from_secs(60);
/// A child that lived this long is healthy: the backoff starts over.
const HEALTHY_AFTER: Duration = Duration::from_secs(60);
const LOG_LINES: usize = 24;
const TICK: Duration = Duration::from_secs(2);

fn default_source() -> String {
    DEFAULT_SOURCE.to_string()
}

/// What the user configured. It is serialized to disk as is: never send it to the panel.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TunnelPrefs {
    #[serde(default)]
    pub enabled: bool,
    /// Token of a remotely-managed tunnel. Write-only: the API returns a hint, not the token.
    #[serde(default)]
    pub token: String,
    /// Only this address may set `CF-Connecting-IP`; it is cloudflared's source address.
    #[serde(default = "default_source")]
    pub source: String,
}

impl Default for TunnelPrefs {
    fn default() -> Self {
        Self {
            enabled: false,
            token: String::new(),
            source: default_source(),
        }
    }
}

impl TunnelPrefs {
    /// Enabled with a token: there is something to run.
    pub fn active(&self) -> bool {
        self.enabled && !self.token.trim().is_empty()
    }

    /// Identifies the token without keeping it around: a change means restarting the child.
    fn key(&self) -> u64 {
        let mut hasher = DefaultHasher::new();
        self.token.hash(&mut hasher);
        hasher.finish()
    }
}

/// `set_real_ip_from` accepts a bare address or a CIDR; anything else would break `nginx -t`.
fn valid_source(value: &str) -> bool {
    match value.split_once('/') {
        None => value.parse::<IpAddr>().is_ok(),
        Some((ip, prefix)) => {
            let Ok(ip) = ip.parse::<IpAddr>() else {
                return false;
            };
            let max = if ip.is_ipv4() { 32 } else { 128 };
            prefix.parse::<u8>().map(|n| n <= max).unwrap_or(false)
        }
    }
}

struct Runner {
    child: Option<Child>,
    started: Option<Instant>,
    /// Token the running child was launched with.
    token_key: u64,
    restarts: u32,
    last_error: Option<String>,
    retry_at: Option<Instant>,
}

impl Runner {
    fn new() -> Self {
        Self {
            child: None,
            started: None,
            token_key: 0,
            restarts: 0,
            last_error: None,
            retry_at: None,
        }
    }

    fn kill(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.start_kill();
        }
        self.started = None;
        self.token_key = 0;
        self.retry_at = None;
    }
}

pub struct TunnelStore {
    path: PathBuf,
    binary: String,
    prefs: Mutex<TunnelPrefs>,
    runner: Mutex<Runner>,
    log: Arc<Mutex<VecDeque<String>>>,
}

impl TunnelStore {
    pub fn load(path: &Path, binary: &str) -> Self {
        let prefs = fs::read_to_string(path)
            .ok()
            .and_then(|raw| serde_json::from_str::<TunnelPrefs>(&raw).ok())
            .map(|prefs| TunnelPrefs {
                source: if valid_source(&prefs.source) {
                    prefs.source
                } else {
                    default_source()
                },
                ..prefs
            })
            .unwrap_or_default();
        Self {
            path: path.to_path_buf(),
            binary: binary.to_string(),
            prefs: Mutex::new(prefs),
            runner: Mutex::new(Runner::new()),
            log: Arc::new(Mutex::new(VecDeque::new())),
        }
    }

    pub fn get(&self) -> TunnelPrefs {
        self.prefs.lock().map(|p| p.clone()).unwrap_or_default()
    }

    /// Saves and returns the normalized preferences. The token is trimmed, never logged.
    pub fn set(&self, prefs: TunnelPrefs) -> Result<TunnelPrefs, String> {
        let token = prefs.token.trim().to_string();
        let source = prefs.source.trim().to_string();
        let source = if source.is_empty() {
            default_source()
        } else {
            source
        };
        if !valid_source(&source) {
            return Err(format!(
                "\"{source}\" is not a valid IP or network for CF-Connecting-IP"
            ));
        }
        if prefs.enabled && token.is_empty() {
            return Err("the tunnel needs a token".to_string());
        }
        let prefs = TunnelPrefs {
            enabled: prefs.enabled,
            token,
            source,
        };
        let raw = serde_json::to_vec_pretty(&prefs).map_err(|e| e.to_string())?;
        if let Some(dir) = self.path.parent() {
            let _ = fs::create_dir_all(dir);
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
        if let Ok(mut inner) = self.prefs.lock() {
            *inner = prefs.clone();
        }
        Ok(prefs)
    }

    /// Everything the panel may see: no token, only a hint and the process state.
    pub fn status(&self) -> TunnelStatus {
        let prefs = self.get();
        let runner = self.runner.lock().ok();
        let (running, pid, restarts, last_error) = match &runner {
            Some(runner) => (
                runner.child.is_some(),
                runner.child.as_ref().and_then(|child| child.id()),
                runner.restarts,
                runner.last_error.clone(),
            ),
            None => (false, None, 0, None),
        };
        let log = self
            .log
            .lock()
            .map(|lines| lines.iter().cloned().collect())
            .unwrap_or_default();
        TunnelStatus {
            enabled: prefs.enabled,
            configured: !prefs.token.is_empty(),
            source: prefs.source.clone(),
            binary: self.binary.clone(),
            binary_found: binary_found(&self.binary),
            running,
            pid,
            restarts,
            last_error,
            token_hint: hint(&prefs.token),
            log,
        }
    }

    /// Starts, restarts or stops the child so that it matches the preferences. Synchronous: the
    /// caller is the supervisor tick or an API call, and spawning does not need an await.
    pub fn sync(&self) {
        let prefs = self.get();
        let Ok(mut runner) = self.runner.lock() else {
            return;
        };

        if !prefs.active() {
            if runner.child.is_some() {
                runner.kill();
            }
            runner.last_error = None;
            runner.restarts = 0;
            return;
        }

        // A new token is a new tunnel: replace the child instead of waiting for a failure.
        if runner.child.is_some() && runner.token_key != prefs.key() {
            runner.kill();
            runner.restarts = 0;
        }

        if let Some(child) = runner.child.as_mut() {
            match child.try_wait() {
                Ok(Some(status)) => {
                    runner.child = None;
                    runner.started = None;
                    if runner.last_error.is_none() {
                        runner.last_error = Some(format!("cloudflared exited ({status})"));
                    }
                    runner.retry_at = Some(Instant::now() + backoff(runner.restarts));
                    runner.restarts = runner.restarts.saturating_add(1);
                }
                Ok(None) => {
                    if runner
                        .started
                        .map(|started| started.elapsed() >= HEALTHY_AFTER)
                        .unwrap_or(false)
                    {
                        runner.restarts = 0;
                    }
                }
                Err(err) => {
                    runner.child = None;
                    runner.last_error = Some(err.to_string());
                }
            }
        }

        if runner.child.is_some() {
            return;
        }
        if runner
            .retry_at
            .map(|at| Instant::now() < at)
            .unwrap_or(false)
        {
            return;
        }

        match spawn(&self.binary, &prefs.token, &self.log) {
            Ok(child) => {
                runner.child = Some(child);
                runner.started = Some(Instant::now());
                runner.token_key = prefs.key();
                runner.retry_at = None;
                runner.last_error = None;
            }
            Err(err) => {
                runner.last_error = Some(err);
                runner.retry_at = Some(Instant::now() + RESTART_MAX);
            }
        }
    }

    pub fn stop(&self) {
        if let Ok(mut runner) = self.runner.lock() {
            runner.kill();
        }
    }

    /// Keeps the child alive while the process lives: restarts with backoff, never in a tight loop.
    pub fn supervise(self: &Arc<Self>) {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(TICK);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                this.sync();
            }
        });
    }
}

#[derive(Debug, Serialize)]
pub struct TunnelStatus {
    pub enabled: bool,
    pub configured: bool,
    pub source: String,
    pub binary: String,
    pub binary_found: bool,
    pub running: bool,
    pub pid: Option<u32>,
    pub restarts: u32,
    pub last_error: Option<String>,
    /// Last characters of the token, enough to tell two tunnels apart without revealing it.
    pub token_hint: String,
    /// Last lines of cloudflared's output; useful when the tunnel does not come up.
    pub log: Vec<String>,
}

fn hint(token: &str) -> String {
    if token.is_empty() {
        return String::new();
    }
    let tail: String = token
        .chars()
        .rev()
        .take(4)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("…{tail}")
}

fn backoff(restarts: u32) -> Duration {
    let factor = 1u64 << restarts.min(4);
    (RESTART_MIN * factor as u32).min(RESTART_MAX)
}

fn binary_found(binary: &str) -> bool {
    if binary.contains('/') {
        return Path::new(binary).is_file();
    }
    std::env::var_os("PATH")
        .map(|paths| {
            std::env::split_paths(&paths).any(|dir| {
                let candidate = dir.join(binary);
                candidate
                    .metadata()
                    .map(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
                    .unwrap_or(false)
            })
        })
        .unwrap_or(false)
}

fn spawn(binary: &str, token: &str, log: &Arc<Mutex<VecDeque<String>>>) -> Result<Child, String> {
    let mut child = tokio::process::Command::new(binary)
        .arg("tunnel")
        .arg("--no-autoupdate")
        .arg("run")
        // Through the environment, not `--token`: an argument is world-readable in
        // `/proc/<pid>/cmdline`, so any process in the container (nginx workers run as
        // another user) could read it.
        .env("TUNNEL_TOKEN", token)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|err| format!("could not start {binary}: {err}"))?;
    if let Some(pipe) = child.stdout.take() {
        pump(pipe, Arc::clone(log));
    }
    if let Some(pipe) = child.stderr.take() {
        pump(pipe, Arc::clone(log));
    }
    Ok(child)
}

/// cloudflared logs to stdout and stderr: keep the last lines for the panel and for `RUST_LOG`.
fn pump<R>(pipe: R, log: Arc<Mutex<VecDeque<String>>>)
where
    R: AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut lines = BufReader::new(pipe).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            tracing::debug!(target: "guaita::tunnel", "{line}");
            if let Ok(mut buffer) = log.lock() {
                if buffer.len() >= LOG_LINES {
                    buffer.pop_front();
                }
                buffer.push_back(line);
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store(dir: &Path, binary: &str) -> TunnelStore {
        TunnelStore::load(&dir.join("tunnel.json"), binary)
    }

    #[test]
    fn rejects_a_bad_source_and_an_empty_token() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = store(dir.path(), "cloudflared");
        let mut prefs = TunnelPrefs {
            enabled: true,
            token: "abc".to_string(),
            source: "not-an-ip".to_string(),
        };
        assert!(store.set(prefs.clone()).is_err());
        prefs.source = DEFAULT_SOURCE.to_string();
        assert!(store.set(prefs).is_ok());
    }

    #[test]
    fn an_enabled_tunnel_needs_a_token() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = store(dir.path(), "cloudflared");
        let prefs = TunnelPrefs {
            enabled: true,
            token: "  ".to_string(),
            source: default_source(),
        };
        assert!(store.set(prefs).is_err());
    }

    #[test]
    fn the_token_is_never_exposed_and_survives_a_reload() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("tunnel.json");
        let store = TunnelStore::load(&path, "cloudflared");
        store
            .set(TunnelPrefs {
                enabled: true,
                token: "secret-token-abcd".to_string(),
                source: "127.0.0.1".to_string(),
            })
            .expect("save");
        let status = store.status();
        assert!(status.configured);
        assert_eq!(status.token_hint, "…abcd");
        let raw = fs::read_to_string(&path).expect("read");
        assert!(
            !serde_json::to_string(&status)
                .unwrap()
                .contains("secret-token")
        );
        assert!(raw.contains("secret-token"));
        let reloaded = TunnelStore::load(&path, "cloudflared");
        assert_eq!(reloaded.get().token, "secret-token-abcd");
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[tokio::test]
    async fn a_missing_binary_is_reported_and_does_not_panic() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Arc::new(store(dir.path(), "/nonexistent/cloudflared"));
        store
            .set(TunnelPrefs {
                enabled: true,
                token: "token".to_string(),
                source: default_source(),
            })
            .expect("save");
        store.sync();
        let status = store.status();
        assert!(!status.running);
        assert!(status.last_error.is_some());
    }

    #[tokio::test]
    async fn the_child_is_started_and_stopped_with_the_preferences() {
        let dir = tempfile::tempdir().expect("tempdir");
        // A stand-in for cloudflared: ignores the arguments and stays alive.
        let script = dir.path().join("fake-cloudflared");
        fs::write(&script, "#!/bin/sh\nexec sleep 60\n").expect("write");
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).expect("chmod");
        let store = Arc::new(store(dir.path(), script.to_str().unwrap()));
        store
            .set(TunnelPrefs {
                enabled: true,
                token: "token".to_string(),
                source: default_source(),
            })
            .expect("save");
        store.sync();
        let status = store.status();
        assert!(status.running, "last_error: {:?}", status.last_error);
        assert!(status.pid.is_some());

        store
            .set(TunnelPrefs {
                enabled: false,
                token: String::new(),
                source: default_source(),
            })
            .expect("save");
        store.sync();
        assert!(!store.status().running);
    }
}
