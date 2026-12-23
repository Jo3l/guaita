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
/// cloudflared failures that retrying cannot fix: a wrong token would restart every few seconds
/// forever and the panel would only show "restarts".
const FATAL: &[&str] = &[
    "token is not valid",
    "invalid tunnel secret",
    "failed to parse tunnel token",
    "invalid tunnel token",
    "cannot parse tunnel token",
];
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
    /// cloudflared said something retrying cannot fix (a rejected token): stay stopped until the
    /// preferences are saved again, instead of looping and hiding the reason.
    fatal: bool,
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
            fatal: false,
        }
    }

    fn kill(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.start_kill();
        }
        self.started = None;
        self.token_key = 0;
        self.retry_at = None;
        self.fatal = false;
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

    /// Saves and returns the normalized preferences. The token is normalized, never logged.
    pub fn set(&self, prefs: TunnelPrefs) -> Result<TunnelPrefs, String> {
        let token = normalize_token(&prefs.token)?;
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
        let (running, pid, restarts, last_error, fatal) = match &runner {
            Some(runner) => (
                runner.child.is_some(),
                runner.child.as_ref().and_then(|child| child.id()),
                runner.restarts,
                runner.last_error.clone(),
                runner.fatal,
            ),
            None => (false, None, 0, None, false),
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
            fatal,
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

        // A new token is a new tunnel: replace the child instead of waiting for a failure, and
        // forget a fatal outcome recorded for the previous one (there is no child to replace when
        // the rejected token already stopped it).
        if runner.token_key != prefs.key() {
            runner.kill();
            runner.restarts = 0;
        }

        if let Some(child) = runner.child.as_mut() {
            match child.try_wait() {
                Ok(Some(status)) => {
                    runner.child = None;
                    runner.started = None;
                    let lines = self.lines();
                    let detail = last_meaningful(&lines);
                    runner.last_error = Some(match &detail {
                        // The exit status alone says nothing: carry cloudflared's own line.
                        Some(line) => format!("cloudflared exited ({status}): {line}"),
                        None => format!("cloudflared exited ({status})"),
                    });
                    match fatal_reason(&lines) {
                        Some(reason) => {
                            runner.fatal = true;
                            runner.retry_at = None;
                            let reason = reason.trim_end_matches('.').trim();
                            runner.last_error = Some(format!(
                                "cloudflared stopped: {reason}. Fix the token and save again"
                            ));
                        }
                        None => {
                            runner.retry_at = Some(Instant::now() + backoff(runner.restarts));
                            runner.restarts = runner.restarts.saturating_add(1);
                        }
                    }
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
        if runner.fatal {
            return;
        }
        if runner
            .retry_at
            .map(|at| Instant::now() < at)
            .unwrap_or(false)
        {
            return;
        }

        // The panel shows this run's output, never the previous one's: a stale "Registered tunnel
        // connection" next to a failure is worse than no log at all.
        if let Ok(mut buffer) = self.log.lock() {
            buffer.clear();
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

    /// Kills the child (if there is one) and starts it again with the saved preferences: the way
    /// back after a fatal error without having to retype the token.
    pub fn restart(&self) {
        if let Ok(mut runner) = self.runner.lock() {
            runner.kill();
            runner.restarts = 0;
            runner.last_error = None;
        }
        self.sync();
    }

    fn lines(&self) -> Vec<String> {
        self.log
            .lock()
            .map(|lines| lines.iter().cloned().collect())
            .unwrap_or_default()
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
    /// cloudflared reported something retrying cannot fix: it stays stopped until the
    /// preferences change or somebody asks for a restart.
    pub fatal: bool,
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

/// The last line worth showing: cloudflared's own error when there is one.
fn last_meaningful(lines: &[String]) -> Option<String> {
    let non_empty = |line: &&String| !line.trim().is_empty();
    lines
        .iter()
        .rev()
        .filter(non_empty)
        .find(|line| line.contains(" ERR ") || line.contains(" FTL ") || line.contains("err="))
        .or_else(|| lines.iter().rev().find(non_empty))
        .map(|line| line.trim().to_string())
}

/// Failures that retrying cannot fix.
fn fatal_reason(lines: &[String]) -> Option<String> {
    lines.iter().rev().find_map(|line| {
        let lower = line.to_lowercase();
        FATAL
            .iter()
            .any(|needle| lower.contains(needle))
            .then(|| line.trim().to_string())
    })
}

/// Whatever was pasted, the token is the value that decodes as one: the dashboard's command, a
/// quoted value, the JSON of `cloudflared tunnel token`... The text around it does not matter.
fn normalize_token(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if let Some(token) = words(trimmed).find(|word| is_tunnel_token(word)) {
        return Ok(token.to_string());
    }
    // Nothing decoded: say what was pasted instead of a generic "not a token".
    if looks_like_tunnel_id(trimmed) {
        return Err(
            "that is the tunnel id (a UUID), not the token: in Cloudflare open the tunnel and \
             copy the value that starts with eyJ… (Install connector → the docker command, or \
             `cloudflared tunnel token`)"
                .to_string(),
        );
    }
    if let Some(word) = words(trimmed).find(|word| word.starts_with("eyJ")) {
        let decodes = base64_decode(word)
            .is_some_and(|raw| serde_json::from_slice::<serde_json::Value>(&raw).is_ok());
        return Err(if decodes {
            "that base64 is not a tunnel token: it carries no tunnel id and secret".to_string()
        } else {
            "the token looks like the real one but does not decode: it was copied incomplete \
             (paste it in one piece)"
                .to_string()
        });
    }
    Err(
        "that is not a tunnel token: paste the token (it starts with eyJ…) or the whole command \
         Cloudflare gives you"
            .to_string(),
    )
}

/// The words of whatever was pasted, without the shell punctuation around them.
fn words(raw: &str) -> impl Iterator<Item = &str> {
    raw.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '"' | '\'' | '`' | '=' | ',' | ';' | '(' | ')' | '{' | '}' | '[' | ']'
            )
    })
    .map(str::trim)
    .filter(|word| word.len() >= 20)
}

/// `8-4-4-4-12` hex: the tunnel id the dashboard shows next to the token.
fn looks_like_tunnel_id(raw: &str) -> bool {
    const SIZES: [usize; 5] = [8, 4, 4, 4, 12];
    raw.split(|c: char| !c.is_ascii_hexdigit() && c != '-')
        .filter(|word| word.contains('-'))
        .any(|word| {
            let parts: Vec<&str> = word.split('-').collect();
            parts.len() == SIZES.len()
                && parts
                    .iter()
                    .zip(SIZES)
                    .all(|(part, size)| part.len() == size)
                && word.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
        })
}

/// A remote-managed token: base64url of `{"a": account, "t": tunnel id, "s": secret}`.
fn is_tunnel_token(token: &str) -> bool {
    let Some(raw) = base64_decode(token) else {
        return false;
    };
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&raw) else {
        return false;
    };
    ["t", "s"].iter().all(|key| {
        value
            .get(*key)
            .and_then(|field| field.as_str())
            .is_some_and(|field| !field.trim().is_empty())
    })
}

/// base64url (and plain base64) without pulling a crate: the token is the only thing decoded here.
fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for byte in input.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => break,
            b'\n' | b'\r' | b' ' => continue,
            _ => return None,
        } as u32;
        buffer = (buffer << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    Some(out)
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

    /// Minimal base64url encoder for the tests: the decoder under test is the other half.
    fn encode(raw: &str) -> String {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let bytes = raw.as_bytes();
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b = [
                chunk[0],
                *chunk.get(1).unwrap_or(&0),
                *chunk.get(2).unwrap_or(&0),
            ];
            let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
            for index in 0..=chunk.len() {
                out.push(ALPHABET[((n >> (18 - 6 * index)) & 0x3f) as usize] as char);
            }
        }
        out
    }

    fn token() -> String {
        encode(r#"{"a":"acc-1","t":"tunnel-abc-123","s":"secret-value"}"#)
    }

    #[test]
    fn the_command_from_the_dashboard_is_accepted_and_only_the_token_is_kept() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = store(dir.path(), "cloudflared");
        let command = format!(
            "docker run cloudflare/cloudflared:latest tunnel --no-autoupdate run --token {}",
            token()
        );
        let saved = store
            .set(TunnelPrefs {
                enabled: true,
                token: command,
                source: default_source(),
            })
            .expect("the whole command is what Cloudflare gives you");
        assert_eq!(saved.token, token());
        assert_eq!(store.get().token, token());
    }

    #[test]
    fn the_token_is_found_wherever_it_was_pasted() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = store(dir.path(), "cloudflared");
        let with = |token: &str| TunnelPrefs {
            enabled: true,
            token: token.to_string(),
            source: default_source(),
        };
        let bare = token();
        // Every installer Cloudflare offers, one per environment: the token travels inside and
        // the rest of the line does not matter.
        for pasted in [
            bare.clone(),
            format!("--token={bare}"),
            format!("--token '{bare}'"),
            format!("cloudflared.exe service install {bare}"),
            format!("sudo cloudflared service install {bare}"),
            format!("brew install cloudflared && sudo cloudflared service install {bare}"),
            format!("cloudflared tunnel run --token {bare}"),
            format!("TUNNEL_TOKEN={bare}; cloudflared tunnel run"),
            format!(
                "docker run cloudflare/cloudflared:latest tunnel --no-autoupdate run --token {bare}"
            ),
            format!(
                "# Add cloudflare gpg key\n\
                 sudo mkdir -p --mode=0755 /usr/share/keyrings\n\
                 curl -fsSL https://pkg.cloudflare.com/cloudflare-main.gpg | sudo tee \
                 /usr/share/keyrings/cloudflare-main.gpg >/dev/null\n\
                 echo 'deb [signed-by=/usr/share/keyrings/cloudflare-main.gpg] \
                 https://pkg.cloudflare.com/cloudflared any main' | sudo tee \
                 /etc/apt/sources.list.d/cloudflared.list\n\
                 sudo apt-get update && sudo apt-get install cloudflared\n\
                 sudo cloudflared service install {bare}"
            ),
            // The dashboard shows the id next to it: the token is still the one that decodes.
            format!("Tunnel id a408d8ae-93b6-4349-8578-398426e97996 token {bare}"),
        ] {
            assert_eq!(
                store
                    .set(with(&pasted))
                    .expect("the token is in there")
                    .token,
                bare,
                "pasted: {pasted}"
            );
        }
    }

    #[test]
    fn a_tunnel_id_or_something_incomplete_says_what_is_wrong() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = store(dir.path(), "cloudflared");
        let with = |token: &str| TunnelPrefs {
            enabled: true,
            token: token.to_string(),
            source: default_source(),
        };
        // The id is what sits next to the token in the dashboard: the classic mistake.
        let err = store
            .set(with("a408d8ae-93b6-4349-8578-398426e97996"))
            .expect_err("that is the id, not the token");
        assert!(err.contains("tunnel id"), "{err}");
        // A truncated token is diagnosed as such.
        let cut = format!("{}…", &token()[..20]);
        let err = store.set(with(&cut)).expect_err("incomplete");
        assert!(err.contains("incomplete"), "{err}");
        // Base64 JSON, but not a tunnel token (no secret).
        let err = store
            .set(with(&encode(r#"{"a":"acc-1"}"#)))
            .expect_err("not a tunnel token");
        assert!(err.contains("not a tunnel token"), "{err}");
        // Prose is not a token either, and the message says what a token looks like.
        let err = store.set(with("hello world")).expect_err("prose");
        assert!(err.contains("eyJ"), "{err}");
    }

    #[test]
    fn the_panel_shows_cloudflared_s_own_line_and_gives_up_on_a_bad_token() {
        assert_eq!(
            last_meaningful(&[
                "INF start".to_string(),
                "Provided Tunnel token is not valid.".to_string()
            ]),
            Some("Provided Tunnel token is not valid.".to_string())
        );
        assert_eq!(
            last_meaningful(&["INF start".to_string(), "  ".to_string()]),
            Some("INF start".to_string())
        );
        let fatal = fatal_reason(&[
            "INF Starting tunnel".to_string(),
            "ERR Provided Tunnel token is not valid.".to_string(),
        ]);
        assert!(fatal.is_some(), "a rejected token is not retryable");
        assert!(
            fatal_reason(&["ERR failed to connect: network unreachable".to_string()]).is_none(),
            "a network hiccup is retried"
        );
    }

    #[tokio::test]
    async fn a_rejected_token_stops_the_restarts() {
        let dir = tempfile::tempdir().expect("tempdir");
        let script = dir.path().join("bad-cloudflared");
        fs::write(
            &script,
            "#!/bin/sh\necho 'Provided Tunnel token is not valid.' >&2\nexit 1\n",
        )
        .expect("write");
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).expect("chmod");
        let store = Arc::new(store(dir.path(), script.to_str().unwrap()));
        store
            .set(TunnelPrefs {
                enabled: true,
                token: token(),
                source: default_source(),
            })
            .expect("save");
        store.sync();
        tokio::time::sleep(Duration::from_millis(400)).await;
        store.sync();

        let status = store.status();
        assert!(!status.running);
        assert_eq!(status.restarts, 0, "a rejected token does not loop");
        let error = status.last_error.expect("error");
        assert!(error.contains("not valid"), "{error}");
        assert!(error.contains("save again"), "{error}");

        // Another tick does not spawn it again.
        store.sync();
        assert!(!store.status().running);

        // Asking for a restart is also a new attempt, without retyping the token.
        store.restart();
        assert!(store.status().running, "the restart spawns the child again");
        assert!(!store.status().fatal, "the fatal outcome is cleared");
        tokio::time::sleep(Duration::from_millis(400)).await;
        store.sync();

        // A different token is a new attempt: the fatal outcome of the previous one is forgotten.
        store
            .set(TunnelPrefs {
                enabled: true,
                token: encode(r#"{"a":"acc-1","t":"another-tunnel","s":"secret"}"#),
                source: default_source(),
            })
            .expect("save");
        store.sync();
        assert!(store.status().running, "the new token is tried");
    }

    #[test]
    fn rejects_a_bad_source_and_an_empty_token() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = store(dir.path(), "cloudflared");
        let mut prefs = TunnelPrefs {
            enabled: true,
            token: token(),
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
        let secret = token();
        store
            .set(TunnelPrefs {
                enabled: true,
                token: secret.clone(),
                source: "127.0.0.1".to_string(),
            })
            .expect("save");
        let status = store.status();
        assert!(status.configured);
        let tail: String = secret
            .chars()
            .rev()
            .take(4)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        assert_eq!(status.token_hint, format!("…{tail}"));
        let raw = fs::read_to_string(&path).expect("read");
        assert!(!serde_json::to_string(&status).unwrap().contains(&secret));
        assert!(raw.contains(&secret));
        let reloaded = TunnelStore::load(&path, "cloudflared");
        assert_eq!(reloaded.get().token, secret);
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
                token: token(),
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
                token: token(),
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
