// SPDX-License-Identifier: GPL-3.0-only
//! What Guaita tells somebody when something happens: an address banned, a certificate about to
//! expire, the tunnel down, nginx refusing the configuration.
//!
//! A channel is a plain HTTP POST — a generic webhook signed with HMAC-SHA256, ntfy or Telegram —
//! because that reaches a phone, a chat or any automation without a client library on either side.
//! Delivery is best effort and asynchronous: a channel that fails is logged and never delays the
//! request that raised the event. URLs and secrets live in `notify.json` (0600) and are never
//! returned by the API, only a host and the last characters of the URL.

use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::{Method, Request};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use ring::hmac;
use serde::{Deserialize, Serialize};

use crate::rules::{Ban, ProfileBan};

type HttpsClient = Client<hyper_rustls::HttpsConnector<HttpConnector>, Full<Bytes>>;

const TIMEOUT: Duration = Duration::from_secs(8);
/// Everything a channel can subscribe to; `test` is the panel's button.
pub const EVENTS: [&str; 6] = ["ban", "cert", "tunnel", "nginx", "disk", "test"];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// Any HTTP endpoint, JSON body, HMAC-SHA256 signature when a secret is set.
    Webhook,
    /// ntfy (self-hosted or ntfy.sh): the body is the message, the title a header.
    Ntfy,
    /// Telegram `sendMessage`; `secret` is the chat id.
    Telegram,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Channel {
    pub id: String,
    pub kind: Kind,
    #[serde(default)]
    pub name: String,
    /// Where to POST. For Telegram this is the full `sendMessage` URL, bot token included.
    pub url: String,
    /// Webhook signing secret, or the chat id for Telegram.
    #[serde(default)]
    pub secret: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Subscribed events; empty means all of them.
    #[serde(default)]
    pub events: Vec<String>,
}

impl Channel {
    fn wants(&self, event: &str) -> bool {
        self.events.is_empty() || self.events.iter().any(|want| want == event)
    }
}

/// What the panel sees: never the URL (its path can carry a token) nor the secret.
#[derive(Debug, Clone, Serialize)]
pub struct ChannelView {
    pub id: String,
    pub kind: Kind,
    pub name: String,
    pub enabled: bool,
    pub events: Vec<String>,
    /// Scheme and host only.
    pub url_host: String,
    /// Last characters of the URL, to tell two channels apart.
    pub url_hint: String,
    pub secret_set: bool,
}

/// Something worth telling. `key` names the condition, so the watchdog can tell "already said" from
/// "just happened".
#[derive(Clone, Debug, Serialize)]
pub struct Event {
    pub key: String,
    pub severity: String,
    pub title: String,
    pub detail: String,
    pub ts_ms: u64,
}

impl Event {
    pub fn new(
        key: &str,
        severity: &str,
        title: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            key: key.to_string(),
            severity: severity.to_string(),
            title: title.into(),
            detail: detail.into(),
            ts_ms: now_ms(),
        }
    }

    pub fn ban(ban: &Ban) -> Self {
        let minutes = ban.until_ms.saturating_sub(now_ms()) / 60_000;
        let detail = if ban.host_id.is_empty() {
            format!("{} (manual, {minutes} min left)", ban.reason)
        } else {
            format!(
                "{} — {} on {} ({minutes} min left)",
                ban.reason, ban.rule_name, ban.host_id
            )
        };
        Self::new("ban", "warning", format!("Banned {}", ban.ip), detail)
    }

    /// A ban that named a visitor. The id is not readable and would not help an operator, so the
    /// message carries the address it was seen from plus the last four characters, which is
    /// enough to find it in the panel.
    pub fn profile_ban(ban: &ProfileBan) -> Self {
        let minutes = ban.until_ms.saturating_sub(now_ms()) / 60_000;
        let since = ban
            .ips
            .first()
            .cloned()
            .unwrap_or_else(|| "an unknown address".to_string());
        let tail: String = ban
            .id
            .chars()
            .rev()
            .take(4)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        let detail = format!(
            "{} — {} on {} ({} min left, visitor …{tail})",
            ban.reason, ban.rule_name, ban.host_id, minutes
        );
        Self::new(
            "ban",
            "warning",
            format!("Banned a visitor from {since}"),
            detail,
        )
    }

    pub fn test() -> Self {
        Self::new(
            "test",
            "info",
            "Guaita notification test",
            "If you can read this, the channel works.",
        )
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Stored {
    #[serde(default)]
    channels: Vec<Channel>,
}

pub struct NotifyStore {
    path: PathBuf,
    channels: Mutex<Vec<Channel>>,
    client: HttpsClient,
}

impl NotifyStore {
    pub fn load(path: &Path) -> Self {
        let stored: Stored = fs::read(path)
            .ok()
            .and_then(|raw| serde_json::from_slice(&raw).ok())
            .unwrap_or_default();
        // Both schemes: ntfy and webhooks are often plain HTTP inside the LAN.
        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_native_roots()
            .expect("system TLS roots")
            .https_or_http()
            .enable_http1()
            .build();
        Self {
            path: path.to_path_buf(),
            channels: Mutex::new(stored.channels),
            client: Client::builder(TokioExecutor::new())
                .pool_idle_timeout(Duration::from_secs(30))
                .build(connector),
        }
    }

    pub fn view(&self) -> Vec<ChannelView> {
        let Ok(channels) = self.channels.lock() else {
            return Vec::new();
        };
        channels.iter().map(view_of).collect()
    }

    pub fn channels(&self) -> Vec<Channel> {
        self.channels.lock().map(|c| c.clone()).unwrap_or_default()
    }

    /// Replaces the whole list: the panel edits channels as a set, and an absent URL or secret
    /// keeps the stored one (the panel never receives them).
    pub fn set(&self, incoming: Vec<Channel>) -> Result<Vec<ChannelView>, String> {
        let previous = self.channels();
        let mut next = Vec::with_capacity(incoming.len());
        for mut channel in incoming {
            if channel.id.is_empty() {
                channel.id = format!("nid_{}", crate::feed::now_ms());
            }
            if let Some(old) = previous.iter().find(|old| old.id == channel.id) {
                if channel.url.trim().is_empty() {
                    channel.url = old.url.clone();
                }
                if channel.secret.is_empty() {
                    channel.secret = old.secret.clone();
                }
            }
            validate(&channel)?;
            next.push(channel);
        }
        self.persist(&next)?;
        Ok(self.view())
    }

    /// One channel by id, to test it from the panel.
    pub async fn send_test(&self, id: &str) -> Result<(), String> {
        let channel = self
            .channels()
            .into_iter()
            .find(|channel| channel.id == id)
            .ok_or_else(|| "that channel does not exist".to_string())?;
        deliver(&self.client, &channel, &Event::test()).await
    }

    /// Tells every subscribed channel. Never blocks: this is called from request handlers and from
    /// the watchdog.
    pub fn dispatch(&self, event: Event) {
        let targets: Vec<Channel> = self
            .channels()
            .into_iter()
            .filter(|channel| channel.enabled && channel.wants(&event.key))
            .collect();
        if targets.is_empty() {
            return;
        }
        let client = self.client.clone();
        tokio::spawn(async move {
            for channel in targets {
                if let Err(err) = deliver(&client, &channel, &event).await {
                    tracing::warn!(
                        channel = %channel.id,
                        kind = ?channel.kind,
                        error = %err,
                        "notification could not be delivered"
                    );
                }
            }
        });
    }

    fn persist(&self, channels: &[Channel]) -> Result<(), String> {
        let raw = serde_json::to_vec_pretty(&Stored {
            channels: channels.to_vec(),
        })
        .map_err(|e| e.to_string())?;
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
        if let Ok(mut stored) = self.channels.lock() {
            *stored = channels.to_vec();
        }
        Ok(())
    }
}

fn view_of(channel: &Channel) -> ChannelView {
    let (host, hint) = split_url(&channel.url);
    ChannelView {
        id: channel.id.clone(),
        kind: channel.kind,
        name: channel.name.clone(),
        enabled: channel.enabled,
        events: channel.events.clone(),
        url_host: host,
        url_hint: hint,
        secret_set: !channel.secret.is_empty(),
    }
}

/// `https://ntfy.example/topic` → (`https://ntfy.example`, `opic`).
fn split_url(url: &str) -> (String, String) {
    let trimmed = url.trim();
    let (scheme, rest) = trimmed
        .split_once("://")
        .map(|(scheme, rest)| (format!("{scheme}://"), rest))
        .unwrap_or_else(|| (String::new(), trimmed));
    let host = rest.split('/').next().unwrap_or(rest);
    let hint: String = trimmed.chars().rev().take(4).collect();
    (format!("{scheme}{host}"), hint.chars().rev().collect())
}

fn validate(channel: &Channel) -> Result<(), String> {
    let url = channel.url.trim();
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err("the URL must start with http:// or https://".to_string());
    }
    if url.contains(char::is_whitespace) {
        return Err("the URL cannot contain spaces".to_string());
    }
    let Some(host) = url
        .split_once("://")
        .map(|(_, rest)| rest)
        .and_then(|rest| rest.split('/').next())
    else {
        return Err("the URL has no host".to_string());
    };
    if host.is_empty() {
        return Err("the URL has no host".to_string());
    }
    for event in &channel.events {
        if !EVENTS.contains(&event.as_str()) {
            return Err(format!("unknown event '{event}': {}", EVENTS.join(", ")));
        }
    }
    if channel.kind == Kind::Telegram && channel.secret.trim().is_empty() {
        return Err("Telegram needs the chat id in the secret field".to_string());
    }
    if channel.name.chars().count() > 60 {
        return Err("the name is too long (60 characters at most)".to_string());
    }
    Ok(())
}

/// The POST each kind expects. Split out so the tests can read it without a network.
fn request_for(channel: &Channel, event: &Event) -> Request<Full<Bytes>> {
    let body = match channel.kind {
        Kind::Webhook => serde_json::to_string(&serde_json::json!({
            "event": event.key,
            "severity": event.severity,
            "title": event.title,
            "detail": event.detail,
            "ts_ms": event.ts_ms,
            "channel": channel.name,
        }))
        .unwrap_or_default(),
        Kind::Ntfy => format!("{}\n{}", event.title, event.detail),
        Kind::Telegram => serde_json::to_string(&serde_json::json!({
            "chat_id": channel.secret,
            "text": format!("{}\n{}", event.title, event.detail),
            "disable_web_page_preview": true,
        }))
        .unwrap_or_default(),
    };

    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(channel.url.trim())
        .header("content-type", "application/json")
        .header("user-agent", "guaita")
        .header("x-guaita-event", &event.key);
    builder = match channel.kind {
        Kind::Webhook => {
            let mut builder = builder.header("content-type", "application/json");
            if !channel.secret.is_empty() {
                let key = hmac::Key::new(hmac::HMAC_SHA256, channel.secret.as_bytes());
                let signature = hmac::sign(&key, body.as_bytes());
                builder = builder.header(
                    "x-guaita-signature",
                    format!("sha256={}", hex(signature.as_ref())),
                );
            }
            builder
        }
        Kind::Ntfy => builder
            .header("content-type", "text/plain; charset=utf-8")
            .header("title", ascii_header(&event.title))
            .header("priority", severity_priority(&event.severity))
            .header("tags", "warning"),
        Kind::Telegram => builder.header("content-type", "application/json"),
    };
    builder
        .body(Full::new(Bytes::from(body)))
        .expect("notification request")
}

/// ntfy takes the title in a header: keep it printable ASCII so no client mangles it.
fn ascii_header(value: &str) -> String {
    let cleaned: String = value
        .chars()
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' {
                c
            } else {
                ' '
            }
        })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "Guaita".to_string()
    } else {
        trimmed.chars().take(120).collect()
    }
}

fn severity_priority(severity: &str) -> &'static str {
    match severity {
        "error" => "4",
        "warning" => "3",
        _ => "2",
    }
}

async fn deliver(client: &HttpsClient, channel: &Channel, event: &Event) -> Result<(), String> {
    let request = request_for(channel, event);
    let response = tokio::time::timeout(TIMEOUT, client.request(request))
        .await
        .map_err(|_| "timed out after 8 s".to_string())?
        .map_err(|e| e.to_string())?;
    let status = response.status();
    if !status.is_success() {
        let body = response
            .into_body()
            .collect()
            .await
            .map(|body| body.to_bytes())
            .unwrap_or_default();
        let text = String::from_utf8_lossy(&body);
        return Err(format!(
            "{status}: {}",
            text.chars().take(200).collect::<String>()
        ));
    }
    Ok(())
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

fn default_true() -> bool {
    true
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn channel(kind: Kind, url: &str) -> Channel {
        Channel {
            id: "nid_1".to_string(),
            kind,
            name: "phone".to_string(),
            url: url.to_string(),
            secret: String::new(),
            enabled: true,
            events: Vec::new(),
        }
    }

    fn ban() -> Ban {
        Ban {
            ip: "203.0.113.5".to_string(),
            host_id: "web".to_string(),
            rule_id: "login-bruteforce".to_string(),
            rule_name: "Login brute force".to_string(),
            reason: "3 failures in 30 minutes".to_string(),
            manual: false,
            created_at_ms: 0,
            until_ms: now_ms() + 3_600_000,
            strikes: 1,
            evidence: Vec::new(),
        }
    }

    #[test]
    fn a_url_without_scheme_or_host_is_refused_before_it_is_saved() {
        assert!(validate(&channel(Kind::Webhook, "ntfy.sh/topic")).is_err());
        assert!(validate(&channel(Kind::Webhook, "https://")).is_err());
        // A pasted URL usually carries a trailing space: it is trimmed, not refused.
        assert!(validate(&channel(Kind::Webhook, "https://ntfy.sh/topic ")).is_ok());
        assert!(validate(&channel(Kind::Webhook, "https://ntfy.sh/my topic")).is_err());
        assert!(validate(&channel(Kind::Webhook, "https://ntfy.sh/topic")).is_ok());
        assert!(validate(&channel(Kind::Webhook, "http://192.168.1.10/hook")).is_ok());
        // Telegram needs the chat, and the event list is closed.
        let mut telegram = channel(Kind::Telegram, "https://api.telegram.org/bot1/sendMessage");
        assert!(validate(&telegram).is_err());
        telegram.secret = "12345".to_string();
        assert!(validate(&telegram).is_ok());
        let mut unknown = channel(Kind::Webhook, "https://example.com/hook");
        unknown.events = vec!["ban".to_string(), "explosion".to_string()];
        assert!(validate(&unknown).is_err());
    }

    #[test]
    fn the_panel_never_sees_the_url_path_nor_the_secret() {
        let mut stored = channel(
            Kind::Telegram,
            "https://api.telegram.org/botSECRET/sendMessage",
        );
        stored.secret = "12345".to_string();
        let view = view_of(&stored);
        assert_eq!(view.url_host, "https://api.telegram.org");
        assert!(!view.url_host.contains("SECRET"));
        assert_eq!(view.url_hint, "sage");
        assert!(view.secret_set);
        let json = serde_json::to_string(&view).expect("json");
        assert!(!json.contains("SECRET"), "{json}");
        assert!(!json.contains("12345"), "{json}");
    }

    #[test]
    fn a_webhook_is_signed_with_the_secret_it_was_given() {
        let mut hook = channel(Kind::Webhook, "https://example.com/hook");
        hook.secret = "s3cr3t".to_string();
        let event = Event::ban(&ban());
        let request = request_for(&hook, &event);
        let signature = request
            .headers()
            .get("x-guaita-signature")
            .and_then(|value| value.to_str().ok())
            .expect("signature")
            .to_string();
        let body = serde_json::to_string(&serde_json::json!({
            "event": "ban",
            "severity": "warning",
            "title": event.title,
            "detail": event.detail,
            "ts_ms": event.ts_ms,
            "channel": "phone",
        }))
        .expect("body");
        let key = hmac::Key::new(hmac::HMAC_SHA256, b"s3cr3t");
        let expected = hex(hmac::sign(&key, body.as_bytes()).as_ref());
        assert_eq!(signature, format!("sha256={expected}"));
        // Without a secret there is nothing to sign with.
        let unsigned = channel(Kind::Webhook, "https://example.com/hook");
        assert!(
            request_for(&unsigned, &event)
                .headers()
                .get("x-guaita-signature")
                .is_none()
        );
    }

    #[test]
    fn each_kind_gets_the_body_its_service_expects() {
        let event = Event::test();
        let ntfy = request_for(&channel(Kind::Ntfy, "https://ntfy.sh/guaita"), &event);
        assert_eq!(ntfy.method(), Method::POST);
        assert_eq!(
            ntfy.headers().get("title").and_then(|v| v.to_str().ok()),
            Some("Guaita notification test")
        );
        let telegram = request_for(
            &{
                let mut c = channel(Kind::Telegram, "https://api.telegram.org/bot1/sendMessage");
                c.secret = "42".to_string();
                c
            },
            &event,
        );
        assert_eq!(
            telegram
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok()),
            Some("application/json")
        );
    }

    #[test]
    fn a_channel_without_events_takes_them_all_and_a_list_only_those() {
        let all = channel(Kind::Webhook, "https://example.com/hook");
        assert!(all.wants("ban") && all.wants("disk") && all.wants("test"));
        let mut some = channel(Kind::Webhook, "https://example.com/hook");
        some.events = vec!["ban".to_string()];
        assert!(some.wants("ban"));
        assert!(!some.wants("disk"));
    }

    #[test]
    fn saving_keeps_the_stored_url_when_the_panel_sends_none() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = NotifyStore::load(&dir.path().join("notify.json"));
        let mut first = channel(Kind::Webhook, "https://example.com/hook");
        first.secret = "s3cr3t".to_string();
        store.set(vec![first.clone()]).expect("save");
        // The panel edits it disabled, without URL nor secret: both stay.
        let mut edit = first.clone();
        edit.url = String::new();
        edit.secret = String::new();
        edit.enabled = false;
        let view = store.set(vec![edit]).expect("save edit");
        assert_eq!(view.len(), 1);
        assert!(!view[0].enabled);
        assert!(view[0].secret_set);
        let stored = store.channels();
        assert_eq!(stored[0].url, "https://example.com/hook");
        assert_eq!(stored[0].secret, "s3cr3t");
        let mode = fs::metadata(dir.path().join("notify.json"))
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
}
