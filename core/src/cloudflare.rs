// SPDX-License-Identifier: GPL-3.0-only
//! Cloudflare Lists as a sink: when the site sits behind Cloudflare, the block has to happen
//! there — our kernel never sees the client's address, Cloudflare does.
//!
//! The list is kept in sync with the bans (`PUT …/items` replaces the whole list, which avoids
//! keeping item ids and cannot drift). Cloudflare processes bulk writes asynchronously and answers
//! 429 while one is in flight, so the caller marks the store dirty and a later tick retries instead
//! of hammering: a burst of bans costs one write.
//!
//! The token is an account-scoped API token with `Account Filter Lists: Edit`. It is stored 0600 and
//! never returned: the panel sees the last four characters, like every other secret here.

use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::{Method, Request};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use serde::{Deserialize, Serialize};

use crate::rules::Ban;

type HttpsClient = Client<hyper_rustls::HttpsConnector<HttpConnector>, Full<Bytes>>;

const TIMEOUT: Duration = Duration::from_secs(20);
/// Cloudflare accepts a large replace, but a list that big is a sign of something else going on.
const MAX_ITEMS: usize = 1000;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CloudflarePrefs {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub account_id: String,
    #[serde(default)]
    pub list_id: String,
    #[serde(default)]
    pub token: String,
    /// Filled from the API: the name is what the WAF expression references.
    #[serde(default)]
    pub list_name: String,
}

impl CloudflarePrefs {
    pub fn configured(&self) -> bool {
        !self.account_id.is_empty() && !self.list_id.is_empty() && !self.token.is_empty()
    }
}

#[derive(Debug, Clone, Default)]
struct LastSync {
    at_ms: u64,
    count: usize,
    error: Option<String>,
}

/// What the panel may see.
#[derive(Debug, Clone, Serialize)]
pub struct View {
    pub enabled: bool,
    pub configured: bool,
    pub account_id: String,
    pub list_id: String,
    pub list_name: String,
    pub token_hint: String,
    pub last_sync_ms: u64,
    pub count: usize,
    pub last_error: Option<String>,
    /// Bans happened since the last successful write.
    pub pending: bool,
}

pub struct CloudflareStore {
    path: PathBuf,
    base: String,
    prefs: Mutex<CloudflarePrefs>,
    last: Mutex<LastSync>,
    dirty: AtomicBool,
    client: HttpsClient,
}

impl CloudflareStore {
    pub fn load(path: &Path, base: &str) -> Self {
        let prefs: CloudflarePrefs = fs::read(path)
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
            base: base.trim_end_matches('/').to_string(),
            prefs: Mutex::new(prefs),
            last: Mutex::new(LastSync::default()),
            dirty: AtomicBool::new(false),
            client: Client::builder(TokioExecutor::new())
                .pool_idle_timeout(Duration::from_secs(30))
                .build(connector),
        }
    }

    pub fn view(&self) -> View {
        let prefs = self.prefs.lock().map(|p| p.clone()).unwrap_or_default();
        let last = self.last.lock().map(|l| l.clone()).unwrap_or_default();
        let token = prefs.token.as_str();
        View {
            enabled: prefs.enabled,
            configured: prefs.configured(),
            account_id: prefs.account_id.clone(),
            list_id: prefs.list_id.clone(),
            list_name: prefs.list_name.clone(),
            token_hint: if token.len() > 4 {
                token[token.len() - 4..].to_string()
            } else {
                String::new()
            },
            last_sync_ms: last.at_ms,
            count: last.count,
            last_error: last.error.clone(),
            pending: self.dirty.load(Ordering::Relaxed),
        }
    }

    pub fn enabled(&self) -> bool {
        self.prefs
            .lock()
            .map(|prefs| prefs.enabled && prefs.configured())
            .unwrap_or(false)
    }

    /// Saves what the panel sent. An empty token keeps the stored one (it is never returned).
    /// When the credentials are complete, the list is fetched once: a wrong token or list id is
    /// refused here, not the first time a ban happens.
    pub async fn save(
        &self,
        enabled: Option<bool>,
        account_id: Option<String>,
        list_id: Option<String>,
        token: Option<String>,
        forget: bool,
    ) -> Result<View, String> {
        let mut next = self.prefs.lock().map(|p| p.clone()).unwrap_or_default();
        if forget {
            next = CloudflarePrefs::default();
        } else {
            if let Some(account) = account_id {
                next.account_id = account.trim().to_string();
            }
            if let Some(list) = list_id {
                next.list_id = list.trim().to_string();
            }
            if let Some(token) = token
                && !token.trim().is_empty()
            {
                next.token = token.trim().to_string();
            }
            if let Some(enabled) = enabled {
                next.enabled = enabled;
            }
        }

        if next.configured() {
            let info = self.fetch_list(&next).await?;
            if info.kind != "ip" {
                return Err(format!(
                    "that list holds {} items, not IP addresses: pick or create an IP list",
                    info.kind
                ));
            }
            next.list_name = info.name;
        } else if next.enabled {
            return Err(
                "the account id, the list id and a token are needed to turn this on".into(),
            );
        }

        self.persist(&next)?;
        if next.enabled {
            self.mark_dirty();
        }
        Ok(self.view())
    }

    pub fn mark_dirty(&self) {
        self.dirty.store(true, Ordering::Relaxed);
    }

    /// True when something changed since the last successful write.
    pub fn pending(&self) -> bool {
        self.dirty.load(Ordering::Relaxed) && self.enabled()
    }

    /// Replaces the whole list with the current bans. Only public addresses: Cloudflare would
    /// happily block a LAN range for every visitor behind it.
    pub async fn sync(&self, bans: &[Ban]) -> Result<usize, String> {
        let prefs = self.prefs.lock().map(|p| p.clone()).unwrap_or_default();
        if !prefs.configured() {
            return Err("Cloudflare is not configured".into());
        }
        let now = now_ms();
        let mut items: Vec<serde_json::Value> = bans
            .iter()
            .filter(|ban| is_public(&ban.ip))
            .map(|ban| {
                let minutes = ban.until_ms.saturating_sub(now) / 60_000;
                serde_json::json!({
                    "ip": ban.ip,
                    "comment": format!("guaita: {} ({minutes} min left)", ban.reason),
                })
            })
            .collect();
        items.truncate(MAX_ITEMS);

        let url = format!(
            "{}/accounts/{}/rules/lists/{}/items",
            self.base, prefs.account_id, prefs.list_id
        );
        let body = serde_json::json!({ "items": items });
        let result = self.send(Method::PUT, &url, &prefs.token, Some(body)).await;
        match result {
            Ok(_) => {
                if let Ok(mut last) = self.last.lock() {
                    last.at_ms = now;
                    last.count = items.len();
                    last.error = None;
                }
                self.dirty.store(false, Ordering::Relaxed);
                Ok(items.len())
            }
            Err(err) => {
                if let Ok(mut last) = self.last.lock() {
                    last.error = Some(err.clone());
                }
                // Still pending: the next tick tries again (429 while a write is in flight).
                self.dirty.store(true, Ordering::Relaxed);
                Err(err)
            }
        }
    }

    /// Forgets a token the user no longer trusts.
    pub fn forget(&self) -> Result<(), String> {
        self.persist(&CloudflarePrefs::default())
    }

    async fn fetch_list(&self, prefs: &CloudflarePrefs) -> Result<ListInfo, String> {
        let url = format!(
            "{}/accounts/{}/rules/lists/{}",
            self.base, prefs.account_id, prefs.list_id
        );
        let value = self.send(Method::GET, &url, &prefs.token, None).await?;
        let result = value.get("result").cloned().unwrap_or_default();
        Ok(ListInfo {
            name: result
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            kind: result
                .get("kind")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            num_items: result
                .get("num_items")
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
        })
    }

    async fn send(
        &self,
        method: Method,
        url: &str,
        token: &str,
        body: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, String> {
        let payload = match body {
            Some(body) => serde_json::to_vec(&body).map_err(|e| e.to_string())?,
            None => Vec::new(),
        };
        let request = Request::builder()
            .method(method)
            .uri(url)
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .header("user-agent", "guaita")
            .body(Full::new(Bytes::from(payload)))
            .map_err(|e| e.to_string())?;
        let response = tokio::time::timeout(TIMEOUT, self.client.request(request))
            .await
            .map_err(|_| "Cloudflare did not answer within 20 s".to_string())?
            .map_err(|e| e.to_string())?;
        let status = response.status();
        let raw = response
            .into_body()
            .collect()
            .await
            .map(|body| body.to_bytes())
            .unwrap_or_default();
        let value: serde_json::Value = serde_json::from_slice(&raw).unwrap_or_default();

        if status == hyper::StatusCode::UNAUTHORIZED || status == hyper::StatusCode::FORBIDDEN {
            return Err(
                "Cloudflare rejected the token: it needs the Account Filter Lists: Edit permission"
                    .into(),
            );
        }
        if !status.is_success() {
            return Err(describe_error(status.as_u16(), &value));
        }
        if value.get("success").and_then(|v| v.as_bool()) == Some(false) {
            return Err(describe_error(status.as_u16(), &value));
        }
        Ok(value)
    }

    fn persist(&self, prefs: &CloudflarePrefs) -> Result<(), String> {
        let raw = serde_json::to_vec_pretty(prefs).map_err(|e| e.to_string())?;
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
        if let Ok(mut stored) = self.prefs.lock() {
            *stored = prefs.clone();
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
struct ListInfo {
    name: String,
    kind: String,
    #[allow(dead_code)]
    num_items: u64,
}

/// Cloudflare's errors come as `{errors: [{code, message}]}`; keep the first message.
fn describe_error(status: u16, value: &serde_json::Value) -> String {
    let detail = value
        .get("errors")
        .and_then(|errors| errors.as_array())
        .and_then(|errors| errors.first())
        .and_then(|error| error.get("message"))
        .and_then(|message| message.as_str())
        .unwrap_or_default();
    if detail.is_empty() {
        format!("Cloudflare answered {status}")
    } else {
        format!("{status}: {detail}")
    }
}

/// Private, loopback and unparsable addresses never go to Cloudflare: every visitor behind that
/// range would be blocked at the edge.
fn is_public(ip: &str) -> bool {
    ip.trim().parse::<std::net::IpAddr>().is_ok() && !crate::rules::is_allowlisted(ip.trim())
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
    use std::sync::Arc;

    use hyper::Response;
    use hyper::service::service_fn;
    use tokio::net::TcpListener;

    use super::*;

    fn ban(ip: &str) -> Ban {
        Ban {
            ip: ip.to_string(),
            host_id: "web".to_string(),
            rule_id: "login-bruteforce".to_string(),
            rule_name: "Login brute force".to_string(),
            reason: "3 failures".to_string(),
            manual: false,
            created_at_ms: 0,
            until_ms: now_ms() + 3_600_000,
            strikes: 1,
            evidence: Vec::new(),
        }
    }

    /// A stand-in for the Cloudflare API: answers the list lookup and records the writes.
    async fn fake_api(
        kind: &'static str,
        token_ok: &'static str,
        fail_put: Option<u16>,
    ) -> (String, Arc<std::sync::Mutex<Vec<(String, String, String)>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let seen: Arc<std::sync::Mutex<Vec<(String, String, String)>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let sink = Arc::clone(&sink);
                tokio::spawn(async move {
                    let service = service_fn(move |req: Request<hyper::body::Incoming>| {
                        let sink = Arc::clone(&sink);
                        async move {
                            let method = req.method().to_string();
                            let path = req.uri().path().to_string();
                            let auth = req
                                .headers()
                                .get("authorization")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or_default()
                                .to_string();
                            let body = req
                                .into_body()
                                .collect()
                                .await
                                .map(|b| b.to_bytes())
                                .unwrap_or_default();
                            sink.lock().expect("lock").push((
                                method.clone(),
                                path.clone(),
                                String::from_utf8_lossy(&body).to_string(),
                            ));
                            let payload = if auth != format!("Bearer {token_ok}") {
                                (
                                    401,
                                    serde_json::json!({
                                        "success": false,
                                        "errors": [{"code": 10000, "message": "Authentication error"}]
                                    }),
                                )
                            } else if method == "PUT" && fail_put.is_some() {
                                (
                                    fail_put.unwrap(),
                                    serde_json::json!({
                                        "success": false,
                                        "errors": [{"code": 1000, "message": "a write is still being processed"}]
                                    }),
                                )
                            } else if method == "GET" {
                                (
                                    200,
                                    serde_json::json!({
                                        "success": true,
                                        "result": {
                                            "id": "list1",
                                            "name": "guaita_banned",
                                            "kind": kind,
                                            "num_items": 3
                                        }
                                    }),
                                )
                            } else {
                                (
                                    200,
                                    serde_json::json!({
                                        "success": true,
                                        "result": {"operation_id": "op1"}
                                    }),
                                )
                            };
                            let body = serde_json::to_vec(&payload.1).expect("json");
                            Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(payload.0)
                                    .header("content-type", "application/json")
                                    .body(Full::new(Bytes::from(body)))
                                    .expect("response"),
                            )
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        (format!("http://{addr}/client/v4"), seen)
    }

    #[tokio::test]
    async fn a_wrong_token_is_refused_when_it_is_saved_not_on_the_first_ban() {
        let (base, _seen) = fake_api("ip", "good", None).await;
        let dir = tempfile::tempdir().expect("tempdir");
        let store = CloudflareStore::load(&dir.path().join("cf.json"), &base);
        let err = store
            .save(
                Some(true),
                Some("acc1".into()),
                Some("list1".into()),
                Some("bad".into()),
                false,
            )
            .await
            .expect_err("bad token");
        assert!(err.contains("Account Filter Lists"), "{err}");
        // Nothing was stored, so nothing is pending.
        assert!(!store.enabled());
        assert!(!store.view().configured);
    }

    #[tokio::test]
    async fn a_hostname_list_is_refused_because_bans_are_addresses() {
        let (base, _seen) = fake_api("hostname", "good", None).await;
        let dir = tempfile::tempdir().expect("tempdir");
        let store = CloudflareStore::load(&dir.path().join("cf.json"), &base);
        let err = store
            .save(
                Some(true),
                Some("acc1".into()),
                Some("list1".into()),
                Some("good".into()),
                false,
            )
            .await
            .expect_err("wrong kind");
        assert!(err.contains("not IP addresses"), "{err}");
    }

    #[tokio::test]
    async fn saving_keeps_the_token_out_of_the_view_and_the_file_private() {
        let (base, _seen) = fake_api("ip", "s3cr3t-token", None).await;
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("cf.json");
        let store = CloudflareStore::load(&path, &base);
        let view = store
            .save(
                Some(true),
                Some("acc1".into()),
                Some("list1".into()),
                Some("s3cr3t-token".into()),
                false,
            )
            .await
            .expect("save");
        assert_eq!(view.token_hint, "oken");
        assert_eq!(view.list_name, "guaita_banned");
        assert!(view.configured && view.enabled);
        let json = serde_json::to_string(&view).expect("json");
        assert!(!json.contains("s3cr3t-token"), "{json}");
        let mode = fs::metadata(&path).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        // The stored token is kept when the panel sends none.
        let again = store
            .save(Some(false), None, None, Some(String::new()), false)
            .await
            .expect("save");
        assert!(!again.enabled);
        assert_eq!(again.token_hint, "oken");
    }

    #[tokio::test]
    async fn a_sync_replaces_the_list_with_the_public_bans_only() {
        let (base, seen) = fake_api("ip", "good", None).await;
        let dir = tempfile::tempdir().expect("tempdir");
        let store = CloudflareStore::load(&dir.path().join("cf.json"), &base);
        store
            .save(
                Some(true),
                Some("acc1".into()),
                Some("list1".into()),
                Some("good".into()),
                false,
            )
            .await
            .expect("save");
        let count = store
            .sync(&[ban("203.0.113.5"), ban("192.168.1.10")])
            .await
            .expect("sync");
        assert_eq!(count, 1);
        let calls = seen.lock().expect("lock").clone();
        let write = calls
            .iter()
            .find(|(method, _, _)| method == "PUT")
            .expect("PUT");
        assert!(
            write
                .1
                .ends_with("/client/v4/accounts/acc1/rules/lists/list1/items"),
            "{}",
            write.1
        );
        assert!(write.2.contains("203.0.113.5"), "{}", write.2);
        assert!(!write.2.contains("192.168.1.10"), "{}", write.2);
        assert!(write.2.contains("guaita: 3 failures"), "{}", write.2);
        assert!(!store.pending());
        assert_eq!(store.view().count, 1);
    }

    #[tokio::test]
    async fn a_cloudflare_refusal_keeps_the_sync_pending_for_the_next_tick() {
        let (base, _seen) = fake_api("ip", "good", Some(429)).await;
        let dir = tempfile::tempdir().expect("tempdir");
        let store = CloudflareStore::load(&dir.path().join("cf.json"), &base);
        store
            .save(
                Some(true),
                Some("acc1".into()),
                Some("list1".into()),
                Some("good".into()),
                false,
            )
            .await
            .expect("save");
        store.mark_dirty();
        let err = store.sync(&[ban("203.0.113.5")]).await.expect_err("429");
        assert!(err.contains("still being processed"), "{err}");
        // Not lost: the next tick retries.
        assert!(store.pending());
        assert_eq!(store.view().last_error.as_deref(), Some(err.as_str()));
    }
}
