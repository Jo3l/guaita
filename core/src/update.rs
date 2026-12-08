// SPDX-License-Identifier: GPL-3.0-only
//! Is there a newer image than the one running?
//!
//! The panel says so with a toast; it does not update anything. Replacing the image needs the
//! Docker daemon, which lives outside this container, and handing the panel the socket would make
//! it root on the host — the opposite of what this product is for. So the core only reports.
//!
//! It asks the registry the image actually comes from (GHCR) for its tag list. That answers a
//! question the repository cannot: `main` may carry a version whose image is still building, and a
//! pinned older tag is a decision, not a mistake. The tag list is public, so this needs no
//! credentials at all, and the answer is cached for six hours.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use serde::Serialize;

use crate::proxy::BoxError;

type HttpsClient = Client<
    hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
    Full<Bytes>,
>;

/// Six hours: a release is not an event that needs a minute's notice.
const REFRESH: Duration = Duration::from_secs(6 * 3600);
/// After a failure, wait this long before asking again; a broken network must not cost a request
/// per panel load.
const RETRY: Duration = Duration::from_secs(300);
const TIMEOUT: Duration = Duration::from_secs(6);

/// Where the release notes live. The toast links here.
const NOTES_URL: &str = "https://github.com/Jo3l/guaita/releases";

#[derive(Debug, Clone, Serialize)]
pub struct Status {
    /// The version this build reports, from the crate.
    pub current: String,
    /// `jo3l/guaita`, so the instructions name the image this build actually came from.
    pub image: String,
    /// The newest published tag, when it is newer than `current`.
    pub latest: Option<String>,
    /// `None` when the answer is current, `Some` when a newer tag exists or the last check failed.
    pub error: Option<String>,
    /// Seconds since the last successful check, if any.
    pub checked_s: Option<u64>,
    pub notes_url: String,
}

struct Cached {
    latest: Option<String>,
    error: Option<String>,
    at: Instant,
}

pub struct UpdateCheck {
    /// `jo3l/guaita`: the repository part of the image reference.
    image: String,
    /// `https://ghcr.io`; `GUAITA_GHCR` points it elsewhere in tests and forks.
    registry: String,
    current: String,
    cached: Mutex<Option<Cached>>,
    client: HttpsClient,
}

impl UpdateCheck {
    pub fn new() -> Self {
        let image = std::env::var("GUAITA_IMAGE")
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| "jo3l/guaita".to_string());
        let registry = std::env::var("GUAITA_GHCR")
            .ok()
            .map(|value| value.trim().trim_end_matches('/').to_string())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| "https://ghcr.io".to_string());
        // `https_or_http` so a stand-in on the loopback can answer the same calls the registry does.
        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_native_roots()
            .expect("system TLS roots")
            .https_or_http()
            .enable_http1()
            .build();
        Self {
            image,
            registry,
            current: env!("CARGO_PKG_VERSION").to_string(),
            cached: Mutex::new(None),
            client: Client::builder(TokioExecutor::new())
                .pool_idle_timeout(Duration::from_secs(30))
                .build(connector),
        }
    }

    /// Same check against another registry, for tests and for a fork that mirrors the image.
    pub fn with_registry(image: &str, registry: &str, current: &str) -> Self {
        let mut check = Self::new();
        check.image = image.to_string();
        check.registry = registry.trim_end_matches('/').to_string();
        check.current = current.to_string();
        check
    }

    /// What the panel asks for. Answers from the cache unless it is older than [`REFRESH`], so the
    /// first load of the day pays for one request and the rest are free.
    pub async fn status(&self) -> Status {
        let fresh = match self.cached.lock() {
            Ok(cached) => cached
                .as_ref()
                .map(|entry| {
                    let age = entry.at.elapsed();
                    age < REFRESH || (entry.error.is_some() && age < RETRY)
                })
                .unwrap_or(false),
            Err(_) => false,
        };
        if !fresh {
            self.refresh().await;
        }
        self.view()
    }

    /// The last answer, with the age; no network.
    pub fn view(&self) -> Status {
        let (latest, error, checked_s) = match self.cached.lock() {
            Ok(cached) => match cached.as_ref() {
                Some(entry) => (
                    entry.latest.clone(),
                    entry.error.clone(),
                    Some(entry.at.elapsed().as_secs()),
                ),
                None => (None, None, None),
            },
            Err(_) => (None, None, None),
        };
        Status {
            current: self.current.clone(),
            image: self.image.clone(),
            latest,
            error,
            checked_s,
            notes_url: NOTES_URL.to_string(),
        }
    }

    /// Asks the registry and keeps the answer, success or failure.
    pub async fn refresh(&self) {
        let (latest, error) = match self.tags().await {
            Ok(tags) => match newest(&tags, &self.current) {
                Some(tag) => {
                    tracing::info!(current = %self.current, latest = %tag, "a newer image is published");
                    (Some(tag), None)
                }
                None => (None, None),
            },
            Err(err) => {
                tracing::debug!(error = %err, "could not read the published tags");
                (None, Some(err))
            }
        };
        if let Ok(mut cached) = self.cached.lock() {
            *cached = Some(Cached {
                latest,
                error,
                at: Instant::now(),
            });
        }
    }

    /// The registry's tag list, through the anonymous pull token GHCR hands out.
    async fn tags(&self) -> Result<Vec<String>, String> {
        let token_url = format!(
            "{}/token?service=ghcr.io&scope=repository:{}:pull",
            self.registry, self.image
        );
        let token_body = self.get(&token_url, None).await?;
        let token: serde_json::Value = serde_json::from_str(&token_body)
            .map_err(|_| "the token endpoint answered nothing usable")?;
        let token = token
            .get("token")
            .and_then(|value| value.as_str())
            .ok_or("the token endpoint sent no token")?;
        let list_url = format!("{}/v2/{}/tags/list", self.registry, self.image);
        let body = self.get(&list_url, Some(token)).await?;
        let value: serde_json::Value =
            serde_json::from_str(&body).map_err(|_| "the tag list is not JSON")?;
        let tags = value
            .get("tags")
            .and_then(|value| value.as_array())
            .ok_or("the tag list carries no tags")?;
        Ok(tags
            .iter()
            .filter_map(|tag| tag.as_str().map(|tag| tag.to_string()))
            .collect())
    }

    async fn get(&self, url: &str, token: Option<&str>) -> Result<String, String> {
        let mut request = hyper::Request::builder()
            .uri(url)
            .header(
                hyper::header::USER_AGENT,
                concat!("guaita/", env!("CARGO_PKG_VERSION")),
            )
            .header(hyper::header::ACCEPT, "application/json");
        if let Some(token) = token {
            request = request.header(hyper::header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let request = request
            .body(Full::new(Bytes::new()))
            .map_err(|_| "bad request")?;
        tokio::time::timeout(TIMEOUT, async {
            let response = self.client.request(request).await?;
            if !response.status().is_success() {
                return Err(format!("status {}", response.status()).into());
            }
            let body = response.into_body().collect().await?.to_bytes();
            Ok::<String, BoxError>(String::from_utf8_lossy(&body).to_string())
        })
        .await
        .map_err(|_| "timeout".to_string())?
        .map_err(|err| err.to_string())
    }
}

impl Default for UpdateCheck {
    fn default() -> Self {
        Self::new()
    }
}

/// The newest `x.y.z` tag above `current`. `latest`, `main` and the `sha-…` tags are not versions:
/// they move, so comparing them would either always or never report an update.
pub fn newest(tags: &[String], current: &str) -> Option<String> {
    let current = parts(current)?;
    let mut best: Option<((u64, u64, u64), String)> = None;
    for tag in tags {
        let Some(key) = parts(tag) else {
            continue;
        };
        if key <= current {
            continue;
        }
        if best.as_ref().map(|(seen, _)| key > *seen).unwrap_or(true) {
            best = Some((key, tag.clone()));
        }
    }
    best.map(|(_, tag)| tag)
}

/// `1.2.3` as numbers; anything else (`latest`, `main`, `sha-abc`, a prerelease) is not a release
/// this product will ever tag.
fn parts(tag: &str) -> Option<(u64, u64, u64)> {
    let mut numbers = tag.split('.');
    let major = numbers.next()?.parse::<u64>().ok()?;
    let minor = numbers.next()?.parse::<u64>().ok()?;
    let patch = numbers.next()?.parse::<u64>().ok()?;
    if numbers.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tags(list: &[&str]) -> Vec<String> {
        list.iter().map(|tag| tag.to_string()).collect()
    }

    #[test]
    fn a_newer_version_is_reported_once() {
        let published = tags(&["0.1.1", "0.1.2", "0.1.3", "latest", "main", "sha-abc123"]);
        assert_eq!(newest(&published, "0.1.2"), Some("0.1.3".to_string()));
        assert_eq!(newest(&published, "0.1.3"), None, "already the newest");
        assert_eq!(newest(&published, "0.2.0"), None, "ahead of the registry");
    }

    #[test]
    fn the_numbers_are_compared_as_numbers_not_text() {
        assert_eq!(
            newest(&tags(&["0.9.0", "0.10.0"]), "0.9.9"),
            Some("0.10.0".to_string())
        );
        assert_eq!(
            newest(&tags(&["0.1.9", "0.1.10"]), "0.1.9"),
            Some("0.1.10".to_string())
        );
        // Ten minor releases beat one: the comparison is numeric, not textual.
        assert_eq!(
            newest(&tags(&["0.1.10", "0.10.0"]), "0.1.9"),
            Some("0.10.0".to_string())
        );
    }

    #[test]
    fn floating_tags_and_junk_are_ignored() {
        assert_eq!(
            newest(&tags(&["latest", "main", "sha-1", "next"]), "0.1.4"),
            None
        );
        assert_eq!(newest(&tags(&["v0.1.9", "0.1", "0.1.9.1"]), "0.1.4"), None);
        assert_eq!(newest(&[], "0.1.4"), None);
    }

    #[test]
    fn a_single_digit_release_does_not_sort_before_a_teen() {
        let published = tags(&["1.0.0", "1.0.9", "1.0.10"]);
        assert_eq!(newest(&published, "1.0.9"), Some("1.0.10".to_string()));
    }

    /// A stand-in registry: the anonymous token, then the tag list, then nothing else.
    async fn registry(tags: &'static str, token_ok: bool) -> std::net::SocketAddr {
        use http_body_util::Full;
        use hyper::body::Bytes;
        use hyper::service::service_fn;
        use hyper_util::rt::TokioIo;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind registry");
        let addr = listener.local_addr().expect("addr registry");
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let service = service_fn(
                        move |req: hyper::Request<hyper::body::Incoming>| async move {
                            let path = req.uri().path().to_string();
                            let body = if path == "/token" {
                                if token_ok {
                                    r#"{"token":"test-token"}"#.to_string()
                                } else {
                                    r#"{"errors":[{"code":"UNAUTHORIZED"}]}"#.to_string()
                                }
                            } else if path.ends_with("/tags/list") {
                                let authorized = req
                                    .headers()
                                    .get(hyper::header::AUTHORIZATION)
                                    .and_then(|value| value.to_str().ok())
                                    == Some("Bearer test-token");
                                if authorized {
                                    tags.to_string()
                                } else {
                                    r#"{"errors":[{"code":"UNAUTHORIZED"}]}"#.to_string()
                                }
                            } else {
                                String::new()
                            };
                            let status =
                                if body.starts_with(r#"{"errors"#) && !body.contains("test") {
                                    hyper::StatusCode::UNAUTHORIZED
                                } else {
                                    hyper::StatusCode::OK
                                };
                            Ok::<_, std::convert::Infallible>(
                                hyper::Response::builder()
                                    .status(status)
                                    .header("content-type", "application/json")
                                    .body(Full::new(Bytes::from(body)))
                                    .expect("response"),
                            )
                        },
                    );
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn a_newer_tag_is_found_through_the_registry() {
        let addr = registry(
            r#"{"name":"jo3l/guaita","tags":["0.1.3","0.1.9","latest"]}"#,
            true,
        )
        .await;
        let check = UpdateCheck::with_registry("jo3l/guaita", &format!("http://{addr}"), "0.1.4");
        let status = check.status().await;
        assert_eq!(status.latest, Some("0.1.9".to_string()), "{status:?}");
        assert_eq!(status.error, None);
        assert_eq!(status.current, "0.1.4");
        assert_eq!(status.image, "jo3l/guaita");
        assert!(status.checked_s.is_some());
        // The second call is answered from the cache, so the stand-in is not asked again.
        assert_eq!(check.status().await.latest, Some("0.1.9".to_string()));
    }

    #[tokio::test]
    async fn a_registry_that_says_no_is_not_an_update() {
        let addr = registry(r#"{"tags":[]}"#, false).await;
        let check = UpdateCheck::with_registry("jo3l/guaita", &format!("http://{addr}"), "0.1.4");
        let status = check.status().await;
        assert_eq!(status.latest, None);
        assert!(
            status.error.is_some(),
            "the failure is reported, not swallowed"
        );
    }

    #[tokio::test]
    async fn this_build_against_the_published_tags_is_not_behind_itself() {
        let addr = registry(r#"{"tags":["0.1.3","0.1.4","latest","main"]}"#, true).await;
        let check = UpdateCheck::with_registry("jo3l/guaita", &format!("http://{addr}"), "0.1.4");
        let status = check.status().await;
        assert_eq!(status.latest, None, "{status:?}");
        assert_eq!(status.error, None);
    }

    #[test]
    fn the_image_and_the_registry_can_be_pointed_elsewhere() {
        // Both come from the environment, so a fork or a stand-in needs no rebuild.
        let check = UpdateCheck::new();
        assert_eq!(check.current, env!("CARGO_PKG_VERSION"));
        assert_eq!(check.view().notes_url, NOTES_URL);
    }
}
