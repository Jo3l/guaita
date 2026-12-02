// SPDX-License-Identifier: GPL-3.0-only
//! Public (egress) address of the installation, as seen from the internet.
//!
//! The panel draws it on the internet node of the diagram: the machine only knows its private
//! interfaces and the router's port forwarding is invisible to nginx. The core asks an external
//! service and caches the answer, so the panel never waits on a third party.
//!
//! `GUAITA_PUBLIC_IP` wins when the installation exits through another address (CGNAT, tunnel,
//! split routing) and accepts a host name, not just an IP.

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

const REFRESH: Duration = Duration::from_secs(600);
const TIMEOUT: Duration = Duration::from_secs(6);
/// Tried in order; the first valid answer wins.
const ENDPOINTS: [&str; 3] = [
    "https://api.ipify.org",
    "https://ifconfig.me/ip",
    "https://icanhazip.com",
];

#[derive(Debug, Clone, Serialize)]
pub struct PublicIp {
    pub address: String,
    /// `config` (from `GUAITA_PUBLIC_IP`) or the host of the service that answered.
    pub source: String,
    /// Seconds since it was resolved; a stale address is better than an empty node.
    pub age_s: u64,
}

struct Cached {
    value: PublicIp,
    at: Instant,
}

pub struct Resolver {
    override_value: Option<String>,
    cached: Mutex<Option<Cached>>,
    client: HttpsClient,
}

impl Resolver {
    pub fn new(override_value: Option<String>) -> Self {
        let override_value = override_value
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_native_roots()
            .expect("system TLS roots")
            .https_only()
            .enable_http1()
            .build();
        Self {
            override_value,
            cached: Mutex::new(None),
            client: Client::builder(TokioExecutor::new())
                .pool_idle_timeout(Duration::from_secs(30))
                .build(connector),
        }
    }

    /// Last known value with the age recalculated; `None` until the first probe succeeds.
    pub fn get(&self) -> Option<PublicIp> {
        let cached = self.cached.lock().ok()?;
        let entry = cached.as_ref()?;
        let mut value = entry.value.clone();
        value.age_s = entry.at.elapsed().as_secs();
        Some(value)
    }

    /// Resolves the address and stores it. Failures are logged, never returned to the panel.
    pub async fn refresh(&self) {
        match self.resolve().await {
            Some(value) => {
                if let Ok(mut cached) = self.cached.lock() {
                    let previous = cached.as_ref().map(|entry| entry.value.address.clone());
                    if previous.as_deref() != Some(value.address.as_str()) {
                        tracing::info!(
                            ip = %value.address,
                            source = %value.source,
                            "public address"
                        );
                    }
                    *cached = Some(Cached {
                        value,
                        at: Instant::now(),
                    });
                }
            }
            None => tracing::debug!("could not resolve the public address"),
        }
    }

    async fn resolve(&self) -> Option<PublicIp> {
        if let Some(address) = &self.override_value {
            return Some(PublicIp {
                address: address.clone(),
                source: "config".to_string(),
                age_s: 0,
            });
        }
        for endpoint in ENDPOINTS {
            match fetch(&self.client, endpoint).await {
                Ok(text) => {
                    let address = text.trim();
                    // The services answer with the bare address; anything else is not trusted.
                    if address.parse::<std::net::IpAddr>().is_ok() {
                        return Some(PublicIp {
                            address: address.to_string(),
                            source: endpoint
                                .trim_start_matches("https://")
                                .trim_end_matches("/ip")
                                .to_string(),
                            age_s: 0,
                        });
                    }
                }
                Err(err) => {
                    tracing::debug!(endpoint, error = %err, "public address probe failed");
                }
            }
        }
        None
    }
}

/// Resolves now (so the first panel load usually finds it) and then every [`REFRESH`].
pub fn spawn(resolver: &std::sync::Arc<Resolver>) {
    let resolver = std::sync::Arc::clone(resolver);
    tokio::spawn(async move {
        loop {
            resolver.refresh().await;
            tokio::time::sleep(REFRESH).await;
        }
    });
}

async fn fetch(client: &HttpsClient, endpoint: &str) -> Result<String, BoxError> {
    let request = hyper::Request::builder()
        .uri(endpoint)
        .header(
            hyper::header::USER_AGENT,
            concat!("guaita/", env!("CARGO_PKG_VERSION")),
        )
        .body(Full::new(Bytes::new()))?;
    let body = tokio::time::timeout(TIMEOUT, async {
        let response = client.request(request).await?;
        if !response.status().is_success() {
            return Err(format!("status {}", response.status()).into());
        }
        let body = response.into_body().collect().await?.to_bytes();
        Ok::<String, BoxError>(String::from_utf8_lossy(&body).to_string())
    })
    .await
    .map_err(|_| "timeout")??;
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn override_wins_without_network() {
        let resolver = Resolver::new(Some(" 203.0.113.7 ".to_string()));
        assert!(
            resolver.get().is_none(),
            "nothing cached before the first probe"
        );
        resolver.refresh().await;
        let value = resolver.get().expect("override is always resolved");
        assert_eq!(value.address, "203.0.113.7");
        assert_eq!(value.source, "config");
    }

    #[test]
    fn blank_override_is_ignored() {
        assert!(
            Resolver::new(Some("   ".to_string()))
                .override_value
                .is_none()
        );
        assert!(Resolver::new(None).override_value.is_none());
    }
}
