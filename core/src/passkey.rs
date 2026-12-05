// SPDX-License-Identifier: GPL-3.0-only
//! Passkeys (WebAuthn) for the panel: which origin is the relying party, and one
//! [`Webauthn`] instance per origin.
//!
//! A credential belongs to an origin: a passkey created at `https://guaita.example.com`
//! cannot be used from `http://192.168.1.10:8090`, and an IP address can never be a
//! relying-party ID. The origin is therefore taken from the request — the host nginx
//! vhosted, plus `X-Forwarded-Proto` — unless `GUAITA_PUBLIC_URL` pins it. The browser is
//! the one that rejects a mismatch: the RP ID it receives must be a suffix of the page
//! origin, and here both come from the same `Host`, so a forged `Host` only produces an
//! instance no browser will talk to.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use webauthn_rs::prelude::{Url, Webauthn, WebauthnBuilder};

/// Panel hostnames are few; the cap stops an endless stream of forged `Host` headers from
/// growing the cache.
const MAX_ORIGINS: usize = 64;

pub struct Service {
    /// `GUAITA_PUBLIC_URL`, when set: the canonical origin, whatever the request says.
    pinned: Option<Arc<Webauthn>>,
    origins: Mutex<HashMap<String, Arc<Webauthn>>>,
}

impl Service {
    pub fn new(public_url: Option<&str>) -> Self {
        let pinned = public_url
            .and_then(pinned_origin)
            .and_then(|(id, url)| build(&id, &url));
        Self {
            pinned,
            origins: Mutex::new(HashMap::new()),
        }
    }

    /// The relying party for a request: the host nginx sent it from.
    pub fn for_request(
        &self,
        host_header: &str,
        forwarded_proto: Option<&str>,
    ) -> Result<Arc<Webauthn>, String> {
        if let Some(pinned) = &self.pinned {
            return Ok(Arc::clone(pinned));
        }
        let host = host_header.trim();
        let Some(name) = hostname(host) else {
            return Err(
                "passkeys need a hostname: open the panel at https://<name>, never at an IP"
                    .to_string(),
            );
        };
        let scheme = match forwarded_proto.unwrap_or("http").trim() {
            proto if proto.eq_ignore_ascii_case("https") => "https",
            _ => "http",
        };
        let origin = format!("{scheme}://{host}");
        {
            let origins = self.origins.lock().unwrap();
            if let Some(webauthn) = origins.get(&origin) {
                return Ok(Arc::clone(webauthn));
            }
        }
        let url = Url::parse(&origin).map_err(|err| format!("passkeys: {err}"))?;
        let webauthn =
            build(name, &url).ok_or_else(|| "passkeys cannot use this origin".to_string())?;
        let mut origins = self.origins.lock().unwrap();
        if origins.len() >= MAX_ORIGINS {
            origins.clear();
        }
        origins.insert(origin, Arc::clone(&webauthn));
        Ok(webauthn)
    }
}

fn build(rp_id: &str, origin: &Url) -> Option<Arc<Webauthn>> {
    WebauthnBuilder::new(rp_id, origin)
        .ok()?
        .rp_name("Guaita")
        .build()
        .ok()
        .map(Arc::new)
}

/// `GUAITA_PUBLIC_URL` → its hostname and its origin. An IP cannot be an RP ID, so a panel
/// published at one has no passkeys: the setting is ignored and the request decides.
fn pinned_origin(public_url: &str) -> Option<(String, Url)> {
    let url = Url::parse(public_url.trim()).ok()?;
    let host = url.host_str()?.to_string();
    if host.parse::<IpAddr>().is_ok() {
        return None;
    }
    Some((host, url))
}

/// `guaita.example.com:8443` → `guaita.example.com`. IP literals are rejected: WebAuthn
/// does not accept them as relying-party IDs.
fn hostname(host_header: &str) -> Option<&str> {
    let host = host_header.trim();
    if host.is_empty() || host.starts_with('[') {
        return None;
    }
    let name = match host.rsplit_once(':') {
        Some((name, port)) if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => name,
        Some(_) => return None,
        None => host,
    };
    if name.is_empty() || name.parse::<IpAddr>().is_ok() {
        return None;
    }
    Some(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_host_gives_the_name_without_a_port() {
        assert_eq!(hostname("guaita.example.com"), Some("guaita.example.com"));
        assert_eq!(
            hostname("guaita.example.com:8443"),
            Some("guaita.example.com")
        );
        assert_eq!(hostname(" localhost "), Some("localhost"));
    }

    #[test]
    fn an_ip_is_not_a_relying_party() {
        assert_eq!(hostname("192.168.1.10"), None);
        assert_eq!(hostname("192.168.1.10:8090"), None);
        assert_eq!(hostname("[::1]:8090"), None);
        assert_eq!(hostname(""), None);
    }

    #[test]
    fn the_origin_comes_from_the_request() {
        let service = Service::new(None);
        let webauthn = service
            .for_request("guaita.example.com", Some("https"))
            .expect("a hostname works");
        assert_eq!(
            webauthn.get_allowed_origins()[0].as_str(),
            "https://guaita.example.com/"
        );
        assert!(service.for_request("192.168.1.10:8090", None).is_err());
    }

    #[test]
    fn public_url_fixes_the_origin() {
        let service = Service::new(Some("https://panel.example.com"));
        let webauthn = service
            .for_request("localhost:8090", Some("http"))
            .expect("the pinned origin wins");
        assert_eq!(
            webauthn.get_allowed_origins()[0].as_str(),
            "https://panel.example.com/"
        );
    }

    #[test]
    fn a_public_url_with_an_ip_is_ignored() {
        let service = Service::new(Some("https://192.168.1.10:8443"));
        assert!(service.pinned.is_none());
        assert!(
            service
                .for_request("192.168.1.10:8443", Some("https"))
                .is_err()
        );
    }
}
