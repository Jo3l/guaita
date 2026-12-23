// SPDX-License-Identifier: GPL-3.0-only
//! TLS certificates per host.
//!
//! `/data/certs/<host_id>/{fullchain.pem,privkey.pem}`. If a host enables TLS and there is no
//! certificate, a self-signed one is generated with `rcgen` (valid for the `hostname` and its aliases).
//! ACME (F4) will write into this same store, so the nginx generator does not change.
//!
//! The final truth is `nginx -t`: here it is only checked that the PEM has the minimum look
//! and that the file is not huge.

use std::path::{Path, PathBuf};

use serde::Serialize;
use x509_parser::prelude::FromDer;

use crate::hosts::Host;

const MAX_PEM: usize = 256 * 1024;

/// What the panel shows about the current certificate.
#[derive(Debug, Clone, Serialize)]
pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    pub san: Vec<String>,
    /// Seconds since epoch; 0 if it could not be read.
    pub not_after: u64,
    pub not_before: u64,
    pub self_signed: bool,
    pub bytes: usize,
}

pub struct CertStore {
    dir: PathBuf,
}

impl CertStore {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    fn host_dir(&self, host_id: &str) -> Option<PathBuf> {
        if !safe_id(host_id) {
            return None;
        }
        Some(self.dir.join(host_id))
    }

    pub fn cert_path(&self, host_id: &str) -> PathBuf {
        self.dir.join(host_id).join("fullchain.pem")
    }

    pub fn key_path(&self, host_id: &str) -> PathBuf {
        self.dir.join(host_id).join("privkey.pem")
    }

    /// Reads the installed certificate and extracts CN, SAN and dates. `None` if missing or unparsable.
    pub fn info(&self, host_id: &str) -> Option<CertInfo> {
        let raw = std::fs::read(self.cert_path(host_id)).ok()?;
        let (_, pem) = x509_parser::pem::parse_x509_pem(&raw).ok()?;
        let (_, cert) = x509_parser::certificate::X509Certificate::from_der(&pem.contents).ok()?;
        let cn = |name: &x509_parser::x509::X509Name| {
            name.iter_common_name()
                .next()
                .and_then(|attr| attr.as_str().ok())
                .unwrap_or_default()
                .to_string()
        };
        let mut san = Vec::new();
        if let Ok(Some(ext)) = cert.subject_alternative_name() {
            for name in &ext.value.general_names {
                if let x509_parser::extensions::GeneralName::DNSName(dns) = name {
                    san.push((*dns).to_string());
                }
            }
        }
        // ACME issues without CN (SAN only): the visible name comes from the first SAN.
        let mut subject = cn(cert.subject());
        if subject.is_empty() {
            subject = san.first().cloned().unwrap_or_default();
        }
        Some(CertInfo {
            subject,
            issuer: cn(cert.issuer()),
            san,
            not_after: cert.validity().not_after.timestamp().max(0) as u64,
            not_before: cert.validity().not_before.timestamp().max(0) as u64,
            self_signed: cert.subject() == cert.issuer(),
            bytes: raw.len(),
        })
    }

    pub fn has(&self, host_id: &str) -> bool {
        self.cert_path(host_id).exists() && self.key_path(host_id).exists()
    }

    /// Saves a certificate/key pair. Returns a readable error if the PEM does not look valid.
    pub fn save(&self, host_id: &str, cert: &str, key: &str) -> Result<(), String> {
        let Some(dir) = self.host_dir(host_id) else {
            return Err("invalid host id".into());
        };
        validate_pem(cert, "CERTIFICATE")?;
        validate_pem(key, "PRIVATE KEY")?;
        std::fs::create_dir_all(&dir).map_err(|err| format!("certificates: {err}"))?;
        write_private(&dir.join("fullchain.pem"), cert.as_bytes())?;
        write_private(&dir.join("privkey.pem"), key.as_bytes())?;
        Ok(())
    }

    /// Generates a self-signed certificate if the host has none. `false` if it already had one.
    pub fn ensure_self_signed(&self, host: &Host) -> Result<bool, String> {
        if self.has(&host.id) {
            return Ok(false);
        }
        let Some(dir) = self.host_dir(&host.id) else {
            return Err("invalid host id".into());
        };
        let mut names = vec![host.hostname.clone()];
        names.extend(host.aliases.iter().cloned());
        names.retain(|name| is_dns_name(name));
        names.sort();
        names.dedup();
        if names.is_empty() {
            return Err("invalid hostname for the certificate".into());
        }
        let mut params = rcgen::CertificateParams::new(names)
            .map_err(|err| format!("self-signed certificate: {err}"))?;
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, host.hostname.clone());
        let key_pair =
            rcgen::KeyPair::generate().map_err(|err| format!("self-signed certificate: {err}"))?;
        let certified = params
            .self_signed(&key_pair)
            .map_err(|err| format!("self-signed certificate: {err}"))?;
        let cert = certified.pem();
        let key = key_pair.serialize_pem();
        std::fs::create_dir_all(&dir).map_err(|err| format!("certificates: {err}"))?;
        write_private(&dir.join("fullchain.pem"), cert.as_bytes())?;
        write_private(&dir.join("privkey.pem"), key.as_bytes())?;
        Ok(true)
    }

    pub fn remove(&self, host_id: &str) {
        let Some(dir) = self.host_dir(host_id) else {
            return;
        };
        std::fs::remove_dir_all(dir).ok();
    }
}

fn write_private(path: &Path, data: &[u8]) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, data).map_err(|err| format!("certificates: {err}"))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|err| format!("certificates: {err}"))
}

fn validate_pem(pem: &str, marker: &str) -> Result<(), String> {
    if pem.trim().is_empty() {
        return Err("the PEM is empty".into());
    }
    if pem.len() > MAX_PEM {
        return Err("the PEM is too large".into());
    }
    let begin = format!("BEGIN {marker}");
    if !pem.contains(&begin) {
        return Err(format!("{begin} is missing from the PEM"));
    }
    Ok(())
}

fn is_dns_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.contains('.')
        && !name.starts_with("*.")
        && !name.starts_with('.')
        && !name.ends_with('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
}

fn safe_id(host_id: &str) -> bool {
    !host_id.is_empty()
        && host_id.len() <= 64
        && host_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(id: &str, hostname: &str) -> Host {
        Host {
            id: id.to_string(),
            hostname: hostname.to_string(),
            aliases: vec![format!("www.{hostname}")],
            upstream: "http://127.0.0.1:3000".into(),
            upstreams: vec![],
            balance: crate::hosts::Balance::RoundRobin,
            inspect: true,
            grpc: false,
            tls: false,
            acme: false,
            enabled: true,
            snippet: String::new(),
            response: crate::hosts::ResponseMode::Proxy,
            redirect_to: String::new(),
            redirect_code: 302,
            html: String::new(),
            is_default: false,
            ..Host::default()
        }
    }

    #[test]
    fn generates_and_reuses_the_self_signed_cert() {
        let dir = tempfile::tempdir().unwrap();
        let store = CertStore::new(dir.path().to_path_buf());
        let host = host("app", "app.ejemplo.com");
        assert!(store.ensure_self_signed(&host).unwrap());
        assert!(store.has("app"));

        let cert = std::fs::read_to_string(store.cert_path("app")).unwrap();
        assert!(cert.contains("BEGIN CERTIFICATE"), "{cert}");
        let key = std::fs::read_to_string(store.key_path("app")).unwrap();
        assert!(key.contains("PRIVATE KEY"));

        // The second time it is not regenerated.
        assert!(!store.ensure_self_signed(&host).unwrap());
    }

    #[test]
    fn the_self_signed_info_gives_cn_san_and_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let store = CertStore::new(dir.path().to_path_buf());
        store
            .ensure_self_signed(&host("app", "app.ejemplo.com"))
            .unwrap();
        let info = store.info("app").expect("info");
        assert_eq!(info.subject, "app.ejemplo.com");
        assert!(info.self_signed);
        assert!(info.san.contains(&"app.ejemplo.com".to_string()));
        assert!(info.san.contains(&"www.app.ejemplo.com".to_string()));
        assert!(info.not_after > info.not_before);
        assert!(info.bytes > 0);
        assert!(store.info("no-existe").is_none());
    }

    #[test]
    fn accepts_a_glued_pair_and_rejects_junk() {
        let dir = tempfile::tempdir().unwrap();
        let store = CertStore::new(dir.path().to_path_buf());
        let host = host("app", "app.ejemplo.com");
        store.ensure_self_signed(&host).unwrap();
        let cert = std::fs::read_to_string(store.cert_path("app")).unwrap();
        let key = std::fs::read_to_string(store.key_path("app")).unwrap();

        store.save("otro", &cert, &key).expect("valid pair");
        assert!(store.has("otro"));

        assert!(store.save("malo", "", &key).is_err());
        assert!(store.save("malo", "no es un pem", &key).is_err());
        assert!(store.save("malo", &cert, "tampoco").is_err());
    }

    #[test]
    fn deleting_the_host_deletes_its_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let store = CertStore::new(dir.path().to_path_buf());
        store
            .ensure_self_signed(&host("app", "app.ejemplo.com"))
            .unwrap();
        store.remove("app");
        assert!(!store.has("app"));
        assert!(!dir.path().join("app").exists());
        store.remove("../../etc");
    }

    #[test]
    fn dangerous_ids_do_not_write_outside() {
        let dir = tempfile::tempdir().unwrap();
        let store = CertStore::new(dir.path().to_path_buf());
        assert!(
            store
                .ensure_self_signed(&host("../x", "x.ejemplo.com"))
                .is_err()
        );
        assert!(store.save("a/b", "x", "y").is_err());
    }
}
