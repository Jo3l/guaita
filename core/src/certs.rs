// SPDX-License-Identifier: GPL-3.0-only
//! Certificados TLS por host.
//!
//! `/data/certs/<host_id>/{fullchain.pem,privkey.pem}`. Si un host activa TLS y no hay
//! certificado, se genera uno autofirmado con `rcgen` (válido para el `hostname` y sus alias).
//! ACME (F4) escribirá en este mismo almacén, así que el generador de nginx no cambia.
//!
//! La verdad definitiva es `nginx -t`: aquí solo se comprueba que el PEM tiene la pinta mínima
//! y que el fichero no es gigante.

use std::path::{Path, PathBuf};

use serde::Serialize;
use x509_parser::prelude::FromDer;

use crate::hosts::Host;

const MAX_PEM: usize = 256 * 1024;

/// Lo que el panel enseña del certificado vigente.
#[derive(Debug, Clone, Serialize)]
pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    pub san: Vec<String>,
    /// Segundos desde epoch; 0 si no se pudo leer.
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

    /// Lee el certificado instalado y extrae CN, SAN y fechas. `None` si no hay o no parsea.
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
        // ACME emite sin CN (solo SAN): el nombre visible sale del primer SAN.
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

    /// Guarda un par certificado/clave. Devuelve error legible si el PEM no parece válido.
    pub fn save(&self, host_id: &str, cert: &str, key: &str) -> Result<(), String> {
        let Some(dir) = self.host_dir(host_id) else {
            return Err("id de host no válido".into());
        };
        validate_pem(cert, "CERTIFICATE")?;
        validate_pem(key, "PRIVATE KEY")?;
        std::fs::create_dir_all(&dir).map_err(|err| format!("certificados: {err}"))?;
        write_private(&dir.join("fullchain.pem"), cert.as_bytes())?;
        write_private(&dir.join("privkey.pem"), key.as_bytes())?;
        Ok(())
    }

    /// Genera un autofirmado si el host no tiene certificado. `false` si ya lo tenía.
    pub fn ensure_self_signed(&self, host: &Host) -> Result<bool, String> {
        if self.has(&host.id) {
            return Ok(false);
        }
        let Some(dir) = self.host_dir(&host.id) else {
            return Err("id de host no válido".into());
        };
        let mut names = vec![host.hostname.clone()];
        names.extend(host.aliases.iter().cloned());
        names.retain(|name| is_dns_name(name));
        names.sort();
        names.dedup();
        if names.is_empty() {
            return Err("hostname no válido para el certificado".into());
        }
        let mut params = rcgen::CertificateParams::new(names)
            .map_err(|err| format!("certificado autofirmado: {err}"))?;
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, host.hostname.clone());
        let key_pair =
            rcgen::KeyPair::generate().map_err(|err| format!("certificado autofirmado: {err}"))?;
        let certified = params
            .self_signed(&key_pair)
            .map_err(|err| format!("certificado autofirmado: {err}"))?;
        let cert = certified.pem();
        let key = key_pair.serialize_pem();
        std::fs::create_dir_all(&dir).map_err(|err| format!("certificados: {err}"))?;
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
    std::fs::write(path, data).map_err(|err| format!("certificados: {err}"))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|err| format!("certificados: {err}"))
}

fn validate_pem(pem: &str, marker: &str) -> Result<(), String> {
    if pem.trim().is_empty() {
        return Err("el PEM está vacío".into());
    }
    if pem.len() > MAX_PEM {
        return Err("el PEM es demasiado grande".into());
    }
    let begin = format!("BEGIN {marker}");
    if !pem.contains(&begin) {
        return Err(format!("falta {begin} en el PEM"));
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
    fn genera_y_reutiliza_el_autofirmado() {
        let dir = tempfile::tempdir().unwrap();
        let store = CertStore::new(dir.path().to_path_buf());
        let host = host("app", "app.ejemplo.com");
        assert!(store.ensure_self_signed(&host).unwrap());
        assert!(store.has("app"));

        let cert = std::fs::read_to_string(store.cert_path("app")).unwrap();
        assert!(cert.contains("BEGIN CERTIFICATE"), "{cert}");
        let key = std::fs::read_to_string(store.key_path("app")).unwrap();
        assert!(key.contains("PRIVATE KEY"));

        // La segunda vez no lo regenera.
        assert!(!store.ensure_self_signed(&host).unwrap());
    }

    #[test]
    fn la_info_del_autofirmado_da_cn_san_y_caducidad() {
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
    fn acepta_un_par_pegado_y_rechaza_basura() {
        let dir = tempfile::tempdir().unwrap();
        let store = CertStore::new(dir.path().to_path_buf());
        let host = host("app", "app.ejemplo.com");
        store.ensure_self_signed(&host).unwrap();
        let cert = std::fs::read_to_string(store.cert_path("app")).unwrap();
        let key = std::fs::read_to_string(store.key_path("app")).unwrap();

        store.save("otro", &cert, &key).expect("par válido");
        assert!(store.has("otro"));

        assert!(store.save("malo", "", &key).is_err());
        assert!(store.save("malo", "no es un pem", &key).is_err());
        assert!(store.save("malo", &cert, "tampoco").is_err());
    }

    #[test]
    fn borrar_el_host_borra_su_certificado() {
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
    fn ids_peligrosos_no_escriben_fuera() {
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
