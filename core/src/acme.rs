// SPDX-License-Identifier: GPL-3.0-only
//! Certificados por ACME (RFC 8555) con reto HTTP-01.
//!
//! El reto se publica en `<data>/acme/.well-known/acme-challenge/<token>`: cada vhost tiene una
//! `location` en nginx que sirve ese directorio antes de ir al upstream, así que la validación
//! funciona igual con inspección encendida o apagada y sin tocar la aplicación de detrás.
//!
//! La cuenta se guarda en `<data>/acme/account.json` (0600) y se reutiliza mientras el directorio
//! ACME no cambie. Todo el proceso es síncrono desde el punto de vista del panel: se pide, se
//! emite y se guarda el par; nginx se recarga después.

use std::path::PathBuf;
use std::sync::Arc;

use instant_acme::{
    Account, AccountBuilder, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier,
    NewAccount, NewOrder, Order, OrderStatus, RetryPolicy,
};

use crate::certs::CertStore;
use crate::hosts::Host;

/// Directorio de Let's Encrypt en producción.
pub const LETSENCRYPT: &str = "https://acme-v02.api.letsencrypt.org/directory";

/// Emisor ACME para un host. Una sola instancia por proceso.
pub struct Acme {
    directory: String,
    /// Raíz extra de confianza (Pebble o una CA propia); `None` usa las raíces del sistema.
    ca: Option<PathBuf>,
    /// Raíz ACME (`GUAITA_ACME_DIR`): cuenta y retos. nginx publica esta misma ruta.
    root: PathBuf,
    certs: Arc<CertStore>,
    /// Serializa emisiones: dos órdenes a la vez contra la misma cuenta solo traen nonces cruzados.
    lock: tokio::sync::Mutex<()>,
}

impl Acme {
    pub fn new(
        root: &std::path::Path,
        directory: String,
        ca: Option<PathBuf>,
        certs: Arc<CertStore>,
    ) -> Self {
        Self {
            directory,
            ca,
            root: root.to_path_buf(),
            certs,
            lock: tokio::sync::Mutex::new(()),
        }
    }

    pub fn directory_url(&self) -> &str {
        &self.directory
    }

    /// Directorio donde nginx sirve los retos (`location ^~ /.well-known/acme-challenge/`).
    pub fn challenge_dir(&self) -> PathBuf {
        self.root.join(".well-known").join("acme-challenge")
    }

    /// Emite el certificado del host, lo guarda en el almacén y devuelve un resumen legible.
    pub async fn issue(&self, host: &Host, contact: Option<&str>) -> Result<String, String> {
        let names = host_names(host);
        if names.is_empty() {
            return Err("el host no tiene nombres que certificar".into());
        }
        let _guard = self.lock.lock().await;

        let identifiers: Vec<Identifier> = names.iter().cloned().map(Identifier::Dns).collect();
        let mut order = self.start_order(&identifiers, contact).await?;

        let dir = self.challenge_dir();
        std::fs::create_dir_all(&dir).map_err(|err| format!("ACME: retos: {err}"))?;

        let mut tokens = Vec::new();
        let result = self.complete(&mut order, &dir, &mut tokens).await;
        // Los tokens son de un solo uso: se borran pase lo que pase.
        for path in &tokens {
            let _ = std::fs::remove_file(path);
        }
        result?;

        let key_pem = order
            .finalize()
            .await
            .map_err(|err| format!("ACME: no se pudo finalizar: {err}"))?;
        let chain = order
            .poll_certificate(&RetryPolicy::default())
            .await
            .map_err(|err| format!("ACME: no llegó el certificado: {err}"))?;
        self.certs.save(&host.id, &chain, &key_pem)?;
        Ok(format!("emitido para {}", names.join(", ")))
    }

    /// Crea la orden. Si el servidor ya no conoce la cuenta guardada (la borraron, la caducaron o
    /// es de otro directorio), se registra otra y se reintenta una vez.
    async fn start_order(
        &self,
        identifiers: &[Identifier],
        contact: Option<&str>,
    ) -> Result<Order, String> {
        let account = self.account(contact).await?;
        let error = match account.new_order(&NewOrder::new(identifiers)).await {
            Ok(order) => return Ok(order),
            Err(err) => err.to_string(),
        };
        if !error.contains("accountDoesNotExist") {
            return Err(format!("ACME: no se pudo crear la orden: {error}"));
        }
        tracing::warn!(%error, "el servidor ACME no conoce la cuenta guardada; se registra otra");
        let _ = std::fs::remove_file(self.root.join("account.json"));
        self.account(contact)
            .await?
            .new_order(&NewOrder::new(identifiers))
            .await
            .map_err(|err| format!("ACME: no se pudo crear la orden: {err}"))
    }

    /// Deja el reto en disco y pide la validación de cada autorización pendiente.
    async fn complete(
        &self,
        order: &mut Order,
        dir: &std::path::Path,
        tokens: &mut Vec<PathBuf>,
    ) -> Result<(), String> {
        {
            let mut authorizations = order.authorizations();
            while let Some(authz) = authorizations.next().await {
                let mut authz = authz.map_err(|err| format!("ACME: autorización: {err}"))?;
                match authz.status {
                    AuthorizationStatus::Pending => {}
                    AuthorizationStatus::Valid => continue,
                    other => return Err(format!("ACME: autorización en estado {other:?}")),
                }
                let mut challenge = authz
                    .challenge(ChallengeType::Http01)
                    .ok_or_else(|| "ACME: el servidor no ofrece reto http-01".to_string())?;
                let key_auth = challenge.key_authorization();
                let path = dir.join(&challenge.token);
                write_public(&path, key_auth.as_str().as_bytes())?;
                tokens.push(path);
                challenge
                    .set_ready()
                    .await
                    .map_err(|err| format!("ACME: no se pudo pedir la validación: {err}"))?;
            }
        }

        match order
            .poll_ready(&RetryPolicy::default())
            .await
            .map_err(|err| format!("ACME: la orden no pasó a lista: {err}"))?
        {
            OrderStatus::Ready => Ok(()),
            other => Err(format!("ACME: la orden quedó en {other:?}")),
        }
    }

    /// Cliente HTTP ACME: raíces del sistema o la CA extra configurada (Pebble, CA propia).
    fn builder(&self) -> Result<AccountBuilder, String> {
        match &self.ca {
            Some(ca) => Account::builder_with_root(ca),
            None => Account::builder(),
        }
        .map_err(|err| format!("ACME: cliente: {err}"))
    }

    /// Cuenta reutilizada si el directorio coincide; si no (o si el servidor ya no la conoce),
    /// se registra una nueva.
    async fn account(&self, contact: Option<&str>) -> Result<Account, String> {
        let path = self.root.join("account.json");
        let guardada = std::fs::read(&path)
            .ok()
            .filter(|raw| same_directory(raw, &self.directory))
            .and_then(|raw| serde_json::from_slice::<AccountCredentials>(&raw).ok());
        if let Some(creds) = guardada {
            match self.builder()?.from_credentials(creds).await {
                Ok(account) => return Ok(account),
                Err(err) => {
                    tracing::warn!(error = %err, "cuenta ACME guardada inservible; se registra otra");
                }
            }
        }

        let contact = contact.map(|email| format!("mailto:{email}"));
        let contact: Vec<&str> = contact.iter().map(String::as_str).collect();
        let (account, creds) = self
            .builder()?
            .create(
                &NewAccount {
                    contact: &contact,
                    terms_of_service_agreed: true,
                    only_return_existing: false,
                },
                self.directory.clone(),
                None,
            )
            .await
            .map_err(|err| format!("ACME: no se pudo registrar la cuenta: {err}"))?;

        let body = serde_json::to_vec_pretty(&creds).map_err(|err| format!("ACME: {err}"))?;
        write_private(&path, &body);
        Ok(account)
    }
}

/// Nombres a certificar: hostname y alias, sin repetir y en minúsculas.
pub fn host_names(host: &Host) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for name in std::iter::once(&host.hostname).chain(host.aliases.iter()) {
        let clean = name.trim().trim_end_matches('.').to_ascii_lowercase();
        if !clean.is_empty() && !names.contains(&clean) {
            names.push(clean);
        }
    }
    names
}

/// ¿Las credenciales guardadas son de este mismo directorio ACME?
fn same_directory(raw: &[u8], directory: &str) -> bool {
    serde_json::from_slice::<serde_json::Value>(raw)
        .ok()
        .and_then(|value| value.get("directory")?.as_str().map(str::to_string))
        .is_some_and(|dir| dir == directory)
}

fn write_public(path: &std::path::Path, body: &[u8]) -> Result<(), String> {
    std::fs::write(path, body)
        .map_err(|err| format!("ACME: no se pudo escribir el reto: {err}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644));
    }
    Ok(())
}

fn write_private(path: &std::path::Path, body: &[u8]) {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if std::fs::write(path, body).is_ok() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hosts::{Balance, Host};

    fn host(hostname: &str, aliases: &[&str]) -> Host {
        Host {
            id: "web".into(),
            hostname: hostname.into(),
            aliases: aliases.iter().map(|a| a.to_string()).collect(),
            upstream: "http://127.0.0.1:3000".into(),
            upstreams: vec![],
            balance: Balance::RoundRobin,
            inspect: true,
            grpc: false,
            tls: true,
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
    fn los_nombres_incluyen_alias_sin_repetir_ni_mayusculas() {
        let names = host_names(&host(
            "Web.Ejemplo.com",
            &["www.ejemplo.com", "web.ejemplo.com"],
        ));
        assert_eq!(names, vec!["web.ejemplo.com", "www.ejemplo.com"]);
    }

    #[test]
    fn el_directorio_de_retos_cuelga_del_dato() {
        let certs = Arc::new(CertStore::new(PathBuf::from("/tmp/certs")));
        let acme = Acme::new(
            std::path::Path::new("/data/acme"),
            LETSENCRYPT.into(),
            None,
            certs,
        );
        assert_eq!(
            acme.challenge_dir(),
            PathBuf::from("/data/acme/.well-known/acme-challenge")
        );
    }
}
