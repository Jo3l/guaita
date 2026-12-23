// SPDX-License-Identifier: GPL-3.0-only
//! ACME certificates (RFC 8555) with the HTTP-01 challenge.
//!
//! The challenge is published in `<data>/acme/.well-known/acme-challenge/<token>`: every vhost has
//! a nginx `location` that serves that directory before going to the upstream, so validation
//! works the same with inspection on or off and without touching the application behind.
//!
//! The account is stored in `<data>/acme/account.json` (0600) and reused for as long as the ACME
//! directory does not change. The whole process is synchronous from the panel's point of view: it
//! is requested, issued and the pair is saved; nginx is reloaded afterwards.

use std::path::PathBuf;
use std::sync::Arc;

use instant_acme::{
    Account, AccountBuilder, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier,
    NewAccount, NewOrder, Order, OrderStatus, RetryPolicy,
};

use crate::certs::CertStore;
use crate::hosts::Host;

/// Let's Encrypt directory in production.
pub const LETSENCRYPT: &str = "https://acme-v02.api.letsencrypt.org/directory";

/// ACME issuer for a host. A single instance per process.
pub struct Acme {
    directory: String,
    /// Extra trust root (Pebble or a custom CA); `None` uses the system roots.
    ca: Option<PathBuf>,
    /// ACME root (`GUAITA_ACME_DIR`): account and challenges. nginx publishes this same path.
    root: PathBuf,
    certs: Arc<CertStore>,
    /// Serializes issuance: two orders at once against the same account only bring crossed nonces.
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

    /// Directory where nginx serves the challenges (`location ^~ /.well-known/acme-challenge/`).
    pub fn challenge_dir(&self) -> PathBuf {
        self.root.join(".well-known").join("acme-challenge")
    }

    /// Issues the host certificate, saves it in the store and returns a readable summary.
    pub async fn issue(&self, host: &Host, contact: Option<&str>) -> Result<String, String> {
        let names = host_names(host);
        if names.is_empty() {
            return Err("the host has no names to certify".into());
        }
        let _guard = self.lock.lock().await;

        let identifiers: Vec<Identifier> = names.iter().cloned().map(Identifier::Dns).collect();
        let mut order = self.start_order(&identifiers, contact).await?;

        let dir = self.challenge_dir();
        std::fs::create_dir_all(&dir).map_err(|err| format!("ACME: challenges: {err}"))?;

        let mut tokens = Vec::new();
        let result = self.complete(&mut order, &dir, &mut tokens).await;
        // The tokens are single use: they are deleted no matter what.
        for path in &tokens {
            let _ = std::fs::remove_file(path);
        }
        result?;

        let key_pem = order
            .finalize()
            .await
            .map_err(|err| format!("ACME: could not finalize: {err}"))?;
        let chain = order
            .poll_certificate(&RetryPolicy::default())
            .await
            .map_err(|err| format!("ACME: the certificate did not arrive: {err}"))?;
        self.certs.save(&host.id, &chain, &key_pem)?;
        Ok(format!("issued for {}", names.join(", ")))
    }

    /// Creates the order. If the server no longer knows the stored account (deleted, expired or
    /// from another directory), another one is registered and it retries once.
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
            return Err(format!("ACME: could not create the order: {error}"));
        }
        tracing::warn!(%error, "the ACME server does not know the stored account; registering another one");
        let _ = std::fs::remove_file(self.root.join("account.json"));
        self.account(contact)
            .await?
            .new_order(&NewOrder::new(identifiers))
            .await
            .map_err(|err| format!("ACME: could not create the order: {err}"))
    }

    /// Leaves the challenge on disk and requests validation for each pending authorization.
    async fn complete(
        &self,
        order: &mut Order,
        dir: &std::path::Path,
        tokens: &mut Vec<PathBuf>,
    ) -> Result<(), String> {
        {
            let mut authorizations = order.authorizations();
            while let Some(authz) = authorizations.next().await {
                let mut authz = authz.map_err(|err| format!("ACME: authorization: {err}"))?;
                match authz.status {
                    AuthorizationStatus::Pending => {}
                    AuthorizationStatus::Valid => continue,
                    other => return Err(format!("ACME: authorization in state {other:?}")),
                }
                let mut challenge = authz
                    .challenge(ChallengeType::Http01)
                    .ok_or_else(|| "ACME: no http-01 challenge offered".to_string())?;
                let key_auth = challenge.key_authorization();
                let path = dir.join(&challenge.token);
                write_public(&path, key_auth.as_str().as_bytes())?;
                tokens.push(path);
                challenge
                    .set_ready()
                    .await
                    .map_err(|err| format!("ACME: could not request validation: {err}"))?;
            }
        }

        match order
            .poll_ready(&RetryPolicy::default())
            .await
            .map_err(|err| format!("ACME: the order did not become ready: {err}"))?
        {
            OrderStatus::Ready => Ok(()),
            other => Err(format!("ACME: the order ended in {other:?}")),
        }
    }

    /// ACME HTTP client: system roots or the configured extra CA (Pebble, custom CA).
    fn builder(&self) -> Result<AccountBuilder, String> {
        match &self.ca {
            Some(ca) => Account::builder_with_root(ca),
            None => Account::builder(),
        }
        .map_err(|err| format!("ACME: client: {err}"))
    }

    /// Account reused if the directory matches; if not (or if the server no longer knows it),
    /// a new one is registered.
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
                    tracing::warn!(error = %err, "stored ACME account unusable; registering another one");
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
            .map_err(|err| format!("ACME: could not register the account: {err}"))?;

        let body = serde_json::to_vec_pretty(&creds).map_err(|err| format!("ACME: {err}"))?;
        write_private(&path, &body);
        Ok(account)
    }
}

/// Names to certify: hostname and aliases, deduplicated and lowercased.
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

/// Are the stored credentials from this same ACME directory?
fn same_directory(raw: &[u8], directory: &str) -> bool {
    serde_json::from_slice::<serde_json::Value>(raw)
        .ok()
        .and_then(|value| value.get("directory")?.as_str().map(str::to_string))
        .is_some_and(|dir| dir == directory)
}

fn write_public(path: &std::path::Path, body: &[u8]) -> Result<(), String> {
    std::fs::write(path, body)
        .map_err(|err| format!("ACME: could not write the challenge: {err}"))?;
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
    fn names_include_aliases_without_repeats_or_case() {
        let names = host_names(&host(
            "Web.Ejemplo.com",
            &["www.ejemplo.com", "web.ejemplo.com"],
        ));
        assert_eq!(names, vec!["web.ejemplo.com", "www.ejemplo.com"]);
    }

    #[test]
    fn the_challenge_directory_hangs_from_the_data_dir() {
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
