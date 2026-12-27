// SPDX-License-Identifier: GPL-3.0-only
//! ACME certificates (RFC 8555): HTTP-01 (served by nginx from `<data>/acme`), DNS-01 manual
//! (panel shows TXT records, propagation checked over DoH) and DNS-01 automatic (`dns.rs`).
//! Wildcards require DNS-01. One account file per directory (0600).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::{Method, Request};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use instant_acme::{
    Account, AccountBuilder, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier,
    NewAccount, NewOrder, Order, OrderStatus, RetryPolicy,
};
use serde::Serialize;

use crate::certs::CertStore;
use crate::hosts::{AcmeChallenge, Host};

pub const LETSENCRYPT: &str = "https://acme-v02.api.letsencrypt.org/directory";
pub const LETSENCRYPT_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";

type DoHClient = Client<hyper_rustls::HttpsConnector<HttpConnector>, Full<Bytes>>;

fn doh_client() -> &'static DoHClient {
    static CLIENT: OnceLock<DoHClient> = OnceLock::new();
    CLIENT.get_or_init(|| {
        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_native_roots()
            .expect("system TLS roots")
            .https_or_http()
            .enable_http1()
            .build();
        Client::builder(TokioExecutor::new())
            .pool_idle_timeout(Duration::from_secs(30))
            .build(connector)
    })
}

#[derive(Clone, Debug, Serialize)]
pub struct DnsRecordView {
    pub name: String,
    pub value: String,
    pub domain: String,
}

struct PendingDns {
    order: Order,
    records: Vec<DnsRecordView>,
    names: Vec<String>,
    contact: Option<String>,
}

pub struct Acme {
    directory: String,
    ca: Option<PathBuf>,
    root: PathBuf,
    certs: Arc<CertStore>,
    dns: Mutex<Option<Arc<crate::dns::DnsStore>>>,
    pending: Mutex<HashMap<String, PendingDns>>,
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
            dns: Mutex::new(None),
            pending: Mutex::new(HashMap::new()),
            lock: tokio::sync::Mutex::new(()),
        }
    }

    pub fn attach_dns(&self, store: Arc<crate::dns::DnsStore>) {
        if let Ok(mut slot) = self.dns.lock() {
            *slot = Some(store);
        }
    }

    pub fn directory_url(&self) -> &str {
        &self.directory
    }

    pub fn challenge_dir(&self) -> PathBuf {
        self.root.join(".well-known").join("acme-challenge")
    }

    fn target_directory(&self, staging: bool) -> String {
        if staging && self.directory == LETSENCRYPT {
            LETSENCRYPT_STAGING.to_string()
        } else {
            self.directory.clone()
        }
    }

    pub fn pending_records(&self, host_id: &str) -> Option<Vec<DnsRecordView>> {
        self.pending
            .lock()
            .ok()
            .and_then(|pending| pending.get(host_id).map(|entry| entry.records.clone()))
    }

    pub async fn issue(&self, host: &Host, contact: Option<&str>) -> Result<String, String> {
        let names = host_names(host);
        if names.is_empty() {
            return Err("the host has no names to certify".into());
        }
        if names.iter().any(|name| name.starts_with("*."))
            && host.acme_challenge != AcmeChallenge::Dns
        {
            return Err("wildcard certificates need the DNS-01 challenge: switch it to DNS".into());
        }
        let directory = self.target_directory(host.acme_staging);
        if host.acme_challenge == AcmeChallenge::Dns {
            if host.dns_account.trim().is_empty() {
                return Err(
                    "manual DNS-01: open the certificate tab, create the TXT records and continue there".into(),
                );
            }
            return self.issue_dns_auto(host, &names, contact, &directory).await;
        }
        self.issue_http(host, &names, contact, &directory).await
    }

    async fn issue_http(
        &self,
        host: &Host,
        names: &[String],
        contact: Option<&str>,
        directory: &str,
    ) -> Result<String, String> {
        let _guard = self.lock.lock().await;
        let identifiers: Vec<Identifier> = names.iter().cloned().map(Identifier::Dns).collect();
        let mut order = self.start_order(&identifiers, contact, directory).await?;
        let dir = self.challenge_dir();
        std::fs::create_dir_all(&dir).map_err(|err| format!("ACME: challenges: {err}"))?;
        let mut tokens = Vec::new();
        let result = self.complete_http(&mut order, &dir, &mut tokens).await;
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

    pub async fn begin_dns(
        &self,
        host: &Host,
        contact: Option<&str>,
    ) -> Result<Vec<DnsRecordView>, String> {
        if let Some(records) = self.pending_records(&host.id) {
            return Ok(records);
        }
        let names = host_names(host);
        if names.is_empty() {
            return Err("the host has no names to certify".into());
        }
        let directory = self.target_directory(host.acme_staging);
        let _guard = self.lock.lock().await;
        let (order, records) = self.create_dns_order(&names, contact, &directory).await?;
        self.pending
            .lock()
            .map_err(|_| "ACME: pending lock")?
            .insert(
                host.id.clone(),
                PendingDns {
                    order,
                    records: records.clone(),
                    names,
                    contact: contact.map(str::to_string),
                },
            );
        Ok(records)
    }

    pub async fn finish_dns(&self, host: &Host) -> Result<String, String> {
        let pending = self
            .pending
            .lock()
            .map_err(|_| "ACME: pending lock")?
            .remove(&host.id)
            .ok_or_else(|| "there is no DNS challenge waiting for this host".to_string())?;
        let PendingDns {
            mut order,
            records,
            names,
            contact,
        } = pending;
        let mut missing = Vec::new();
        for record in &records {
            if !txt_visible(&record.name, &record.value).await {
                missing.push(record.name.clone());
            }
        }
        if !missing.is_empty() {
            self.restore_pending(host, order, records, names, contact);
            return Err(format!(
                "the TXT record is not visible yet: {}",
                missing.join(", ")
            ));
        }
        let _guard = self.lock.lock().await;
        match self.mark_ready_and_finalize(host, &mut order, &names).await {
            Ok(summary) => Ok(summary),
            Err(err) => {
                self.restore_pending(host, order, records, names, contact);
                Err(err)
            }
        }
    }

    fn restore_pending(
        &self,
        host: &Host,
        order: Order,
        records: Vec<DnsRecordView>,
        names: Vec<String>,
        contact: Option<String>,
    ) {
        if let Ok(mut map) = self.pending.lock() {
            map.insert(
                host.id.clone(),
                PendingDns {
                    order,
                    names,
                    contact,
                    records,
                },
            );
        }
    }

    async fn issue_dns_auto(
        &self,
        host: &Host,
        names: &[String],
        contact: Option<&str>,
        directory: &str,
    ) -> Result<String, String> {
        let store = self
            .dns
            .lock()
            .ok()
            .and_then(|slot| slot.clone())
            .ok_or_else(|| "DNS accounts are not available".to_string())?;
        let account = store
            .get(host.dns_account.trim())
            .ok_or_else(|| "the selected DNS account does not exist".to_string())?;
        let _guard = self.lock.lock().await;
        let (mut order, records) = self.create_dns_order(names, contact, directory).await?;
        let mut created: Vec<(crate::dns::CreatedRecord, String)> = Vec::new();
        for record in &records {
            match crate::dns::create_txt(&store, &account, &record.name, &record.value).await {
                Ok(done) => created.push((done, record.value.clone())),
                Err(err) => {
                    self.cleanup_dns(&store, &account, &created).await;
                    return Err(format!("the DNS provider refused the record: {err}"));
                }
            }
        }
        let mut visible = false;
        for _ in 0..10 {
            let mut all = true;
            for record in &records {
                if !txt_visible(&record.name, &record.value).await {
                    all = false;
                }
            }
            if all {
                visible = true;
                break;
            }
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
        if !visible {
            self.cleanup_dns(&store, &account, &created).await;
            return Err("the TXT records did not propagate in time".to_string());
        }
        let result = self.mark_ready_and_finalize(host, &mut order, names).await;
        self.cleanup_dns(&store, &account, &created).await;
        result
    }

    async fn cleanup_dns(
        &self,
        store: &crate::dns::DnsStore,
        account: &crate::dns::DnsAccount,
        created: &[(crate::dns::CreatedRecord, String)],
    ) {
        for (record, value) in created {
            let _ = crate::dns::delete_txt(store, account, record, value).await;
        }
    }

    async fn create_dns_order(
        &self,
        names: &[String],
        contact: Option<&str>,
        directory: &str,
    ) -> Result<(Order, Vec<DnsRecordView>), String> {
        let identifiers: Vec<Identifier> = names.iter().cloned().map(Identifier::Dns).collect();
        let mut order = self.start_order(&identifiers, contact, directory).await?;
        let mut records: Vec<DnsRecordView> = Vec::new();
        {
            let mut authorizations = order.authorizations();
            while let Some(authz) = authorizations.next().await {
                let mut authz = authz.map_err(|err| format!("ACME: authorization: {err}"))?;
                match authz.status {
                    AuthorizationStatus::Pending => {}
                    AuthorizationStatus::Valid => continue,
                    other => return Err(format!("ACME: authorization in state {other:?}")),
                }
                let domain = match authz.identifier().identifier {
                    Identifier::Dns(name) => name.clone(),
                    _ => return Err("DNS-01 only works for domain names".to_string()),
                };
                let challenge = authz
                    .challenge(ChallengeType::Dns01)
                    .ok_or_else(|| "ACME: no dns-01 challenge offered".to_string())?;
                let value = challenge.key_authorization().dns_value();
                if !records.iter().any(|record| record.value == value) {
                    records.push(DnsRecordView {
                        name: format!("_acme-challenge.{domain}"),
                        value,
                        domain,
                    });
                }
            }
        }
        Ok((order, records))
    }

    async fn mark_ready_and_finalize(
        &self,
        host: &Host,
        order: &mut Order,
        names: &[String],
    ) -> Result<String, String> {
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
                    .challenge(ChallengeType::Dns01)
                    .ok_or_else(|| "ACME: no dns-01 challenge offered".to_string())?;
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
            OrderStatus::Ready => {}
            OrderStatus::Invalid => {
                return Err("ACME: the challenge was rejected (check the TXT record)".to_string());
            }
            other => return Err(format!("ACME: the order ended in {other:?}")),
        }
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

    async fn start_order(
        &self,
        identifiers: &[Identifier],
        contact: Option<&str>,
        directory: &str,
    ) -> Result<Order, String> {
        let account = self.account(contact, directory).await?;
        let error = match account.new_order(&NewOrder::new(identifiers)).await {
            Ok(order) => return Ok(order),
            Err(err) => err.to_string(),
        };
        if !error.contains("accountDoesNotExist") {
            return Err(format!("ACME: could not create the order: {error}"));
        }
        tracing::warn!(%error, "the ACME server does not know the stored account; registering another one");
        let _ = std::fs::remove_file(self.account_path(directory));
        self.account(contact, directory)
            .await?
            .new_order(&NewOrder::new(identifiers))
            .await
            .map_err(|err| format!("ACME: could not create the order: {err}"))
    }

    async fn complete_http(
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

    fn builder(&self) -> Result<AccountBuilder, String> {
        match &self.ca {
            Some(ca) => Account::builder_with_root(ca),
            None => Account::builder(),
        }
        .map_err(|err| format!("ACME: client: {err}"))
    }

    fn account_path(&self, directory: &str) -> PathBuf {
        if directory == self.directory {
            self.root.join("account.json")
        } else {
            let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
            for byte in directory.as_bytes() {
                hash ^= u64::from(*byte);
                hash = hash.wrapping_mul(0x100_0000_01b3);
            }
            self.root.join(format!("account-{hash:016x}.json"))
        }
    }

    async fn account(&self, contact: Option<&str>, directory: &str) -> Result<Account, String> {
        let path = self.account_path(directory);
        let guardada = std::fs::read(&path)
            .ok()
            .filter(|raw| same_directory(raw, directory))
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
                directory.to_string(),
                None,
            )
            .await
            .map_err(|err| format!("ACME: could not register the account: {err}"))?;
        let body = serde_json::to_vec_pretty(&creds).map_err(|err| format!("ACME: {err}"))?;
        write_private(&path, &body);
        Ok(account)
    }
}

async fn txt_visible(name: &str, value: &str) -> bool {
    for url in [
        format!("https://cloudflare-dns.com/dns-query?name={name}&type=TXT"),
        format!("https://dns.google/resolve?name={name}&type=TXT"),
    ] {
        let request = match Request::builder()
            .method(Method::GET)
            .uri(&url)
            .header("accept", "application/dns-json")
            .header("user-agent", "guaita")
            .body(Full::new(Bytes::new()))
        {
            Ok(request) => request,
            Err(_) => continue,
        };
        let Ok(Ok(response)) =
            tokio::time::timeout(Duration::from_secs(10), doh_client().request(request)).await
        else {
            continue;
        };
        let Ok(body) = response.into_body().collect().await else {
            continue;
        };
        let bytes = body.to_bytes();
        let Ok(value_json) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
            continue;
        };
        if let Some(answers) = value_json.get("Answer").and_then(|a| a.as_array()) {
            for answer in answers {
                if let Some(data) = answer.get("data").and_then(|data| data.as_str()) {
                    let clean = data.trim().trim_matches('"').replace("\\\"", "");
                    if clean == value || clean.contains(value) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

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
        assert_eq!(acme.target_directory(false), LETSENCRYPT);
        assert_eq!(acme.target_directory(true), LETSENCRYPT_STAGING);
        assert_ne!(
            acme.account_path(LETSENCRYPT),
            acme.account_path(LETSENCRYPT_STAGING)
        );
    }

    #[tokio::test]
    async fn manual_dns_refuses_to_run_in_the_background() {
        let certs = Arc::new(CertStore::new(PathBuf::from("/tmp/certs")));
        let acme = Acme::new(
            std::path::Path::new("/data/acme"),
            LETSENCRYPT.into(),
            None,
            certs,
        );
        let mut web = host("*.example.com", &[]);
        web.acme = true;
        web.acme_challenge = AcmeChallenge::Dns;
        let err = acme.issue(&web, None).await.expect_err("manual");
        assert!(err.contains("manual DNS-01"), "{err}");
        assert!(acme.finish_dns(&web).await.is_err());
    }
}
