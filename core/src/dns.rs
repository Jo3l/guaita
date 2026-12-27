// SPDX-License-Identifier: GPL-3.0-only
//! DNS provider accounts for automatic DNS-01 challenges. Credentials live in `<data>/dns.json`
//! (0600) and are never returned by the API: only whether they are set.
//!
//! Providers speak their own small HTTP API with the HTTPS client already used elsewhere: no new
//! dependency is added. Each call creates or removes one TXT record for `_acme-challenge.<name>`.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::{Method, Request};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

type HttpsClient = Client<hyper_rustls::HttpsConnector<HttpConnector>, Full<Bytes>>;
const TIMEOUT: Duration = Duration::from_secs(20);

pub const PROVIDERS: [&str; 4] = ["cloudflare", "desec", "duckdns", "porkbun"];

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DnsAccount {
    #[serde(default)]
    pub id: String,
    pub name: String,
    pub provider: String,
    /// Root domain managed by the account (`example.com`, `name.duckdns.org`).
    #[serde(default)]
    pub zone: String,
    /// API token (Cloudflare/deSEC/DuckDNS) or API key (Porkbun).
    #[serde(default)]
    pub token: String,
    /// Porkbun secret API key; empty for the others.
    #[serde(default)]
    pub secret: String,
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default)]
    pub last_at_ms: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct DnsAccountView {
    pub id: String,
    pub name: String,
    pub provider: String,
    pub zone: String,
    pub token_set: bool,
    pub secret_set: bool,
    pub last_error: Option<String>,
    pub last_at_ms: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct CreatedRecord {
    pub id: String,
    pub fqdn: String,
}

pub struct DnsStore {
    path: PathBuf,
    accounts: Mutex<Vec<DnsAccount>>,
    client: HttpsClient,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default()
}

impl DnsStore {
    pub fn load(path: &Path) -> Self {
        let accounts: Vec<DnsAccount> = fs::read(path)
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
            accounts: Mutex::new(accounts),
            client: Client::builder(TokioExecutor::new())
                .pool_idle_timeout(Duration::from_secs(30))
                .build(connector),
        }
    }

    pub fn view(&self) -> Vec<DnsAccountView> {
        self.accounts
            .lock()
            .map(|list| list.iter().map(view_of).collect())
            .unwrap_or_default()
    }

    pub fn accounts(&self) -> Vec<DnsAccount> {
        self.accounts
            .lock()
            .map(|list| list.clone())
            .unwrap_or_default()
    }

    pub fn get(&self, id: &str) -> Option<DnsAccount> {
        self.accounts().into_iter().find(|account| account.id == id)
    }

    /// Replaces the whole set; an empty credential keeps the stored one for the same id.
    pub fn set(&self, incoming: Vec<DnsAccount>) -> Result<Vec<DnsAccountView>, String> {
        let previous = self.accounts();
        let mut next = Vec::with_capacity(incoming.len());
        for mut account in incoming {
            account.name = account.name.trim().to_string();
            account.provider = account.provider.trim().to_lowercase();
            account.zone = account.zone.trim().trim_end_matches('.').to_lowercase();
            account.token = account.token.trim().to_string();
            account.secret = account.secret.trim().to_string();
            if account.name.is_empty() {
                return Err("a DNS account needs a name".to_string());
            }
            if !PROVIDERS.contains(&account.provider.as_str()) {
                return Err(format!(
                    "unknown provider \"{}\": use {}",
                    account.provider,
                    PROVIDERS.join(", ")
                ));
            }
            if account.zone.is_empty() {
                return Err("the account needs the zone it manages".to_string());
            }
            if account.id.trim().is_empty() {
                account.id = format!("dns_{}", now_ms());
            }
            if let Some(old) = previous.iter().find(|old| old.id == account.id) {
                if account.token.is_empty() {
                    account.token = old.token.clone();
                }
                if account.secret.is_empty() {
                    account.secret = old.secret.clone();
                }
            }
            if account.token.is_empty() {
                return Err(format!("{} needs an API token or key", account.name));
            }
            if account.provider == "porkbun" && account.secret.is_empty() {
                return Err(format!("{} needs the secret API key", account.name));
            }
            next.push(account);
        }
        self.persist(&next)?;
        *self.accounts.lock().map_err(|_| "dns store poisoned")? = next;
        Ok(self.view())
    }

    fn persist(&self, accounts: &[DnsAccount]) -> Result<(), String> {
        let raw = serde_json::to_vec_pretty(accounts).map_err(|e| e.to_string())?;
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let tmp = self.path.with_extension("json.tmp");
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| e.to_string())?;
        file.write_all(&raw).map_err(|e| e.to_string())?;
        drop(file);
        fs::rename(&tmp, &self.path).map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn note(&self, id: &str, error: Option<String>) {
        if let Ok(mut list) = self.accounts.lock()
            && let Some(account) = list.iter_mut().find(|account| account.id == id)
        {
            account.last_error = error;
            account.last_at_ms = now_ms();
            let snapshot = list.clone();
            drop(list);
            let _ = self.persist(&snapshot);
        }
    }
}

fn view_of(account: &DnsAccount) -> DnsAccountView {
    DnsAccountView {
        id: account.id.clone(),
        name: account.name.clone(),
        provider: account.provider.clone(),
        zone: account.zone.clone(),
        token_set: !account.token.is_empty(),
        secret_set: !account.secret.is_empty(),
        last_error: account.last_error.clone(),
        last_at_ms: account.last_at_ms,
    }
}

impl DnsStore {
    async fn call(
        &self,
        method: Method,
        url: &str,
        headers: &[(&str, String)],
        body: Option<Value>,
    ) -> Result<Value, String> {
        let payload = match &body {
            Some(value) => Bytes::from(serde_json::to_vec(value).map_err(|e| e.to_string())?),
            None => Bytes::new(),
        };
        let mut builder = Request::builder()
            .method(method)
            .uri(url)
            .header("user-agent", "guaita")
            .header("accept", "application/json");
        if body.is_some() {
            builder = builder.header("content-type", "application/json");
        }
        for (name, value) in headers {
            builder = builder.header(*name, value);
        }
        let request = builder
            .body(Full::new(payload))
            .map_err(|e| e.to_string())?;
        let response = tokio::time::timeout(TIMEOUT, self.client.request(request))
            .await
            .map_err(|_| "the DNS provider did not answer within 20 s".to_string())?
            .map_err(|e| e.to_string())?;
        let status = response.status();
        let bytes = response
            .into_body()
            .collect()
            .await
            .map_err(|e| e.to_string())?
            .to_bytes();
        let value: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        if !status.is_success() {
            let detail = value
                .pointer("/errors/0/message")
                .or_else(|| value.get("detail"))
                .or_else(|| value.get("message"))
                .and_then(Value::as_str)
                .unwrap_or("no detail");
            return Err(format!("the provider answered {status}: {detail}"));
        }
        Ok(value)
    }
}

fn record_fqdn(zone: &str, fqdn: &str) -> String {
    let zone = zone.trim().trim_end_matches('.');
    let fqdn = fqdn.trim().trim_end_matches('.');
    if fqdn == zone {
        String::new()
    } else {
        fqdn.strip_suffix(&format!(".{zone}"))
            .unwrap_or(fqdn)
            .to_string()
    }
}

/// Creates the `_acme-challenge` TXT record through the account's provider.
pub async fn create_txt(
    store: &DnsStore,
    account: &DnsAccount,
    fqdn: &str,
    value: &str,
) -> Result<CreatedRecord, String> {
    let result = match account.provider.as_str() {
        "cloudflare" => create_cloudflare(store, account, fqdn, value).await,
        "desec" => create_desec(store, account, fqdn, value).await,
        "duckdns" => create_duckdns(store, account, fqdn, value).await,
        "porkbun" => create_porkbun(store, account, fqdn, value).await,
        other => Err(format!("unsupported provider {other}")),
    };
    match &result {
        Ok(_) => store.note(&account.id, None),
        Err(err) => store.note(&account.id, Some(err.clone())),
    }
    result
}

pub async fn delete_txt(
    store: &DnsStore,
    account: &DnsAccount,
    created: &CreatedRecord,
    value: &str,
) -> Result<(), String> {
    let _ = value;
    let result = match account.provider.as_str() {
        "cloudflare" => delete_cloudflare(store, account, created).await,
        "desec" => delete_desec(store, account, created).await,
        "duckdns" => create_duckdns(
            store,
            account,
            &format!("_acme-challenge.{}", account.zone),
            "",
        )
        .await
        .map(|_| ()),
        "porkbun" => delete_porkbun(store, account, created).await,
        other => Err(format!("unsupported provider {other}")),
    };
    if let Err(err) = &result {
        store.note(&account.id, Some(err.clone()));
    }
    result
}

async fn cloudflare_zone(store: &DnsStore, account: &DnsAccount) -> Result<String, String> {
    let url = format!(
        "https://api.cloudflare.com/client/v4/zones?name={}",
        account.zone
    );
    let value = store
        .call(
            Method::GET,
            &url,
            &[("authorization", format!("Bearer {}", account.token))],
            None,
        )
        .await?;
    value
        .pointer("/result/0/id")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| "Cloudflare did not find that zone for the token".to_string())
}

async fn create_cloudflare(
    store: &DnsStore,
    account: &DnsAccount,
    fqdn: &str,
    value: &str,
) -> Result<CreatedRecord, String> {
    let zone_id = cloudflare_zone(store, account).await?;
    let value_json = store
        .call(
            Method::POST,
            &format!("https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records"),
            &[("authorization", format!("Bearer {}", account.token))],
            Some(json!({ "type": "TXT", "name": fqdn, "content": value, "ttl": 120 })),
        )
        .await?;
    let id = value_json
        .pointer("/result/id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    Ok(CreatedRecord {
        id: format!("{zone_id}|{id}"),
        fqdn: fqdn.to_string(),
    })
}

async fn delete_cloudflare(
    store: &DnsStore,
    account: &DnsAccount,
    created: &CreatedRecord,
) -> Result<(), String> {
    let (zone_id, id) = created.id.split_once('|').unwrap_or((&created.id, ""));
    store
        .call(
            Method::DELETE,
            &format!("https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records/{id}"),
            &[("authorization", format!("Bearer {}", account.token))],
            None,
        )
        .await
        .map(|_| ())
}

async fn create_desec(
    store: &DnsStore,
    account: &DnsAccount,
    fqdn: &str,
    value: &str,
) -> Result<CreatedRecord, String> {
    let sub = record_fqdn(&account.zone, fqdn);
    let url = format!("https://desec.io/api/v1/domains/{}/rrsets/", account.zone);
    let body = json!({
        "subname": sub,
        "type": "TXT",
        "ttl": 300,
        "records": [format!("\"{value}\"")],
    });
    let auth = ("authorization", format!("Token {}", account.token));
    match store
        .call(
            Method::POST,
            &url,
            std::slice::from_ref(&auth),
            Some(body.clone()),
        )
        .await
    {
        Ok(_) => {}
        Err(err) if err.contains("409") || err.contains("already") => {
            let put = format!(
                "https://desec.io/api/v1/domains/{}/rrsets/{}/TXT/",
                account.zone, sub
            );
            store.call(Method::PUT, &put, &[auth], Some(body)).await?;
        }
        Err(err) => return Err(err),
    }
    Ok(CreatedRecord {
        id: sub,
        fqdn: fqdn.to_string(),
    })
}

async fn delete_desec(
    store: &DnsStore,
    account: &DnsAccount,
    created: &CreatedRecord,
) -> Result<(), String> {
    let url = format!(
        "https://desec.io/api/v1/domains/{}/rrsets/{}/TXT/",
        account.zone, created.id
    );
    store
        .call(
            Method::DELETE,
            &url,
            &[("authorization", format!("Token {}", account.token))],
            None,
        )
        .await
        .map(|_| ())
}

fn duck_domain(zone: &str) -> String {
    zone.trim_end_matches(".duckdns.org").to_string()
}

async fn create_duckdns(
    store: &DnsStore,
    account: &DnsAccount,
    _fqdn: &str,
    value: &str,
) -> Result<CreatedRecord, String> {
    let domain = duck_domain(&account.zone);
    let url = format!(
        "https://www.duckdns.org/update?domains={domain}&token={}&txt={value}&verbose=true",
        account.token
    );
    let result = store.call(Method::GET, &url, &[], None).await?;
    let text = result.as_str().unwrap_or_default();
    if text.starts_with("OK") {
        Ok(CreatedRecord {
            id: domain.clone(),
            fqdn: format!("_acme-challenge.{domain}.duckdns.org"),
        })
    } else {
        Err(format!("DuckDNS answered {text}"))
    }
}

async fn create_porkbun(
    store: &DnsStore,
    account: &DnsAccount,
    fqdn: &str,
    value: &str,
) -> Result<CreatedRecord, String> {
    let sub = record_fqdn(&account.zone, fqdn);
    let url = format!(
        "https://api.porkbun.com/api/json/v3/dns/create/{}",
        account.zone
    );
    let payload = json!({
        "apikey": account.token,
        "secretapikey": account.secret,
        "name": sub,
        "type": "TXT",
        "content": value,
        "ttl": "120",
    });
    let result = store.call(Method::POST, &url, &[], Some(payload)).await?;
    if result.get("status").and_then(Value::as_str) != Some("SUCCESS") {
        return Err(format!("Porkbun refused the record: {result}"));
    }
    Ok(CreatedRecord {
        id: sub,
        fqdn: fqdn.to_string(),
    })
}

async fn delete_porkbun(
    store: &DnsStore,
    account: &DnsAccount,
    created: &CreatedRecord,
) -> Result<(), String> {
    let url = format!(
        "https://api.porkbun.com/api/json/v3/dns/deleteByNameType/{}/TXT/{}",
        account.zone, created.id
    );
    store
        .call(
            Method::POST,
            &url,
            &[],
            Some(json!({ "apikey": account.token, "secretapikey": account.secret })),
        )
        .await
        .map(|_| ())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn account(provider: &str) -> DnsAccount {
        DnsAccount {
            id: "a".into(),
            name: "Main".into(),
            provider: provider.into(),
            zone: "example.com".into(),
            token: "secret-token".into(),
            secret: "secret-key".into(),
            last_error: None,
            last_at_ms: 0,
        }
    }

    #[test]
    fn credentials_are_kept_private_and_relative_names_are_computed() {
        let dir = tempfile::tempdir().unwrap();
        let store = DnsStore::load(&dir.path().join("dns.json"));
        let view = store.set(vec![account("cloudflare")]).expect("save");
        let json = serde_json::to_string(&view).unwrap();
        assert!(!json.contains("secret-token"), "{json}");
        assert!(!json.contains("secret-key"), "{json}");
        assert!(view[0].token_set && view[0].secret_set);
        // Sending it back without secrets keeps the stored ones.
        let mut again = account("cloudflare");
        again.token.clear();
        again.secret.clear();
        store.set(vec![again]).expect("again");
        let stored = store.get("a").unwrap();
        assert_eq!(stored.token, "secret-token");
        assert_eq!(
            fs::metadata(dir.path().join("dns.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            record_fqdn("example.com", "_acme-challenge.app.example.com"),
            "_acme-challenge.app"
        );
        assert_eq!(record_fqdn("example.com", "example.com"), "");
        assert!(
            store
                .set(vec![DnsAccount {
                    provider: "nope".into(),
                    ..account("cloudflare")
                }])
                .is_err()
        );
    }
}
