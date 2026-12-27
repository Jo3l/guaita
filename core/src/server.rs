// SPDX-License-Identifier: GPL-3.0-only
//! Core server: administration API (TCP loopback) and data plane (Unix socket).
//!
//! Startup order: load hosts -> render and validate `/data/nginx/nginx.conf` ->
//! listen. The data plane accepts HTTP/1.1 and HTTP/2 with prior knowledge (h2c), because
//! nginx talks to it with `proxy_pass` or `grpc_pass` depending on the host.

use std::collections::HashMap;
use std::convert::Infallible;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, Limited, StreamBody};
use hyper::body::{Bytes, Frame, Incoming};
use hyper::header::{COOKIE, HeaderValue, SET_COOKIE};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde::Serialize;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, UnixListener};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{broadcast, mpsc};
use tokio_stream::wrappers::ReceiverStream;
use tracing::{info, warn};

use crate::auth::{self, Auth, AuthError};
use crate::certs::CertStore;
use crate::flows::{FlowEvent, FlowStore};
use crate::history::History;
use crate::hosts::HostStore;
use crate::mail::Mailer;
use crate::nginx::NginxConfig;
use crate::proxy;
use webauthn_rs::prelude::{PublicKeyCredential, RegisterPublicKeyCredential};

type Resp = Response<BoxBody<Bytes, Infallible>>;

/// Startup configuration; the binary fills it from the environment and tests from code.
#[derive(Debug, Clone)]
pub struct Config {
    pub api_addr: String,
    pub sock_path: PathBuf,
    pub admin_port: u16,
    pub hosts_port: u16,
    pub panel_port: u16,
    /// Pre-built static panel (`nuxt generate`). When set, nginx serves it from disk.
    pub panel_dir: Option<PathBuf>,
    /// State root (`/data`): nginx logs and temp files come from here.
    pub data_dir: PathBuf,
    /// Base URL of the DB-IP Lite downloads (`GUAITA_DBIP_DOWNLOAD`); `None` uses the default.
    pub dbip_base: Option<String>,
    pub hosts_path: PathBuf,
    pub conf_path: PathBuf,
    pub auth_path: PathBuf,
    pub network_path: PathBuf,
    /// Cloudflare Tunnel preferences (UUID, name, credential path and enabled flag).
    pub tunnel_path: PathBuf,
    pub logging_path: PathBuf,
    pub rules_path: PathBuf,
    pub bans_path: PathBuf,
    pub history_dir: PathBuf,
    pub certs_dir: PathBuf,
    /// ACME account and challenge directory.
    pub acme_dir: PathBuf,
    /// ACME directory URL.
    pub acme_directory: String,
    /// Extra trust root for the ACME client (Pebble, custom CA).
    pub acme_ca: Option<PathBuf>,
    pub https_port: u16,
    /// Public base for email links; if `None`, the request `Host` is used.
    pub public_url: Option<String>,
    /// Public (egress) address shown in the diagram (`GUAITA_PUBLIC_IP`). Empty = resolve it.
    pub public_ip: Option<String>,
    /// `cloudflared` binary; the core supervises it when a tunnel is configured.
    pub cloudflared: String,
    pub capture: usize,
    /// Bytes kept from an image response: enough to draw it in the inspector.
    pub capture_image: usize,
    pub max_flows: usize,
    pub max_bytes: usize,
    pub max_decode: usize,
    /// Debug-only identity that bypasses the panel login (`GUAITA_DEV_NO_AUTH`). Always
    /// `None` in release builds, so it can never reach production.
    pub dev_user: Option<String>,
}

impl Config {
    fn api_port(&self) -> u16 {
        self.api_addr
            .rsplit(':')
            .next()
            .and_then(|port| port.parse().ok())
            .unwrap_or(3080)
    }
}

pub struct App {
    started: Instant,
    admin_port: u16,
    /// Public vhost ports: they can be changed at runtime from Networking.
    hosts_port: AtomicU16,
    https_port: AtomicU16,
    /// Initial values from the environment, used when the saved preference is 0.
    default_hosts_port: u16,
    default_https_port: u16,
    /// To check that a public port does not collide with administration.
    api_port: u16,
    panel_port: u16,
    hosts: HostStore,
    nginx: Arc<NginxConfig>,
    flows: Arc<FlowStore>,
    auth: Arc<Auth>,
    /// Passkeys: the relying party for a request, resolved from its origin.
    passkeys: Arc<crate::passkey::Service>,
    history: Arc<History>,
    certs: Arc<CertStore>,
    network: Arc<crate::net::NetworkStore>,
    /// Cloudflare Tunnel: preferences, generated config and the supervised child.
    tunnel: Arc<crate::tunnel::TunnelStore>,
    /// Ban feed: the read-only token other firewalls use to pull the blocked addresses.
    feed: Arc<crate::feed::FeedStore>,
    /// Notifications: where a ban, an expiring certificate or a broken configuration is told.
    notify: Arc<crate::notify::NotifyStore>,
    /// Kernel enforcement (nftables), opt-in and refused when a proxy is in front.
    firewall: Arc<crate::firewall::FirewallStore>,
    /// Cloudflare Lists: the block happens at the edge when the site sits behind Cloudflare.
    cloudflare: Arc<crate::cloudflare::CloudflareStore>,
    /// Community lists coming in, dry run by default.
    lists: Arc<crate::lists::ListsStore>,
    /// Country ranges for the per-host allow/block policy (data, not a bundled database).
    countries: Arc<crate::countries::CountryStore>,
    /// DB-IP Lite country and ASN databases (downloaded into `/data/geoip` automatically).
    geoip: Arc<crate::geoip::GeoIpStore>,
    /// Which logs nginx writes to disk, and the free-space threshold.
    logging: Arc<crate::logging::LogStore>,
    rules: Arc<crate::rules::RuleStore>,
    /// Signs the visitor cookie, the challenge tokens and the pass (`profile.rs`, `challenge.rs`).
    signer: Arc<crate::profile::Signer>,
    access: Arc<crate::access::AccessStore>,
    streams: Arc<crate::streams::StreamStore>,
    /// Last ACME issuance attempt per host, shown in the panel.
    acme_status: Mutex<HashMap<String, AcmeStatus>>,
    acme: Arc<crate::acme::Acme>,
    mail: Arc<Mailer>,
    public_url: Option<String>,
    /// Public (egress) address, resolved in the background and cached.
    public_ip: Arc<crate::publicip::Resolver>,
    /// Whether the registry publishes a tag newer than this build; it only reports.
    update: Arc<crate::update::UpdateCheck>,
    upstream: proxy::Pool,
    balancer: Arc<crate::balance::Balancer>,
    /// Per-minute traffic folded from the nginx traffic log.
    stats: Arc<crate::stats::TrafficStats>,
    /// Muted IPs: a shared list that hides matching traffic from the detailed views.
    muted: Arc<crate::muted::MutedStore>,
    /// Recent lines of nginx's error log, grouped into problems by masked signature.
    errors: Arc<crate::error_logs::ErrorLogStore>,
    /// Global audit trail of panel actions.
    audit: Arc<crate::audit::AuditLog>,
    /// `/data`: where the daily configuration backups are written.
    data_dir: PathBuf,
    /// Active upstream checks (hosts and layer 4 streams).
    probes: Arc<crate::probes::ProbeStore>,
    /// DNS provider accounts for automatic DNS-01 challenges.
    dns: Arc<crate::dns::DnsStore>,
    /// Debug-only administrator used when the login bypass is enabled.
    dev_user: Option<String>,
}

impl App {
    /// Builds the state without touching nginx: the caller runs [`App::apply`] afterwards.
    pub fn create(config: &Config) -> Arc<App> {
        let hosts = HostStore::load(&config.hosts_path);
        let auth = Auth::load(&config.auth_path);
        // Public ports live in /data/network.json; the environment only provides the
        // initial value when the preference is 0 (fresh install or explicit reset).
        let network = crate::net::NetworkStore::load(&config.network_path);
        crate::net::apply_guards(&network.get());
        let tunnel = crate::tunnel::TunnelStore::load(&config.tunnel_path, &config.cloudflared);
        let logging = Arc::new(crate::logging::LogStore::load(&config.logging_path));
        let prefs = network.get();
        let hosts_port = if prefs.hosts_port == 0 {
            config.hosts_port
        } else {
            prefs.hosts_port
        };
        let https_port = if prefs.https_port == 0 {
            config.https_port
        } else {
            prefs.https_port
        };
        let nginx = Arc::new(NginxConfig::new(
            config.conf_path.clone(),
            config.sock_path.clone(),
            config.admin_port,
            config.api_port(),
            config.panel_port,
            config.panel_dir.clone(),
            config.data_dir.clone(),
            hosts_port,
            https_port,
            config.certs_dir.clone(),
            config.acme_dir.clone(),
        ));
        let rules = {
            let store = crate::rules::RuleStore::load(&config.rules_path, &config.bans_path);
            // The traffic history and the ban log are the same kind of data: optional on disk.
            store.set_history(logging.get().history);
            // Hosts that already existed adopt the built-in rules as explicit bindings.
            store.sync_hosts(&hosts.list());
            Arc::new(store)
        };
        let certs = Arc::new(CertStore::new(config.certs_dir.clone()));
        let dns = Arc::new(crate::dns::DnsStore::load(
            &config.data_dir.join("dns.json"),
        ));
        let acme = Arc::new(crate::acme::Acme::new(
            &config.acme_dir,
            config.acme_directory.clone(),
            config.acme_ca.clone(),
            Arc::clone(&certs),
        ));
        acme.attach_dns(Arc::clone(&dns));
        let streams = Arc::new(crate::streams::StreamStore::load(
            &config
                .hosts_path
                .parent()
                .map(|dir| dir.join("streams.json"))
                .unwrap_or_else(|| PathBuf::from("/data/streams.json")),
        ));
        let access = Arc::new(crate::access::AccessStore::load(
            &config
                .hosts_path
                .parent()
                .map(|dir| dir.join("access.json"))
                .unwrap_or_else(|| PathBuf::from("/data/access.json")),
        ));
        let geoip = Arc::new(crate::geoip::GeoIpStore::load(
            &config.data_dir.join("geoip"),
            config.dbip_base.clone(),
        ));
        let stats = Arc::new(crate::stats::TrafficStats::load(
            &config.data_dir.join("stats.json"),
            logging.get().history,
        ));
        stats.attach_geo(Arc::clone(&geoip));
        let muted = Arc::new(crate::muted::MutedStore::load(
            &config.data_dir.join("muted.json"),
        ));
        let errors = Arc::new(crate::error_logs::ErrorLogStore::new());
        let audit = Arc::new(crate::audit::AuditLog::load(
            &config.data_dir.join("audit.jsonl"),
        ));
        let feed = Arc::new(crate::feed::FeedStore::load(
            &config.data_dir.join("feed.json"),
        ));
        let notify = Arc::new(crate::notify::NotifyStore::load(
            &config.data_dir.join("notify.json"),
        ));
        let firewall = Arc::new(crate::firewall::FirewallStore::load(
            &config.data_dir.join("firewall.json"),
            &std::env::var("GUAITA_NFT").unwrap_or_else(|_| "nft".to_string()),
        ));
        let lists = Arc::new(crate::lists::ListsStore::load(
            &config.data_dir.join("lists.json"),
        ));
        // The country table is data the operator loads; the map nginx reads is written from it
        // under `/data/nginx` before every apply.
        let countries = Arc::new(crate::countries::CountryStore::new(
            &config.data_dir.join("geo"),
            &nginx.countries_map_path(),
        ));
        // Without the key a visitor id cannot be verified after a restart: the cookies already
        // handed out simply stop naming anyone, which breaks no request. It is warned, not fatal.
        let signer = match crate::profile::Signer::load_or_create(
            &config.data_dir.join("profile.key"),
        ) {
            Ok(signer) => signer,
            Err(err) => {
                tracing::warn!(error = %err, "profile key unavailable: visitor ids are per-process");
                crate::profile::Signer::ephemeral()
            }
        };
        let cloudflare = Arc::new(crate::cloudflare::CloudflareStore::load(
            &config.data_dir.join("cloudflare.json"),
            &std::env::var("GUAITA_CLOUDFLARE_API")
                .unwrap_or_else(|_| "https://api.cloudflare.com/client/v4".to_string()),
        ));
        Arc::new(App {
            started: Instant::now(),
            admin_port: config.admin_port,
            hosts_port: AtomicU16::new(hosts_port),
            https_port: AtomicU16::new(https_port),
            default_hosts_port: config.hosts_port,
            default_https_port: config.https_port,
            api_port: config.api_port(),
            panel_port: config.panel_port,
            hosts,
            nginx,
            flows: Arc::new(FlowStore::new(
                config.max_flows,
                config.max_bytes,
                config.capture,
                config.capture_image,
                config.max_decode,
            )),
            auth: Arc::new(auth),
            passkeys: Arc::new(crate::passkey::Service::new(config.public_url.as_deref())),
            history: Arc::new(History::new(config.history_dir.clone())),
            certs: Arc::clone(&certs),
            network: Arc::new(network),
            tunnel: Arc::new(tunnel),
            feed,
            notify,
            firewall,
            cloudflare,
            lists,
            data_dir: config.data_dir.clone(),
            probes: Arc::new(crate::probes::ProbeStore::new()),
            dns,
            countries,
            geoip,
            logging,
            rules,
            signer: Arc::new(signer),
            access,
            streams,
            acme_status: Mutex::new(HashMap::new()),
            acme,
            mail: Arc::new(Mailer::from_env()),
            public_url: config.public_url.clone(),
            public_ip: Arc::new(crate::publicip::Resolver::new(config.public_ip.clone())),
            update: Arc::new(crate::update::UpdateCheck::new()),
            upstream: proxy::Pool::new(),
            balancer: crate::balance::Balancer::new(),
            stats,
            muted,
            errors,
            audit,
            dev_user: config.dev_user.clone(),
        })
    }

    pub fn hosts(&self) -> &HostStore {
        &self.hosts
    }

    pub fn flows(&self) -> &FlowStore {
        &self.flows
    }

    pub fn auth(&self) -> &Auth {
        &self.auth
    }

    pub fn rules(&self) -> &crate::rules::RuleStore {
        &self.rules
    }

    pub fn logging(&self) -> &crate::logging::LogStore {
        &self.logging
    }

    /// nginx's traffic log feeds two things: the traffic history and the rules that work without
    /// inspection (plus the status rules of every host). One tailer for both.
    pub fn watch_traffic_log(self: &Arc<Self>, log: PathBuf) {
        let app = Arc::clone(self);
        Arc::clone(&self.stats).spawn_tailer(
            log,
            Some(Arc::new(move |sample: &crate::stats::Sample<'_>| {
                rules_from_log(&app, sample);
            })),
        );
    }

    /// Current public ports (HTTP, HTTPS).
    pub fn public_ports(&self) -> (u16, u16) {
        (
            self.hosts_port.load(Ordering::Relaxed),
            self.https_port.load(Ordering::Relaxed),
        )
    }

    /// Changes the public ports in memory; the caller re-applies and persists.
    pub fn set_public_ports(&self, hosts_port: u16, https_port: u16) {
        self.hosts_port.store(hosts_port, Ordering::Relaxed);
        self.https_port.store(https_port, Ordering::Relaxed);
        self.nginx.set_public_ports(hosts_port, https_port);
    }

    /// Logging preferences plus free space on the partition that holds the logs.
    fn storage_snapshot(&self) -> Value {
        let prefs = self.logging.get();
        let disk = crate::logging::disk_usage(&self.nginx.log_dir(), &prefs);
        let history_bytes = self.stats.disk_bytes() + self.rules.history_bytes();
        json!({
            "prefs": prefs,
            "disk": disk,
            "history": { "enabled": prefs.history, "bytes": history_bytes },
            "backups": crate::backup::summary(&self.data_dir),
        })
    }

    /// Mirrors one ban into the kernel when the firewall sink is on. Never blocks the request.
    fn kernel_ban(&self, ban: &crate::rules::Ban) {
        if !self.firewall.enabled() {
            return;
        }
        let firewall = Arc::clone(&self.firewall);
        let ip = ban.ip.clone();
        let ttl = ban.until_ms.saturating_sub(crate::feed::now_ms()) / 1000;
        tokio::task::spawn_blocking(move || {
            if let Err(err) = firewall.ban(&ip, ttl as i64) {
                tracing::warn!(ip = %ip, error = %err, "the kernel set did not take the ban");
            }
        });
    }

    fn kernel_unban(&self, ip: &str) {
        if !self.firewall.enabled() {
            return;
        }
        let firewall = Arc::clone(&self.firewall);
        let ip = ip.to_string();
        tokio::task::spawn_blocking(move || {
            if let Err(err) = firewall.unban(&ip) {
                tracing::warn!(ip = %ip, error = %err, "the kernel set did not drop the ban");
            }
        });
    }

    /// Hosts currently published through Cloudflare: enabled, not the wildcard default.
    fn tunnel_ingress(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .hosts
            .list()
            .into_iter()
            .filter(|host| host.enabled && host.tunnel && !host.is_default_host())
            .map(|host| host.hostname)
            .filter(|name| !name.trim().is_empty() && name != "_")
            .collect();
        names.sort();
        names.dedup();
        names
    }

    /// Writes the cloudflared ingress configuration and restarts the child when it changed.
    fn sync_tunnel_process(&self) -> Result<(), String> {
        let (hosts_port, _) = self.public_ports();
        let changed = self
            .tunnel
            .sync_config(&self.tunnel_ingress(), hosts_port)?;
        if changed {
            self.tunnel.restart();
        } else {
            self.tunnel.sync();
        }
        Ok(())
    }

    /// Applies a saved host to cloudflared: ingress config, process restart and DNS CNAME.
    async fn activate_tunnel_host(
        &self,
        saved: &crate::hosts::Host,
        previous: Option<&crate::hosts::Host>,
    ) -> Result<(), String> {
        let needs_dns = saved.tunnel
            && !saved.is_default_host()
            && previous
                .map(|host| !host.tunnel || !host.hostname.eq_ignore_ascii_case(&saved.hostname))
                .unwrap_or(true);
        self.sync_tunnel_process()?;
        if needs_dns {
            self.tunnel.ready_for_hosts()?;
            self.tunnel.route_dns(&saved.hostname).await?;
        }
        Ok(())
    }

    /// Re-applies the configuration with the current host state. The nginx binary is synchronous:
    /// it runs outside the runtime.
    pub async fn apply(&self) -> Value {
        let hosts = self.hosts.list();
        // Keep cloudflared's ingress in step with the hosts and the public HTTP port.
        let (hosts_port, _) = self.public_ports();
        match self.tunnel.sync_config(&self.tunnel_ingress(), hosts_port) {
            Ok(true) => self.tunnel.restart(),
            Ok(false) => {}
            Err(err) => warn!(error = %err, "could not write the cloudflared configuration"),
        }
        let nginx = self.nginx.clone();
        let access = Arc::clone(&self.access);
        let streams = self.streams.enabled();
        let logging = self.logging.get();
        let tunnel = Arc::clone(&self.tunnel);
        let countries = Arc::clone(&self.countries);
        nginx.set_guards(crate::net::render_guards(&self.network.get()));
        // Only the countries some host asks for go into the map: the render includes it, and a
        // table with every delegation in the world would be megabytes nginx re-reads on reload.
        let wanted: std::collections::BTreeSet<String> = hosts
            .iter()
            .filter(|host| host.enabled)
            .flat_map(|host| {
                host.countries
                    .iter()
                    .flat_map(|policy| policy.list.iter().cloned())
            })
            .chain(streams.iter().flat_map(|stream| {
                stream
                    .countries
                    .iter()
                    .flat_map(|policy| policy.list.iter().cloned())
            }))
            .collect();
        let result = tokio::task::spawn_blocking(move || {
            // The map has to exist before `nginx -t` reads the include.
            countries
                .write_map(&wanted)
                .map_err(|error| format!("country map: {error}"))?;
            // The `htpasswd` files must exist before `nginx -t`.
            access.sync(&hosts, &nginx.access_dir())?;
            let tunnel = tunnel.get();
            nginx.apply_with(&hosts, Some(&access), &streams, &logging, &tunnel)
        })
        .await
        .unwrap_or_else(|err| Err(err.to_string()));
        match result {
            Ok(state) => {
                // `-t` approved the file; only the running master can say whether it took it. The
                // check runs in the background so a save is never held waiting for the verdict.
                let nginx = Arc::clone(&self.nginx);
                tokio::spawn(async move { nginx.confirm_reload().await });
                json!({ "ok": true, "nginx": state })
            }
            Err(error) => json!({ "ok": false, "error": error, "nginx": self.nginx.status() }),
        }
    }
}

/// Last ACME issuance or renewal attempt for a host.
#[derive(Debug, Clone, Serialize)]
pub struct AcmeStatus {
    pub ok: bool,
    pub message: String,
    pub at_ms: u64,
}

fn epoch_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default()
}

impl App {
    /// What the panel shows about the last ACME attempt (if any).
    pub fn acme_status(&self, host_id: &str) -> Option<AcmeStatus> {
        self.acme_status.lock().unwrap().get(host_id).cloned()
    }

    /// Ports nginx already uses: no layer 4 proxy may repeat them.
    fn reserved_ports(&self) -> Vec<u16> {
        let (hosts_port, https_port) = self.public_ports();
        vec![
            self.admin_port,
            self.api_port,
            self.panel_port,
            hosts_port,
            https_port,
        ]
    }

    /// Removes a deleted user or list from the hosts that used it.
    fn forget_access(&self, id: &str, is_list: bool) {
        for host in self.hosts.list() {
            let mut host = host;
            let list = if is_list {
                &mut host.access_lists
            } else {
                &mut host.access_users
            };
            if !list.iter().any(|item| item == id) {
                continue;
            }
            list.retain(|item| item != id);
            let _ = self.hosts.upsert(host);
        }
    }

    fn note_acme(&self, host_id: &str, result: Result<&str, &str>) {
        let (ok, message) = match result {
            Ok(message) => (true, message),
            Err(message) => (false, message),
        };
        self.acme_status.lock().unwrap().insert(
            host_id.to_string(),
            AcmeStatus {
                ok,
                message: message.to_string(),
                at_ms: epoch_ms(),
            },
        );
    }
}

/// JSON field that may be a list of strings or absent.
fn string_list(value: &Value) -> Vec<String> {
    value
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn json_response(status: StatusCode, value: Value) -> Resp {
    let body = serde_json::to_vec(&value).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .header("cache-control", "no-store")
        .body(Full::new(Bytes::from(body)).boxed())
        .expect("JSON response")
}

/// A header as a string, whatever the case it was sent with.
fn header_str(headers: &hyper::HeaderMap, name: &str) -> Option<String> {
    headers.get(name)?.to_str().ok().map(str::to_string)
}

/// The feed's own body: the content type the format declares, plus the validators a polling client
/// uses (`ETag`, and the count for a quick glance at a shell).
fn feed_response(
    status: StatusCode,
    format: crate::feed::Format,
    etag: &str,
    count: usize,
    body: String,
) -> Resp {
    Response::builder()
        .status(status)
        .header("content-type", format.content_type())
        .header("cache-control", "no-store")
        .header("etag", etag)
        .header("x-guaita-bans", count.to_string())
        .body(Full::new(Bytes::from(body)).boxed())
        .expect("feed response")
}

/// Plain text from the API (Prometheus metrics): same body type as the JSON arms.
fn text_response(status: StatusCode, body: &str) -> Resp {
    Response::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8")
        .header("cache-control", "no-store")
        .body(Full::new(Bytes::from(body.to_string())).boxed())
        .expect("text response")
}

/// SSE with live flows and a ping every 15 s so nginx and the browser do not cut it.
fn sse_response(mut rx: broadcast::Receiver<FlowEvent>) -> Resp {
    let (tx, out) = mpsc::channel::<Result<Frame<Bytes>, Infallible>>(32);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(15));
        loop {
            tokio::select! {
                event = rx.recv() => match event {
                    Ok(event) => {
                        let Ok(data) = serde_json::to_string(&event) else {
                            continue;
                        };
                        let payload = format!("event: {}\ndata: {data}\n\n", event.kind);
                        if tx.send(Ok(Frame::data(Bytes::from(payload)))).await.is_err() {
                            break;
                        }
                    }
                    // The panel fell behind: it catches up without dropping the connection.
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                },
                _ = tick.tick() => {
                    if tx.send(Ok(Frame::data(Bytes::from_static(b": ping\n\n")))).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/event-stream")
        .header("cache-control", "no-store")
        .header("x-accel-buffering", "no")
        .body(BoxBody::new(StreamBody::new(ReceiverStream::new(out))))
        .unwrap_or_else(|_| {
            json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": "could not open the stream" }),
            )
        })
}

fn query_param(query: &str, key: &str) -> Option<String> {
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == key).then(|| v.to_string())
    })
}

async fn body_json(req: Request<Incoming>) -> Result<Value, String> {
    let bytes = req
        .into_body()
        .collect()
        .await
        .map_err(|e| e.to_string())?
        .to_bytes();
    serde_json::from_slice(&bytes).map_err(|e| format!("invalid JSON: {e}"))
}

/// The relying party for this request, or the response that explains why there is none:
/// passkeys need a hostname, never an IP.
fn relying_party(
    req: &Request<Incoming>,
    app: &App,
) -> Result<Arc<webauthn_rs::prelude::Webauthn>, String> {
    let host = req
        .headers()
        .get(hyper::header::HOST)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    let proto = req
        .headers()
        .get("x-forwarded-proto")
        .and_then(|value| value.to_str().ok());
    app.passkeys.for_request(host, proto)
}

/// Nothing to offer a passkey ceremony: the panel shows this verbatim.
fn passkey_refused(err: String) -> Resp {
    json_response(
        StatusCode::BAD_REQUEST,
        json!({ "error": err, "passkeys": false }),
    )
}

/// Checks a presented visitor cookie against the client that presented it. Returns the id when
/// the cookie is valid for this client, and the id of a copied cookie (issued to another address
/// or browser) so the caller can log it and record the flow.
fn verified_visitor(
    app: &App,
    value: Option<&str>,
    binding: &str,
) -> (Option<String>, Option<String>) {
    match value.map(|value| app.signer.check(value, binding)) {
        Some(crate::profile::Check::Valid(id)) => (Some(id), None),
        Some(crate::profile::Check::Copied(id)) => (None, Some(id)),
        _ => (None, None),
    }
}

fn cookie_value<'a>(headers: &'a hyper::HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value)
}

fn session_cookie(token: &str, secure: bool) -> String {
    // `Secure` only when the request came over TLS: the admin port is plain HTTP on purpose
    // and a Secure cookie would never come back there, so the login would look broken.
    format!(
        "{}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}{}",
        auth::SESSION_COOKIE,
        auth::SESSION_TTL_SECS,
        if secure { "; Secure" } else { "" }
    )
}

fn clear_cookie(secure: bool) -> String {
    // Same attributes as the cookie it deletes: a `Secure` cookie can only be removed over
    // TLS, so the delete must carry the flag too.
    format!(
        "{}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0{}",
        auth::SESSION_COOKIE,
        if secure { "; Secure" } else { "" }
    )
}

/// The remembered browser: thirty days, and it only replaces the verification code.
fn device_cookie(token: &str, secure: bool) -> String {
    format!(
        "{}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}{}",
        auth::DEVICE_COOKIE,
        auth::DEVICE_TTL_SECS,
        if secure { "; Secure" } else { "" }
    )
}

fn with_cookie(mut resp: Resp, cookie: String) -> Resp {
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(SET_COOKIE, value);
    }
    resp
}

/// Two `Set-Cookie` lines in one response (the session and the remembered browser): `insert`
/// would replace the first one.
fn with_cookies(mut resp: Resp, cookies: &[String]) -> Resp {
    for cookie in cookies {
        if let Ok(value) = HeaderValue::from_str(cookie) {
            resp.headers_mut().append(SET_COOKIE, value);
        }
    }
    resp
}

/// Requests the ACME certificate in the background when the host has it flagged and there is
/// no CA-issued one yet. Saving does not wait for Let's Encrypt: if the challenge fails, the log
/// and the self-signed cert remain, and the next renewal pass retries it.
fn schedule_acme(app: &Arc<App>, host: &crate::hosts::Host) {
    if !host.acme || !host.enabled || host.is_default {
        return;
    }
    // Manual DNS-01 starts from the certificate tab: there is nobody to create the TXT record
    // in the background, so a save must not start an order that would sit there.
    if host.acme_challenge == crate::hosts::AcmeChallenge::Dns && host.dns_account.trim().is_empty()
    {
        return;
    }
    // An already issued CA certificate is not thrown away: it is only renewed on expiry.
    if app
        .certs
        .info(&host.id)
        .is_some_and(|info| !info.self_signed)
    {
        return;
    }
    let app = Arc::clone(app);
    let host = host.clone();
    tokio::spawn(async move {
        match app.acme.issue(&host, None).await {
            Ok(detalle) => {
                tracing::info!(host = %host.id, %detalle, "ACME certificate issued");
                app.note_acme(&host.id, Ok(&detalle));
                let payload = app.apply().await;
                if let Some(err) = payload.get("error").and_then(|value| value.as_str()) {
                    tracing::warn!(host = %host.id, %err, "could not apply after ACME");
                }
            }
            Err(err) => {
                tracing::warn!(host = %host.id, error = %err, "ACME failed");
                app.note_acme(&host.id, Err(&err));
            }
        }
    });
}

/// If the host wants TLS and has no certificate, generates a self-signed one.
fn ensure_certificate(app: &App, host: &crate::hosts::Host) -> Result<(), String> {
    if !host.tls {
        return Ok(());
    }
    app.certs.ensure_self_signed(host).map(|_| ())
}

/// TCP reachability check for the host form: accepts the same upstream shapes the host does
/// (http, https, unix:) and answers `{ ok, ms }` or `{ ok: false, error }` without turning a
/// refused connection into a 500.
async fn test_upstream(raw: &str) -> Result<Value, String> {
    let url = raw.trim();
    if url.is_empty() {
        return Err("a target is required".into());
    }
    let timeout = std::time::Duration::from_secs(4);
    let started = std::time::Instant::now();
    let outcome: Result<(), String> = if let Some(path) = url.strip_prefix("unix:") {
        if path.trim().is_empty() {
            return Err("the unix: target has no path".into());
        }
        let socket = path.trim().to_string();
        match tokio::time::timeout(timeout, tokio::net::UnixStream::connect(socket)).await {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(err)) => Err(err.to_string()),
            Err(_) => Err("timed out".into()),
        }
    } else {
        let (scheme, rest) = if let Some(rest) = url.strip_prefix("https://") {
            ("https", rest)
        } else if let Some(rest) = url.strip_prefix("http://") {
            ("http", rest)
        } else {
            return Err("the target must start with http://, https:// or unix:".into());
        };
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("").trim();
        if authority.is_empty() || authority.contains('@') {
            return Err("the target has no valid host".into());
        }
        let default_port = if scheme == "https" { 443 } else { 80 };
        let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
            let Some((v6, tail)) = stripped.split_once(']') else {
                return Err("the IPv6 target is malformed".into());
            };
            let port = tail
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or(default_port);
            (v6.to_string(), port)
        } else if let Some((host, port)) = authority.rsplit_once(':') {
            (
                host.to_string(),
                port.parse::<u16>().map_err(|_| "invalid port")?,
            )
        } else {
            (authority.to_string(), default_port)
        };
        if port == 0 {
            return Err("invalid port".into());
        }
        let connect = async move {
            let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
                .await
                .map_err(|err| err.to_string())?
                .collect();
            if addrs.is_empty() {
                return Err("the name did not resolve".to_string());
            }
            let mut last = String::new();
            for addr in addrs {
                match tokio::net::TcpStream::connect(addr).await {
                    Ok(_) => return Ok(()),
                    Err(err) => last = err.to_string(),
                }
            }
            Err(last)
        };
        match tokio::time::timeout(timeout, connect).await {
            Ok(result) => result,
            Err(_) => Err("timed out".into()),
        }
    };
    let ms = started.elapsed().as_millis() as u64;
    Ok(match outcome {
        Ok(()) => json!({ "ok": true, "ms": ms }),
        Err(err) => json!({ "ok": false, "error": err }),
    })
}

fn auth_error(err: AuthError) -> Resp {
    match err {
        // 428, not 401: the password was right and the account is only missing the code. A 401
        // is logged as a failed sign-in, so the login-failure rule (401/403/429) counted every
        // legitimate two-factor login as a brute-force attempt.
        AuthError::TotpRequired => json_response(
            StatusCode::PRECONDITION_REQUIRED,
            json!({
                "error": "verification code required",
                "totp_required": true,
            }),
        ),
        AuthError::RateLimited(secs) => {
            let mut resp = json_response(
                StatusCode::TOO_MANY_REQUESTS,
                json!({
                    "error": format!("too many attempts; try again in {secs} s"),
                    "retry_after": secs,
                }),
            );
            if let Ok(value) = HeaderValue::from_str(&secs.to_string()) {
                resp.headers_mut().insert("retry-after", value);
            }
            resp
        }
        AuthError::Unauthorized(msg) => {
            json_response(StatusCode::UNAUTHORIZED, json!({ "error": msg }))
        }
        AuthError::Forbidden(msg) => json_response(StatusCode::FORBIDDEN, json!({ "error": msg })),
        AuthError::BadRequest(msg) => {
            json_response(StatusCode::BAD_REQUEST, json!({ "error": msg }))
        }
        AuthError::Internal(msg) => {
            json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": msg }))
        }
    }
}

/// `nginx` or an absolute path without spaces: the preflight executes the binary.
fn safe_binary(binary: &str) -> bool {
    binary == "nginx"
        || (binary.starts_with('/')
            && binary.len() <= 200
            && !binary.chars().any(|c| c.is_whitespace() || c.is_control()))
}

/// Paths that do not require a session: health and the auth flow itself.
fn is_public(path: &str) -> bool {
    matches!(
        path,
        "/api/health"
            | "/api/metrics"
            | "/api/auth/status"
            | "/api/auth/login"
            | "/api/auth/setup"
            | "/api/auth/logout"
            | "/api/auth/recover"
            | "/api/auth/reset"
            | "/api/bans/feed"
            | "/api/auth/passkey/login/start"
            | "/api/auth/passkey/login/finish"
    )
}

async fn handle(req: Request<Incoming>, app: Arc<App>) -> Result<Resp, Infallible> {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    let session_token = cookie_value(req.headers(), auth::SESSION_COOKIE);
    // Development only: with `GUAITA_DEV_NO_AUTH=1` every request acts as this administrator.
    let dev_user = app.dev_user.as_deref();
    let author = dev_user
        .map(str::to_string)
        .or_else(|| session_token.and_then(|token| app.auth.session_email(token)));
    // nginx appends the real peer to X-Forwarded-For; also used by the audit trail.
    let client_ip = client_ip_from(req.headers());
    // The session cookie gets `Secure` only when the panel was reached over TLS.
    let secure_cookie = req
        .headers()
        .get("x-forwarded-proto")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.eq_ignore_ascii_case("https"));

    if path.starts_with("/api/")
        && !is_public(&path)
        && dev_user.is_none()
        && !app
            .auth
            .valid(cookie_value(req.headers(), auth::SESSION_COOKIE).unwrap_or(""))
    {
        return Ok(json_response(
            StatusCode::UNAUTHORIZED,
            json!({ "error": "not authenticated", "login": true }),
        ));
    }

    // Roles, from most to least power:
    // - `admin`: everything, including accounts and the tokens other systems authenticate with.
    // - `operator`: runs the server — hosts, streams, rules, bans, the kernel and the edge sinks —
    //   but cannot create accounts or hand out a feed/notification token.
    // - `viewer`: reads everything except accounts.
    let role = if dev_user.is_some() {
        Some("admin".to_string())
    } else {
        session_token.and_then(|token| app.auth.session_role(token))
    };
    if path.starts_with("/api/") && !is_public(&path) {
        let is_admin = role.as_deref() == Some("admin");
        let can_write = is_admin || role.as_deref() == Some("operator");
        let mutating = method == Method::POST
            || method == Method::PUT
            || method == Method::PATCH
            || method == Method::DELETE;
        // Accounts are an administrator's business even to read.
        if path.starts_with("/api/users") && !is_admin {
            return Ok(json_response(
                StatusCode::FORBIDDEN,
                json!({ "error": "only an administrator can manage accounts" }),
            ));
        }
        // The generated script carries the token itself: reading it is as sensitive as minting one.
        if path == "/api/feed/script" && !is_admin {
            return Ok(json_response(
                StatusCode::FORBIDDEN,
                json!({ "error": "only an administrator can download the feed script" }),
            ));
        }
        // A token is a credential: reading its state is fine, minting or revoking it is not.
        // Downloading the country table is a fetch the server makes on request: it can reach
        // internal addresses, so it is an administrator's decision.
        const ADMIN_WRITES: [&str; 7] = [
            "/api/feed",
            "/api/notify",
            "/api/cloudflare",
            "/api/lists",
            "/api/dns",
            "/api/system/countries",
            "/api/system/geoip",
        ];
        if mutating && ADMIN_WRITES.iter().any(|area| path.starts_with(area)) && !is_admin {
            return Ok(json_response(
                StatusCode::FORBIDDEN,
                json!({ "error": "only an administrator can change this" }),
            ));
        }
        // Every account manages its own second factor and its trusted devices; the rest
        // depends on the role.
        let self_service = path.starts_with("/api/auth/totp/")
            || path.starts_with("/api/auth/passkey/")
            || path.starts_with("/api/auth/devices");
        if mutating && !can_write && !self_service {
            return Ok(json_response(
                StatusCode::FORBIDDEN,
                json!({ "error": "this account is read-only" }),
            ));
        }
    }

    let resp = match (&method, path.as_str()) {
        (&Method::GET, "/api/auth/status") => {
            if let Some(user) = dev_user {
                json_response(
                    StatusCode::OK,
                    json!({
                        "authenticated": true,
                        "setup_required": false,
                        "totp_enabled": false,
                        "totp_hint": false,
                        "email": user,
                        "role": "admin",
                        "dev": true,
                        "device_trusted": false,
                    }),
                )
            } else {
                let token = cookie_value(req.headers(), auth::SESSION_COOKIE);
                let device = cookie_value(req.headers(), auth::DEVICE_COOKIE);
                json_response(StatusCode::OK, json!(app.auth.status(token, device)))
            }
        }
        (&Method::POST, "/api/auth/setup") => {
            let ip = client_ip_from(req.headers());
            match body_json(req).await {
                Ok(value) => {
                    let email = value["email"].as_str().unwrap_or_default();
                    let password = value["password"].as_str().unwrap_or_default();
                    let with_totp = value["totp"].as_bool().unwrap_or(false);
                    match app.auth.setup(&ip, email, password, with_totp) {
                        Ok((session, enrollment)) => {
                            app.audit.record(
                                Some(email),
                                "setup",
                                email,
                                "first administrator created",
                                &ip,
                            );
                            let mut payload = json!({ "ok": true });
                            if let Some(enrollment) = enrollment {
                                payload["totp"] = json!(enrollment);
                            }
                            with_cookie(
                                json_response(StatusCode::OK, payload),
                                session_cookie(&session, secure_cookie),
                            )
                        }
                        Err(err) => auth_error(err),
                    }
                }
                Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
            }
        }
        (&Method::POST, "/api/auth/login") => {
            let ip = client_ip_from(req.headers());
            let device = cookie_value(req.headers(), auth::DEVICE_COOKIE).map(str::to_string);
            match body_json(req).await {
                Ok(value) => {
                    let email = value["email"].as_str().unwrap_or_default();
                    let password = value["password"].as_str().unwrap_or_default();
                    let code = value["code"].as_str();
                    // The form offers "remember this browser" only where a code is typed.
                    let remember = value["remember"]
                        .as_bool()
                        .unwrap_or(false)
                        .then(|| value["device_name"].as_str().unwrap_or_default());
                    let request = auth::LoginRequest {
                        ip: &ip,
                        email,
                        password,
                        code,
                        device: device.as_deref(),
                        remember,
                    };
                    match app.auth.login(&request) {
                        Ok(outcome) => {
                            // A remembered browser is not a failure to report: it is the same
                            // sign-in with the code replaced by possession.
                            let (action, detail) = if outcome.trusted {
                                (
                                    "login.trusted_device",
                                    "signed in from a remembered browser",
                                )
                            } else {
                                ("login", "signed in")
                            };
                            app.audit.record(Some(email), action, email, detail, &ip);
                            let mut cookies = vec![session_cookie(&outcome.session, secure_cookie)];
                            if let Some(token) = &outcome.device {
                                app.audit.record(
                                    Some(email),
                                    "device.remembered",
                                    email,
                                    "remembered this browser for 30 days",
                                    &ip,
                                );
                                cookies.push(device_cookie(token, secure_cookie));
                            }
                            with_cookies(
                                json_response(
                                    StatusCode::OK,
                                    json!({
                                        "ok": true,
                                        "device_trusted": outcome.trusted,
                                    }),
                                ),
                                &cookies,
                            )
                        }
                        // The challenge is not a failed sign-in: the password already passed
                        // and only the code is missing.
                        Err(err @ AuthError::TotpRequired) => {
                            app.audit.record(
                                Some(email),
                                "login.challenge",
                                email,
                                "verification code requested",
                                &ip,
                            );
                            auth_error(err)
                        }
                        Err(err) => {
                            app.audit.record(
                                Some(email),
                                "login.failed",
                                email,
                                "bad credentials or code",
                                &ip,
                            );
                            auth_error(err)
                        }
                    }
                }
                Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
            }
        }
        (&Method::POST, "/api/auth/totp/start") => {
            let Some(email) = author.as_deref() else {
                return Ok(json_response(
                    StatusCode::UNAUTHORIZED,
                    json!({ "error": "not authenticated" }),
                ));
            };
            match app.auth.begin_totp(email) {
                Ok(totp) => json_response(StatusCode::OK, json!({ "totp": totp })),
                Err(err) => auth_error(err),
            }
        }
        (&Method::POST, "/api/auth/totp/confirm") => {
            let Some(email) = author.as_deref() else {
                return Ok(json_response(
                    StatusCode::UNAUTHORIZED,
                    json!({ "error": "not authenticated" }),
                ));
            };
            let ip = client_ip_from(req.headers());
            match body_json(req).await {
                Ok(value) => {
                    let code = value["code"].as_str().unwrap_or_default();
                    match app.auth.confirm_totp(email, code) {
                        Ok(()) => {
                            app.audit.record(
                                Some(email),
                                "totp.enabled",
                                email,
                                "enabled two-factor authentication",
                                &ip,
                            );
                            json_response(
                                StatusCode::OK,
                                json!({ "ok": true, "totp_enabled": true }),
                            )
                        }
                        Err(err) => auth_error(err),
                    }
                }
                Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
            }
        }
        (&Method::POST, "/api/auth/totp/disable") => {
            let Some(email) = author.as_deref() else {
                return Ok(json_response(
                    StatusCode::UNAUTHORIZED,
                    json!({ "error": "not authenticated" }),
                ));
            };
            let ip = client_ip_from(req.headers());
            match body_json(req).await {
                Ok(value) => {
                    let password = value["password"].as_str().unwrap_or_default();
                    let code = value["code"].as_str();
                    match app.auth.disable_totp(email, password, code) {
                        Ok(()) => {
                            app.audit.record(
                                Some(email),
                                "totp.disabled",
                                email,
                                "disabled two-factor authentication",
                                &ip,
                            );
                            json_response(
                                StatusCode::OK,
                                json!({ "ok": true, "totp_enabled": false }),
                            )
                        }
                        Err(err) => auth_error(err),
                    }
                }
                Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
            }
        }
        (&Method::GET, "/api/auth/passkeys") => {
            let list = app
                .auth
                .passkeys(cookie_value(req.headers(), auth::SESSION_COOKIE).unwrap_or(""));
            json_response(StatusCode::OK, json!({ "passkeys": list }))
        }
        (&Method::POST, "/api/auth/passkey/register/start") => {
            if app.dev_user.is_some() {
                return Ok(json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": "passkeys need a real account: the development login bypass has none" }),
                ));
            }
            let webauthn = match relying_party(&req, &app) {
                Ok(webauthn) => webauthn,
                Err(err) => return Ok(passkey_refused(err)),
            };
            let token = cookie_value(req.headers(), auth::SESSION_COOKIE)
                .unwrap_or_default()
                .to_string();
            match app.auth.begin_passkey_registration(&webauthn, &token) {
                Ok((flow, options)) => {
                    json_response(StatusCode::OK, json!({ "flow": flow, "options": options }))
                }
                Err(err) => auth_error(err),
            }
        }
        (&Method::POST, "/api/auth/passkey/register/finish") => {
            let webauthn = match relying_party(&req, &app) {
                Ok(webauthn) => webauthn,
                Err(err) => return Ok(passkey_refused(err)),
            };
            let token = cookie_value(req.headers(), auth::SESSION_COOKIE)
                .unwrap_or_default()
                .to_string();
            let ip = client_ip_from(req.headers());
            match body_json(req).await {
                Ok(value) => {
                    let flow = value["flow"].as_str().unwrap_or_default();
                    let name = value["name"].as_str().unwrap_or_default();
                    let credential = match serde_json::from_value::<RegisterPublicKeyCredential>(
                        value["credential"].clone(),
                    ) {
                        Ok(credential) => credential,
                        Err(err) => {
                            return Ok(json_response(
                                StatusCode::BAD_REQUEST,
                                json!({ "error": format!("invalid credential: {err}") }),
                            ));
                        }
                    };
                    match app.auth.finish_passkey_registration(
                        &webauthn,
                        &token,
                        flow,
                        name,
                        &credential,
                    ) {
                        Ok(()) => {
                            app.audit.record(
                                author.as_deref(),
                                "passkey.added",
                                author.as_deref().unwrap_or("-"),
                                "registered a passkey",
                                &ip,
                            );
                            json_response(StatusCode::OK, json!({ "ok": true }))
                        }
                        Err(err) => auth_error(err),
                    }
                }
                Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
            }
        }
        (&Method::POST, "/api/auth/passkey/remove") => {
            let token = cookie_value(req.headers(), auth::SESSION_COOKIE)
                .unwrap_or_default()
                .to_string();
            let ip = client_ip_from(req.headers());
            match body_json(req).await {
                Ok(value) => {
                    let id = value["id"].as_str().unwrap_or_default();
                    match app.auth.remove_passkey(&token, id) {
                        Ok(()) => {
                            app.audit.record(
                                author.as_deref(),
                                "passkey.removed",
                                author.as_deref().unwrap_or("-"),
                                "removed a passkey",
                                &ip,
                            );
                            json_response(StatusCode::OK, json!({ "ok": true }))
                        }
                        Err(err) => auth_error(err),
                    }
                }
                Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
            }
        }
        (&Method::GET, "/api/auth/devices") => {
            let token = cookie_value(req.headers(), auth::SESSION_COOKIE).unwrap_or_default();
            let device = cookie_value(req.headers(), auth::DEVICE_COOKIE);
            json_response(
                StatusCode::OK,
                json!({ "devices": app.auth.devices(token, device) }),
            )
        }
        (&Method::POST, "/api/auth/devices/revoke") => {
            let token = cookie_value(req.headers(), auth::SESSION_COOKIE)
                .unwrap_or_default()
                .to_string();
            let ip = client_ip_from(req.headers());
            match body_json(req).await {
                Ok(value) => {
                    let id = value["id"].as_str().unwrap_or_default();
                    match app.auth.revoke_device(&token, id) {
                        Ok(()) => {
                            app.audit.record(
                                author.as_deref(),
                                "device.revoked",
                                author.as_deref().unwrap_or("-"),
                                "revoked a remembered browser",
                                &ip,
                            );
                            json_response(StatusCode::OK, json!({ "ok": true }))
                        }
                        Err(err) => auth_error(err),
                    }
                }
                Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
            }
        }
        (&Method::POST, "/api/auth/passkey/login/start") => {
            let webauthn = match relying_party(&req, &app) {
                Ok(webauthn) => webauthn,
                Err(err) => return Ok(passkey_refused(err)),
            };
            let ip = client_ip_from(req.headers());
            match body_json(req).await {
                Ok(value) => {
                    let email = value["email"].as_str().unwrap_or_default();
                    match app.auth.begin_passkey_login(&webauthn, &ip, email) {
                        Ok((flow, options)) => json_response(
                            StatusCode::OK,
                            json!({ "flow": flow, "options": options }),
                        ),
                        Err(err) => {
                            app.audit.record(
                                Some(email),
                                "login.failed",
                                email,
                                "passkey sign-in did not start",
                                &ip,
                            );
                            auth_error(err)
                        }
                    }
                }
                Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
            }
        }
        (&Method::POST, "/api/auth/passkey/login/finish") => {
            let webauthn = match relying_party(&req, &app) {
                Ok(webauthn) => webauthn,
                Err(err) => return Ok(passkey_refused(err)),
            };
            let ip = client_ip_from(req.headers());
            match body_json(req).await {
                Ok(value) => {
                    let flow = value["flow"].as_str().unwrap_or_default();
                    let credential = match serde_json::from_value::<PublicKeyCredential>(
                        value["credential"].clone(),
                    ) {
                        Ok(credential) => credential,
                        Err(err) => {
                            return Ok(json_response(
                                StatusCode::BAD_REQUEST,
                                json!({ "error": format!("invalid credential: {err}") }),
                            ));
                        }
                    };
                    match app
                        .auth
                        .finish_passkey_login(&webauthn, &ip, flow, &credential)
                    {
                        Ok(session) => {
                            let email = app.auth.session_email(&session).unwrap_or_default();
                            app.audit.record(
                                Some(email.as_str()),
                                "login.passkey",
                                &email,
                                "signed in with a passkey",
                                &ip,
                            );
                            with_cookie(
                                json_response(StatusCode::OK, json!({ "ok": true })),
                                session_cookie(&session, secure_cookie),
                            )
                        }
                        Err(err) => {
                            app.audit.record(
                                None,
                                "login.failed",
                                "-",
                                "passkey sign-in rejected",
                                &ip,
                            );
                            auth_error(err)
                        }
                    }
                }
                Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
            }
        }
        (&Method::POST, "/api/auth/logout") => {
            if let Some(token) = cookie_value(req.headers(), auth::SESSION_COOKIE) {
                app.auth.logout(token);
            }
            app.audit.record(
                author.as_deref(),
                "logout",
                author.as_deref().unwrap_or("-"),
                "signed out",
                &client_ip,
            );
            with_cookie(
                json_response(StatusCode::OK, json!({ "ok": true })),
                clear_cookie(secure_cookie),
            )
        }
        (&Method::POST, "/api/auth/recover") => {
            let ip = client_ip_from(req.headers());
            let host = req
                .headers()
                .get(hyper::header::HOST)
                .and_then(|value| value.to_str().ok())
                .unwrap_or("localhost")
                .to_string();
            match body_json(req).await {
                Ok(value) => {
                    let email = value["email"].as_str().unwrap_or_default();
                    match app.auth.request_reset(&ip, email) {
                        Ok(Some(token)) => {
                            let base = match &app.public_url {
                                Some(url) => url.trim_end_matches('/').to_string(),
                                None => format!("http://{host}"),
                            };
                            let link = format!("{base}/admin/?reset={token}");
                            let mailer = app.mail.clone();
                            let to = email.trim().to_lowercase();
                            let link_for_mail = link.clone();
                            let sent = if mailer.configured() {
                                tokio::task::spawn_blocking(move || {
                                    mailer.send_reset(&to, &link_for_mail)
                                })
                                .await
                                .unwrap_or_else(|err| Err(err.to_string()))
                            } else {
                                Err("SMTP not configured".to_string())
                            };
                            match sent {
                                Ok(()) => {
                                    info!("recovery link sent by email");
                                }
                                Err(err) => {
                                    warn!(
                                        error = %err,
                                        link = %link,
                                        "no email: use this recovery link"
                                    );
                                }
                            }
                        }
                        Ok(None) => {
                            // Whether the email has an account is not revealed.
                            info!("recovery request for an email with no account");
                        }
                        Err(err) => return Ok(auth_error(err)),
                    }
                    json_response(
                        StatusCode::OK,
                        json!({
                            "ok": true,
                            "message": "if the email has an account, a link will arrive",
                        }),
                    )
                }
                Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
            }
        }
        (&Method::POST, "/api/auth/reset") => match body_json(req).await {
            Ok(value) => {
                let token = value["token"].as_str().unwrap_or_default();
                let password = value["password"].as_str().unwrap_or_default();
                match app.auth.reset_password(token, password) {
                    Ok(()) => json_response(StatusCode::OK, json!({ "ok": true })),
                    Err(err) => auth_error(err),
                }
            }
            Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
        },
        (&Method::GET, "/api/health") => json_response(
            StatusCode::OK,
            json!({
                "status": "ok",
                "name": "guaita",
                "version": env!("CARGO_PKG_VERSION"),
                "uptime_s": app.started.elapsed().as_secs(),
                "license": "GPL-3.0-only",
                "hosts": app.hosts.list().len(),
                "hosts_port": app.public_ports().0,
                "https_port": app.public_ports().1,
                "capture_bytes": app.flows.capture_limit(),
                "capture_image_bytes": app.flows.image_capture_limit(),
                "decode_bytes": app.flows.decode_limit(),
            }),
        ),
        (&Method::GET, "/api/system/network") => json_response(StatusCode::OK, {
            let (hosts_port, https_port) = app.public_ports();
            let mut value = serde_json::to_value(crate::net::snapshot(
                app.admin_port,
                hosts_port,
                https_port,
                &app.network.get(),
                app.public_ip.get(),
            ))
            .unwrap_or_default();
            if let Some((ip, requests)) = app.stats.hidden_traffic() {
                value["hidden_traffic"] = json!({ "ip": ip, "requests": requests });
            }
            value
        }),
        (&Method::GET, "/api/system/interfaces") => json_response(
            StatusCode::OK,
            serde_json::to_value({
                let (hosts_port, https_port) = app.public_ports();
                crate::net::snapshot(
                    app.admin_port,
                    hosts_port,
                    https_port,
                    &app.network.get(),
                    app.public_ip.get(),
                )
                .interfaces
            })
            .unwrap_or_default(),
        ),
        (&Method::GET, "/api/system/countries") => json_response(StatusCode::OK, {
            let mut status = serde_json::to_value(app.countries.status()).unwrap_or_default();
            // A code the table does not carry matches nothing: with `allow` that is a wall, and
            // the panel has to be able to say which one is empty.
            let mut in_use: Vec<String> = app
                .hosts
                .list()
                .iter()
                .filter(|host| host.enabled)
                .flat_map(|host| {
                    host.countries
                        .iter()
                        .filter(|policy| policy.active())
                        .flat_map(|policy| policy.list.iter().cloned())
                })
                .collect();
            in_use.sort();
            in_use.dedup();
            let missing: Vec<String> = in_use
                .iter()
                .filter(|code| app.countries.ranges_for(code) == 0)
                .cloned()
                .collect();
            if let Some(object) = status.as_object_mut() {
                object.insert("in_use".into(), json!(in_use));
                object.insert("missing".into(), json!(missing));
            }
            status
        }),
        (&Method::POST, "/api/system/countries") => match body_json(req).await {
            Ok(value) => match app
                .countries
                .update(value["url"].as_str().unwrap_or(""))
                .await
            {
                Ok(status) => {
                    // The map the render includes has to be rewritten before `nginx -t`.
                    let applied = app.apply().await;
                    if applied["ok"] == json!(false) {
                        json_response(
                            StatusCode::BAD_REQUEST,
                            json!({ "error": applied["error"], "countries": status }),
                        )
                    } else {
                        json_response(StatusCode::OK, json!(status))
                    }
                }
                Err(error) => json_response(StatusCode::BAD_REQUEST, json!({ "error": error })),
            },
            Err(error) => json_response(StatusCode::BAD_REQUEST, json!({ "error": error })),
        },
        (&Method::GET, "/api/system/geoip") => {
            json_response(StatusCode::OK, json!({ "geoip": app.geoip.view() }))
        }
        (&Method::POST, "/api/system/geoip/update") => {
            app.geoip.spawn_update();
            app.audit.record(
                author.as_deref(),
                "geoip.update",
                "dbip",
                "requested a database download",
                &client_ip,
            );
            json_response(StatusCode::OK, json!({ "geoip": app.geoip.view() }))
        }
        (&Method::GET, "/api/system/geoip/lookup") => {
            let ip = query_text(&query, "ip").unwrap_or_default();
            match app.geoip.lookup(&ip) {
                Some(geo) => json_response(StatusCode::OK, json!({ "geo": geo })),
                None => json_response(
                    StatusCode::NOT_FOUND,
                    json!({ "error": "no location for that address" }),
                ),
            }
        }
        (&Method::PUT, "/api/system/network") => match body_json(req).await {
            Ok(value) => {
                let current = app.network.get();
                let previous_prefs = current.clone();
                let list = |key: &str, fallback: Vec<String>| {
                    value
                        .get(key)
                        .and_then(|v| v.as_array())
                        .map(|items| {
                            items
                                .iter()
                                .filter_map(|item| item.as_str().map(str::to_string))
                                .collect()
                        })
                        .unwrap_or(fallback)
                };
                // 0 = fall back to the environment default; anything else is a real port.
                let port = |key: &str, fallback: u16| -> Result<u16, String> {
                    let label = if key == "hosts_port" {
                        "the HTTP port"
                    } else {
                        "the HTTPS port"
                    };
                    match value.get(key) {
                        None | Some(Value::Null) => Ok(fallback),
                        Some(raw) => raw
                            .as_u64()
                            .filter(|n| *n <= 65535)
                            .map(|n| n as u16)
                            .ok_or_else(|| {
                                format!(
                                    "{label} must be 0 (use the environment) or a port between 1 and 65535"
                                )
                            }),
                    }
                };
                let hosts_port = match port("hosts_port", current.hosts_port) {
                    Ok(port) => port,
                    Err(err) => {
                        return Ok(json_response(
                            StatusCode::BAD_REQUEST,
                            json!({ "error": err }),
                        ));
                    }
                };
                let https_port = match port("https_port", current.https_port) {
                    Ok(port) => port,
                    Err(err) => {
                        return Ok(json_response(
                            StatusCode::BAD_REQUEST,
                            json!({ "error": err }),
                        ));
                    }
                };
                let prefs = crate::net::NetworkPrefs {
                    disabled: list("disabled", current.disabled),
                    tailscale: list("tailscale", current.tailscale),
                    hosts_port,
                    https_port,
                    never_block: list("never_block", current.never_block.clone()),
                    trusted_proxies: list("trusted_proxies", current.trusted_proxies.clone()),
                    hidden_addresses: list("hidden_addresses", current.hidden_addresses.clone()),
                    gateway_as_lan: value
                        .get("gateway_as_lan")
                        .and_then(Value::as_bool)
                        .unwrap_or(current.gateway_as_lan),
                };
                let guards_changed = prefs.never_block != previous_prefs.never_block
                    || prefs.trusted_proxies != previous_prefs.trusted_proxies
                    || prefs.hidden_addresses != previous_prefs.hidden_addresses
                    || prefs.gateway_as_lan != previous_prefs.gateway_as_lan;
                let invalid: Vec<&str> = prefs
                    .tailscale
                    .iter()
                    .filter(|ip| ip.parse::<std::net::IpAddr>().is_err())
                    .map(String::as_str)
                    .collect();
                if !invalid.is_empty() {
                    return Ok(json_response(
                        StatusCode::BAD_REQUEST,
                        json!({ "error": format!("invalid IP: {}", invalid.join(", ")) }),
                    ));
                }

                let effective_http = if prefs.hosts_port == 0 {
                    app.default_hosts_port
                } else {
                    prefs.hosts_port
                };
                let effective_https = if prefs.https_port == 0 {
                    app.default_https_port
                } else {
                    prefs.https_port
                };
                let previous = app.public_ports();
                let changed = (effective_http, effective_https) != previous;
                // If the request does not touch the ports, saving other preferences must not
                // fail because of an environment default of 0 (tests, odd installs).
                let touches_ports =
                    value.get("hosts_port").is_some() || value.get("https_port").is_some();
                let port_error = if !touches_ports && !changed {
                    None
                } else if effective_http == 0 || effective_https == 0 {
                    Some("public ports must be between 1 and 65535".to_string())
                } else if effective_http == effective_https {
                    Some("HTTP and HTTPS cannot listen on the same port".to_string())
                } else if [app.admin_port, app.api_port, app.panel_port]
                    .iter()
                    .any(|port| *port != 0 && (*port == effective_http || *port == effective_https))
                {
                    Some(
                        "that port is already used by administration (panel or API); pick another"
                            .to_string(),
                    )
                } else {
                    None
                };
                if let Some(err) = port_error {
                    return Ok(json_response(
                        StatusCode::BAD_REQUEST,
                        json!({ "error": err }),
                    ));
                }

                // Apply before persisting: if nginx rejects the ports, it goes back to the
                // previous ones and the preference is not saved.
                if changed {
                    app.set_public_ports(effective_http, effective_https);
                    let applied = app.apply().await;
                    let reload_error = applied.get("ok").and_then(Value::as_bool) != Some(true)
                        || applied
                            .pointer("/nginx/last_error")
                            .map(|value| !value.is_null())
                            .unwrap_or(false);
                    if reload_error {
                        app.set_public_ports(previous.0, previous.1);
                        let _ = app.apply().await;
                        let detail = applied
                            .pointer("/nginx/last_error")
                            .filter(|value| !value.is_null())
                            .cloned()
                            .or_else(|| applied.get("error").cloned())
                            .unwrap_or_else(|| json!("nginx did not accept the new ports"));
                        return Ok(json_response(
                            StatusCode::CONFLICT,
                            json!({ "error": format!("could not apply the ports: {detail}") }),
                        ));
                    }
                }

                match app.network.set(prefs) {
                    Ok(saved) => {
                        if guards_changed {
                            let applied = app.apply().await;
                            let reload_error = applied.get("ok").and_then(Value::as_bool)
                                != Some(true)
                                || applied
                                    .pointer("/nginx/last_error")
                                    .map(|value| !value.is_null())
                                    .unwrap_or(false);
                            if reload_error {
                                let _ = app.network.set(previous_prefs);
                                let _ = app.apply().await;
                                let detail = applied
                                    .pointer("/nginx/last_error")
                                    .filter(|value| !value.is_null())
                                    .cloned()
                                    .or_else(|| applied.get("error").cloned())
                                    .unwrap_or_else(|| json!("nginx rejected the network rules"));
                                return Ok(json_response(
                                    StatusCode::CONFLICT,
                                    json!({ "error": format!("could not apply the network rules: {detail}") }),
                                ));
                            }
                        }
                        let (hosts_port, https_port) = app.public_ports();
                        json_response(
                            StatusCode::OK,
                            serde_json::to_value(crate::net::snapshot(
                                app.admin_port,
                                hosts_port,
                                https_port,
                                &saved,
                                app.public_ip.get(),
                            ))
                            .unwrap_or_default(),
                        )
                    }
                    Err(err) => {
                        if changed {
                            app.set_public_ports(previous.0, previous.1);
                            let _ = app.apply().await;
                        }
                        json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": err }))
                    }
                }
            }
            Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
        },
        // ---- storage: which logs go to disk, and how much room is left ---------------------
        (&Method::GET, "/api/system/update") => json_response(
            StatusCode::OK,
            serde_json::to_value(app.update.status().await).unwrap_or_default(),
        ),
        (&Method::GET, "/api/system/storage") => {
            json_response(StatusCode::OK, app.storage_snapshot())
        }
        (&Method::PUT, "/api/system/storage") => match body_json(req).await {
            Ok(value) => {
                let current = app.logging.get();
                let flag = |key: &str, fallback: bool| {
                    value.get(key).and_then(Value::as_bool).unwrap_or(fallback)
                };
                let alert_percent = match value.get("alert_percent") {
                    None | Some(Value::Null) => current.alert_percent,
                    Some(raw) => match raw.as_u64() {
                        Some(number) if (50..=95).contains(&number) => number as u8,
                        _ => {
                            return Ok(json_response(
                                StatusCode::BAD_REQUEST,
                                json!({ "error": "alert_percent must be between 50 and 95" }),
                            ));
                        }
                    },
                };
                let prefs = crate::logging::LogPrefs {
                    access: flag("access", current.access),
                    traffic: flag("traffic", current.traffic),
                    stream: flag("stream", current.stream),
                    error: flag("error", current.error),
                    alert_percent,
                    history: flag("history", current.history),
                }
                .normalize();
                if prefs == current {
                    return Ok(json_response(StatusCode::OK, app.storage_snapshot()));
                }

                // Same pipeline as the rest: save, re-render, validate; revert if nginx rejects it.
                if let Err(err) = app.logging.set(prefs.clone()) {
                    return Ok(json_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        json!({ "error": err }),
                    ));
                }
                let applied = app.apply().await;
                let reload_error = applied.get("ok").and_then(Value::as_bool) != Some(true)
                    || applied
                        .pointer("/nginx/last_error")
                        .map(|value| !value.is_null())
                        .unwrap_or(false);
                if reload_error {
                    let _ = app.logging.set(current);
                    let _ = app.apply().await;
                    let detail = applied
                        .pointer("/nginx/last_error")
                        .filter(|value| !value.is_null())
                        .cloned()
                        .or_else(|| applied.get("error").cloned())
                        .unwrap_or_else(|| json!("nginx did not accept the new logging settings"));
                    return Ok(json_response(
                        StatusCode::CONFLICT,
                        json!({ "error": format!("could not apply the logging settings: {detail}") }),
                    ));
                }

                let detail = format!(
                    "access={} traffic={} stream={} error={} alert={}% history={}",
                    prefs.access,
                    prefs.traffic,
                    prefs.stream,
                    prefs.error,
                    prefs.alert_percent,
                    prefs.history
                );
                // The history files answer to the same switch: off means stop writing and
                // remove what is there, because the point is the disk.
                app.stats.set_persist(prefs.history);
                app.rules.set_history(prefs.history);
                app.audit.record(
                    author.as_deref(),
                    "storage.save",
                    "logging",
                    &detail,
                    &client_ip,
                );
                json_response(StatusCode::OK, app.storage_snapshot())
            }
            Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
        },
        // ---- Cloudflare Tunnel: local login, credentials, supervision and real_ip ------------
        (&Method::GET, "/api/system/tunnel") => json_response(
            StatusCode::OK,
            serde_json::to_value(app.tunnel.status()).unwrap_or_default(),
        ),
        // Step 1: `cloudflared tunnel login` prints a URL; the panel polls for completion.
        (&Method::POST, "/api/system/tunnel/login") => {
            match Arc::clone(&app.tunnel).start_login().await {
                Ok(status) => {
                    app.audit.record(
                        author.as_deref(),
                        "tunnel.login",
                        "tunnel",
                        "Cloudflare login started",
                        &client_ip,
                    );
                    json_response(StatusCode::OK, json!({ "ok": true, "tunnel": status }))
                }
                Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
            }
        }
        // Step 2: `cloudflared tunnel create <name>` writes <UUID>.json next to cert.pem.
        (&Method::POST, "/api/system/tunnel/create") => match body_json(req).await {
            Ok(value) => {
                let name = value
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or(crate::tunnel::DEFAULT_TUNNEL_NAME);
                match app.tunnel.create_tunnel(name).await {
                    Ok(_) => {
                        // The ingress config and the `real_ip` block follow the new tunnel.
                        let applied = app.apply().await;
                        app.tunnel.sync();
                        let detail = format!(
                            "created tunnel {} ({})",
                            app.tunnel.get().tunnel_name,
                            app.tunnel.get().tunnel_id
                        );
                        app.audit.record(
                            author.as_deref(),
                            "tunnel.create",
                            "tunnel",
                            &detail,
                            &client_ip,
                        );
                        json_response(
                            StatusCode::OK,
                            json!({
                                "ok": true,
                                "tunnel": app.tunnel.status(),
                                "nginx": applied.get("nginx").cloned().unwrap_or(Value::Null),
                            }),
                        )
                    }
                    Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
                }
            }
            Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
        },
        // Stop/resume is the `enabled` preference; this is the nudge for a child that died with
        // something retrying cannot fix (a network that came back, credentials fixed out of band).
        (&Method::POST, "/api/system/tunnel/restart") => {
            app.tunnel.restart();
            app.audit.record(
                author.as_deref(),
                "tunnel.restart",
                "tunnel",
                "cloudflared restarted",
                &client_ip,
            );
            json_response(
                StatusCode::OK,
                json!({ "ok": true, "tunnel": app.tunnel.status() }),
            )
        }
        (&Method::POST, "/api/system/tunnel/forget") => match app.tunnel.forget_tunnel() {
            Ok(_) => {
                let _ = app.apply().await;
                app.tunnel.sync();
                app.audit.record(
                    author.as_deref(),
                    "tunnel.forget",
                    "tunnel",
                    "tunnel configuration forgotten",
                    &client_ip,
                );
                json_response(
                    StatusCode::OK,
                    json!({ "ok": true, "tunnel": app.tunnel.status() }),
                )
            }
            Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
        },
        (&Method::PUT, "/api/system/tunnel") => match body_json(req).await {
            Ok(value) => {
                let current = app.tunnel.get();
                let enabled = value
                    .get("enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(current.enabled);
                let source = match value.get("source") {
                    None | Some(Value::Null) => current.source.clone(),
                    Some(Value::String(raw)) => raw.clone(),
                    Some(_) => {
                        return Ok(json_response(
                            StatusCode::BAD_REQUEST,
                            json!({ "error": "source must be a string" }),
                        ));
                    }
                };
                let prefs = crate::tunnel::TunnelPrefs {
                    enabled,
                    source,
                    ..current.clone()
                };
                let saved = match app.tunnel.set(prefs) {
                    Ok(saved) => saved,
                    Err(err) => {
                        return Ok(json_response(
                            StatusCode::BAD_REQUEST,
                            json!({ "error": err }),
                        ));
                    }
                };
                if saved == current {
                    app.tunnel.sync();
                    return Ok(json_response(
                        StatusCode::OK,
                        json!({ "ok": true, "tunnel": app.tunnel.status() }),
                    ));
                }

                // `real_ip` lives in the `http{}` block: same pipeline as everything else.
                let applied = app.apply().await;
                let reload_error = applied.get("ok").and_then(Value::as_bool) != Some(true)
                    || applied
                        .pointer("/nginx/last_error")
                        .map(|value| !value.is_null())
                        .unwrap_or(false);
                if reload_error {
                    let _ = app.tunnel.set(current.clone());
                    let _ = app.apply().await;
                    app.tunnel.sync();
                    let detail = applied
                        .pointer("/nginx/last_error")
                        .filter(|value| !value.is_null())
                        .cloned()
                        .or_else(|| applied.get("error").cloned())
                        .unwrap_or_else(|| json!("nginx did not accept the tunnel settings"));
                    return Ok(json_response(
                        StatusCode::CONFLICT,
                        json!({ "error": format!("could not apply the tunnel settings: {detail}") }),
                    ));
                }
                app.tunnel.sync();
                let detail = format!(
                    "enabled={} source={} tunnel={}",
                    saved.enabled, saved.source, saved.tunnel_id
                );
                app.audit.record(
                    author.as_deref(),
                    "tunnel.save",
                    "tunnel",
                    &detail,
                    &client_ip,
                );
                json_response(
                    StatusCode::OK,
                    json!({ "ok": true, "tunnel": app.tunnel.status() }),
                )
            }
            Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
        },
        // ---- layer 4 proxies (TCP/UDP) ------------------------------------------------------
        (&Method::GET, "/api/streams") => {
            let streams = app.streams.list();
            let enriched: Vec<Value> = streams
                .into_iter()
                .map(|stream| {
                    let mut value = json!(stream);
                    if let Some(object) = value.as_object_mut() {
                        object.insert(
                            "probe".to_string(),
                            json!(app.probes.get("stream", &stream.id)),
                        );
                    }
                    value
                })
                .collect();
            json_response(
                StatusCode::OK,
                json!({ "streams": enriched, "count": enriched.len() }),
            )
        }
        (&Method::POST, "/api/streams") => match body_json(req).await {
            Ok(value) => match serde_json::from_value::<crate::streams::StreamProxy>(value) {
                Ok(item) => {
                    let reserved = app.reserved_ports();
                    match app.streams.upsert(item, &reserved) {
                        Ok(saved) => {
                            let mut payload = app.apply().await;
                            payload["stream"] = json!(saved);
                            json_response(StatusCode::CREATED, payload)
                        }
                        Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
                    }
                }
                Err(err) => json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": format!("invalid proxy: {err}") }),
                ),
            },
            Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
        },
        (&Method::PATCH, p) if p.starts_with("/api/streams/") => {
            let id = p.trim_start_matches("/api/streams/").to_string();
            let Some(current) = app.streams.get(&id) else {
                return Ok(json_response(
                    StatusCode::NOT_FOUND,
                    json!({ "error": "proxy not found" }),
                ));
            };
            match body_json(req).await {
                Ok(value) => {
                    let mut merged = serde_json::to_value(&current).unwrap_or_default();
                    if let (Some(target), Some(patch)) = (merged.as_object_mut(), value.as_object())
                    {
                        for (key, item) in patch {
                            target.insert(key.clone(), item.clone());
                        }
                    }
                    match serde_json::from_value::<crate::streams::StreamProxy>(merged) {
                        Ok(item) => {
                            let reserved = app.reserved_ports();
                            match app.streams.upsert(item, &reserved) {
                                Ok(saved) => {
                                    let mut payload = app.apply().await;
                                    payload["stream"] = json!(saved);
                                    json_response(StatusCode::OK, payload)
                                }
                                Err(err) => {
                                    json_response(StatusCode::BAD_REQUEST, json!({ "error": err }))
                                }
                            }
                        }
                        Err(err) => json_response(
                            StatusCode::BAD_REQUEST,
                            json!({ "error": format!("invalid changes: {err}") }),
                        ),
                    }
                }
                Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
            }
        }
        (&Method::DELETE, p) if p.starts_with("/api/streams/") => {
            let id = p.trim_start_matches("/api/streams/");
            match app.streams.delete(id) {
                Ok(true) => json_response(StatusCode::OK, app.apply().await),
                Ok(false) => {
                    json_response(StatusCode::NOT_FOUND, json!({ "error": "proxy not found" }))
                }
                Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
            }
        }
        // ---- access lists (basic auth and IPs) ---------------------------------------------
        (&Method::GET, "/api/access") => json_response(
            StatusCode::OK,
            json!({ "users": app.access.users(), "lists": app.access.lists() }),
        ),
        (&Method::POST, "/api/access/users") => match body_json(req).await {
            Ok(value) => {
                let user = crate::access::AccessUser {
                    id: String::new(),
                    name: value["name"].as_str().unwrap_or_default().to_string(),
                    hash: String::new(),
                    created_at_ms: 0,
                };
                let password = value["password"].as_str().filter(|text| !text.is_empty());
                match app.access.upsert_user(user, password) {
                    Ok(user) => {
                        let mut payload = app.apply().await;
                        payload["user"] = json!(user);
                        json_response(StatusCode::CREATED, payload)
                    }
                    Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
                }
            }
            Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
        },
        (&Method::PATCH, p) if p.starts_with("/api/access/users/") => {
            let id = p.trim_start_matches("/api/access/users/").to_string();
            let Some(current) = app.access.users().into_iter().find(|user| user.id == id) else {
                return Ok(json_response(
                    StatusCode::NOT_FOUND,
                    json!({ "error": "user not found" }),
                ));
            };
            match body_json(req).await {
                Ok(value) => {
                    let user = crate::access::AccessUser {
                        id: current.id.clone(),
                        name: value["name"]
                            .as_str()
                            .map(str::to_string)
                            .unwrap_or_else(|| current.name.clone()),
                        hash: current.hash.clone(),
                        created_at_ms: current.created_at_ms,
                    };
                    let password = value["password"].as_str().filter(|text| !text.is_empty());
                    match app.access.upsert_user(user, password) {
                        Ok(user) => {
                            let mut payload = app.apply().await;
                            payload["user"] = json!(user);
                            json_response(StatusCode::OK, payload)
                        }
                        Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
                    }
                }
                Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
            }
        }
        (&Method::DELETE, p) if p.starts_with("/api/access/users/") => {
            let id = p.trim_start_matches("/api/access/users/");
            match app.access.delete_user(id) {
                Ok(true) => {
                    app.forget_access(id, false);
                    json_response(StatusCode::OK, app.apply().await)
                }
                Ok(false) => {
                    json_response(StatusCode::NOT_FOUND, json!({ "error": "user not found" }))
                }
                Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
            }
        }
        (&Method::POST, "/api/access/lists") => match body_json(req).await {
            Ok(value) => {
                let list = crate::access::AccessList {
                    id: String::new(),
                    name: value["name"].as_str().unwrap_or_default().to_string(),
                    users: string_list(&value["users"]),
                    allow: string_list(&value["allow"]),
                    deny: string_list(&value["deny"]),
                };
                match app.access.upsert_list(list) {
                    Ok(list) => {
                        let mut payload = app.apply().await;
                        payload["list"] = json!(list);
                        json_response(StatusCode::CREATED, payload)
                    }
                    Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
                }
            }
            Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
        },
        (&Method::PATCH, p) if p.starts_with("/api/access/lists/") => {
            let id = p.trim_start_matches("/api/access/lists/").to_string();
            let Some(current) = app.access.lists().into_iter().find(|list| list.id == id) else {
                return Ok(json_response(
                    StatusCode::NOT_FOUND,
                    json!({ "error": "list not found" }),
                ));
            };
            match body_json(req).await {
                Ok(value) => {
                    let list = crate::access::AccessList {
                        id: current.id.clone(),
                        name: value["name"]
                            .as_str()
                            .map(str::to_string)
                            .unwrap_or_else(|| current.name.clone()),
                        users: if value.get("users").is_some() {
                            string_list(&value["users"])
                        } else {
                            current.users.clone()
                        },
                        allow: if value.get("allow").is_some() {
                            string_list(&value["allow"])
                        } else {
                            current.allow.clone()
                        },
                        deny: if value.get("deny").is_some() {
                            string_list(&value["deny"])
                        } else {
                            current.deny.clone()
                        },
                    };
                    match app.access.upsert_list(list) {
                        Ok(list) => {
                            let mut payload = app.apply().await;
                            payload["list"] = json!(list);
                            json_response(StatusCode::OK, payload)
                        }
                        Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
                    }
                }
                Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
            }
        }
        (&Method::DELETE, p) if p.starts_with("/api/access/lists/") => {
            let id = p.trim_start_matches("/api/access/lists/");
            match app.access.delete_list(id) {
                Ok(true) => {
                    app.forget_access(id, true);
                    json_response(StatusCode::OK, app.apply().await)
                }
                Ok(false) => {
                    json_response(StatusCode::NOT_FOUND, json!({ "error": "list not found" }))
                }
                Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
            }
        }
        (&Method::GET, "/api/nginx/status") => {
            let mut status = serde_json::to_value(app.nginx.status()).unwrap_or_default();
            // Edge ports: the panel uses them to link each host to its public URL.
            if let Some(fields) = status.as_object_mut() {
                let (hosts_port, https_port) = app.public_ports();
                fields.insert("hosts_port".into(), json!(hosts_port));
                fields.insert("https_port".into(), json!(https_port));
            }
            json_response(StatusCode::OK, status)
        }
        (&Method::GET, "/api/metrics") => {
            let hosts = app.hosts.list();
            let enabled = hosts.iter().filter(|host| host.enabled).count();
            let disabled = hosts.len().saturating_sub(enabled);
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_secs())
                .unwrap_or(0);
            let (mut valid, mut expiring, mut expired, mut missing) = (0, 0, 0, 0);
            for host in hosts
                .iter()
                .filter(|host| host.tls && !host.is_default_host())
            {
                match app.certs.info(&host.id) {
                    None => missing += 1,
                    Some(info) => {
                        let days = info.not_after.saturating_sub(now) / 86_400;
                        if info.not_after < now {
                            expired += 1;
                        } else if days <= 30 {
                            expiring += 1;
                        } else {
                            valid += 1;
                        }
                    }
                }
            }
            let nginx = app.nginx.status();
            let body = format!(
                concat!(
                    "# HELP guaita_up 1 while the core answers\n",
                    "# TYPE guaita_up gauge\n",
                    "guaita_up 1\n",
                    "# HELP guaita_uptime_seconds Seconds since the core started\n",
                    "# TYPE guaita_uptime_seconds counter\n",
                    "guaita_uptime_seconds {}\n",
                    "# TYPE guaita_hosts gauge\n",
                    "guaita_hosts{{state=\"enabled\"}} {}\n",
                    "guaita_hosts{{state=\"disabled\"}} {}\n",
                    "# TYPE guaita_bans_active gauge\n",
                    "guaita_bans_active {}\n",
                    "# TYPE guaita_certificates gauge\n",
                    "guaita_certificates{{state=\"valid\"}} {}\n",
                    "guaita_certificates{{state=\"expiring\"}} {}\n",
                    "guaita_certificates{{state=\"expired\"}} {}\n",
                    "guaita_certificates{{state=\"missing\"}} {}\n",
                    "# TYPE guaita_nginx_up gauge\n",
                    "guaita_nginx_up {}\n",
                    "# TYPE guaita_nginx_generation counter\n",
                    "guaita_nginx_generation {}\n",
                    "# TYPE guaita_nginx_server_blocks gauge\n",
                    "guaita_nginx_server_blocks {}\n"
                ),
                app.started.elapsed().as_secs(),
                enabled,
                disabled,
                app.rules.bans().len(),
                valid,
                expiring,
                expired,
                missing,
                if nginx.running { 1 } else { 0 },
                nginx.generation,
                nginx.server_blocks
            );
            text_response(StatusCode::OK, &body)
        }
        (&Method::GET, "/api/users") => json_response(
            StatusCode::OK,
            json!({ "users": app.auth.users(author.as_deref()) }),
        ),
        (&Method::POST, "/api/users") => match body_json(req).await {
            Ok(value) => {
                let email = value["email"].as_str().unwrap_or_default();
                let password = value["password"].as_str().unwrap_or_default();
                let role = value["role"].as_str().unwrap_or("viewer");
                match app.auth.add_user(email, password, role) {
                    Ok(()) => json_response(
                        StatusCode::OK,
                        json!({ "ok": true, "users": app.auth.users(author.as_deref()) }),
                    ),
                    Err(err) => auth_error(err),
                }
            }
            Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
        },
        (&Method::PATCH, p) if p.starts_with("/api/users/") => {
            let email = decode_component(p.trim_start_matches("/api/users/"));
            match body_json(req).await {
                Ok(value) => {
                    let role = value["role"].as_str();
                    let disabled = value["disabled"].as_bool();
                    let password = value["password"].as_str();
                    match app.auth.update_user(&email, role, disabled, password) {
                        Ok(()) => json_response(
                            StatusCode::OK,
                            json!({ "ok": true, "users": app.auth.users(author.as_deref()) }),
                        ),
                        Err(err) => auth_error(err),
                    }
                }
                Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
            }
        }
        (&Method::DELETE, p) if p.starts_with("/api/users/") => {
            let email = decode_component(p.trim_start_matches("/api/users/"));
            match app
                .auth
                .delete_user(&email, author.as_deref().unwrap_or_default())
            {
                Ok(()) => json_response(
                    StatusCode::OK,
                    json!({ "ok": true, "users": app.auth.users(author.as_deref()) }),
                ),
                Err(err) => auth_error(err),
            }
        }
        (&Method::GET, "/api/logs") => {
            let file = query_arg(&query, "file").unwrap_or("access");
            let name = match file {
                "access" => "nginx-access.log",
                "error" => "nginx-error.log",
                "stream" => "stream-access.log",
                _ => {
                    return Ok(json_response(
                        StatusCode::BAD_REQUEST,
                        json!({ "error": "file must be access, error or stream" }),
                    ));
                }
            };
            let lines = query_arg(&query, "lines")
                .and_then(|value| value.parse::<usize>().ok())
                .unwrap_or(200)
                .clamp(1, 1000);
            // A host's own view: the vhost is the first field of the access log and the
            // `host: "<name>"` tail of an error line. A line that names no host (a reload failure,
            // a config error) belongs to no host and only shows up in the global view.
            let host = query_arg(&query, "host").filter(|value| !value.is_empty());
            let path = app.nginx.log_dir().join(name);
            let enabled = app.logging.get().enabled(file);
            let (text, truncated) = read_tail(&path, 512 * 1024);
            let mut all: Vec<&str> = text.lines().collect();
            if let Some(host) = host {
                all.retain(|line| line_names_host(file, line, host));
            }
            let total = all.len();
            if all.len() > lines {
                all = all.split_off(total - lines);
            }
            json_response(
                StatusCode::OK,
                json!({
                    "file": file,
                    "path": path.display().to_string(),
                    "host": host,
                    "enabled": enabled,
                    "lines": all,
                    "total": total,
                    "truncated": truncated,
                }),
            )
        }
        (&Method::GET, "/api/stats/history") => {
            let hours = query_arg(&query, "hours")
                .and_then(|value| value.parse::<i64>().ok())
                .unwrap_or(24);
            json_response(StatusCode::OK, json!(app.stats.history(hours)))
        }
        // Monitoring: the same series with latency and the live top talkers. `host` narrows
        // every panel to one vhost; without it the series covers all of them.
        (&Method::GET, "/api/stats/monitor") => {
            let hours = query_arg(&query, "hours")
                .and_then(|value| value.parse::<i64>().ok())
                .unwrap_or(1);
            let host = query_arg(&query, "host").filter(|value| !value.is_empty());
            json_response(
                StatusCode::OK,
                json!(app.stats.monitor_with(hours, host, Some(&app.muted))),
            )
        }
        // Access Logs: the bounded ring of recent complete requests, filtered and paged. The
        // traffic log on disk stays the archive; this is the live view nginx writes for free.
        (&Method::GET, "/api/stats/requests") => {
            let flag = |key: &str| {
                query_arg(&query, key)
                    .is_some_and(|value| value == "1" || value.eq_ignore_ascii_case("true"))
            };
            let parsed = crate::stats::RequestQuery {
                host: query_text(&query, "host"),
                ip: query_text(&query, "ip"),
                status: query_text(&query, "status"),
                method: query_text(&query, "method"),
                path: query_text(&query, "path"),
                search: query_text(&query, "search"),
                agent: query_text(&query, "agent"),
                proto: query_text(&query, "proto"),
                tls: query_text(&query, "tls"),
                upstream: query_text(&query, "upstream"),
                country: query_text(&query, "country"),
                city: query_text(&query, "city"),
                asn: query_text(&query, "asn"),
                asn_org: query_text(&query, "asn_org"),
                asn_class: query_text(&query, "asn_class"),
                min_ms: query_arg(&query, "min_ms").and_then(|value| value.parse().ok()),
                max_ms: query_arg(&query, "max_ms").and_then(|value| value.parse().ok()),
                after: query_arg(&query, "after").and_then(|value| value.parse().ok()),
                sort: query_arg(&query, "sort").map(str::to_string),
                order: query_arg(&query, "order").map(str::to_string),
                page: query_arg(&query, "page").and_then(|value| value.parse().ok()),
                page_size: query_arg(&query, "page_size").and_then(|value| value.parse().ok()),
                include_muted: flag("include_muted"),
            };
            json_response(
                StatusCode::OK,
                json!(app.stats.requests(&parsed, &app.muted)),
            )
        }
        (&Method::GET, "/api/stats/map") => {
            let hours = query_arg(&query, "hours")
                .and_then(|value| value.parse::<i64>().ok())
                .unwrap_or(1);
            let host = query_arg(&query, "host").filter(|value| !value.is_empty());
            json_response(
                StatusCode::OK,
                json!(app.stats.traffic_map(hours, host, &app.muted)),
            )
        }
        (&Method::GET, "/api/stats/traffic-flow") => {
            let hours = query_arg(&query, "hours")
                .and_then(|value| value.parse::<i64>().ok())
                .unwrap_or(1);
            let host = query_arg(&query, "host").filter(|value| !value.is_empty());
            json_response(
                StatusCode::OK,
                json!(app.stats.traffic_flow(hours, host, &app.muted)),
            )
        }
        (&Method::GET, p) if p.starts_with("/api/stats/ip/") => {
            let raw = p.trim_start_matches("/api/stats/ip/");
            let ip = decode_component(raw);
            let ip = ip.trim();
            if ip.is_empty() || ip.len() > 64 || crate::muted::normalize_ip(ip).is_none() {
                json_response(StatusCode::BAD_REQUEST, json!({ "error": "invalid IP" }))
            } else {
                let hours = query_arg(&query, "hours").and_then(|value| value.parse::<i64>().ok());
                let profile = app.stats.ip_profile_with_hours(ip, hours, &app.muted);
                let ban = app.rules.bans().into_iter().find(|ban| {
                    ban.ip == ip
                        || match (
                            crate::muted::normalize_ip(&ban.ip),
                            crate::muted::normalize_ip(ip),
                        ) {
                            (Some(left), Some(right)) => left == right,
                            _ => false,
                        }
                });
                json_response(
                    StatusCode::OK,
                    json!({
                        "profile": profile,
                        "banned": ban.is_some(),
                        "ban": ban,
                    }),
                )
            }
        }
        (&Method::GET, "/api/error-logs") => {
            let flag = query_arg(&query, "include_muted")
                .is_some_and(|value| value == "1" || value.eq_ignore_ascii_case("true"));
            let filter = crate::error_logs::ErrorFilter {
                level: query_text(&query, "level"),
                host: query_text(&query, "host"),
                client_ip: query_text(&query, "ip").or_else(|| query_text(&query, "client_ip")),
                search: query_text(&query, "search"),
                signature: query_text(&query, "signature"),
                include_muted: flag,
            };
            let page = query_arg(&query, "page")
                .and_then(|value| value.parse().ok())
                .unwrap_or(1);
            let page_size = query_arg(&query, "page_size")
                .and_then(|value| value.parse().ok())
                .unwrap_or(50);
            let order = query_arg(&query, "order").unwrap_or("desc");
            let mut value = json!(
                app.errors
                    .lines(&filter, &app.muted, page, page_size, order)
            );
            value["enabled"] = json!(app.logging.get().error);
            json_response(StatusCode::OK, value)
        }
        (&Method::GET, "/api/error-logs/problems") => {
            let flag = query_arg(&query, "include_muted")
                .is_some_and(|value| value == "1" || value.eq_ignore_ascii_case("true"));
            let filter = crate::error_logs::ErrorFilter {
                level: query_text(&query, "level"),
                host: query_text(&query, "host"),
                client_ip: query_text(&query, "ip").or_else(|| query_text(&query, "client_ip")),
                search: query_text(&query, "search"),
                signature: query_text(&query, "signature"),
                include_muted: flag,
            };
            let page = query_arg(&query, "page")
                .and_then(|value| value.parse().ok())
                .unwrap_or(1);
            let page_size = query_arg(&query, "page_size")
                .and_then(|value| value.parse().ok())
                .unwrap_or(50);
            let sort = query_arg(&query, "sort").unwrap_or("last");
            let order = query_arg(&query, "order").unwrap_or("desc");
            let mut value = json!(
                app.errors
                    .problems(&filter, &app.muted, sort, order, page, page_size)
            );
            value["enabled"] = json!(app.logging.get().error);
            json_response(StatusCode::OK, value)
        }
        (&Method::GET, "/api/muted") => json_response(
            StatusCode::OK,
            json!({
                "entries": app.muted.entries(),
                "max": crate::muted::MAX_ENTRIES,
            }),
        ),
        (&Method::POST, "/api/muted") => match body_json(req).await {
            Ok(value) => {
                let network = value["network"].as_str().unwrap_or_default();
                let note = value["note"].as_str().unwrap_or_default();
                match app.muted.add(network, note) {
                    Ok(entry) => {
                        app.audit.record(
                            author.as_deref(),
                            "muted.add",
                            &entry.network,
                            &entry.note,
                            &client_ip,
                        );
                        json_response(
                            StatusCode::CREATED,
                            json!({ "entry": entry, "entries": app.muted.entries() }),
                        )
                    }
                    Err(err) => {
                        let status = if err.contains("already") || err.contains("full") {
                            StatusCode::CONFLICT
                        } else {
                            StatusCode::BAD_REQUEST
                        };
                        json_response(status, json!({ "error": err }))
                    }
                }
            }
            Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
        },
        (&Method::DELETE, p) if p.starts_with("/api/muted/") => {
            match p.trim_start_matches("/api/muted/").parse::<u64>() {
                Ok(id) => match app.muted.remove(id) {
                    Ok(true) => {
                        app.audit.record(
                            author.as_deref(),
                            "muted.remove",
                            &id.to_string(),
                            "",
                            &client_ip,
                        );
                        json_response(
                            StatusCode::OK,
                            json!({ "ok": true, "entries": app.muted.entries() }),
                        )
                    }
                    Ok(false) => json_response(
                        StatusCode::NOT_FOUND,
                        json!({ "error": "that muted entry does not exist" }),
                    ),
                    Err(err) => {
                        json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": err }))
                    }
                },
                Err(_) => json_response(StatusCode::BAD_REQUEST, json!({ "error": "invalid id" })),
            }
        }
        (&Method::GET, "/api/audit") => {
            let limit = query_arg(&query, "limit")
                .and_then(|value| value.parse::<usize>().ok())
                .unwrap_or(200);
            json_response(StatusCode::OK, json!({ "entries": app.audit.list(limit) }))
        }
        (&Method::GET, "/api/certificates") => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_secs())
                .unwrap_or(0);
            let mut list = Vec::new();
            for host in app.hosts.list() {
                let info = app.certs.info(&host.id);
                let days_left = info
                    .as_ref()
                    .map(|info| info.not_after.saturating_sub(now) / 86_400);
                list.push(json!({
                    "id": host.id,
                    "hostname": host.hostname,
                    "tls": host.tls,
                    "acme": host.acme,
                    "enabled": host.enabled,
                    "default": host.is_default_host(),
                    "present": info.is_some(),
                    "info": info,
                    "days_left": days_left,
                    "renewal": app.acme_status(&host.id),
                }));
            }
            json_response(StatusCode::OK, json!({ "certificates": list }))
        }
        (&Method::POST, "/api/hosts/test-upstream") => match body_json(req).await {
            Ok(value) => {
                let raw = value
                    .get("url")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string();
                match test_upstream(&raw).await {
                    Ok(outcome) => json_response(StatusCode::OK, outcome),
                    Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
                }
            }
            Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
        },
        (&Method::GET, "/api/health/probes") => {
            json_response(StatusCode::OK, json!({ "probes": app.probes.all() }))
        }
        (&Method::GET, "/api/hosts") => {
            // Each host carries the summary of its bound rules so the list can say how a host is
            // protected without opening it; counting them in the panel would be one request per
            // row. All hosts are counted under one lock.
            let summaries = app.rules.summaries();
            let hosts: Vec<Value> = app
                .hosts
                .list()
                .into_iter()
                .map(|host| {
                    let summary = summaries.get(&host.id).cloned().unwrap_or_default();
                    let mut value = json!(host);
                    if let Some(object) = value.as_object_mut() {
                        object.insert("rules".to_string(), json!(summary));
                        object.insert("probe".to_string(), json!(app.probes.get("host", &host.id)));
                    }
                    value
                })
                .collect();
            json_response(
                StatusCode::OK,
                json!({ "hosts": hosts, "count": hosts.len() }),
            )
        }
        (&Method::GET, p)
            if p.starts_with("/api/hosts/") && !p["/api/hosts/".len()..].contains('/') =>
        {
            let id = &p["/api/hosts/".len()..];
            match app.hosts.get(id) {
                Some(host) => json_response(StatusCode::OK, json!({ "host": host })),
                None => json_response(StatusCode::NOT_FOUND, json!({ "error": "host not found" })),
            }
        }
        (&Method::GET, p) if p.starts_with("/api/hosts/") && p.ends_with("/actions") => {
            let id = p
                .trim_start_matches("/api/hosts/")
                .trim_end_matches("/actions")
                .trim_end_matches('/')
                .to_string();
            let Some(host) = app.hosts.get(&id) else {
                return Ok(json_response(
                    StatusCode::NOT_FOUND,
                    json!({ "error": "host not found" }),
                ));
            };
            // A host with no bindings (older install) adopts them when the tab is opened.
            app.rules.ensure_host(&id);
            json_response(
                StatusCode::OK,
                json!({
                    "host_id": id,
                    "inspect": host.inspect,
                    "bindings": app.rules.host_bindings(&id),
                    "rules": app.rules.list(),
                }),
            )
        }
        (&Method::PUT, p) if p.starts_with("/api/hosts/") && p.contains("/actions/") => {
            let rest = p.trim_start_matches("/api/hosts/");
            let Some((id, tail)) = rest.split_once('/') else {
                return Ok(json_response(
                    StatusCode::NOT_FOUND,
                    json!({ "error": "host not found" }),
                ));
            };
            let rule_id = tail
                .trim_start_matches("actions/")
                .trim_end_matches('/')
                .to_string();
            if app.hosts.get(id).is_none() {
                return Ok(json_response(
                    StatusCode::NOT_FOUND,
                    json!({ "error": "host not found" }),
                ));
            }
            match body_json(req).await {
                Ok(value) => match serde_json::from_value::<crate::rules::Binding>(value) {
                    Ok(mut binding) => {
                        binding.rule_id = rule_id;
                        match app.rules.upsert_binding(id, binding) {
                            Ok(binding) => {
                                json_response(StatusCode::OK, json!({ "binding": binding }))
                            }
                            Err(err) => {
                                json_response(StatusCode::BAD_REQUEST, json!({ "error": err }))
                            }
                        }
                    }
                    Err(err) => json_response(
                        StatusCode::BAD_REQUEST,
                        json!({ "error": format!("invalid binding: {err}") }),
                    ),
                },
                Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
            }
        }
        (&Method::DELETE, p) if p.starts_with("/api/hosts/") && p.contains("/actions/") => {
            let rest = p.trim_start_matches("/api/hosts/");
            let Some((id, tail)) = rest.split_once('/') else {
                return Ok(json_response(
                    StatusCode::NOT_FOUND,
                    json!({ "error": "host not found" }),
                ));
            };
            let rule_id = tail.trim_start_matches("actions/").trim_end_matches('/');
            if app.rules.remove_binding(id, rule_id) {
                json_response(StatusCode::OK, json!({ "ok": true }))
            } else {
                json_response(
                    StatusCode::NOT_FOUND,
                    json!({ "error": "that rule was not active on the host" }),
                )
            }
        }
        (&Method::POST, "/api/hosts") => match body_json(req).await {
            Ok(value) => match serde_json::from_value::<crate::hosts::Host>(value) {
                Ok(host) => {
                    let mut host = host;
                    host.hostname = host.hostname.trim().to_lowercase();
                    host.upstream = host.upstream.trim().to_string();
                    host.redirect_to = host.redirect_to.trim().to_string();
                    crate::hosts::normalize_aliases(&mut host.aliases);
                    crate::hosts::normalize_headers(&mut host.headers);
                    crate::hosts::normalize_options(&mut host.upstream_options);
                    crate::hosts::normalize_auth(&mut host);
                    crate::hosts::normalize_origin(&mut host);
                    crate::hosts::normalize_locations(&mut host.locations);
                    crate::hosts::normalize_country_list(&mut host.countries);
                    crate::hosts::normalize_blocked_asns(&mut host.blocked_asns);
                    host.dns_account = host.dns_account.trim().to_string();
                    crate::hosts::normalize_ban_steps(&mut host.ban_steps);
                    // The self-signed certificate writes /certs/<host_id>, so the id must exist
                    // before ensure_certificate (upsert would assign it too late).
                    app.hosts.assign_id(&mut host);
                    if let Err(err) = crate::snippet::validate(&host.snippet) {
                        return Ok(json_response(
                            StatusCode::BAD_REQUEST,
                            json!({ "error": err, "field": "snippet" }),
                        ));
                    }
                    match crate::hosts::validate(&host) {
                        Ok(()) => {
                            if host.tunnel
                                && let Err(err) = app.tunnel.ready_for_hosts()
                            {
                                return Ok(json_response(
                                    StatusCode::BAD_REQUEST,
                                    json!({ "error": err, "field": "tunnel" }),
                                ));
                            }
                            if let Err(err) = ensure_certificate(&app, &host) {
                                return Ok(json_response(
                                    StatusCode::BAD_REQUEST,
                                    json!({ "error": err, "field": "tls" }),
                                ));
                            }
                            match app.hosts.upsert(host) {
                                Ok(saved) => {
                                    if let Err(err) = app.activate_tunnel_host(&saved, None).await {
                                        let _ = app.hosts.delete(&saved.id);
                                        let _ = app.sync_tunnel_process();
                                        return Ok(json_response(
                                            StatusCode::BAD_GATEWAY,
                                            json!({ "error": err }),
                                        ));
                                    }
                                    app.rules.ensure_host(&saved.id);
                                    app.rules.set_host_ban_policy(&saved);
                                    app.history.record(&saved, author.as_deref(), "create");
                                    schedule_acme(&app, &saved);
                                    let mut payload = app.apply().await;
                                    payload["host"] = json!(saved);
                                    json_response(StatusCode::CREATED, payload)
                                }
                                Err(err) => {
                                    json_response(StatusCode::CONFLICT, json!({ "error": err }))
                                }
                            }
                        }
                        Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
                    }
                }
                Err(err) => json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": format!("invalid host: {err}") }),
                ),
            },
            Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
        },
        (&Method::PATCH, p) if p.starts_with("/api/hosts/") => {
            let id = p.trim_start_matches("/api/hosts/").to_string();
            let Some(current) = app.hosts.get(&id) else {
                return Ok(json_response(
                    StatusCode::NOT_FOUND,
                    json!({ "error": "host not found" }),
                ));
            };
            match body_json(req).await {
                Ok(value) => {
                    let Ok(patch) = serde_json::from_value::<crate::hosts::HostPatch>(value) else {
                        return Ok(json_response(
                            StatusCode::BAD_REQUEST,
                            json!({ "error": "invalid host" }),
                        ));
                    };
                    let mut host = current.clone();
                    if let Some(hostname) = patch.hostname {
                        host.hostname = hostname.trim().to_lowercase();
                    }
                    if let Some(upstreams) = patch.upstreams {
                        host.upstreams = upstreams;
                        if let Some(first) = host.targets().first() {
                            host.upstream = first.url.clone();
                        }
                    }
                    if let Some(balance) = patch.balance {
                        host.balance = balance;
                    }
                    if let Some(response) = patch.response {
                        host.response = response;
                    }
                    if let Some(redirect_to) = patch.redirect_to {
                        host.redirect_to = redirect_to.trim().to_string();
                    }
                    if let Some(redirect_code) = patch.redirect_code {
                        host.redirect_code = redirect_code;
                    }
                    if let Some(html) = patch.html {
                        host.html = html;
                    }
                    if let Some(upstream) = patch.upstream {
                        host.upstream = upstream.trim().to_string();
                    }
                    if let Some(aliases) = patch.aliases {
                        host.aliases = aliases;
                        crate::hosts::normalize_aliases(&mut host.aliases);
                    }
                    if let Some(options) = patch.upstream_options {
                        host.upstream_options = options;
                        crate::hosts::normalize_options(&mut host.upstream_options);
                    }
                    if let Some(headers) = patch.headers {
                        host.headers = headers;
                        crate::hosts::normalize_headers(&mut host.headers);
                    }
                    if let Some(inspect) = patch.inspect {
                        host.inspect = inspect;
                    }
                    if let Some(grpc) = patch.grpc {
                        host.grpc = grpc;
                    }
                    if let Some(origin) = patch.origin {
                        host.origin = origin;
                    }
                    if let Some(tls) = patch.tls {
                        host.tls = tls;
                    }
                    if let Some(acme) = patch.acme {
                        host.acme = acme;
                        // A certificate without a TLS listener is useless.
                        if acme {
                            host.tls = true;
                        }
                    }
                    if let Some(challenge) = patch.acme_challenge {
                        host.acme_challenge = challenge;
                    }
                    if let Some(staging) = patch.acme_staging {
                        host.acme_staging = staging;
                    }
                    if let Some(account) = patch.dns_account {
                        host.dns_account = account.trim().to_string();
                    }
                    if let Some(force_https) = patch.force_https {
                        host.force_https = force_https;
                        if force_https {
                            host.tls = true;
                        }
                    }
                    if let Some(hsts) = patch.hsts {
                        host.hsts = hsts;
                        if hsts {
                            host.tls = true;
                        } else {
                            host.hsts_subdomains = false;
                        }
                    }
                    if let Some(hsts_subdomains) = patch.hsts_subdomains {
                        host.hsts_subdomains = hsts_subdomains;
                    }
                    if let Some(security_headers) = patch.security_headers {
                        host.security_headers = security_headers;
                    }
                    if let Some(ocsp) = patch.ocsp {
                        host.ocsp = ocsp;
                        if ocsp {
                            host.tls = true;
                        }
                    }
                    if let Some(http2) = patch.http2 {
                        host.http2 = http2;
                    }
                    if let Some(gzip) = patch.gzip {
                        host.gzip = gzip;
                    }
                    if let Some(limits) = patch.limits {
                        host.limits = limits;
                    }
                    if let Some(auth) = patch.forward_auth {
                        host.forward_auth = auth;
                    }
                    if let Some(client) = patch.client_tls {
                        host.client_tls = client;
                    }
                    if let Some(mut countries) = patch.countries {
                        crate::hosts::normalize_country_list(&mut countries);
                        host.countries = countries;
                    }
                    if let Some(mut asns) = patch.blocked_asns {
                        crate::hosts::normalize_blocked_asns(&mut asns);
                        host.blocked_asns = asns;
                    }
                    if let Some(mut ban_steps) = patch.ban_steps {
                        crate::hosts::normalize_ban_steps(&mut ban_steps);
                        host.ban_steps = ban_steps;
                    }
                    if let Some(tunnel) = patch.tunnel {
                        host.tunnel = tunnel;
                        // Behind Cloudflare the redirect to HTTPS loops back into nginx.
                        if tunnel {
                            host.force_https = false;
                        }
                    }
                    if let Some(locations) = patch.locations {
                        host.locations = locations;
                    }
                    if let Some(lists) = patch.access_lists {
                        host.access_lists = lists;
                    }
                    if let Some(users) = patch.access_users {
                        host.access_users = users;
                    }
                    if let Some(enabled) = patch.enabled {
                        host.enabled = enabled;
                    }
                    if let Some(snippet) = patch.snippet {
                        host.snippet = snippet;
                    }
                    crate::hosts::normalize_auth(&mut host);
                    crate::hosts::normalize_origin(&mut host);
                    if let Err(err) = crate::snippet::validate(&host.snippet) {
                        return Ok(json_response(
                            StatusCode::BAD_REQUEST,
                            json!({ "error": err, "field": "snippet" }),
                        ));
                    }
                    match crate::hosts::validate(&host) {
                        Ok(()) => {
                            let tunnel_needs_dns = host.tunnel
                                && (!current.tunnel
                                    || !current.hostname.eq_ignore_ascii_case(&host.hostname));
                            if tunnel_needs_dns && let Err(err) = app.tunnel.ready_for_hosts() {
                                return Ok(json_response(
                                    StatusCode::BAD_REQUEST,
                                    json!({ "error": err, "field": "tunnel" }),
                                ));
                            }
                            if let Err(err) = ensure_certificate(&app, &host) {
                                return Ok(json_response(
                                    StatusCode::BAD_REQUEST,
                                    json!({ "error": err, "field": "tls" }),
                                ));
                            }
                            match app.hosts.upsert(host) {
                                Ok(saved) => {
                                    if let Err(err) =
                                        app.activate_tunnel_host(&saved, Some(&current)).await
                                    {
                                        let _ = app.hosts.upsert(current.clone());
                                        let _ = app.sync_tunnel_process();
                                        return Ok(json_response(
                                            StatusCode::BAD_GATEWAY,
                                            json!({ "error": err }),
                                        ));
                                    }
                                    app.rules.set_host_ban_policy(&saved);
                                    app.history.record(&saved, author.as_deref(), "save");
                                    schedule_acme(&app, &saved);
                                    let mut payload = app.apply().await;
                                    payload["host"] = json!(saved);
                                    json_response(StatusCode::OK, payload)
                                }
                                Err(err) => {
                                    json_response(StatusCode::CONFLICT, json!({ "error": err }))
                                }
                            }
                        }
                        Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
                    }
                }
                Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
            }
        }
        (&Method::DELETE, p) if p.starts_with("/api/hosts/") => {
            let id = p.trim_start_matches("/api/hosts/");
            match app.hosts.delete(id) {
                Ok(true) => {
                    app.history.purge(id);
                    app.certs.remove(id);
                    app.rules.forget_host(id);
                    let mut payload = app.apply().await;
                    if let Err(err) = app.sync_tunnel_process() {
                        payload["tunnel_error"] = json!(err);
                    }
                    json_response(StatusCode::OK, payload)
                }
                Ok(false) => {
                    json_response(StatusCode::NOT_FOUND, json!({ "error": "host not found" }))
                }
                Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
            }
        }
        // The library as a file, and back. A pack carries definitions: ids and host bindings stay
        // local to the installation that wrote it.
        (&Method::GET, "/api/rules/export") => {
            let builtins = query_arg(&query, "builtins")
                .is_some_and(|value| value == "1" || value.eq_ignore_ascii_case("true"));
            match serde_json::to_vec_pretty(&app.rules.export_pack(builtins)) {
                Ok(body) => Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/json; charset=utf-8")
                    .header("cache-control", "no-store")
                    .header(
                        "content-disposition",
                        "attachment; filename=\"guaita-rules.json\"",
                    )
                    .body(Full::new(Bytes::from(body)).boxed())
                    .expect("rules export"),
                Err(err) => json_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({ "error": format!("could not write the pack: {err}") }),
                ),
            }
        }
        (&Method::POST, "/api/rules/import") => {
            // `?replace=1` updates the rules whose name already exists instead of skipping them.
            let replace = query_arg(&query, "replace")
                .is_some_and(|value| value == "1" || value.eq_ignore_ascii_case("true"));
            match body_json(req).await {
                Ok(value) => match app.rules.import_pack(&value, replace) {
                    Ok(report) => {
                        app.audit.record(
                            author.as_deref(),
                            "rules.imported",
                            "rules",
                            &format!(
                                "{} imported, {} updated, {} skipped",
                                report.imported.len(),
                                report.updated.len(),
                                report.skipped.len()
                            ),
                            &client_ip,
                        );
                        json_response(StatusCode::OK, json!({ "report": report }))
                    }
                    Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
                },
                Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
            }
        }
        (&Method::GET, "/api/rules") => {
            let mut payload = app.rules.overview();
            // How many of the banned IPs are already in nginx's `geo` map.
            payload["stats"]["nginx_bans"] = json!(app.nginx.status().banned_ips);
            json_response(StatusCode::OK, payload)
        }
        (&Method::POST, "/api/rules") => match body_json(req).await {
            Ok(value) => match serde_json::from_value::<crate::rules::Rule>(value) {
                Ok(rule) => match app.rules.create(rule) {
                    Ok(rule) => json_response(StatusCode::CREATED, json!({ "rule": rule })),
                    Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
                },
                Err(err) => json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": format!("invalid rule: {err}") }),
                ),
            },
            Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
        },
        (&Method::POST, p) if p.starts_with("/api/rules/") && p.ends_with("/simulate") => {
            let id = p
                .trim_start_matches("/api/rules/")
                .trim_end_matches("/simulate")
                .trim_end_matches('/');
            // The log covers every host (inspected or not) and nginx's own responses, which is
            // exactly what a rule that runs without inspection sees. The flows only exist for
            // inspected hosts, so they are the fallback when the log has nothing to offer.
            let entries =
                crate::stats::log_entries(&app.nginx.log_dir().join("nginx-traffic.log"), 5000);
            let (samples, source) = if entries.is_empty() {
                let (flows, _) = app.flows.list(500, None, None);
                (flow_samples(flows), "flows")
            } else {
                (log_samples(&app, entries), "log")
            };
            match app.rules.simulate(id, &samples) {
                Ok(mut result) => {
                    result["source"] = json!(source);
                    json_response(StatusCode::OK, result)
                }
                Err(err) => json_response(StatusCode::NOT_FOUND, json!({ "error": err })),
            }
        }
        (&Method::PATCH, p) if p.starts_with("/api/rules/") => {
            let id = p.trim_start_matches("/api/rules/").to_string();
            match body_json(req).await {
                Ok(value) => match serde_json::from_value::<crate::rules::RulePatch>(value) {
                    Ok(patch) => match app.rules.update(&id, patch) {
                        Ok(rule) => json_response(StatusCode::OK, json!({ "rule": rule })),
                        Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
                    },
                    Err(err) => json_response(
                        StatusCode::BAD_REQUEST,
                        json!({ "error": format!("invalid changes: {err}") }),
                    ),
                },
                Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
            }
        }
        (&Method::DELETE, p) if p.starts_with("/api/rules/") => {
            let id = p.trim_start_matches("/api/rules/");
            match app.rules.delete(id) {
                Ok(true) => json_response(StatusCode::OK, json!({ "ok": true })),
                Ok(false) => {
                    json_response(StatusCode::NOT_FOUND, json!({ "error": "rule not found" }))
                }
                Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
            }
        }
        // The feed other firewalls pull. No session: a router cannot log in, so it carries the
        // token issued below (read-only, revocable, only opens this path).
        (&Method::GET, "/api/bans/feed") => {
            let token = query_arg(&query, "token").map(str::to_string).or_else(|| {
                header_str(req.headers(), "authorization")
                    .and_then(|value| value.strip_prefix("Bearer ").map(|t| t.trim().to_string()))
            });
            match token {
                Some(token) if app.feed.authorized(&token) => {
                    match crate::feed::Format::parse(query_arg(&query, "format")) {
                        Ok(format) => {
                            let set = crate::feed::set_name(query_arg(&query, "set"));
                            let bans = app.rules.bans();
                            let etag = crate::feed::etag(&bans);
                            // A router polling every minute costs nothing unless a ban changed.
                            if header_str(req.headers(), "if-none-match")
                                .is_some_and(|value| value.trim() == etag)
                            {
                                feed_response(
                                    StatusCode::NOT_MODIFIED,
                                    format,
                                    &etag,
                                    0,
                                    String::new(),
                                )
                            } else {
                                let body =
                                    crate::feed::render(&bans, format, &set, crate::feed::now_ms());
                                feed_response(StatusCode::OK, format, &etag, bans.len(), body)
                            }
                        }
                        Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
                    }
                }
                _ => json_response(
                    StatusCode::UNAUTHORIZED,
                    json!({ "error": "the feed needs its token: ?token=… or Authorization: Bearer …" }),
                ),
            }
        }
        (&Method::GET, "/api/feed") => json_response(
            StatusCode::OK,
            json!({
                "configured": app.feed.configured(),
                "token_hint": app.feed.hint(),
                "formats": ["text", "ipset", "nft", "json", "routeros"],
            }),
        ),
        // A ready-to-run file for another device: address and token already in it, generated on
        // demand so no copy of a live credential sits in `/data`.
        (&Method::GET, "/api/feed/script") => {
            let query = req.uri().query().unwrap_or("");
            // Decoded: a browser sends `encodeURIComponent(origin)` and `http%3A%2F%2F…` is not an
            // address; leaving it as it arrives would reject every honest client and keep the
            // injection check looking at the wrong string.
            let param = |key: &str| query_param(query, key).map(|raw| decode_component(&raw));
            let base = param("base").unwrap_or_default();
            let set = crate::feed::set_name(param("set").as_deref());
            let kind = crate::feed::Script::parse(param("kind").as_deref());
            match (kind, app.feed.token()) {
                (Ok(kind), Some(token)) => match crate::feed::script(kind, &base, &token, &set) {
                    Ok(body) => {
                        app.audit.record(
                            author.as_deref(),
                            "feed.script",
                            "feed",
                            &format!("{} script generated", kind.filename()),
                            &client_ip,
                        );
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "text/plain; charset=utf-8")
                            .header("cache-control", "no-store")
                            .header(
                                "content-disposition",
                                format!("attachment; filename=\"{}\"", kind.filename()),
                            )
                            .body(Full::new(Bytes::from(body)).boxed())
                            .expect("script response")
                    }
                    Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
                },
                (Err(err), _) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
                (_, None) => json_response(
                    StatusCode::CONFLICT,
                    json!({ "error": "issue a feed token first" }),
                ),
            }
        }
        // The token is shown once, as the tunnel's: the panel keeps a hint only.
        (&Method::POST, "/api/feed") => match app.feed.issue() {
            Ok(token) => {
                app.audit.record(
                    author.as_deref(),
                    "feed.token",
                    "feed",
                    "ban feed token issued",
                    &client_ip,
                );
                json_response(
                    StatusCode::CREATED,
                    json!({ "token": token, "token_hint": app.feed.hint() }),
                )
            }
            Err(err) => json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": err })),
        },
        (&Method::DELETE, "/api/feed") => match app.feed.revoke() {
            Ok(()) => {
                app.audit.record(
                    author.as_deref(),
                    "feed.revoke",
                    "feed",
                    "ban feed token revoked",
                    &client_ip,
                );
                json_response(StatusCode::OK, json!({ "ok": true }))
            }
            Err(err) => json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": err })),
        },
        (&Method::GET, "/api/dns") => json_response(
            StatusCode::OK,
            json!({
                "accounts": app.dns.view(),
                "providers": crate::dns::PROVIDERS,
            }),
        ),
        (&Method::PUT, "/api/dns") => match body_json(req).await {
            Ok(value) => {
                let incoming: Vec<crate::dns::DnsAccount> = value
                    .get("accounts")
                    .cloned()
                    .and_then(|accounts| serde_json::from_value(accounts).ok())
                    .unwrap_or_default();
                match app.dns.set(incoming) {
                    Ok(views) => json_response(StatusCode::OK, json!({ "accounts": views })),
                    Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
                }
            }
            Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
        },
        (&Method::GET, "/api/lists") => json_response(
            StatusCode::OK,
            json!({
                "sources": app.lists.view(),
                "presets": crate::lists::PRESETS,
            }),
        ),
        (&Method::PUT, "/api/lists") => match body_json(req).await {
            Ok(value) => match serde_json::from_value::<Vec<crate::lists::Source>>(
                value.get("sources").cloned().unwrap_or_else(|| json!([])),
            ) {
                Ok(sources) => match app.lists.set(sources) {
                    Ok(view) => {
                        app.audit.record(
                            author.as_deref(),
                            "lists.save",
                            "lists",
                            &format!("{} sources", view.len()),
                            &client_ip,
                        );
                        json_response(StatusCode::OK, json!({ "sources": view }))
                    }
                    Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
                },
                Err(err) => json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": format!("sources: {err}") }),
                ),
            },
            Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
        },
        // One source, now: the answer carries the report so the panel can show what it found.
        (&Method::POST, p) if p.starts_with("/api/lists/") && p.ends_with("/refresh") => {
            let id = decode_component(
                p.trim_start_matches("/api/lists/")
                    .trim_end_matches("/refresh"),
            );
            match app.lists.refresh(&id, &app.rules).await {
                Ok(report) => {
                    app.audit.record(
                        author.as_deref(),
                        "lists.refresh",
                        "lists",
                        &format!("{id}: {} banned", report.banned),
                        &client_ip,
                    );
                    json_response(
                        StatusCode::OK,
                        json!({ "report": report, "sources": app.lists.view() }),
                    )
                }
                Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
            }
        }
        (&Method::POST, "/api/lists/refresh") => {
            let done = app.lists.refresh_enabled(&app.rules).await;
            app.audit.record(
                author.as_deref(),
                "lists.refresh",
                "lists",
                &format!("{done} sources"),
                &client_ip,
            );
            json_response(
                StatusCode::OK,
                json!({ "ok": true, "refreshed": done, "sources": app.lists.view() }),
            )
        }
        // Lifts every ban a community list brought in, and only those.
        (&Method::POST, "/api/lists/clear") => {
            let removed = app.rules.unban_community();
            app.audit.record(
                author.as_deref(),
                "lists.clear",
                "lists",
                &format!("{removed} bans lifted"),
                &client_ip,
            );
            json_response(
                StatusCode::OK,
                json!({ "ok": true, "removed": removed, "bans": app.rules.bans() }),
            )
        }
        (&Method::GET, "/api/cloudflare") => json_response(
            StatusCode::OK,
            json!({ "cloudflare": app.cloudflare.view() }),
        ),
        (&Method::PUT, "/api/cloudflare") => match body_json(req).await {
            Ok(value) => {
                let text = |key: &str| value.get(key).and_then(Value::as_str).map(str::to_string);
                let enabled = value.get("enabled").and_then(Value::as_bool);
                let forget = value
                    .get("forget")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                match app
                    .cloudflare
                    .save(
                        enabled,
                        text("account_id"),
                        text("list_id"),
                        text("token"),
                        forget,
                    )
                    .await
                {
                    Ok(view) => {
                        app.audit.record(
                            author.as_deref(),
                            if forget {
                                "cloudflare.forget"
                            } else {
                                "cloudflare.save"
                            },
                            "cloudflare",
                            if view.enabled { "enabled" } else { "disabled" },
                            &client_ip,
                        );
                        json_response(StatusCode::OK, json!({ "cloudflare": view }))
                    }
                    Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
                }
            }
            Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
        },
        // The panel's button: it waits for the answer, so a failure is seen right there.
        (&Method::POST, "/api/cloudflare/sync") => {
            let bans = app.rules.bans();
            match app.cloudflare.sync(&bans).await {
                Ok(count) => {
                    app.audit.record(
                        author.as_deref(),
                        "cloudflare.sync",
                        "cloudflare",
                        &format!("{count} addresses"),
                        &client_ip,
                    );
                    json_response(
                        StatusCode::OK,
                        json!({ "ok": true, "count": count, "cloudflare": app.cloudflare.view() }),
                    )
                }
                Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
            }
        }
        (&Method::GET, "/api/firewall") => {
            let tunnel = app.tunnel.get();
            let tunnel_hosts = app
                .hosts
                .list()
                .into_iter()
                .filter(|host| host.enabled && host.tunnel)
                .count();
            let guard = app.firewall.guard(tunnel.enabled, tunnel_hosts);
            let unavailable = app.firewall.probe().err();
            json_response(
                StatusCode::OK,
                json!({
                    "enabled": app.firewall.enabled(),
                    "available": unavailable.is_none(),
                    // Why it cannot be used, so the panel can name the cause instead of the symptom.
                    "unavailable": unavailable,
                    "last_error": app.firewall.last_error(),
                    "banned": app.rules.bans().len(),
                    "ports": [app.hosts_port.load(Ordering::Relaxed), app.https_port.load(Ordering::Relaxed)],
                    "guard": guard,
                }),
            )
        }
        (&Method::PUT, "/api/firewall") => match body_json(req).await {
            Ok(value) => {
                let enabled = value
                    .get("enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let tunnel = app.tunnel.get();
                let tunnel_hosts = app
                    .hosts
                    .list()
                    .into_iter()
                    .filter(|host| host.enabled && host.tunnel)
                    .count();
                if enabled {
                    let guard = app.firewall.guard(tunnel.enabled, tunnel_hosts);
                    if guard.blocked {
                        return Ok(json_response(
                            StatusCode::CONFLICT,
                            json!({ "error": guard.reason }),
                        ));
                    }
                }
                let firewall = Arc::clone(&app.firewall);
                let bans = app.rules.bans();
                let ports = vec![
                    app.hosts_port.load(Ordering::Relaxed),
                    app.https_port.load(Ordering::Relaxed),
                ];
                let applied = tokio::task::spawn_blocking(move || {
                    if enabled {
                        firewall.set_enabled(true)?;
                        firewall.apply(&bans, &ports)
                    } else {
                        firewall.flush()?;
                        firewall.remove_table()?;
                        firewall.set_enabled(false)?;
                        Ok(0)
                    }
                })
                .await
                .unwrap_or_else(|_| Err("the firewall task panicked".to_string()));
                match applied {
                    Ok(count) => {
                        app.audit.record(
                            author.as_deref(),
                            if enabled {
                                "firewall.on"
                            } else {
                                "firewall.off"
                            },
                            "firewall",
                            &format!("{count} addresses in the kernel set"),
                            &client_ip,
                        );
                        json_response(
                            StatusCode::OK,
                            json!({ "ok": true, "enabled": enabled, "banned": count }),
                        )
                    }
                    Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
                }
            }
            Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
        },
        // The panic button: the kernel forgets every ban now, whatever the expiry says.
        (&Method::POST, "/api/firewall/flush") => {
            let firewall = Arc::clone(&app.firewall);
            let result = tokio::task::spawn_blocking(move || firewall.flush())
                .await
                .unwrap_or_else(|_| Err("the firewall task panicked".to_string()));
            match result {
                Ok(()) => {
                    app.audit.record(
                        author.as_deref(),
                        "firewall.flush",
                        "firewall",
                        "kernel set emptied",
                        &client_ip,
                    );
                    json_response(StatusCode::OK, json!({ "ok": true }))
                }
                Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
            }
        }
        (&Method::GET, "/api/notify") => json_response(
            StatusCode::OK,
            json!({
                "channels": app.notify.view(),
                "events": crate::notify::EVENTS,
            }),
        ),
        (&Method::PUT, "/api/notify") => match body_json(req).await {
            Ok(value) => match serde_json::from_value::<Vec<crate::notify::Channel>>(
                value.get("channels").cloned().unwrap_or_else(|| json!([])),
            ) {
                Ok(channels) => match app.notify.set(channels) {
                    Ok(view) => {
                        app.audit.record(
                            author.as_deref(),
                            "notify.save",
                            "notify",
                            &format!("{} channels", view.len()),
                            &client_ip,
                        );
                        json_response(StatusCode::OK, json!({ "channels": view }))
                    }
                    Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
                },
                Err(err) => json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": format!("channels: {err}") }),
                ),
            },
            Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
        },
        // The panel's button: it waits for the answer, so a wrong URL is reported right there.
        (&Method::POST, "/api/notify/test") => match body_json(req).await {
            Ok(value) => {
                let id = value
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                match app.notify.send_test(&id).await {
                    Ok(()) => json_response(StatusCode::OK, json!({ "ok": true })),
                    Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
                }
            }
            Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
        },
        (&Method::GET, "/api/bans") => {
            let bans = app.rules.bans();
            json_response(StatusCode::OK, json!({ "bans": bans, "count": bans.len() }))
        }
        (&Method::GET, "/api/challenges") => {
            let challenges = app.rules.challenges();
            json_response(
                StatusCode::OK,
                json!({ "challenges": challenges, "count": challenges.len() }),
            )
        }
        (&Method::DELETE, p) if p.starts_with("/api/challenges/") => {
            let id = decode_component(p.trim_start_matches("/api/challenges/"));
            if app.rules.lift_challenge(&id) {
                json_response(StatusCode::OK, json!({ "ok": true }))
            } else {
                json_response(
                    StatusCode::NOT_FOUND,
                    json!({ "error": "that address or visitor is not on a challenge" }),
                )
            }
        }
        (&Method::GET, "/api/bans/history") => {
            let entries = app.rules.ban_history();
            json_response(
                StatusCode::OK,
                json!({
                    "entries": entries,
                    "count": entries.len(),
                    "on_disk": app.rules.history_on_disk(),
                }),
            )
        }
        (&Method::POST, "/api/bans") => match body_json(req).await {
            Ok(value) => {
                let ip = value["ip"].as_str().unwrap_or_default();
                let ttl_s = value["ttl_s"].as_u64().unwrap_or(3600);
                let reason = value["reason"]
                    .as_str()
                    .unwrap_or("manual ban from the panel");
                match app.rules.ban_manual(ip, ttl_s, reason) {
                    Ok(ban) => {
                        app.notify.dispatch(crate::notify::Event::ban(&ban));
                        app.kernel_ban(&ban);
                        app.cloudflare.mark_dirty();
                        json_response(StatusCode::CREATED, json!({ "ban": ban }))
                    }
                    Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
                }
            }
            Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
        },
        (&Method::DELETE, p) if p.starts_with("/api/bans/") => {
            let ip = decode_component(p.trim_start_matches("/api/bans/"));
            if app.rules.unban(&ip) {
                app.kernel_unban(&ip);
                app.cloudflare.mark_dirty();
                json_response(StatusCode::OK, json!({ "ok": true }))
            } else {
                json_response(
                    StatusCode::NOT_FOUND,
                    json!({ "error": "that IP is not banned" }),
                )
            }
        }
        (&Method::GET, "/api/events") => sse_response(app.flows.subscribe()),
        (&Method::GET, "/api/flows") => {
            let limit: usize = query_param(&query, "limit")
                .and_then(|v| v.parse().ok())
                .unwrap_or(100)
                .min(500);
            let host_id = query_param(&query, "host_id");
            // `after` pages backwards: returns only flows with a lower id.
            let after = query_param(&query, "after").and_then(|v| v.parse::<u64>().ok());
            let (flows, total) = app.flows.list(limit, host_id.as_deref(), after);
            json_response(
                StatusCode::OK,
                json!({ "flows": flows, "total": total, "limit": limit, "after": after }),
            )
        }
        (&Method::GET, p) if p.starts_with("/api/hosts/") && p.ends_with("/certificate") => {
            let id = p["/api/hosts/".len()..]
                .trim_end_matches("/certificate")
                .trim_end_matches('/');
            if app.hosts.get(id).is_none() {
                return Ok(json_response(
                    StatusCode::NOT_FOUND,
                    json!({ "error": "host not found" }),
                ));
            }
            let info = app.certs.info(id);
            let renewal = app.acme_status(id);
            json_response(
                StatusCode::OK,
                json!({
                    "present": info.is_some(),
                    "cert_path": app.certs.cert_path(id).display().to_string(),
                    "key_path": app.certs.key_path(id).display().to_string(),
                    "info": info,
                    "renewal": renewal,
                    "dns_records": app.acme.pending_records(id),
                }),
            )
        }
        (&Method::POST, p) if p.starts_with("/api/hosts/") && p.ends_with("/acme") => {
            let id = p["/api/hosts/".len()..]
                .trim_end_matches("/acme")
                .trim_end_matches('/')
                .to_string();
            let Some(host) = app.hosts.get(&id) else {
                return Ok(json_response(
                    StatusCode::NOT_FOUND,
                    json!({ "error": "host not found" }),
                ));
            };
            let contact = session_token.and_then(|token| app.auth.session_email(token));
            if host.acme_challenge == crate::hosts::AcmeChallenge::Dns
                && host.dns_account.trim().is_empty()
            {
                return match app.acme.begin_dns(&host, contact.as_deref()).await {
                    Ok(records) => Ok(json_response(
                        StatusCode::OK,
                        json!({ "pending": true, "dns": records }),
                    )),
                    Err(err) => Ok(json_response(
                        StatusCode::BAD_REQUEST,
                        json!({ "error": err }),
                    )),
                };
            }
            match app.acme.issue(&host, contact.as_deref()).await {
                Ok(detalle) => {
                    let mut estado = app.apply().await;
                    if let Some(obj) = estado.as_object_mut() {
                        if let Some(info) = app.certs.info(&id) {
                            obj.insert("certificado".into(), json!(info));
                        }
                        obj.insert("acme".into(), json!(detalle));
                    }
                    json_response(StatusCode::OK, estado)
                }
                Err(err) => json_response(
                    StatusCode::BAD_GATEWAY,
                    json!({ "error": err, "acme_directory": app.acme.directory_url() }),
                ),
            }
        }
        (&Method::POST, p) if p.starts_with("/api/hosts/") && p.ends_with("/acme/dns/check") => {
            let id = p["/api/hosts/".len()..]
                .trim_end_matches("/acme/dns/check")
                .trim_end_matches('/')
                .to_string();
            let Some(host) = app.hosts.get(&id) else {
                return Ok(json_response(
                    StatusCode::NOT_FOUND,
                    json!({ "error": "host not found" }),
                ));
            };
            match app.acme.finish_dns(&host).await {
                Ok(detail) => {
                    app.note_acme(&id, Ok(&detail));
                    let mut estado = app.apply().await;
                    if let Some(obj) = estado.as_object_mut() {
                        obj.insert("acme".into(), json!(detail));
                    }
                    json_response(StatusCode::OK, estado)
                }
                Err(err) => {
                    app.note_acme(&id, Err(&err));
                    json_response(StatusCode::CONFLICT, json!({ "error": err }))
                }
            }
        }
        (&Method::PUT, p) if p.starts_with("/api/hosts/") && p.ends_with("/certificate") => {
            let id = p["/api/hosts/".len()..]
                .trim_end_matches("/certificate")
                .trim_end_matches('/')
                .to_string();
            if app.hosts.get(&id).is_none() {
                return Ok(json_response(
                    StatusCode::NOT_FOUND,
                    json!({ "error": "host not found" }),
                ));
            }
            match body_json(req).await {
                Ok(value) => {
                    let cert = value["cert"].as_str().unwrap_or_default();
                    let key = value["key"].as_str().unwrap_or_default();
                    match app.certs.save(&id, cert, key) {
                        Ok(()) => json_response(StatusCode::OK, app.apply().await),
                        Err(err) => json_response(
                            StatusCode::BAD_REQUEST,
                            json!({ "error": err, "field": "certificate" }),
                        ),
                    }
                }
                Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
            }
        }
        (&Method::GET, p) if p.starts_with("/api/hosts/") && p.ends_with("/history") => {
            let id = p["/api/hosts/".len()..]
                .trim_end_matches("/history")
                .trim_end_matches('/');
            json_response(
                StatusCode::OK,
                json!({ "entries": app.history.list(id), "host_id": id }),
            )
        }
        (&Method::GET, p) if p.starts_with("/api/hosts/") && p.contains("/history/") => {
            let rest = &p["/api/hosts/".len()..];
            let mut parts = rest.splitn(3, '/');
            let id = parts.next().unwrap_or_default();
            let _ = parts.next();
            let version = parts.next().and_then(|value| value.parse::<u64>().ok());
            match version.and_then(|version| app.history.get(id, version)) {
                Some(entry) => json_response(StatusCode::OK, json!(entry)),
                None => json_response(
                    StatusCode::NOT_FOUND,
                    json!({ "error": "version not found" }),
                ),
            }
        }
        (&Method::POST, p) if p.starts_with("/api/hosts/") && p.contains("/rollback/") => {
            let rest = &p["/api/hosts/".len()..];
            let Some((id, version)) = rest.split_once("/rollback/") else {
                return Ok(json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": "invalid path" }),
                ));
            };
            let Some(version) = version.parse::<u64>().ok() else {
                return Ok(json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": "invalid version" }),
                ));
            };
            let Some(entry) = app.history.get(id, version) else {
                return Ok(json_response(
                    StatusCode::NOT_FOUND,
                    json!({ "error": "version not found" }),
                ));
            };
            let mut host = entry.host.clone();
            host.id = id.to_string();
            if let Err(err) = crate::snippet::validate(&host.snippet) {
                return Ok(json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": err, "field": "snippet" }),
                ));
            }
            if let Err(err) = crate::hosts::validate(&host) {
                return Ok(json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": err }),
                ));
            }
            match app.hosts.upsert(host) {
                Ok(saved) => {
                    app.rules.set_host_ban_policy(&saved);
                    app.history.record(&saved, author.as_deref(), "rollback");
                    let mut payload = app.apply().await;
                    payload["host"] = json!(saved);
                    payload["restored"] = json!(version);
                    json_response(StatusCode::OK, payload)
                }
                Err(err) => json_response(StatusCode::CONFLICT, json!({ "error": err })),
            }
        }
        (&Method::POST, "/api/nginx/preflight") => {
            let binary = match body_json(req).await {
                Ok(value) => value["binary"].as_str().unwrap_or("nginx").to_string(),
                Err(_) => "nginx".to_string(),
            };
            if !safe_binary(&binary) {
                return Ok(json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": "binary not allowed" }),
                ));
            }
            let hosts = app.hosts.list();
            let checked = hosts.iter().filter(|host| host.enabled).count();
            let failures = app.nginx.preflight(&hosts, &binary);
            json_response(
                StatusCode::OK,
                json!({ "binary": binary, "checked": checked, "failures": failures }),
            )
        }
        (&Method::GET, p) if p.starts_with("/api/flows/") => {
            let id = p.trim_start_matches("/api/flows/").parse::<u64>();
            match id.ok().and_then(|id| app.flows.get(id)) {
                Some(flow) => json_response(
                    StatusCode::OK,
                    serde_json::to_value(flow).unwrap_or_default(),
                ),
                None => json_response(StatusCode::NOT_FOUND, json!({ "error": "flow not found" })),
            }
        }
        _ => json_response(
            StatusCode::NOT_FOUND,
            json!({ "error": "not_found", "method": method.as_str(), "path": path }),
        ),
    };

    // Every successful mutation leaves a trace, including ones without a dedicated handler.
    if matches!(
        method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    ) && resp.status().is_success()
        && !is_public(&path)
    {
        let detail = format!("{} {}", method, path);
        app.audit
            .record(author.as_deref(), "api.change", &path, &detail, &client_ip);
    }

    Ok(resp)
}

/// Whether a log line belongs to one vhost. The access log writes `$host` as its first field; an
/// error line names the host in a `host: "<name>"` tail, and the ones that carry none (a reload
/// failure, a startup error) belong to no host and stay in the global view.
fn line_names_host(file: &str, line: &str, host: &str) -> bool {
    match file {
        "access" => line.split(' ').next() == Some(host),
        "error" => {
            let needle = format!("host: \"{host}\"");
            line.contains(&needle)
        }
        _ => true,
    }
}

/// Last `max_bytes` of a log file, dropping the first partial line when the read starts
/// in the middle. Missing files are an empty log, not an error: nginx may not have written yet.
fn read_tail(path: &Path, max_bytes: u64) -> (String, bool) {
    let Ok(meta) = std::fs::metadata(path) else {
        return (String::new(), false);
    };
    let len = meta.len();
    let start = len.saturating_sub(max_bytes);
    let Ok(mut file) = std::fs::File::open(path) else {
        return (String::new(), false);
    };
    if file.seek(SeekFrom::Start(start)).is_err() {
        return (String::new(), false);
    }
    let mut buffer = Vec::new();
    if file.take(max_bytes).read_to_end(&mut buffer).is_err() {
        return (String::new(), false);
    }
    let mut text = String::from_utf8_lossy(&buffer).to_string();
    if start > 0
        && let Some(index) = text.find('\n')
    {
        text = text[index + 1..].to_string();
    }
    (text, start > 0)
}

/// First value of a query parameter (no percent-decoding: these are numbers).
fn query_arg<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    query.split('&').find_map(|pair| {
        let (name, value) = pair.split_once('=')?;
        (name == key).then_some(value)
    })
}

/// Decoded query value for text filters: URLSearchParams writes spaces as `+`.
fn query_text(query: &str, key: &str) -> Option<String> {
    query_arg(query, key)
        .filter(|value| !value.is_empty())
        .map(|value| decode_component(&value.replace('+', " ")))
}

/// Decodes `%XX` in a path segment. An IPv6 address travels as `%3A` in the URL.
fn decode_component(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && index + 2 < bytes.len()
            && let Ok(hex) = u8::from_str_radix(&value[index + 1..index + 3], 16)
        {
            out.push(hex);
            index += 3;
            continue;
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

/// Client IP. nginx appends `$remote_addr` at the end of `X-Forwarded-For`, so the last
/// entry is the only one the client cannot have forged; the first one is hostile input.
fn client_ip_from(headers: &hyper::HeaderMap) -> String {
    headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            v.split(',')
                .rfind(|part| !part.trim().is_empty())
                .map(str::trim)
        })
        .map(str::to_string)
        .or_else(|| {
            headers
                .get("x-real-ip")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        })
        .unwrap_or_default()
}

async fn data_plane(
    mut req: Request<Incoming>,
    app: Arc<App>,
) -> Result<Response<proxy::ProxyBody>, Infallible> {
    let host_id = req
        .headers()
        .get("x-host-id")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();

    if host_id.is_empty() {
        return Ok(proxy::json_error(
            StatusCode::BAD_REQUEST,
            "missing X-Host-Id header",
        ));
    }

    let Some(host) = app.hosts.get(&host_id).filter(|h| h.enabled) else {
        return Ok(proxy::json_error(
            StatusCode::BAD_GATEWAY,
            &format!("unknown or disabled host: {host_id}"),
        ));
    };

    let ip = client_ip_from(req.headers());

    // The address is on a challenge: nginx answered 418 and handed this one request over. The
    // core either lets it through (a pass cookie this installation signed for this visitor and
    // address) or answers the proof-of-work page; it is the proxy anyway, so a solved request
    // continues down the normal path with no second hop.
    if req.headers().contains_key("x-guaita-challenge") {
        match challenge_gate(&app, &ip, req).await {
            Ok(passed) => req = passed,
            Err(response) => return Ok(*response),
        }
    }

    let method = req.method().as_str().to_string();
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    let path_query = req
        .uri()
        .path_and_query()
        .map(|value| value.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let user_agent = req
        .headers()
        .get("user-agent")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_string();
    // Visitor identity. The cookie is checked against the client presenting it: a value issued to
    // another address or browser was copied, names nobody, and is replaced. Missing or invalid,
    // a fresh id is handed out, so the rules can tell one visitor from the neighbours sharing the
    // address. gRPC has no cookies, so it is left alone.
    let binding = crate::profile::binding(&ip, &user_agent);
    let (presented, copied) = verified_visitor(
        &app,
        cookie_value(req.headers(), crate::profile::COOKIE),
        &binding,
    );
    if let Some(id) = &copied {
        warn!(
            visitor = %id,
            ip = %ip,
            host = %host.id,
            "visitor cookie presented from another client: ignored"
        );
    }
    let mut profile_cookie: Option<String> = None;
    if presented.is_none() && !host.grpc {
        let id = crate::profile::new_id();
        if !id.is_empty() {
            let secure = req
                .headers()
                .get("x-forwarded-proto")
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| value.eq_ignore_ascii_case("https"));
            profile_cookie = Some(app.signer.set_cookie(&id, &binding, secure));
        }
    }
    // A cookie minted on this very request does not name anybody yet: the rules see an empty
    // profile, so the first strike counts against the address. From the next request on, the
    // cookie is presented and the visitor has its own count.
    let profile_id = presented.unwrap_or_default();
    let geo = app.geoip.lookup(&ip);
    let info = crate::rules::RequestInfo {
        host_id: &host.id,
        method: &method,
        path: &path,
        query: &query,
        client_ip: &ip,
        user_agent: &user_agent,
        profile: &profile_id,
        asn: geo.as_ref().and_then(|data| data.asn),
        asn_class: geo
            .as_ref()
            .map(|data| data.asn_class.as_str())
            .unwrap_or(""),
    };
    if copied.is_some() {
        record_rule_flow(&app, &host, &method, &path_query, &ip, "vid:copied", 200);
    }

    // A ban cuts in before rules are evaluated: that IP has nothing to do here anymore. The one
    // exception is the host that serves the panel itself — the operator's way back in — and only
    // for the local networks: a banned internet address stays out there too, or the exemption
    // would leave the sign-in open to whoever got blocked (the render does the same).
    let panel_host = host.serves_panel(app.admin_port);
    let local_source = crate::rules::is_allowlisted(&ip);
    if let Some(ban) = app
        .rules
        .is_banned(&ip)
        .filter(|_| !panel_host || !local_source)
    {
        let body = format!("IP blocked until {} ({})", ban.until_ms, ban.rule_name);
        record_rule_flow(&app, &host, &method, &path_query, &ip, "ban", 403);
        return Ok(attach_profile(
            plain_response(StatusCode::FORBIDDEN, &body),
            &profile_cookie,
        ));
    }

    // A blocked AS number is cut here on inspected hosts. nginx cannot filter by ASN, so hosts
    // without inspection get the ban from the traffic log instead.
    if !local_source
        && geo
            .as_ref()
            .and_then(|data| data.asn)
            .is_some_and(|asn| host.blocked_asns.contains(&asn))
    {
        let asn = geo.as_ref().and_then(|data| data.asn).unwrap_or(0);
        record_rule_flow(&app, &host, &method, &path_query, &ip, "asn", 403);
        return Ok(attach_profile(
            plain_response(StatusCode::FORBIDDEN, &format!("Blocked AS{asn}")),
            &profile_cookie,
        ));
    }
    let decision = app.rules.check_request(&info);
    if !matches!(decision, crate::rules::Decision::Pass) {
        let status = decision.status().unwrap_or(403);
        let rule_id = decision.rule_id().unwrap_or_default().to_string();
        let upstream = format!("regla:{rule_id}");
        record_rule_flow(&app, &host, &method, &path_query, &ip, &upstream, status);
        let response = match decision {
            crate::rules::Decision::Redirect { status, to, .. } => {
                let status = StatusCode::from_u16(status).unwrap_or(StatusCode::FOUND);
                match HeaderValue::from_str(&to) {
                    Ok(location) => Response::builder()
                        .status(status)
                        .header(hyper::header::LOCATION, location)
                        .body(empty_body())
                        .unwrap_or_else(|_| plain_response(StatusCode::FOUND, "")),
                    Err(_) => plain_response(StatusCode::FOUND, ""),
                }
            }
            crate::rules::Decision::Respond { status, body, .. } => plain_response(
                StatusCode::from_u16(status).unwrap_or(StatusCode::FORBIDDEN),
                &body,
            ),
            crate::rules::Decision::Pass => unreachable!("only entered when it is not Pass"),
        };
        return Ok(attach_profile(response, &profile_cookie));
    }

    // DOM rules: they apply to the upstream response body, never on gRPC or HEAD
    // (there the body does not exist and content-length is the response).
    let rewrites = if host.grpc || method == "HEAD" {
        Vec::new()
    } else {
        app.rules.rewrites(&info)
    };
    let rewrite = (!rewrites.is_empty()).then(|| crate::rules::RewritePlan {
        rewrites,
        host_id: host.id.clone(),
        client_ip: ip.clone(),
        method: method.clone(),
        path: path_query.clone(),
    });

    let response = proxy::forward(
        &app.upstream,
        &app.balancer,
        &host,
        req,
        app.flows.clone(),
        &ip,
        rewrite,
        Some(app.rules.clone()),
    )
    .await;

    // Behaviour-rule counters. With the traffic log on, the log is their source (it also sees the
    // `401` of nginx's basic auth, which never gets here); with it off, this is all that is left.
    if !app.logging.get().traffic
        && let Some(ban) = app
            .rules
            .observe_response(&info, response.status().as_u16())
    {
        warn!(
            ip = %ban.ip,
            rule = %ban.rule_name,
            until_ms = ban.until_ms,
            "IP banned by the rules"
        );
    }
    Ok(attach_profile(response, &profile_cookie))
}

/// The proof-of-work gate. `Ok(request)` means "the visitor already solved it": the request goes
/// on to be proxied. `Err(response)` is the page, or the redirect that hands out the pass.
async fn challenge_gate(
    app: &Arc<App>,
    ip: &str,
    req: Request<Incoming>,
) -> Result<Request<Incoming>, Box<Response<proxy::ProxyBody>>> {
    // The visitor identity is checked (or handed out) here too: the challenge is served on hosts
    // without inspection, and the pass has to name the visitor that solved it.
    let user_agent = req
        .headers()
        .get("user-agent")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_string();
    let binding = crate::profile::binding(ip, &user_agent);
    let (presented, copied) = verified_visitor(
        app,
        cookie_value(req.headers(), crate::profile::COOKIE),
        &binding,
    );
    if let Some(id) = &copied {
        warn!(
            visitor = %id,
            ip = %ip,
            "visitor cookie presented from another client: ignored"
        );
    }
    let secure = req
        .headers()
        .get("x-forwarded-proto")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.eq_ignore_ascii_case("https"));
    // A visitor with no cookie gets one now: the pass is bound to it and the rules can name it.
    let (visitor, profile_cookie) = match presented {
        Some(id) => (id, None),
        None => {
            let id = crate::profile::new_id();
            if id.is_empty() {
                (String::new(), None)
            } else {
                let cookie = app.signer.set_cookie(&id, &binding, secure);
                (id, Some(cookie))
            }
        }
    };
    let solved = cookie_value(req.headers(), crate::challenge::PASS_COOKIE)
        .is_some_and(|value| crate::challenge::pass_ok(&app.signer, &visitor, ip, value));
    if solved {
        return Ok(req);
    }

    if req.method() == Method::POST {
        // The form is two short fields: anything larger is not a solution.
        let (parts, body) = req.into_parts();
        let body = Limited::new(body, 8 * 1024);
        let bytes = match body.collect().await {
            Ok(collected) => collected.to_bytes(),
            Err(_) => return Err(Box::new(plain_response(StatusCode::BAD_REQUEST, ""))),
        };
        let token = form_field(&bytes, "token").unwrap_or_default();
        let solution = form_field(&bytes, "solution").unwrap_or_default();
        let valid = crate::challenge::token_expiry(&app.signer, ip, &token).is_some()
            && crate::challenge::solution_ok(&token, &solution);
        if valid {
            // Back to exactly what was asked for: the form posts to the same URI, so a path and a
            // query are all there is (no host to be talked into).
            let target = parts
                .uri
                .path_and_query()
                .map(|value| value.as_str().to_string())
                .unwrap_or_else(|| "/".to_string());
            let mut response = Response::builder()
                .status(StatusCode::SEE_OTHER)
                .header("location", target)
                .header("cache-control", "no-store")
                .body(empty_body())
                .unwrap_or_else(|_| plain_response(StatusCode::FOUND, ""));
            let pass = crate::challenge::pass_cookie(&app.signer, &visitor, ip, secure);
            for cookie in [Some(pass), profile_cookie].into_iter().flatten() {
                if let Ok(value) = HeaderValue::from_str(&cookie) {
                    response
                        .headers_mut()
                        .append(hyper::header::SET_COOKIE, value);
                }
            }
            return Err(Box::new(response));
        }
        // A wrong or expired solution is not an offence: the page is served again.
    }

    let ttl = app
        .rules
        .challenge_for(ip, &visitor)
        .map(|entry| {
            entry
                .until_ms
                .saturating_sub(crate::rules::now_ms())
                .max(60_000)
                / 1000
        })
        .unwrap_or(crate::challenge::DEFAULT_TTL_S);
    let token = crate::challenge::token(&app.signer, ip, ttl);
    Err(Box::new(attach_profile(
        html_response(StatusCode::OK, &crate::challenge::page(&token)),
        &profile_cookie,
    )))
}

/// One field of an `application/x-www-form-urlencoded` body.
fn form_field(body: &[u8], name: &str) -> Option<String> {
    let text = std::str::from_utf8(body).ok()?;
    for pair in text.split('&') {
        let Some((key, value)) = pair.split_once('=') else {
            continue;
        };
        if key == name {
            return Some(decode_component(value));
        }
    }
    None
}

fn html_response(status: StatusCode, body: &str) -> Response<proxy::ProxyBody> {
    let bytes = Bytes::from(body.to_string());
    let body = Full::new(bytes).map_err(|never| -> proxy::BoxError { match never {} });
    Response::builder()
        .status(status)
        .header("content-type", "text/html; charset=utf-8")
        .header("cache-control", "no-store")
        .body(BoxBody::new(body))
        .unwrap_or_else(|_| plain_response(status, ""))
}

/// Adds the visitor cookie to a response when the request did not carry one. Appended, never
/// replaced: the app's own `Set-Cookie` headers keep working.
fn attach_profile(
    mut response: Response<proxy::ProxyBody>,
    cookie: &Option<String>,
) -> Response<proxy::ProxyBody> {
    if let Some(cookie) = cookie
        && let Ok(value) = HeaderValue::from_str(cookie)
    {
        response
            .headers_mut()
            .append(hyper::header::SET_COOKIE, value);
    }
    response
}

/// Rules over the traffic log.
///
/// nginx's log is the record of what it actually answered, so it is the source for the status
/// rules on every host —including nginx's own `401`, which never reaches the core— and for the
/// ban/log rules of hosts without inspection. A host with inspection counts them on the way in, so
/// [`crate::rules::RuleStore::observe_log`] skips them here.
fn rules_from_log(app: &Arc<App>, sample: &crate::stats::Sample<'_>) {
    // The old compact format carries neither the address nor the method: nothing to attribute.
    let (Some(ip), Some(method)) = (sample.ip, sample.method) else {
        return;
    };
    let Some((host_id, inspect)) = app.hosts.route_for(sample.host) else {
        return;
    };
    // The cookie in the log is a claim until the signature is checked against the client: an id
    // this installation did not sign (or one issued to another address or browser) names
    // nobody, so a forged header cannot get a stranger counted, challenged or banned.
    let binding = crate::profile::binding(ip, sample.agent.unwrap_or(""));
    let (valid, copied) = verified_visitor(app, sample.vid, &binding);
    if let Some(id) = &copied {
        warn!(
            visitor = %id,
            ip = %ip,
            host = %host_id,
            "visitor cookie presented from another client (in the log): ignored"
        );
    }
    let profile = valid.unwrap_or_default();
    let geo = app.geoip.lookup(ip);
    let info = crate::rules::RequestInfo {
        host_id: &host_id,
        method,
        path: sample.uri.unwrap_or("/"),
        query: sample.query.unwrap_or(""),
        client_ip: ip,
        user_agent: sample.agent.unwrap_or(""),
        profile: &profile,
        asn: geo.as_ref().and_then(|data| data.asn),
        asn_class: geo
            .as_ref()
            .map(|data| data.asn_class.as_str())
            .unwrap_or(""),
    };
    // Hosts without inspection do not pass through the core: a blocked AS is applied by banning
    // the address from the log (a few seconds later) instead of cutting the request.
    if !inspect
        && !crate::rules::is_allowlisted(ip)
        && let Some(host) = app.hosts.get(&host_id)
        && let Some(asn) = geo.as_ref().and_then(|data| data.asn)
        && host.blocked_asns.contains(&asn)
        && !app
            .rules
            .is_banned(ip)
            .is_some_and(|ban| ban.rule_id == "asn-block")
        && let Ok(ban) = app.rules.ban_system(
            ip,
            86_400,
            "asn-block",
            "Blocked ASN",
            &format!("Blocked AS{asn} on {}", host.hostname),
        )
    {
        warn!(ip = %ban.ip, asn, host = %host.hostname, "banned by a blocked ASN (from the log)");
        app.notify.dispatch(crate::notify::Event::ban(&ban));
        app.kernel_ban(&ban);
        app.cloudflare.mark_dirty();
    }
    // nginx answered 401 itself (no upstream behind it) on a host whose Access list asks for
    // basic auth: the password was wrong before the app was ever reached.
    let access_auth = sample.status == 401
        && sample.upstream_status.is_none()
        && app
            .hosts
            .get(&host_id)
            .is_some_and(|host| app.access.resolve(&host).needs_auth());
    if let Some(ban) = app
        .rules
        .observe_log(&info, sample.status, inspect, access_auth)
    {
        warn!(
            ip = %ban.ip,
            rule = %ban.rule_name,
            until_ms = ban.until_ms,
            "IP banned by the rules (from the log)"
        );
        app.notify.dispatch(crate::notify::Event::ban(&ban));
        app.kernel_ban(&ban);
        app.cloudflare.mark_dirty();
    }
}

/// Log lines as the simulator sees them. The host arrives by name and the rules need the id, so
/// it goes through the same lookup as the live path.
fn log_samples(
    app: &App,
    entries: Vec<crate::stats::LogEntry>,
) -> Vec<crate::rules::RequestSample> {
    entries
        .into_iter()
        .map(|entry| crate::rules::RequestSample {
            host_id: app
                .hosts
                .route_for(&entry.host)
                .map(|(id, _)| id)
                .unwrap_or_default(),
            method: entry.method,
            path: entry.path,
            query: entry.query,
            profile: {
                let binding = crate::profile::binding(&entry.ip, &entry.agent);
                app.signer.verify(&entry.vid, &binding).unwrap_or_default()
            },
            client_ip: entry.ip,
            agent: entry.agent,
            status: Some(entry.status),
            at_ms: entry.ts_ms,
        })
        .collect()
}

/// The core's own flows, as a fallback for the simulator when the log has nothing usable. They do
/// not carry the user agent, so an agent rule can only be simulated from the log.
fn flow_samples(flows: Vec<crate::flows::FlowSummary>) -> Vec<crate::rules::RequestSample> {
    flows
        .into_iter()
        .map(|flow| crate::rules::RequestSample {
            host_id: flow.host_id,
            method: flow.method,
            // The flow carries the query inside `path`; the simulator splits it.
            path: flow.path,
            query: String::new(),
            profile: String::new(),
            client_ip: flow.client_ip,
            agent: String::new(),
            status: flow.status,
            at_ms: flow.started_at_ms,
        })
        .collect()
}

/// Logs a request that never reached the upstream in the flow viewer.
fn record_rule_flow(
    app: &App,
    host: &crate::hosts::Host,
    method: &str,
    path: &str,
    ip: &str,
    upstream: &str,
    status: u16,
) {
    if !host.inspect {
        return;
    }
    let id = app
        .flows
        .begin_with_client(&host.id, method, path, upstream, Vec::new(), ip);
    app.flows.finish(id, status, Vec::new(), 0);
}

fn empty_body() -> proxy::ProxyBody {
    BoxBody::new(Full::new(Bytes::new()).map_err(|never| -> proxy::BoxError { match never {} }))
}

fn plain_response(status: StatusCode, body: &str) -> Response<proxy::ProxyBody> {
    let bytes = Bytes::from(body.to_string());
    let body = Full::new(bytes).map_err(|never| -> proxy::BoxError { match never {} });
    Response::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8")
        .body(BoxBody::new(body))
        .unwrap_or_else(|_| Response::new(empty_body()))
}

/// Serves a data plane connection. Accepts HTTP/1.1 and h2c (prior knowledge): nginx
/// uses the former for `proxy_pass` and the latter for `grpc_pass`.
pub async fn serve_data_connection<S>(stream: S, app: Arc<App>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let service = service_fn(move |req| data_plane(req, app.clone()));
    if let Err(err) = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
        .serve_connection_with_upgrades(TokioIo::new(stream), service)
        .await
    {
        tracing::debug!(error = %err, "data connection closed");
    }
}

/// Serves the administration API (TCP loopback in production, ephemeral in tests).
pub async fn serve_api(listener: TcpListener, app: Arc<App>) {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(err) => {
                warn!(error = %err, "accept on the API");
                continue;
            }
        };
        let app = app.clone();
        tokio::spawn(async move {
            let service = service_fn(move |req| handle(req, app.clone()));
            if let Err(err) = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await
            {
                tracing::debug!(error = %err, peer = %peer, "API connection closed");
            }
        });
    }
}

async fn serve_data_plane(listener: UnixListener, app: Arc<App>) {
    loop {
        let (stream, _) = match listener.accept().await {
            Ok(v) => v,
            Err(err) => {
                warn!(error = %err, "accept on the data plane");
                continue;
            }
        };
        let app = app.clone();
        tokio::spawn(serve_data_connection(stream, app));
    }
}

/// Conditions worth a notification, checked once a minute. A condition is announced when it
/// appears and forgotten when it clears: the same broken tunnel does not ring every minute.
/// Runs the active upstream checks every 30 seconds and folds them into the store the host and
/// stream lists read. It never blocks a request and never touches nginx.
fn spawn_probes(app: Arc<App>) {
    tokio::spawn(async move {
        loop {
            let targets = crate::probes::collect_targets(&app.hosts.list(), &app.streams.enabled());
            app.probes.check_all(targets).await;
            tokio::time::sleep(crate::probes::INTERVAL).await;
        }
    });
}

fn spawn_watchdog(app: Arc<App>) {
    tokio::spawn(async move {
        let mut announced: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut ticks: u64 = 0;
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            ticks += 1;
            let mut events: Vec<crate::notify::Event> = Vec::new();

            let tunnel = app.tunnel.status();
            if tunnel.enabled
                && !tunnel.running
                && let Some(detail) = tunnel.last_error.clone().or_else(|| {
                    tunnel
                        .fatal
                        .then(|| "cloudflared is not running".to_string())
                })
            {
                events.push(crate::notify::Event::new(
                    "tunnel",
                    "error",
                    "Cloudflare Tunnel is down",
                    detail,
                ));
            }

            if let Some(error) = app.nginx.status().last_error {
                events.push(crate::notify::Event::new(
                    "nginx",
                    "error",
                    "nginx rejected the configuration",
                    error,
                ));
            }

            // The disk Guaita writes its logs and data to, once it reaches the alert percentage.
            let prefs = app.logging.get();
            if let Some(storage) = crate::logging::disk_usage(&app.nginx.log_dir(), &prefs)
                && storage.level != "ok"
            {
                events.push(crate::notify::Event::new(
                    "disk",
                    if storage.level == "critical" {
                        "error"
                    } else {
                        "warning"
                    },
                    format!("Disk {}% full on {}", storage.used_percent, storage.path),
                    format!(
                        "{} MB left for logs and data: lower the retention or free space.",
                        storage.avail_bytes / (1024 * 1024)
                    ),
                ));
            }

            // A certificate that expires within a week, while the host still serves TLS.
            let now_s = crate::feed::now_ms() / 1000;
            for host in app.hosts.list() {
                if !host.enabled || !host.tls {
                    continue;
                }
                let Some(info) = app.certs.info(&host.id) else {
                    continue;
                };
                let days = info.not_after.saturating_sub(now_s) / 86_400;
                if days < 7 {
                    events.push(crate::notify::Event::new(
                        &format!("cert:{}", host.id),
                        "warning",
                        format!("Certificate for {} expires in {} days", host.hostname, days),
                        "Renew it, or turn ACME on and let Guaita do it.",
                    ));
                }
            }

            // Community lists: every six hours at most, and never in a tight loop.
            if ticks.is_multiple_of(360) {
                let done = app.lists.refresh_enabled(&app.rules).await;
                if done > 0 {
                    info!(sources = done, "community lists refreshed");
                }
            }

            // Cloudflare: one write per burst. A 429 means a write is still in flight, so the
            // flag stays set and this tries again on the next tick.
            if app.cloudflare.pending() {
                let bans = app.rules.bans();
                match app.cloudflare.sync(&bans).await {
                    Ok(count) => tracing::info!(addresses = count, "ban list pushed to Cloudflare"),
                    Err(err) => {
                        tracing::warn!(error = %err, "the Cloudflare list could not be updated")
                    }
                }
            }

            events.extend(app.probes.down_events());

            let active: std::collections::HashSet<String> =
                events.iter().map(|event| event.key.clone()).collect();
            for event in events {
                if !announced.contains(&event.key) {
                    app.notify.dispatch(event);
                }
            }
            announced = active;
        }
    });
}

/// Starts the API and the data plane, writes the nginx configuration and waits for a signal.
pub async fn run(config: Config) -> Result<(), Box<dyn std::error::Error>> {
    let app = App::create(&config);
    if let Some(user) = app.dev_user.as_deref() {
        warn!(
            user,
            "GUAITA_DEV_NO_AUTH is on (debug build): the panel login is bypassed as this administrator"
        );
    }
    info!(
        path = %config.hosts_path.display(),
        hosts = app.hosts.list().len(),
        "hosts loaded"
    );

    // The configuration is written before listening: the entrypoint starts nginx with this file.
    let payload = app.apply().await;
    match payload["ok"].as_bool() {
        Some(true) => info!(
            conf = %config.conf_path.display(),
            generation = payload["nginx"]["generation"].as_u64().unwrap_or(0),
            "nginx configuration applied"
        ),
        _ => warn!(
            error = %payload["error"].as_str().unwrap_or("unknown"),
            "could not apply the configuration at startup"
        ),
    }

    tokio::spawn(renew_loop(Arc::clone(&app)));
    tokio::spawn(crate::backup::backup_loop(app.data_dir.clone()));
    spawn_probes(Arc::clone(&app));
    // Public address for the diagram; it never blocks a request or the startup.
    crate::publicip::spawn(&app.public_ip);
    // Cloudflare Tunnel: starts the child when configured and enabled, and restarts it with backoff.
    app.tunnel.supervise();
    // GeoLite2: refreshes the databases weekly when a MaxMind key is stored; never blocks boot.
    Arc::clone(&app.geoip).spawn_updater();
    // Bans, expiring certificates, a broken tunnel or configuration: told once, then forgotten.
    spawn_watchdog(Arc::clone(&app));
    // A reboot empties the kernel sets: put back what the edge already has, when the sink is on.
    if app.firewall.enabled() {
        let firewall = Arc::clone(&app.firewall);
        let bans = app.rules.bans();
        let ports = vec![
            app.hosts_port.load(Ordering::Relaxed),
            app.https_port.load(Ordering::Relaxed),
        ];
        tokio::task::spawn_blocking(move || match firewall.apply(&bans, &ports) {
            Ok(count) => info!(addresses = count, "kernel ban set restored"),
            Err(err) => warn!(error = %err, "the kernel ban set could not be restored"),
        });
    }
    // Traffic history and rules: nginx appends one line per request to this file.
    app.watch_traffic_log(config.data_dir.join("logs/nginx-traffic.log"));
    // Structured error log: grouped into problems without touching the raw file.
    Arc::clone(&app.errors).spawn_tailer(config.data_dir.join("logs/nginx-error.log"));
    // nginx's own counters (connections) over its Unix socket; never blocks anything.
    Arc::clone(&app.stats).spawn_nginx_status(app.nginx.status_sock_path());

    let api = TcpListener::bind(&config.api_addr).await?;
    info!(addr = %config.api_addr, "administration API listening");

    if let Some(parent) = config.sock_path.parent() {
        std::fs::create_dir_all(parent).ok();
    }
    match std::fs::remove_file(&config.sock_path) {
        Ok(_) => tracing::debug!("previous socket removed"),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => warn!(error = %err, "could not remove the previous socket"),
    }
    let data = UnixListener::bind(&config.sock_path)?;
    // nginx runs its workers as www-data: it needs write permission to connect.
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&config.sock_path, std::fs::Permissions::from_mode(0o666))?;
    }
    info!(path = %config.sock_path.display(), "data plane listening (Unix socket)");

    let (hosts_port, https_port) = app.public_ports();
    let snapshot = crate::net::snapshot(
        config.admin_port,
        hosts_port,
        https_port,
        &app.network.get(),
        app.public_ip.get(),
    );
    match &snapshot.suggested {
        Some(suggested) => info!(
            iface = %suggested.name,
            ip = %suggested.address,
            url = %suggested.url,
            "suggested local access"
        ),
        None => info!("no usable LAN IPv4 detected"),
    }

    tokio::spawn(serve_api(api, app.clone()));
    tokio::spawn(bans_loop(app.clone()));
    tokio::spawn(serve_data_plane(data, app));

    let mut term = signal(SignalKind::terminate())?;
    tokio::select! {
        _ = tokio::signal::ctrl_c() => info!("SIGINT, exiting"),
        _ = term.recv() => info!("SIGTERM, exiting"),
    }

    std::fs::remove_file(&config.sock_path).ok();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::header::HeaderValue;

    fn headers(pairs: &[(&str, &str)]) -> hyper::HeaderMap {
        let mut map = hyper::HeaderMap::new();
        for (name, value) in pairs {
            map.append(
                hyper::header::HeaderName::from_bytes(name.as_bytes()).expect("name"),
                HeaderValue::from_str(value).expect("value"),
            );
        }
        map
    }

    #[test]
    fn takes_the_last_xff_entry() {
        // A client can send whatever it likes up front: nginx appends the real IP at the end.
        let map = headers(&[("x-forwarded-for", "9.9.9.9, 8.8.8.8, 10.0.0.5")]);
        assert_eq!(client_ip_from(&map), "10.0.0.5");
    }

    #[test]
    fn a_log_line_belongs_to_the_host_it_names() {
        let access = "app.example.com 1.2.3.4 - - [13/Dec/2026:15:00:00 +0100] \"GET / HTTP/1.1\" 200 512 0.002 \"-\" \"curl\"";
        assert!(line_names_host("access", access, "app.example.com"));
        assert!(!line_names_host("access", access, "other.example.com"));
        // A line written before the format carried `$host` starts with the client address: it
        // cannot belong to the host, so it stays in the whole-server view.
        assert!(!line_names_host(
            "access",
            "1.2.3.4 - - [13/Dec/2026:15:00:00 +0100] \"GET / HTTP/1.1\" 200 512",
            "app.example.com"
        ));

        let error = "2026/12/13 15:00:00 [error] 25#25: *1 open() failed, request: \"GET /x HTTP/1.1\", host: \"app.example.com\"";
        assert!(line_names_host("error", error, "app.example.com"));
        assert!(!line_names_host("error", error, "app.example.co"));
        // A reload failure names no host: it is not shown as if it were that host's fault.
        assert!(!line_names_host(
            "error",
            "2026/12/13 15:00:00 [emerg] 25#25: unknown directive \"foo\" in /data/nginx/nginx.conf:12",
            "app.example.com"
        ));
    }

    #[test]
    fn ignores_empty_xff_entries() {
        let map = headers(&[("x-forwarded-for", " , 192.0.2.7 , ")]);
        assert_eq!(client_ip_from(&map), "192.0.2.7");
    }

    #[test]
    fn uses_x_real_ip_when_there_is_no_xff() {
        let map = headers(&[("x-real-ip", "192.0.2.9")]);
        assert_eq!(client_ip_from(&map), "192.0.2.9");
    }

    #[test]
    fn without_headers_it_returns_empty() {
        assert_eq!(client_ip_from(&hyper::HeaderMap::new()), "");
        assert_eq!(client_ip_from(&headers(&[("x-forwarded-for", "")])), "");
    }
}

/// Renewal margin: 30 days before expiry.
pub const RENEW_BEFORE: u64 = 30 * 24 * 3600;

/// Is a renewal due? Always without a certificate; with one, when less than [`RENEW_BEFORE`] remains.
pub fn needs_renewal(not_after: Option<u64>, now: u64) -> bool {
    match not_after {
        Some(not_after) => not_after.saturating_sub(now) < RENEW_BEFORE,
        None => true,
    }
}

/// Does this host request issuance or renewal in this pass? Disabled hosts do not serve the
/// HTTP-01 challenge, so requesting for them only burns quota and clutters the log.
fn should_renew(host: &crate::hosts::Host, not_after: Option<u64>, now: u64) -> bool {
    // Manual DNS-01 cannot renew unattended: the panel warns about expiry and the operator
    // finishes it from the certificate tab.
    if host.acme_challenge == crate::hosts::AcmeChallenge::Dns && host.dns_account.trim().is_empty()
    {
        return false;
    }
    host.acme && host.enabled && needs_renewal(not_after, now)
}

/// Renews every 6 h the ACME certificates expiring in less than 30 days.
///
/// The first pass is immediate: hosts with `acme: true` and no certificate are issued at
/// startup, without waiting six hours. A disabled host does not serve the http-01 challenge, so it
/// is not retried. That way ticking the box and waiting is enough, and saving does not depend on
/// Let's Encrypt answering.
/// Dumps the active bans to nginx's `geo` map in batches: one cycle every 5 s, at most
/// 8 reloads per minute. The core blocks instantly; this only moves the cut forward to the edge,
/// so a banned IP does not even reach the socket connection.
async fn bans_loop(app: Arc<App>) {
    let mut tick = tokio::time::interval(Duration::from_secs(5));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut reloads: Vec<Instant> = Vec::new();
    loop {
        tick.tick().await;
        let now = Instant::now();
        reloads.retain(|at| now.duration_since(*at) < Duration::from_secs(60));
        if reloads.len() >= 8 {
            warn!("nginx reload cap per minute reached: bans wait for the next cycle");
            continue;
        }
        let ips: Vec<String> = app.rules.bans().into_iter().map(|ban| ban.ip).collect();
        let challenges = app.rules.challenged_ips();
        let challenged_vids = app.rules.challenged_vids();
        let count = ips.len();
        let nginx = app.nginx.clone();
        match tokio::task::spawn_blocking(move || {
            nginx.apply_bans(&ips, &challenges, &challenged_vids)
        })
        .await
        {
            Ok(Ok(Some(state))) => {
                reloads.push(Instant::now());
                info!(
                    generation = state.generation,
                    bans = count,
                    "bans applied in nginx"
                );
            }
            // No change in the map means no reload to count.
            Ok(Ok(None)) => {}
            Ok(Err(err)) => warn!(error = %err, "could not apply bans in nginx"),
            Err(err) => warn!(error = %err, "bans task cancelled"),
        }
    }
}

pub async fn renew_loop(app: Arc<App>) {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    let mut primera = true;
    loop {
        if !primera {
            tokio::time::sleep(Duration::from_secs(6 * 3600)).await;
        }
        primera = false;
        let ahora = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        for host in app.hosts.list() {
            let caduca = app.certs.info(&host.id).map(|info| info.not_after);
            if !should_renew(&host, caduca, ahora) {
                continue;
            }
            match app.acme.issue(&host, None).await {
                Ok(detalle) => {
                    tracing::info!(host = %host.id, %detalle, "ACME certificate renewed");
                    app.audit.record(
                        None,
                        "cert.renew",
                        &host.id,
                        &format!("{} · {detalle}", host.hostname),
                        "-",
                    );
                    app.note_acme(&host.id, Ok(&detalle));
                    let payload = app.apply().await;
                    if let Some(err) = payload.get("error").and_then(|value| value.as_str()) {
                        tracing::warn!(host = %host.id, %err, "could not apply after ACME");
                    }
                }
                Err(err) => {
                    tracing::warn!(host = %host.id, error = %err, "ACME failed");
                    app.note_acme(&host.id, Err(&err));
                }
            }
        }
    }
}

#[cfg(test)]
mod acme_renew_tests {
    use super::{RENEW_BEFORE, needs_renewal, should_renew};

    #[test]
    fn without_a_certificate_it_renews() {
        assert!(needs_renewal(None, 1_000));
    }

    #[test]
    fn expiring_soon_needs_renewal() {
        let ahora = 1_000_000;
        assert!(needs_renewal(Some(ahora + RENEW_BEFORE - 60), ahora));
    }

    #[test]
    fn far_from_expiry_it_does_nothing() {
        let ahora = 1_000_000;
        assert!(!needs_renewal(Some(ahora + RENEW_BEFORE + 86_400), ahora));
    }

    #[test]
    fn already_expired_needs_renewal() {
        assert!(needs_renewal(Some(500), 1_000_000));
    }

    fn host(acme: bool, enabled: bool) -> crate::hosts::Host {
        crate::hosts::Host {
            id: "web".into(),
            hostname: "web.ejemplo.com".into(),
            aliases: vec![],
            upstream: "http://127.0.0.1:3000".into(),
            upstreams: vec![],
            balance: crate::hosts::Balance::RoundRobin,
            inspect: true,
            grpc: false,
            tls: true,
            acme,
            enabled,
            snippet: String::new(),
            response: crate::hosts::ResponseMode::Proxy,
            redirect_to: String::new(),
            redirect_code: 302,
            html: String::new(),
            is_default: false,
            ..crate::hosts::Host::default()
        }
    }

    #[test]
    fn a_disabled_host_does_not_request_acme() {
        // Without a vhost there is no challenge `location`: validation would fail on every pass.
        assert!(!should_renew(&host(true, false), None, 1_000_000));
        assert!(should_renew(&host(true, true), None, 1_000_000));
    }

    #[test]
    fn without_acme_nothing_is_requested() {
        assert!(!should_renew(&host(false, true), None, 1_000_000));
    }

    #[test]
    fn a_valid_certificate_is_not_renewed() {
        let ahora = 1_000_000;
        assert!(!should_renew(
            &host(true, true),
            Some(ahora + RENEW_BEFORE + 86_400),
            ahora
        ));
        assert!(should_renew(
            &host(true, true),
            Some(ahora + RENEW_BEFORE - 60),
            ahora
        ));
    }
}
