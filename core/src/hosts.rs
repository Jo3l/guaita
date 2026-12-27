// SPDX-License-Identifier: GPL-3.0-only
//! Hosts managed by the panel. At this stage they are persisted in `hosts.json`; in F2.1 they move
//! to SQLite with the rest of the model, but the API and the generator do not change.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

/// Fixed id of the wildcard host. It is the nginx `default_server` and cannot be deleted.
pub const DEFAULT_HOST_ID: &str = "default";

/// A host target. With a single target everything stays as before; with several, the balancing is
/// done by nginx (inspection off) or by the core (inspection on).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpstreamTarget {
    /// `http://host:port`, `https://host:port` or `unix:/path.sock`.
    pub url: String,
    #[serde(default = "default_weight")]
    pub weight: u32,
    /// Only used when the primary targets are down or taken out of rotation.
    #[serde(default)]
    pub backup: bool,
}

/// How traffic is balanced across several targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Balance {
    /// Smooth weighted balancing (the nginx default).
    #[default]
    RoundRobin,
    /// To the target with the fewest in-flight requests.
    LeastConn,
    /// Same client IP, same target.
    IpHash,
}

/// What nginx does with the host's requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseMode {
    /// Forwards to the upstream (or to the core if inspection is on).
    #[default]
    Proxy,
    /// Responds 404 without touching any upstream.
    NotFound,
    /// Closes the connection without a response (nginx 444).
    NoResponse,
    /// Redirects to another URL with a 3xx.
    Redirect,
    /// Returns custom HTML with a 200.
    Html,
}

/// Maximum targets per host: more than this means the routing is misconfigured.
pub const MAX_UPSTREAMS: usize = 16;

/// Maximum response HTML: a huge `server{}` ends up costing on every reload.
pub const MAX_HTML_BYTES: usize = 256 * 1024;

fn default_weight() -> u32 {
    1
}

fn default_true() -> bool {
    true
}

fn default_redirect_code() -> u16 {
    302
}

/// What a custom location does: proxy to a target, refuse every visitor, or refuse everyone
/// outside the local networks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocationAccess {
    /// Forward to `upstream` (the original behaviour).
    #[default]
    Proxy,
    /// Only the local networks (loopback and private ranges) may enter.
    LanOnly,
    /// Nobody may enter: the path answers 403.
    Deny,
}

/// Path with its own target, served before the host's `location /` (custom
/// location): `/api` to another port, `/static` to a CDN, a `unix:` to a local service.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Location {
    /// Path prefix (`/api`) or exact match (`= /health`). Always starts with `/` or `= /`.
    pub path: String,
    /// `http://host:puerto`, `https://host:puerto` o `unix:/ruta.sock`. Empty for `lan_only`
    /// and `deny`.
    #[serde(default)]
    pub upstream: String,
    /// What this location does. Old documents carry no field: they proxy.
    #[serde(default)]
    pub access: LocationAccess,
    /// `proxy_pass` with a trailing slash: the matched prefix is removed before forwarding.
    #[serde(default)]
    pub strip_prefix: bool,
    #[serde(default)]
    pub options: UpstreamOptions,
}

/// How nginx talks to the upstream. Zero means "leave nginx's default alone" and is skipped in the
/// render, so an empty struct keeps the generated config as before — with one exception:
/// `max_body_kib` at 0 still emits the product default on a host (see `DEFAULT_MAX_BODY_KIB`),
/// because nginx's own 1 MiB is not a usable answer for an app that receives uploads.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpstreamOptions {
    /// `proxy_connect_timeout` in ms. 0 = nginx default (60 s).
    #[serde(default)]
    pub connect_timeout_ms: u32,
    /// `proxy_read_timeout` in ms. 0 = the host default (1 h, meant for WebSockets).
    #[serde(default)]
    pub read_timeout_ms: u32,
    /// `proxy_send_timeout` in ms. 0 = nginx default (60 s).
    #[serde(default)]
    pub send_timeout_ms: u32,
    /// `client_max_body_size` in KiB. 0 = the render's default, `DEFAULT_MAX_BODY_KIB` (10 MiB):
    /// nginx's own 1 MiB answers an ordinary upload with a 413, and a proxy that rejects the body of
    /// a real app is not a default, it is a defect. A custom location left at 0 emits nothing and
    /// inherits whatever the host set.
    #[serde(default)]
    pub max_body_kib: u64,
    /// `false` accepts a self-signed or mismatched certificate on an `https://` upstream.
    #[serde(default = "default_true")]
    pub verify_tls: bool,
    /// SNI to present on an `https://` upstream. Empty = the target's host.
    #[serde(default)]
    pub sni: String,
    /// `proxy_next_upstream`: retry another server of the pool when one cannot answer.
    #[serde(default)]
    pub retry_next: bool,
}

impl Default for UpstreamOptions {
    fn default() -> Self {
        Self {
            connect_timeout_ms: 0,
            read_timeout_ms: 0,
            send_timeout_ms: 0,
            max_body_kib: 0,
            verify_tls: true,
            sni: String::new(),
            retry_next: false,
        }
    }
}

/// Header added to the request sent to the app or to the response given to the visitor.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Header {
    /// Header name (`X-Real-IP`, `X-Frame-Options`).
    pub name: String,
    /// Value. nginx variables such as `$host` are expanded by nginx.
    pub value: String,
    /// `true` = response header; `false` = request header.
    #[serde(default)]
    pub response: bool,
}

/// Where the `Host` and `Origin` headers sent to the app come from. Apps compare the two
/// (code-server rejects the WebSocket handshake with 403 when they differ), so both travel
/// together. `external` is the default: the browser's own values reach the app untouched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OriginMode {
    /// The app's own address: `Host` and `Origin` carry the upstream's scheme and authority.
    Internal,
    /// The browser's: both arrive as sent, nothing is rewritten.
    #[default]
    External,
    /// A literal written by the operator (`https://app.example.com`).
    Custom,
}

/// `Origin` presented to the app.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Origin {
    #[serde(default)]
    pub mode: OriginMode,
    /// Literal used by `custom`. Empty removes the header.
    #[serde(default)]
    pub value: String,
}

/// Where the `X-Forwarded-Host` sent to the app comes from. It is the third header a
/// trusted-proxy app consults — `Forwarded`, then `X-Forwarded-Host`, then `Host` — so a value
/// that disagrees with the pair above breaks the Origin check while the page still loads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForwardedHostMode {
    /// The browser's, port included (`$http_host`).
    #[default]
    Client,
    /// The app's own address, so it agrees with `origin: internal`.
    Internal,
    /// A literal written by the operator (`app.example.com`).
    Custom,
}

/// `X-Forwarded-Host` presented to the app.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ForwardedHost {
    #[serde(default)]
    pub mode: ForwardedHostMode,
    /// Literal used by `custom`. Empty removes the header.
    #[serde(default)]
    pub value: String,
}

/// Maximum locations per host.
pub const MAX_LOCATIONS: usize = 20;

/// Maximum size of the client CA bundle: a chain, not a store.
pub const MAX_CLIENT_CA_BYTES: usize = 256 * 1024;

/// Request limits per client IP (nginx `limit_req` / `limit_conn`). 0 = disabled.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Limits {
    /// Requests per second allowed per client IP.
    #[serde(default)]
    pub rps: u32,
    /// Extra requests accepted at once (served immediately, not queued).
    #[serde(default)]
    pub burst: u32,
    /// Simultaneous connections per client IP.
    #[serde(default)]
    pub connections: u32,
    /// Counts and logs without rejecting (only affects the request rate).
    #[serde(default)]
    pub dry_run: bool,
    /// Requests per second **per visitor** (the `guaita_vid` cookie), in its own zone. A house
    /// behind one address and a whole CGNAT share the per-IP counter, so the per-IP rate has to be
    /// loose enough for a family; this one can be tight.
    #[serde(default)]
    pub profile_rps: u32,
    /// Extra requests accepted at once, per visitor.
    #[serde(default)]
    pub profile_burst: u32,
    /// Simultaneous connections per visitor.
    #[serde(default)]
    pub profile_connections: u32,
}

impl Limits {
    /// Any per-address limit is active: zones must be declared in `http{}`.
    pub fn rates(&self) -> bool {
        self.rps > 0 || self.connections > 0
    }

    /// Any per-visitor limit is active: its own zones, its own key.
    pub fn profile_rates(&self) -> bool {
        self.profile_rps > 0 || self.profile_connections > 0
    }
}

/// Delegated authentication: nginx `auth_request` against oauth2-proxy, Authelia or similar.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ForwardAuth {
    /// Verification endpoint (`http://127.0.0.1:4181/verify`). Empty = disabled.
    #[serde(default)]
    pub url: String,
    /// Where to send the browser on 401. Empty = return the 401 as is.
    #[serde(default)]
    pub login_url: String,
    /// Timeout for the subrequest in ms. 0 = 2000.
    #[serde(default)]
    pub timeout_ms: u32,
}

impl ForwardAuth {
    pub fn enabled(&self) -> bool {
        !self.url.trim().is_empty()
    }
}

/// Client certificate requirement (mTLS).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientTlsMode {
    #[default]
    Off,
    /// The certificate is requested and validated when present.
    Optional,
    /// The handshake fails without a valid certificate.
    Required,
}

/// mTLS: the client must present a certificate signed by the configured CA.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ClientTls {
    #[serde(default)]
    pub mode: ClientTlsMode,
    /// PEM bundle of the CA (or CAs) that sign the client certificates.
    #[serde(default)]
    pub ca_pem: String,
    /// Pass `X-Client-Verify` and `X-Client-DN` to the app.
    #[serde(default)]
    pub headers: bool,
}

impl ClientTls {
    /// A mode with no CA has nothing to verify against: the render would fail.
    pub fn enabled(&self) -> bool {
        self.mode != ClientTlsMode::Off && !self.ca_pem.trim().is_empty()
    }
}

/// Who may reach the host, by the country of the client address.
///
/// `Allow` fails closed — an address the table does not cover is outside the list — and `Block`
/// fails open. The action decides what the visitor gets: a plain `403`, or the same proof-of-work
/// challenge the ban ladder uses, which is cheaper to explain to a person than a wall.
/// How ACME proves the host owns its names: HTTP-01 (served by nginx) or manual DNS-01
/// (TXT records the operator — or a DNS account — creates). Wildcards require DNS-01.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AcmeChallenge {
    #[default]
    Http,
    Dns,
}
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CountryPolicy {
    #[serde(default)]
    pub mode: CountryMode,
    /// ISO 3166-1 alpha-2 codes, upper case.
    #[serde(default)]
    pub list: Vec<String>,
    #[serde(default)]
    pub action: CountryAction,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CountryMode {
    #[default]
    Off,
    Allow,
    Block,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CountryAction {
    #[default]
    Block,
    Challenge,
    /// Close the connection without an answer (nginx 444).
    Drop,
}

impl CountryPolicy {
    /// A mode with no codes has nothing to match: the render emits nothing for it.
    pub fn active(&self) -> bool {
        self.mode != CountryMode::Off && !self.list.is_empty()
    }
}

/// Ceiling of the list. Every policy costs two `map` blocks in `http{}` and one `if` in the
/// `server{}`, so past a handful the operator wants a country list, not another policy.
pub const MAX_COUNTRY_POLICIES: usize = 8;

/// One policy or a list of them. `hosts.json` written before the list existed carries a single
/// object, and the API accepts both so an older panel keeps working after the upgrade.
fn one_or_many_countries<'de, D>(deserializer: D) -> Result<Vec<CountryPolicy>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(CountryPolicy),
        Many(Vec<CountryPolicy>),
    }
    Ok(match Option::<OneOrMany>::deserialize(deserializer)? {
        None => Vec::new(),
        Some(OneOrMany::One(policy)) => vec![policy],
        Some(OneOrMany::Many(policies)) => policies,
    })
}

/// The same for a patch: absent and `null` both mean "leave it alone" and "clear it" respectively,
/// so the caller can tell them apart.
fn one_or_many_countries_opt<'de, D>(
    deserializer: D,
) -> Result<Option<Vec<CountryPolicy>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(CountryPolicy),
        Many(Vec<CountryPolicy>),
    }
    Ok(
        Option::<OneOrMany>::deserialize(deserializer)?.map(|value| match value {
            OneOrMany::One(policy) => vec![policy],
            OneOrMany::Many(policies) => policies,
        }),
    )
}

/// Normalizes every policy, drops the rows that decide nothing and caps the list. A policy whose
/// mode is `off` but which still carries codes is kept: that is a list somebody turned off on
/// purpose, not an empty form row.
/// Sorts and deduplicates the blocked ASN list; past 128 entries the operator wants a rule.
pub fn normalize_blocked_asns(list: &mut Vec<u32>) {
    list.retain(|asn| *asn > 0);
    list.sort_unstable();
    list.dedup();
    list.truncate(128);
}

pub fn normalize_country_list(policies: &mut Vec<CountryPolicy>) {
    for policy in policies.iter_mut() {
        normalize_countries(policy);
    }
    policies.retain(|policy| policy.mode != CountryMode::Off || !policy.list.is_empty());
    let mut unique: Vec<CountryPolicy> = Vec::with_capacity(policies.len());
    for policy in policies.drain(..) {
        if !unique.contains(&policy) {
            unique.push(policy);
        }
    }
    unique.truncate(MAX_COUNTRY_POLICIES);
    *policies = unique;
}

/// Upper-cases, de-duplicates and drops what is not an ISO code: the render and the maps have to
/// agree on one spelling, and a typo must not quietly become a rule.
pub fn normalize_countries(policy: &mut CountryPolicy) {
    let mut codes: Vec<String> = policy
        .list
        .iter()
        .map(|code| code.trim().to_uppercase())
        .filter(|code| code.len() == 2 && code.bytes().all(|b| b.is_ascii_alphabetic()))
        .collect();
    codes.sort();
    codes.dedup();
    codes.truncate(250);
    policy.list = codes;
    if policy.list.is_empty() {
        policy.mode = CountryMode::Off;
    }
}

/// What a ban does on this host, step by strike. The ladder lives on the host, not on each rule:
/// a rule only says *when* a ban is earned, and the host decides *what* the punishment is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum BanStep {
    /// Ask the visitor for the proof-of-work challenge instead of banning it.
    Challenge,
    /// Ban the address. Optional: a ladder of challenges never cuts the address at all.
    Ip,
}

impl<'de> Deserialize<'de> for BanStep {
    /// A stored `profile` step (the retired ban-by-cookie) and anything unknown become the
    /// challenge: an installation that upgrades never starts cutting addresses by surprise.
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Ok(if value.eq_ignore_ascii_case("ip") {
            BanStep::Ip
        } else {
            BanStep::Challenge
        })
    }
}

/// How many steps a host ladder carries (1st, 2nd and 3rd+ offence).
pub const BAN_STEPS: usize = 3;

pub fn default_ban_steps() -> Vec<BanStep> {
    vec![BanStep::Challenge, BanStep::Challenge, BanStep::Ip]
}

/// Keeps exactly three steps: truncates, and pads a short list with its last step so
/// `[challenge]` really means "challenge on every strike".
pub fn normalize_ban_steps(steps: &mut Vec<BanStep>) {
    if steps.is_empty() {
        *steps = default_ban_steps();
        return;
    }
    steps.truncate(BAN_STEPS);
    while steps.len() < BAN_STEPS {
        let last = *steps.last().unwrap_or(&BanStep::Ip);
        steps.push(last);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Host {
    /// Identifier that nginx sends in `X-Host-Id` and key in the API. If empty it is
    /// derived from the hostname.
    #[serde(default)]
    pub id: String,
    pub hostname: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    /// `http://host:port` or `unix:/path.sock`. Shortcut for a single target.
    #[serde(default)]
    pub upstream: String,
    /// Additional targets. If empty, `upstream` wins; otherwise this list is the source of truth.
    #[serde(default)]
    pub upstreams: Vec<UpstreamTarget>,
    #[serde(default)]
    pub balance: Balance,
    #[serde(default)]
    pub response: ResponseMode,
    #[serde(default)]
    pub redirect_to: String,
    #[serde(default = "default_redirect_code")]
    pub redirect_code: u16,
    #[serde(default)]
    pub html: String,
    #[serde(default = "default_true")]
    pub inspect: bool,
    /// Speaks gRPC (HTTP/2 prior knowledge) to the upstream.
    #[serde(default)]
    pub grpc: bool,
    /// `Host` and `Origin` seen by the app (the browser's by default).
    #[serde(default)]
    pub origin: Origin,
    /// `X-Forwarded-Host` seen by the app (the browser's by default).
    #[serde(default)]
    pub forwarded_host: ForwardedHost,
    /// Also listens on HTTPS (`GUAITA_HTTPS_PORT`) with the certificate from the store.
    #[serde(default)]
    pub tls: bool,
    /// Requests the certificate via ACME (Let's Encrypt or another one) and renews it automatically.
    #[serde(default)]
    pub acme: bool,
    /// ACME challenge type: `http` (default) or `dns` (manual TXT or a DNS account).
    #[serde(default)]
    pub acme_challenge: AcmeChallenge,
    /// Use Let's Encrypt's staging directory when issuing for this host.
    #[serde(default)]
    pub acme_staging: bool,
    /// DNS provider account id for automatic DNS-01; empty = manual TXT records.
    #[serde(default)]
    pub dns_account: String,
    /// HTTPS only: the hosts port responds `301` to the HTTPS one.
    #[serde(default)]
    pub force_https: bool,
    /// Adds `Strict-Transport-Security` in the TLS vhost.
    #[serde(default)]
    pub hsts: bool,
    /// Adds `includeSubDomains` to the HSTS header (only with `hsts`).
    #[serde(default)]
    pub hsts_subdomains: bool,
    /// Adds a small set of protective response headers and hides the software banner.
    #[serde(default)]
    pub security_headers: bool,
    /// OCSP stapling in the TLS vhost (needs a resolver in the `http` block).
    #[serde(default)]
    pub ocsp: bool,
    /// HTTP/2 on the listener (ALPN). On by default; gRPC forces it.
    #[serde(default = "default_true")]
    pub http2: bool,
    /// Compress the response with gzip for this host.
    #[serde(default = "default_true")]
    pub gzip: bool,
    /// Request rate and simultaneous connections per client IP.
    #[serde(default)]
    pub limits: Limits,
    /// Delegate authentication to an external service.
    #[serde(default)]
    pub forward_auth: ForwardAuth,
    /// Require a client certificate (mTLS) on the TLS listener.
    #[serde(default)]
    pub client_tls: ClientTls,
    /// Who may reach the host, by the country of the client address. Empty = no policy. Several are
    /// allowed, each with its own action, so a `block` for one list and a `challenge` for another
    /// live in the same host: they are rendered in order and the first cut wins.
    #[serde(default, deserialize_with = "one_or_many_countries")]
    pub countries: Vec<CountryPolicy>,
    /// Autonomous systems refused on this host (blocks the request on inspected hosts, bans from
    /// the traffic log on hosts without inspection: nginx cannot filter by ASN).
    #[serde(default)]
    pub blocked_asns: Vec<u32>,
    /// What a ban does on this host, step by strike: challenge or address ban.
    #[serde(default = "default_ban_steps")]
    pub ban_steps: Vec<BanStep>,
    /// Published through Cloudflare Tunnel: nginx serves it over plain HTTP and Cloudflare adds
    /// the certificate. It suppresses `force_https`, which would loop behind the tunnel.
    #[serde(default)]
    pub tunnel: bool,
    /// Custom locations, before `location /`.
    #[serde(default)]
    pub locations: Vec<Location>,
    /// Timeouts, body limit and TLS handling for the upstream.
    #[serde(default)]
    pub upstream_options: UpstreamOptions,
    /// Extra request/response headers.
    #[serde(default)]
    pub headers: Vec<Header>,
    /// Linked access lists (basic auth and IP rules).
    #[serde(default)]
    pub access_lists: Vec<String>,
    /// Standalone access users, in addition to the ones from the lists.
    #[serde(default)]
    pub access_users: Vec<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Extra directives inside the host's `server{}`. Validated before saving.
    #[serde(default)]
    pub snippet: String,
    /// nginx wildcard host. There can only be one and it maps to `DEFAULT_HOST_ID`.
    #[serde(default, rename = "default")]
    pub is_default: bool,
}

impl Default for Host {
    fn default() -> Host {
        Host {
            id: String::new(),
            hostname: String::new(),
            aliases: Vec::new(),
            upstream: String::new(),
            upstreams: Vec::new(),
            balance: Balance::RoundRobin,
            response: ResponseMode::Proxy,
            redirect_to: String::new(),
            redirect_code: default_redirect_code(),
            html: String::new(),
            inspect: true,
            grpc: false,
            origin: Origin::default(),
            forwarded_host: ForwardedHost::default(),
            tls: false,
            acme: false,
            acme_challenge: AcmeChallenge::Http,
            acme_staging: false,
            dns_account: String::new(),
            force_https: false,
            hsts: false,
            hsts_subdomains: false,
            security_headers: false,
            ocsp: false,
            http2: true,
            gzip: true,
            limits: Limits::default(),
            forward_auth: ForwardAuth::default(),
            client_tls: ClientTls::default(),
            countries: Vec::new(),
            blocked_asns: Vec::new(),
            ban_steps: default_ban_steps(),
            tunnel: false,
            locations: Vec::new(),
            upstream_options: UpstreamOptions::default(),
            headers: Vec::new(),
            access_lists: Vec::new(),
            access_users: Vec::new(),
            enabled: true,
            snippet: String::new(),
            is_default: false,
        }
    }
}

impl Host {
    /// The host nginx uses when no `server_name` matches.
    pub fn default_host() -> Host {
        Host {
            id: DEFAULT_HOST_ID.to_string(),
            hostname: "_".to_string(),
            response: ResponseMode::NotFound,
            inspect: false,
            is_default: true,
            ..Host::default()
        }
    }

    /// Effective targets: the list if present, otherwise the single `upstream`.
    pub fn targets(&self) -> Vec<UpstreamTarget> {
        if self.upstreams.is_empty() {
            if self.upstream.trim().is_empty() {
                return Vec::new();
            }
            vec![UpstreamTarget {
                url: self.upstream.clone(),
                weight: 1,
                backup: false,
            }]
        } else {
            self.upstreams.clone()
        }
    }

    /// Serves the panel itself: every target is the administration port on loopback. That host is
    /// the documented way to put the panel behind TLS (deployment.md), so it is the operator's way
    /// back in and a ban must never close it.
    pub fn serves_panel(&self, admin_port: u16) -> bool {
        let targets = self.targets();
        !targets.is_empty()
            && targets.iter().all(|target| {
                let Some(rest) = target.url.trim().strip_prefix("http://") else {
                    return false;
                };
                let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
                let Some((host, port)) = authority.rsplit_once(':') else {
                    return false;
                };
                port.parse::<u16>() == Ok(admin_port)
                    && matches!(host, "127.0.0.1" | "localhost" | "[::1]")
            })
    }

    /// More than one target: there is something to balance.
    pub fn balanced(&self) -> bool {
        self.response == ResponseMode::Proxy && self.targets().len() > 1
    }

    /// Name of the `upstream` block in nginx.
    pub fn pool_name(&self) -> String {
        format!("guaita_{}", self.id)
    }

    /// Is this the wildcard host? The truth is in the flag and in the fixed id.
    pub fn is_default_host(&self) -> bool {
        self.is_default || self.id == DEFAULT_HOST_ID
    }

    /// `force_https` only makes sense when nginx is the edge: behind the tunnel the redirect
    /// comes back to nginx and loops (`ERR_TOO_MANY_REDIRECTS`).
    pub fn https_only(&self) -> bool {
        self.tls && self.force_https && !self.tunnel
    }
}

/// Optional fields for `PATCH /api/hosts/{id}`: whatever does not arrive is left untouched.
#[derive(Debug, Default, Deserialize)]
pub struct HostPatch {
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub upstream: Option<String>,
    #[serde(default)]
    pub upstreams: Option<Vec<UpstreamTarget>>,
    #[serde(default)]
    pub balance: Option<Balance>,
    #[serde(default)]
    pub aliases: Option<Vec<String>>,
    #[serde(default)]
    pub response: Option<ResponseMode>,
    #[serde(default)]
    pub redirect_to: Option<String>,
    #[serde(default)]
    pub redirect_code: Option<u16>,
    #[serde(default)]
    pub html: Option<String>,
    #[serde(default)]
    pub inspect: Option<bool>,
    #[serde(default)]
    pub grpc: Option<bool>,
    #[serde(default)]
    pub origin: Option<Origin>,
    #[serde(default)]
    pub tls: Option<bool>,
    #[serde(default)]
    pub acme: Option<bool>,
    #[serde(default)]
    pub acme_challenge: Option<AcmeChallenge>,
    #[serde(default)]
    pub acme_staging: Option<bool>,
    #[serde(default)]
    pub dns_account: Option<String>,
    #[serde(default)]
    pub force_https: Option<bool>,
    #[serde(default)]
    pub hsts: Option<bool>,
    #[serde(default)]
    pub hsts_subdomains: Option<bool>,
    #[serde(default)]
    pub security_headers: Option<bool>,
    #[serde(default)]
    pub ocsp: Option<bool>,
    #[serde(default)]
    pub http2: Option<bool>,
    #[serde(default)]
    pub gzip: Option<bool>,
    #[serde(default)]
    pub limits: Option<Limits>,
    #[serde(default)]
    pub forward_auth: Option<ForwardAuth>,
    #[serde(default)]
    pub client_tls: Option<ClientTls>,
    #[serde(default, deserialize_with = "one_or_many_countries_opt")]
    pub countries: Option<Vec<CountryPolicy>>,
    #[serde(default)]
    pub blocked_asns: Option<Vec<u32>>,
    #[serde(default)]
    pub ban_steps: Option<Vec<BanStep>>,
    #[serde(default)]
    pub tunnel: Option<bool>,
    #[serde(default)]
    pub locations: Option<Vec<Location>>,
    #[serde(default)]
    pub upstream_options: Option<UpstreamOptions>,
    #[serde(default)]
    pub headers: Option<Vec<Header>>,
    #[serde(default)]
    pub access_lists: Option<Vec<String>>,
    #[serde(default)]
    pub access_users: Option<Vec<String>>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub snippet: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct HostFile {
    hosts: Vec<Host>,
}

pub struct HostStore {
    path: PathBuf,
    hosts: Mutex<Vec<Host>>,
}

impl HostStore {
    pub fn load(path: &Path) -> Self {
        let mut hosts = std::fs::read_to_string(path)
            .ok()
            .and_then(|raw| serde_json::from_str::<HostFile>(&raw).ok())
            .map(|file| file.hosts)
            .unwrap_or_default();
        let changed = Self::normalize(&mut hosts);
        if changed {
            // The freshly created default host must be on disk from the first startup.
            let _ = Self::save(path, &hosts);
        }
        Self {
            path: path.to_path_buf(),
            hosts: Mutex::new(hosts),
        }
    }

    /// Guarantees exactly one default host, always enabled and with the fixed id.
    fn normalize(hosts: &mut Vec<Host>) -> bool {
        let mut changed = false;
        let canonical = hosts
            .iter()
            .position(|h| h.id == DEFAULT_HOST_ID)
            .or_else(|| hosts.iter().position(|h| h.is_default));
        for (index, host) in hosts.iter_mut().enumerate() {
            let should = Some(index) == canonical;
            if host.is_default != should {
                host.is_default = should;
                changed = true;
            }
            let countries = host.countries.clone();
            normalize_country_list(&mut host.countries);
            normalize_blocked_asns(&mut host.blocked_asns);
            if host.countries != countries {
                changed = true;
            }
            let ban_steps = host.ban_steps.clone();
            normalize_ban_steps(&mut host.ban_steps);
            if host.ban_steps != ban_steps {
                changed = true;
            }
        }
        match canonical {
            Some(index) => {
                let host = &mut hosts[index];
                if host.id != DEFAULT_HOST_ID {
                    host.id = DEFAULT_HOST_ID.to_string();
                    changed = true;
                }
                if host.hostname != "_" {
                    host.hostname = "_".to_string();
                    changed = true;
                }
                if !host.enabled {
                    host.enabled = true;
                    changed = true;
                }
                if host.inspect {
                    host.inspect = false;
                    changed = true;
                }
                if host.grpc {
                    host.grpc = false;
                    changed = true;
                }
                if !host.aliases.is_empty() {
                    host.aliases.clear();
                    changed = true;
                }
                if host.tls || host.acme || host.force_https || host.hsts || host.ocsp {
                    host.tls = false;
                    host.acme = false;
                    host.force_https = false;
                    host.hsts = false;
                    host.hsts_subdomains = false;
                    host.ocsp = false;
                    changed = true;
                }
                if host.security_headers {
                    host.security_headers = false;
                    changed = true;
                }
                if !host.locations.is_empty()
                    || !host.access_lists.is_empty()
                    || !host.access_users.is_empty()
                {
                    host.locations.clear();
                    host.access_lists.clear();
                    host.access_users.clear();
                    changed = true;
                }
            }
            None => {
                hosts.push(Host::default_host());
                changed = true;
            }
        }
        changed
    }

    pub fn list(&self) -> Vec<Host> {
        let mut hosts = self.hosts.lock().unwrap().clone();
        hosts.sort_by(|a, b| {
            b.is_default_host()
                .cmp(&a.is_default_host())
                .then(a.hostname.cmp(&b.hostname))
        });
        hosts
    }

    /// Resolves a `Host` name (or alias) to the host that answered it, with whether the core is
    /// in its path. The traffic log carries `$host`, not the id, and the rules read it there.
    ///
    /// A name that matches no server is served by nginx's default server, so it belongs to the
    /// default host: that is how a scanner knocking with an invented name still gets counted.
    pub fn route_for(&self, hostname: &str) -> Option<(String, bool)> {
        let name = hostname.trim().trim_end_matches('.').to_ascii_lowercase();
        let hosts = self.hosts.lock().ok()?;
        let matched = hosts
            .iter()
            .find(|host| {
                host.enabled
                    && (host.hostname.eq_ignore_ascii_case(&name)
                        || host
                            .aliases
                            .iter()
                            .any(|alias| alias.eq_ignore_ascii_case(&name)))
            })
            .or_else(|| hosts.iter().find(|host| host.is_default));
        matched.map(|host| (host.id.clone(), host.inspect))
    }

    pub fn get(&self, id: &str) -> Option<Host> {
        self.hosts
            .lock()
            .unwrap()
            .iter()
            .find(|h| h.id == id)
            .cloned()
    }

    /// Fills in the id derived from the hostname when the client did not send one.
    /// Anything that writes per-host files (certificates) needs the final id, so this must run
    /// before `ensure_self_signed`, not only inside `upsert`.
    pub fn assign_id(&self, host: &mut Host) {
        if host.id.trim().is_empty() {
            host.id = self.free_id(&host.hostname);
        }
    }

    /// Creates if the id does not exist, updates if it does. Returns the saved host.
    pub fn upsert(&self, mut host: Host) -> Result<Host, String> {
        self.assign_id(&mut host);
        if host.id == DEFAULT_HOST_ID {
            host.is_default = true;
            host.hostname = "_".to_string();
            host.enabled = true;
            host.inspect = false;
            host.grpc = false;
            host.aliases.clear();
            host.tls = false;
            host.acme = false;
            host.force_https = false;
            host.hsts = false;
            host.hsts_subdomains = false;
            host.security_headers = false;
            host.ocsp = false;
            host.limits = Limits::default();
            host.forward_auth = ForwardAuth::default();
            host.client_tls = ClientTls::default();
            host.locations.clear();
            host.access_lists.clear();
            host.access_users.clear();
        } else {
            host.is_default = false;
        }
        {
            let mut hosts = self.hosts.lock().unwrap();
            if let Some(existing) = hosts.iter_mut().find(|h| h.id == host.id) {
                *existing = host.clone();
            } else {
                if hosts.iter().any(|h| h.hostname == host.hostname) {
                    return Err(format!("a host with {} already exists", host.hostname));
                }
                hosts.push(host.clone());
            }
            Self::save(&self.path, &hosts)?;
        }
        Ok(host)
    }

    /// Deletes a host. The default is never deleted.
    pub fn delete(&self, id: &str) -> Result<bool, String> {
        if id == DEFAULT_HOST_ID {
            return Err("the default host cannot be deleted".into());
        }
        let mut hosts = self.hosts.lock().unwrap();
        if hosts.iter().any(|h| h.id == id && h.is_default_host()) {
            return Err("the default host cannot be deleted".into());
        }
        let before = hosts.len();
        hosts.retain(|h| h.id != id);
        if hosts.len() == before {
            return Ok(false);
        }
        Self::save(&self.path, &hosts)?;
        Ok(true)
    }

    fn free_id(&self, hostname: &str) -> String {
        let base: String = hostname
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_lowercase()
                } else {
                    '-'
                }
            })
            .collect();
        let base = base.trim_matches('-').to_string();
        let base = if base.is_empty() {
            "host".to_string()
        } else {
            base
        };
        let hosts = self.hosts.lock().unwrap();
        if !hosts.iter().any(|h| h.id == base) {
            return base;
        }
        for n in 2.. {
            let candidate = format!("{base}-{n}");
            if !hosts.iter().any(|h| h.id == candidate) {
                return candidate;
            }
        }
        unreachable!()
    }

    fn save(path: &Path, hosts: &[Host]) -> Result<(), String> {
        let raw = serde_json::to_string_pretty(&HostFile {
            hosts: hosts.to_vec(),
        })
        .map_err(|e| e.to_string())?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, format!("{raw}\n")).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, path).map_err(|e| e.to_string())
    }
}

/// Trims, lowercases and deduplicates aliases, dropping the empty ones. nginx builds
/// `server_name` from them verbatim, so they must be clean before validation.
pub fn normalize_aliases(aliases: &mut Vec<String>) {
    for alias in aliases.iter_mut() {
        *alias = alias.trim().to_lowercase();
    }
    let mut seen: Vec<String> = Vec::new();
    aliases.retain(|alias| {
        if alias.is_empty() || seen.contains(alias) {
            return false;
        }
        seen.push(alias.clone());
        true
    });
}

/// Trims and lowercases the SNI, and normalizes the header list: without a name a header
/// would generate an empty nginx directive.
pub fn normalize_options(options: &mut UpstreamOptions) {
    options.sni = options.sni.trim().to_lowercase();
}

pub fn normalize_headers(headers: &mut Vec<Header>) {
    headers.retain(|header| !header.name.trim().is_empty());
    for header in headers.iter_mut() {
        header.name = header.name.trim().to_string();
        header.value = header.value.trim().to_string();
    }
}

pub fn normalize_auth(host: &mut Host) {
    host.forward_auth.url = host.forward_auth.url.trim().to_string();
    host.forward_auth.login_url = host.forward_auth.login_url.trim().to_string();
    host.client_tls.ca_pem = host.client_tls.ca_pem.trim().to_string();
}

pub fn normalize_origin(host: &mut Host) {
    host.origin.value = host.origin.value.trim().to_string();
    host.forwarded_host.value = host.forwarded_host.value.trim().to_string();
}

pub fn normalize_locations(locations: &mut [Location]) {
    for location in locations.iter_mut() {
        location.path = location.path.trim().to_string();
        location.upstream = location.upstream.trim().to_string();
        normalize_options(&mut location.options);
    }
}

/// API input validation. Returns the error message for the panel.
pub fn validate(host: &Host) -> Result<(), String> {
    let hostname = host.hostname.trim();
    if hostname.is_empty() {
        return Err("hostname is required".into());
    }
    if !hostname
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' || c == '*')
    {
        return Err("hostname only allows letters, numbers, dot, hyphen and asterisk".into());
    }
    // Aliases end up inside `server_name ...;`, so only DNS names and wildcards: a
    // semicolon, brace or whitespace there would be nginx config injection.
    for alias in &host.aliases {
        let alias = alias.trim();
        if alias.is_empty() {
            return Err("an alias cannot be empty".into());
        }
        if alias.len() > 253 {
            return Err(format!("alias \"{alias}\" is longer than 253 characters"));
        }
        if !alias
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' || c == '*')
        {
            return Err(format!(
                "alias \"{alias}\" only allows letters, numbers, dot, hyphen and asterisk"
            ));
        }
    }
    if host.countries.len() > MAX_COUNTRY_POLICIES {
        return Err(format!(
            "at most {MAX_COUNTRY_POLICIES} country policies per host"
        ));
    }
    if host.acme
        && host.acme_challenge == AcmeChallenge::Http
        && std::iter::once(&host.hostname)
            .chain(host.aliases.iter())
            .any(|name| name.trim().starts_with("*."))
    {
        return Err(
            "wildcard certificates need the DNS-01 challenge: set the certificate challenge to DNS (or create the certificate yourself)".into(),
        );
    }
    if host.dns_account.chars().count() > 64
        || !host
            .dns_account
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err("invalid DNS account id".into());
    }
    if host.blocked_asns.len() > 128 {
        return Err("at most 128 blocked AS numbers per host".into());
    }
    if host.blocked_asns.contains(&0) {
        return Err("an AS number cannot be zero".into());
    }
    validate_options(&host.upstream_options, "host")?;
    validate_headers(&host.headers)?;
    validate_origin(&host.origin)?;
    validate_forwarded_host(&host.forwarded_host)?;

    if !host.id.is_empty()
        && (host.id.len() > 64
            || !host
                .id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'))
    {
        return Err("the id only allows letters, numbers, hyphen and underscore".into());
    }

    match host.response {
        ResponseMode::Proxy => {
            let targets = host.targets();
            if targets.is_empty() {
                return Err("a host with forward needs at least one target".into());
            }
            if targets.len() > MAX_UPSTREAMS {
                return Err(format!("at most {MAX_UPSTREAMS} targets per host"));
            }
            let mut seen: Vec<&str> = Vec::new();
            for target in &targets {
                validate_target(host, target)?;
                if seen.contains(&target.url.trim()) {
                    return Err(format!("target {} is duplicated", target.url.trim()));
                }
                seen.push(target.url.trim());
            }
        }
        ResponseMode::Redirect => {
            let url = host.redirect_to.trim();
            if !(url.starts_with("http://") || url.starts_with("https://")) {
                return Err("the redirect must start with http:// or https://".into());
            }
            if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return Err("the redirect URL cannot contain spaces or line breaks".into());
            }
            if !matches!(host.redirect_code, 301 | 302 | 303 | 307 | 308) {
                return Err("the redirect code must be 301, 302, 303, 307 or 308".into());
            }
        }
        ResponseMode::Html => {
            if host.html.trim().is_empty() {
                return Err("the response HTML cannot be empty".into());
            }
            if host.html.len() > MAX_HTML_BYTES {
                return Err(format!(
                    "the response HTML cannot exceed {} KiB",
                    MAX_HTML_BYTES / 1024
                ));
            }
        }
        ResponseMode::NotFound | ResponseMode::NoResponse => {}
    }

    if host.force_https && !host.tls {
        return Err("to force HTTPS the host must also listen on TLS".into());
    }
    if (host.hsts || host.ocsp) && !host.tls {
        return Err("HSTS and OCSP only make sense with TLS enabled".into());
    }
    if host.hsts_subdomains && !host.hsts {
        return Err("includeSubDomains needs HSTS turned on".into());
    }
    if host.limits.rps > 100_000 {
        return Err("the request rate cannot exceed 100000 r/s".into());
    }
    if host.limits.burst > 1_000_000 {
        return Err("the burst cannot exceed 1000000 requests".into());
    }
    if host.limits.burst > 0 && host.limits.rps == 0 {
        return Err("a burst needs a request rate".into());
    }
    if host.limits.connections > 100_000 {
        return Err("the connection limit cannot exceed 100000".into());
    }
    if host.limits.dry_run && !host.limits.rates() {
        return Err("dry run needs a limit to measure".into());
    }
    if host.forward_auth.enabled() {
        let url = host.forward_auth.url.trim();
        if !(url.starts_with("http://") || url.starts_with("https://")) {
            return Err("the forward-auth URL must start with http:// or https://".into());
        }
        if url.len() > 512 || url.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err("the forward-auth URL cannot contain spaces or line breaks".into());
        }
        let login = host.forward_auth.login_url.trim();
        if !login.is_empty() {
            if !(login.starts_with("http://") || login.starts_with("https://")) {
                return Err("the login URL must start with http:// or https://".into());
            }
            if login.len() > 512 || login.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return Err("the login URL cannot contain spaces or line breaks".into());
            }
        }
        if host.forward_auth.timeout_ms > 30_000 {
            return Err("the forward-auth timeout cannot exceed 30000 ms".into());
        }
    }
    if host.client_tls.mode != ClientTlsMode::Off {
        if !host.tls {
            return Err("client certificates (mTLS) need TLS enabled".into());
        }
        let ca = host.client_tls.ca_pem.trim();
        if ca.is_empty() {
            return Err("client certificates (mTLS) need a CA bundle".into());
        }
        if ca.len() > MAX_CLIENT_CA_BYTES {
            return Err(format!(
                "the client CA bundle cannot exceed {} KiB",
                MAX_CLIENT_CA_BYTES / 1024
            ));
        }
        if !ca.contains("BEGIN CERTIFICATE") {
            return Err("the client CA bundle must contain PEM certificates".into());
        }
    }
    validate_locations(host)?;
    for id in &host.access_lists {
        if !crate::access::safe_id(id) {
            return Err(format!("invalid access list id: {id}"));
        }
    }
    for id in &host.access_users {
        if !crate::access::safe_id(id) {
            return Err(format!("invalid access user id: {id}"));
        }
    }
    Ok(())
}

/// Custom locations: safe nginx paths with a known target, without repeating a prefix.
fn validate_locations(host: &Host) -> Result<(), String> {
    if host.locations.len() > MAX_LOCATIONS {
        return Err(format!("at most {MAX_LOCATIONS} locations per host"));
    }
    let mut seen: Vec<&str> = Vec::new();
    for location in &host.locations {
        let path = location.path.trim();
        let exact = path.starts_with("= /");
        if !(path.starts_with('/') || exact) {
            return Err("a location path must start with \"/\" or \"= /\"".into());
        }
        if path == "/" {
            return Err("\"/\" is already the host's main location".into());
        }
        if path
            .chars()
            .any(|c| c.is_whitespace() || "{};\"'".contains(c))
        {
            return Err(format!(
                "path \"{path}\" has characters that are not allowed"
            ));
        }
        let upstream = location.upstream.trim();
        if location.access == LocationAccess::Proxy {
            if !(upstream.starts_with("http://")
                || upstream.starts_with("https://")
                || upstream.starts_with("unix:"))
            {
                return Err("a location target must start with http://, https:// or unix:".into());
            }
            if upstream
                .chars()
                .any(|c| c.is_whitespace() || "{};\"'".contains(c))
            {
                return Err("a location target has characters that are not allowed".into());
            }
            validate_options(&location.options, &format!("location \"{path}\""))?;
        } else if !upstream.is_empty() {
            return Err(format!(
                "location \"{path}\" does not forward anywhere; clear its target"
            ));
        }
        if seen.contains(&path) {
            return Err(format!("path \"{path}\" is duplicated"));
        }
        seen.push(path);
    }
    Ok(())
}

/// Timeouts above a day make no sense; the body cap keeps the panel from writing absurd values.
const MAX_TIMEOUT_MS: u32 = 24 * 60 * 60 * 1000;
/// What a host gets when it does not choose: 10 MiB. Big enough for an ordinary upload, small
/// enough that a proxied app cannot be used to fill the disk with one request.
pub const DEFAULT_MAX_BODY_KIB: u64 = 10 * 1024;

/// Ceiling of the knob itself (10 GiB): past this the operator is asking for a file server, not a
/// reverse proxy.
const MAX_BODY_KIB: u64 = 10 * 1024 * 1024;

fn validate_options(options: &UpstreamOptions, who: &str) -> Result<(), String> {
    for (label, value) in [
        ("connect", options.connect_timeout_ms),
        ("read", options.read_timeout_ms),
        ("send", options.send_timeout_ms),
    ] {
        if value > MAX_TIMEOUT_MS {
            return Err(format!("{who}: the {label} timeout cannot exceed 24 hours"));
        }
    }
    if options.max_body_kib > MAX_BODY_KIB {
        return Err(format!("{who}: the body limit cannot exceed 10 GiB"));
    }
    let sni = options.sni.trim();
    if !sni.is_empty()
        && (sni.len() > 253
            || !sni
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_'))
    {
        return Err(format!(
            "{who}: the SNI must be a domain name (no scheme, port or wildcard)"
        ));
    }
    Ok(())
}

/// Headers go straight into nginx, so name/value are checked for syntax and injection.
fn validate_headers(headers: &[Header]) -> Result<(), String> {
    if headers.len() > 32 {
        return Err("at most 32 headers per host".into());
    }
    for header in headers {
        let name = header.name.trim();
        if name.is_empty()
            || name.len() > 64
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(format!("header name \"{name}\" is not valid"));
        }
        if header.value.len() > 1024 {
            return Err(format!("header \"{name}\" cannot exceed 1024 characters"));
        }
        if header
            .value
            .chars()
            .any(|c| c == '\r' || c == '\n' || c == '"' || c == '\\')
        {
            return Err(format!(
                "header \"{name}\" cannot contain line breaks, quotes or backslashes"
            ));
        }
    }
    Ok(())
}

/// The custom `Origin` goes straight into nginx: same rules as a header value, plus the URL
/// shape, so nothing can break out of the directive.
fn validate_origin(origin: &Origin) -> Result<(), String> {
    if origin.mode != OriginMode::Custom {
        return Ok(());
    }
    let value = origin.value.trim();
    if value.len() > 512 {
        return Err("the origin cannot exceed 512 characters".into());
    }
    if value
        .chars()
        .any(|c| c.is_control() || matches!(c, '"' | '\\' | ';' | '{' | '}'))
    {
        return Err(
            "the origin cannot contain line breaks, quotes, backslashes, semicolons or braces"
                .into(),
        );
    }
    if !value.is_empty() && !(value.starts_with("http://") || value.starts_with("https://")) {
        return Err("the origin must start with http:// or https://".into());
    }
    Ok(())
}

/// The custom `X-Forwarded-Host` goes straight into nginx: same rules as a header value, without
/// the scheme (it names a host, `app.example.com:8443`), so nothing can break out of the directive.
fn validate_forwarded_host(forwarded: &ForwardedHost) -> Result<(), String> {
    if forwarded.mode != ForwardedHostMode::Custom {
        return Ok(());
    }
    let value = forwarded.value.trim();
    if value.len() > 255 {
        return Err("the forwarded host cannot exceed 255 characters".into());
    }
    if value
        .chars()
        .any(|c| c.is_control() || matches!(c, '"' | '\\' | ';' | '{' | '}'))
    {
        return Err(
            "the forwarded host cannot contain line breaks, quotes, backslashes, semicolons or \
             braces"
                .into(),
        );
    }
    if value.contains("://") {
        return Err("the forwarded host is a name, not a URL".into());
    }
    Ok(())
}

/// A single target: known scheme, reasonable weight and the https/gRPC rules.
fn validate_target(host: &Host, target: &UpstreamTarget) -> Result<(), String> {
    let upstream = target.url.trim();
    if !(upstream.starts_with("http://")
        || upstream.starts_with("https://")
        || upstream.starts_with("unix:"))
    {
        return Err("the upstream must start with http://, https:// or unix:".into());
    }
    if !(1..=100).contains(&target.weight) {
        return Err("a target weight goes from 1 to 100".into());
    }
    if upstream.starts_with("unix:") && host.balanced() {
        return Err("a unix: target cannot be combined with other targets".into());
    }
    if upstream.starts_with("https://") {
        // The core speaks TLS with the system roots and verifies the target name.
        // gRPC is still h2c: not supported over TLS.
        if host.grpc {
            return Err("gRPC over https:// is not supported yet; use http:// or unix:".into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(upstream: &str, inspect: bool, grpc: bool) -> Host {
        Host {
            id: "a".into(),
            hostname: "a.local".into(),
            aliases: vec![],
            upstream: upstream.into(),
            upstreams: vec![],
            balance: Balance::RoundRobin,
            response: ResponseMode::Proxy,
            redirect_to: String::new(),
            redirect_code: 302,
            html: String::new(),
            inspect,
            grpc,
            tls: false,
            acme: false,
            enabled: true,
            snippet: String::new(),
            is_default: false,
            ..Host::default()
        }
    }

    fn temp_path(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "guaita-hosts-{tag}-{}-{}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or_default()
        ))
    }

    #[test]
    fn only_the_admin_port_on_loopback_serves_the_panel() {
        // deployment.md's HTTPS recipe: a normal host to `http://127.0.0.1:<admin port>`.
        for url in [
            "http://127.0.0.1:8090",
            "http://localhost:8090",
            "http://[::1]:8090",
        ] {
            assert!(host(url, false, false).serves_panel(8090), "{url}");
        }
        // Anything else is ordinary traffic, even on the same machine.
        for url in [
            "http://127.0.0.1:8091",
            "http://127.0.0.1:3000",
            "https://127.0.0.1:8090",
            "http://192.168.1.10:8090",
        ] {
            assert!(!host(url, false, false).serves_panel(8090), "{url}");
        }
        // A pool where one target is the panel is not the panel.
        let mut pooled = host("http://127.0.0.1:8090", false, false);
        pooled.upstreams = vec![
            crate::hosts::UpstreamTarget {
                url: "http://127.0.0.1:8090".into(),
                weight: 1,
                backup: false,
            },
            crate::hosts::UpstreamTarget {
                url: "http://127.0.0.1:9000".into(),
                weight: 1,
                backup: false,
            },
        ];
        assert!(!pooled.serves_panel(8090));
    }

    #[test]
    fn https_works_with_and_without_inspection() {
        // The core has a TLS client with the system roots.
        assert!(validate(&host("https://app:8443", false, false)).is_ok());
        assert!(validate(&host("https://app:8443", true, false)).is_ok());
    }

    #[test]
    fn grpc_does_not_allow_an_https_upstream() {
        let err = validate(&host("https://app:8443", false, true)).unwrap_err();
        assert!(err.contains("gRPC"), "{err}");
        assert!(validate(&host("http://app:50051", true, true)).is_ok());
        assert!(validate(&host("unix:/run/app.sock", true, true)).is_ok());
    }

    #[test]
    fn non_proxy_modes_do_not_require_an_upstream() {
        let mut sin = host("", false, false);
        sin.response = ResponseMode::NotFound;
        assert!(validate(&sin).is_ok());

        sin.response = ResponseMode::NoResponse;
        assert!(validate(&sin).is_ok());

        sin.response = ResponseMode::Redirect;
        sin.redirect_to = "https://example.com/nuevo".into();
        assert!(validate(&sin).is_ok());
        sin.redirect_code = 307;
        assert!(validate(&sin).is_ok());
        sin.redirect_code = 200;
        assert!(validate(&sin).is_err());

        sin.redirect_code = 301;
        sin.redirect_to = "ftp://example.com".into();
        assert!(validate(&sin).is_err());

        sin.response = ResponseMode::Html;
        sin.html = String::new();
        assert!(validate(&sin).is_err());
        sin.html = "<h1>hola</h1>".into();
        assert!(validate(&sin).is_ok());
    }

    #[test]
    fn a_proxy_without_a_target_is_invalid() {
        let mut vacio = host("", false, false);
        vacio.upstreams.clear();
        let err = validate(&vacio).unwrap_err();
        assert!(err.contains("forward"), "{err}");
    }

    #[test]
    fn aliases_are_validated_as_domains() {
        // nginx writes aliases into `server_name`, so they cannot carry separators.
        let mut web = host("http://127.0.0.1:3000", true, false);
        web.aliases = vec!["www.a.local".into(), "*.a.local".into()];
        assert!(validate(&web).is_ok(), "{:?}", validate(&web));

        web.aliases = vec!["a.local; include /etc/passwd".into()];
        assert!(validate(&web).is_err());

        web.aliases = vec!["a.local}".into()];
        assert!(validate(&web).is_err());

        web.aliases = vec!["a.local, b.local".into()];
        assert!(validate(&web).is_err());

        web.aliases = vec!["x".repeat(254)];
        assert!(validate(&web).is_err());
    }

    #[test]
    fn aliases_are_normalized() {
        let mut aliases = vec![
            " WWW.A.Local ".into(),
            "www.a.local".into(),
            "".into(),
            "b.a.local".into(),
        ];
        normalize_aliases(&mut aliases);
        assert_eq!(
            aliases,
            vec!["www.a.local".to_string(), "b.a.local".to_string()]
        );
    }

    #[test]
    fn the_default_host_always_exists_and_cannot_be_deleted() {
        let path = temp_path("default");
        let _ = std::fs::remove_file(&path);
        let store = HostStore::load(&path);
        let hosts = store.list();
        assert_eq!(hosts.len(), 1, "{hosts:?}");
        assert!(hosts[0].is_default);
        assert_eq!(hosts[0].id, DEFAULT_HOST_ID);
        assert_eq!(hosts[0].hostname, "_");
        assert_eq!(hosts[0].response, ResponseMode::NotFound);
        assert!(store.delete(DEFAULT_HOST_ID).is_err());

        // A normal host lives alongside the default one and the latter is still first.
        let mut normal = host("http://127.0.0.1:3000", true, false);
        normal.id = "app".into();
        normal.hostname = "app.local".into();
        store.upsert(normal).unwrap();
        let hosts = store.list();
        assert_eq!(hosts.len(), 2);
        assert!(hosts[0].is_default);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn the_log_resolves_a_name_to_the_host_that_answered_it() {
        let path = temp_path("route");
        let _ = std::fs::remove_file(&path);
        let store = HostStore::load(&path);
        let mut web = host("http://127.0.0.1:3000", true, false);
        web.id = "web".into();
        web.hostname = "web.local".into();
        web.aliases = vec!["www.web.local".into()];
        store.upsert(web).unwrap();

        // The name and its aliases, with the case and a trailing dot nginx may carry, and
        // whether the core is in the path.
        for name in ["web.local", "WWW.Web.Local", "web.local."] {
            let routed = store.route_for(name);
            assert_eq!(
                routed.as_ref().map(|(id, _)| id.as_str()),
                Some("web"),
                "{name}"
            );
        }
        assert_eq!(
            store.route_for("web.local").map(|(_, inspect)| inspect),
            Some(true)
        );
        // An invented name is served by nginx's default server: that is the host that answered.
        assert_eq!(
            store.route_for("inventado.example").map(|(id, _)| id),
            Some(DEFAULT_HOST_ID.to_string())
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn the_default_host_cannot_be_disabled_or_renamed() {
        let path = temp_path("default-force");
        let _ = std::fs::remove_file(&path);
        let store = HostStore::load(&path);
        let mut edited = store.get(DEFAULT_HOST_ID).unwrap();
        edited.hostname = "otro.local".into();
        edited.enabled = false;
        edited.inspect = true;
        let saved = store.upsert(edited).unwrap();
        assert_eq!(saved.hostname, "_");
        assert!(saved.enabled);
        assert!(!saved.inspect);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn malformed_locations_are_rejected() {
        let mut web = host("http://127.0.0.1:3000", true, false);
        web.locations = vec![Location {
            path: "api".into(),
            upstream: "http://10.0.0.5:8080".into(),
            access: LocationAccess::Proxy,
            strip_prefix: false,
            options: Default::default(),
        }];
        assert!(validate(&web).is_err(), "no leading slash");

        web.locations = vec![Location {
            path: "/api".into(),
            upstream: "10.0.0.5:8080".into(),
            access: LocationAccess::Proxy,
            strip_prefix: false,
            options: Default::default(),
        }];
        assert!(validate(&web).is_err(), "no scheme");

        web.locations = vec![
            Location {
                path: "/api".into(),
                upstream: "http://10.0.0.5:8080".into(),
                access: LocationAccess::Proxy,
                strip_prefix: false,
                options: Default::default(),
            },
            Location {
                path: "/api".into(),
                upstream: "http://10.0.0.6:8080".into(),
                access: LocationAccess::Proxy,
                strip_prefix: false,
                options: Default::default(),
            },
        ];
        assert!(validate(&web).is_err(), "duplicated path");

        web.locations = vec![Location {
            path: "/".into(),
            upstream: "http://10.0.0.5:8080".into(),
            access: LocationAccess::Proxy,
            strip_prefix: false,
            options: Default::default(),
        }];
        assert!(validate(&web).is_err(), "the root already exists");

        web.locations = vec![Location {
            path: "/api".into(),
            upstream: "http://10.0.0.5:8080".into(),
            access: LocationAccess::Proxy,
            strip_prefix: false,
            options: Default::default(),
        }];
        assert!(validate(&web).is_ok(), "{:?}", validate(&web));
    }

    #[test]
    fn force_https_and_hsts_require_tls() {
        let mut web = host("http://127.0.0.1:3000", true, false);
        web.force_https = true;
        assert!(
            validate(&web).is_err(),
            "without TLS there is nowhere to jump to"
        );
        web.tls = true;
        assert!(validate(&web).is_ok());

        let mut web = host("http://127.0.0.1:3000", true, false);
        web.hsts = true;
        assert!(validate(&web).is_err());
        web.tls = true;
        assert!(validate(&web).is_ok());
    }

    #[test]
    fn limits_make_sense_on_their_own() {
        let mut web = host("http://127.0.0.1:3000", true, false);
        web.limits.burst = 20;
        assert!(validate(&web).is_err(), "a burst without a rate");
        web.limits.rps = 10;
        assert!(validate(&web).is_ok());
        web.limits.burst = 0;
        web.limits.dry_run = true;
        assert!(validate(&web).is_ok(), "dry run over a rate limit");
        web.limits.rps = 0;
        assert!(validate(&web).is_err(), "dry run with nothing to measure");
    }

    #[test]
    fn forward_auth_validates_urls_and_timeout() {
        let mut web = host("http://127.0.0.1:3000", true, false);
        web.forward_auth.url = "auth.local/verify".into();
        assert!(validate(&web).is_err(), "no scheme");
        web.forward_auth.url = "http://127.0.0.1:4181/verify".into();
        assert!(validate(&web).is_ok());
        web.forward_auth.login_url = "javascript:alert(1)".into();
        assert!(validate(&web).is_err(), "login must be http(s)");
        web.forward_auth.login_url = "https://auth.local/login?rd=x".into();
        web.forward_auth.timeout_ms = 60_000;
        assert!(validate(&web).is_err(), "timeout cap");
        web.forward_auth.timeout_ms = 2000;
        assert!(validate(&web).is_ok());
    }

    #[test]
    fn mtls_requires_tls_and_a_pem_ca() {
        let mut web = host("http://127.0.0.1:3000", true, false);
        web.client_tls.mode = ClientTlsMode::Required;
        assert!(validate(&web).is_err(), "no TLS yet");
        web.tls = true;
        assert!(validate(&web).is_err(), "no CA yet");
        web.client_tls.ca_pem = "not a certificate".into();
        assert!(validate(&web).is_err(), "not PEM");
        web.client_tls.ca_pem =
            "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----".into();
        assert!(validate(&web).is_ok());
    }

    #[test]
    fn a_custom_origin_does_not_break_the_directive() {
        let mut web = host("http://127.0.0.1:3000", true, false);
        web.origin = Origin {
            mode: OriginMode::Custom,
            value: "https://app.example.com".into(),
        };
        assert!(validate(&web).is_ok());
        // Config injection: no semicolon, braces or line breaks.
        for bad in [
            "https://a;return 200",
            "https://a{ }",
            "https://a\n. b",
            "javascript:alert(1)",
        ] {
            web.origin.value = bad.into();
            assert!(validate(&web).is_err(), "{bad} debía rechazarse");
        }
        // Empty is valid: it means the header is not sent.
        web.origin.value = String::new();
        assert!(validate(&web).is_ok());
    }

    #[test]
    fn a_host_without_origin_is_external() {
        // Default external: the browser's Host and Origin reach the app.
        let json = r#"{"hostname":"a.local","upstream":"http://127.0.0.1:3000"}"#;
        let host: Host = serde_json::from_str(json).expect("host");
        assert_eq!(host.origin.mode, OriginMode::External);
        assert_eq!(host.origin.value, "");
        assert_eq!(host.forwarded_host.mode, ForwardedHostMode::Client);
        assert_eq!(host.forwarded_host.value, "");
    }

    #[test]
    fn a_custom_forwarded_host_does_not_break_the_directive() {
        let mut web = host("http://127.0.0.1:3000", true, false);
        web.forwarded_host = ForwardedHost {
            mode: ForwardedHostMode::Custom,
            value: "app.example.com:8443".into(),
        };
        assert!(validate(&web).is_ok());
        for bad in ["a;return 200", "a{ }", "a\n. b", "https://app.example.com"] {
            web.forwarded_host.value = bad.into();
            assert!(validate(&web).is_err(), "{bad} debía rechazarse");
        }
        // Empty is valid: it means the header is not sent.
        web.forwarded_host.value = String::new();
        assert!(validate(&web).is_ok());
    }

    #[test]
    fn a_ban_ladder_is_always_three_steps() {
        let mut steps = vec![];
        normalize_ban_steps(&mut steps);
        assert_eq!(
            steps,
            vec![BanStep::Challenge, BanStep::Challenge, BanStep::Ip]
        );

        let mut steps = vec![BanStep::Challenge];
        normalize_ban_steps(&mut steps);
        assert_eq!(
            steps,
            vec![BanStep::Challenge, BanStep::Challenge, BanStep::Challenge]
        );

        let mut steps = vec![BanStep::Challenge, BanStep::Ip, BanStep::Ip, BanStep::Ip];
        normalize_ban_steps(&mut steps);
        assert_eq!(steps.len(), 3);
        assert_eq!(steps[2], BanStep::Ip);

        let json = r#"{"hostname":"a.local","upstream":"http://127.0.0.1:3000"}"#;
        let host: Host = serde_json::from_str(json).expect("host");
        assert_eq!(
            host.ban_steps,
            vec![BanStep::Challenge, BanStep::Challenge, BanStep::Ip]
        );

        // A ladder saved before the visitor step was retired: the old step is a challenge now,
        // never an address ban by surprise.
        let json = r#"{"hostname":"a.local","upstream":"http://127.0.0.1:3000",
            "ban_steps":["challenge","profile","ip"]}"#;
        let host: Host = serde_json::from_str(json).expect("host");
        assert_eq!(
            host.ban_steps,
            vec![BanStep::Challenge, BanStep::Challenge, BanStep::Ip]
        );
    }

    #[test]
    fn a_host_written_before_the_list_existed_still_loads() {
        // `hosts.json` from an older release carries one object; the API accepts both shapes, so a
        // panel that has not been reloaded keeps saving the one it knows.
        let json = r#"{"hostname":"a.local","upstream":"http://127.0.0.1:3000",
            "countries":{"mode":"block","list":["ru"],"action":"block"}}"#;
        let host: Host = serde_json::from_str(json).expect("host");
        assert_eq!(host.countries.len(), 1);
        assert_eq!(host.countries[0].mode, CountryMode::Block);

        let json = r#"{"hostname":"a.local","upstream":"http://127.0.0.1:3000",
            "countries":[{"mode":"block","list":["RU"],"action":"block"},
                         {"mode":"block","list":["IT"],"action":"challenge"}]}"#;
        let host: Host = serde_json::from_str(json).expect("host");
        assert_eq!(host.countries.len(), 2);
        assert_eq!(host.countries[1].action, CountryAction::Challenge);
    }

    #[test]
    fn a_policy_that_decides_nothing_is_dropped_and_the_list_is_capped() {
        let mut policies = vec![
            CountryPolicy::default(),
            CountryPolicy {
                mode: CountryMode::Block,
                list: vec!["ru".into(), "ES".into()],
                action: CountryAction::Block,
            },
            // A list somebody turned off on purpose: kept, and not rendered.
            CountryPolicy {
                mode: CountryMode::Off,
                list: vec!["IT".into()],
                action: CountryAction::Block,
            },
            // The same decision twice is one decision.
            CountryPolicy {
                mode: CountryMode::Block,
                list: vec!["RU".into(), "ES".into()],
                action: CountryAction::Block,
            },
        ];
        normalize_country_list(&mut policies);
        assert_eq!(
            policies.len(),
            2,
            "empty and duplicate rows go: {policies:?}"
        );
        assert_eq!(policies[0].list, vec!["ES".to_string(), "RU".to_string()]);
        assert!(!policies[1].active(), "off with codes decides nothing");

        let many: Vec<CountryPolicy> = (0..12)
            .map(|i| CountryPolicy {
                mode: CountryMode::Block,
                list: vec![format!("A{}", (b'A' + i) as char)],
                action: CountryAction::Block,
            })
            .collect();
        let mut many = many;
        normalize_country_list(&mut many);
        assert_eq!(many.len(), MAX_COUNTRY_POLICIES);
    }
}
